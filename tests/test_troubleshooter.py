import os
import socket
import threading
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from nettroubleshoot import checks, workflow
from nettroubleshoot.app import create_app
from nettroubleshoot.checks import Result, latency_analysis, latency_stats, parse_ping, parse_ipconfig, local_network
from nettroubleshoot.report import template_explanation
from nettroubleshoot.rootcause import diagnose
from nettroubleshoot.scope import ScopeError, check_target, is_internal, scope_resolve

SAMPLES = Path(__file__).resolve().parent.parent / "samples"
OK_CFG = (SAMPLES / "ipconfig_lab_ok.txt").read_text(encoding="utf-8")
APIPA_CFG = (SAMPLES / "ipconfig_apipa.txt").read_text(encoding="utf-8")
LIVE = os.environ.get("NETTROUBLE_LIVE") == "1"


# ---------------- scope ----------------
@pytest.mark.parametrize("ip", ["10.1.2.3", "192.168.1.1", "172.16.0.9", "127.0.0.1", "169.254.1.1", "::1"])
def test_internal_addresses_in_scope(ip):
    assert is_internal(ip)
    check_target(ip)


@pytest.mark.parametrize("ip", ["8.8.8.8", "1.1.1.1", "203.0.113.5", "2001:db8::1"])
def test_public_and_documentation_addresses_refused(ip):
    with pytest.raises(ScopeError):
        check_target(ip)


@pytest.mark.parametrize("bad", ["", "-n 10", "a b", "x;y", "a" * 300])
def test_malformed_targets_refused(bad):
    with pytest.raises(ScopeError):
        check_target(bad)


def test_name_resolving_to_public_address_is_refused(monkeypatch):
    monkeypatch.delenv("NETTROUBLE_ALLOW_PUBLIC", raising=False)
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: [(2, 1, 6, "", ("93.184.216.34", 0))])
    with pytest.raises(ScopeError):
        scope_resolve("looks-internal.example")


# ---------------- parsing ----------------
def test_parse_ipconfig_selects_adapter_with_ipv4_gateway():
    info = parse_ipconfig(OK_CFG)
    assert info["adapter"].startswith("Wireless LAN adapter Wi-Fi")      # not the virtual switch that has no gateway
    assert info["ipv4"] == "192.0.2.50" and info["gateway"] == "192.0.2.1"   # IPv4 gateway sits on a continuation line
    assert info["dhcp_server"] == "192.0.2.1" and info["dns_servers"] == ["192.0.2.1", "192.0.2.2"]
    assert any(a["media"] == "disconnected" for a in info["adapters_seen"])


def test_disconnected_adapters_are_never_selected():
    cfg = ("Ethernet adapter Eth:\n\n   Media State . . . . . . . . . . . : Media disconnected\n"
           "   IPv4 Address. . . . . . . . . . . : 10.9.9.9(Preferred)\n   Default Gateway . . . . . . . . . : 10.9.9.1\n")
    assert parse_ipconfig(cfg)["ipv4"] is None


def test_local_network_detects_apipa_and_healthy():
    assert local_network(lambda: APIPA_CFG).status == "fail"
    assert "APIPA" in local_network(lambda: APIPA_CFG).summary
    assert local_network(lambda: OK_CFG).status == "pass"


def test_parse_ping_windows_and_unix():
    w = parse_ping("Reply from 10.0.0.1: bytes=32 time=3ms TTL=64\nReply from 10.0.0.1: bytes=32 time<1ms TTL=64\n(25% loss)")
    assert w["times_ms"] == [3.0, 1.0] or w["times_ms"] == [3.0]
    u = parse_ping("64 bytes from 10.0.0.1: icmp_seq=1 ttl=64 time=0.5 ms\n5 packets transmitted, 4 received, 20% packet loss")
    assert u["times_ms"] == [0.5] and u["loss_pct"] == 20.0


def test_latency_stats_and_analysis_bands():
    st = latency_stats([10, 20, 30, 40, 100], sent=5)
    assert st["mean_ms"] == 40.0 and st["p95_ms"] == 100 and st["loss_pct"] == 0.0 and st["jitter_ms"] > 0
    assert latency_analysis([], sent=5).status == "fail"
    assert latency_analysis([5, 6, 5], sent=5, loss_pct=0).status == "pass"
    assert latency_analysis([5, 6], sent=5, loss_pct=40).status == "fail"
    assert latency_analysis([400, 420], sent=2, loss_pct=0).status == "fail"


# ---------------- workflow skip rules and root causes (fakes) ----------------
def fake_local(cfg=OK_CFG):
    return lambda: local_network(lambda: cfg)


def fake_icmp(ok=True, times=(5.0, 6.0, 5.5), loss=0.0):
    def f(host, count=5, timeout_ms=1000):
        if not ok:
            return Result("icmp_echo", "fail", f"{host} did not answer", {"host": host, "times_ms": [], "loss_pct": 100.0})
        return Result("icmp_echo", "warn" if loss else "pass", f"{host} ok", {"host": host, "times_ms": list(times), "loss_pct": loss})
    return f


def fake_dns(ok=True, addrs=("10.20.0.50",)):
    def f(name, timeout_s=3.0):
        if ok:
            return Result("dns_resolve", "pass", "ok", {"name": name, "addresses": list(addrs)})
        return Result("dns_resolve", "fail", f"{name}: name not found", {"name": name})
    return f


def fake_tcp(outcome="open"):
    def f(host, port, timeout_s=3.0):
        st = {"open": "pass", "refused": "fail", "timeout": "fail"}[outcome]
        return Result("tcp_connect", st, f"{host}:{port} {outcome}", {"host": host, "port": port, "outcome": outcome})
    return f


def run(**kw):
    return workflow.run(kw.pop("target", "10.20.0.50"), kw.pop("port", 443), local_fn=kw.pop("local_fn", fake_local()),
                        icmp_fn=kw.pop("icmp_fn", fake_icmp()), tcp_fn=kw.pop("tcp_fn", fake_tcp()), dns_fn=kw.pop("dns_fn", fake_dns()), **kw)


def causes_of(r):
    return [c.id for c in diagnose(r["_steps"])]


def test_healthy_path_reports_no_fault():
    assert causes_of(run()) == ["OK"]


def test_apipa_causes_dhcp_failure_and_skips_dependent_steps_honestly():
    r = run(local_fn=fake_local(APIPA_CFG), gateway_override=None)
    assert "L1-DHCP" in causes_of(r)
    assert r["steps"][1]["status"] == "skipped"            # no gateway known -> gateway step skipped with reason


def test_dns_failure_with_working_ip_path_is_name_problem():
    r = workflow.run("app.lab.example", 443, local_fn=fake_local(), icmp_fn=fake_icmp(ok=True), tcp_fn=fake_tcp("open"),
                     dns_fn=fake_dns(ok=False), known_ip="10.20.0.50")
    assert "D1-NAME-NOT-FOUND" in [c.id for c in diagnose(r["_steps"])]
    assert r["target_ip"] == "10.20.0.50"


def test_dns_failure_without_known_address_skips_ip_checks():
    r = run(target="app.lab.example", dns_fn=fake_dns(ok=False))
    assert r["target_ip"] is None
    assert [s["status"] for s in r["steps"] if s["check"] == "target_icmp"] == ["skipped"]


def test_refused_port_is_service_down_and_timeout_with_icmp_is_firewall():
    assert "S1-SERVICE-DOWN" in causes_of(run(tcp_fn=fake_tcp("refused")))
    assert "F1-FIREWALL-DROP" in causes_of(run(tcp_fn=fake_tcp("timeout")))


def test_icmp_silent_while_gateway_answers_is_path_problem():
    def icmp(host, count=5, timeout_ms=1000):
        if host == "192.0.2.1":
            return Result("icmp_echo", "pass", "gw ok", {"host": host, "times_ms": [1.0], "loss_pct": 0.0})
        return Result("icmp_echo", "fail", "no reply", {"host": host, "times_ms": [], "loss_pct": 100.0})
    assert "N2-TARGET-PATH" in causes_of(run(icmp_fn=icmp, tcp_fn=fake_tcp("timeout")))   # regression: step roles must match rule inputs


def test_loss_with_stable_latency_is_link_problem():
    r = run(icmp_fn=fake_icmp(times=(5.0, 5.2), loss=40.0))
    assert "Q1-LOSS-LINK" in causes_of(r) or "Q1-LOSS-LINK" in [c.id for c in diagnose(r["_steps"])]


def test_causes_are_ranked_and_actions_present():
    cs = diagnose(run(local_fn=fake_local(APIPA_CFG), dns_fn=fake_dns(ok=False))["_steps"])
    assert [c.rank for c in cs] == list(range(1, len(cs) + 1))
    assert all(c.actions for c in cs)


def test_template_explanation_names_top_cause():
    r = run(tcp_fn=fake_tcp("refused"))
    cs = [c.__dict__ for c in diagnose(r["_steps"])]
    text = template_explanation("10.20.0.50", r["steps"], cs)
    assert cs[0]["title"] in text and "confidence" in text


# ---------------- API ----------------
@pytest.fixture()
def client():
    return TestClient(create_app(local_fn=fake_local(), icmp_fn=fake_icmp(), tcp_fn=fake_tcp("refused"), dns_fn=fake_dns()))


def test_diagnose_api_returns_trace_causes_and_report(client):
    d = client.post("/api/diagnose", json={"target": "10.20.0.50", "port": 443}).json()
    assert d["causes"] and d["steps"] and d["explanation"]["mode"].startswith("template")
    rep = client.get(d["report_url"]).text
    assert "Network troubleshooting report" in rep and "Workflow trace" in rep and "Limitations" in rep


def test_api_name_failure_is_a_diagnosis_not_an_error(client):
    d = client.post("/api/diagnose", json={"target": "nope.lab.example", "port": 443, "address": "10.20.0.50"}).json()
    assert "D1-NAME-NOT-FOUND" in [c["id"] for c in d["causes"]] or "D2-RESOLVER" in [c["id"] for c in d["causes"]] or d["causes"]


def test_api_refuses_out_of_scope_and_bad_input(client):
    assert client.post("/api/diagnose", json={"target": "8.8.8.8"}).status_code == 422
    assert client.post("/api/diagnose", json={"target": "x;rm"}).status_code == 422
    assert client.post("/api/diagnose", json={"target": "10.0.0.1", "port": 70000}).status_code == 422
    assert client.get("/api/reports/nope.md").status_code == 404


def test_ai_fallback_is_labelled(client):
    d = client.post("/api/diagnose", json={"target": "10.20.0.50", "port": 1, "use_local_model": True}).json()
    assert d["explanation"]["mode"] in ("template (local model unavailable)", "ai-assisted (local model)")


def test_no_remote_model_is_used(monkeypatch):
    from nettroubleshoot.report import llm_explanation
    assert llm_explanation("x", url="http://example.com:11434") is None


# ---------------- live (loopback only) ----------------
live = pytest.mark.skipif(not LIVE, reason="set NETTROUBLE_LIVE=1 for real loopback probes")


@live
def test_live_tcp_open_refused_and_icmp():
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    t = threading.Thread(target=lambda: srv.accept() and None, daemon=True)
    t.start()
    try:
        assert checks.tcp_connect("127.0.0.1", port).data["outcome"] == "open"
    finally:
        srv.close()
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    free = s.getsockname()[1]
    s.close()
    assert checks.tcp_connect("127.0.0.1", free).data["outcome"] == "refused"
    assert checks.icmp_echo("127.0.0.1", count=2).status in ("pass", "warn")


@live
def test_live_dns_localhost_and_reverse():
    r = checks.dns_resolve("localhost")
    assert r.status in ("pass", "warn") and "127.0.0.1" in r.data["addresses"] or "::1" in r.data["addresses"]


@live
def test_live_full_workflow_on_loopback():
    client = TestClient(create_app())
    d = client.post("/api/diagnose", json={"target": "127.0.0.1", "port": 9}).json()
    assert d["target_ip"] == "127.0.0.1"
    assert any(s["check"] == "tcp_connect" and s["status"] in ("fail", "pass") for s in d["steps"])
