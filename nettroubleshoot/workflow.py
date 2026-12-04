"""Structured diagnostic workflow: an ordered sequence of steps with explicit skip rules, producing a trace.

Steps (each returns a Result):
  1. local_network      adapter, DHCP lease, default gateway (Windows; skipped elsewhere)
  2. gateway_icmp       echo to the default gateway (skipped if no gateway is known)
  3. dns_resolve        resolve the target name (skipped when the target is an IP literal)
  4. target_icmp        echo to the target address
  5. tcp_connect        connect to the requested port
  6. latency_analysis   latency and loss from the echo samples

Skip rules keep the trace honest: a step is skipped with a reason when its prerequisite failed.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field, replace

from . import checks
from .checks import Result


@dataclass
class Context:
    target: str
    port: int | None = None
    gateway: str | None = None
    target_ip: str | None = None
    samples_ms: list[float] = field(default_factory=list)
    loss_pct: float | None = None


def _is_ip(s: str) -> bool:
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def run(target: str, port: int | None = None, *, local_fn=None, icmp_fn=None, tcp_fn=None, dns_fn=None, gateway_override: str | None = None,
        known_ip: str | None = None) -> dict:
    """Run the workflow. The *_fn parameters allow tests to inject deterministic results; defaults use real probes."""
    local_fn = local_fn or checks.local_network
    icmp_fn = icmp_fn or checks.icmp_echo
    tcp_fn = tcp_fn or checks.tcp_connect
    dns_fn = dns_fn or checks.dns_resolve
    ctx = Context(target=target, port=port)
    steps: list[Result] = []

    loc = local_fn()
    steps.append(loc)
    ctx.gateway = gateway_override or (loc.data.get("gateway") if loc.data else None)

    if ctx.gateway:
        steps.append(replace(icmp_fn(ctx.gateway, count=4), check="gateway_icmp"))
    else:
        steps.append(Result("gateway_icmp", "skipped", "no default gateway known" if loc.status != "skipped" else "gateway not checked on this platform", {}))

    if _is_ip(target):
        ctx.target_ip = target
        steps.append(Result("dns_resolve", "skipped", "target is an IP address; no name to resolve", {}))
    else:
        d = dns_fn(target)
        steps.append(d)
        if d.status in ("pass", "warn") and d.data.get("addresses"):
            ctx.target_ip = d.data["addresses"][0]
        elif known_ip and _is_ip(known_ip):
            # The name failed but the operator knows an address: test the IP path to separate name from path faults.
            ctx.target_ip = known_ip
            steps.append(Result("address_hint", "pass", f"name failed; continuing with the supplied address {known_ip}", {"addresses": [known_ip]}))

    if ctx.target_ip is None:
        steps.append(Result("target_icmp", "skipped", "no target address (name did not resolve)", {}))
        steps.append(Result("tcp_connect", "skipped", "no target address (name did not resolve)", {}))
        steps.append(Result("latency_analysis", "skipped", "no target address", {}))
    else:
        ping = replace(icmp_fn(ctx.target_ip), check="target_icmp")
        steps.append(ping)
        ctx.samples_ms = ping.data.get("times_ms", []) if ping.data else []
        ctx.loss_pct = ping.data.get("loss_pct") if ping.data else None
        if port:
            steps.append(tcp_fn(ctx.target_ip, port))
        else:
            steps.append(Result("tcp_connect", "skipped", "no port requested", {}))
        if ctx.samples_ms or ping.status in ("pass", "warn", "fail"):
            steps.append(checks.latency_analysis(ctx.samples_ms, sent=5, loss_pct=ctx.loss_pct))
        else:
            steps.append(Result("latency_analysis", "skipped", "no echo samples", {}))

    return {"target": target, "port": port, "target_ip": ctx.target_ip, "gateway": ctx.gateway,
            "steps": [s.to_dict() for s in steps], "_steps": steps}
