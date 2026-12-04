"""Read-only network checks: DNS, reverse DNS, TCP connect, ICMP echo, latency statistics and local DHCP/adapter facts.

Every active check is restricted to authorised targets by scope.py. Nothing here changes the system configuration.
"""
from __future__ import annotations

import ipaddress
import platform
import re
import socket
import statistics
import subprocess
import time
from dataclasses import asdict, dataclass, field

from .scope import ScopeError, check_address, check_target, scope_resolve


@dataclass
class Result:
    check: str
    status: str                  # pass | warn | fail | skipped | error
    summary: str
    data: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


def dns_resolve(name: str, timeout_s: float = 3.0) -> Result:
    """Resolve A/AAAA through the system resolver. Scope: the name must resolve to an internal address."""
    t0 = time.perf_counter()
    try:
        addrs = sorted({ai[4][0] for ai in socket.getaddrinfo(name, None)})
    except socket.gaierror as exc:
        ms = round((time.perf_counter() - t0) * 1000, 1)
        code = getattr(exc, "errno", None)
        kind = "name not found (NXDOMAIN or no record)" if code in (socket.EAI_NONAME, -2) else f"resolver error: {exc.strerror or exc}"
        return Result("dns_resolve", "fail", f"{name}: {kind}", {"name": name, "error": str(exc), "ms": ms, "errno": code})
    except OSError as exc:
        return Result("dns_resolve", "error", f"{name}: {exc}", {"name": name})
    ms = round((time.perf_counter() - t0) * 1000, 1)
    try:
        for a in addrs:
            check_address(a)
    except ScopeError as exc:
        return Result("dns_resolve", "skipped", f"{name} resolves outside the authorised scope; no further probes", {"name": name, "addresses": addrs, "reason": str(exc)})
    status = "pass" if ms < 500 else "warn"
    return Result("dns_resolve", status, f"{name} -> {', '.join(addrs)} in {ms} ms", {"name": name, "addresses": addrs, "ms": ms})


def reverse_dns(ip: str) -> Result:
    try:
        scope_resolve(ip)
    except ScopeError as exc:
        return Result("reverse_dns", "skipped", str(exc), {"ip": ip})
    try:
        host = socket.gethostbyaddr(ip)[0]
        return Result("reverse_dns", "pass", f"{ip} -> {host}", {"ip": ip, "hostname": host})
    except (socket.herror, socket.gaierror, OSError) as exc:
        return Result("reverse_dns", "warn", f"no PTR record for {ip} ({type(exc).__name__})", {"ip": ip})


def tcp_connect(host: str, port: int, timeout_s: float = 3.0) -> Result:
    try:
        scope_resolve(host)
    except ScopeError as exc:
        return Result("tcp_connect", "skipped", str(exc), {"host": host, "port": port})
    if not 1 <= port <= 65535:
        return Result("tcp_connect", "error", "port out of range", {"host": host, "port": port})
    t0 = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout_s):
            pass
        ms = round((time.perf_counter() - t0) * 1000, 2)
        return Result("tcp_connect", "pass", f"{host}:{port} accepted the connection in {ms} ms", {"host": host, "port": port, "ms": ms, "outcome": "open"})
    except ConnectionRefusedError:
        return Result("tcp_connect", "fail", f"{host}:{port} refused: host is reachable but nothing listens on this port",
                      {"host": host, "port": port, "outcome": "refused"})
    except socket.timeout:
        return Result("tcp_connect", "fail", f"{host}:{port} timed out: packets dropped (firewall, routing or host down)",
                      {"host": host, "port": port, "outcome": "timeout"})
    except OSError as exc:
        return Result("tcp_connect", "fail", f"{host}:{port} unreachable: {exc.strerror or type(exc).__name__}",
                      {"host": host, "port": port, "outcome": "unreachable", "error": str(exc)})


PING_COUNT = 5
_WIN_LOSS = re.compile(r"\((\d+)% loss\)")
_WIN_TIMES = re.compile(r"time[=<]\s*(\d+)\s*ms", re.I)
_NIX_LOSS = re.compile(r"(\d+(?:\.\d+)?)% packet loss")
_NIX_TIMES = re.compile(r"time[=<]\s*([\d.]+)\s*ms", re.I)


def parse_ping(output: str) -> dict:
    """Extract per-reply times and loss from Windows or Unix ping output."""
    times = [float(x) for x in _WIN_TIMES.findall(output)] or [float(x) for x in _NIX_TIMES.findall(output)]
    loss_m = _WIN_LOSS.search(output) or _NIX_LOSS.search(output)
    loss = float(loss_m.group(1)) if loss_m else (100.0 if not times else 0.0)
    return {"times_ms": times, "loss_pct": loss}


def icmp_echo(host: str, count: int = PING_COUNT, timeout_ms: int = 1000) -> Result:
    try:
        scope_resolve(host)
    except ScopeError as exc:
        return Result("icmp_echo", "skipped", str(exc), {"host": host})
    win = platform.system() == "Windows"
    cmd = ["ping", "-n", str(count), "-w", str(timeout_ms), host] if win else ["ping", "-c", str(count), "-W", str(max(1, timeout_ms // 1000)), "--", host]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=count * timeout_ms / 1000 + 10)
    except (subprocess.TimeoutExpired, OSError) as exc:
        return Result("icmp_echo", "error", f"ping could not run: {type(exc).__name__}", {"host": host})
    p = parse_ping(r.stdout + r.stderr)
    p["host"] = host
    if not p["times_ms"]:
        return Result("icmp_echo", "fail", f"{host} did not answer ICMP echo ({p['loss_pct']:.0f}% loss)", p)
    status = "warn" if p["loss_pct"] > 0 else "pass"
    return Result("icmp_echo", status, f"{host}: {100 - p['loss_pct']:.0f}% replies, mean {statistics.fmean(p['times_ms']):.1f} ms", p)


def latency_stats(times_ms: list[float], sent: int, loss_pct: float | None = None) -> dict:
    """Mean, p95, max, jitter (population stdev) and loss for a series of replies."""
    if not times_ms:
        return {"samples": 0, "loss_pct": 100.0 if sent else None}
    s = sorted(times_ms)
    p95 = s[min(len(s) - 1, int(round(0.95 * (len(s) - 1))))]
    loss = loss_pct if loss_pct is not None else round(100 * (sent - len(times_ms)) / sent, 1) if sent else 0.0
    return {"samples": len(times_ms), "mean_ms": round(statistics.fmean(times_ms), 2), "p95_ms": round(p95, 2), "max_ms": round(s[-1], 2),
            "jitter_ms": round(statistics.pstdev(times_ms), 2) if len(times_ms) > 1 else 0.0, "loss_pct": round(loss, 1)}


def latency_analysis(times_ms: list[float], sent: int, loss_pct: float | None = None) -> Result:
    st = latency_stats(times_ms, sent, loss_pct)
    if st["samples"] == 0:
        return Result("latency_analysis", "fail", "no replies, so latency cannot be measured", st)
    if st["loss_pct"] >= 20 or st["mean_ms"] > 300:
        status = "fail"
    elif st["loss_pct"] > 0 or st["jitter_ms"] > 30 or st["mean_ms"] > 100:
        status = "warn"
    else:
        status = "pass"
    return Result("latency_analysis", status, f"mean {st['mean_ms']} ms, p95 {st['p95_ms']} ms, jitter {st['jitter_ms']} ms, loss {st['loss_pct']}%", st)


# ---------------- local adapter / DHCP facts (read-only) ----------------
_IPV4 = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def parse_ipconfig(text: str) -> dict:
    """Parse every adapter block of `ipconfig /all` (Windows). Multi-line values (gateways, DNS servers) are read through
    their continuation lines. IPv6 values are ignored for gateway and DNS purposes. Adapters with 'Media disconnected'
    are kept but never selected. The selected adapter is the connected IPv4 adapter that has an IPv4 default gateway,
    falling back to the first connected IPv4 adapter."""
    adapters: list[dict] = []
    cur: dict | None = None
    last_key: str | None = None
    for raw in text.splitlines():
        line = raw.rstrip()
        if line and not line.startswith(" ") and line.endswith(":") and "adapter" in line.lower():
            cur = {"adapter": line[:-1].strip(), "media": "connected", "ipv4": None, "mask": None, "gateways": [], "dhcp_enabled": None,
                   "dhcp_server": None, "dns_servers": [], "lease_obtained": None, "lease_expires": None}
            adapters.append(cur)
            last_key = None
            continue
        if cur is None or not line.strip():
            continue
        stripped = line.strip()
        if ":" not in line and _IPV4.match(stripped) and last_key in ("gateway", "dns"):
            (cur["gateways"] if last_key == "gateway" else cur["dns_servers"]).append(stripped)
            continue
        if ":" not in line:
            continue
        key, _, val = stripped.partition(":")
        key, val = key.strip(), val.strip()
        last_key = None
        if key.startswith("Media State"):
            cur["media"] = "disconnected" if "disconnected" in val.lower() else "connected"
        elif key.startswith("IPv4 Address") and cur["ipv4"] is None:
            cur["ipv4"] = re.sub(r"\(.*\)", "", val).strip()
        elif key.startswith("Subnet Mask") and cur["mask"] is None:
            cur["mask"] = val
        elif key.startswith("Default Gateway"):
            last_key = "gateway"
            if _IPV4.match(val):
                cur["gateways"].append(val)
        elif key.startswith("DHCP Enabled"):
            cur["dhcp_enabled"] = val.lower() == "yes"
        elif key.startswith("DHCP Server") and _IPV4.match(val):
            cur["dhcp_server"] = val
        elif key.startswith("Lease Obtained"):
            cur["lease_obtained"] = val
        elif key.startswith("Lease Expires"):
            cur["lease_expires"] = val
        elif key.startswith("DNS Servers"):
            last_key = "dns"
            if _IPV4.match(val):
                cur["dns_servers"].append(val)
    usable = [a for a in adapters if a["media"] == "connected" and a["ipv4"]]
    chosen = next((a for a in usable if a["gateways"]), usable[0] if usable else None)
    if chosen:
        out = dict(chosen)
    else:
        out = {"adapter": None, "ipv4": None, "mask": None, "gateways": [], "dhcp_enabled": None,
               "dhcp_server": None, "dns_servers": [], "lease_obtained": None, "lease_expires": None}
    out["gateway"] = out["gateways"][0] if out["gateways"] else None
    out["adapters_seen"] = [{"adapter": a["adapter"], "media": a["media"], "ipv4": a["ipv4"]} for a in adapters]
    return out


def local_network(run_command=None) -> Result:
    """Read adapter facts from the selected adapter. On non-Windows systems this reports 'skipped' (the build targets Windows)."""
    if platform.system() != "Windows" and run_command is None:
        return Result("local_network", "skipped", "adapter facts are read with ipconfig on Windows only", {})
    try:
        text = run_command() if run_command else subprocess.run(["ipconfig.exe", "/all"], capture_output=True, text=True, timeout=20).stdout
    except (subprocess.TimeoutExpired, OSError) as exc:
        return Result("local_network", "error", f"ipconfig failed: {type(exc).__name__}", {})
    info = parse_ipconfig(text)
    if info["ipv4"] is None:
        return Result("local_network", "fail", "no connected adapter with an IPv4 address was found", info)
    ip = info["ipv4"]
    if ip.startswith("169.254."):
        return Result("local_network", "fail", f"{ip} is an APIPA address: the adapter did not receive a DHCP lease", info)
    if info["gateway"] is None:
        return Result("local_network", "fail", f"{ip} on {info['adapter']} has no IPv4 default gateway", info)
    return Result("local_network", "pass", f"{info['adapter']}: {ip}, gateway {info['gateway']}, DHCP {'on' if info['dhcp_enabled'] else 'off'}", info)
