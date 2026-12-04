"""Root-cause rules: map step results to the most likely cause, with confidence, evidence and next actions.

Rules are evaluated in priority order (local configuration first, then network path, then name, then service). Several
rules can match; the report lists them all, ranked. The output is a hypothesis for a technician to verify, not a verdict.
"""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Cause:
    id: str
    title: str
    confidence: str           # high | medium | low
    evidence: list[str]
    actions: list[str]
    rank: int = 0


def _by(steps: list, name: str):
    return next((s for s in steps if s.check == name), None)


def _ok(s) -> bool:
    return s is not None and s.status in ("pass", "warn")


def _failed(s) -> bool:
    return s is not None and s.status == "fail"


def diagnose(steps: list) -> list[Cause]:
    local = _by(steps, "local_network")
    gw = _by(steps, "gateway_icmp")
    dns = _by(steps, "dns_resolve")
    ping = _by(steps, "target_icmp")
    tcp = _by(steps, "tcp_connect")
    lat = _by(steps, "latency_analysis")
    causes: list[Cause] = []

    if local and local.status == "fail" and local.data.get("ipv4", "").startswith("169.254."):
        causes.append(Cause("L1-DHCP", "No DHCP lease (APIPA address)", "high",
                            [local.summary], ["Check the DHCP server is reachable and serving the VLAN of this port.",
                                             "Confirm the switch port VLAN and that DHCP snooping allows the server.",
                                             "Renew the lease (ipconfig /renew) after the server is reachable."]))
    if local and local.status == "fail" and "no default gateway" in local.summary:
        causes.append(Cause("L2-GATEWAY-CONFIG", "No default gateway configured", "high", [local.summary],
                            ["Verify the static or DHCP-provided gateway.", "Check the lease options on the DHCP scope."]))
    if _failed(gw):
        causes.append(Cause("N1-LOCAL-LINK-OR-GATEWAY", "Default gateway does not answer", "high", [gw.summary],
                            ["Check the cable/Wi-Fi link and the port status on the switch.", "Verify the gateway device is up and its ACLs allow ICMP from this subnet."]))
    if dns and dns.status == "fail" and _ok(ping):
        causes.append(Cause("D1-NAME-NOT-FOUND", "Name does not resolve although the address is reachable by IP", "high",
                            [dns.summary, f"IP path to the target is fine: {ping.summary}"],
                            ["Check the spelling and whether the record exists in the zone.", "Check the DNS server answering this client; compare with an authoritative query."]))
    if dns and dns.status == "fail" and _failed(ping) and _ok(gw):
        causes.append(Cause("D2-RESOLVER", "Name resolution failing while the gateway works", "medium", [dns.summary, gw.summary],
                            ["Check the DNS servers in the adapter settings and their reachability.", "Test the resolver directly from this host."]))
    if _failed(ping) and _ok(gw) and not (dns and dns.status == "fail"):
        causes.append(Cause("N2-TARGET-PATH", "Target does not answer ICMP while the gateway does", "medium", [ping.summary, gw.summary if gw else "gateway not checked"],
                            ["Check routing from the gateway to the target subnet.", "Check whether ICMP is filtered by a firewall (ICMP is not proof the host is down)."]))
    if tcp and tcp.data.get("outcome") == "refused":
        causes.append(Cause("S1-SERVICE-DOWN", "Host reachable but the service port is closed", "high", [tcp.summary],
                            ["Check the service is running and listening on this port (netstat -ano on the target).", "Check the service's bind address."]))
    if tcp and tcp.data.get("outcome") == "timeout" and _ok(ping):
        causes.append(Cause("F1-FIREWALL-DROP", "Port times out while ICMP works: likely a firewall drop", "medium", [tcp.summary, ping.summary],
                            ["Check host and network firewall rules for this port.", "Compare with a connection from an allowed subnet."]))
    if lat and lat.status in ("warn", "fail") and lat.data.get("loss_pct", 0) > 0 and lat.data.get("jitter_ms", 0) < 30:
        causes.append(Cause("Q1-LOSS-LINK", "Packet loss with stable latency: link or duplex problem", "medium", [lat.summary],
                            ["Check cable, port errors and duplex/speed on both ends.", "Check wireless signal strength if on Wi-Fi."]))
    if lat and lat.status in ("warn", "fail") and lat.data.get("jitter_ms", 0) >= 30:
        causes.append(Cause("Q2-CONGESTION", "High jitter: congestion or queueing", "medium", [lat.summary],
                            ["Check utilisation on the path and QoS for interactive traffic.", "Repeat the test off-peak to separate load from a fault."]))
    if not causes:
        healthy = all(s.status in ("pass", "skipped") for s in steps)
        if healthy:
            causes.append(Cause("OK", "No fault found by these checks", "high", [s.summary for s in steps if s.status == "pass"][:4],
                                ["If the user still reports a problem, collect the application-level symptoms and time of occurrence."]))
        else:
            causes.append(Cause("UNKNOWN", "Not enough evidence for a specific cause", "low", [s.summary for s in steps if s.status in ("fail", "error")][:4],
                                ["Re-run the workflow with a target port and from a second location.", "Collect the device and switch logs."]))
    for i, c in enumerate(causes, 1):
        c.rank = i
    return causes
