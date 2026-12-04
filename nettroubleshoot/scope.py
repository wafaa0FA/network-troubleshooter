"""Authorisation scope: active checks only reach private, loopback or link-local addresses unless explicitly enabled."""
from __future__ import annotations

import ipaddress
import os
import re

HOST_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9\-\.]{0,251}[A-Za-z0-9])?$")
_DOC = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]


class ScopeError(ValueError):
    pass


def allow_public() -> bool:
    return os.environ.get("NETTROUBLE_ALLOW_PUBLIC") == "1"


def is_internal(ip: str) -> bool:
    a = ipaddress.ip_address(ip)
    if any(a in n for n in _DOC):          # documentation ranges are not a real lab network
        return False
    return a.is_private or a.is_loopback or a.is_link_local


def check_target(host: str) -> str:
    """Return the host if it is a valid name or IP inside scope; raise ScopeError otherwise. Names are not resolved here
    (resolution is itself a check); callers resolve and call check_address for each address."""
    h = (host or "").strip()
    if not h or h.startswith("-") or len(h) > 253:
        raise ScopeError("invalid target")
    try:
        ipaddress.ip_address(h)
    except ValueError:
        if not HOST_RE.match(h):
            raise ScopeError("invalid host name")
        return h
    check_address(h)
    return h


def check_address(ip: str) -> None:
    if allow_public():
        return
    if not is_internal(ip):
        raise ScopeError(f"{ip} is outside the authorised scope (private, loopback or link-local only; "
                         "set NETTROUBLE_ALLOW_PUBLIC=1 only with written authorisation)")


def scope_resolve(host: str) -> list[str]:
    """Validate a target and return the addresses it will be probed at. A NAME is resolved here and EVERY address must be in
    scope, so a name that points at a public address is refused (checking the name alone would be bypassable)."""
    h = check_target(host)
    try:
        ipaddress.ip_address(h)
        return [h]
    except ValueError:
        pass
    import socket
    try:
        addrs = sorted({ai[4][0] for ai in socket.getaddrinfo(h, None)})
    except OSError as exc:
        raise ScopeError(f"{h} does not resolve: {exc.strerror or type(exc).__name__}") from exc
    for a in addrs:
        check_address(a)
    return addrs
