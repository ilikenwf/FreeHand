"""Which plain-http destinations this installation is allowed to reach.

Settings refuses to save an http:// endpoint unless the host is loopback, so a self-hosted inference server or
gateway on a LAN cannot be recorded through the UI — and the workaround, hand-editing config.json, is less safe
than the refusal it avoids. FREEHAND_ALLOW_PLAINTEXT_ENDPOINTS lists hostnames and CIDR blocks that are allowed.

The default is empty, so plain http behaves exactly as it did. Nothing here resolves a name or touches a
connection unless someone has opted in.
"""
from __future__ import annotations

import ipaddress
import os
from urllib.parse import urlsplit

LOOPBACK = ("127.0.0.1", "localhost", "::1")


class PlaintextEndpointError(RuntimeError):
    """A plain http endpoint the person has not allowed."""


def allowance() -> list[str]:
    """FREEHAND_ALLOW_PLAINTEXT_ENDPOINTS: a comma-separated list of hostnames and CIDR blocks."""
    return [item.strip() for item in os.environ.get("FREEHAND_ALLOW_PLAINTEXT_ENDPOINTS", "").split(",")
            if item.strip()]


def allowed_endpoint(url: str) -> bool:
    """May this http:// URL be saved? Only the URL is looked at: no DNS, no connections, no side effects."""
    try:
        parsed = urlsplit(url)
    except ValueError:
        return False
    if parsed.scheme != "http" or not parsed.hostname:
        return False
    # Credentials in the host are never legitimate, allowed or not: the check reads one part of the URL and the
    # connection uses another, so a hostname that parses as allowed could still be connected to somewhere else.
    if parsed.username or parsed.password or "@" in (parsed.netloc or ""):
        return False
    hostname = parsed.hostname.strip("[]").lower()
    if hostname in LOOPBACK:
        return True
    allowed = allowance()
    if not allowed:
        return False                                  # not opted in: the rule is not in play
    if any(item.lower() == hostname for item in allowed if "/" not in item):
        return True
    try:
        ip = ipaddress.ip_address(hostname)
    except ValueError:
        return False                                  # a hostname needs an exact entry; see the docstring
    return any(ip in network for item in allowed if "/" in item
               for network in [_network(item)] if network is not None)


def _network(item: str):
    """The network a CIDR entry names, or None if the entry is not one.

    Fail closed: a malformed entry matches nothing rather than widening the allowance to everything. `0.0.0.0/0`
    as a fallback would turn a typo like `192.168.0.0/33` into plain http to every IPv4 host.
    """
    try:
        return ipaddress.ip_network(item, strict=False)
    except ValueError:
        return None


def problem(url: str) -> str | None:
    """Why this URL is refused, naming the host and never the URL: a saved endpoint can carry a key in its path or
    query, and this text reaches the call trace."""
    try:
        parsed = urlsplit(url)
    except ValueError:
        return "not a valid URL"
    host = parsed.hostname or ""
    if parsed.username or parsed.password or "@" in (parsed.netloc or ""):
        return f"plain http to {host} carries credentials in its host"
    return f"plain http to {host} is not allowed by FREEHAND_ALLOW_PLAINTEXT_ENDPOINTS"
