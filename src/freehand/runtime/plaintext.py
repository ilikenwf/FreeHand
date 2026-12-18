"""Which plain-http destinations this installation is allowed to reach.

Split out from workbench so both the settings form and the request path can use it: importing workbench from
providers would be a circular import (workbench -> attachments -> agent -> providers), and the rule has to be
usable from the request path or it is not enforced where it matters.
"""
from __future__ import annotations

import ipaddress
import os
import socket
from urllib.parse import urlsplit

LOOPBACK = ("127.0.0.1", "localhost", "::1")


class PlaintextEndpointError(RuntimeError):
    """A plain http call to a destination the person has not allowed."""


def allowance() -> list[str]:
    """FREEHAND_ALLOW_PLAINTEXT_ENDPOINTS: a comma-separated list of hostnames and CIDR blocks."""
    return [item.strip() for item in os.environ.get("FREEHAND_ALLOW_PLAINTEXT_ENDPOINTS", "").split(",")
            if item.strip()]


def _networks() -> list:
    out = []
    for item in allowance():
        if "/" not in item:
            continue
        try:
            out.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            continue
    return out


def host_allowed(hostname: str) -> bool:
    """May this literal hostname or address be reached over plain http?

    Hostnames are compared literally and never resolved here. Whether a name is private is decided when the
    connection is made, not when a setting is saved, because the name can answer differently the second time.
    """
    name = (hostname or "").strip().lower().strip("[]")
    if not name:
        return False
    if name in LOOPBACK:
        return True
    networks = _networks()
    try:
        ip = ipaddress.ip_address(name)
    except ValueError:
        # A hostname: exact entries are for the URL's own host, and never for a resolved answer. An exact
        # `192.168.2.99` entry must not admit `http://unlisted.invalid` that happens to resolve to it — the
        # virtual host would then receive credentials.
        return False
    # A resolved address is allowed only by CIDR, so a name pointing at an allowed address is still a name the
    # person allowed; but a literal address in the allowlist authorises that address and nothing that resolves
    # to it.
    if name in LOOPBACK:
        return True
    if not networks:
        return False
    if any(ip in network for network in networks):
        return True
    return False


def host_allowed_by_name(name: str) -> bool:
    """May the URL's own host be reached over plain http?

    Exact entries apply here and only here. A name that matches no entry exactly is resolved, but only when a CIDR
    entry exists that could authorise the answer: with nothing to resolve against there is no point paying for a
    lookup, and a settings save must not fail because DNS is unavailable.
    """
    bare = (name or "").strip().lower().strip("[]")
    if not bare:
        return False
    if bare in LOOPBACK:
        return True
    if bare in {item.lower() for item in allowance() if "/" not in item}:
        return True
    if not _networks():
        return False                        # nothing a lookup could authorise
    try:
        addresses = resolve(bare)
    except PlaintextEndpointError:
        return False
    return bool(addresses) and all(host_allowed(str(ip)) for ip in addresses)


def resolve(hostname: str) -> list:
    """The addresses this hostname answers with, or a PlaintextEndpointError if it answers with none."""
    try:
        return [ipaddress.ip_address(info[4][0]) for info in socket.getaddrinfo(hostname, None)]
    except (socket.gaierror, OSError, ValueError):
        raise PlaintextEndpointError(f"{hostname} could not be resolved.") from None


def check_redirect(new_url: str, headers: dict | None = None) -> None:
    """Refuse an http:// redirect to a destination that is not allowed.

    The opener follows redirects itself, so checking only the URL that was asked for leaves the door open: an
    allowed host answers 302 to somewhere else and urllib carries the request — and its Authorization header —
    there without asking again. A redirect is a new destination, so it gets the same test as the first one.

    Credentials are dropped rather than forwarded when the redirect leaves the allowed destination, which is what
    urllib does anyway for a cross-host redirect, but only after the fact. Refusing here means the key is never
    put on the wire to a host nobody allowed.
    """
    check_url(new_url)


def check_url(url: str) -> None:
    """Refuse an http:// URL whose destination is not allowed, before anything is sent to it.

    This runs at connection time on purpose. Checking when a setting is saved proves nothing about the
    connection: the URL keeps its hostname, the provider resolves it again when it connects, and a name that
    answered with a private address at save time can answer with a public one later — sending the API key over
    HTTP outside the network the person allowed. Here the address is known, so the answer means something.

    Every address the name answers with has to be allowed, since the connection is made by hostname and the peer
    can otherwise pick the one that was not meant. Only http:// is gated: HTTPS is already the rule for
    everything, and a check that broke encrypted traffic would be worse than the one it avoids.
    """
    try:
        parsed = urlsplit(url)
    except ValueError:
        return
    if parsed.scheme != "http" or not parsed.hostname:
        return
    # No allowance means the feature is not in use, so plain http stays as it was. Enforcing a rule nobody opted
    # into would break existing setups — including a plain http proxy on a private network — while claiming the
    # default is unchanged. Settings keeps its own loopback-only default regardless.
    if not allowance():
        return
    # Check what will actually be connected to. urlsplit's .hostname can disagree with the netloc the request is
    # made with — `http://evil.invalid\@allowed/` parses as host "allowed" while the wire uses the whole netloc —
    # and a provider URL carrying credentials is never legitimate anyway, so refuse rather than reason about it.
    if parsed.username or parsed.password or "@" in (parsed.netloc or ""):
        # Name the host, not the URL: the userinfo is the secret this is refusing.
        raise PlaintextEndpointError(
            f"plain http to {parsed.hostname} carries credentials in its host; that is not allowed.")
    hostname = parsed.hostname
    if host_allowed_by_name(hostname):
        return
    addresses = resolve(hostname)
    if not addresses or not all(host_allowed(str(ip)) for ip in addresses):
        # Name the host and the addresses, never the URL: a hand-configured endpoint can carry a password or key
        # in userinfo, path or query, and this message ends up in the call trace.
        raise PlaintextEndpointError(
            f"plain http to {hostname} ({', '.join(str(a) for a in addresses)}) is not allowed by "
            f"FREEHAND_ALLOW_PLAINTEXT_ENDPOINTS. Use https, or allow that host or network.")
