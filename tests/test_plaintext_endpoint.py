"""Saving a plain http endpoint: loopback, or an explicit allowance. Nothing else."""
from __future__ import annotations

import pytest

from freehand.runtime import plaintext


@pytest.fixture()
def allow(monkeypatch):
    def set_allowance(value: str):
        monkeypatch.setenv("FREEHAND_ALLOW_PLAINTEXT_ENDPOINTS", value)
    return set_allowance


def test_the_default_is_unchanged(allow):
    """No allowance means the feature is not in use: plain http behaves exactly as it did before this existed."""
    allow("")
    assert plaintext.allowed_endpoint("http://127.0.0.1:8124/v1")
    assert plaintext.allowed_endpoint("https://example.invalid/v1") is False   # not http; Settings' own rule
    assert plaintext.allowed_endpoint("http://lan-host.invalid:8791/v1") is False
    assert plaintext.allowed_endpoint("http://192.168.2.99:8791/v1") is False


def test_an_exact_hostname_is_allowed_and_only_that_hostname(allow):
    allow("towpig")
    assert plaintext.allowed_endpoint("http://towpig:8791/v1")
    assert not plaintext.allowed_endpoint("http://TOWPIG:8791/v1") is False    # compared case-insensitively
    assert not plaintext.allowed_endpoint("http://other-host.invalid:8791/v1")


def test_a_cidr_entry_covers_literal_addresses(allow):
    allow("192.168.0.0/16")
    assert plaintext.allowed_endpoint("http://192.168.2.99:8791/v1")
    assert not plaintext.allowed_endpoint("http://192.168.2.100/v1") is False
    assert not plaintext.allowed_endpoint("http://8.8.8.8/v1")
    assert not plaintext.allowed_endpoint("http://10.0.0.1/v1")


def test_nothing_is_resolved(allow):
    """Saving a setting must not depend on DNS: an exact entry needs no lookup, and an address needs none either."""
    allow("towpig,192.168.0.0/16")

    def refuse(*args, **kwargs):
        raise AssertionError("saving an endpoint must not resolve anything")

    import socket
    original = socket.getaddrinfo
    socket.getaddrinfo = refuse
    try:
        assert plaintext.allowed_endpoint("http://towpig:8791/v1")
        assert plaintext.allowed_endpoint("http://192.168.2.99:8791/v1")
        # a hostname with no exact entry is refused without a lookup rather than resolved and denied
        assert not plaintext.allowed_endpoint("http://lan-host.invalid:8791/v1")
    finally:
        socket.getaddrinfo = original


def test_credentials_in_the_host_are_refused(allow):
    """The check reads .hostname while the connection uses the netloc, so `evil.invalid\\@allowed` parses as host
    "allowed" while the wire would use more. A provider URL with credentials in it is never legitimate."""
    allow("h")
    assert not plaintext.allowed_endpoint("http://u:p@h/v1")
    assert not plaintext.allowed_endpoint("http://evil.invalid\\@allowed/v1")


def test_a_refusal_names_the_host_and_never_the_url(allow):
    """This text reaches the call trace, and a hand-configured endpoint can carry a key in path or query."""
    allow("192.168.0.0/16")
    reason = plaintext.problem("http://user:hunter2@public.invalid:8791/v1?key=abc")
    assert reason is not None
    assert "hunter2" not in reason and "key=abc" not in reason and "public.invalid" in reason


@pytest.mark.parametrize("bad", ["192.168.0.0/33", "192.168.0/16", "not-a-network", ""])
def test_a_malformed_cidr_entry_allows_nothing(allow, bad):
    """Fail closed. A malformed entry matching nothing is a typo to live with; the same entry matching
    0.0.0.0/0 is a typo that turns one LAN range into plain http to every IPv4 host."""
    allow(bad)
    assert not plaintext.allowed_endpoint("http://8.8.8.8/v1")
    assert not plaintext.allowed_endpoint("http://192.168.2.99/v1")


def test_one_bad_entry_does_not_widen_the_rest(allow):
    """A typo beside a good entry must not let the good entry through as though it were the broad one."""
    allow("bogus/24,192.168.0.0/16")
    assert plaintext.allowed_endpoint("http://192.168.2.99/v1")      # the good entry still works
    assert not plaintext.allowed_endpoint("http://172.16.0.1/v1")    # the bad one allows nothing


def test_ipv6_is_matched_against_ipv6_only(allow):
    allow("fd00::/8")
    assert plaintext.allowed_endpoint("http://[fd00::1]/v1")
    allow("192.168.0.0/16")
    assert not plaintext.allowed_endpoint("http://[fd00::1]/v1")
