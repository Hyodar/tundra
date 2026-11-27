"""Hardening checks for bootstrap DER parsing and response size bounds."""

from __future__ import annotations

from typing import Any

import pytest

from tundravm import bootstrap
from tundravm.errors import AttestationError


@pytest.mark.parametrize(
    "bad",
    [
        b"",
        b"\x31\x00",  # wrong outer tag (SET instead of SEQUENCE)
        b"\x30\x80\x00\x00",  # BER indefinite length
        b"\x30\x05\x30\x01",  # length extends past input
        b"\x30\x85\x00\x00",  # length-of-length extends past input
    ],
    ids=["empty", "wrong-tag", "indefinite-len", "truncated", "bad-len-bytes"],
)
def test_certificate_key_refuses_malformed_der(bad: bytes) -> None:
    with pytest.raises(AttestationError, match="not DER"):
        bootstrap.certificate_key(bad)


def test_tls_channel_refuses_oversized_reply(monkeypatch: pytest.MonkeyPatch) -> None:
    class _FakeReply:
        status = 200

        def read(self, amt: int | None = None) -> bytes:
            assert amt == bootstrap.MAX_REPLY + 1
            return b"x" * (bootstrap.MAX_REPLY + 1)

    class _FakeConn:
        sock = object()
        closed = False

        def request(self, *_args: Any, **_kwargs: Any) -> None:
            pass

        def getresponse(self) -> _FakeReply:
            return _FakeReply()

        def close(self) -> None:
            self.closed = True

    channel = bootstrap.TlsChannel("127.0.0.1", 8745)
    conn = _FakeConn()
    channel.connection = conn  # type: ignore[assignment]
    monkeypatch.setattr(channel, "_socket", lambda: conn.sock)
    with pytest.raises(AttestationError, match="answered more than"):
        channel.request("GET", "/evidence")
    assert conn.closed
