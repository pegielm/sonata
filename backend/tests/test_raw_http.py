"""Raw-socket HTTP(S) tool: verbatim bytes, desync detection, scope gate, evidence integrity."""
from __future__ import annotations

import asyncio

import pytest

from app.http_tool import verify_evidence
from app.raw_http_tool import raw_request
from app.scope import parse_scope


async def _server(handler):
    srv = await asyncio.start_server(handler, "127.0.0.1", 0)
    return srv, srv.sockets[0].getsockname()[1]


def test_raw_sends_verbatim_and_detects_double_response(tmp_path):
    async def go():
        sent = {}

        async def handle(reader, writer):
            sent["bytes"] = await reader.read(65536)
            # two HTTP responses on ONE connection — the request-smuggling tell-tale
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nFIRST"
                         b"HTTP/1.1 403 Forbidden\r\nContent-Length: 6\r\n\r\nSECOND")
            await writer.drain()
            writer.close()

        srv, port = await _server(handle)
        async with srv:
            sc = parse_scope(f"127.0.0.1:{port}", "")
            # a payload http_request could never send: duplicate Content-Length + Transfer-Encoding
            payload = ("POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 6\r\n"
                       "Transfer-Encoding: chunked\r\n\r\n0\r\n\r\nG")
            res = await raw_request(host="127.0.0.1", port=port, tls=False, raw=payload,
                                    scope=sc, evidence_dir=str(tmp_path), read_timeout=2)
            return res, sent["bytes"]

    res, got = asyncio.run(go())
    assert res.ok and res.first_status == 200
    assert res.response_count == 2            # desync tell-tale surfaced
    assert got == ("POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 6\r\n"
                   "Transfer-Encoding: chunked\r\n\r\n0\r\n\r\nG").encode()  # byte-for-byte, nothing normalised
    assert res.evidence_id and verify_evidence(str(tmp_path), res.evidence_id)
    assert verify_evidence(str(tmp_path), res.evidence_id, "SECOND")  # needle search over raw response


def test_raw_scope_refusal_sends_nothing(tmp_path):
    sc = parse_scope("127.0.0.1:1", "")  # a tiny, unrelated scope
    res = asyncio.run(raw_request(host="10.11.12.13", port=80, tls=False,
                                  raw="GET / HTTP/1.1\r\n\r\n", scope=sc, evidence_dir=str(tmp_path)))
    assert res.refused and not res.ok and "outside the engagement scope" in (res.reason or "")
    assert res.evidence_id is None  # nothing sent, nothing recorded


def test_raw_empty_payload_refused(tmp_path):
    res = asyncio.run(raw_request(host="127.0.0.1", port=80, tls=False, raw="",
                                  scope=None, evidence_dir=str(tmp_path)))
    assert res.refused and "empty raw payload" in (res.reason or "")


def test_raw_connection_error_is_a_result_not_a_raise(tmp_path):
    # port 1 on loopback refuses — a transport error must come back as a result, never raise
    res = asyncio.run(raw_request(host="127.0.0.1", port=1, tls=False, raw="GET / HTTP/1.1\r\n\r\n",
                                  scope=None, evidence_dir=str(tmp_path), connect_timeout=3))
    assert not res.ok and res.error and res.response_size == 0


@pytest.mark.parametrize("tls_in,port_in,exp_tls,exp_port", [
    (None, 443, True, 443), (None, 80, False, 80), (True, None, True, 443),
    (False, None, False, 80), (None, None, False, 80),
])
def test_raw_port_tls_defaulting(tmp_path, tls_in, port_in, exp_tls, exp_port):
    # a refused (out-of-scope) call still resolves tls/port on the result before refusing
    sc = parse_scope("198.51.100.1:9", "")
    res = asyncio.run(raw_request(host="203.0.113.1", port=port_in, tls=tls_in,
                                  raw="GET / HTTP/1.1\r\n\r\n", scope=sc, evidence_dir=str(tmp_path)))
    assert res.tls is exp_tls and res.port == exp_port


def test_decode_escapes_turns_literal_crlf_into_bytes():
    # A model may double-escape the CRLFs, so `\r\n` arrived as literal backslash sequences and the
    # server read 0 bytes. The tool must decode them to real CRLF when there are no real line breaks.
    from app.agent_raw_http import _decode_escapes
    assert _decode_escapes("GET / HTTP/1.1\r\nHost: t\r\n\r\n") == "GET / HTTP/1.1\r\nHost: t\r\n\r\n"
    assert _decode_escapes("A\tB\x41") == "A\tBA"                        # \t and \xNN
    real = "GET / HTTP/1.1\r\nHost: t\r\n\r\n"
    assert _decode_escapes(real) == real                                  # real CRLFs → untouched (raw fidelity)
    assert _decode_escapes("PING") == "PING"                              # nothing to decode


def test_http_request_defaults_tls_verification_off(tmp_path):
    # Self-signed pentest targets must not fail cert verification by default.
    import asyncio as _a
    from unittest.mock import patch
    from app import agent_http
    captured = {}

    async def fake_http_request(**kw):
        captured.update(kw)
        class _R:  # minimal stand-in
            def for_model(self): return "ok"
        return _R()

    with patch.object(agent_http.http_tool, "http_request", fake_http_request):
        _a.run(agent_http.run({"url": "https://127.0.0.1:1/"}, session_id="s", pentest_id=None,
                              cwd=str(tmp_path), approve=None))
    assert captured.get("verify_tls") is False
