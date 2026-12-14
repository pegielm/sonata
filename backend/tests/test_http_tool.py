"""Tests for app.http_tool — scope-checked, evidence-recording HTTP requests. No real network."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import httpx
import pytest

from app.http_tool import http_request, verify_evidence
from app.scope import parse_scope

SCOPE = parse_scope("https://staging.acme.test", "*.api.acme.test")


def run(coro):
    return asyncio.run(coro)


class Recorder:
    """MockTransport handler that records every request it sees."""

    def __init__(self, responder):
        self.seen: list[httpx.Request] = []
        self.responder = responder

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.seen.append(request)
        return self.responder(request)

    @property
    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self)


def _ok(request: httpx.Request) -> httpx.Response:
    return httpx.Response(200, headers={"Content-Type": "text/html", "Set-Cookie": "session=abcdef123456",
                                        "Server": "nginx"},
                          content=b"<html>hello admin token=XYZ</html>")


def test_success_writes_three_files_and_verifies(tmp_path: Path) -> None:
    rec = Recorder(_ok)
    r = run(http_request(method="post", url="https://staging.acme.test/login?x=1",
                         headers={"Authorization": "Bearer supersecrettoken", "Cookie": "sid=qwertyuiop"},
                         body="user=a&pass=b", scope=SCOPE, evidence_dir=str(tmp_path),
                         transport=rec.transport))
    assert r.ok and r.status == 200 and r.method == "POST"
    assert r.evidence_id and r.evidence_id.startswith("ev-")
    files = sorted(p.name for p in tmp_path.iterdir())
    assert files == sorted([f"{r.evidence_id}.request.txt", f"{r.evidence_id}.response.txt",
                            f"{r.evidence_id}.json"])
    meta = json.loads((tmp_path / f"{r.evidence_id}.json").read_text())
    assert meta["status"] == 200 and meta["method"] == "POST" and meta["truncated"] is False
    assert meta["response_body_bytes"] == len(b"<html>hello admin token=XYZ</html>")
    assert len(meta["response_sha256"]) == 64
    req_txt = (tmp_path / f"{r.evidence_id}.request.txt").read_text(encoding="utf-8")
    assert req_txt.startswith("POST /login?x=1 HTTP/1.1")
    assert "user=a&pass=b" in req_txt
    assert verify_evidence(str(tmp_path), r.evidence_id)
    assert verify_evidence(str(tmp_path), r.evidence_id, needle="token=XYZ")
    assert not verify_evidence(str(tmp_path), r.evidence_id, needle="not-there")
    # the wire carried the real secrets
    assert rec.seen[0].headers["authorization"] == "Bearer supersecrettoken"


def test_sensitive_headers_redacted_on_disk_only(tmp_path: Path) -> None:
    rec = Recorder(_ok)
    r = run(http_request(method="GET", url="https://staging.acme.test/",
                         headers={"Authorization": "Bearer supersecrettoken", "X-Api-Key": "key-123456789",
                                  "Proxy-Authorization": "Basic zzzzzzzz", "Cookie": "sid=qwertyuiop"},
                         scope=SCOPE, evidence_dir=str(tmp_path), transport=rec.transport))
    req_txt = (tmp_path / f"{r.evidence_id}.request.txt").read_text(encoding="utf-8")
    resp_txt = (tmp_path / f"{r.evidence_id}.response.txt").read_text(encoding="utf-8")
    for secret in ("supersecrettoken", "key-123456789", "zzzzzzzz", "qwertyuiop", "abcdef123456"):
        assert secret not in req_txt and secret not in resp_txt
    assert "Bear…" in req_txt and "key-…" in req_txt
    assert "sess…" in resp_txt
    assert r.header("set-cookie") == "session=abcdef123456"  # in-memory result is intact


def test_truncation_marker_and_for_model(tmp_path: Path) -> None:
    big = b"A" * 5000 + b"MIDDLE" + b"Z" * 5000
    rec = Recorder(lambda req: httpx.Response(200, content=big, headers={"Content-Type": "text/plain"}))
    r = run(http_request(method="GET", url="https://staging.acme.test/big", scope=SCOPE,
                         evidence_dir=str(tmp_path), max_body_bytes=4000, transport=rec.transport))
    assert r.truncated and r.body_size == len(big) and len(r.body) == 4000
    resp_txt = (tmp_path / f"{r.evidence_id}.response.txt").read_text(encoding="utf-8")
    assert "[… truncated: 10006 bytes received, first 4000 stored]" in resp_txt
    assert verify_evidence(str(tmp_path), r.evidence_id)  # stored-part hash still checks out
    assert not verify_evidence(str(tmp_path), r.evidence_id, needle="truncated:")  # marker isn't evidence
    out = r.for_model(limit=1000)
    assert "bytes elided — full response saved at" in out and r.evidence_id in out
    assert len(out) < 1300 and out.splitlines()[0].startswith("GET https://staging.acme.test/big -> 200")


def test_for_model_small_body_verbatim(tmp_path: Path) -> None:
    r = run(http_request(method="GET", url="https://staging.acme.test/", scope=SCOPE,
                         evidence_dir=str(tmp_path), transport=Recorder(_ok).transport))
    out = r.for_model()
    assert "hello admin token=XYZ" in out and "elided" not in out
    assert "Server: nginx" in out or "server: nginx" in out


def test_out_of_scope_refused_nothing_sent(tmp_path: Path) -> None:
    rec = Recorder(_ok)
    r = run(http_request(method="GET", url="https://evil.example.com/", scope=SCOPE,
                         evidence_dir=str(tmp_path), transport=rec.transport))
    assert r.refused and not r.ok and "outside the engagement scope" in (r.reason or "")
    assert rec.seen == [] and list(tmp_path.iterdir()) == []
    assert r.for_model().startswith("REFUSED")


def test_wildcard_scope_allowed(tmp_path: Path) -> None:
    rec = Recorder(_ok)
    r = run(http_request(method="GET", url="https://v1.api.acme.test/x", scope=SCOPE,
                         evidence_dir=str(tmp_path), transport=rec.transport))
    assert r.ok and len(rec.seen) == 1


def test_redirect_to_out_of_scope_refused(tmp_path: Path) -> None:
    def responder(req: httpx.Request) -> httpx.Response:
        if req.url.host == "staging.acme.test" and req.url.path == "/start":
            return httpx.Response(302, headers={"Location": "/next"})
        if req.url.path == "/next":
            return httpx.Response(301, headers={"Location": "https://attacker.example.net/steal"})
        return httpx.Response(200, content=b"should never be reached")

    rec = Recorder(responder)
    r = run(http_request(method="GET", url="https://staging.acme.test/start", follow_redirects=True,
                         scope=SCOPE, evidence_dir=str(tmp_path), transport=rec.transport))
    assert r.refused and "attacker.example.net" in (r.reason or "")
    assert [str(q.url) for q in rec.seen] == ["https://staging.acme.test/start", "https://staging.acme.test/next"]
    assert r.status == 301 and r.redirects == ["https://staging.acme.test/next"]
    assert verify_evidence(str(tmp_path), r.evidence_id)


PORT_SCOPE = parse_scope("http://vault.example.local:8002", "10.0.0.5:8002 only")


@pytest.mark.parametrize("url", ["http://10.0.0.5:8001/", "http://vault.example.local:10000/",
                                 "http://10.0.0.5/", "https://vault.example.local/"])
def test_other_port_on_scoped_host_refused(tmp_path: Path, url: str) -> None:
    rec = Recorder(_ok)
    r = run(http_request(method="GET", url=url, scope=PORT_SCOPE, evidence_dir=str(tmp_path),
                         transport=rec.transport))
    assert r.refused and rec.seen == [] and "outside the engagement scope" in (r.reason or "")
    assert "8002" in (r.reason or "")  # says which port IS in scope


def test_redirect_to_other_port_on_same_host_refused(tmp_path: Path) -> None:
    def responder(req: httpx.Request) -> httpx.Response:
        if req.url.port == 8002:
            return httpx.Response(302, headers={"Location": "http://10.0.0.5:8001/admin"})
        return httpx.Response(200, content=b"should never be reached")

    rec = Recorder(responder)
    r = run(http_request(method="GET", url="http://10.0.0.5:8002/", follow_redirects=True,
                         scope=PORT_SCOPE, evidence_dir=str(tmp_path), transport=rec.transport))
    assert r.ok is False and r.refused and "10.0.0.5:8001" in (r.reason or "")
    assert [str(q.url) for q in rec.seen] == ["http://10.0.0.5:8002/"] and r.status == 302


def test_redirect_in_scope_followed_and_post_becomes_get(tmp_path: Path) -> None:
    def responder(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/login":
            return httpx.Response(303, headers={"Location": "https://v2.api.acme.test/home"})
        return httpx.Response(200, content=req.method.encode())

    rec = Recorder(responder)
    r = run(http_request(method="POST", url="https://staging.acme.test/login", body=b"a=1",
                         headers={"Authorization": "Bearer t0ken-value"}, follow_redirects=True,
                         scope=SCOPE, evidence_dir=str(tmp_path), transport=rec.transport))
    assert r.ok and r.status == 200 and r.body == b"GET"
    assert r.final_url == "https://v2.api.acme.test/home"
    assert "authorization" not in rec.seen[1].headers  # cross-host hop drops credentials


def test_redirect_not_followed_by_default(tmp_path: Path) -> None:
    rec = Recorder(lambda req: httpx.Response(302, headers={"Location": "https://evil.example.com/"}))
    r = run(http_request(method="GET", url="https://staging.acme.test/", scope=SCOPE,
                         evidence_dir=str(tmp_path), transport=rec.transport))
    assert r.ok and r.status == 302 and len(rec.seen) == 1 and not r.refused


@pytest.mark.parametrize("url", ["ftp://staging.acme.test/x", "file:///etc/passwd", "gopher://staging.acme.test/",
                                 "staging.acme.test/no-scheme", "http:///nohost"])
def test_bad_scheme_or_url_refused(tmp_path: Path, url: str) -> None:
    rec = Recorder(_ok)
    r = run(http_request(method="GET", url=url, scope=None, evidence_dir=str(tmp_path), transport=rec.transport))
    assert r.refused and rec.seen == []


@pytest.mark.parametrize("method", ["CONNECT", "FOO", "", "GET /x"])
def test_bad_method_refused(tmp_path: Path, method: str) -> None:
    rec = Recorder(_ok)
    r = run(http_request(method=method, url="https://staging.acme.test/", scope=SCOPE,
                         evidence_dir=str(tmp_path), transport=rec.transport))
    assert r.refused and "not allowed" in (r.reason or "") and rec.seen == []


def test_undefined_scope_does_not_block(tmp_path: Path) -> None:
    rec = Recorder(_ok)
    r = run(http_request(method="GET", url="https://anything.test/", scope=parse_scope(None, None),
                         evidence_dir=str(tmp_path), transport=rec.transport))
    assert r.ok and len(rec.seen) == 1


def test_timeout_returns_error_result(tmp_path: Path) -> None:
    def boom(req: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("read timed out", request=req)

    r = run(http_request(method="GET", url="https://staging.acme.test/slow", timeout=0.5, scope=SCOPE,
                         evidence_dir=str(tmp_path), transport=httpx.MockTransport(boom)))
    assert not r.ok and r.status is None and "timeout" in (r.error or "")
    assert r.for_model().startswith("ERROR")
    assert r.evidence_id and not verify_evidence(str(tmp_path), r.evidence_id)  # no response captured


def test_connect_error_returns_error_result(tmp_path: Path) -> None:
    def boom(req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=req)

    r = run(http_request(method="GET", url="https://staging.acme.test/", scope=SCOPE,
                         evidence_dir=str(tmp_path), transport=httpx.MockTransport(boom)))
    assert not r.ok and "ConnectError" in (r.error or "")


def test_verify_evidence_detects_tampering_and_bad_ids(tmp_path: Path) -> None:
    r = run(http_request(method="GET", url="https://staging.acme.test/", scope=SCOPE,
                         evidence_dir=str(tmp_path), transport=Recorder(_ok).transport))
    assert verify_evidence(str(tmp_path), r.evidence_id)
    resp = tmp_path / f"{r.evidence_id}.response.txt"
    resp.write_bytes(resp.read_bytes().replace(b"hello", b"HELLO"))
    assert not verify_evidence(str(tmp_path), r.evidence_id)
    assert not verify_evidence(str(tmp_path), "ev-20260101T000000000000Z-deadbeef")  # missing
    assert not verify_evidence(str(tmp_path), "../../etc/passwd")
    assert not verify_evidence(str(tmp_path), "")


def test_verify_evidence_missing_request_file(tmp_path: Path) -> None:
    r = run(http_request(method="GET", url="https://staging.acme.test/", scope=SCOPE,
                         evidence_dir=str(tmp_path), transport=Recorder(_ok).transport))
    (tmp_path / f"{r.evidence_id}.request.txt").unlink()
    assert not verify_evidence(str(tmp_path), r.evidence_id)


def test_evidence_ids_unique_for_identical_requests(tmp_path: Path) -> None:
    ids = set()
    for _ in range(3):
        r = run(http_request(method="GET", url="https://staging.acme.test/", scope=SCOPE,
                             evidence_dir=str(tmp_path), transport=Recorder(_ok).transport))
        ids.add(r.evidence_id)
    assert len(ids) == 3
