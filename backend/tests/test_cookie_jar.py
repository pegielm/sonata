"""P1: `http_request(session="<name>")` keeps a login session in a named cookie jar — values stored from in-scope
responses only, sent back on later requests naming the jar, never shown to the model, never written to evidence."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import httpx
import pytest

from app import agent_http, cookie_jar
from app.http_tool import http_request
from app.scope import parse_scope

SCOPE = parse_scope("https://app.acme.test", "*.acme.test")
SECRET = "s3cr3t-session-value-9f8e7d"


def run(coro):
    return asyncio.run(coro)


class Site:
    """A tiny login flow: POST /login sets sid (+ a cookie for another domain), GET /me needs it."""

    def __init__(self):
        self.seen: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.seen.append(request)
        path = request.url.path
        if path == "/login":
            return httpx.Response(302, headers=[("Location", "/me"),
                                                ("Set-Cookie", f"sid={SECRET}; Path=/; HttpOnly"),
                                                ("Set-Cookie", "evil=1; Domain=evil.example"),
                                                ("Set-Cookie", "wide=1; Domain=test")])
        if path == "/me":
            ok = f"sid={SECRET}" in request.headers.get("cookie", "")
            return httpx.Response(200 if ok else 401, content=b"hello alice" if ok else b"login required")
        if path == "/logout":
            return httpx.Response(200, headers=[("Set-Cookie", "sid=; Max-Age=0; Path=/")])
        return httpx.Response(404)

    @property
    def transport(self):
        return httpx.MockTransport(self)


@pytest.fixture(autouse=True)
def _clean_jars():
    cookie_jar._JARS.clear()
    yield
    cookie_jar._JARS.clear()


def test_jar_stores_and_sends_and_hides_values(tmp_path: Path):
    site = Site()
    jar = cookie_jar.jar_for("alice", session_id="s1", pentest_id="p1")
    r1 = run(http_request(method="POST", url="https://app.acme.test/login", body="u=alice", scope=SCOPE,
                          evidence_dir=str(tmp_path), transport=site.transport, cookie_jar=jar))
    assert r1.status == 302 and r1.jar_stored == ["sid"]  # evil.example / bare "test" domains refused
    out1 = r1.for_model()
    assert SECRET not in out1 and "stored sid" in out1 and "session=\"alice\"" in out1
    r2 = run(http_request(method="GET", url="https://app.acme.test/me", scope=SCOPE, evidence_dir=str(tmp_path),
                          transport=site.transport, cookie_jar=jar))
    assert r2.status == 200 and r2.jar_sent == ["sid"]
    assert SECRET not in r2.for_model()
    # evidence keeps cookies redacted (request Cookie + response Set-Cookie), meta names the jar only
    blob = "".join(p.read_text(encoding="utf-8", errors="replace") for p in tmp_path.iterdir())
    assert SECRET not in blob
    meta = json.loads((tmp_path / f"{r2.evidence_id}.json").read_text())
    assert meta["cookie_jar"] == "alice" and meta["cookies_sent"] == ["sid"]
    # without the jar the same request is anonymous
    r3 = run(http_request(method="GET", url="https://app.acme.test/me", scope=SCOPE, evidence_dir=str(tmp_path),
                          transport=site.transport))
    assert r3.status == 401


def test_redirect_hops_use_and_fill_the_jar(tmp_path: Path):
    site = Site()
    jar = cookie_jar.jar_for("alice", session_id="s1", pentest_id="p1")
    r = run(http_request(method="POST", url="https://app.acme.test/login", body="u=alice", scope=SCOPE,
                         follow_redirects=True, evidence_dir=str(tmp_path), transport=site.transport, cookie_jar=jar))
    assert r.status == 200 and "sid" in r.jar_stored and "sid" in r.jar_sent


def test_logout_clears_the_cookie(tmp_path: Path):
    site = Site()
    jar = cookie_jar.jar_for("alice", session_id="s1", pentest_id="p1")
    run(http_request(method="POST", url="https://app.acme.test/login", scope=SCOPE, evidence_dir=str(tmp_path),
                     transport=site.transport, cookie_jar=jar))
    assert jar.names() == ["sid"]
    run(http_request(method="GET", url="https://app.acme.test/logout", scope=SCOPE, evidence_dir=str(tmp_path),
                     transport=site.transport, cookie_jar=jar))
    assert jar.names() == []


def test_out_of_scope_responses_are_never_stored(tmp_path: Path):
    jar = cookie_jar.CookieJar("x")
    narrow = parse_scope("https://app.acme.test", "app.acme.test")
    r = run(http_request(method="GET", url="https://other.example/", scope=narrow, evidence_dir=str(tmp_path),
                         transport=Site().transport, cookie_jar=jar))
    assert r.refused and len(jar) == 0


def test_domain_and_path_matching():
    jar = cookie_jar.CookieJar("j")
    jar.store("https://a.acme.test/app/login", [("Set-Cookie", "host=1"), ("Set-Cookie", "dom=2; Domain=acme.test"),
                                                ("Set-Cookie", "sec=3; Secure; Path=/"),
                                                ("Set-Cookie", "adm=4; Path=/admin")])
    names = lambda u: sorted(c.name for c in jar.cookies_for(u))  # noqa: E731
    # (no Path attribute → the default path of /app/login is /app)
    assert names("https://a.acme.test/app/x") == ["dom", "host", "sec"]
    assert names("https://b.acme.test/app/x") == ["dom"]  # host-only cookies stay on a.acme.test
    assert names("http://a.acme.test/app/x") == ["dom", "host"]  # Secure only over https
    assert names("https://a.acme.test/admin/users") == ["adm", "sec"]
    assert names("https://a.acme.test/application") == ["sec"]  # /app does not path-match /application
    assert names("https://evilacme.test/app/") == []
    assert jar.header_for("https://a.acme.test/app/x", existing="dom=override") == "dom=override; host=1; sec=3"


def test_jars_are_private_per_session_unless_shared():
    a = cookie_jar.jar_for("alice", session_id="s1", pentest_id="p1")
    b = cookie_jar.jar_for("alice", session_id="s2", pentest_id="p1")
    assert a is not b
    s1 = cookie_jar.jar_for("team", session_id="s1", pentest_id="p1", shared=True)
    s2 = cookie_jar.jar_for("team", session_id="s2", pentest_id="p1", shared=True)
    assert s1 is s2
    assert cookie_jar.jar_for("bad name!", session_id="s1", pentest_id="p1") is None
    assert cookie_jar.existing("team", pentest_id="p1") is s1
    assert cookie_jar.existing("nope", pentest_id="p1") is None
    cookie_jar.purge_pentest("p1")
    assert cookie_jar.existing("team", pentest_id="p1") is None


def test_agent_tool_session_param(tmp_path: Path):
    site = Site()

    async def approve(_reason, _inp):
        return {"allow": True}

    out1 = run(agent_http.run({"method": "POST", "url": "https://app.acme.test/login", "session": "alice"},
                              session_id="sx", pentest_id=None, cwd=str(tmp_path), approve=approve,
                              transport=site.transport))
    assert SECRET not in out1 and "stored sid" in out1
    out2 = run(agent_http.run({"url": "https://app.acme.test/me", "session": "alice"}, session_id="sx",
                              pentest_id=None, cwd=str(tmp_path), approve=approve, transport=site.transport))
    assert "-> 200" in out2 and "hello alice" in out2 and SECRET not in out2
    assert "session" in agent_http.PARAMS and "share_session" in agent_http.PARAMS
    bad = run(agent_http.run({"url": "https://app.acme.test/me", "session": "x y"}, session_id="sx",
                             pentest_id=None, cwd=str(tmp_path), approve=approve, transport=site.transport))
    assert bad.startswith("ERROR")
