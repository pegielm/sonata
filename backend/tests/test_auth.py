"""API auth middleware (auth.py): loopback guard (Host / Origin), token mode (bearer, cookie bootstrap, WS),
the agent-tool bridge exemption, and the always-open health check."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from app import auth

TOKEN = "test-token-0123456789abcdef"


@pytest.fixture(autouse=True)
def _restore_auth(monkeypatch):
    monkeypatch.delenv("SONATA_TOKEN", raising=False)
    monkeypatch.delenv("SONATA_HOST", raising=False)
    monkeypatch.delenv("SONATA_ALLOWED_HOSTS", raising=False)
    monkeypatch.delenv("SONATA_DEV_ORIGINS", raising=False)
    yield
    monkeypatch.delenv("SONATA_TOKEN", raising=False)
    auth.configure("127.0.0.1")  # back to the suite default (loopback bind, generated token)


def _raw(app, **kw) -> TestClient:
    c = TestClient(app, **kw)
    c.sonata_noauth = True  # conftest: do NOT inject the bearer token — these tests check the bare paths
    return c


@pytest.fixture(scope="module")
def client():
    from app.main import app

    with _raw(app) as c:
        yield c


def _loopback():
    auth.configure("127.0.0.1", 8000)
    return auth._S.token


def _bearer(tok=None):
    return {"authorization": f"Bearer {tok or auth._S.token}"}


def _token_mode(monkeypatch, host="127.0.0.1"):
    monkeypatch.setenv("SONATA_TOKEN", TOKEN)
    auth.configure(host, 8000)


# ---- mode selection ----
def test_token_is_always_on(monkeypatch, capsys):
    for host in ("127.0.0.1", "localhost", "::1"):
        auth.configure(host, 8000)
        assert auth.enabled() and auth._S.generated and len(auth._S.token) >= 32
    first = auth._S.token
    out = capsys.readouterr().out
    assert "/?token=" + first in out
    auth.configure("0.0.0.0", 8000)
    assert auth.enabled() and auth._S.token != first
    monkeypatch.setenv("SONATA_TOKEN", TOKEN)
    auth.configure("127.0.0.1")
    assert auth.enabled() and auth._S.token == TOKEN and not auth._S.generated
    assert TOKEN not in capsys.readouterr().out  # a user-chosen token is never echoed
    import os

    assert "SONATA_TOKEN" not in os.environ  # read once, then removed: no child process inherits it


def test_lazy_config_reads_sonata_host(monkeypatch):
    monkeypatch.setenv("SONATA_HOST", "0.0.0.0")
    auth._S.configured = False
    auth.startup()
    assert auth.enabled() and auth._S.host == "0.0.0.0"


# ---- loopback bind ----
def test_loopback_requires_token(client):
    tok = _loopback()
    # the C1 case: a local process (agent shell + curl) with no Origin and no credential
    assert client.get("/api/pentests").status_code == 401
    assert client.post("/api/stop-all").status_code == 401
    assert client.put("/api/settings", json={"terminal_cmd": "x"}).status_code == 401
    assert client.get("/api/pentests", headers=_bearer(tok)).status_code == 200
    for host in ("127.0.0.1:8000", "localhost:5173", "[::1]:8000"):
        assert client.get("/api/pentests", headers={**_bearer(tok), "host": host}).status_code == 200


def test_loopback_bad_host_rejected(client, monkeypatch):
    tok = _loopback()
    for bad in ("evil.example.com", "evil.example.com:8000", "192.168.1.5:8000", "127.0.0.1.evil.com"):
        r = client.get("/api/pentests", headers={**_bearer(tok), "host": bad})
        assert r.status_code == 421, bad
    monkeypatch.setenv("SONATA_ALLOWED_HOSTS", "mybox")
    assert client.get("/api/pentests", headers={**_bearer(tok), "host": "mybox:8000"}).status_code == 200


def test_testserver_host_only_under_tests(client, monkeypatch):
    tok = _loopback()
    assert client.get("/api/pentests", headers=_bearer(tok)).status_code == 200  # Host: testserver
    monkeypatch.setenv("SONATA_TESTING", "0")
    assert client.get("/api/pentests", headers=_bearer(tok)).status_code == 421


def test_loopback_remote_client_refused():
    from app.main import app

    tok = _loopback()
    with _raw(app, client=("192.168.1.50", 50000)) as c:
        assert c.get("/api/pentests", headers=_bearer(tok)).status_code == 403
    with _raw(app, client=("127.0.0.1", 50000)) as c:
        assert c.get("/api/pentests", headers=_bearer(tok)).status_code == 200


def test_cookie_csrf_rules(client):
    """Cookie (browser) state changes: trusted origin only, and X-Sonata or a JSON content type required."""
    tok = _loopback()
    ck = {"cookie": f"{auth.COOKIE}={auth._session_value(tok)}"}
    assert client.get("/api/pentests", headers=ck).status_code == 200
    # body-less POSTs (stop-all, exit, …) are CORS-simple from a page: refused without the custom header
    assert client.post("/api/stop-all", headers=ck).status_code == 403
    assert client.post("/api/pause-all", headers={**ck, "content-type": "text/plain"}).status_code == 403
    assert client.post("/api/stop-all", headers={**ck, "x-sonata": "1"}).status_code == 200
    assert client.put("/api/settings", json={}, headers=ck).status_code == 200  # JSON content type
    # origins: the UI's own origin and the configured Vite dev origin — not any other loopback port
    for o in ("http://testserver", "http://localhost:5173", "http://127.0.0.1:5173"):
        assert client.put("/api/settings", json={}, headers={**ck, "origin": o}).status_code == 200, o
    for o in ("http://127.0.0.1:9999", "http://[::1]:8000", "https://evil.example", "null"):
        assert client.put("/api/settings", json={}, headers={**ck, "origin": o}).status_code == 403, o
    # a cross-origin GET is harmless (the browser won't let the page read it — CORS)
    assert client.get("/api/pentests", headers={**ck, "origin": "https://evil.example"}).status_code == 200


def test_dev_origins_configurable(client, monkeypatch):
    tok = _loopback()
    ck = {"cookie": f"{auth.COOKIE}={auth._session_value(tok)}", "x-sonata": "1"}
    monkeypatch.setenv("SONATA_DEV_ORIGINS", "http://localhost:4174")
    assert client.post("/api/stop-all", headers={**ck, "origin": "http://localhost:4174"}).status_code == 200
    assert client.post("/api/stop-all", headers={**ck, "origin": "http://localhost:5173"}).status_code == 403


def test_loopback_ws(client):
    tok = _loopback()
    ck = {"cookie": f"{auth.COOKIE}={auth._session_value(tok)}"}
    with pytest.raises(WebSocketDisconnect):  # no credential
        with client.websocket_connect("/ws"):
            pass
    with client.websocket_connect("/ws", headers={**ck, "origin": "http://localhost:5173"}):
        pass
    with client.websocket_connect("/ws", headers=_bearer(tok)):
        pass
    for bad in ({**ck, "origin": "https://evil.example"}, {**ck, "origin": "http://127.0.0.1:9999"},
                {**_bearer(tok), "host": "evil.example"}):
        with pytest.raises(WebSocketDisconnect):
            with client.websocket_connect("/ws", headers=bad):
                pass


def test_one_time_bootstrap_code():
    from app.main import app

    _loopback()
    url = auth.bootstrap_url("http://127.0.0.1:8000")
    assert url.startswith("http://127.0.0.1:8000/auth?code=") and auth._S.token not in url
    code = url.split("code=", 1)[1]
    with _raw(app) as c:
        r = c.get(f"/auth?code={code}", follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"] == "/"
        sc = r.headers["set-cookie"]
        assert "HttpOnly" in sc and "SameSite=Strict" in sc and auth._S.token not in sc
        assert c.get("/api/pentests").status_code == 200
        # signed in already: /auth just goes home
        assert c.get("/auth", follow_redirects=False).status_code == 303
    with _raw(app) as c:  # single use
        r = c.get(f"/auth?code={code}", follow_redirects=False)
        assert r.status_code == 401 and "set-cookie" not in r.headers
        assert c.get("/auth").status_code == 401 and 'action="/auth"' in c.get("/auth").text
    auth._S.codes["stale"] = -1e9  # expired
    with _raw(app) as c:
        assert c.get("/auth?code=stale", follow_redirects=False).status_code == 401


def test_api_docs_off_by_default(client):
    tok = _loopback()
    assert client.get("/docs", headers=_bearer(tok)).status_code in (404, 200)
    r = client.get("/docs", headers=_bearer(tok))
    assert "swagger" not in r.text.lower()  # no CDN-loaded Swagger UI unless SONATA_API_DOCS=1
    assert "redoc" not in client.get("/redoc", headers=_bearer(tok)).text.lower()


# ---- token mode ----
def test_enabled_401_without_token(client, monkeypatch):
    _token_mode(monkeypatch)
    r = client.get("/api/pentests")
    assert r.status_code == 401 and r.headers["content-type"].startswith("application/json")
    assert client.get("/api/pentests", headers={"authorization": "Bearer wrong"}).status_code == 401
    assert client.post("/api/stop-all").status_code == 401


def test_enabled_ok_with_bearer(client, monkeypatch):
    _token_mode(monkeypatch)
    assert client.get("/api/pentests", headers={"authorization": f"Bearer {TOKEN}"}).status_code == 200
    # bearer is not a browser-ambient credential → no Origin requirement
    r = client.put("/api/settings", json={}, headers={"authorization": f"Bearer {TOKEN}",
                                                      "origin": "https://elsewhere.example"})
    assert r.status_code == 200


def test_enabled_health_open(client, monkeypatch):
    _token_mode(monkeypatch)
    assert client.get("/api/health").status_code == 200


def test_enabled_browser_navigation_gets_login_page(client, monkeypatch):
    _token_mode(monkeypatch)
    r = client.get("/", headers={"accept": "text/html"})
    assert r.status_code == 401 and "text/html" in r.headers["content-type"]
    assert 'action="/auth"' in r.text and TOKEN not in r.text


def test_cookie_bootstrap_flow(monkeypatch):
    from app.main import app

    _token_mode(monkeypatch)
    for path in ("/", "/auth"):
        with _raw(app) as c:
            r = c.get(f"{path}?token={TOKEN}", follow_redirects=False)
            assert r.status_code == 303 and r.headers["location"] == "/"
            sc = r.headers["set-cookie"]
            assert sc.startswith(f"{auth.COOKIE}=") and "HttpOnly" in sc and "SameSite=Strict" in sc
            assert TOKEN not in sc  # the cookie holds an HMAC of the token, not the token
            assert c.get("/api/pentests").status_code == 200  # cookie jar now authenticates
            # cookie + same-origin / no-origin state change OK; cookie + foreign origin refused
            assert c.put("/api/settings", json={}).status_code == 200
            assert c.put("/api/settings", json={}, headers={"origin": "http://testserver"}).status_code == 200
            assert c.put("/api/settings", json={}, headers={"origin": "https://evil.example"}).status_code == 403
    with _raw(app) as c:
        r = c.get("/?token=nope", follow_redirects=False)
        assert r.status_code == 401 and "set-cookie" not in r.headers
        r = c.post("/auth", data={"token": TOKEN}, follow_redirects=False)
        assert r.status_code == 303 and auth.COOKIE in r.headers["set-cookie"]
        assert c.get("/api/pentests").status_code == 200
    with _raw(app) as c:
        r = c.post("/auth", data={"token": "bad"}, follow_redirects=False)
        assert r.status_code == 401 and "set-cookie" not in r.headers
        assert c.get("/api/pentests").status_code == 401
    with _raw(app) as c:  # query token is only a bootstrap on / and /auth, never an API credential
        assert c.get(f"/api/pentests?token={TOKEN}").status_code == 401


def test_enabled_ws_requires_credentials(client, monkeypatch):
    _token_mode(monkeypatch)
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect("/ws"):
            pass
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect("/ws", headers={"authorization": "Bearer wrong"}):
            pass
    with client.websocket_connect("/ws", headers={"authorization": f"Bearer {TOKEN}"}):
        pass
    cookie = f"{auth.COOKIE}={auth._session_value(TOKEN)}"
    with client.websocket_connect("/ws", headers={"cookie": cookie}):
        pass
    with pytest.raises(WebSocketDisconnect):  # cookie from a foreign page (cross-site WS hijack)
        with client.websocket_connect("/ws", headers={"cookie": cookie, "origin": "https://evil.example"}):
            pass


def test_bridge_endpoint_exempt_but_keeps_own_check(client, monkeypatch):
    _token_mode(monkeypatch)
    r = client.post("/api/session/nope/agent-tool", json={"tool": "x"})
    assert r.status_code == 401 and "bridge token" in r.json()["detail"]  # bridge_auth said no, not auth.py
    r = client.post("/api/session/nope/agent-tool", json={"tool": "x"}, headers={"x-bridge-token": "bad"})
    assert r.status_code == 401 and "bridge token" in r.json()["detail"]
    # only the exact bridge route is exempt
    assert client.get("/api/session/nope/agent-tool").status_code == 401
    assert "authentication required" in client.post("/api/session/a/b/agent-tool", json={}).json()["detail"]


def test_loopback_bridge_from_sandbox_container_only(monkeypatch):
    """Loopback mode: Host host.docker.internal (from a docker-bridge client IP) reaches ONLY the bridge route,
    and only while some pentest has the Docker sandbox on; bridge_auth's per-session token still decides."""
    from app import sandbox
    from app.main import app

    _loopback()
    h = {"host": "host.docker.internal:8000"}
    monkeypatch.setattr(sandbox, "any_active", lambda: False)
    with _raw(app, client=("172.17.0.2", 40000)) as c:
        assert c.post("/api/session/nope/agent-tool", json={"tool": "x"}, headers=h).status_code == 403
    monkeypatch.setattr(sandbox, "any_active", lambda: True)
    with _raw(app, client=("172.17.0.2", 40000)) as c:
        r = c.post("/api/session/nope/agent-tool", json={"tool": "x"}, headers=h)
        assert r.status_code == 401 and "bridge token" in r.json()["detail"]  # reached bridge_auth
        assert c.get("/api/pentests", headers=h).status_code == 403  # any other route: still refused
        assert c.post("/api/session/a/b/agent-tool", json={}, headers=h).status_code == 403
        r = c.post("/api/session/nope/agent-tool", json={}, headers={"host": "evil.example:8000"})
        assert r.status_code == 403  # only that exact host name
    with _raw(app, client=("127.0.0.1", 40000)) as c:  # Docker Desktop: arrives from loopback
        assert c.get("/api/pentests", headers=h).status_code == 421
        r = c.post("/api/session/nope/agent-tool", json={"tool": "x"}, headers=h)
        assert r.status_code == 401 and "bridge token" in r.json()["detail"]
    with _raw(app, client=("8.8.8.8", 40000)) as c:  # a public client is never let through
        assert c.post("/api/session/nope/agent-tool", json={"tool": "x"}, headers=h).status_code == 403


def test_non_loopback_bind_generated_token(client, monkeypatch):
    auth.configure("0.0.0.0", 8000)
    tok = auth._S.token
    assert client.get("/api/pentests").status_code == 401
    assert client.get("/api/pentests", headers={"authorization": f"Bearer {tok}"}).status_code == 200
    # token mode serves any Host (LAN name / IP) — the token is the guard there
    assert client.get("/api/pentests", headers={"authorization": f"Bearer {tok}",
                                                "host": "192.168.1.10:8000"}).status_code == 200
