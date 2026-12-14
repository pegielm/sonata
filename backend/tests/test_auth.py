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
    yield
    monkeypatch.delenv("SONATA_TOKEN", raising=False)
    auth.configure("127.0.0.1")  # back to the suite default (loopback, auth off)


@pytest.fixture(scope="module")
def client():
    from app.main import app

    with TestClient(app) as c:
        yield c


def _loopback():
    auth.configure("127.0.0.1", 8000)


def _token_mode(monkeypatch, host="127.0.0.1"):
    monkeypatch.setenv("SONATA_TOKEN", TOKEN)
    auth.configure(host, 8000)


# ---- mode selection ----
def test_mode_selection(monkeypatch, capsys):
    auth.configure("127.0.0.1")
    assert not auth.enabled()
    auth.configure("localhost")
    assert not auth.enabled()
    auth.configure("::1")
    assert not auth.enabled()
    auth.configure("0.0.0.0", 8000)
    assert auth.enabled() and auth._S.generated and len(auth._S.token) >= 32
    out = capsys.readouterr().out
    assert "/?token=" + auth._S.token in out and out.count("[sonata] API auth ON") == 1
    first = auth._S.token
    auth.configure("192.168.1.10", 8000)
    assert auth.enabled() and auth._S.token != first
    monkeypatch.setenv("SONATA_TOKEN", TOKEN)
    auth.configure("127.0.0.1")
    assert auth.enabled() and auth._S.token == TOKEN and not auth._S.generated
    assert TOKEN not in capsys.readouterr().out  # a user-chosen token is never echoed


def test_lazy_config_reads_sonata_host(monkeypatch):
    monkeypatch.setenv("SONATA_HOST", "0.0.0.0")
    auth._S.configured = False
    auth.startup()
    assert auth.enabled()


# ---- loopback mode ----
def test_loopback_disabled_passes(client):
    _loopback()
    assert client.get("/api/pentests").status_code == 200
    assert client.get("/api/pentests", headers={"host": "127.0.0.1:8000"}).status_code == 200
    assert client.get("/api/pentests", headers={"host": "localhost:5173"}).status_code == 200
    assert client.get("/api/pentests", headers={"host": "[::1]:8000"}).status_code == 200


def test_loopback_bad_host_rejected(client, monkeypatch):
    _loopback()
    for bad in ("evil.example.com", "evil.example.com:8000", "192.168.1.5:8000", "127.0.0.1.evil.com"):
        r = client.get("/api/pentests", headers={"host": bad})
        assert r.status_code == 421, bad
    monkeypatch.setenv("SONATA_ALLOWED_HOSTS", "mybox")
    assert client.get("/api/pentests", headers={"host": "mybox:8000"}).status_code == 200


def test_loopback_cross_origin_post_rejected(client):
    _loopback()
    body = {"name": "x", "kind": "openai"}
    r = client.post("/api/presets", json={"name": "p", "roster": []}, headers={"origin": "https://evil.example"})
    assert r.status_code == 403
    assert client.post("/api/providers", json=body, headers={"origin": "null"}).status_code == 403
    # a cross-origin GET is harmless (the browser won't let the page read it — CORS) and is allowed
    assert client.get("/api/pentests", headers={"origin": "https://evil.example"}).status_code == 200


def test_loopback_same_origin_and_no_origin_allowed(client):
    _loopback()
    for hdrs in ({}, {"origin": "http://localhost:5173"}, {"origin": "http://127.0.0.1:8000"},
                 {"origin": "http://[::1]:9999"}):
        r = client.put("/api/settings", json={}, headers=hdrs)
        assert r.status_code == 200, hdrs


def test_loopback_ws_origin(client):
    _loopback()
    with client.websocket_connect("/ws", headers={"origin": "http://localhost:5173"}):
        pass
    with client.websocket_connect("/ws"):
        pass
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect("/ws", headers={"origin": "https://evil.example"}):
            pass
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect("/ws", headers={"host": "evil.example"}):
            pass


def test_loopback_remote_client_refused():
    from app.main import app

    _loopback()
    with TestClient(app, client=("192.168.1.50", 50000)) as c:
        assert c.get("/api/pentests").status_code == 403
    with TestClient(app, client=("127.0.0.1", 50000)) as c:
        assert c.get("/api/pentests").status_code == 200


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
        with TestClient(app) as c:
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
    with TestClient(app) as c:
        r = c.get("/?token=nope", follow_redirects=False)
        assert r.status_code == 401 and "set-cookie" not in r.headers
        r = c.post("/auth", data={"token": TOKEN}, follow_redirects=False)
        assert r.status_code == 303 and auth.COOKIE in r.headers["set-cookie"]
        assert c.get("/api/pentests").status_code == 200
    with TestClient(app) as c:
        r = c.post("/auth", data={"token": "bad"}, follow_redirects=False)
        assert r.status_code == 401 and "set-cookie" not in r.headers
        assert c.get("/api/pentests").status_code == 401
    with TestClient(app) as c:  # query token is only a bootstrap on / and /auth, never an API credential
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
    with TestClient(app, client=("172.17.0.2", 40000)) as c:
        assert c.post("/api/session/nope/agent-tool", json={"tool": "x"}, headers=h).status_code == 403
    monkeypatch.setattr(sandbox, "any_active", lambda: True)
    with TestClient(app, client=("172.17.0.2", 40000)) as c:
        r = c.post("/api/session/nope/agent-tool", json={"tool": "x"}, headers=h)
        assert r.status_code == 401 and "bridge token" in r.json()["detail"]  # reached bridge_auth
        assert c.get("/api/pentests", headers=h).status_code == 403  # any other route: still refused
        assert c.post("/api/session/a/b/agent-tool", json={}, headers=h).status_code == 403
        r = c.post("/api/session/nope/agent-tool", json={}, headers={"host": "evil.example:8000"})
        assert r.status_code == 403  # only that exact host name
    with TestClient(app, client=("127.0.0.1", 40000)) as c:  # Docker Desktop: arrives from loopback
        assert c.get("/api/pentests", headers=h).status_code == 421
        r = c.post("/api/session/nope/agent-tool", json={"tool": "x"}, headers=h)
        assert r.status_code == 401 and "bridge token" in r.json()["detail"]
    with TestClient(app, client=("8.8.8.8", 40000)) as c:  # a public client is never let through
        assert c.post("/api/session/nope/agent-tool", json={"tool": "x"}, headers=h).status_code == 403


def test_non_loopback_bind_generated_token(client, monkeypatch):
    auth.configure("0.0.0.0", 8000)
    tok = auth._S.token
    assert client.get("/api/pentests").status_code == 401
    assert client.get("/api/pentests", headers={"authorization": f"Bearer {tok}"}).status_code == 200
    # token mode serves any Host (LAN name / IP) — the token is the guard there
    assert client.get("/api/pentests", headers={"authorization": f"Bearer {tok}",
                                                "host": "192.168.1.10:8000"}).status_code == 200
