"""No API response ever carries a stored secret: seed a provider (api_key) and an MCP server (env + headers)
through the real routes, then hit every parameter-free GET route (plus the create/test responses) and
assert none of the canary values appear. Also checks the SQLite row holds no plaintext when a secret
backend is active."""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from app import secret_store

KEY = "sk-LEAKCANARY-7f3a9c"
ENV_VAL = "MCPENVCANARY-91be"
HDR_VAL = "MCPHDRCANARY-44d0"
CANARIES = (KEY, ENV_VAL, HDR_VAL)


@pytest.fixture(scope="module")
def client():
    from app.main import app

    with TestClient(app) as c:
        yield c


def _clean(text: str, where: str) -> None:
    for c in CANARIES:
        assert c not in text, f"secret leaked by {where}"


def test_no_secret_in_any_response(client, monkeypatch):
    from app import auth, claude_adapter, codex_adapter, copilot_adapter, cursor_adapter
    from app.db import db
    from app.main import app

    auth.configure("127.0.0.1")

    async def _none(*_a, **_k):
        return []

    # keep /api/runtimes offline (it would otherwise probe the installed CLIs)
    monkeypatch.setattr(copilot_adapter, "list_copilot_models", _none)
    monkeypatch.setattr(cursor_adapter, "list_cursor_models", _none)
    monkeypatch.setattr(codex_adapter, "list_codex_models", _none)
    monkeypatch.setattr(claude_adapter, "list_claude_models", _none)

    r = client.post("/api/providers", json={"name": "leaky", "kind": "openai",
                                            "base_url": "http://127.0.0.1:9/v1", "api_key": KEY})
    assert r.status_code == 200 and r.json()["has_key"] is True
    _clean(r.text, "POST /api/providers")
    pid = r.json()["id"]
    r2 = client.post("/api/providers", json={"name": "claude-k", "kind": "anthropic", "api_key": KEY})
    _clean(r2.text, "POST /api/providers (anthropic)")

    r = client.post("/api/mcp-servers", json={
        "name": "leakmcp", "transport": "stdio", "command": "definitely-not-a-binary",
        "env": {"API_TOKEN": ENV_VAL}, "headers": {"Authorization": f"Bearer {HDR_VAL}"}})
    assert r.status_code == 200
    _clean(r.text, "POST /api/mcp-servers")
    assert r.json()["env_keys"] == ["API_TOKEN"]

    # a blueprint + preset that reference the provider (they hold ids, never keys)
    _clean(client.post("/api/blueprints", json={"name": "bp", "provider_id": pid}).text, "POST /api/blueprints")
    _clean(client.post("/api/presets", json={"name": "pr", "agents": [{"provider_id": pid}]}).text,
           "POST /api/presets")

    # every GET route without path parameters
    gets = sorted({rt.path for rt in app.routes
                   if "GET" in (getattr(rt, "methods", None) or set()) and "{" not in rt.path
                   and rt.path.startswith("/api/")})
    assert "/api/providers" in gets and "/api/mcp-servers" in gets and "/api/runtimes" in gets
    for path in gets:
        resp = client.get(path)
        _clean(resp.text, f"GET {path}")

    # the provider test endpoint's error detail must not echo the key (connection refused on :9)
    _clean(client.post(f"/api/providers/{pid}/test").text, "POST /api/providers/{pid}/test")

    # at rest: no plaintext in SQLite when a backend is active
    if secret_store.active_backend():
        rows = db._conn.execute("SELECT data FROM docs WHERE collection IN ('providers','mcp_servers')").fetchall()
        blob = json.dumps([r[0] for r in rows])
        _clean(blob, "the SQLite doc store")
