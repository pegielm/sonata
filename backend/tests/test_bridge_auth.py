"""The localhost agent-tool bridge requires the per-session token baked into the helper."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app import bridge_auth


def test_issue_check_revoke():
    t = bridge_auth.issue("s-a")
    assert bridge_auth.check("s-a", t)
    assert not bridge_auth.check("s-a", t + "x")
    assert not bridge_auth.check("s-a", None) and not bridge_auth.check("s-a", "")
    assert not bridge_auth.check("s-b", t)  # a token is bound to its session
    t2 = bridge_auth.issue("s-a")  # rotation invalidates the old token
    assert t2 != t and not bridge_auth.check("s-a", t) and bridge_auth.check("s-a", t2)
    bridge_auth.revoke("s-a")
    assert not bridge_auth.check("s-a", t2)
    bridge_auth.revoke("s-a")  # idempotent


@pytest.fixture(scope="module")
def client():
    from app.main import app

    with TestClient(app) as c:
        yield c


def _cursor_agent(monkeypatch, tmp_path, sid, rows):
    from app import cursor_adapter

    monkeypatch.setattr(cursor_adapter, "_prefix_cache", ["cursor-agent-stub"])

    async def pub(_e):
        return None

    def rec(entry):
        row = {**entry, "id": "row-123"}
        rows.append(row)
        return row

    a = cursor_adapter.CursorAgent(sid, pub, system_prompt="x", model=None, cwd=str(tmp_path), pentest_id=None,
                                   role=None, tools_dir=str(tmp_path), record_data=rec)
    a._write_helper()
    return a


def test_helper_carries_token_and_endpoint_enforces_it(client, monkeypatch, tmp_path):
    from app import live_agents

    rows: list[dict] = []
    sid = "bridge-sid-1"
    a = _cursor_agent(monkeypatch, tmp_path, sid, rows)
    src = open(a._helper_path, encoding="utf-8").read()
    tok = bridge_auth._TOKENS[sid]
    assert f'TOKEN = "{tok}"' in src and '"X-Bridge-Token": TOKEN' in src
    compile(src, "run.py", "exec")  # the rendered helper is valid Python

    live_agents._REGISTRY[sid] = a
    try:
        url = f"/api/session/{sid}/agent-tool"
        payload = {"tool": "record_data", "args": {"kind": "note", "title": "t", "body": "b"}}
        assert client.post(url, json=payload).status_code == 401
        assert client.post(url, json=payload, headers={"X-Bridge-Token": "wrong"}).status_code == 401
        r = client.post(url, json=payload, headers={"X-Bridge-Token": tok})
        assert r.status_code == 200 and r.json()["ok"] is True
        assert "id row-123" in r.json()["result"]  # the new row id is returned
        assert rows and rows[0]["title"] == "t"
        # another session's token never works for this one
        other = bridge_auth.issue("bridge-sid-other")
        assert client.post(url, json=payload, headers={"X-Bridge-Token": other}).status_code == 401
    finally:
        live_agents._REGISTRY.pop(sid, None)
        bridge_auth.revoke(sid)
        bridge_auth.revoke("bridge-sid-other")


def test_rewriting_helper_rotates_token(monkeypatch, tmp_path):
    """Resume path: a new adapter for the same sid rewrites run.py at the same path with a fresh token."""
    a1 = _cursor_agent(monkeypatch, tmp_path, "bridge-sid-2", [])
    t1 = bridge_auth._TOKENS["bridge-sid-2"]
    a2 = _cursor_agent(monkeypatch, tmp_path, "bridge-sid-2", [])
    t2 = bridge_auth._TOKENS["bridge-sid-2"]
    assert a1._helper_path == a2._helper_path and t1 != t2
    assert f'TOKEN = "{t2}"' in open(a2._helper_path, encoding="utf-8").read()
    assert not bridge_auth.check("bridge-sid-2", t1)
    bridge_auth.revoke("bridge-sid-2")


def test_no_token_issued_is_401_even_without_live_agent(client):
    assert client.post("/api/session/nope-sid/agent-tool", json={"tool": "x"}).status_code == 401
