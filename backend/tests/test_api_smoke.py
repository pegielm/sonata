"""No-LLM API smoke: the FastAPI app imports cleanly and its read/write handlers respond over TestClient
without any model call. This is the cheap regression net for refactors that move module globals (a handler
pointing at a moved PENTESTS won't be caught by import alone). The DB is isolated to a temp file by conftest (PENTEST_DB)."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient


@pytest.fixture(scope="module")
def client():
    from app.main import app  # imported inside the fixture so an import error surfaces as a clear test failure

    with TestClient(app) as c:
        yield c


def test_app_imports_and_health(client):
    assert client.get("/api/health").status_code == 200


@pytest.mark.parametrize("path", [
    "/api/roles", "/api/pentests", "/api/blueprints", "/api/providers", "/api/settings",
])
def test_read_only_endpoints_respond(client, path):
    assert client.get(path).status_code == 200


def test_pentest_create_list_subresources_delete(client):
    r = client.post("/api/pentests", json={"name": "pytest-smoke", "mode": "pentest"})
    assert r.status_code == 200
    pid = r.json()["id"]
    try:
        assert any(p["id"] == pid for p in client.get("/api/pentests").json())
        for sub in ("findings", "data", "checkpoints"):
            assert client.get(f"/api/pentests/{pid}/{sub}").status_code == 200, sub
    finally:
        client.delete(f"/api/pentests/{pid}")


def test_blueprint_create_delete(client):
    r = client.post("/api/blueprints", json={"name": "pytest-bp", "role": "validator"})
    assert r.status_code == 200
    client.delete(f"/api/blueprints/{r.json()['id']}")


def test_openapi_route_set_is_stable(client):
    # a coarse contract check: the documented API surface still exposes the core routes.
    paths = client.get("/openapi.json").json()["paths"]
    for core in ("/api/health", "/api/pentests", "/api/blueprints", "/api/providers"):
        assert core in paths, core


def test_provider_context_window_create_read_set_clear(client):
    """The connection context-window override round-trips: stored on create, exposed by GET, adjustable via the
    /context-window endpoint, and clearable (falls back to the built-in estimate)."""
    r = client.post("/api/providers", json={
        "name": "pytest-deepseek", "kind": "deepseek",
        "models": "deepseek-flash,deepseek-v4-pro", "context_window": 1048576,
    })
    assert r.status_code == 200
    pid = r.json()["id"]
    try:
        row = next(p for p in client.get("/api/providers").json() if p["id"] == pid)
        assert row["context_window"] == 1048576  # _provider_public exposes it

        # manual adjust
        r2 = client.post(f"/api/providers/{pid}/context-window", json={"context_window": 262144})
        assert r2.status_code == 200 and r2.json()["context_window"] == 262144

        # resolve_openai_conn surfaces it to the own-loop
        from app.orchestration import resolve_openai_conn
        conn = resolve_openai_conn(pid, "deepseek-flash")
        assert conn and conn["context_window"] == 262144

        # clear (null / non-positive) → None, so the built-in estimate is used
        r3 = client.post(f"/api/providers/{pid}/context-window", json={"context_window": 0})
        assert r3.status_code == 200 and r3.json()["context_window"] is None
        assert resolve_openai_conn(pid, "deepseek-flash")["context_window"] is None
    finally:
        client.delete(f"/api/providers/{pid}")


def test_provider_context_window_is_per_model_with_manual_override(client):
    """auto per-model windows (context_windows) and the manual override (context_window) are SEPARATE.
    _ctx_max resolves PER the model in use — a small model no longer drags a large one down — and the manual
    override wins when set; clearing it falls back to the auto per-model value, never the other model's."""
    from app.state import PROVIDERS
    from app.orchestration import resolve_openai_conn
    r = client.post("/api/providers", json={
        "name": "pytest-perm", "kind": "deepseek", "models": "deepseek-flash,small-model"})
    pid = r.json()["id"]
    try:
        # simulate the /models auto-pull storing one window PER model
        PROVIDERS[pid]["context_windows"] = {"deepseek-flash": 1048576, "small-model": 32768}
        assert resolve_openai_conn(pid, "deepseek-flash")["context_window"] == 1048576
        assert resolve_openai_conn(pid, "small-model")["context_window"] == 32768  # not dragged down
        # the public view exposes both the auto map and the (unset) manual override
        row = next(p for p in client.get("/api/providers").json() if p["id"] == pid)
        assert row["context_windows"]["deepseek-flash"] == 1048576
        assert row["context_window"] is None
        # a manual override wins for every model...
        client.post(f"/api/providers/{pid}/context-window", json={"context_window": 500000})
        assert resolve_openai_conn(pid, "deepseek-flash")["context_window"] == 500000
        # ...and the auto map is untouched by setting/clearing the manual override
        assert PROVIDERS[pid]["context_windows"]["deepseek-flash"] == 1048576
        client.post(f"/api/providers/{pid}/context-window", json={"context_window": 0})
        assert resolve_openai_conn(pid, "deepseek-flash")["context_window"] == 1048576  # falls back to auto
    finally:
        client.delete(f"/api/providers/{pid}")


def test_provider_context_window_override_is_validated(client):
    """the manual override is bounded server-side — negative and absurd values are 422; 0/null clear."""
    r = client.post("/api/providers", json={"name": "pytest-val", "kind": "deepseek", "models": "deepseek-flash"})
    pid = r.json()["id"]
    try:
        assert client.post(f"/api/providers/{pid}/context-window", json={"context_window": -5}).status_code == 422
        assert client.post(f"/api/providers/{pid}/context-window",
                           json={"context_window": 999_999_999}).status_code == 422
        assert client.post(f"/api/providers/{pid}/context-window", json={"context_window": 200000}).status_code == 200
    finally:
        client.delete(f"/api/providers/{pid}")


def test_provider_reasoning_effort_default_flows_to_conn(client):
    """a per-connection reasoning_effort default is stored, exposed, and surfaced by resolve_openai_conn
    (the fallback a roster seat / session override can replace)."""
    from app.orchestration import resolve_openai_conn
    r = client.post("/api/providers", json={
        "name": "pytest-effort", "kind": "deepseek", "models": "deepseek-flash", "reasoning_effort": "high"})
    pid = r.json()["id"]
    try:
        row = next(p for p in client.get("/api/providers").json() if p["id"] == pid)
        assert row["reasoning_effort"] == "high"
        assert resolve_openai_conn(pid, "deepseek-flash")["reasoning_effort"] == "high"
    finally:
        client.delete(f"/api/providers/{pid}")


def test_powershell_tool_setting_round_trips(client):
    """the powershell_tool flag is exposed via the settings API and persists."""
    try:
        r = client.put("/api/settings", json={"powershell_tool": False})
        assert r.status_code == 200 and r.json()["powershell_tool"] is False
        assert client.get("/api/settings").json()["powershell_tool"] is False
    finally:
        client.put("/api/settings", json={"powershell_tool": True})


def test_revive_selected_uncloses_a_stopped_session(client):
    """resume-selected refuses an explicitly STOPPED session; revive-selected un-closes it first (then tries
    to restore it). The un-close is what the UI's 'Resume stopped session' control relies on."""
    from app import resume_store
    sid = "pytest-revive-sid"
    resume_store.save(sid, closed=True, messages=[{"role": "user", "content": "hi"}],
                      runtime="openai", pentest_id="p-x", role="validator")
    try:
        # resume-selected leaves a stopped session closed and refuses it
        r1 = client.post("/api/sessions/resume-selected", json={"session_ids": [sid]})
        assert r1.status_code == 200
        assert r1.json()["results"][sid]["ok"] is False
        assert "stopped" in r1.json()["results"][sid]["reason"]
        assert resume_store.get(sid)["closed"] is True

        # revive-selected un-closes it (restore then fails with no live provider, but the flag is lifted)
        r2 = client.post("/api/sessions/revive-selected", json={"session_ids": [sid]})
        assert r2.status_code == 200
        assert r2.json()["results"][sid]["reason"] != "session was explicitly stopped"
        assert resume_store.get(sid).get("closed") is False
    finally:
        resume_store.delete(sid)
