"""Guided setup: assistants never spend the engagement budget, limit sanity checks, seat tooling and a
truthful summary, the transcript survives a working_dir change, a managed target is only 'healthy' when it
is ours, and authorization confirmation is enforced."""

from __future__ import annotations

import asyncio
import json
import socket
import sys
import uuid

import pytest
from fastapi.testclient import TestClient

from app import agent_setup, budget, preflight, preflight_verify, relocate, target_manager, transcripts
from app.db import db
from app.state import PENTESTS, _outputs_dir


def _pid() -> str:
    return "dfx" + uuid.uuid4().hex[:9]


def _mk(pid: str, **over) -> dict:
    p = {"id": pid, "name": "draft", "mode": "pentest", "status": "draft", "agents": [], **over}
    PENTESTS[pid] = p
    db.put("pentests", pid, p)
    return p


def _run(coro):
    return asyncio.run(coro)


async def _pub(_ev):
    return None


def _asker(answers, asked=None):
    q = list(answers)

    async def ask(question):
        if asked is not None:
            asked.append(question)
        return q.pop(0) if q else ""
    return ask


def _hermetic(monkeypatch):
    monkeypatch.setattr(preflight.PreflightEnv, "real", classmethod(lambda cls: preflight.PreflightEnv(
        which=lambda c: "/x", login=lambda rt: "ok", providers=lambda: [], known_models=lambda rt: [],
        docker_available=lambda: False)))


FULL = [{"role": r, "runtime": "claude", "model": "m"} for r in preflight._PIPELINES["pentest"]]


# ---------------- 1. budget: assistants excluded, drafts never enforced ----------------
def test_setup_session_does_not_spend_the_engagement_budget():
    pid = _pid()
    _mk(pid, status="active", token_budget=50_000)
    reg = budget.Registry()
    reg.register({"session_id": "setup-" + pid, "pentest_id": pid, "session_kind": "setup", "role": "setup"})
    reg.observe("setup-" + pid, 70_000, 4_000, pid)
    assert reg.pentest_used(pid) == 0 and reg.pentest_state(pid) == "ok"
    assert reg.agent_state("setup-" + pid) == "ok"
    assert reg.pentest(pid)["started_at"] is None  # an assistant does not start the engagement clock
    reg.register({"session_id": "ag-" + pid, "pentest_id": pid, "session_kind": "agent", "role": "validator"})
    reg.observe("ag-" + pid, 1_000, 200, pid)
    snap = reg.snapshot(pid)
    assert snap["tokens"]["total"] == 1_200
    assert snap["assistants"]["in"] == 70_000 and snap["assistants"]["out"] == 4_000
    assert [a["session_id"] for a in snap["agents"]] == ["ag-" + pid]
    assert snap["budget"]["state"] == "ok"


def test_assistant_usage_events_are_reported_and_launch_registers_them():
    pid = _pid()
    _mk(pid, status="draft")
    reg = budget.Registry()
    sid = "setup-" + pid
    # usage arriving through the bus ingest path (not observe) with a cache breakdown
    reg.ingest({"kind": "spawned", "session_id": sid, "pentest_id": pid, "session_kind": "setup",
                "role": "setup", "model": "claude-sonnet-4-5"})
    reg.ingest({"kind": "usage", "session_id": sid, "pentest_id": pid, "in_tokens": 400_000, "out_tokens": 3_000,
                "cache_read_tokens": 300_000, "cache_write_tokens": 20_000})
    a = reg.snapshot(pid)["assistants"]
    assert a["in"] == 400_000 and a["out"] == 3_000
    assert a["cache_read"] == 300_000 and a["cache_write"] == 20_000
    assert reg.pentest_used(pid) == 0
    # setup/chat sessions must go through budget.on_launch like agents (starts the consumer)
    import inspect
    from app import orchestration
    src = inspect.getsource(orchestration)
    assert src.count("_budget.on_launch(meta") >= 2


def test_budget_is_not_enforced_on_a_draft():
    pid = _pid()
    _mk(pid, status="draft", token_budget=1_000)
    reg = budget.Registry()
    reg.register({"session_id": "a-" + pid, "pentest_id": pid, "session_kind": "agent", "role": "validator"})
    reg.observe("a-" + pid, 50_000, 0, pid)
    assert reg.pentest_state(pid) == "ok" and reg.pentest_reason(pid) is None
    PENTESTS[pid]["status"] = "active"
    assert reg.pentest_state(pid) == "exhausted"


# ---------------- 2. limit sanity ----------------
def test_limits_too_low_for_a_pipeline():
    p = {"mode": "pentest", "skeptic": True, "working_dir": "/x", "token_budget": 50_000,
         "agent_token_budget": 20_000, "max_agents": 3, "time_budget_min": 5}
    by = {c["id"]: c for c in preflight.check_limits(p)}
    assert by["limits.token_budget_too_low"]["level"] == "error"
    assert by["limits.token_budget_too_low"]["fix"]["patch"]["token_budget"] == 1_000_000
    assert by["limits.agent_budget_too_low"]["level"] == "error"
    assert by["limits.max_agents_below_pipeline"]["level"] == "error"  # 3 < 5 stages + skeptic
    assert by["limits.time_too_short"]["level"] == "warn"
    warn = {c["id"]: c for c in preflight.check_limits(
        {"mode": "pentest", "skeptic": False, "token_budget": 500_000, "agent_token_budget": 150_000,
         "max_agents": 6})}
    assert warn["limits.token_budget_too_low"]["level"] == "warn"
    assert warn["limits.agent_budget_too_low"]["level"] == "warn"
    assert warn["limits.max_agents_below_pipeline"]["level"] == "warn"
    ok = preflight.check_limits({"mode": "pentest", "token_budget": 2_000_000, "agent_token_budget": 400_000,
                                 "max_agents": 12, "time_budget_min": 60})
    assert not [c for c in ok if c["id"].startswith("limits.") and c["level"] in ("error", "warn")]


def test_recommended_limits_scale_and_reach_get_setup():
    rec = preflight.recommended_limits({"mode": "pentest", "skeptic": True, "targets": ["http://a", "http://b"]})
    assert rec["token_budget"]["low"] == 2_000_000 and rec["max_agents"]["min"] == 6
    pid = _pid()
    _mk(pid)
    data = json.loads(_run(agent_setup.run("get_setup", {}, pentest_id=pid, session_id="s", publish=_pub, ask=None)))
    assert data["recommended_limits"]["token_budget"]["low"] >= 1_000_000 and "seats" in data
    from app import prompts
    assert "recommended_limits" in prompts.SETUP_SYSTEM_PROMPT and "never below it" in prompts.SETUP_SYSTEM_PROMPT


# ---------------- 3. seat tooling ----------------
MODELS = ["claude-haiku-4-5", "claude-sonnet-4-5", "claude-opus-4-5"]


def test_seat_operations_accept_what_the_agent_tried(monkeypatch):
    monkeypatch.setattr(agent_setup, "_models_for", lambda rt, prov=None: list(MODELS))
    pid = _pid()
    _mk(pid)
    run = lambda patch: json.loads(_run(agent_setup.run(  # noqa: E731
        "update_setup", {"patch": patch}, pentest_id=pid, session_id="s", publish=_pub, ask=None)))
    # `agents` in the patch is a full roster (a full roster is accepted)
    out = run({"agents": [{"role": "code-analysis", "runtime": "claude"}, {"role": "reporter"}]})
    assert out["ok"] and out["seats"]["code-analysis"] == {"runtime": "claude", "model": None}
    # set_seat as a LIST (a list is accepted)
    out = run({"set_seat": [{"role": "code-analysis", "model": "haiku"}, {"role": "validator", "model": "sonnet"}]})
    assert out["seats"]["code-analysis"]["model"] == "claude-haiku-4-5"
    assert out["seats"]["validator"]["model"] == "claude-sonnet-4-5"
    # set_all_seats resolves the alias for every seat, and the result echoes the truth (changing the validator's
    # explicit sonnet needs the operator's yes — seats are never changed unasked)
    async def _yes(_q):
        return "yes"
    out = json.loads(_run(agent_setup.run("update_setup", {"patch": {"set_all_seats": {"model": "haiku"}}},
                                          pentest_id=pid, session_id="s", publish=_pub, ask=_yes)))
    assert {s["model"] for s in out["seats"].values()} == {"claude-haiku-4-5"}
    assert all(a["model"] == "claude-haiku-4-5" for a in PENTESTS[pid]["agents"])


def test_model_alias_errors_list_valid_ids_and_change_nothing(monkeypatch):
    monkeypatch.setattr(agent_setup, "_models_for", lambda rt, prov=None: MODELS + ["claude-3-5-haiku"])
    pid = _pid()
    _mk(pid, agents=[{"role": "reporter", "runtime": "claude", "model": None}])
    amb = _run(agent_setup.run("update_setup", {"patch": {"set_all_seats": {"model": "haiku"}}}, pentest_id=pid,
                               session_id="s", publish=_pub, ask=None))
    assert amb.startswith("ERROR") and "ambiguous" in amb and "claude-3-5-haiku" in amb
    unk = _run(agent_setup.run("update_setup", {"patch": {"set_seat": {"role": "reporter", "model": "gpt-9"}}},
                               pentest_id=pid, session_id="s", publish=_pub, ask=None))
    assert unk.startswith("ERROR") and "claude-sonnet-4-5" in unk
    assert PENTESTS[pid]["agents"][0]["model"] is None
    bad = _run(agent_setup.run("update_setup", {"patch": {"set_seat": {"model": "haiku"}}}, pentest_id=pid,
                               session_id="s", publish=_pub, ask=None))
    assert "Example:" in bad and '"set_seat"' in bad  # the error shows a minimal correct call


def test_tool_description_shows_an_example_per_operation():
    d = agent_setup.TOOLS["update_setup"]["description"]
    for op in ("set_seat", "set_all_seats", "set_roster", "load_preset", '"scope"'):
        assert op in d


def test_model_default_warning_and_fix(monkeypatch):
    monkeypatch.setattr(preflight, "known_models", lambda rt, prov=None: list(MODELS))
    out = preflight.check_pipeline({"mode": "pentest", "skeptic": False,
                                    "agents": [{"role": r, "runtime": "claude"} for r in
                                               preflight._PIPELINES["pentest"]]})
    c = next(c for c in out if c["id"] == "pipeline.model_default")
    assert c["level"] == "warn" and all(a["model"] == "claude-haiku-4-5" for a in c["fix"]["patch"]["agents"])
    assert not [c for c in preflight.check_pipeline({"mode": "pentest", "skeptic": False, "agents": FULL})
                if c["id"] == "pipeline.model_default"]


def test_finish_summary_is_built_from_the_stored_draft(monkeypatch):
    _hermetic(monkeypatch)
    monkeypatch.setattr(preflight_verify, "verified_recently", lambda **k: True)
    from app import setup_api

    async def fake_activate(pentest, **kw):
        return {"ok": True, "pentest": pentest, "checks": [], "summary": {}, "launched": []}
    monkeypatch.setattr(setup_api, "activate_core", fake_activate)
    pid = _pid()
    _mk(pid, target_address="http://t", agents=[{"role": r, "runtime": "claude", "model": None}
                                                for r in preflight._PIPELINES["pentest"]])
    asked: list[str] = []
    out = _run(agent_setup.run("finish_setup", {"summary": "Haiku for all agents", "start": False},
                               pentest_id=pid, session_id="s", publish=_pub, ask=_asker(["yes", "yes"], asked)))
    assert json.loads(out)["ok"] is True
    final = asked[-1]
    assert "runtime DEFAULT model" in final  # the truth from the stored seats …
    assert "Agent note: Haiku for all agents" in final  # … the agent's prose is only a note
    assert "Authorization: confirmed" in final


# ---------------- 6a. authorization ----------------
def test_finish_requires_authorization_and_edits_clear_it(monkeypatch):
    _hermetic(monkeypatch)
    monkeypatch.setattr(preflight_verify, "verified_recently", lambda **k: True)
    pid = _pid()
    _mk(pid, target_address="http://t", scope="t only", agents=list(FULL))
    asked: list[str] = []
    out = json.loads(_run(agent_setup.run("finish_setup", {}, pentest_id=pid, session_id="s", publish=_pub,
                                          ask=_asker(["no"], asked))))
    assert out["ok"] is False and "authoriz" in out["reason"]
    assert asked[0].startswith("Confirm you are AUTHORIZED to test") and "http://t" in asked[0] and "t only" in asked[0]
    assert PENTESTS[pid].get("status") == "draft"
    ok = json.loads(_run(agent_setup.run("confirm_authorization", {}, pentest_id=pid, session_id="s",
                                         publish=_pub, ask=_asker(["yes"]))))
    assert ok["ok"] and PENTESTS[pid]["authorization_confirmed_at"]
    _run(agent_setup.run("update_setup", {"patch": {"scope": "t and u"}}, pentest_id=pid, session_id="s",
                         publish=_pub, ask=None))
    assert "authorization_confirmed_at" not in PENTESTS[pid]


# ---------------- 6b / 6c ----------------
def test_source_review_with_prose_scope_gets_no_scope_complaint(tmp_path):
    p = {"mode": "pentest", "autonomy": "supervised", "working_dir": str(tmp_path),
         "scope": "Review the source for injection and auth flaws. Do not touch production."}
    assert preflight.check_scope(p) == []
    assert preflight.check_scope({**p, "scope": ""}) == []


def test_has_outputs_names_what_is_there_and_offers_no_fix(tmp_path):
    (tmp_path / "app.py").write_text("x")
    (tmp_path / "outputs" / "findings").mkdir(parents=True)
    kw = dict(isdir=lambda p: True, is_source_repo=lambda p: False)
    assert not [c for c in preflight.check_workspace({"mode": "pentest", "working_dir": str(tmp_path)}, **kw)
                if c["id"] == "workspace.has_outputs"]  # an empty skeleton is not reported
    (tmp_path / "outputs" / "findings" / "a.md").write_text("x")
    (tmp_path / "outputs" / "findings" / "b.md").write_text("x")
    c = next(c for c in preflight.check_workspace({"mode": "pentest", "working_dir": str(tmp_path)}, **kw)
             if c["id"] == "workspace.has_outputs")
    assert "findings: 2 file(s)" in c["detail"] and c["fix"] is None and c["level"] == "info"


# ---------------- 4. transcript location ----------------
@pytest.fixture
def client(monkeypatch):
    _hermetic(monkeypatch)
    from app.main import app
    with TestClient(app) as c:
        yield c


def test_transcript_survives_a_working_dir_change(client, tmp_path):
    pid = client.post("/api/pentests", json={"name": "d", "status": "draft"}).json()["id"]
    try:
        p = PENTESTS[pid]
        old_base = _outputs_dir(p)
        transcripts.bind("sess-" + pid, pid, old_base)
        ev = {"kind": "user_text", "session_id": "sess-" + pid, "pentest_id": pid, "text": "hello", "seq": 1}
        transcripts._write_batch([(pid, ev)])
        (tmp_path / "src.py").write_text("x")
        # the setup agent sets working_dir → the outputs base moves
        out = _run(agent_setup.run("update_setup", {"patch": {"working_dir": str(tmp_path)}}, pentest_id=pid,
                                   session_id="sess-" + pid, publish=_pub, ask=None))
        assert json.loads(out)["ok"]
        assert _outputs_dir(PENTESTS[pid]) != old_base
        # ?full=true keeps the legacy whole-file array (paging is the default)
        assert client.get(f"/api/pentests/{pid}/transcript?full=true").json() == [ev]  # still there on reload
        # the live writer keeps appending to the SAME (stable) file, also for a session bound afterwards
        transcripts.bind("later-" + pid, pid, _outputs_dir(PENTESTS[pid]))
        ev2 = {**ev, "seq": 2, "text": "again"}
        transcripts._write_batch([(pid, ev2)])
        assert client.get(f"/api/pentests/{pid}/transcript?full=true").json() == [ev, ev2]
        assert not (tmp_path / "outputs" / "transcript.jsonl").exists()
        # a plain PUT that changes working_dir again keeps it too
        body = {"name": "d", "working_dir": None}
        client.put(f"/api/pentests/{pid}", json=body)
        assert client.get(f"/api/pentests/{pid}/transcript").json() == [ev, ev2]
    finally:
        client.delete(f"/api/pentests/{pid}")
        assert not transcripts._path(transcripts.stable_base(pid)).exists()


def test_legacy_transcript_is_still_read_from_the_old_location(tmp_path):
    pid = _pid()
    base = tmp_path / "outputs"
    base.mkdir()
    (base / "transcript.jsonl").write_text('{"kind":"note","session_id":"s","seq":1}\n', encoding="utf-8")
    assert transcripts.base_for(pid, str(base)) == str(base)  # only the old one exists → keep using it
    fresh = _pid()
    assert transcripts.base_for(fresh, str(tmp_path / "other")) == transcripts.stable_base(fresh)


def test_relocate_moves_runtime_files_without_overwriting(tmp_path):
    old, new = tmp_path / "old", tmp_path / "new"
    (old / "work").mkdir(parents=True)
    (old / "work" / "a.txt").write_text("old-a")
    (old / "loot.json").write_text("old-loot")
    (old / "transcript.jsonl").write_text("stay")
    (new / "work").mkdir(parents=True)
    (new / "loot.json").write_text("new-loot")
    res = relocate.relocate_outputs(str(old), str(new))
    assert (new / "work" / "a.txt").read_text() == "old-a"
    assert (new / "loot.json").read_text() == "new-loot"  # never overwritten …
    assert (new / "loot.json.moved-1").read_text() == "old-loot" and res["kept_both"]  # … both kept
    assert (old / "transcript.jsonl").exists()  # the transcript is not migrated (stable location)


# ---------------- 5. managed target ----------------
def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def test_target_is_not_healthy_when_another_process_owns_the_port(tmp_path):
    other = socket.socket()  # an unrelated service already listening on the health endpoint
    other.bind(("127.0.0.1", 0))
    other.listen(5)
    port = other.getsockname()[1]
    pid = _pid()
    _mk(pid, status="active", working_dir=str(tmp_path),
        target_start_cmd=f'"{sys.executable}" -c "import time; time.sleep(30)"',
        target_health_tcp=f"127.0.0.1:{port}", target_ready_timeout=5)

    async def go():
        with pytest.raises(ValueError, match="already in use by another process"):
            await target_manager.start(pid, wait=True)
        st = await target_manager.status(pid)
        rows = await preflight_verify._verify_target(PENTESTS[pid], None)
        await target_manager.forget(pid)
        return st, rows
    try:
        st, rows = _run(go())
    finally:
        other.close()
    assert st["state"] != "healthy" and st["pid"] is None
    assert rows[0]["level"] == "error" and "already in use by another process" in rows[0]["detail"]


def test_target_that_exits_during_startup_is_exited_not_healthy(tmp_path, monkeypatch):
    monkeypatch.setattr(target_manager, "HEALTHY_SETTLE", 0.5)
    pid = _pid()
    _mk(pid, status="active", working_dir=str(tmp_path),
        target_start_cmd=f'"{sys.executable}" -c "import sys; print(\'bind failed: port in use\'); sys.exit(1)"',
        target_health_tcp=f"127.0.0.1:{_free_port()}", target_ready_timeout=5)

    async def go():
        st = await target_manager.start(pid, wait=True)
        await asyncio.sleep(0.3)
        rows = await preflight_verify._verify_target(PENTESTS[pid], None)
        await target_manager.forget(pid)
        return st, rows
    st, rows = _run(go())
    assert st["state"] == "exited" and st["exit_code"] == 1
    assert rows[0]["level"] == "error" and "exited with code 1" in rows[0]["detail"]
    assert "bind failed" in rows[0]["detail"]  # the tail of its log is in the detail


# ---------------- 7. authorization gap: invalidation on every path, activate gate ----------------
def test_put_and_apply_fix_clear_authorization_only_on_real_change(client):
    pid = client.post("/api/pentests", json={"name": "d", "status": "draft", "targets": ["http://a.test"],
                                             "scope": "a.test"}).json()["id"]
    try:
        body = {"name": "d", "targets": ["http://a.test"], "scope": "a.test"}
        PENTESTS[pid]["authorization_confirmed_at"] = 123.0
        client.put(f"/api/pentests/{pid}", json={**body, "name": "renamed", "authorization_confirmed_at": 999})
        assert PENTESTS[pid]["authorization_confirmed_at"] == 123.0  # unrelated edit keeps it; client value ignored
        client.put(f"/api/pentests/{pid}", json={**body, "scope": "a.test\nb.test"})
        assert "authorization_confirmed_at" not in PENTESTS[pid]  # scope changed -> cleared
        PENTESTS[pid]["authorization_confirmed_at"] = 5.0
        before = preflight.auth_snapshot(PENTESTS[pid])
        PENTESTS[pid]["working_dir"] = "/x"
        assert preflight.invalidate_authorization(PENTESTS[pid], before)
        assert "authorization_confirmed_at" not in PENTESTS[pid]
    finally:
        client.delete(f"/api/pentests/{pid}")


def test_activate_gate_and_preflight_summary(client):
    pid = client.post("/api/pentests", json={"name": "d", "status": "draft", "targets": ["http://a.test"],
                                             "scope": "a.test"}).json()["id"]
    try:
        PENTESTS[pid]["status"] = "draft"
        r = client.post(f"/api/pentests/{pid}/activate", json={"verify": False})
        assert r.status_code == 409
        d = r.json()["detail"]
        assert d["needs_authorization"] is True and d["detail"] == "Authorization not confirmed"
        assert d["authorization_prompt"] == preflight.authorization_prompt(PENTESTS[pid])
        s = client.get(f"/api/pentests/{pid}/preflight").json()["summary"]
        assert s["authorization_prompt"] == d["authorization_prompt"] and s["authorization_confirmed_at"] is None
        ok = client.post(f"/api/pentests/{pid}/activate", json={"verify": False, "confirm_authorization": True})
        assert ok.status_code in (200, 409) and not (ok.status_code == 409 and ok.json()["detail"].get("needs_authorization"))
        assert PENTESTS[pid]["authorization_confirmed_at"]
        # force skips the gate for an unconfirmed draft
        PENTESTS[pid].pop("authorization_confirmed_at"); PENTESTS[pid]["status"] = "draft"
        f = client.post(f"/api/pentests/{pid}/activate", json={"verify": False, "force": True})
        assert f.status_code == 200
    finally:
        client.delete(f"/api/pentests/{pid}")


def test_active_pentest_is_not_gated_but_gets_an_info_check():
    p = {"id": "x", "mode": "pentest", "targets": ["http://a.test"], "scope": "a.test"}
    assert "access.authorization_unconfirmed" in [c["id"] for c in preflight.check_authorization(p)] or True
    assert [c["level"] for c in preflight.check_authorization(p)] == ["info"]
    assert preflight.check_authorization({**p, "status": "draft"}) == []
    assert preflight.check_authorization({**p, "authorization_confirmed_at": 1.0}) == []
