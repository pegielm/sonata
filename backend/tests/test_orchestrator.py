"""Orchestrator mode (orchestrator.py + orchestration.py) + the general-purpose helper subagent.

Pure-logic + integration tests that never start a real agent — launch_agent / admit_spawn / live_get are
faked exactly as the other suites do. Covers: queue ordering / coalescing / persistence; the finish digest
and secret masking; each decision type at the spawn point incl. reject / handover not deadlocking the
pipeline; the timeout fallback and timeout=0; the paused-orchestrator hold; mode-off unchanged; operator
override; helper wait / no-wait, no further spawning, caps, and settings.
"""

from __future__ import annotations

import asyncio
import time
import uuid


from app import orchestrator as orch


def _pid(**over) -> str:
    """Register a minimal pentest and return its id."""
    from app.state import PENTESTS
    pid = uuid.uuid4().hex[:12]
    PENTESTS[pid] = {"id": pid, "name": "t", "mode": "pentest", "agents": [], "orchestrator_mode": True, **over}
    orch.reset()
    return pid


def _cleanup(pid: str) -> None:
    from app.state import PENTESTS
    PENTESTS.pop(pid, None)
    orch.reset()


# ============================================================ queue: ordering / coalescing / persistence
def test_priority_order_drains_directive_first_finished_last():
    now = time.time()
    items = [
        {"id": "a", "kind": "agent_finished", "created_at": now, "payload": {}},
        {"id": "b", "kind": "urgent_record", "created_at": now, "payload": {}},
        {"id": "c", "kind": "spawn_proposal", "created_at": now, "payload": {}},
        {"id": "d", "kind": "operator_directive", "created_at": now, "payload": {}},
        {"id": "e", "kind": "agent_question", "created_at": now, "payload": {}},
    ]
    kinds = [it["kind"] for it in orch.order_queue(items)]
    assert kinds[0] == "operator_directive"
    assert set(kinds[1:3]) == {"spawn_proposal", "agent_question"}  # same priority band
    assert kinds[3] == "urgent_record"
    assert kinds[4] == "agent_finished"


def test_coalesce_keeps_latest_finish_per_agent():
    items = [
        {"id": "1", "kind": "agent_finished", "agent_id": "s1", "created_at": 1.0, "payload": {"digest": "old"}},
        {"id": "2", "kind": "agent_finished", "agent_id": "s1", "created_at": 2.0, "payload": {"digest": "new"}},
        {"id": "3", "kind": "agent_finished", "agent_id": "s2", "created_at": 1.5, "payload": {"digest": "other"}},
        {"id": "4", "kind": "urgent_record", "agent_id": "s1", "created_at": 1.0, "payload": {"digest": "u1"}},
        {"id": "5", "kind": "urgent_record", "agent_id": "s1", "created_at": 1.1, "payload": {"digest": "u2"}},
    ]
    out = orch.coalesce(items)
    finishes = [it for it in out if it["kind"] == "agent_finished"]
    assert len(finishes) == 2  # one per agent
    assert {it["agent_id"]: it["payload"]["digest"] for it in finishes} == {"s1": "new", "s2": "other"}
    assert len([it for it in out if it["kind"] == "urgent_record"]) == 2  # urgent records stay distinct


def test_plan_batch_bounded_by_count_and_size():
    now = time.time()
    items = [{"id": str(i), "kind": "agent_finished", "agent_id": f"s{i}", "created_at": now + i,
              "payload": {"digest": "x" * 100}} for i in range(10)]
    batch, remaining = orch.plan_batch(items, max_items=3, size_cap=10_000)
    assert len(batch) == 3 and len(remaining) == 7
    # size cap: one big item is still taken (never stuck), the rest wait
    big = [{"id": "big", "kind": "agent_finished", "agent_id": "b", "created_at": now,
            "payload": {"digest": "y" * 50_000}},
           {"id": "small", "kind": "agent_finished", "agent_id": "c", "created_at": now + 1, "payload": {"digest": "z"}}]
    b2, r2 = orch.plan_batch(big, max_items=12, size_cap=16_000)
    assert len(b2) == 1 and b2[0]["id"] == "big" and len(r2) == 1


def test_enqueue_take_batch_and_persistence():
    pid = _pid()
    try:
        orch.enqueue(pid, "agent_finished", {"digest": "d1"}, agent_id="s1")
        orch.enqueue(pid, "operator_directive", {"text": "stop touching prod"})
        assert orch.queue_len(pid) == 2
        # persistence: drop the in-memory cache, reload from db
        orch.reset()
        assert orch.queue_len(pid) == 2
        batch = orch.take_batch(pid, max_items=1, size_cap=16_000)
        assert batch[0]["kind"] == "operator_directive"  # highest priority drained first
        assert orch.queue_len(pid) == 1  # the finish digest stays queued
        orch.reset()
        assert orch.queue_len(pid) == 1  # the drain persisted too
    finally:
        _cleanup(pid)


# ============================================================ finish digest + secret masking
def test_finish_digest_lists_authored_records_and_masks_secrets(tmp_path):
    from app.knowledge import knowledge
    from app import loot as _loot
    base = str(tmp_path)
    sid = "sess-1"
    knowledge.write_finding(base, {"title": "SQLi in login", "severity": "high", "location": "app.py:10",
                                   "detail": "x", "status": "validated", "source_session_id": sid})
    knowledge.write_finding(base, {"title": "other agent bug", "severity": "low", "source_session_id": "other"})
    knowledge.write_data(base, kind="surface", title="login form", body="the body", source_session_id=sid)
    _loot.record(base, kind="credential", title="admin pw", value="SuperSecret12345",
                 source_session_id=sid, username="admin")
    from app import orchestration
    dig = orchestration.build_finish_digest(base, sid, summary="did the thing", next_ask="validate it")
    assert "SQLi in login" in dig and "other agent bug" not in dig  # only this session's records
    assert "login form" in dig and "did the thing" in dig and "validate it" in dig
    # secret masked: full value never appears, redacted form (prefix + length) does
    assert "SuperSecret12345" not in dig
    assert "Supe" in dig and "[16 chars]" in dig


# ============================================================ proposals + decisions (each type)
def _fake_launch(monkeypatch):
    """Make resolve_proposal's launch path deterministic + agent-free."""
    from app import orchestration
    launched: list[dict] = []

    async def fake_launch_agent(pentest, **kw):
        role = kw.get("role_key")
        launched.append({"role": role, "context": kw.get("context"), "name": kw.get("name")})
        return {"id": "child-" + (role or "?"), "role": role, "name": kw.get("name")}

    async def fake_admit(pentest, parent_id, role, name, factory):
        return await factory(None)

    monkeypatch.setattr(orchestration, "launch_agent", fake_launch_agent)
    monkeypatch.setattr(orchestration._budget, "admit_spawn", fake_admit)
    monkeypatch.setattr(orchestration._budget, "admission_error", lambda *a, **k: None)
    return launched


def test_decide_approve_launches(monkeypatch):
    from app import orchestration
    from app.state import PENTESTS
    pid = _pid()
    launched = _fake_launch(monkeypatch)
    try:
        prop = orch.create_proposal(pid, role="validator", brief="prove finding X", requested_by="r1",
                                    extra={"depth": 1})
        res = asyncio.run(orchestration.resolve_proposal(PENTESTS[pid], prop["id"], "approve"))
        assert res["ok"] and res["id"] == "child-validator"
        assert launched and launched[0]["role"] == "validator"
        assert orch.get_proposal(pid, prop["id"])["status"] == "approved"
    finally:
        _cleanup(pid)


def test_decide_modify_changes_role(monkeypatch):
    from app import orchestration
    from app.state import PENTESTS
    pid = _pid()
    launched = _fake_launch(monkeypatch)
    try:
        prop = orch.create_proposal(pid, role="validator", brief="b", requested_by="r1", extra={"depth": 1})
        res = asyncio.run(orchestration.resolve_proposal(PENTESTS[pid], prop["id"], "modify",
                                                         role="reporter", brief="write it up"))
        assert res["ok"] and launched[0]["role"] == "reporter" and launched[0]["context"] == "write it up"
        assert orch.get_proposal(pid, prop["id"])["status"] == "modified"
    finally:
        _cleanup(pid)


def test_decide_reject_requires_reason_and_launches_nothing(monkeypatch):
    from app import orchestration
    from app.state import PENTESTS
    pid = _pid()
    launched = _fake_launch(monkeypatch)
    try:
        prop = orch.create_proposal(pid, role="validator", brief="b", requested_by="r1", extra={"depth": 1})
        bad = asyncio.run(orchestration.resolve_proposal(PENTESTS[pid], prop["id"], "reject"))
        assert "error" in bad  # reason required
        assert orch.get_proposal(pid, prop["id"])["status"] == "pending"
        ok = asyncio.run(orchestration.resolve_proposal(PENTESTS[pid], prop["id"], "reject",
                                                        reason="duplicate of live work"))
        assert ok["ok"] and ok["decision"] == "reject"
        assert launched == []  # nothing spawned
        assert orch.get_proposal(pid, prop["id"])["status"] == "rejected"
    finally:
        _cleanup(pid)


def test_decide_handover_delivers_to_live_agent(monkeypatch):
    from app import orchestration
    from app.state import PENTESTS
    pid = _pid()
    _fake_launch(monkeypatch)
    sent: list[str] = []

    class FakeLive:
        session_id = "live-1"

        async def send(self, text):
            sent.append(text)

    monkeypatch.setattr(orchestration, "live_get", lambda sid: FakeLive() if sid == "live-1" else None)
    monkeypatch.setattr(orchestration, "_is_stopped", lambda sid: False)
    try:
        prop = orch.create_proposal(pid, role="validator", brief="prove X", requested_by="r1", extra={"depth": 1})
        res = asyncio.run(orchestration.resolve_proposal(PENTESTS[pid], prop["id"], "handover",
                                                        handover_to="live-1"))
        assert res["ok"] and res["decision"] == "handover" and res["session_id"] == "live-1"
        assert any("prove X" in s for s in sent)
        assert orch.get_proposal(pid, prop["id"])["status"] == "handed_over"
    finally:
        _cleanup(pid)


def test_handover_to_dead_agent_falls_back_to_launch(monkeypatch):
    """Reject/handover must never deadlock the pipeline — a dead handover target still gets the work done."""
    from app import orchestration
    from app.state import PENTESTS
    pid = _pid()
    launched = _fake_launch(monkeypatch)
    monkeypatch.setattr(orchestration, "live_get", lambda sid: None)  # target gone
    try:
        prop = orch.create_proposal(pid, role="validator", brief="b", requested_by="r1", extra={"depth": 1})
        res = asyncio.run(orchestration.resolve_proposal(PENTESTS[pid], prop["id"], "handover",
                                                        handover_to="ghost"))
        assert res["decision"] == "handover-fallback-launch" and launched  # fell back to a real launch
    finally:
        _cleanup(pid)


def test_decide_is_idempotent(monkeypatch):
    from app import orchestration
    from app.state import PENTESTS
    pid = _pid()
    _fake_launch(monkeypatch)
    try:
        prop = orch.create_proposal(pid, role="validator", brief="b", requested_by="r1", extra={"depth": 1})
        asyncio.run(orchestration.resolve_proposal(PENTESTS[pid], prop["id"], "approve"))
        again = asyncio.run(orchestration.resolve_proposal(PENTESTS[pid], prop["id"], "approve"))
        assert "error" in again  # already decided
    finally:
        _cleanup(pid)


def test_operator_override_records_decided_by(monkeypatch):
    from app import orchestration
    from app.state import PENTESTS
    pid = _pid()
    _fake_launch(monkeypatch)
    try:
        prop = orch.create_proposal(pid, role="validator", brief="b", requested_by="r1", extra={"depth": 1})
        asyncio.run(orchestration.resolve_proposal(PENTESTS[pid], prop["id"], "reject",
                                                   by="operator", reason="operator says no"))
        log = orch.decisions(pid)
        assert log[-1]["decided_by"] == "operator" and log[-1]["decision"] == "reject"
    finally:
        _cleanup(pid)


# ============================================================ timeout fallback + paused hold
def test_timeout_zero_never_schedules(monkeypatch):
    """timeout=0 means a proposal waits forever for a decision — no auto-proceed task is scheduled."""
    from app import orchestration
    from app.state import PENTESTS
    pid = _pid(orchestrator_decision_timeout_s=0)
    scheduled: list = []
    try:
        prop = orch.create_proposal(pid, role="validator", brief="b", requested_by="r1")
        monkeypatch.setattr(orchestration.asyncio, "ensure_future", lambda coro: scheduled.append(coro))
        orchestration.schedule_proposal_timeout(PENTESTS[pid], prop["id"])
        assert scheduled == []  # nothing scheduled when the timeout is 0
    finally:
        _cleanup(pid)


def test_auto_proceed_resolution(monkeypatch):
    from app import orchestration
    from app.state import PENTESTS
    pid = _pid()
    launched = _fake_launch(monkeypatch)
    try:
        prop = orch.create_proposal(pid, role="validator", brief="b", requested_by="r1", extra={"depth": 1})
        res = asyncio.run(orchestration.resolve_proposal(PENTESTS[pid], prop["id"], "auto_proceed",
                                                        by="timeout", reason="auto-proceeded (timeout)"))
        assert res["ok"] and launched
        assert orch.get_proposal(pid, prop["id"])["decided_by"] == "timeout"
    finally:
        _cleanup(pid)


# ============================================================ spawn-point interception (mode on/off)
def _spawn_cb(monkeypatch, pid):
    from app import orchestration
    from app.state import PENTESTS
    admitted: list = []

    async def fake_admit(pentest, parent_id, role, name, factory):
        admitted.append(role)
        return {"id": "x", "role": role}

    monkeypatch.setattr(orchestration._budget, "admit_spawn", fake_admit)
    monkeypatch.setattr(orchestration._budget, "admission_error", lambda *a, **k: None)
    cb = orchestration.make_spawn_callback(PENTESTS[pid], "parent-1", 0, ["validator"], None)
    return cb, admitted


def test_spawn_becomes_proposal_when_mode_on(monkeypatch):
    pid = _pid()
    try:
        cb, admitted = _spawn_cb(monkeypatch, pid)
        res = asyncio.run(cb({"role": "validator", "context": "prove X"}))
        assert res.get("queued") and res.get("proposal_id")
        assert admitted == []  # nothing actually spawned
        assert len(orch.pending_proposals(pid)) == 1
    finally:
        _cleanup(pid)


def test_spawn_unchanged_when_mode_off(monkeypatch):
    pid = _pid(orchestrator_mode=False)
    try:
        cb, admitted = _spawn_cb(monkeypatch, pid)
        res = asyncio.run(cb({"role": "validator", "context": "prove X"}))
        assert not res.get("queued") and admitted == ["validator"]  # normal spawn path
        assert orch.pending_proposals(pid) == []
    finally:
        _cleanup(pid)


# ============================================================ helper subagent
def test_helper_role_cannot_spawn_and_has_standard_tools():
    from app.roles import ROLES
    from app.roles import TOOL_RECORD_DATA, TOOL_REPORT_FINDING
    h = ROLES["helper"]
    assert h.spawns == []  # a helper may NEVER spawn another agent
    assert TOOL_RECORD_DATA in h.tools and TOOL_REPORT_FINDING in h.tools
    assert h.no_tools == []  # standard acting tools (shell/http/browser) allowed


def test_spawn_subagent_granted():
    from app import agent_subagent as sub

    class RD:
        def __init__(self, key):
            self.key = key

    assert sub.granted(RD("validator"))
    assert sub.granted(None, kind="overseer")
    assert not sub.granted(RD("helper"))   # the helper cannot spawn helpers
    assert not sub.granted(RD("setup"))
    assert not sub.granted(None, kind="chat")


def test_helper_concurrency_cap(monkeypatch):
    from app import orchestration
    from app.state import PENTESTS, AGENT_META
    from app import live_agents
    pid = _pid(helper_max_active=1)

    class FakeHelper:
        kind = "agent"
        role = "helper"
        pentest_id = pid
        session_id = "h-live"

    live_agents.register(FakeHelper())
    AGENT_META["h-live"] = {"session_id": "h-live", "pentest_id": pid, "parent_id": "parent-1", "role": "helper"}
    try:
        err = orchestration.helper_admission_error(PENTESTS[pid], "parent-1")
        assert err and "Helper limit" in err
    finally:
        live_agents._REGISTRY.pop("h-live", None)
        AGENT_META.pop("h-live", None)
        _cleanup(pid)


def test_helper_depth_cap(monkeypatch):
    from app import orchestration
    from app.state import PENTESTS, AGENT_META
    pid = _pid(max_spawn_depth=2)
    # build a parent chain parent-1 -> p0 (depth 1), so a helper would be depth 2 == limit
    AGENT_META["p0"] = {"session_id": "p0", "pentest_id": pid, "parent_id": None, "role": "validator"}
    AGENT_META["parent-1"] = {"session_id": "parent-1", "pentest_id": pid, "parent_id": "p0", "role": "validator"}
    try:
        err = orchestration.helper_admission_error(PENTESTS[pid], "parent-1")
        assert err and "depth" in err.lower()
    finally:
        AGENT_META.pop("p0", None)
        AGENT_META.pop("parent-1", None)
        _cleanup(pid)


def test_spawn_helper_no_wait_returns_handle(monkeypatch):
    from app import orchestration
    from app.state import PENTESTS
    pid = _pid()

    async def fake_admit(pentest, parent_id, role, name, factory):
        return {"id": "helper-sid", "role": "helper"}

    async def noop_deliver(*a, **k):
        return None

    monkeypatch.setattr(orchestration._budget, "admit_spawn", fake_admit)
    monkeypatch.setattr(orchestration._budget, "admission_error", lambda *a, **k: None)
    monkeypatch.setattr(orchestration, "_deliver_helper_result", noop_deliver)
    try:
        res = asyncio.run(orchestration.spawn_helper(PENTESTS[pid], parent_id="parent-1",
                                                     task="grep for secrets", wait=False))
        assert res["ok"] and res["handle"] == "helper-sid" and res["role"] == "helper"
    finally:
        _cleanup(pid)


def test_spawn_helper_wait_returns_result(monkeypatch):
    from app import orchestration
    from app.state import PENTESTS
    pid = _pid()

    async def fake_admit(pentest, parent_id, role, name, factory):
        return {"id": "helper-sid", "role": "helper"}

    async def fake_await(sid, timeout):
        return ("the helper's answer", False)

    monkeypatch.setattr(orchestration._budget, "admit_spawn", fake_admit)
    monkeypatch.setattr(orchestration._budget, "admission_error", lambda *a, **k: None)
    monkeypatch.setattr(orchestration, "_await_session_result", fake_await)
    try:
        res = asyncio.run(orchestration.spawn_helper(PENTESTS[pid], parent_id="parent-1",
                                                     task="analyse app.py", wait=True))
        assert res["ok"] and res["result"] == "the helper's answer" and not res.get("timed_out")
    finally:
        _cleanup(pid)


def test_spawn_helper_requires_task(monkeypatch):
    from app import orchestration
    from app.state import PENTESTS
    pid = _pid()
    try:
        res = asyncio.run(orchestration.spawn_helper(PENTESTS[pid], parent_id="p", task="  "))
        assert "error" in res
    finally:
        _cleanup(pid)


# ============================================================ Phase 2: skip / hold / release stages
def test_skip_stage_auto_rejects_spawn_at_spawn_point(monkeypatch):
    pid = _pid()
    try:
        orch.skip_stage(pid, "validator", "already covered")
        cb, admitted = _spawn_cb(monkeypatch, pid)
        res = asyncio.run(cb({"role": "validator", "context": "prove X"}))
        assert res.get("skipped") and not res.get("proposal_id")
        assert admitted == [] and orch.pending_proposals(pid) == []  # no proposal created
        assert orch.is_stage_skipped(pid, "validator")
    finally:
        _cleanup(pid)


def test_hold_and_release_stage():
    pid = _pid()
    try:
        orch.create_proposal(pid, role="validator", brief="b", requested_by="r1")
        orch.hold_stage(pid, "validator", reason="wait for recon")
        assert orch.is_stage_held(pid, "validator")
        orch.release_stage(pid, "validator")
        assert not orch.is_stage_held(pid, "validator")
    finally:
        _cleanup(pid)


def test_release_holds_for_agent():
    pid = _pid()
    try:
        orch.hold_stage(pid, "reporter", until_agent="sess-9")
        orch.hold_stage(pid, "validator", until_agent="other")
        released = orch.release_holds_for_agent(pid, "sess-9")
        assert released == ["reporter"]
        assert orch.is_stage_held(pid, "validator") and not orch.is_stage_held(pid, "reporter")
    finally:
        _cleanup(pid)


def test_held_stages_in_snapshot():
    pid = _pid()
    try:
        orch.skip_stage(pid, "code-analysis", "n/a")
        orch.hold_stage(pid, "reporter", until_agent="s1")
        snap = orch.snapshot(pid, {"id": pid, "orchestrator_mode": True})
        assert "code-analysis" in snap["skipped_stages"] and "reporter" in snap["held_stages"]
    finally:
        _cleanup(pid)


# ============================================================ Phase 2: final reporter guaranteed
def test_rejected_reporter_is_launched_anyway(monkeypatch):
    from app import orchestration
    from app.state import PENTESTS
    pid = _pid()
    launched = _fake_launch(monkeypatch)
    monkeypatch.setattr(orchestration, "_is_stopped", lambda sid: False)
    try:
        prop = orch.create_proposal(pid, role="reporter", brief="write it up", requested_by="v1",
                                    extra={"depth": 3})
        res = asyncio.run(orchestration.resolve_proposal(PENTESTS[pid], prop["id"], "reject",
                                                         reason="not needed"))
        assert res["decision"] == "reject-but-reporter-guaranteed"
        assert launched and launched[0]["role"] == "reporter"  # launched despite the reject
    finally:
        _cleanup(pid)


def test_rejected_non_reporter_launches_nothing(monkeypatch):
    from app import orchestration
    from app.state import PENTESTS
    pid = _pid()
    launched = _fake_launch(monkeypatch)
    monkeypatch.setattr(orchestration, "_is_stopped", lambda sid: False)
    try:
        prop = orch.create_proposal(pid, role="validator", brief="b", requested_by="v1", extra={"depth": 1})
        res = asyncio.run(orchestration.resolve_proposal(PENTESTS[pid], prop["id"], "reject", reason="dup"))
        assert res["decision"] == "reject" and launched == []
    finally:
        _cleanup(pid)


# ============================================================ Phase 2: decision log detail
def test_decision_log_carries_brief_target_status(monkeypatch):
    from app import orchestration
    from app.state import PENTESTS
    pid = _pid()
    _fake_launch(monkeypatch)
    try:
        prop = orch.create_proposal(pid, role="validator", brief="prove SQLi on /login",
                                    target="10.0.0.5", requested_by="r1", extra={"depth": 1})
        asyncio.run(orchestration.resolve_proposal(PENTESTS[pid], prop["id"], "approve"))
        entry = orch.decisions(pid)[-1]
        assert entry["brief"] == "prove SQLi on /login" and entry["target"] == "10.0.0.5"
        assert entry["status"] == "approved"
    finally:
        _cleanup(pid)


# ============================================================ Phase 2: drain queue → one orchestrator turn
def test_drain_renders_one_turn_proposal_first(monkeypatch):
    """Three finishes + one proposal accumulate while the orchestrator is busy; when it frees, ONE follow-up
    turn is sent, with the pending proposal listed before the batch items."""
    from app import orchestration
    from app.state import PENTESTS
    pid = _pid()
    sent: list[str] = []

    class FakeOverseer:
        session_id = "ov-1"
        kind = "overseer"
        async def send(self, text):
            sent.append(text)

    ov = FakeOverseer()
    monkeypatch.setattr(orchestration, "live_find_by_kind", lambda p, k: ov)
    monkeypatch.setattr(orchestration, "_is_stopped", lambda sid: False)
    monkeypatch.setattr(orchestration, "live_get", lambda sid: ov)
    from app import live_agents
    monkeypatch.setattr(live_agents, "is_paused", lambda sid: False)
    monkeypatch.setattr(orchestration._budget, "orchestrator_over_budget", lambda *a, **k: False)
    try:
        # busy: items accumulate, nothing sent
        orch.set_busy(pid, True)
        orch.enqueue(pid, "agent_finished", {"digest": "d1"}, agent_id="s1")
        orch.enqueue(pid, "agent_finished", {"digest": "d2"}, agent_id="s2")
        orch.enqueue(pid, "agent_finished", {"digest": "d3"}, agent_id="s3")
        orch.create_proposal(pid, role="validator", brief="decide me", requested_by="s1")
        asyncio.run(orchestration.maybe_drain_orchestrator(PENTESTS[pid]))
        assert sent == []  # busy → no turn
        # free it → exactly one turn, proposal section before the queue batch
        orch.set_busy(pid, False)
        asyncio.run(orchestration.maybe_drain_orchestrator(PENTESTS[pid]))
        assert len(sent) == 1
        msg = sent[0]
        assert msg.index("PENDING SPAWN PROPOSALS") < msg.index("QUEUE BATCH")
        assert "decide me" in msg
        assert orch.is_busy(pid)  # a turn is now in flight
    finally:
        orch.set_busy(pid, False)
        _cleanup(pid)


def test_drain_over_budget_flushes_pending_proposals(monkeypatch):
    from app import orchestration
    from app.state import PENTESTS
    pid = _pid()
    launched = _fake_launch(monkeypatch)
    monkeypatch.setattr(orchestration, "_is_stopped", lambda sid: False)
    monkeypatch.setattr(orchestration._budget, "orchestrator_over_budget", lambda *a, **k: True)

    async def noop_pub(ev):
        return None
    monkeypatch.setattr(orchestration.bus, "publish", noop_pub)
    try:
        orch.create_proposal(pid, role="validator", brief="b", requested_by="s1", extra={"depth": 1})
        asyncio.run(orchestration.maybe_drain_orchestrator(PENTESTS[pid]))
        # over budget → the pending proposal proceeds by the normal rule (launched), decided_by=budget
        assert launched and launched[0]["role"] == "validator"
        assert orch.pending_proposals(pid) == []
    finally:
        _cleanup(pid)
