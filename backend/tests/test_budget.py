"""Budgets + pacing (app/budget.py): pure decisions, accounting normalisation, the spawn queue, the own-loop gate."""

from __future__ import annotations

import asyncio
import math
import time
import uuid
from types import SimpleNamespace as NS

import pytest

from app import budget as B
from app import live_agents
from app.state import PENTESTS


def _pid() -> str:
    return "bt-" + uuid.uuid4().hex[:8]


@pytest.fixture
def pentest():
    pid = _pid()
    p = {"id": pid, "name": "budget test", "agents": []}
    PENTESTS[pid] = p
    yield p
    PENTESTS.pop(pid, None)
    B.REG.pentests.pop(pid, None)
    for sid in [s for s, r in B.REG.sessions.items() if r["pid"] == pid]:
        B.REG.sessions.pop(sid, None)
        live_agents._REGISTRY.pop(sid, None)


# ---------------------------------------------------------------- pure
def test_normalize_cumulative_semantics():
    # own loop / claude / cursor / copilot: cumulative per adapter instance
    base, last = 0, 0
    for v in (100, 250, 250, 400):  # a repeated reading is a no-op (double ingestion is safe)
        base, last = B.normalize_cumulative(base, last, v)
    assert base + last == 400
    # adapter restarted (resume / rebuilt instance) → its counter drops to 0 and climbs again: bank 400
    base, last = B.normalize_cumulative(base, last, 30)
    base, last = B.normalize_cumulative(base, last, 80)
    assert base + last == 480
    # codex: a resumed thread continues from its prior TOTAL (no drop) → nothing is double counted
    base, last = 0, 0
    for v in (500, 900, 1200):
        base, last = B.normalize_cumulative(base, last, v)
    assert base + last == 1200


def test_budget_state_thresholds():
    assert B.budget_state(10, None) == "ok"
    assert B.budget_state(84, 100) == "ok"
    assert B.budget_state(85, 100) == "wrap-up"
    assert B.budget_state(99, 100) == "wrap-up"
    assert B.budget_state(100, 100) == "exhausted"
    assert B.budget_state(5, 0) == "exhausted"
    assert B.worst("ok", "wrap-up") == "wrap-up" and B.worst("exhausted", "ok") == "exhausted"


def test_slot_wait():
    now = 1000.0
    assert B.slot_wait(0, None, None, now, None) == 0
    assert B.slot_wait(2, 2, None, now, None) == math.inf
    assert B.slot_wait(1, 2, None, now, None) == 0
    assert B.slot_wait(0, None, now - 1.0, now, 3.0) == pytest.approx(2.0)
    assert B.slot_wait(0, None, now - 5.0, now, 3.0) == 0


def test_price_lookup():
    assert B.price_for("claude-sonnet-4-5-20250929") == {"in": 3.0, "out": 15.0}
    assert B.price_for("claude-opus-4-5-20251101") == {"in": 5.0, "out": 25.0}  # not opus-4's $15
    assert B.price_for("claude-opus-4-20250514") == {"in": 15.0, "out": 75.0}
    assert B.price_for("gpt-4o-mini") == {"in": 0.15, "out": 0.60}
    assert B.price_for("openai/gpt-4o-2024-08-06") == {"in": 2.50, "out": 10.0}
    for unknown in ("gpt-5-pro", "gpt-5.1", "claude-opus-4-6", "sonnet", "deepseek-chat", "", None):
        assert B.price_for(unknown) is None
    ov = {"deepseek-": {"in": 0.3, "out": 1.2}}
    assert B.price_for("deepseek-chat", ov) == {"in": 0.3, "out": 1.2}
    assert B.estimate_cost(1_000_000, 100_000, "gpt-4o") == pytest.approx(3.5)
    assert B.estimate_cost(10, 10, "mystery-model") is None


def test_limits_parse_and_max_agents():
    lim = B.limits({"max_concurrent": "2", "spawn_delay_s": 1.5, "token_budget": 0, "time_budget_min": None})
    assert lim.max_concurrent == 2 and lim.spawn_delay_s == 1.5 and lim.token_budget is None and lim.paced
    assert not B.limits({}).paced and not B.limits({}).any_budget
    from app import state

    assert B.max_agents({}) == state.MAX_AGENTS_PER_PENTEST
    assert B.max_agents({"max_agents": 3}) == 3


# ---------------------------------------------------------------- registry
def test_accounting_snapshot_and_persistence(pentest):
    pid = pentest["id"]
    pentest["token_budget"] = 10_000
    reg = B.Registry()
    reg.ingest({"kind": "spawned", "session_id": "a1" + pid, "pentest_id": pid, "role": "code-analysis",
                "name": "ca", "model": "gpt-4o", "runtime": "openai", "session_kind": "agent"})
    reg.ingest({"kind": "spawned", "session_id": "a2" + pid, "pentest_id": pid, "role": "validator",
                "name": "v", "model": "mystery", "runtime": "claude", "session_kind": "agent"})
    reg.ingest({"kind": "usage", "session_id": "a1" + pid, "in_tokens": 1000, "out_tokens": 100})
    reg.ingest({"kind": "usage", "session_id": "a1" + pid, "in_tokens": 3000, "out_tokens": 300})
    reg.ingest({"kind": "usage", "session_id": "a2" + pid, "in_tokens": 500, "out_tokens": 50})
    snap = reg.snapshot(pid)
    assert snap["tokens"] == {"in": 3500, "out": 350, "total": 3850, "cache_read": 0, "cache_write": 0,
                              "budget_equivalent": 3850}
    assert snap["cost_usd"] == pytest.approx(B.estimate_cost(3000, 300, "gpt-4o"))
    assert snap["cost_complete"] is False  # 'mystery' has no price
    assert snap["budget"]["token_budget"] == 10_000 and snap["budget"]["used_pct"] == 38.5
    assert snap["budget"]["state"] == "ok"
    assert {a["session_id"] for a in snap["agents"]} == {"a1" + pid, "a2" + pid}
    reg.flush()
    reloaded = B.Registry()  # a restart: totals come back from the doc DB
    assert reloaded.snapshot(pid)["tokens"]["total"] == 3850


def test_native_wrapup_then_interrupt_actions(pentest):
    pid = pentest["id"]
    pentest["agent_token_budget"] = 1000
    reg = B.Registry()
    sid = "n1" + pid
    reg.register({"session_id": sid, "pentest_id": pid, "runtime": "claude", "session_kind": "agent"}, pentest)
    reg.ingest({"kind": "status", "session_id": sid, "state": "running"})
    assert reg.ingest({"kind": "usage", "session_id": sid, "in_tokens": 500, "out_tokens": 0}) == []
    acts = reg.ingest({"kind": "usage", "session_id": sid, "in_tokens": 860, "out_tokens": 0})
    assert acts == [("send", sid, B.WRAPUP_TEXT)]
    acts = reg.ingest({"kind": "usage", "session_id": sid, "in_tokens": 900, "out_tokens": 120})
    assert acts and acts[0][0] == "interrupt"
    # a later turn of an exhausted native agent is interrupted again as it starts
    reg.ingest({"kind": "status", "session_id": sid, "state": "idle"})
    acts = reg.ingest({"kind": "status", "session_id": sid, "state": "running"})
    assert any(a[0] == "interrupt" for a in acts)


def test_child_gets_full_per_agent_budget_not_parents_leftover(pentest):
    """A pipeline spawn is a hand-off, not a sub-task: the next stage gets the full per-agent cap.
    (Inheriting the parent's remainder would starve later stages.)"""
    pid = pentest["id"]
    pentest["agent_token_budget"] = 1000
    reg = B.Registry()
    reg.register({"session_id": "p" + pid, "pentest_id": pid, "session_kind": "agent"}, pentest)
    reg.observe("p" + pid, 500, 0)
    child = reg.register({"session_id": "c" + pid, "pentest_id": pid, "parent_id": "p" + pid,
                          "session_kind": "agent"}, pentest)
    assert child["budget"] == 1000


def test_pentest_time_budget_exhaustion_action(pentest):
    pid = pentest["id"]
    pentest["time_budget_min"] = 1
    reg = B.Registry()
    reg.register({"session_id": "t" + pid, "pentest_id": pid, "session_kind": "agent"}, pentest)
    reg.pentest(pid)["started_at"] = time.time() - 120
    reg.pentest(pid)["active_s"] = 120.0  # ACTIVE seconds (idle time does not count)
    acts = reg.tick()
    assert ("pentest_exhausted", pid) in acts
    assert reg.tick() == []  # only once


def _status(reg, sid, pid, state, ts):
    reg.ingest({"kind": "status", "session_id": sid, "pentest_id": pid, "state": state, "ts": ts})


def test_active_time_accumulates_only_while_an_agent_runs(pentest):
    pid = pentest["id"]
    pentest["time_budget_min"] = 10
    reg = B.Registry()
    a, b = "a" + pid, "b" + pid
    for sid in (a, b):
        reg.register({"session_id": sid, "pentest_id": pid, "session_kind": "agent"}, pentest)
    t0 = 1_000_000.0
    _status(reg, a, pid, "running", t0)            # a runs 0..120
    _status(reg, b, pid, "running", t0 + 60)      # b overlaps 60..180 (counted once)
    _status(reg, a, pid, "idle", t0 + 120)
    _status(reg, b, pid, "idle", t0 + 180)        # idle from 180: 180 s active
    assert reg.active_seconds(pid, t0 + 180 + 3 * 3600) == pytest.approx(180)  # hours of idle do not count
    _status(reg, b, pid, "running", t0 + 4 * 3600)  # second burst, still running at +90 s
    assert reg.active_seconds(pid, t0 + 4 * 3600 + 90) == pytest.approx(270)
    assert reg.pentest_state(pid, t0 + 4 * 3600 + 90) == "ok" and reg.pentest_reason(pid, t0 + 4 * 3600 + 90) is None
    _status(reg, b, pid, "idle", t0 + 4 * 3600 + 450)  # 180 + 450 = 630 s > 10 min
    assert reg.pentest_state(pid) == "exhausted" and reg.pentest_reason(pid) == "time"
    snap = reg.snapshot(pid)["budget"]
    assert snap["elapsed_active_min"] == pytest.approx(10.5) and snap["state_reason"] == "time"
    assert "elapsed_min" in snap and snap["time_budget_min"] == 10


def test_state_reason_tokens_and_legacy_record_capped(pentest):
    pid = pentest["id"]
    pentest.update({"token_budget": 1000, "time_budget_min": 240})
    reg = B.Registry()
    reg.register({"session_id": "s" + pid, "pentest_id": pid, "session_kind": "agent"}, pentest)
    reg.observe("s" + pid, 900, 0)
    assert reg.pentest_state(pid) == "wrap-up" and reg.pentest_reason(pid) == "tokens"
    # a record from before the field: wall clock since start, capped at the last activity (not 'now')
    P = reg.pentest(pid)
    P.update({"legacy": True, "started_at": time.time() - 425 * 60, "last_activity": time.time() - 425 * 60 + 50 * 60})
    assert reg.active_seconds(pid) == pytest.approx(50 * 60, abs=1)
    reg.pentests[pid]["legacy"] = True
    assert reg.snapshot(pid)["budget"]["elapsed_active_min"] == pytest.approx(50, abs=0.1)


# ---------------------------------------------------------------- queue + pacing (async)
class _FakeAgent:
    kind = "agent"

    def __init__(self, sid, pid):
        self.session_id, self.pentest_id, self.role = sid, pid, "validator"

    async def interrupt(self):
        pass

    async def send(self, _t):
        pass


def _factory(pid, started):
    async def f(sid):
        started.append(sid)
        live_agents._REGISTRY[sid] = _FakeAgent(sid, pid)
        return {"id": sid, "name": "x", "role": "validator"}
    return f


def test_queue_fifo_and_release(pentest):
    pid = pentest["id"]
    pentest["max_concurrent"] = 1
    started: list[str] = []

    async def scenario():
        r1 = await B.admit_spawn(pentest, None, "validator", None, _factory(pid, started))
        r2 = await B.admit_spawn(pentest, None, "validator", "second", _factory(pid, started))
        r3 = await B.admit_spawn(pentest, None, "validator", "third", _factory(pid, started))
        assert started == [r1["id"]] and r2["pending"] and r3["pending"]
        assert B.queued_count(pid) == 2
        await asyncio.sleep(0.3)
        assert started == [r1["id"]]  # still no slot
        # the first agent picks up its task, then goes idle → its slot frees → the queue drains IN ORDER
        await B.apply(B.REG.ingest({"kind": "status", "session_id": r1["id"], "state": "running"}))
        await B.apply(B.REG.ingest({"kind": "status", "session_id": r1["id"], "state": "idle"}))
        await asyncio.sleep(0.3)
        assert started == [r1["id"], r2["id"]]
        await B.apply(B.REG.ingest({"kind": "status", "session_id": r2["id"], "state": "done"}))
        await asyncio.sleep(0.3)
        assert started == [r1["id"], r2["id"], r3["id"]] and B.queued_count(pid) == 0

    asyncio.run(scenario())


def test_boot_idle_does_not_release_slot(pentest):
    pid = pentest["id"]
    pentest["max_concurrent"] = 1
    started: list[str] = []

    async def scenario():
        r1 = await B.admit_spawn(pentest, None, "validator", None, _factory(pid, started))
        await B.admit_spawn(pentest, None, "validator", None, _factory(pid, started))
        # the adapter's start-up 'idle' (before it pulled its task) must not free the slot
        await B.apply(B.REG.ingest({"kind": "status", "session_id": r1["id"], "state": "idle"}))
        await asyncio.sleep(0.3)
        assert len(started) == 1

    asyncio.run(scenario())


def test_spawn_delay(pentest):
    pid = pentest["id"]
    pentest["spawn_delay_s"] = 0.4
    started: list[tuple[str, float]] = []

    async def f(sid):
        started.append((sid, time.monotonic()))
        return {"id": sid, "name": "x", "role": "validator"}

    async def scenario():
        await B.admit_spawn(pentest, None, "validator", None, f)
        r2 = await B.admit_spawn(pentest, None, "validator", None, f)
        assert r2.get("pending") and len(started) == 1
        await asyncio.sleep(0.8)
        assert len(started) == 2
        assert started[1][1] - started[0][1] >= 0.35

    asyncio.run(scenario())


def test_unpaced_spawn_is_immediate_and_blocked_when_exhausted(pentest):
    calls = []

    async def f(sid):
        calls.append(sid)
        return {"id": "x", "name": "x", "role": "r"}

    asyncio.run(B.admit_spawn(pentest, None, "r", None, f))
    assert calls == [None]  # unpaced: launch_agent mints the id exactly as before
    pentest["token_budget"] = 10
    B.REG.observe("ex" + pentest["id"], 50, 0, pentest["id"])
    res = asyncio.run(B.admit_spawn(pentest, None, "r", None, f))
    assert "EXHAUSTED" in res["error"] and calls == [None]


# ---------------------------------------------------------------- own-loop gate
def _own_agent(pid, sid):
    events = []

    async def publish(ev):
        events.append(ev)
    a = NS(session_id=sid, pentest_id=pid, _tok_in=0, _tok_out=0, _messages=[], publish=publish,
           _tools=[{"type": "function", "function": {"name": n}} for n in ("run_shell", "record_data")])
    return a, events


def test_own_loop_gate_noop_without_budgets(pentest):
    a, events = _own_agent(pentest["id"], "o0" + pentest["id"])
    assert asyncio.run(B.own_loop_gate(a)) is True and not events and not a._messages
    assert B.tools_for(a) is a._tools and B.deny_tool(a, "run_shell") is None


def test_own_loop_gate_wrapup_final_stop(pentest):
    pid = pentest["id"]
    pentest["agent_token_budget"] = 1000
    sid = "o1" + pid
    B.REG.register({"session_id": sid, "pentest_id": pid, "runtime": "openai", "session_kind": "agent"}, pentest)
    a, events = _own_agent(pid, sid)
    a._tok_in = 100
    assert asyncio.run(B.own_loop_gate(a)) is True and not a._messages
    a._tok_in = 870
    assert asyncio.run(B.own_loop_gate(a)) is True and a._messages[-1]["content"] == B.WRAPUP_TEXT
    assert asyncio.run(B.own_loop_gate(a)) is True and len(a._messages) == 1  # wrap-up only once
    a._tok_in, a._tok_out = 950, 100
    assert asyncio.run(B.own_loop_gate(a)) is True  # ONE final step …
    assert a._messages[-1]["content"] == B.FINAL_TEXT
    assert [t["function"]["name"] for t in B.tools_for(a)] == ["record_data"]
    assert B.deny_tool(a, "run_shell").startswith("DENIED") and B.deny_tool(a, "record_data") is None
    assert asyncio.run(B.own_loop_gate(a)) is False  # … then no more model calls
    assert any("turn ended" in e.get("message", "") for e in events)


def test_verdict_tools_are_recording_and_wrap_up_band_is_not_exhausted(pentest):
    assert {"skeptic_verdict", "retest_verdict"} <= B.RECORDING_TOOLS
    pid = pentest["id"]
    pentest["agent_token_budget"] = 100
    sid = "ta" + pid
    B.REG.register({"session_id": sid, "pentest_id": pid, "session_kind": "agent"}, pentest)
    B.REG.observe(sid, 90, 0)
    assert B.REG.agent_state(sid) != "exhausted"  # wrap-up band: a conclude-fallback turn may still run
    B.REG.observe(sid, 100, 5)
    assert B.REG.agent_state(sid) == "exhausted"


def test_purge_pentest_deletes_persisted_usage_doc():
    from app.db import db

    pid = _pid()
    db.put("usage", pid, {"tokens": 1})
    B.REG.pentests[pid] = {"pid": pid}
    B.purge_pentest(pid)
    assert pid not in B.REG.pentests
    assert db.get("usage", pid) is None


def test_budget_stopped_agent_is_not_an_error(monkeypatch):
    # A budget-interrupted Claude turn ends with ResultMessage subtype error_during_execution: live_agents
    # reports it as 'budget' (UI: "Budget used up"), not 'error', whenever the budget has stopped the agent.
    from app import budget, live_agents
    monkeypatch.setattr(budget.REG, "agent_state", lambda sid: "exhausted" if sid == "spent" else "ok")
    assert live_agents._budget_stopped("spent") is True
    assert live_agents._budget_stopped("fine") is False

    def boom(_sid):
        raise RuntimeError("registry unavailable")
    monkeypatch.setattr(budget.REG, "agent_state", boom)
    assert live_agents._budget_stopped("spent") is False
