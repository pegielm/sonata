"""Watchdog (app/autonomy.py): the pure `decide` / `decide_pentest` tables, then the tick executor against fake
live agents and a fake launcher, and the opt-in auto-resume after restart. No model calls."""

from __future__ import annotations

import asyncio
import uuid

import pytest

from app import autonomy as au

NOW = 10_000.0
P_ON = {"watchdog": True, "stall_timeout_s": 600}


@pytest.fixture(autouse=True)
def _clean():
    au.reset()
    au.set_launcher(None)
    yield
    au.reset()
    au.set_launcher(None)


def S(**kw):
    base = {"session_id": "s1", "pentest_id": "p1", "kind": "agent", "role": "attack-surface-planner",
            "status": "running", "last_ts": NOW - 10, "status_ts": NOW - 10, "seen_spawn": True, "ran": True,
            "recorded": False, "spawned": False, "live": True, "contract": "do your stage", "interventions": 0,
            "stalls": 0, "idle_nudged": False, "ran_since_nudge": False, "gave_up": False}
    base.update(kw)
    return base


@pytest.mark.parametrize("s, p, expect", [
    (S(), P_ON, None),                                                           # healthy
    (S(last_ts=NOW - 700), P_ON, "nudge"),                                       # stalled
    (S(last_ts=NOW - 700), {"watchdog": False}, None),                           # watchdog off
    (S(last_ts=NOW - 700, stalls=1, interventions=1), P_ON, "conclude"),         # second stall
    (S(last_ts=NOW - 700, stalls=1, interventions=2), P_ON, None),               # never > 2 interventions
    (S(last_ts=NOW - 700, status="waiting_user"), P_ON, None),                   # waiting on a human is fine
    (S(last_ts=NOW - 100), {"watchdog": True, "stall_timeout_s": 60}, "nudge"),  # custom timeout
    (S(kind="overseer", last_ts=NOW - 700), P_ON, None),                         # pipeline agents only
    (S(seen_spawn=False, last_ts=NOW - 700), P_ON, None),                        # unknown provenance
    (S(status="idle", status_ts=NOW - 30), P_ON, "continue"),                    # idle without outcome
    (S(status="idle", status_ts=NOW - 2), P_ON, None),                           # grace for late events
    (S(status="idle", status_ts=NOW - 30, recorded=True), P_ON, None),
    (S(status="idle", status_ts=NOW - 30, spawned=True), P_ON, None),
    (S(status="idle", status_ts=NOW - 30, contract=None), P_ON, None),           # role with no contract
    (S(status="idle", status_ts=NOW - 30, ran=False), P_ON, None),               # boot-time idle
    (S(status="done", status_ts=NOW - 30, live=False), P_ON, "give_up"),         # ended, can't be continued
    (S(status="idle", idle_nudged=True, ran_since_nudge=False, interventions=1), P_ON, None),  # still working on it
    (S(status="idle", idle_nudged=True, ran_since_nudge=True, interventions=2), P_ON, "give_up"),
    (S(status="idle", idle_nudged=True, ran_since_nudge=True, recorded=True), P_ON, None),
    (S(status="idle", gave_up=True, status_ts=NOW - 30), P_ON, None),
])
def test_decide_table(s, p, expect):
    a = au.decide(s, p, NOW)
    assert (a.kind if a else None) == expect


def R(**roles):
    return {k: {"seen": v[0], "active": v[1], "last": f"{k}-sid"} for k, v in roles.items()}


def PS(**kw):
    base = {"pentest_id": "p1", "watchdog": True, "mode": "pentest", "auto_launched": 0, "cap": 6, "can_spawn": True,
            "roles": R(**{"vulnerability-researcher": (1, 0), "validator": (2, 0)}), "reporter_auto_done": False,
            "gap_fill_on": False, "gap_fill_done": False, "gaps": []}
    base.update(kw)
    return base


@pytest.mark.parametrize("p, expect", [
    (PS(), "launch_reporter"),
    (PS(watchdog=False), None),
    (PS(mode="ctf"), None),                                                      # no reporter in CTF
    (PS(reporter_auto_done=True), None),                                         # exactly once
    (PS(roles=R(validator=(2, 1), **{"vulnerability-researcher": (1, 0)})), None),   # a validator still active
    (PS(roles=R(validator=(1, 0), skeptic=(1, 1), **{"vulnerability-researcher": (1, 0)})), None),
    (PS(roles=R(validator=(1, 0), reporter=(1, 0), **{"vulnerability-researcher": (1, 0)})), None),  # has one
    (PS(roles=R(**{"vulnerability-researcher": (1, 0)})), None),                 # no validator yet
    (PS(auto_launched=6), None),                                                 # loop guard cap
    (PS(can_spawn=False), None),                                                 # budget / cap / paused
    (PS(gap_fill_on=True, gaps=["src/auth.py"]), "gap_fill"),                    # gap-fill first
    (PS(gap_fill_on=True, gap_fill_done=True, gaps=["src/auth.py"]), "launch_reporter"),
    (PS(gap_fill_on=True, gaps=[]), "launch_reporter"),
    (PS(gap_fill_on=True, gaps=["a.py"], roles=R(**{"vulnerability-researcher": (2, 1)})), None),
])
def test_decide_pentest_table(p, expect):
    a = au.decide_pentest(p, NOW)
    assert (a.kind if a else None) == expect


def test_stage_contract_from_roles():
    planner = au.stage_contract("attack-surface-planner")
    assert "record_data" in planner and "vulnerability-researcher" in planner
    assert "skeptic" in au.stage_contract("vulnerability-researcher", skeptic=True)
    assert "spawn_agent" not in au.stage_contract("reporter")
    assert au.stage_contract(None) is None


# ---------------------------------------------------------------------------------------------------------
# Executor: tick() with fake live agents.
# ---------------------------------------------------------------------------------------------------------
class _Agent:
    def __init__(self, sid, pid, role):
        self.session_id, self.pentest_id, self.role, self.kind = sid, pid, role, "agent"
        self.sent: list[str] = []
        self.interrupted = 0
        self.stopped = False

    async def send(self, t):
        self.sent.append(t)

    async def interrupt(self):
        self.interrupted += 1

    async def stop(self):
        self.stopped = True


def _setup(tmp_path, **kw):
    from app.state import PENTESTS

    pid = uuid.uuid4().hex[:12]
    p = {"id": pid, "name": "w", "working_dir": str(tmp_path), "mode": "pentest", "agents": [], "skeptic": False,
         "autonomy": "autonomous", **kw}
    PENTESTS[pid] = p
    return p


def _spawn(p, role, live=True):
    from app import live_agents

    sid = uuid.uuid4().hex[:12]
    agent = _Agent(sid, p["id"], role)
    if live:
        live_agents.register(agent)
    asyncio.run(au.on_event({"kind": "spawned", "session_id": sid, "pentest_id": p["id"], "role": role,
                             "session_kind": "agent"}))
    return sid, agent


def _status(sid, st):
    asyncio.run(au.on_event({"kind": "status", "session_id": sid, "state": st}))


def test_tick_nudges_then_concludes_a_stalled_agent(tmp_path, monkeypatch):
    p = _setup(tmp_path, stall_timeout_s=60)
    sid, agent = _spawn(p, "attack-surface-planner")
    _status(sid, "running")
    au._S[sid]["last_ts"] -= 120
    acts = asyncio.run(au.tick())
    assert [a.kind for a in acts] == ["nudge"]
    assert agent.interrupted == 1 and agent.sent == [au.NUDGE_TEXT]
    au._S[sid]["last_ts"] -= 120
    closed = []

    async def fake_close(a, r, timeout=None):
        closed.append(a.session_id)
    monkeypatch.setattr(au, "_conclude_and_close", fake_close)

    async def tick_and_settle():
        out = await au.tick()
        await asyncio.sleep(0)
        return out

    acts = asyncio.run(tick_and_settle())
    assert [a.kind for a in acts] == ["conclude"] and closed == [sid]
    au._S[sid]["last_ts"] -= 1000
    assert asyncio.run(au.tick()) == []                       # never more than 2 interventions
    assert au.counters(p["id"])["nudges"] == 2
    from app.live_agents import _REGISTRY
    _REGISTRY.pop(sid, None)


def test_conclude_and_close_sends_conclude_prompt_then_stops():
    from app import conclude

    agent = _Agent("c1", "p", "planner")
    asyncio.run(au._conclude_and_close(agent, {"status": "idle"}, timeout=0.01))
    assert agent.sent == [conclude.CONCLUDE_PROMPT] and agent.stopped and agent.interrupted == 1


def test_tick_idle_without_outcome_continue_then_give_up(tmp_path):
    p = _setup(tmp_path)
    sid, agent = _spawn(p, "attack-surface-planner")
    _status(sid, "running")
    _status(sid, "idle")
    au._S[sid]["status_ts"] -= 60
    acts = asyncio.run(au.tick())
    assert [a.kind for a in acts] == ["continue"] and "spawn_agent" in agent.sent[0]
    _status(sid, "running")
    _status(sid, "idle")
    acts = asyncio.run(au.tick())
    assert [a.kind for a in acts] == ["give_up"]
    assert asyncio.run(au.tick()) == []
    log = [e["decision"] for e in au.read_log(p)]
    assert log == ["continue", "give_up"]
    from app.live_agents import _REGISTRY
    _REGISTRY.pop(sid, None)


def test_tick_recording_agent_is_left_alone(tmp_path):
    p = _setup(tmp_path)
    sid, agent = _spawn(p, "attack-surface-planner")
    _status(sid, "running")
    asyncio.run(au.on_event({"kind": "data", "session_id": sid, "entry": {}}))
    _status(sid, "idle")
    au._S[sid]["status_ts"] -= 60
    assert asyncio.run(au.tick()) == [] and agent.sent == []
    from app.live_agents import _REGISTRY
    _REGISTRY.pop(sid, None)


def test_tick_launches_reporter_exactly_once(tmp_path):
    p = _setup(tmp_path)
    calls = []

    async def fake_launch(pentest, *, role, context, parent_id, depth):
        calls.append((role, parent_id))
        return {"id": "rep", "name": role, "role": role}
    au.set_launcher(fake_launch)
    r, _ = _spawn(p, "vulnerability-researcher", live=False)
    v, _ = _spawn(p, "validator", live=False)
    for sid in (r, v):
        _status(sid, "running")
        asyncio.run(au.on_event({"kind": "finding", "session_id": sid, "finding": {}}))
        _status(sid, "done")
    acts = asyncio.run(au.tick())
    assert [a.kind for a in acts] == ["launch_reporter"] and calls == [("reporter", v)]
    asyncio.run(au.tick())
    assert len(calls) == 1
    assert au.counters(p["id"])["auto_launched"] == 1
    assert au.status(p["id"])["counters"]["auto_launched"] == 1


def test_tick_gap_fill_once_then_reporter(tmp_path, monkeypatch):
    p = _setup(tmp_path)
    calls = []

    async def fake_launch(pentest, *, role, context, parent_id, depth):
        calls.append((role, context))
        return {"id": "x", "name": role, "role": role}
    au.set_launcher(fake_launch)
    import app.coverage as cov
    monkeypatch.setattr(cov, "compute", lambda base: {"gaps": [{"path": "src/auth.py", "rank": 5}]})
    r, _ = _spawn(p, "vulnerability-researcher", live=False)
    v, _ = _spawn(p, "validator", live=False)
    for sid in (r, v):
        _status(sid, "running")
        asyncio.run(au.on_event({"kind": "finding", "session_id": sid, "finding": {}}))
        _status(sid, "done")
    asyncio.run(au.tick())
    asyncio.run(au.tick())
    assert [c[0] for c in calls] == ["vulnerability-researcher", "reporter"]
    assert "src/auth.py" in calls[0][1]


def test_tick_respects_auto_launch_cap(tmp_path):
    p = _setup(tmp_path, auto_launch_cap=1)
    au.bump(p["id"], "auto_launched")
    calls = []

    async def fake_launch(*a, **k):
        calls.append(1)
        return {"id": "x"}
    au.set_launcher(fake_launch)
    v, _ = _spawn(p, "validator", live=False)
    _status(v, "running")
    asyncio.run(au.on_event({"kind": "finding", "session_id": v, "finding": {}}))
    _status(v, "done")
    asyncio.run(au.tick())
    assert calls == []


def test_supervised_pentest_never_ticked(tmp_path):
    p = _setup(tmp_path, autonomy="supervised")
    sid, agent = _spawn(p, "attack-surface-planner")
    _status(sid, "running")
    au._S[sid]["last_ts"] -= 10_000
    assert asyncio.run(au.tick()) == [] and agent.sent == []
    from app.live_agents import _REGISTRY
    _REGISTRY.pop(sid, None)


# ---------------------------------------------------------------------------------------------------------
# Restart resilience (opt-in).
# ---------------------------------------------------------------------------------------------------------
def test_auto_resume_is_opt_in_and_autonomous_only(tmp_path, monkeypatch):
    from app import orchestration, resume_store
    from app.state import SETTINGS

    auto = _setup(tmp_path, spawn_delay_s=0.01)
    sup = _setup(tmp_path, autonomy="supervised")
    s_auto, s_sup = uuid.uuid4().hex[:12], uuid.uuid4().hex[:12]
    resume_store.save(s_auto, pentest_id=auto["id"], kind="agent", role="validator", token="t1")
    resume_store.save(s_sup, pentest_id=sup["id"], kind="agent", role="validator", token="t2")
    resumed = []

    async def fake_resume(sid):
        resumed.append(sid)
        return {"id": sid}
    monkeypatch.setattr(orchestration, "resume_session", fake_resume)
    try:
        SETTINGS["auto_resume_on_restart"] = False
        assert asyncio.run(au.resume_after_restart()) == [] and resumed == []
        SETTINGS["auto_resume_on_restart"] = True
        assert asyncio.run(au.resume_after_restart()) == [s_auto] and resumed == [s_auto]
    finally:
        SETTINGS["auto_resume_on_restart"] = False
        resume_store.delete(s_auto)
        resume_store.delete(s_sup)
