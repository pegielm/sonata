"""Shared spawn admission (active-agent cap, runaway ceiling, wrap-up band), billable-equivalent token
metering with the cache breakdown, pentest-wide overshoot handling, and the scope 'every other' rule."""

from __future__ import annotations

import asyncio
import uuid

import pytest

from app import budget as B
from app import live_agents, scope
from app.state import AGENT_META, PENTESTS, SETTINGS


class _Fake:
    kind = "agent"

    def __init__(self, sid, pid, role="vulnerability-researcher"):
        self.session_id, self.pentest_id, self.role = sid, pid, role
        self.interrupted = 0
        self.sent: list[str] = []

    async def interrupt(self):
        self.interrupted += 1

    async def send(self, t):
        self.sent.append(t)

    async def stop(self):
        pass


@pytest.fixture
def pentest():
    pid = "adm-" + uuid.uuid4().hex[:8]
    p = {"id": pid, "name": "admission", "agents": []}
    PENTESTS[pid] = p
    yield p
    PENTESTS.pop(pid, None)
    B.REG.pentests.pop(pid, None)
    for sid in [s for s, r in B.REG.sessions.items() if r["pid"] == pid]:
        B.REG.sessions.pop(sid, None)
        live_agents._REGISTRY.pop(sid, None)
        B._MIDTURN.pop(sid, None)
    for sid in [s for s, m in AGENT_META.items() if m.get("pentest_id") == pid]:
        AGENT_META.pop(sid, None)


def _agent(pid, status, *, role="vulnerability-researcher", runtime="claude", parent=None, live=True):
    sid = uuid.uuid4().hex[:12]
    B.REG.register({"session_id": sid, "pentest_id": pid, "role": role, "runtime": runtime,
                    "session_kind": "agent", "parent_id": parent})
    B.REG.sessions[sid]["status"] = status
    if live:
        live_agents._REGISTRY[sid] = _Fake(sid, pid, role)
    return sid


# ---------------------------------------------------------------- admission counting
@pytest.mark.parametrize("status,handed,counts", [
    ("running", False, True), ("running", True, True),
    ("waiting_user", True, True), ("starting", False, True),
    ("idle", False, True),            # idle without its hand-off may still work
    ("paused", False, True),
    ("idle", True, False),            # finished stage kept alive for the operator
    ("paused", True, False),
    ("done", False, False), ("error", False, False), ("stopped", False, False), ("closed", False, False),
    (None, False, True),              # unknown status: conservative
])
def test_counts_toward_cap_per_state(pentest, status, handed, counts):
    sid = _agent(pentest["id"], status)
    if handed:
        B.REG.sessions[sid]["handed_off"] = True
    assert B.counts_toward_cap(sid) is counts
    assert B.active_agent_count(pentest["id"]) == (1 if counts else 0)


def test_hand_off_signals(pentest):
    pid = pentest["id"]
    parent = _agent(pid, "idle")
    assert B.counts_toward_cap(parent)
    _agent(pid, "running", parent=parent)  # spawning a successor = hand-off
    assert not B.counts_toward_cap(parent)
    rec = _agent(pid, "idle")
    B.REG.ingest({"kind": "finding", "session_id": rec, "finding": {}})  # recorded its stage output
    assert not B.counts_toward_cap(rec)
    feeder = _agent(pid, "idle")
    B.REG.ingest({"kind": "handoff", "session_id": "rep", "from_id": feeder})  # fed the live reporter
    assert not B.counts_toward_cap(feeder)
    meta_parent = _agent(pid, "idle")
    AGENT_META["m" + meta_parent] = {"pentest_id": pid, "parent_id": meta_parent}  # AGENT_META edge only
    assert B.handed_off(meta_parent)


def test_queued_spawns_count(pentest):
    pid = pentest["id"]
    B.REG.pentest(pid)["queue"].append(("q1", None, None))
    assert B.active_agent_count(pid) == 1


def test_observed_deadlock_scenario_is_admitted(pentest):
    """10 finished (idle, handed-off) agents + 1 running skeptic spawning a validator, cap 10 → admitted."""
    pid = pentest["id"]
    pentest["max_agents"] = 10
    for _ in range(10):
        sid = _agent(pid, "idle")
        B.REG.sessions[sid]["handed_off"] = True
    _agent(pid, "running", role="skeptic")
    assert B.active_agent_count(pid) == 1
    assert B.admission_error(pentest, "validator") is None


def test_cap_refuses_when_agents_are_working(pentest):
    pid = pentest["id"]
    pentest["max_agents"] = 3
    for _ in range(3):
        _agent(pid, "running")
    err = B.admission_error(pentest, "validator")
    assert err and "Active-agent limit (3)" in err and "record your results" in err and "not" in err.lower()
    # the pentest's FIRST reporter is always admitted once, even at the cap…
    assert B.admission_error(pentest, "reporter") is None
    _agent(pid, "running", role="reporter")
    # …but only once
    assert "Active-agent limit" in (B.admission_error(pentest, "reporter") or "")


def test_runaway_ceiling_still_refuses(pentest):
    pid = pentest["id"]
    pentest["max_agents"] = 5
    assert B.total_launch_cap(pentest) == 40  # max(40, 4*5)
    pentest["max_agents"] = 20
    assert B.total_launch_cap(pentest) == 80
    pentest["max_agents"] = 5
    for _ in range(40):  # all finished & closed — none counts toward the active cap
        _agent(pid, "done", live=False)
    assert B.active_agent_count(pid) == 0
    err = B.admission_error(pentest, "validator")
    assert err and "Runaway guard" in err and "40" in err and "Record your results" in err
    assert "Runaway guard" in (B.admission_error(pentest, "reporter") or "")


def test_wrapup_band_admits_only_validator_and_reporter(pentest):
    pid = pentest["id"]
    pentest["token_budget"] = 1000
    sid = _agent(pid, "running")
    B.REG.observe(sid, 800, 0)  # 80% → ok
    assert B.admission_error(pentest, "vulnerability-researcher") is None
    B.REG.observe(sid, 860, 0)  # 86% → wrap-up band
    err = B.admission_error(pentest, "vulnerability-researcher")
    assert err and "wrap-up" in err and "record your results" in err
    assert B.admission_error(pentest, "validator") is None
    assert B.admission_error(pentest, "reporter") is None
    B.REG.observe(sid, 1000, 10)  # exhausted → nothing but the FIRST reporter (it runs on its reserve)
    assert "EXHAUSTED" in (B.admission_error(pentest, "validator") or "")
    assert B.admission_error(pentest, "reporter") is None
    _agent(pid, "running", role="reporter")  # once a reporter exists, no second one
    assert "EXHAUSTED" in (B.admission_error(pentest, "reporter") or "")


def test_spawn_callback_uses_shared_admission(pentest):
    """Server-mode spawn path: a finished-stage-heavy pentest still admits the validator (no launch here —
    the refusal path is what we check, then the admitted path reaches admit_spawn)."""
    from app import orchestration as orch

    pid = pentest["id"]
    pentest["max_agents"] = 2
    for _ in range(2):
        _agent(pid, "running")
    cb = orch.make_spawn_callback(pentest, "parent", 0, ["validator"], None)
    res = asyncio.run(cb({"role": "validator", "context": "x"}))
    assert "Active-agent limit (2)" in res["error"]


# ---------------------------------------------------------------- metering
def test_budget_tokens_weighting_and_fallback():
    # fresh 5k + write 5k×1 + read 90k×0.1 + out 1k
    assert B.budget_tokens(100_000, 1_000, cache_read=90_000, cache_write=5_000) == pytest.approx(20_000)
    assert B.budget_tokens(100_000, 1_000) == 101_000  # no breakdown → today's numbers
    SETTINGS["cache_read_weight"], SETTINGS["cache_write_weight"] = 0.5, 1.25
    try:
        assert B.budget_tokens(100_000, 0, cache_read=90_000, cache_write=4_000) == pytest.approx(
            6_000 + 5_000 + 45_000)
    finally:
        SETTINGS.pop("cache_read_weight", None)
        SETTINGS.pop("cache_write_weight", None)


def test_cost_uses_breakdown():
    # haiku-4-5: in $1, out $5 / 1M. 1M prompt = 100k fresh + 900k cache read (0.1×)
    assert B.estimate_cost(1_000_000, 0, "claude-haiku-4-5", cache_read=900_000) == pytest.approx(0.19)
    assert B.estimate_cost(1_000_000, 0, "claude-haiku-4-5", cache_write=1_000_000) == pytest.approx(1.25)
    assert B.estimate_cost(1_000_000, 0, "claude-haiku-4-5") == pytest.approx(1.0)


def test_registry_meters_budget_equivalent_and_usage_endpoint_shape(pentest):
    from app import usage_api

    pid = pentest["id"]
    pentest["agent_token_budget"] = 500_000
    sid = _agent(pid, "running")
    B.REG.sessions[sid]["model"] = "claude-haiku-4-5"
    # 6 tool calls re-reading a ~50k cached context: 300k raw input, mostly cache reads
    acts = B.REG.ingest({"kind": "usage", "session_id": sid, "in_tokens": 310_000, "out_tokens": 3_000,
                         "cache_read_tokens": 290_000, "cache_write_tokens": 15_000})
    assert acts == []  # 5k + 15k + 29k + 3k = 52k ≪ 500k
    assert B.REG.agent_state(sid) == "ok"
    snap = asyncio.run(usage_api.pentest_usage(pid))
    t = snap["tokens"]
    assert t == {"in": 310_000, "out": 3_000, "total": 313_000, "cache_read": 290_000, "cache_write": 15_000,
                 "budget_equivalent": 52_000}
    row = snap["agents"][0]
    assert row["cache_read"] == 290_000 and row["budget_equivalent"] == 52_000
    assert row["cost_usd"] == pytest.approx((5_000 + 29_000 + 18_750) / 1e6 + 3_000 * 5 / 1e6)
    # a runtime without the breakdown: metered at full weight
    sid2 = _agent(pid, "running", runtime="copilot")
    B.REG.ingest({"kind": "usage", "session_id": sid2, "in_tokens": 1_000, "out_tokens": 100})
    assert B.REG.used(B.REG.sessions[sid2]) == 1_100


def test_breakdown_counter_reset_banks(pentest):
    pid = pentest["id"]
    sid = _agent(pid, "running")
    B.REG.observe(sid, 1000, 0, cache_read=900)
    B.REG.observe(sid, 200, 0, cache_read=150)  # adapter restarted
    r = B.REG.raw(B.REG.sessions[sid])
    assert r["in"] == 1200 and r["cache_read"] == 1050


# ---------------------------------------------------------------- overshoot
def test_overshoot_three_parallel_agents_all_interrupted(pentest):
    pid = pentest["id"]
    pentest["token_budget"] = 1000
    sids = [_agent(pid, "running") for _ in range(3)]

    async def scenario():
        acts = []
        for sid in sids:
            acts += B.REG.ingest({"kind": "usage", "session_id": sid, "in_tokens": 300, "out_tokens": 0})
        # 900/1000 → wrap-up band reached on the third report: every running agent gets the wrap-up
        sends = [a for a in acts if a[0] == "send"]
        assert {a[1] for a in sends} == set(sids)
        await B.apply(acts)
        for sid in sids:  # running Claude agents: delivered mid-turn (next tool boundary), not as a new turn
            assert B._MIDTURN.get(sid) == B.WRAPUP_TEXT
            assert live_agents._REGISTRY[sid].sent == []
        assert B.take_midturn(sids[0]) == B.WRAPUP_TEXT and B.take_midturn(sids[0]) is None
        # agent 1's turn ends before a tool boundary → the wrap-up is delivered as a normal turn
        acts = B.REG.ingest({"kind": "status", "session_id": sids[1], "state": "idle"})
        assert ("deliver", sids[1], B.WRAPUP_TEXT) in acts
        await B.apply(acts)
        assert live_agents._REGISTRY[sids[1]].sent == [B.WRAPUP_TEXT]
        B.REG.ingest({"kind": "status", "session_id": sids[1], "state": "running"})
        # one agent's mid-turn report crosses 100% → every RUNNING agent of the pentest is interrupted now
        acts = B.REG.ingest({"kind": "usage", "session_id": sids[2], "in_tokens": 450, "out_tokens": 0})
        assert ("pentest_exhausted", pid) in acts
        interrupted = {a[1] for a in acts if a[0] == "interrupt"}
        assert interrupted == set(sids)
        await B.apply(acts)
        assert all(live_agents._REGISTRY[s].interrupted >= 1 for s in sids)
        assert pentest.get("spawn_paused") is True
        assert "EXHAUSTED" in (B.admission_error(pentest, "validator") or "")

    asyncio.run(scenario())


# ---------------------------------------------------------------- scope
def test_every_other_sentence_is_not_an_exclusion():
    text = "Every other host and every other port on 10.0.0.5 is out of scope."
    sc = scope.parse_scope("10.0.0.5", text)
    assert not sc.excluded_hosts and not sc.excluded_networks
    assert sc.evaluate("10.0.0.5:80").ok
    # same line after an in-scope sentence
    sc = scope.parse_scope("10.0.0.5", "In scope: 10.0.0.5 only. " + text)
    assert sc.evaluate("10.0.0.5:443").ok
    # explicit exclusions still exclude
    for t in ("exclude 10.0.0.7", "Out of scope: 10.0.0.7", "10.0.0.7 is out of scope."):
        assert "10.0.0.7" in scope.parse_scope("10.0.0.5", t).excluded_hosts, t
    assert "10.0.0.7" not in scope.parse_scope("10.0.0.5",
                                               "Any other host such as 10.0.0.7 is out of scope.").excluded_hosts


def test_server_scope_warning():
    from app import main

    target = "10.0.0.5"
    ok = {"target_address": target, "scope": "Every other host and every other port on 10.0.0.5 is out of scope."}
    assert main._scope_warning(ok) is None
    bad = {"target_address": target, "scope": "10.0.0.5 is out of scope."}
    w = main._scope_warning(bad)
    assert w and target in w
    assert main._with_scope_warning(bad)["scope_warning"] == w
    assert "scope_warning" not in main._with_scope_warning(ok)
