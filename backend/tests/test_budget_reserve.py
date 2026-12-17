"""P1: a budget run ended "completed" / exit 0 with the reporter never run and findings unvalidated. Now: a
configurable reserve (reserve_pct) keeps the tail of the budget for validators + the reporter, the reporter gets a
small reserve PAST exhaustion (admitted once, not interrupted until it is used), and headless reports
`budget_exhausted` with its own exit code."""

from __future__ import annotations

import asyncio
import uuid

import pytest

from app import budget as B
from app import headless
from app import live_agents
from app.state import AGENT_META, PENTESTS


@pytest.fixture
def pentest():
    pid = "br-" + uuid.uuid4().hex[:8]
    p = {"id": pid, "name": "reserve", "agents": []}
    PENTESTS[pid] = p
    yield p
    PENTESTS.pop(pid, None)
    B.REG.pentests.pop(pid, None)
    for sid in [s for s, r in B.REG.sessions.items() if r["pid"] == pid]:
        B.REG.sessions.pop(sid, None)
        live_agents._REGISTRY.pop(sid, None)
    for sid in [s for s, m in AGENT_META.items() if m.get("pentest_id") == pid]:
        AGENT_META.pop(sid, None)


def test_reserve_pct_moves_the_wrap_up_band(pentest):
    assert B.reserve_pct(pentest) == 15 and B.wrap_at(pentest) == pytest.approx(0.85)
    pentest.update(token_budget=1000, reserve_pct=20)
    assert B.wrap_at(pentest) == pytest.approx(0.80)
    B.REG.observe("w1" + pentest["id"], 810, 0, pentest["id"])
    assert B.REG.pentest_state(pentest["id"]) == "wrap-up"
    err = B.admission_error(pentest, "vulnerability-researcher")
    assert err and "80%" in err
    assert B.admission_error(pentest, "validator") is None
    assert B.admission_error(pentest, "reporter") is None
    pentest["reserve_pct"] = 999  # clamped
    assert B.reserve_pct(pentest) == 50


def test_first_reporter_is_admitted_when_exhausted_but_only_once(pentest):
    pid = pentest["id"]
    pentest["token_budget"] = 1000
    B.REG.observe("x1" + pid, 5000, 0, pid)
    assert B.REG.pentest_state(pid) == "exhausted"
    assert "EXHAUSTED" in B.admission_error(pentest, "validator")
    assert B.admission_error(pentest, "reporter") is None  # the final report still gets written
    calls = []

    async def f(sid):
        calls.append(sid)
        return {"id": "r", "name": "reporter", "role": "reporter"}

    assert asyncio.run(B.admit_spawn(pentest, None, "reporter", None, f))["id"] == "r"
    B.REG.register({"session_id": "rep" + pid, "pentest_id": pid, "role": "reporter", "runtime": "claude",
                    "session_kind": "agent"}, pentest)
    assert "EXHAUSTED" in B.admission_error(pentest, "reporter")  # a second reporter is refused
    pentest["reporter_reserve_tokens"] = 0
    B.REG.sessions.pop("rep" + pid, None)
    assert "EXHAUSTED" in B.admission_error(pentest, "reporter")  # reserve disabled


def test_running_reporter_is_not_stopped_by_exhaustion_until_its_reserve_is_spent(pentest):
    pid = pentest["id"]
    pentest.update(token_budget=1000, reporter_reserve_tokens=500)
    reg = B.Registry()
    rep, res = "rep" + pid, "res" + pid
    for sid, role in ((rep, "reporter"), (res, "vulnerability-researcher")):
        reg.register({"session_id": sid, "pentest_id": pid, "role": role, "runtime": "claude",
                      "session_kind": "agent"}, pentest)
        reg.ingest({"kind": "status", "session_id": sid, "state": "running"})
    reg.ingest({"kind": "usage", "session_id": rep, "in_tokens": 100, "out_tokens": 0})
    acts = reg.ingest({"kind": "usage", "session_id": res, "in_tokens": 950, "out_tokens": 0})
    assert ("interrupt", res, "pentest budget exhausted — this agent's turn was stopped.") in acts
    assert not any(a[0] == "interrupt" and a[1] == rep for a in acts)
    assert reg.agent_state(rep) == "wrap-up"  # running on its reserve
    acts = reg.ingest({"kind": "usage", "session_id": rep, "in_tokens": 400, "out_tokens": 0})
    assert not any(a[0] == "interrupt" for a in acts)
    acts = reg.ingest({"kind": "usage", "session_id": rep, "in_tokens": 700, "out_tokens": 0})
    assert any(a[0] == "interrupt" and a[1] == rep for a in acts)  # reserve used up


def test_exit_code_and_reason():
    assert headless._exit_code("budget_exhausted", [], None) == headless.EXIT_BUDGET_EXHAUSTED == 6
    assert headless._exit_code("budget_exhausted", [{"severity": "critical"}], "high") == 6
    assert headless._exit_code("completed", [], None) == 0
    cfg = headless.config_from_args(headless.build_arg_parser().parse_args(["--name", "x", "--reserve-pct", "20"]))
    assert cfg.reserve_pct == 20


def test_headless_marks_an_exhausted_run(tmp_path):
    """Through the headless runner with the fake runtime: the researcher blows the token budget, so the run must
    end budget_exhausted (exit 6), the final reporter must still run (on its reserve), and summary.json says so."""
    from test_headless import _FakeLauncher

    launcher = _FakeLauncher({"code-analysis": "vulnerability-researcher", "vulnerability-researcher": None,
                              "reporter": None}, finding_role="vulnerability-researcher", finding_severity="high")
    headless.set_launch_override(launcher)
    try:
        cfg = headless.EngageConfig(name="bx", mode="pentest", working_dir=str(tmp_path), token_budget=150,
                                    out=str(tmp_path / "out"), quiescence_seconds=0.3, approve="never")
        res = asyncio.run(headless.run_engagement(cfg))
    finally:
        headless.set_launch_override(None)
    assert res.reason == "budget_exhausted" and res.exit_code == 6
    b = res.summary["budget"]
    assert b["exhausted"] is True and b["exhausted_by"] == "tokens" and b["reporter_ran"] is True
    assert "Executive Summary" in (tmp_path / "out" / "report.md").read_text(encoding="utf-8")
