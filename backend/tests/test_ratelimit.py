"""Rate-limited runs: a turn that ends on the provider's rate limit backs off and resumes the SAME session, and a
run that still ends because of the limit reports `rate_limited` (non-zero exit), never `completed`.

Fakes only: the Claude turn classification is exercised on SDK message objects, the observer on a fake agent,
headless on a fake launcher wired exactly like orchestration.launch_agent (conclude + rate-limit observers)."""

from __future__ import annotations

import asyncio
import datetime as dt
import json
import time
import uuid

import pytest

from app import conclude, headless, live_agents, ratelimit
from app.headless import EngageConfig


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    monkeypatch.delenv("SONATA_RATE_LIMIT_MAX_WAIT_S", raising=False)
    ratelimit._STATE.clear()
    ratelimit._DEADLINE.clear()
    yield
    ratelimit._STATE.clear()
    ratelimit._DEADLINE.clear()
    headless.set_launch_override(None)


# ---------------------------------------------------------------------------------------------------------
# parsing the reset hint
# ---------------------------------------------------------------------------------------------------------
def _ts(y, mo, d, h, mi, tz="UTC") -> float:
    from zoneinfo import ZoneInfo

    return dt.datetime(y, mo, d, h, mi, tzinfo=ZoneInfo(tz)).timestamp()


def test_reset_time_of_day_in_the_named_zone():
    now = _ts(2026, 12, 15, 1, 0, "Europe/Berlin")
    txt = "You've hit your 5-hour limit · resets 2:50am (Europe/Berlin)"
    assert ratelimit.seconds_until_reset(txt, now) == pytest.approx(110 * 60)
    # already past today → tomorrow
    later = _ts(2026, 12, 15, 3, 0, "Europe/Berlin")
    assert ratelimit.seconds_until_reset(txt, later) == pytest.approx(23 * 3600 + 50 * 60)
    assert ratelimit.seconds_until_reset("resets 2pm (UTC)", _ts(2026, 12, 15, 13, 0)) == pytest.approx(3600)
    assert ratelimit.seconds_until_reset("limit resets Dec 16, 2am (UTC)", _ts(2026, 12, 15, 2, 0)) == \
        pytest.approx(86400)


@pytest.mark.parametrize("txt,secs", [
    ("retry after 30s", 30), ("Retry-After: 120", 120), ("please try again in 5 minutes", 300),
    ("resets in 2h 15m", 8100), ("retry after 1500ms", 1.5),
])
def test_reset_relative(txt, secs):
    assert ratelimit.seconds_until_reset(txt, 0) == pytest.approx(secs)


@pytest.mark.parametrize("txt", ["You've hit your limit", "", None, "resets 5", "model error: rate_limit"])
def test_no_reset_hint(txt):
    assert ratelimit.seconds_until_reset(txt, 0) is None


def test_wait_honours_reset_and_backoff():
    # the provider said how long: wait that (+1 s), however many hits — "retry after 5s" is 6 s, never 60 s
    assert ratelimit.wait_for("retry after 100s", 0, now=0) == pytest.approx(101)
    assert ratelimit.wait_for("retry after 5s", 0, now=0) == pytest.approx(6)
    assert ratelimit.wait_for("retry after 5s", 3, now=0) == pytest.approx(6)
    assert ratelimit.wait_for(None, 0, retry_at=1000.0, now=400.0) == pytest.approx(601)
    # a wall-clock reset time keeps the skew margin
    assert ratelimit.wait_for("resets 2:50am (UTC)", 0, now=0) >= ratelimit.MARGIN_S
    # nothing reported: 5 s, doubling per repeated hit, capped
    assert ratelimit.wait_for("no hint", 0, now=0) == 5.0
    assert ratelimit.wait_for("no hint", 2, now=0) == 20.0
    assert ratelimit.wait_for("no hint", 20, now=0) == ratelimit.UNKNOWN_CAP_S
    # a reset already in the past: the 5 s minimum, not an immediate retry
    assert ratelimit.wait_for("retry after 0s", 3, now=0) == ratelimit.MIN_WAIT_S


def test_plan_caps_by_deadline_and_max_wait(monkeypatch):
    s = ratelimit.plan("p", "s1", "rate_limit", "retry after 100s", now=1000.0)
    assert not s.gave_up and s.until == pytest.approx(1000 + 100 + 1)
    assert ratelimit.waiting("p") and "s1" in ratelimit.blocked("p")
    ratelimit.set_deadline("p", 1050.0)
    s = ratelimit.plan("p", "s1", "rate_limit", "retry after 100s", now=1000.0)
    assert s.gave_up and s.attempt == 1 and not ratelimit.waiting("p")
    monkeypatch.setenv("SONATA_RATE_LIMIT_MAX_WAIT_S", "60")
    ratelimit.set_deadline("p", None)
    assert ratelimit.plan("q", "s2", "rate_limit", "resets in 2h", now=0).gave_up
    ratelimit.clear("p", "s1")
    assert "s1" not in ratelimit.blocked("p")


# ---------------------------------------------------------------------------------------------------------
# Claude turn classification (the bug: a usage limit ended the turn as a generic `error`)
# ---------------------------------------------------------------------------------------------------------
def test_claude_turn_error_mapping():
    txt = "You've hit your 5-hour limit · resets 2:50am (Europe/Berlin)\n"
    assert live_agents.claude_turn_error("rate_limit", txt) == (
        "rate_limit", "You've hit your 5-hour limit · resets 2:50am (Europe/Berlin)")
    assert live_agents.claude_turn_error("rate_limit", "")[0] == "rate_limit"
    assert live_agents.claude_turn_error("server_error", "Overloaded")[0] == "overloaded"
    assert live_agents.claude_turn_error("authentication_failed", "x")[0] == "error"
    assert live_agents.claude_turn_error(None, "x") is None


def test_live_agent_marks_a_rate_limited_turn(monkeypatch):
    """Drive LiveAgent._run with a fake SDK client replaying the real failure: AssistantMessage(error=rate_limit,
    text "...resets 2:50am...") then ResultMessage(is_error, subtype success). The idle status must say
    rate_limit (it said `error` / `success` before), carrying the CLI's text and the RateLimitEvent reset time."""
    from claude_agent_sdk import AssistantMessage, ResultMessage, TextBlock

    try:
        from claude_agent_sdk import RateLimitEvent, RateLimitInfo
    except ImportError:  # pragma: no cover
        RateLimitEvent = RateLimitInfo = None

    msgs = []
    if RateLimitEvent is not None:
        msgs.append(RateLimitEvent(rate_limit_info=RateLimitInfo(status="rejected", resets_at=1797300000),
                                   uuid="u", session_id="cli"))
    msgs.append(AssistantMessage(content=[TextBlock(text="You've hit your 5-hour limit · resets 2:50am "
                                                         "(Europe/Berlin)")], model="<synthetic>",
                                 error="rate_limit"))
    msgs.append(ResultMessage(subtype="success", duration_ms=1, duration_api_ms=0, is_error=True, num_turns=1,
                              session_id="cli"))

    class FakeClient:
        def __init__(self, options=None, transport=None):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def query(self, text):
            pass

        async def receive_response(self):
            for m in msgs:
                yield m

        async def interrupt(self):
            pass

    import app.claude_sandbox as cs
    monkeypatch.setattr(live_agents, "ClaudeSDKClient", FakeClient)
    monkeypatch.setattr(cs, "transport_for", lambda *a, **k: None)
    from app import proc_tracker
    monkeypatch.setattr(proc_tracker, "track", lambda *a, **k: None)
    monkeypatch.setattr(proc_tracker, "find_pid", lambda *a, **k: None)

    events: list[dict] = []

    async def publish(ev):
        events.append(ev)

    async def main():
        from claude_agent_sdk import ClaudeAgentOptions

        agent = live_agents.LiveAgent("rl1", publish, ClaudeAgentOptions(), kind="agent", pentest_id=None)
        task = asyncio.create_task(agent._run())
        await agent.inbox.put("go")
        for _ in range(100):
            if any(e.get("kind") == "status" and e.get("state") == "idle" and e.get("end_reason") for e in events):
                break
            await asyncio.sleep(0.01)
        agent._stop = True
        await agent.inbox.put(None)
        await asyncio.wait_for(task, 5)

    asyncio.run(main())
    idle = [e for e in events if e.get("kind") == "status" and e.get("state") == "idle" and e.get("end_reason")]
    assert idle and idle[0]["end_reason"] == "rate_limit"
    assert "resets 2:50am" in idle[0]["end_detail"]
    if RateLimitEvent is not None:
        assert idle[0]["retry_at"] == 1797300000


# ---------------------------------------------------------------------------------------------------------
# the observer: back off, rewrite the status for the UI, resume the same session; conclude stays out of it
# ---------------------------------------------------------------------------------------------------------
class _Agent:
    def __init__(self, sid="a1", pid="p1"):
        self.session_id, self.pentest_id, self.kind = sid, pid, "agent"
        self.out: list[dict] = []
        self.sent: list[str] = []
        self._stop = False

        async def pub(ev):
            self.out.append(ev)

        self.publish = pub

    async def send(self, text):
        self.sent.append(text)

    async def interrupt(self):
        pass


def test_observer_backs_off_and_resumes_the_same_session(monkeypatch):
    monkeypatch.setattr(ratelimit, "wait_for", lambda *a, **k: 0.05)

    async def main():
        a = _Agent()
        conclude.attach(a, None)
        ratelimit.attach(a, "p1")
        await a.publish({"kind": "status", "session_id": "a1", "state": "running"})
        await a.publish({"kind": "tool_call", "session_id": "a1"})
        await a.publish({"kind": "error", "session_id": "a1", "message": "model error: rate_limit"})
        await a.publish({"kind": "status", "session_id": "a1", "state": "idle", "end_reason": "rate_limit",
                         "end_detail": "You've hit your 5-hour limit · resets 2:50am (Europe/Berlin)"})
        idle = [e for e in a.out if e.get("state") == "idle"][0]
        assert idle["end_reason"] == "rate_limit" and idle["end_detail"].startswith("retry after 0s - auto-resume")
        assert any(e.get("rate_limited") for e in a.out if e.get("kind") == "note")
        assert ratelimit.waiting("p1")
        await asyncio.sleep(0.2)
        assert a.sent == [ratelimit.RESUME_TEXT]  # resumed — NOT the conclude prompt
        assert conclude.CONCLUDE_PROMPT not in a.sent
        # the resumed turn ends normally → recovered
        await a.publish({"kind": "status", "session_id": "a1", "state": "running"})
        await a.publish({"kind": "status", "session_id": "a1", "state": "idle", "end_reason": "completed"})
        assert ratelimit.blocked("p1") == {}

    asyncio.run(main())


def test_observer_gives_up_past_the_deadline_and_stop_cancels(monkeypatch):
    async def main():
        a = _Agent("a2", "p2")
        ratelimit.attach(a, "p2")
        ratelimit.set_deadline("p2", time.time() + 10)
        await a.publish({"kind": "status", "session_id": "a2", "state": "idle", "end_reason": "rate_limit",
                         "end_detail": "resets in 3h"})
        assert not ratelimit.waiting("p2") and ratelimit.blocked("p2")["a2"]["gave_up"]
        assert "not resuming" in [e for e in a.out if e.get("state") == "idle"][0]["end_detail"]
        b = _Agent("b2", "p2")
        ratelimit.attach(b, "p2")
        ratelimit.set_deadline("p2", None)
        monkeypatch.setattr(ratelimit, "wait_for", lambda *a, **k: 0.05)
        await b.publish({"kind": "status", "session_id": "b2", "state": "idle", "end_reason": "rate_limit"})
        b._stop = True
        await b.publish({"kind": "status", "session_id": "b2", "state": "done", "end_reason": "stopped"})
        await asyncio.sleep(0.15)
        assert b.sent == []

    asyncio.run(main())


# ---------------------------------------------------------------------------------------------------------
# headless: rate_limited, never completed; a recovered run completes
# ---------------------------------------------------------------------------------------------------------
class _RLAgent:
    """A fake agent wired like orchestration.launch_agent (conclude + rate-limit observers on `publish`)."""

    def __init__(self, sid, pentest, limited_turns: int, detail: str):
        from app.state import bus

        self.session_id, self.kind, self.role = sid, "agent", "code-analysis"
        self.pentest_id = pentest["id"]
        self._pentest = pentest
        self._left = limited_turns
        self._detail = detail
        self._stop = False
        self.publish = bus.publish
        self.turns = 0

    async def stop(self):
        self._stop = True

    async def interrupt(self):
        pass

    async def send(self, text):
        asyncio.get_running_loop().create_task(self.turn())

    async def turn(self):
        from app.knowledge import knowledge
        from app.state import _outputs_dir

        self.turns += 1
        await self.publish({"kind": "status", "session_id": self.session_id, "state": "running"})
        if self._left > 0:
            self._left -= 1
            await self.publish({"kind": "error", "session_id": self.session_id, "message": "model error: rate_limit"})
            await self.publish({"kind": "status", "session_id": self.session_id, "state": "idle",
                                "end_reason": "rate_limit", "end_detail": self._detail})
            return
        row = knowledge.write_finding(_outputs_dir(self._pentest), {
            "title": "sqli", "severity": "high", "detail": "d", "location": "app.py", "status": "validated",
            "source_role": "code-analysis"})
        await self.publish({"kind": "finding", "session_id": self.session_id, "finding": row})
        await self.publish({"kind": "usage", "session_id": self.session_id, "in_tokens": 10, "out_tokens": 5})
        await self.publish({"kind": "status", "session_id": self.session_id, "state": "idle",
                            "end_reason": "completed"})


def _launcher(limited_turns: int, detail: str, made: list):
    async def launch(pentest, *, role_key=None, name=None, **kw):
        from app.live_agents import register
        from app.state import bus

        sid = uuid.uuid4().hex[:10]
        a = _RLAgent(sid, pentest, limited_turns, detail)
        conclude.attach(a, None)
        ratelimit.attach(a, pentest["id"])
        register(a)
        made.append(a)
        await bus.publish({"kind": "spawned", "session_id": sid, "pentest_id": pentest["id"], "role": role_key,
                           "name": role_key, "session_kind": "agent"})
        asyncio.get_running_loop().create_task(a.turn())
        return {"id": sid, "name": role_key, "role": role_key}

    return launch


def test_headless_rate_limited_run_is_not_completed(tmp_path, monkeypatch):
    monkeypatch.setenv("SONATA_RATE_LIMIT_MAX_WAIT_S", "1")
    made: list = []
    headless.set_launch_override(_launcher(99, "You've hit your 5-hour limit · resets 2:50am (Europe/Berlin)", made))
    res = asyncio.run(headless.run_engagement(EngageConfig(
        name="t", working_dir=str(tmp_path), out=str(tmp_path / "out"), quiescence_seconds=0.3)))
    assert res.reason == "rate_limited" and res.exit_code == 5
    summary = json.loads((tmp_path / "out" / "summary.json").read_text(encoding="utf-8"))
    assert summary["exit_reason"] == "rate_limited"
    assert next(iter(summary["rate_limited"]["sessions"].values()))["gave_up"] is True
    assert made[0].turns == 1  # no conclude turn fired into the limit


def test_headless_waits_for_the_reset_and_completes(tmp_path, monkeypatch):
    monkeypatch.setattr(ratelimit, "MARGIN_S", 0.0)
    monkeypatch.setattr(ratelimit, "MIN_WAIT_S", 0.0)
    made: list = []
    headless.set_launch_override(_launcher(1, "rate limited, retry after 1s", made))
    t0 = time.monotonic()
    res = asyncio.run(headless.run_engagement(EngageConfig(
        name="t", working_dir=str(tmp_path), out=str(tmp_path / "out"), quiescence_seconds=0.3)))
    assert res.reason == "completed" and res.exit_code == 0 and len(res.findings) == 1
    assert made[0].turns == 2 and time.monotonic() - t0 >= 1.0
    assert "rate_limited" not in json.loads((tmp_path / "out" / "summary.json").read_text(encoding="utf-8"))


def test_headless_timeout_while_backing_off_is_rate_limited(tmp_path, monkeypatch):
    monkeypatch.setattr(ratelimit, "wait_for", lambda *a, **k: 0.0)  # schedule fits ...

    def _plan(orig):
        def p(pid, sid, reason, detail, **kw):
            s = orig(pid, sid, reason, detail, **kw)
            s.until = time.time() + 3600  # ... but the resume is still pending when the deadline hits
            if s.task:
                s.task.cancel()
            return s
        return p

    monkeypatch.setattr(ratelimit, "plan", _plan(ratelimit.plan))
    made: list = []
    headless.set_launch_override(_launcher(99, "x", made))
    res = asyncio.run(headless.run_engagement(EngageConfig(
        name="t", working_dir=str(tmp_path), out=str(tmp_path / "out"), quiescence_seconds=0.3,
        timeout_minutes=0.03)))
    assert res.reason == "rate_limited" and res.exit_code == 5
