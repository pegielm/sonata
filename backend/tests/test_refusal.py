"""Model safety refusals are terminal for the agent: classified as `model_refusal`, never retried, never concluded,
the session ends with a clear end reason, the pipeline continues, and a headless run lists the refused sessions.

Replays the SDK messages of a real run (Anthropic's real-time safeguards flagged a validator's turn; sonata re-drove
the session six times and ran the conclude fallback into it, each refused again). Fakes only, no model calls."""

from __future__ import annotations

import asyncio
import json
import uuid

import pytest

from app import autonomy, conclude, headless, live_agents, ratelimit, refusal
from app.headless import EngageConfig

# The assistant text of the refused turn, as the Claude CLI returned it (request ids shortened).
REFUSAL_TEXT = (
    "API Error: Haiku 5.5's safeguards flagged this message. Our intentionally broad safeguards allow us to "
    "deliver more capabilities faster, but can sometimes flag legitimate cybersecurity work. Your Defense Access "
    "in the Cyber Verification Program covers defensive work, such as vulnerability triage and malware analysis. "
    "Learn more: https://support.claude.com/en/articles/14604842-real-time-cyber-safeguards-on-claude\n\n"
    "Details: `[cyber]`\n\nRequest ID: req_x\n\nMessage ID: msg_x\n")


@pytest.fixture(autouse=True)
def _clean():
    refusal.reset()
    ratelimit._STATE.clear()
    yield
    refusal.reset()
    ratelimit._STATE.clear()
    headless.set_launch_override(None)


# ---------------------------------------------------------------------------------------------------------
# classification
# ---------------------------------------------------------------------------------------------------------
def test_claude_turn_error_classifies_the_safeguard_refusal():
    reason, detail = live_agents.claude_turn_error("invalid_request", REFUSAL_TEXT)
    assert reason == "model_refusal" and "safeguards flagged this message" in detail
    # an ordinary bad request stays an error; a rate limit stays a rate limit (never a refusal)
    assert live_agents.claude_turn_error("invalid_request", "prompt is too long")[0] == "error"
    assert live_agents.claude_turn_error("rate_limit", "You've hit your limit")[0] == "rate_limit"
    assert not autonomy.is_transient("model_refusal")
    assert autonomy.classify_end_reason("model_refusal") == "model_refusal"
    assert autonomy.classify_end_reason(None, REFUSAL_TEXT) == "model_refusal"


@pytest.mark.parametrize("text", [
    REFUSAL_TEXT,
    "Error code: 400 - {'error': {'code': 'content_filter', 'message': 'The response was filtered due to the "
    "prompt triggering Azure OpenAI's content management policy.'}}",
    "BadRequestError: ResponsibleAIPolicyViolation",
    "This request violates our usage policies.",
    "content_filter: the provider's safety system refused the response",
])
def test_refusal_texts(text):
    assert refusal.is_model_refusal(text)
    assert live_agents.classify_error(RuntimeError(text))[0] == "model_refusal"


@pytest.mark.parametrize("text", ["rate limit exceeded", "Connection reset by peer", "prompt is too long",
                                  "HTTP 500 internal error", "", "the content of the filter list"])
def test_non_refusal_texts(text):
    assert not refusal.is_model_refusal(text)


def test_openai_content_filter_is_never_retried():
    from app import openai_adapter as oa

    exc = oa.ModelRefusalError("content_filter: the provider's safety system refused the response")
    assert oa.is_retryable(exc) is False
    assert live_agents.classify_error(exc)[0] == "model_refusal"


def test_watchdog_never_re_drives_a_refused_session():
    s = {"session_id": "s", "pentest_id": "p", "kind": "agent", "seen_spawn": True, "status": "idle", "ran": True,
         "contract": "do it", "end_reason": "model_refusal", "live": True, "status_ts": 0}
    assert autonomy.decide(s, {"watchdog": True}, now=10_000.0) is None


# ---------------------------------------------------------------------------------------------------------
# the Claude runtime: replayed SDK messages end the session after the refused turn
# ---------------------------------------------------------------------------------------------------------
def test_live_agent_ends_on_a_refused_turn_and_does_not_run_queued_messages(monkeypatch):
    from claude_agent_sdk import AssistantMessage, ResultMessage, TextBlock

    queries: list[str] = []

    class FakeClient:
        def __init__(self, options=None, transport=None):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def query(self, text):
            queries.append(text)

        async def receive_response(self):
            yield AssistantMessage(content=[TextBlock(text=REFUSAL_TEXT)], model="<synthetic>",
                                   error="invalid_request")
            yield ResultMessage(subtype="success", duration_ms=1, duration_api_ms=0, is_error=True, num_turns=1,
                                session_id="cli")

        async def interrupt(self):
            pass

    import app.claude_sandbox as cs
    from app import proc_tracker
    monkeypatch.setattr(live_agents, "ClaudeSDKClient", FakeClient)
    monkeypatch.setattr(cs, "transport_for", lambda *a, **k: None)
    monkeypatch.setattr(proc_tracker, "track", lambda *a, **k: None)
    monkeypatch.setattr(proc_tracker, "find_pid", lambda *a, **k: None)
    events: list[dict] = []

    async def publish(ev):
        events.append(ev)

    async def main():
        from claude_agent_sdk import ClaudeAgentOptions

        agent = live_agents.LiveAgent("rf1", publish, ClaudeAgentOptions(), kind="agent", pentest_id=None)
        await agent.inbox.put("validate the finding")
        await agent.inbox.put("[board] a teammate found something")       # a queued re-feed
        await asyncio.wait_for(agent._run(), 5)                              # ends ON ITS OWN

    asyncio.run(main())
    assert queries == ["validate the finding"]                               # the queued feed never ran
    idle = [e for e in events if e.get("kind") == "status" and e.get("state") == "idle" and e.get("end_reason")]
    assert idle and idle[-1]["end_reason"] == "model_refusal"
    done = [e for e in events if e.get("kind") == "done"]
    assert done and done[-1]["end_reason"] == "model_refusal" and "safeguards" in done[-1]["end_detail"]


# ---------------------------------------------------------------------------------------------------------
# the observer: no conclude, latched, ended, recorded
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

    async def stop(self):
        self._stop = True


def test_observer_ends_the_session_without_a_conclude_turn(monkeypatch):
    stopped: list[str] = []

    async def fake_stop(sid):
        stopped.append(sid)
        return True

    monkeypatch.setattr(live_agents, "stop_agent", fake_stop)

    async def main():
        a = _Agent("rf2", "p9")
        conclude.attach(a, None)          # wired exactly like orchestration.launch_agent
        ratelimit.attach(a, "p9")
        refusal.attach(a, "p9")
        await a.publish({"kind": "status", "session_id": "rf2", "state": "running"})
        await a.publish({"kind": "tool_call", "session_id": "rf2"})
        await a.publish({"kind": "error", "session_id": "rf2", "message": "model error: invalid_request"})
        await a.publish({"kind": "status", "session_id": "rf2", "state": "idle", "end_reason": "model_refusal",
                         "end_detail": "API Error: safeguards flagged this message"})
        await asyncio.sleep(0.05)
        return a

    a = asyncio.run(main())
    assert a.sent == []                                          # no conclude fallback, no resume
    assert stopped == ["rf2"] and live_agents.is_stopped("rf2")
    assert refusal.is_refused("rf2") and "rf2" in refusal.refused("p9")
    assert any(e.get("model_refusal") for e in a.out if e.get("kind") == "note")
    assert not ratelimit.waiting("p9")
    # the session's end is reported as the refusal, not as an operator stop
    assert live_agents.end_fields("rf2", "stopped")["end_reason"] == "model_refusal"
    assert live_agents.end_fields("other", "stopped")["end_reason"] == "stopped"


# ---------------------------------------------------------------------------------------------------------
# headless: the refused agent is listed, the run is not failed by it
# ---------------------------------------------------------------------------------------------------------
class _RefusedAgent:
    def __init__(self, sid, pentest):
        from app.state import bus

        self.session_id, self.kind, self.role = sid, "agent", "code-analysis"
        self.pentest_id = pentest["id"]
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
        self.turns += 1
        await self.publish({"kind": "status", "session_id": self.session_id, "state": "running"})
        await self.publish({"kind": "tool_call", "session_id": self.session_id, "name": "Bash", "input": {}})
        await self.publish({"kind": "error", "session_id": self.session_id,
                            "message": "model error: invalid_request"})
        reason, detail = live_agents.claude_turn_error("invalid_request", REFUSAL_TEXT)
        await self.publish({"kind": "status", "session_id": self.session_id, "state": "idle",
                            "end_reason": reason, "end_detail": detail})


def test_headless_lists_refused_sessions(tmp_path):
    made: list = []

    async def launch(pentest, *, role_key=None, name=None, **kw):
        from app.live_agents import register
        from app.state import bus

        sid = uuid.uuid4().hex[:10]
        a = _RefusedAgent(sid, pentest)
        conclude.attach(a, None)
        ratelimit.attach(a, pentest["id"])
        refusal.attach(a, pentest["id"])
        register(a)
        made.append(a)
        await bus.publish({"kind": "spawned", "session_id": sid, "pentest_id": pentest["id"], "role": role_key,
                           "name": role_key, "session_kind": "agent"})
        asyncio.get_running_loop().create_task(a.turn())
        return {"id": sid, "name": role_key, "role": role_key}

    headless.set_launch_override(launch)
    import io
    buf = io.StringIO()
    res = asyncio.run(headless.run_engagement(EngageConfig(
        name="t", working_dir=str(tmp_path), out=str(tmp_path / "out"), quiescence_seconds=0.3), log_stream=buf))
    summary = json.loads((tmp_path / "out" / "summary.json").read_text(encoding="utf-8"))
    assert summary["model_refusals"]["count"] == 1
    row = summary["model_refusals"]["sessions"][0]
    assert row["session_id"] == made[0].session_id and "safeguards" in row["detail"]
    assert made[0].turns == 1                                    # never re-driven: no conclude, no resume
    assert res.reason != "rate_limited"
    assert "REFUSED[" in buf.getvalue()
