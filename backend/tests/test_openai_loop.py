"""Own-loop runtime (openai_adapter): pure helpers + the agent loop driven by a FAKE async client.

No network: the adapter only builds a real AsyncOpenAI when `_client` is None, so each test injects a stub
whose `chat.completions.create` replays a script (an exception to raise, a list of stream chunks, or a
string for a non-streaming summarize call).
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace as NS

import httpx
import openai
import pytest

from app import openai_adapter as oa
from app.openai_adapter import OpenAIAgent

_REQ = httpx.Request("POST", "http://fake.local/v1/chat/completions")


# ---------------------------------------------------------------- fake client
def _delta(content=None, tool_calls=None):
    return NS(usage=None, choices=[NS(delta=NS(content=content, tool_calls=tool_calls, reasoning_content=None))])


def text_reply(text):
    return [_delta(content=text), NS(usage=NS(prompt_tokens=100, completion_tokens=5), choices=[])]


def tool_reply(call_id, name, args):
    tc = NS(index=0, id=call_id, function=NS(name=name, arguments=args))
    return [_delta(tool_calls=[tc])]


class _Stream:
    def __init__(self, chunks):
        self._chunks = chunks

    def __aiter__(self):
        return self._gen()

    async def _gen(self):
        for c in self._chunks:
            if isinstance(c, BaseException):
                raise c
            yield c

    async def close(self):
        pass


class FakeClient:
    def __init__(self, script):
        self.script = list(script)
        self.calls: list[dict] = []
        self.chat = NS(completions=NS(create=self._create))

    async def _create(self, **kw):
        self.calls.append({**kw, "messages": [dict(m) for m in kw.get("messages", [])]})
        item = self.script.pop(0)
        if isinstance(item, BaseException):
            raise item
        if kw.get("stream"):
            return _Stream(item)
        return NS(choices=[NS(message=NS(content=item))])


def _status_err(cls, code, msg, body=None, headers=None):
    return cls(msg, response=httpx.Response(code, request=_REQ, headers=headers or {}), body=body)


def make_agent(tmp_path, script, **kw):
    events: list[dict] = []

    async def publish(ev):
        events.append(ev)

    a = OpenAIAgent("s-test", publish, system_prompt="SYS", model="deepseek-chat", base_url="http://fake.local",
                    api_key="k", cwd=str(tmp_path), pentest_id=None, role=None, **kw)
    a._client = FakeClient(script)
    return a, events


@pytest.fixture(autouse=True)
def _no_backoff(monkeypatch):
    monkeypatch.setattr(oa, "_RETRY_BASE", 0.0)


# ---------------------------------------------------------------- loop tests
def test_transient_error_is_retried_and_turn_completes(tmp_path):
    a, events = make_agent(tmp_path, [openai.APIConnectionError(request=_REQ), text_reply("done")])
    a._messages.append({"role": "user", "content": "go"})
    asyncio.run(a._agent_turn())
    assert len(a._client.calls) == 2
    assert a._messages[-1] == {"role": "assistant", "content": "done"}
    assert any(e["kind"] == "note" and "retry 1/" in e["message"] for e in events)


def test_stream_drop_midway_is_retried(tmp_path):
    dropped = [_delta(content="par"), httpx.RemoteProtocolError("peer closed connection")]
    a, _ = make_agent(tmp_path, [dropped, text_reply("whole answer")])
    a._messages.append({"role": "user", "content": "go"})
    asyncio.run(a._agent_turn())
    assert a._messages[-1]["content"] == "whole answer"  # the partial stream was discarded, not stitched


def test_malformed_tool_json_returns_error_and_does_not_execute(tmp_path):
    a, events = make_agent(tmp_path, [tool_reply("c1", "report_finding", '{"title": "x",'), text_reply("ok")])
    called = []

    async def spy(args):
        called.append(args)
        return "should not run"

    a._handlers["report_finding"] = spy
    a._messages.append({"role": "user", "content": "go"})
    asyncio.run(a._agent_turn())
    assert called == []
    tool_msg = next(m for m in a._messages if m.get("role") == "tool")
    assert tool_msg["tool_call_id"] == "c1"
    assert tool_msg["content"].startswith("ERROR: arguments were not valid JSON:")
    assert "Re-send the call with valid JSON." in tool_msg["content"]
    res = next(e for e in events if e["kind"] == "tool_result")
    assert res["is_error"] is True
    assert a._messages[-1]["content"] == "ok"  # the model got the error and the turn carried on


def test_non_retryable_error_keeps_session_alive(tmp_path):
    auth = _status_err(openai.AuthenticationError, 401, "invalid api key")
    a, events = make_agent(tmp_path, [auth, text_reply("second works")])

    async def scenario():
        await a.start("first")
        await _wait(lambda: any(e["kind"] == "error" for e in events))
        await _wait(lambda: _last_status(events) == "idle")
        await a.send("again")
        await _wait(lambda: a._messages[-1].get("content") == "second works")
        await a.stop()
        await a._task

    asyncio.run(scenario())
    err = next(e for e in events if e["kind"] == "error")
    assert "session still alive" in err["message"]
    assert len(a._client.calls) == 2  # auth error was NOT retried


def test_context_length_error_compacts_once_and_retries(tmp_path):
    ctx_err = _status_err(openai.BadRequestError, 400, "This model's maximum context length is 65536 tokens",
                          body={"error": {"code": "context_length_exceeded"}})
    a, _ = make_agent(tmp_path, [ctx_err, "SUMMARY OF WORK", text_reply("done")])
    a._messages += [{"role": "user", "content": "ORIGINAL TASK"},
                    {"role": "assistant", "content": "working"},
                    {"role": "user", "content": "more"}]
    asyncio.run(a._agent_turn())
    assert a._messages[0]["content"] == "SYS"
    assert a._messages[1] == {"role": "user", "content": "ORIGINAL TASK"}  # task preserved verbatim
    assert "SUMMARY OF WORK" in a._messages[2]["content"]
    assert a._messages[-1]["content"] == "done"


def test_step_cap_wrapup_note_and_repeat_nudge(tmp_path, monkeypatch):
    monkeypatch.setattr(oa, "_STEP_CEILING", 3)  # the anti-runaway backstop (default when no max_turns override)
    script = [tool_reply(f"c{i}", "list_dir", '{"path": "."}') for i in range(3)]
    a, events = make_agent(tmp_path, script)
    a._messages.append({"role": "user", "content": "go"})
    asyncio.run(a._agent_turn())
    # wrap-up instruction injected before the last _WRAPUP_STEPS model calls
    assert any(m.get("role") == "user" and m["content"] == oa._WRAPUP_MSG for m in a._client.calls[1]["messages"])
    assert any(e["kind"] == "note" and "step limit reached" in e["message"] for e in events)
    tools = [m["content"] for m in a._messages if m.get("role") == "tool"]
    assert "identical call 3 times" not in tools[1]
    assert tools[2].endswith(oa._REPEAT_NUDGE)


def test_max_steps_uncapped_by_default_and_honours_max_turns_override(tmp_path, monkeypatch):
    from app import state
    a, _ = make_agent(tmp_path, [])
    # No pentest / no override → the high anti-runaway backstop, NOT a hidden 50-step cap.
    a.pentest_id = None
    assert a._max_steps() == oa._STEP_CEILING
    assert oa._STEP_CEILING > 50  # the whole point: own-loop is not silently stopped at 50
    # An explicit per-pentest max_turns override (the UI knob) is obeyed, mirroring the Claude runtime.
    monkeypatch.setitem(state.PENTESTS, "p-mt", {"id": "p-mt", "max_turns": 7})
    a.pentest_id = "p-mt"
    assert a._max_steps() == 7
    # A non-positive / absent override is ignored → backstop.
    monkeypatch.setitem(state.PENTESTS, "p-zero", {"id": "p-zero", "max_turns": 0})
    a.pentest_id = "p-zero"
    assert a._max_steps() == oa._STEP_CEILING


def test_fork_carries_reasoning_effort_and_own_resume_handle(tmp_path):
    a, _ = make_agent(tmp_path, [], reasoning_effort="high", record_resume=lambda **_k: None)
    a._prov_log.append("real output")
    f = a.fork("s-fork")
    assert f.reasoning_effort == "high"
    assert f._record_resume is not None and f._record_resume is not a._record_resume
    assert f._prov_log == ["real output"]


def test_edit_file_and_glob_follow_existing_grants(tmp_path):
    from app.roles import ROLES
    for role in ROLES.values():
        a = OpenAIAgent("s", lambda _e: None, system_prompt="", model="m", base_url="u", api_key="k",
                        cwd=str(tmp_path), pentest_id=None, role=role)
        assert ("edit_file" in a._handlers) == ("write_file" in a._handlers), role.key
        assert "glob" in a._handlers and "read_file" in a._handlers


def test_record_finding_result_includes_id(tmp_path):
    from app.roles import ROLES, TOOL_REPORT_FINDING
    role = next(r for r in ROLES.values() if TOOL_REPORT_FINDING in r.tools)
    a, _ = make_agent(tmp_path, [])
    a2 = OpenAIAgent("s", a.publish, system_prompt="", model="m", base_url="u", api_key="k", cwd=str(tmp_path),
                     pentest_id=None, role=role, record_finding=lambda f: {**f, "id": "finding-sqli-login"})
    out = asyncio.run(a2._handlers["report_finding"]({"title": "SQLi", "severity": "high", "detail": "d",
                                                             "impact": "db read", "reproduction": "Setup: -\nRun: curl"}))
    assert "id finding-sqli-login" in out


async def _wait(cond, timeout=5.0):
    loop = asyncio.get_running_loop()
    end = loop.time() + timeout
    while not cond():
        if loop.time() > end:
            raise AssertionError("condition not met in time")
        await asyncio.sleep(0.01)


def _last_status(events):
    st = [e["state"] for e in events if e["kind"] == "status"]
    return st[-1] if st else None


# ---------------------------------------------------------------- pure helpers
def test_scrub_env_patterns():
    env = {"PATH": "/bin", "HOME": "/h", "TEMP": "/t", "HTTP_PROXY": "p", "LANG": "C",
           "OPENAI_API_KEY": "x", "openai_base_url": "x", "MY_SERVICE_TOKEN": "x", "DB_PASSWORD_X": "x",
           "AWS_REGION": "x", "GH_TOKEN": "x", "GITHUB_TOKEN": "x", "ANTHROPIC_MODEL": "x", "DEEPSEEK_X": "x",
           "GEMINI_Y": "x", "STRIPE_SECRET": "x", "SOME_KEY": "x"}
    out = oa.scrub_env(env)
    assert set(out) == {"PATH", "HOME", "TEMP", "HTTP_PROXY", "LANG"}
    assert env["OPENAI_API_KEY"] == "x"  # input not mutated
    assert set(oa.SCRUB_ENV_PATTERNS) >= {"*_KEY", "*_TOKEN", "*_SECRET", "*PASSWORD*", "ANTHROPIC_*", "OPENAI_*",
                                          "DEEPSEEK_*", "GEMINI_*", "GITHUB_TOKEN", "GH_TOKEN", "AWS_*"}


def test_is_retryable_classification():
    assert oa.is_retryable(openai.APIConnectionError(request=_REQ))
    assert oa.is_retryable(openai.APITimeoutError(request=_REQ))
    assert oa.is_retryable(_status_err(openai.RateLimitError, 429, "slow down"))
    assert oa.is_retryable(_status_err(openai.InternalServerError, 503, "overloaded"))
    assert oa.is_retryable(httpx.ReadError("dropped"))
    assert not oa.is_retryable(_status_err(openai.RateLimitError, 429, "quota",
                                           body={"error": {"code": "insufficient_quota"}}))
    assert not oa.is_retryable(_status_err(openai.AuthenticationError, 401, "bad key"))
    assert not oa.is_retryable(_status_err(openai.BadRequestError, 400, "bad"))
    assert not oa.is_retryable(ValueError("bug"))
    assert not oa.is_retryable(asyncio.CancelledError())


def test_context_length_detection():
    assert oa.is_context_length_error(_status_err(openai.BadRequestError, 400, "maximum context length exceeded"))
    assert not oa.is_context_length_error(_status_err(openai.BadRequestError, 400, "invalid tool schema"))
    assert not oa.is_context_length_error(openai.APIConnectionError(request=_REQ))


def test_retry_after_and_backoff():
    assert oa.retry_after_seconds(_status_err(openai.RateLimitError, 429, "x", headers={"retry-after": "7"})) == 7.0
    assert oa.retry_after_seconds(_status_err(openai.RateLimitError, 429, "x", headers={"retry-after-ms": "1500"})) == 1.5
    assert oa.retry_after_seconds(_status_err(openai.RateLimitError, 429, "x", headers={"retry-after": "9999"})) == 120.0
    assert oa.retry_after_seconds(ValueError()) is None
    assert oa.backoff_delays(4, base=1.0, rng=lambda: 1.0) == [1.0, 2.0, 4.0]
    assert oa.backoff_delays(4, base=1.0, rng=lambda: 0.0) == [0.5, 1.0, 2.0]
    assert oa.backoff_delays(3, base=100.0, cap=30.0, rng=lambda: 1.0) == [30.0, 30.0]


def test_parse_tool_args_and_error_flag():
    assert oa.parse_tool_args('{"a": 1}') == ({"a": 1}, None)
    assert oa.parse_tool_args("") == ({}, None)
    args, err = oa.parse_tool_args('{"a": ')
    assert args is None and err.startswith("ERROR: arguments were not valid JSON:")
    assert oa.parse_tool_args("[1]")[0] is None
    for s in ("ERROR: x", "DENIED by operator: no", "REFUSED: read-only"):
        assert oa.is_error_result(s)
    assert not oa.is_error_result("(exit 0)\nok")


def _call(cid, name, args):
    return {"id": cid, "type": "function", "function": {"name": name, "arguments": args}}


def test_provenance_counts_only_execution_output(tmp_path):
    msgs = [
        {"role": "system", "content": "s"},
        {"role": "assistant", "content": None, "tool_calls": [
            _call("c1", "run_shell", '{"command": "cat flag"}'),
            _call("c2", "record_data", '{"kind": "note", "title": "t", "body": "FLAG{typed}"}'),
            _call("c3", "read_board", "{}"),
            _call("c4", "read_file", '{"path": "outputs/work/notes.md"}'),
            _call("c5", "read_file", '{"path": "src/secret.txt"}'),
            _call("c6", "ask_user", '{"question": "flag?"}'),
        ]},
        {"role": "tool", "tool_call_id": "c1", "content": "FLAG{from_shell}"},
        {"role": "tool", "tool_call_id": "c2", "content": "Recorded note FLAG{typed}"},
        {"role": "tool", "tool_call_id": "c3", "content": "teammate: FLAG{board}"},
        {"role": "tool", "tool_call_id": "c4", "content": "FLAG{planted}"},
        {"role": "tool", "tool_call_id": "c5", "content": "FLAG{target_file}"},
        {"role": "tool", "tool_call_id": "c6", "content": "FLAG{operator_said}"},
    ]
    txt = oa.provenance_text(msgs, tmp_path)
    assert "FLAG{from_shell}" in txt and "FLAG{target_file}" in txt
    for bad in ("FLAG{typed}", "FLAG{board}", "FLAG{planted}", "FLAG{operator_said}"):
        assert bad not in txt
    # same rule without a root (string normalisation)
    assert "FLAG{planted}" not in oa.provenance_text(msgs)


def test_flag_typed_into_note_does_not_self_verify(tmp_path):
    from app.flag_gate import CANDIDATE, VERIFIED, verify_flag
    a, _ = make_agent(tmp_path, [])
    a._messages += [
        {"role": "assistant", "content": None, "tool_calls": [_call("c1", "write_board", '{"text": "x"}')]},
        {"role": "tool", "tool_call_id": "c1", "content": "Posted 'FACT: flag is CTF{abc123def}'."},
    ]
    assert verify_flag("CTF{abc123def}", a._raw_output())[0] == CANDIDATE
    a._record_provenance("shell said CTF{abc123def}")  # the full pre-clip log counts
    assert verify_flag("CTF{abc123def}", a._raw_output())[0] == VERIFIED


def test_elide_old_tool_results_keeps_newest_and_pairing():
    msgs = [{"role": "system", "content": "s"}]
    for i in range(10):
        msgs.append({"role": "assistant", "content": None, "tool_calls": [_call(f"c{i}", "run_shell", "{}")]})
        body = f"out{i} " + "x" * 1000 + ("\nFull output saved to outputs/work/s/tool-output/a.log (use …)" if i == 0 else "")
        msgs.append({"role": "tool", "tool_call_id": f"c{i}", "content": body})
    new, saved = oa.elide_old_tool_results(msgs, keep_last=6)
    tools = [m for m in new if m["role"] == "tool"]
    assert saved > 3000
    assert all(t["content"].startswith("[tool output elided to save context") for t in tools[:4])
    assert all(t["content"].startswith(f"out{i + 4}") for i, t in enumerate(tools[4:]))
    assert "Full output saved to outputs/work/s/tool-output/a.log" in tools[0]["content"]
    assert [t["tool_call_id"] for t in tools] == [f"c{i}" for i in range(10)]
    assert msgs[2]["content"].startswith("out0")  # input not mutated
    assert oa.elide_old_tool_results(new, keep_last=6)[1] == 0  # idempotent


def test_build_summary_input_keeps_recent_task_and_ids():
    msgs = [{"role": "system", "content": "SYS"}, {"role": "user", "content": "THE ORIGINAL TASK"}]
    msgs.append({"role": "tool", "tool_call_id": "x", "content": "Recorded finding 'a' (high) — id finding-old-sqli."})
    for i in range(200):
        msgs.append({"role": "assistant", "content": f"msg {i:03d} " + "y" * 200})
    out = oa.build_summary_input(msgs, max_chars=5000)
    assert "THE ORIGINAL TASK" in out
    assert "msg 199" in out and "msg 000" not in out  # newest kept, oldest dropped
    assert "finding-old-sqli" in out  # the id survives even though its message was dropped
    assert "older messages omitted" in out
    assert len(out) < 6000


def test_guard_context_elides_before_compacting(tmp_path, monkeypatch):
    from app import state
    monkeypatch.setitem(state.SETTINGS, "auto_compact", True)
    monkeypatch.setitem(state.SETTINGS, "auto_compact_at", 0.5)
    monkeypatch.setattr(oa, "_context_max", lambda _m: 10_000)
    a, events = make_agent(tmp_path, [])
    for i in range(10):
        a._messages.append({"role": "assistant", "content": None, "tool_calls": [_call(f"c{i}", "run_shell", "{}")]})
        a._messages.append({"role": "tool", "tool_call_id": f"c{i}", "content": "z" * 2000})
    asyncio.run(a._guard_context())  # ~6.7k est tokens ≥ 50% → elision brings it under; no compaction call
    assert a._client.calls == []
    assert sum(1 for m in a._messages if str(m.get("content", "")).startswith("[tool output elided")) == 4


def test_durable_pause_holds_a_redelivered_message_until_resume(tmp_path):
    """pause() must make the _run loop PARK at the turn gate so a message delivered while paused (a budget
    wrap-up, a conclude nudge, a board broadcast) does NOT start a fresh turn (the own-loop re-feed case).
    resume() releases the held message."""
    async def scenario():
        a, events = make_agent(tmp_path, [text_reply("first"), text_reply("second")])

        async def run_states():
            return [e for e in events if e.get("kind") == "status"]

        await a.start("go-1")
        # let turn 1 run to completion (idle)
        for _ in range(200):
            if a._messages and a._messages[-1] == {"role": "assistant", "content": "first"}:
                break
            await asyncio.sleep(0.01)
        assert a._messages[-1] == {"role": "assistant", "content": "first"}

        # freeze, then deliver a re-feed
        await a.pause()
        assert a._paused is True
        await a.send("go-2")  # would normally start turn 2
        await asyncio.sleep(0.1)  # give the loop a chance to (wrongly) run it
        assert a._messages[-1] == {"role": "assistant", "content": "first"}, "paused agent ran a held message"
        assert len(a._client.calls) == 1, "a second model call happened while paused"

        # resume → the held message now runs
        await a.resume()
        assert a._paused is False
        for _ in range(200):
            if a._messages and a._messages[-1] == {"role": "assistant", "content": "second"}:
                break
            await asyncio.sleep(0.01)
        assert a._messages[-1] == {"role": "assistant", "content": "second"}, "resume did not release the message"
        assert len(a._client.calls) == 2

        await a.stop()
        if a._task:
            try:
                await asyncio.wait_for(a._task, timeout=1)
            except (asyncio.TimeoutError, asyncio.CancelledError):
                pass

    asyncio.run(scenario())


def _reason_tool_reply(call_id, name, args, reasoning):
    """A streamed tool-call that ALSO carries reasoning_content (DeepSeek thinking mode)."""
    tc = NS(index=0, id=call_id, function=NS(name=name, arguments=args))
    return [NS(usage=None, choices=[NS(delta=NS(content=None, tool_calls=[tc], reasoning_content=reasoning))])]


async def _drain_task(a):
    await a.stop()
    if a._task:
        try:
            await asyncio.wait_for(a._task, timeout=2)
        except (asyncio.TimeoutError, asyncio.CancelledError):
            pass


def test_stop_while_paused_completes_promptly(tmp_path):
    """a paused own-loop agent holding a delivered message, then stopped, must finish at once — its
    _run finally runs (done event), not hang forever at the pause gate."""
    async def scenario():
        a, events = make_agent(tmp_path, [text_reply("first")])
        await a.start("go-1")
        for _ in range(200):
            if a._messages and a._messages[-1] == {"role": "assistant", "content": "first"}:
                break
            await asyncio.sleep(0.01)
        await a.pause()
        await a.send("held")          # parked at the gate
        await asyncio.sleep(0.05)
        await a.stop()                # must release the gate
        await asyncio.wait_for(a._task, timeout=2)   # must finish promptly
        assert any(e.get("kind") == "done" for e in events)
        # the freeze set/gate are cleared at session end.
        assert not oa.live_agents.is_paused(a.session_id)
        assert a.session_id not in oa.live_agents._RESUME_EVTS

    asyncio.run(scenario())


def test_held_messages_delivered_once_in_order_on_resume(tmp_path):
    """messages delivered while paused are held and then run, in order, exactly once."""
    async def scenario():
        a, _ = make_agent(tmp_path, [text_reply("a1"), text_reply("a2"), text_reply("a3")])
        await a.start("m1")
        for _ in range(200):
            if a._messages and a._messages[-1] == {"role": "assistant", "content": "a1"}:
                break
            await asyncio.sleep(0.01)
        await a.pause()
        await a.send("m2")
        await a.send("m3")
        await asyncio.sleep(0.05)
        assert len(a._client.calls) == 1  # nothing ran while paused
        await a.resume()
        for _ in range(300):
            if a._messages and a._messages[-1] == {"role": "assistant", "content": "a3"}:
                break
            await asyncio.sleep(0.01)
        # both held messages ran, once each, in order
        user_msgs = [m["content"] for m in a._messages if m.get("role") == "user"]
        assert user_msgs == ["m1", "m2", "m3"]
        assert len(a._client.calls) == 3
        await _drain_task(a)

    asyncio.run(scenario())


def test_deepseek_reasoning_content_echoed_back_in_tool_loop(tmp_path):
    """for DeepSeek, the assistant's reasoning_content from a tool-calling turn must be stored on the
    message AND sent back on the next request (else the API 400s in thinking mode with tools)."""
    a, _ = make_agent(tmp_path, [_reason_tool_reply("c1", "list_dir", '{"path": "."}', "let me look"),
                                 text_reply("done")])
    assert a._is_deepseek is True  # model=deepseek-chat
    a._messages.append({"role": "user", "content": "go"})
    asyncio.run(a._agent_turn())
    asst = next(m for m in a._messages if m.get("role") == "assistant" and m.get("tool_calls"))
    assert asst.get("reasoning_content") == "let me look"
    # the SECOND model call carried that reasoning_content back in the history
    second_call_msgs = a._client.calls[1]["messages"]
    assert any(m.get("reasoning_content") == "let me look" for m in second_call_msgs)


def test_non_deepseek_does_not_attach_reasoning_content(tmp_path):
    """reasoning_content is a DeepSeek-specific message field — never sent to a plain OpenAI provider."""
    async def _pub(_e):
        return None
    a = OpenAIAgent("s-gpt", _pub, system_prompt="SYS", model="gpt-4o",
                    base_url="http://openai.local", api_key="k", cwd=str(tmp_path), pentest_id=None, role=None)
    a._client = FakeClient([_reason_tool_reply("c1", "list_dir", '{"path": "."}', "thinking"),
                            text_reply("done")])
    assert a._is_deepseek is False
    a._messages.append({"role": "user", "content": "go"})
    asyncio.run(a._agent_turn())
    asst = next(m for m in a._messages if m.get("role") == "assistant" and m.get("tool_calls"))
    assert "reasoning_content" not in asst


def test_reasoning_tokens_surfaced_in_usage(tmp_path):
    """usage.completion_tokens_details.reasoning_tokens is surfaced on the usage event."""
    chunk = NS(usage=NS(prompt_tokens=100, completion_tokens=40,
                        completion_tokens_details={"reasoning_tokens": 25}), choices=[])
    a, events = make_agent(tmp_path, [[_delta(content="hi"), chunk]])
    a._messages.append({"role": "user", "content": "go"})
    asyncio.run(a._agent_turn())
    usage_evs = [e for e in events if e["kind"] == "usage" and "reasoning_tokens" in e]
    assert usage_evs and usage_evs[-1]["reasoning_tokens"] == 25


def test_run_powershell_execution_path_rechecks_setting(tmp_path, monkeypatch):
    """run_powershell re-checks the operator setting AT EXECUTION TIME, not only at tool-list build —
    so turning it off mid-session (or a resumed history that still carries the tool) refuses the call."""
    from app import state
    a, _ = make_agent(tmp_path, [])
    monkeypatch.setattr(oa, "_POWERSHELL", r"C:\\pwsh.exe")
    _tools, handlers = a._build_tools()
    if "run_powershell" not in handlers:
        pytest.skip("run_powershell handler not built in this environment")
    monkeypatch.setitem(state.SETTINGS, "powershell_tool", False)
    out = asyncio.run(handlers["run_powershell"]({"command": "Get-ChildItem"}))
    assert out.startswith("ERROR:") and "disabled" in out


def test_run_powershell_tool_gated_to_windows_host_and_not_sandboxed(tmp_path, monkeypatch):
    """The separate run_powershell tool is offered only on a Windows host that has pwsh/powershell, with the
    operator setting on, and NOT while the pentest runs in the Docker (Linux) sandbox — isolation disables it.
    run_shell is unaffected."""
    from app.roles import ROLES
    import app.state as state
    role = ROLES["validator"]  # a role that gets the shell capability

    def handlers():
        a = OpenAIAgent("s", lambda e: None, system_prompt="", model="m", base_url="u", api_key="k",
                        cwd=str(tmp_path), pentest_id=None, role=role)
        return a._handlers

    # Windows host + PowerShell present + setting on + no sandbox → offered alongside run_shell
    monkeypatch.setattr(oa, "_POWERSHELL", r"C:\pwsh.exe")
    monkeypatch.setitem(state.SETTINGS, "powershell_tool", True)
    h = handlers()
    assert "run_shell" in h and "run_powershell" in h

    # operator setting off → withheld (run_shell stays)
    monkeypatch.setitem(state.SETTINGS, "powershell_tool", False)
    h = handlers()
    assert "run_shell" in h and "run_powershell" not in h

    # host without PowerShell (e.g. Linux) → withheld
    monkeypatch.setitem(state.SETTINGS, "powershell_tool", True)
    monkeypatch.setattr(oa, "_POWERSHELL", None)
    assert "run_powershell" not in handlers()

    # Docker (Linux) sandbox on → withheld even on a Windows host
    monkeypatch.setattr(oa, "_POWERSHELL", r"C:\pwsh.exe")

    class _SbxEx:
        is_sandbox = True
    monkeypatch.setattr(oa._sandbox, "executor_for", lambda pid: _SbxEx())
    assert "run_powershell" not in handlers()


def test_ctx_max_uses_connection_override_else_table(tmp_path):
    """The usage meter + auto-compact threshold read a per-connection context_window override when set
    (positive int), else the built-in per-model estimate. A zero/None override is ignored."""
    a, _ = make_agent(tmp_path, [])  # model=deepseek-chat → table 131072
    assert a._ctx_max() == oa._context_max("deepseek-chat")
    a._ctx_window = 500_000
    assert a._ctx_max() == 500_000
    # constructor path: override and the ignored-zero path
    b = OpenAIAgent("s", lambda e: None, system_prompt="", model="deepseek-flash", base_url="http://x",
                    api_key="k", cwd=str(tmp_path), pentest_id=None, context_window=250_000)
    assert b._ctx_max() == 250_000
    c = OpenAIAgent("s", lambda e: None, system_prompt="", model="deepseek-flash", base_url="http://x",
                    api_key="k", cwd=str(tmp_path), pentest_id=None, context_window=0)
    # deepseek-flash serves a 1,048,576-token (1M) window per api-docs.deepseek.com (Dec 2026).
    assert c._ctx_max() == oa._context_max("deepseek-flash") == 1_048_576
