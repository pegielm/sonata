"""Span bookkeeping for the optional OpenTelemetry tracing — exercised with the in-memory backend, so
none of this needs the OpenTelemetry packages installed."""

from __future__ import annotations

import sys

import pytest

from app import tracing
from app.tracing import ERROR, OK, UNSET, MemoryBackend, Tracker

SECRET = "hunter2-s3cret"
HOST = "target.internal.example"


def _feed(tracker: Tracker, events: list[dict]) -> None:
    for i, ev in enumerate(events):
        tracker.observe({"ts": 1000.0 + i, **ev})


def _make(**kw) -> tuple[Tracker, MemoryBackend]:
    backend = MemoryBackend()
    return Tracker(backend, pentest_name=lambda pid: "acme", **kw), backend


def _run() -> list[dict]:
    return [
        {"kind": "spawned", "session_id": "root", "name": "planner", "role": "planner", "runtime": "claude",
         "model": "model-x", "pentest_id": "p1", "handover": f"attack {HOST} with {SECRET}"},
        {"kind": "status", "session_id": "root", "state": "running"},
        {"kind": "assistant_text", "session_id": "root", "text": f"thinking about {HOST}"},
        {"kind": "thinking", "session_id": "root", "text": SECRET},
        {"kind": "tool_call", "session_id": "root", "call_id": "c1", "name": "Bash",
         "input": {"command": f"curl http://{HOST}/ -H 'X: {SECRET}'"}},
        {"kind": "tool_result", "session_id": "root", "call_id": "c1", "output": f"{SECRET} ok", "is_error": False},
        {"kind": "usage", "session_id": "root", "in_tokens": 100, "out_tokens": 10},
        {"kind": "spawned", "session_id": "kid", "name": "researcher", "role": "researcher", "runtime": "codex",
         "parent_id": "root", "pentest_id": "p1"},
        {"kind": "status", "session_id": "kid", "state": "running"},
        {"kind": "tool_call", "session_id": "kid", "call_id": "k1", "name": "mcp__burp__scan", "input": {"u": HOST}},
        {"kind": "tool_result", "session_id": "kid", "call_id": "k1", "output": "boom", "is_error": True},
        {"kind": "finding", "session_id": "kid",
         "finding": {"severity": "High", "title": f"SQLi on {HOST}", "detail": SECRET}},
        {"kind": "data", "session_id": "kid", "entry": {"kind": "flag", "body": f"FLAG{{{SECRET}}}"}},
        {"kind": "permission_request", "session_id": "kid", "request_id": "r", "tool": "Bash",
         "input": {"command": SECRET}, "reason": HOST},
        {"kind": "error", "session_id": "kid", "message": f"failed against {HOST}"},
        {"kind": "status", "session_id": "kid", "state": "error"},
        {"kind": "status", "session_id": "root", "state": "idle"},
        {"kind": "status", "session_id": "root", "state": "running"},
        {"kind": "usage", "session_id": "root", "in_tokens": 250, "out_tokens": 30},
        {"kind": "status", "session_id": "root", "state": "done"},
    ]


def test_span_tree_parents_names_and_statuses():
    tracker, b = _make()
    _feed(tracker, _run())

    (pentest,) = b.find("pentest acme")
    (root,) = b.find("invoke_agent planner")
    (kid,) = b.find("invoke_agent researcher")
    turns = b.find("turn")
    (bash,) = b.find("execute_tool Bash")
    (scan,) = b.find("execute_tool mcp__burp__scan")

    assert pentest["parent"] is None
    assert root["parent"] is pentest
    assert kid["parent"] is root  # spawn tree
    root_turns = [t for t in turns if t["parent"] is root]
    kid_turns = [t for t in turns if t["parent"] is kid]
    assert len(root_turns) == 2 and len(kid_turns) == 1
    assert bash["parent"] is root_turns[0]
    assert scan["parent"] is kid_turns[0]

    assert root["status"] == OK and root["attrs"]["sonata.end_state"] == "done"
    assert kid["status"] == ERROR and kid["attrs"]["error.type"] == "agent_error"
    assert bash["status"] == OK and scan["status"] == ERROR
    assert root_turns[0]["attrs"]["sonata.turn.end_state"] == "idle"
    assert kid_turns[0]["status"] == ERROR
    assert all(s["end"] is not None for s in b.spans)  # everything closed, incl. the pentest root
    assert not tracker.sessions  # ended sessions drop their state

    assert root["attrs"]["gen_ai.operation.name"] == "invoke_agent"
    assert root["attrs"]["gen_ai.request.model"] == "model-x"
    assert root["attrs"]["sonata.agent.role"] == "planner"
    assert root["attrs"]["sonata.runtime"] == "claude"
    assert kid["attrs"]["sonata.parent_session.id"] == "root"
    assert bash["attrs"]["gen_ai.tool.name"] == "Bash"
    assert bash["attrs"]["sonata.tool.output_size"] == len(f"{SECRET} ok")
    assert scan["attrs"]["sonata.mcp.server"] == "burp"
    assert scan["attrs"]["sonata.tool.is_error"] is True

    # usage: cumulative on the agent span, per-turn deltas on turns, deltas into the counters
    assert root["attrs"]["gen_ai.usage.input_tokens"] == 250
    assert root["attrs"]["gen_ai.usage.output_tokens"] == 30
    assert [t["attrs"]["gen_ai.usage.input_tokens"] for t in root_turns] == [100, 150]
    assert b.total(tracing.M_TOKENS, **{"gen_ai.token.type": "input"}) == 250
    assert b.total(tracing.M_TOKENS, **{"gen_ai.token.type": "output"}) == 30

    assert b.total(tracing.M_AGENTS) == 2
    assert b.total(tracing.M_TOOL_CALLS, error=True) == 1
    assert b.total(tracing.M_TOOL_CALLS, error=False) == 1
    assert b.total(tracing.M_FINDINGS, severity="high") == 1
    assert [n for n, _v, _a in b.records] == [tracing.M_TOOL_DURATION] * 2
    assert b.records[0][1] == 1.0  # from event timestamps

    kid_events = [name for name, _ in kid_turns[0]["events"]]
    assert kid_events == ["finding", "flag", "permission_request", "error"]


def test_content_never_recorded_by_default():
    tracker, b = _make()
    _feed(tracker, _run())
    blob = repr(b.spans) + repr(b.counts) + repr(b.records)
    assert SECRET not in blob
    assert HOST not in blob


def test_content_opt_in_is_truncated():
    tracker, b = _make(content=True)
    _feed(tracker, [
        {"kind": "spawned", "session_id": "s", "name": "a"},
        {"kind": "tool_call", "session_id": "s", "call_id": "c", "name": "Bash", "input": {"command": "x" * 5000}},
    ])
    (tool,) = b.find("execute_tool Bash")
    args = tool["attrs"]["gen_ai.tool.call.arguments"]
    assert len(args) == tracing.CONTENT_MAX_CHARS and "xxx" in args


def test_orphaned_tool_calls_closed_when_session_ends():
    tracker, b = _make()
    _feed(tracker, [
        {"kind": "spawned", "session_id": "s", "name": "a", "pentest_id": "p1"},
        {"kind": "status", "session_id": "s", "state": "running"},
        {"kind": "tool_call", "session_id": "s", "call_id": "c1", "name": "Bash"},
        {"kind": "tool_call", "session_id": "s", "call_id": "c2", "name": "Read"},
        {"kind": "tool_result", "session_id": "s", "call_id": "c2", "output": ""},
        {"kind": "status", "session_id": "s", "state": "stopped"},
        {"kind": "tool_result", "session_id": "s", "call_id": "c1", "output": "late"},  # ignored
    ])
    (orphan,) = b.find("execute_tool Bash")
    assert orphan["end"] is not None and orphan["status"] == UNSET
    assert orphan["attrs"]["sonata.tool.orphaned"] is True
    (agent,) = b.find("invoke_agent a")
    assert agent["status"] == UNSET and agent["attrs"]["sonata.end_state"] == "stopped"
    assert all(s["end"] is not None for s in b.spans)
    assert not tracker.sessions


def test_later_agent_joins_same_pentest_root_and_unknown_sessions():
    tracker, b = _make()
    _feed(tracker, [
        {"kind": "spawned", "session_id": "a", "name": "a", "pentest_id": "p1"},
        {"kind": "status", "session_id": "a", "state": "done"},
        {"kind": "spawned", "session_id": "b", "name": "b", "pentest_id": "p1"},
        {"kind": "usage", "session_id": "ghost", "in_tokens": 5, "out_tokens": 5},  # unknown: ignored
        {"kind": "status", "session_id": "ghost", "state": "idle"},  # unknown, not running: ignored
        {"kind": "status", "session_id": "late", "state": "running"},  # no spawned: created lazily
    ])
    (pentest,) = b.find("pentest acme")
    assert b.find("invoke_agent b")[0]["parent"] is pentest
    assert set(tracker.sessions) == {"b", "late"}
    assert b.find("invoke_agent late")[0]["parent"] is None
    tracker.close_all()
    assert not tracker.sessions and all(s["end"] is not None for s in b.spans)


def test_state_is_bounded():
    tracker, b = _make(max_sessions=5, max_tools_per_session=3, max_pentests=2)
    events = []
    for i in range(50):
        events.append({"kind": "spawned", "session_id": f"s{i}", "name": f"n{i}", "pentest_id": f"p{i % 4}"})
        events.append({"kind": "status", "session_id": f"s{i}", "state": "running"})
    for i in range(20):
        events.append({"kind": "tool_call", "session_id": "s49", "call_id": f"c{i}", "name": "Bash"})
    _feed(tracker, events)
    assert len(tracker.sessions) == 5 and "s49" in tracker.sessions
    assert len(tracker.pentests) <= 2
    assert len(tracker.sessions["s49"].tools) == 3
    evicted = [s for s in b.spans if s["attrs"].get("sonata.end_state") == "evicted"]
    assert len(evicted) == 45 and all(s["end"] is not None for s in evicted)
    open_spans = [s for s in b.spans if s["end"] is None]
    assert len(open_spans) <= 5 * 2 + 3 + 2  # sessions + their turns + open tools + pentest roots


@pytest.fixture
def clean_module(monkeypatch):
    monkeypatch.setattr(tracing, "_tracker", None)
    monkeypatch.setattr(tracing, "ENABLED", False)
    monkeypatch.setattr(tracing, "_warned", False)
    yield
    tracing._tracker = None


def test_disabled_does_nothing(clean_module, monkeypatch):
    monkeypatch.delenv("OTEL_EXPORTER_OTLP_ENDPOINT", raising=False)
    monkeypatch.delenv("SONATA_TRACING", raising=False)
    assert tracing._wanted() is False
    before = {m for m in sys.modules if m.startswith("opentelemetry")}
    tracing.observe({"kind": "spawned", "session_id": "s", "name": "a"})
    assert tracing.startup() is False
    tracing.shutdown()
    assert tracing._tracker is None and tracing.ENABLED is False
    assert {m for m in sys.modules if m.startswith("opentelemetry")} == before


def test_requested_but_packages_missing_disables_quietly(clean_module, monkeypatch):
    monkeypatch.setattr(tracing, "ENABLED", True)

    def boom():
        raise ImportError("no opentelemetry")

    monkeypatch.setattr(tracing, "OTelBackend", boom)
    tracing.observe({"kind": "spawned", "session_id": "s", "name": "a"})  # must not raise
    assert tracing.ENABLED is False and tracing._tracker is None


def test_observe_never_raises_and_shutdown_closes(clean_module):
    class Broken(MemoryBackend):
        def start_span(self, *a, **k):
            raise RuntimeError("backend bug")

    tracing.install(Broken())
    tracing.observe({"kind": "spawned", "session_id": "s", "name": "a"})  # swallowed
    tracing.observe(None)  # type: ignore[arg-type]  # garbage in, still no raise

    backend = MemoryBackend()
    tracing.install(backend)
    assert tracing.ENABLED is True
    tracing.observe({"kind": "spawned", "session_id": "s", "name": "a", "pentest_id": "p"})
    tracing.observe({"kind": "status", "session_id": "s", "state": "running"})
    tracing.shutdown()
    assert len(backend.spans) == 3 and all(s["end"] is not None for s in backend.spans)
    assert tracing.ENABLED is False


def test_bus_publish_feeds_tracer(clean_module):
    import asyncio

    from app.state import EventBus

    backend = MemoryBackend()
    tracing.install(backend)
    asyncio.run(EventBus().publish({"kind": "status", "session_id": "bus-trace-test", "state": "running"}))
    assert backend.find("invoke_agent bus-trac")
