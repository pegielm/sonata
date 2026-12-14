"""Optional observability: OpenTelemetry traces + metrics derived ENTIRELY from the AgentEvent stream.

No adapter knows about tracing. `EventBus.publish` calls `observe(event)` behind one boolean check
(`tracing.ENABLED`); everything else lives here.

Enablement (both conditions):
  * env `OTEL_EXPORTER_OTLP_ENDPOINT` is set (OTLP export), or `SONATA_TRACING=1` (console exporter when no
    endpoint is set — local debugging), AND
  * the optional OpenTelemetry packages import (`pip install -e ".[otel]"`).
Disabled → `ENABLED` is False, nothing heavy is imported, and the hook costs one attribute check per event.

Span tree (one trace per pentest):
    pentest <name>
      └─ invoke_agent <agent name>        one per agent session; sub-agents nest under their spawner
           └─ turn                        status running → idle / waiting_user / paused / terminal
                └─ execute_tool <tool>    tool_call → matching tool_result (by call_id)

Attribute names follow the OpenTelemetry GenAI semantic conventions where one exists
(`gen_ai.operation.name`, `gen_ai.agent.id`, `gen_ai.agent.name`, `gen_ai.conversation.id`,
`gen_ai.request.model`, `gen_ai.response.model`, `gen_ai.usage.input_tokens`,
`gen_ai.usage.output_tokens`, `gen_ai.tool.name`, `gen_ai.tool.call.id`, `gen_ai.token.type`,
`error.type`); everything app-specific is under `sonata.*`.

Privacy: prompt text, model output, tool output, tool arguments, finding text, error messages and flag
values are NEVER recorded. `assistant_text` / `thinking` deltas are skipped outright. The single opt-in is
`SONATA_TRACE_CONTENT=1`, which adds the tool-call input truncated to 500 chars
(`gen_ai.tool.call.arguments`) — treat that as sensitive (commands, target hosts, possibly credentials).
Note the pentest and agent *names* are operator-chosen and are used as span names.

The bookkeeping (`Tracker`) is a plain state machine that talks to a tiny backend interface, so it is unit
tested with an in-memory backend and no OpenTelemetry install (see tests/test_tracing.py).
"""

from __future__ import annotations

import json
import logging
import os
import sys
import threading
import time
from collections import OrderedDict
from typing import Any, Callable

log = logging.getLogger(__name__)

_TRUE = ("1", "true", "yes", "on")


def _env_flag(name: str) -> bool:
    return (os.environ.get(name) or "").strip().lower() in _TRUE


def _wanted() -> bool:
    return bool((os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT") or "").strip()) or _env_flag("SONATA_TRACING")


# The ONE thing the publish hot path reads. True = "tracing was requested"; if the OpenTelemetry packages
# turn out to be missing, the first observe()/startup() flips it back to False (one warning, then silence).
ENABLED: bool = _wanted()

# Bounds on in-memory bookkeeping (oldest evicted first; ended sessions are dropped immediately).
MAX_SESSIONS = 2000
MAX_TOOLS_PER_SESSION = 256
MAX_PENTESTS = 256
CONTENT_MAX_CHARS = 500

TERMINAL_STATES = ("done", "error", "stopped")
_TURN_END_STATES = ("idle", "waiting_user", "paused") + TERMINAL_STATES

# Span end statuses understood by backends.
OK, ERROR, UNSET = "ok", "error", "unset"

# Metric names.
M_AGENTS = "sonata.agents.started"
M_TOOL_CALLS = "sonata.tool.calls"
M_FINDINGS = "sonata.findings"
M_TOKENS = "sonata.tokens"
M_TOOL_DURATION = "sonata.tool.duration"  # histogram, seconds


class Backend:
    """What the tracker needs from a telemetry sink. Handles are opaque to the tracker."""

    def start_span(self, name: str, parent: Any, attrs: dict, ts: float) -> Any:  # pragma: no cover
        raise NotImplementedError

    def end_span(self, span: Any, status: str, attrs: dict, ts: float) -> None:  # pragma: no cover
        raise NotImplementedError

    def add_event(self, span: Any, name: str, attrs: dict, ts: float) -> None:  # pragma: no cover
        raise NotImplementedError

    def set_attrs(self, span: Any, attrs: dict) -> None:  # pragma: no cover
        raise NotImplementedError

    def count(self, name: str, value: int, attrs: dict) -> None:  # pragma: no cover
        raise NotImplementedError

    def record(self, name: str, value: float, attrs: dict) -> None:  # pragma: no cover
        raise NotImplementedError

    def shutdown(self) -> None:
        pass


class MemoryBackend(Backend):
    """In-memory sink for tests / debugging. A span is a dict; its handle is that dict."""

    def __init__(self) -> None:
        self.spans: list[dict] = []
        self.counts: list[tuple[str, int, dict]] = []
        self.records: list[tuple[str, float, dict]] = []

    def start_span(self, name, parent, attrs, ts):
        span = {"name": name, "parent": parent, "attrs": dict(attrs), "events": [], "start": ts,
                "end": None, "status": None}
        self.spans.append(span)
        return span

    def end_span(self, span, status, attrs, ts):
        span["attrs"].update(attrs)
        span["status"] = status
        span["end"] = ts

    def add_event(self, span, name, attrs, ts):
        span["events"].append((name, dict(attrs)))

    def set_attrs(self, span, attrs):
        span["attrs"].update(attrs)

    def count(self, name, value, attrs):
        self.counts.append((name, value, dict(attrs)))

    def record(self, name, value, attrs):
        self.records.append((name, value, dict(attrs)))

    # test helpers
    def find(self, name: str) -> list[dict]:
        return [s for s in self.spans if s["name"] == name]

    def total(self, name: str, **match: Any) -> int:
        return sum(v for n, v, a in self.counts if n == name and all(a.get(k) == x for k, x in match.items()))


class _Session:
    __slots__ = ("span", "pentest_id", "turn", "turn_index", "turn_in0", "turn_out0", "tools",
                 "tok_in", "tok_out", "tool_count", "finding_count", "has_model")

    def __init__(self, span: Any, pentest_id: str | None, has_model: bool) -> None:
        self.span = span
        self.pentest_id = pentest_id
        self.turn: Any = None
        self.turn_index = 0
        self.turn_in0 = 0
        self.turn_out0 = 0
        self.tools: OrderedDict[str, tuple[Any, float, str]] = OrderedDict()  # call_id -> (span, ts, name)
        self.tok_in = 0
        self.tok_out = 0
        self.tool_count = 0
        self.finding_count = 0
        self.has_model = has_model


class _Pentest:
    __slots__ = ("span", "live", "ended")

    def __init__(self, span: Any) -> None:
        self.span = span
        self.live = 0
        self.ended = False


def _clean(attrs: dict) -> dict:
    """Drop None values and coerce to primitive attribute types (strings capped)."""
    out: dict[str, Any] = {}
    for k, v in attrs.items():
        if v is None:
            continue
        if isinstance(v, (bool, int, float)):
            out[k] = v
        else:
            out[k] = str(v)[:256]
    return out


def _int(v: Any) -> int:
    try:
        return int(v or 0)
    except (TypeError, ValueError):
        return 0


def _mcp_server(ev: dict) -> str | None:
    server = ev.get("server_name")
    if server:
        return str(server)
    name = str(ev.get("name") or "")
    if name.startswith("mcp__"):  # Claude-style `mcp__<server>__<tool>`
        parts = name.split("__")
        if len(parts) >= 3 and parts[1]:
            return parts[1]
    return None


class Tracker:
    """Event stream → span/metric calls. Pure bookkeeping; never touches OpenTelemetry directly."""

    def __init__(
        self,
        backend: Backend,
        *,
        content: bool = False,
        pentest_name: Callable[[str], str | None] | None = None,
        max_sessions: int = MAX_SESSIONS,
        max_tools_per_session: int = MAX_TOOLS_PER_SESSION,
        max_pentests: int = MAX_PENTESTS,
    ) -> None:
        self.backend = backend
        self.content = content
        self._pentest_name = pentest_name
        self.max_sessions = max(1, max_sessions)
        self.max_tools = max(1, max_tools_per_session)
        self.max_pentests = max(1, max_pentests)
        self.sessions: OrderedDict[str, _Session] = OrderedDict()
        self.pentests: OrderedDict[str, _Pentest] = OrderedDict()
        self._lock = threading.Lock()
        self._handlers: dict[str, Callable[[dict, float], None]] = {
            "spawned": self._on_spawned,
            "status": self._on_status,
            "model": self._on_model,
            "tool_call": self._on_tool_call,
            "tool_result": self._on_tool_result,
            "usage": self._on_usage,
            "finding": self._on_finding,
            "data": self._on_data,
            "permission_request": self._on_permission_request,
            "ask_user": self._on_ask_user,
            "error": self._on_error,
        }

    # ---- entry point ----
    def observe(self, event: dict) -> None:
        handler = self._handlers.get(event.get("kind"))  # assistant_text / thinking / note / … fall out here
        if handler is None:
            return
        ts = event.get("ts")
        if not isinstance(ts, (int, float)):
            ts = time.time()
        with self._lock:
            handler(event, float(ts))

    def close_all(self, ts: float | None = None) -> None:
        """End every open span (process shutdown) so nothing in flight is lost on export."""
        ts = time.time() if ts is None else ts
        with self._lock:
            for sid in list(self.sessions):
                self._close_session(sid, "shutdown", ts)
            for p in self.pentests.values():
                if not p.ended:
                    p.ended = True
                    self.backend.end_span(p.span, UNSET, {}, ts)
            self.pentests.clear()

    # ---- pentest root ----
    def _pentest(self, pid: str, ts: float) -> _Pentest:
        p = self.pentests.get(pid)
        if p is not None:
            return p
        name = None
        if self._pentest_name is not None:
            try:
                name = self._pentest_name(pid)
            except Exception:
                name = None
        span = self.backend.start_span(f"pentest {name or pid[:8]}", None, _clean({"sonata.pentest.id": pid}), ts)
        p = self.pentests[pid] = _Pentest(span)
        while len(self.pentests) > self.max_pentests:
            _, old = self.pentests.popitem(last=False)
            if not old.ended:
                old.ended = True
                self.backend.end_span(old.span, UNSET, {"sonata.evicted": True}, ts)
        return p

    # ---- sessions ----
    def _open_session(self, sid: str, ev: dict, ts: float) -> _Session:
        pid = ev.get("pentest_id") or None
        parent_sid = ev.get("parent_id") or None
        parent_sess = self.sessions.get(parent_sid) if parent_sid else None
        parent = None
        if parent_sess is not None:
            parent = parent_sess.span
            pid = pid or parent_sess.pentest_id
        root = self._pentest(str(pid), ts) if pid else None
        if root is not None:
            root.live += 1
            if parent is None:
                parent = root.span  # may already be ended: later agents still join the pentest's trace
        name = str(ev.get("name") or sid[:8])
        model = ev.get("model")
        attrs = _clean({
            "gen_ai.operation.name": "invoke_agent",
            "gen_ai.agent.id": sid,
            "gen_ai.agent.name": name,
            "gen_ai.conversation.id": sid,
            "gen_ai.request.model": model,
            "sonata.agent.role": ev.get("role"),
            "sonata.runtime": ev.get("runtime"),
            "sonata.session.kind": ev.get("session_kind"),
            "sonata.parent_session.id": parent_sid,
            "sonata.pentest.id": pid,
        })
        span = self.backend.start_span(f"invoke_agent {name}", parent, attrs, ts)
        sess = self.sessions[sid] = _Session(span, str(pid) if pid else None, bool(model))
        self.backend.count(M_AGENTS, 1, _clean({"sonata.agent.role": ev.get("role"),
                                                "sonata.runtime": ev.get("runtime")}))
        while len(self.sessions) > self.max_sessions:
            oldest = next(iter(self.sessions))
            if oldest == sid:
                break
            self._close_session(oldest, "evicted", ts)
        return sess

    def _end_turn(self, sess: _Session, state: str, ts: float) -> None:
        if sess.turn is None:
            return
        attrs = {
            "sonata.turn.end_state": state,
            "gen_ai.usage.input_tokens": max(0, sess.tok_in - sess.turn_in0),
            "gen_ai.usage.output_tokens": max(0, sess.tok_out - sess.turn_out0),
        }
        self.backend.end_span(sess.turn, ERROR if state == "error" else OK, attrs, ts)
        sess.turn = None

    def _close_session(self, sid: str, state: str, ts: float) -> None:
        sess = self.sessions.pop(sid, None)
        if sess is None:
            return
        for span, _started, name in sess.tools.values():  # tool calls that never got a result
            self.backend.end_span(span, UNSET, {"sonata.tool.orphaned": True}, ts)
            self.backend.count(M_TOOL_CALLS, 1, {"gen_ai.tool.name": name, "error": False, "orphaned": True})
        sess.tools.clear()
        self._end_turn(sess, state, ts)
        status = OK if state == "done" else ERROR if state == "error" else UNSET
        attrs = {
            "sonata.end_state": state,
            "gen_ai.usage.input_tokens": sess.tok_in,
            "gen_ai.usage.output_tokens": sess.tok_out,
            "sonata.turn.count": sess.turn_index,
            "sonata.tool.call_count": sess.tool_count,
            "sonata.finding.count": sess.finding_count,
        }
        if state == "error":
            attrs["error.type"] = "agent_error"
        self.backend.end_span(sess.span, status, attrs, ts)
        if sess.pentest_id:
            p = self.pentests.get(sess.pentest_id)
            if p is not None:
                p.live = max(0, p.live - 1)
                if p.live == 0 and not p.ended:
                    # Export the root once nothing is running. The entry (and its span context) is kept so
                    # agents launched later still parent into the same trace.
                    p.ended = True
                    self.backend.end_span(p.span, UNSET, {}, ts)

    # ---- handlers ----
    def _on_spawned(self, ev: dict, ts: float) -> None:
        sid = ev.get("session_id")
        if not sid:
            return
        if sid in self.sessions:  # re-announce (resume / reconnect): keep the span, refresh the model
            if ev.get("model"):
                self.backend.set_attrs(self.sessions[sid].span, {"gen_ai.request.model": str(ev["model"])})
                self.sessions[sid].has_model = True
            return
        self._open_session(str(sid), ev, ts)

    def _on_status(self, ev: dict, ts: float) -> None:
        sid = ev.get("session_id")
        state = ev.get("state")
        if not sid or not state:
            return
        sess = self.sessions.get(sid)
        if state == "running":
            if sess is None:  # no `spawned` seen (tracing enabled mid-run / session resumed after ending)
                sess = self._open_session(str(sid), ev, ts)
            if sess.turn is None:
                sess.turn_index += 1
                sess.turn_in0, sess.turn_out0 = sess.tok_in, sess.tok_out
                sess.turn = self.backend.start_span("turn", sess.span, {"sonata.turn.index": sess.turn_index}, ts)
            return
        if sess is None:
            return
        if state in TERMINAL_STATES:
            self._close_session(str(sid), state, ts)
        elif state in _TURN_END_STATES:
            self._end_turn(sess, state, ts)

    def _on_model(self, ev: dict, ts: float) -> None:
        sess = self.sessions.get(ev.get("session_id"))
        model = ev.get("model")
        if sess is None or not model:
            return
        attrs = {"gen_ai.response.model": str(model)}
        if not sess.has_model:
            attrs["gen_ai.request.model"] = str(model)
            sess.has_model = True
        self.backend.set_attrs(sess.span, attrs)

    def _on_tool_call(self, ev: dict, ts: float) -> None:
        sid = ev.get("session_id")
        call_id = ev.get("call_id")
        if not sid or not call_id:
            return
        sess = self.sessions.get(sid)
        if sess is None:
            sess = self._open_session(str(sid), ev, ts)
        if call_id in sess.tools:
            return
        name = str(ev.get("name") or "unknown")[:128]
        attrs = _clean({
            "gen_ai.operation.name": "execute_tool",
            "gen_ai.tool.name": name,
            "gen_ai.tool.call.id": call_id,
            "sonata.mcp.server": _mcp_server(ev),
        })
        if self.content:  # opt-in, sensitive
            try:
                attrs["gen_ai.tool.call.arguments"] = json.dumps(ev.get("input"), default=str)[:CONTENT_MAX_CHARS]
            except Exception:
                pass
        span = self.backend.start_span(f"execute_tool {name}", sess.turn or sess.span, attrs, ts)
        sess.tools[str(call_id)] = (span, ts, name)
        sess.tool_count += 1
        while len(sess.tools) > self.max_tools:
            _, (old, _started, old_name) = sess.tools.popitem(last=False)
            self.backend.end_span(old, UNSET, {"sonata.tool.orphaned": True}, ts)
            self.backend.count(M_TOOL_CALLS, 1, {"gen_ai.tool.name": old_name, "error": False, "orphaned": True})

    def _on_tool_result(self, ev: dict, ts: float) -> None:
        sess = self.sessions.get(ev.get("session_id"))
        if sess is None:
            return
        entry = sess.tools.pop(str(ev.get("call_id")), None)
        if entry is None:
            return
        span, started, name = entry
        is_error = bool(ev.get("is_error"))
        output = ev.get("output")
        attrs: dict[str, Any] = {
            "sonata.tool.is_error": is_error,
            "sonata.tool.output_size": len(output) if isinstance(output, (str, bytes)) else 0,
        }
        if is_error:
            attrs["error.type"] = "tool_error"
        self.backend.end_span(span, ERROR if is_error else OK, attrs, ts)
        self.backend.count(M_TOOL_CALLS, 1, {"gen_ai.tool.name": name, "error": is_error})
        self.backend.record(M_TOOL_DURATION, max(0.0, ts - started), {"gen_ai.tool.name": name, "error": is_error})

    def _on_usage(self, ev: dict, ts: float) -> None:
        # Adapters publish CUMULATIVE per-session totals; counters get the delta.
        sess = self.sessions.get(ev.get("session_id"))
        if sess is None:
            return
        tok_in, tok_out = _int(ev.get("in_tokens")), _int(ev.get("out_tokens"))
        d_in, d_out = tok_in - sess.tok_in, tok_out - sess.tok_out
        if d_in > 0:
            sess.tok_in = tok_in
            self.backend.count(M_TOKENS, d_in, {"gen_ai.token.type": "input"})
        if d_out > 0:
            sess.tok_out = tok_out
            self.backend.count(M_TOKENS, d_out, {"gen_ai.token.type": "output"})

    def _span_event(self, ev: dict, name: str, attrs: dict, ts: float) -> _Session | None:
        sess = self.sessions.get(ev.get("session_id"))
        if sess is not None:
            self.backend.add_event(sess.turn or sess.span, name, _clean(attrs), ts)
        return sess

    def _on_finding(self, ev: dict, ts: float) -> None:
        finding = ev.get("finding") if isinstance(ev.get("finding"), dict) else {}
        severity = str(finding.get("severity") or "unknown").lower()[:32]
        sess = self._span_event(ev, "finding", {"sonata.finding.severity": severity}, ts)
        if sess is not None:
            sess.finding_count += 1
        self.backend.count(M_FINDINGS, 1, {"severity": severity})

    def _on_data(self, ev: dict, ts: float) -> None:
        entry = ev.get("entry") if isinstance(ev.get("entry"), dict) else {}
        if entry.get("kind") == "flag":  # the flag VALUE is never recorded
            self._span_event(ev, "flag", {}, ts)

    def _on_permission_request(self, ev: dict, ts: float) -> None:
        self._span_event(ev, "permission_request", {"gen_ai.tool.name": str(ev.get("tool") or "")[:128]}, ts)

    def _on_ask_user(self, ev: dict, ts: float) -> None:
        self._span_event(ev, "ask_user", {}, ts)

    def _on_error(self, ev: dict, ts: float) -> None:
        self._span_event(ev, "error", {"error.type": "agent_error"}, ts)


# ---------------------------------------------------------------------------------------------------------
# OpenTelemetry backend (imports the SDK lazily — only ever reached when tracing was requested)
# ---------------------------------------------------------------------------------------------------------
class OTelBackend(Backend):
    def __init__(self) -> None:
        from opentelemetry import trace
        from opentelemetry.context import Context
        from opentelemetry.sdk.metrics import MeterProvider
        from opentelemetry.sdk.metrics.export import PeriodicExportingMetricReader
        from opentelemetry.sdk.resources import Resource
        from opentelemetry.sdk.trace import TracerProvider
        from opentelemetry.sdk.trace.export import BatchSpanProcessor

        self._trace = trace
        self._empty_ctx = Context()
        endpoint = (os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT") or "").strip()
        if endpoint:
            # http/protobuf unless gRPC is asked for explicitly (works with collectors, Jaeger and
            # HTTP-only OTLP backends alike). Exporters read endpoint / headers / timeouts from the
            # standard OTEL_EXPORTER_OTLP_* env vars themselves.
            if (os.environ.get("OTEL_EXPORTER_OTLP_PROTOCOL") or "").strip().lower() == "grpc":
                from opentelemetry.exporter.otlp.proto.grpc.metric_exporter import OTLPMetricExporter
                from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import OTLPSpanExporter
            else:
                from opentelemetry.exporter.otlp.proto.http.metric_exporter import OTLPMetricExporter
                from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
            span_exporter, metric_exporter = OTLPSpanExporter(), OTLPMetricExporter()
        else:
            from opentelemetry.sdk.metrics.export import ConsoleMetricExporter
            from opentelemetry.sdk.trace.export import ConsoleSpanExporter

            span_exporter, metric_exporter = ConsoleSpanExporter(), ConsoleMetricExporter()

        extra = {} if os.environ.get("OTEL_SERVICE_NAME") else {"service.name": "sonata"}
        resource = Resource.create(extra)
        # Private providers (not set globally): never interferes with a host app's own OTel setup.
        self._tracer_provider = TracerProvider(resource=resource)
        self._tracer_provider.add_span_processor(BatchSpanProcessor(span_exporter))  # exports off-thread
        self._tracer = self._tracer_provider.get_tracer("sonata")
        self._meter_provider = MeterProvider(
            resource=resource, metric_readers=[PeriodicExportingMetricReader(metric_exporter)])
        meter = self._meter_provider.get_meter("sonata")
        self._counters = {
            M_AGENTS: meter.create_counter(M_AGENTS, unit="{agent}", description="Agent sessions started"),
            M_TOOL_CALLS: meter.create_counter(M_TOOL_CALLS, unit="{call}", description="Tool calls completed"),
            M_FINDINGS: meter.create_counter(M_FINDINGS, unit="{finding}", description="Findings reported"),
            M_TOKENS: meter.create_counter(M_TOKENS, unit="{token}", description="Model tokens used"),
        }
        self._histograms = {
            M_TOOL_DURATION: meter.create_histogram(M_TOOL_DURATION, unit="s", description="Tool call duration"),
        }

    @staticmethod
    def _ns(ts: float) -> int:
        return int(ts * 1_000_000_000)

    def start_span(self, name, parent, attrs, ts):
        ctx = self._trace.set_span_in_context(parent) if parent is not None else self._empty_ctx
        return self._tracer.start_span(name, context=ctx, attributes=attrs, start_time=self._ns(ts))

    def end_span(self, span, status, attrs, ts):
        if attrs:
            span.set_attributes(attrs)
        if status == OK:
            span.set_status(self._trace.Status(self._trace.StatusCode.OK))
        elif status == ERROR:
            span.set_status(self._trace.Status(self._trace.StatusCode.ERROR))
        span.end(end_time=self._ns(ts))

    def add_event(self, span, name, attrs, ts):
        span.add_event(name, attributes=attrs, timestamp=self._ns(ts))

    def set_attrs(self, span, attrs):
        span.set_attributes(attrs)

    def count(self, name, value, attrs):
        counter = self._counters.get(name)
        if counter is not None:
            counter.add(value, attributes=attrs)

    def record(self, name, value, attrs):
        hist = self._histograms.get(name)
        if hist is not None:
            hist.record(value, attributes=attrs)

    def shutdown(self) -> None:
        for provider in (self._tracer_provider, self._meter_provider):
            try:
                provider.force_flush()
            except Exception:
                pass
            try:
                provider.shutdown()
            except Exception:
                pass


# ---------------------------------------------------------------------------------------------------------
# Module-level API (what state.py / main.py call)
# ---------------------------------------------------------------------------------------------------------
_tracker: Tracker | None = None
_init_lock = threading.Lock()
_warned = False


def _lookup_pentest_name(pid: str) -> str | None:
    """Pentest display name, read from the already-imported state module (no import → no cycle)."""
    state = sys.modules.get(f"{__package__}.state") if __package__ else None
    pentest = getattr(state, "PENTESTS", {}).get(pid) if state is not None else None
    name = pentest.get("name") if isinstance(pentest, dict) else None
    return str(name)[:80] if name else None


def _ensure() -> Tracker | None:
    """Build the OTel-backed tracker once. Missing packages / bad config → disable for good."""
    global _tracker, ENABLED
    with _init_lock:
        if _tracker is not None:
            return _tracker
        if not ENABLED:
            return None
        try:
            backend = OTelBackend()
        except Exception as exc:  # ImportError (extra not installed) or exporter misconfiguration
            ENABLED = False
            log.warning("tracing requested but unavailable (%s: %s) — install the 'otel' extra; continuing "
                        "without tracing", type(exc).__name__, exc)
            return None
        _tracker = Tracker(backend, content=_env_flag("SONATA_TRACE_CONTENT"), pentest_name=_lookup_pentest_name)
        return _tracker


def observe(event: dict) -> None:
    """Feed one published event. Sync, non-blocking (export happens on the SDK's own threads), never raises."""
    global _warned
    try:
        tracker = _tracker
        if tracker is None:
            if not ENABLED:
                return
            tracker = _ensure()
            if tracker is None:
                return
        tracker.observe(event)
    except Exception:
        if not _warned:
            _warned = True
            log.warning("tracing.observe failed (further failures are silent)", exc_info=True)


def startup() -> bool:
    """Initialise eagerly (so a missing extra is reported at boot, not on the first event). Never raises."""
    try:
        return _ensure() is not None
    except Exception:
        return False


def shutdown() -> None:
    """End open spans, flush and shut the providers down. Safe to call when disabled / twice."""
    global _tracker, ENABLED
    with _init_lock:
        tracker, _tracker = _tracker, None
        ENABLED = False
    if tracker is None:
        return
    try:
        tracker.close_all()
    except Exception:
        pass
    try:
        tracker.backend.shutdown()
    except Exception:
        pass


def install(backend: Backend, **kwargs: Any) -> Tracker:
    """Use a custom backend (tests / embedding). Turns the hook on."""
    global _tracker, ENABLED
    with _init_lock:
        _tracker = Tracker(backend, **kwargs)
        ENABLED = True
        return _tracker
