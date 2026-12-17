"""Interactive, multi-turn live agents.

A LiveAgent keeps a ClaudeSDKClient connected and pulls user turns off an inbox queue,
so a session (a real agent, quick chat, or overseer) stays alive for follow-up input.
Between turns it reports `idle`; on stop it interrupts + disconnects.
"""

from __future__ import annotations

import asyncio
import logging
import time
from typing import Any, Awaitable, Callable, Protocol, runtime_checkable

from claude_agent_sdk import AssistantMessage, ClaudeAgentOptions, ClaudeSDKClient, ResultMessage

try:  # the CLI's rate-limit status event (newer SDKs); absent → the AssistantMessage.error path still classifies
    from claude_agent_sdk import RateLimitEvent as _RateLimitEvent
except ImportError:  # pragma: no cover - older SDK
    _RateLimitEvent = None  # type: ignore[assignment,misc]

from .claude_adapter import _emit

Publish = Callable[[dict], Awaitable[None]]

log = logging.getLogger("live_agents")


# ---- human-in-the-loop permission bookkeeping --------------------------------------------
# Metadata for every CURRENTLY-PENDING permission request, keyed by request_id, so the live-sessions API can
# list ALL of a session's pending requests (the old one-per-session store was overwritten). Populated by the
# adapter when it surfaces a request, dropped when it is decided/cancelled.
PENDING_REQUESTS: dict[str, dict] = {}
# Per-session last auto-approved note time → coalesce the lightweight `auto_approved` note to ~1/s.
_AUTO_APPROVE_NOTE_AT: dict[str, float] = {}
_AUTO_APPROVE_MIN_INTERVAL = 1.0


def register_pending(request_id: str, meta: dict) -> None:
    PENDING_REQUESTS[request_id] = meta


def resolve_pending(request_id: str) -> dict | None:
    _AUTO_APPROVE_NOTE_AT.pop(request_id, None)
    return PENDING_REQUESTS.pop(request_id, None)


def pending_requests_for(session_id: str) -> list[dict]:
    """Every pending permission request of a session (newest first), for the live-sessions API."""
    out = [m for m in PENDING_REQUESTS.values() if m.get("session_id") == session_id]
    return sorted(out, key=lambda m: m.get("created_at") or 0, reverse=True)


def drop_pending_for_pentest(pentest_id: str | None) -> int:
    rids = [rid for rid, m in list(PENDING_REQUESTS.items()) if m.get("pentest_id") == pentest_id]
    for rid in rids:
        PENDING_REQUESTS.pop(rid, None)
    return len(rids)


def permission_request_fields(request_id: str, tool: str, inp: dict, reason: str,
                              shell: str | None = None) -> dict:
    """The contract fields the frontend reads on a permission_request: `id` (== request_id),
    `rule_id`, `rule`, `created_at`, `tool`, `input`, `reason`, and `shell` for a shell command."""
    try:
        from . import command_policy as _cp
        ids = _cp.rule_ids_of(reason or "")
        never = _cp.NEVER_ALLOWLIST | _cp.HOST_PROTECTED
    except Exception:  # noqa: BLE001
        ids, never = [], frozenset()
    ev = {"id": request_id, "request_id": request_id, "rule_id": ids[0] if ids else None,
          "rule": reason, "created_at": time.time(), "tool": tool, "input": inp, "reason": reason,
          # the UI offers "Always allow this rule" only when the backend would accept it
          "allowlistable": bool(ids) and not any(i in never for i in ids)}
    if shell:
        ev["shell"] = shell
    return ev


def auto_decide_permission(session_id: str, pentest_id: str | None, tool: str, inp: dict,
                           reason: str) -> dict | None:
    """If the autonomy policy would AUTO-APPROVE this request, do the existing audit (bump + log) and return
    the approve decision — so the adapter proceeds with NO permission_request / waiting_user flip.
    Returns None when the request must reach a human (supervised, escalate, no policy, or a setup session)."""
    try:
        from . import autonomy
    except Exception:  # noqa: BLE001
        return None
    # The policy pre-decision lives in ONE place (autonomy.predecide_permission) — this is a thin wrapper so
    # every adapter consults the same classify+decide, with no adapter-local or live_agents-local copy.
    return autonomy.predecide_permission(session_id, pentest_id, tool, inp, reason)


async def request_permission(publish: Publish, session_id: str, pentest_id: str | None, tool: str, inp: dict,
                             reason: str, shell: str | None = None) -> dict:
    """THE permission path for a tool that pauses for the operator (http_request, raw_http_request, the browser —
    the in-process MCP tools): consult the autonomy policy first (auto-approve → a lightweight `auto_approved`
    note, no prompt), otherwise REGISTER the request in PENDING_REQUESTS (so /api/sessions/live lists it and a
    reloaded UI shows it), publish the contract fields (id, rule_id, created_at, pentest_id …) and wait. Same
    flow as the shell gate and the own-loop `_approval`. Returns the broker decision ({allow, message})."""
    from .permissions import broker

    request_id, fut = broker.create(session_id)
    auto = auto_decide_permission(session_id, pentest_id, tool, inp, reason)
    if auto is not None:
        broker.resolve(request_id, {"allow": True, "message": None})
        await emit_auto_approved(publish, session_id, pentest_id, tool, auto.get("rule"), reason)
        return await fut
    fields = permission_request_fields(request_id, tool, inp, reason, shell)
    register_pending(request_id, {**fields, "session_id": session_id, "pentest_id": pentest_id})
    await publish({"kind": "permission_request", "session_id": session_id, "pentest_id": pentest_id, **fields})
    await publish({"kind": "status", "session_id": session_id, "state": "waiting_user"})
    try:
        decision = await fut
    finally:
        resolve_pending(request_id)
        await publish({"kind": "permission_resolved", "session_id": session_id, "request_id": request_id})
    await publish({"kind": "status", "session_id": session_id, "state": "running"})
    return decision


async def emit_auto_approved(publish: Publish, session_id: str, pentest_id: str | None, tool: str,
                             rule: str | None, reason: str | None) -> None:
    """Emit the lightweight `auto_approved` note instead of a permission_request, coalesced to ~1/s/session."""
    now = time.time()
    if now - _AUTO_APPROVE_NOTE_AT.get(session_id, 0.0) < _AUTO_APPROVE_MIN_INTERVAL:
        return  # coalesce a burst of in-scope POSTs into one visible note
    _AUTO_APPROVE_NOTE_AT[session_id] = now
    await publish({"kind": "auto_approved", "session_id": session_id, "pentest_id": pentest_id,
                   "tool": tool, "rule": rule, "reason": reason})


def _usage_get(u: Any, key: str) -> int:
    """Read a token count off Claude's per-turn usage (a dict or an object), defaulting to 0."""
    v = u.get(key) if isinstance(u, dict) else getattr(u, key, None)
    try:
        return int(v or 0)
    except (TypeError, ValueError):
        return 0


def _usage_parts(u: Any) -> tuple[int, int, int, int]:
    """(fresh input, output, cache read, cache write) from an Anthropic usage block — SDK/API field names
    input_tokens / output_tokens / cache_read_input_tokens / cache_creation_input_tokens."""
    return (_usage_get(u, "input_tokens"), _usage_get(u, "output_tokens"),
            _usage_get(u, "cache_read_input_tokens"), _usage_get(u, "cache_creation_input_tokens"))


def _claude_context_max(model: str | None) -> int:
    """Best-effort context window (tokens) for the usage meter's denominator. Claude models are 200k;
    a model id hinting at the 1M-context beta gets 1M. Only used to draw the fill bar."""
    m = (model or "").lower()
    if "1m" in m or "-1000k" in m:
        return 1_000_000
    return 200_000


@runtime_checkable
class AgentHandle(Protocol):
    """The minimal surface the registry helpers use — satisfied by both LiveAgent (Claude runtime)
    and CopilotAgent (Copilot runtime), so they share one registry / cap / lookup."""

    session_id: str
    kind: str
    pentest_id: str | None
    role: str | None

    async def stop(self) -> None: ...
    async def interrupt(self) -> None: ...


# Keyed by session_id; holds agents of EITHER runtime (they satisfy AgentHandle).
_REGISTRY: dict[str, AgentHandle] = {}

# Sessions the operator has DURABLY paused (freeze-the-swarm). The adapter's own-loop also parks at its turn
# gate, but this set is the runtime-agnostic guard every RE-DRIVER checks (budget wrap-up, conclude nudge,
# autonomy watchdog, board broadcast) so a paused agent is never re-fed and the pause holds.
_PAUSED: set[str] = set()

# Per-session resume events — the HOLD GATE the run loops actually block on. An event that is SET means "may
# run"; pausing a session CLEARS it, so every run loop (Claude/Copilot/Codex/Cursor via wait_while_paused, and
# indirectly the own-loop's own gate) parks until resume() SETS it again. This is the ONE runtime-agnostic
# mechanism behind the held-message queue: while a session is paused, anything delivered to its inbox simply
# waits at the gate and is processed, in order, exactly once, when the event is set on resume.
_RESUME_EVTS: dict[str, asyncio.Event] = {}


def _resume_event(session_id: str) -> asyncio.Event:
    evt = _RESUME_EVTS.get(session_id)
    if evt is None:
        evt = asyncio.Event()
        evt.set()  # default: not paused → may run
        _RESUME_EVTS[session_id] = evt
    return evt


def is_paused(session_id: str) -> bool:
    return session_id in _PAUSED


# Sessions the operator STOPPED. A stopped agent leaves the registry only when its run loop unwinds, and
# timers armed before the stop (budget wrap-up, conclude fallback, autonomy nudges, board pings, reporter /
# coordinator feeds) may fire in that window. Every re-driver checks this so nothing is sent to, or
# published on behalf of, a session after its stop. Cleared when the session is registered again (revive).
_STOPPED: set[str] = set()


def is_stopped(session_id: str) -> bool:
    return session_id in _STOPPED


def mark_stopped(session_id: str) -> None:
    _STOPPED.add(session_id)


async def kill_tracked(session_id: str) -> int:
    """Kill every host process the session launched, backgrounded servers included (proc_tracker)."""
    from . import proc_tracker
    try:
        return await asyncio.to_thread(proc_tracker.kill_all, session_id)
    except Exception:
        return 0


def _persist_paused(session_id: str, on: bool) -> None:
    """Durably record the pause flag on the session's resume handle, so a backend restart keeps a frozen
    session frozen (resume_store.resumable() — and thus autonomy.auto_resume_on_restart — skips it). Best-effort
    and only when a handle already exists (a bare unit-test agent has none)."""
    try:
        from . import resume_store
        if resume_store.get(session_id) is not None:
            resume_store.save(session_id, paused=bool(on))
    except Exception:
        pass


def set_paused(session_id: str, on: bool) -> None:
    """THE durable-pause switch: toggle membership of the freeze set, the hold-gate event, and the persisted
    flag together, so every re-driver guard and every run-loop gate sees one coherent state."""
    if on:
        _PAUSED.add(session_id)
        _resume_event(session_id).clear()  # close the gate: run loops park
    else:
        _PAUSED.discard(session_id)
        _resume_event(session_id).set()    # open the gate: held messages flow
    _persist_paused(session_id, on)


def release_paused(session_id: str) -> None:
    """Unblock a run loop parked at the pause gate WITHOUT clearing the freeze (used by stop(): a paused +
    stopped session must leave its gate at once so the loop can reach the None sentinel and clean up — the
    loop's own stop check then makes it exit instead of running)."""
    _resume_event(session_id).set()


def cleanup_session(session_id: str) -> None:
    """Drop a session's pause bookkeeping when its run loop ends (so the sets/events don't leak)."""
    _PAUSED.discard(session_id)
    _RESUME_EVTS.pop(session_id, None)
    try:  # the session's shell no longer runs anywhere: drop its full-control (in-container) registration
        from . import sandbox as _sbx
        _sbx.set_full_control_session(session_id, False)
        _sbx.set_sandboxed_session(session_id, False)
    except Exception:
        pass
    try:  # drop the per-session model-dedup so a revived session re-announces its model
        from . import claude_adapter
        claude_adapter.forget_session(session_id)
    except Exception:
        pass


def purge_pentest(pentest_id: str | None) -> list[str]:
    """Clear the per-session latches/bookkeeping for every session of a pentest: pause/stop sets,
    resume-gate events, the model-dedup, and that pentest's pending permission requests. Returns the session
    ids seen. Called by the reset/delete purge helper."""
    try:  # rate-limit back-offs of this pentest (scheduled resumes) die with it
        from . import ratelimit as _rl
        _rl.forget_pentest(pentest_id)
    except Exception:  # noqa: BLE001
        pass
    from .state import AGENT_META
    sids = {sid for sid, m in list(AGENT_META.items()) if m.get("pentest_id") == pentest_id}
    sids |= {m.get("session_id") for m in list(PENDING_REQUESTS.values()) if m.get("pentest_id") == pentest_id}
    for sid in list(sids):
        if not sid:
            continue
        _PAUSED.discard(sid)
        _STOPPED.discard(sid)
        _RESUME_EVTS.pop(sid, None)
        try:
            from . import claude_adapter
            claude_adapter.forget_session(sid)
        except Exception:  # noqa: BLE001
            pass
        try:  # http_request cookie jars (in memory) die with their sessions / pentest
            from . import cookie_jar
            cookie_jar.forget_session(sid)
        except Exception:  # noqa: BLE001
            pass
    try:
        from . import cookie_jar
        cookie_jar.purge_pentest(str(pentest_id or ""))
    except Exception:  # noqa: BLE001
        pass
    drop_pending_for_pentest(pentest_id)
    return [s for s in sids if s]


async def wait_while_paused(session_id: str, stop_check: Callable[[], bool]) -> None:
    """Block the caller's run loop while the session is durably paused. Returns as soon as the session is
    resumed OR stopped (release_paused sets the event and stop_check() turns True). This is the hold gate for
    the runtimes without an internal turn gate (Claude/Copilot/Codex/Cursor); the own-loop has its own."""
    while is_paused(session_id) and not stop_check():
        await _resume_event(session_id).wait()


# ---- session end reasons -----------------------------------------------------------------
# The vocabulary the UI expects on a done/status event + AGENT_META + the live/resumable APIs.
END_REASONS = ("completed", "stopped", "paused", "rate_limit", "overloaded", "model_error", "turn_cap",
               "budget", "give_up", "model_refusal", "error")


def _retry_after_detail(exc: Any) -> str:
    """A 'retry after Ns' hint from the provider's Retry-After header, if present."""
    resp = getattr(exc, "response", None)
    headers = getattr(resp, "headers", None)
    if not headers:
        return ""
    for key in ("retry-after-ms", "retry-after"):
        try:
            v = headers.get(key)
        except Exception:  # noqa: BLE001
            v = None
        if v:
            try:
                secs = float(v) / (1000.0 if key.endswith("ms") else 1.0)
                return f"retry after {secs:.0f}s"
            except (TypeError, ValueError):
                return f"retry after {v}"
    return ""


def classify_error(exc: BaseException) -> tuple[str, str]:
    """Map a provider/SDK/runtime exception to (end_reason, end_detail). Classifies HTTP 429 (rate_limit) /
    529 (overloaded), SDK rate-limit/overloaded text, 5xx (model_error) and network errors (error)."""
    from . import refusal as _refusal

    raw = f"{type(exc).__name__}: {exc}"
    text = raw.lower()
    status = getattr(exc, "status_code", None) or getattr(getattr(exc, "response", None), "status_code", None)
    if _refusal.is_model_refusal(raw):  # the provider's SAFETY system refused: terminal, never retried
        return "model_refusal", _refusal.detail_of(raw)
    retry = _retry_after_detail(exc)
    if status == 429 or "rate limit" in text or "rate_limit" in text or "too many requests" in text:
        return "rate_limit", (retry or "provider rate limit")
    if status == 529 or "overloaded" in text or "overload" in text:
        return "overloaded", (retry or "provider overloaded")
    if isinstance(exc, (TimeoutError, ConnectionError)) or "timeout" in text or "connection" in text \
            or "network" in text:
        return "error", f"network error: {type(exc).__name__}"
    if isinstance(status, int) and status >= 500:
        return "model_error", f"HTTP {status}"
    return "error", f"{type(exc).__name__}: {exc}"[:300]


def record_end_reason(session_id: str, reason: str, detail: str = "") -> None:
    """Persist the end reason on AGENT_META (read by the live/resumable APIs) and on the resume handle
    (so a resumable session shows why it ended). Best-effort."""
    try:
        from .state import AGENT_META
        m = AGENT_META.get(session_id)
        if m is not None:
            m["end_reason"] = reason
            m["end_detail"] = detail
    except Exception:  # noqa: BLE001
        pass
    try:
        from . import resume_store
        if resume_store.get(session_id) is not None:
            resume_store.save(session_id, end_reason=reason, end_detail=detail)
    except Exception:  # noqa: BLE001
        pass


def claude_turn_error(error: str | None, text: str = "") -> tuple[str, str] | None:
    """(end_reason, detail) for a Claude turn whose AssistantMessage carried an SDK `error`
    (claude_agent_sdk.types.AssistantMessageError), or None. The CLI puts the human text — e.g. "You've hit your
    5-hour limit · resets 2:50am (Europe/Berlin)" — in the same message; it becomes the detail (the reset hint the
    rate-limit back-off reads)."""
    e = str(error or "").strip().lower()
    if not e:
        return None
    t = " ".join(str(text or "").split())[:300]
    from . import refusal as _refusal

    # "API Error: <model>'s safeguards flagged this message …" comes as error 'invalid_request': a SAFETY refusal,
    # not a malformed request and not a rate limit — terminal for the agent (refusal.py), never retried.
    if e != "rate_limit" and _refusal.is_model_refusal(t):
        return "model_refusal", t
    if e == "rate_limit":
        return "rate_limit", t or "provider rate limit"
    if e == "server_error" and "overload" in t.lower():
        return "overloaded", t
    if e == "server_error":
        return "model_error", t or e
    return "error", f"{e}: {t}" if t else e


def end_fields(session_id: str, reason: str, detail: str = "") -> dict:
    """Record + return the end fields to merge into a done/status event."""
    reason = reason if reason in END_REASONS else "error"
    if reason == "stopped":
        from . import refusal as _refusal

        if _refusal.is_refused(session_id):  # ended by the refusal observer, not by the operator
            reason = "model_refusal"
            detail = detail or (_refusal.refused_detail(session_id))
    record_end_reason(session_id, reason, detail)
    return {"end_reason": reason, "end_detail": detail}


class LiveAgent:
    def __init__(
        self,
        session_id: str,
        publish: Publish,
        options: ClaudeAgentOptions,
        kind: str = "agent",
        pentest_id: str | None = None,
        role: str | None = None,
        record_resume: Callable[..., None] | None = None,  # persist the SDK session id for resume
    ):
        self.session_id = session_id
        self.publish = publish
        self.options = options
        self.kind = kind
        self.pentest_id = pentest_id
        self.role = role
        self._record_resume = record_resume
        self._sdk_sid: str | None = None  # claude's own session id (the resume handle)
        self._tok_in = 0   # cumulative prompt tokens across turns (cost awareness / usage meter)
        self._tok_out = 0  # cumulative completion tokens
        self._tok_cr = 0   # cumulative cache-read prompt tokens (a subset of _tok_in)
        self._tok_cw = 0   # cumulative cache-write (cache_creation) prompt tokens (a subset of _tok_in)
        self.inbox: asyncio.Queue = asyncio.Queue()
        self.client: ClaudeSDKClient | None = None
        self._stop = False
        self._end_reason = "completed"  # Set on error; stop() path overrides to "stopped"
        self._end_detail = ""
        self._turn_end_reason = "completed"  # Why the last turn stopped (idle status)
        self._turn_end_detail = ""
        self._task: asyncio.Task | None = None

    async def start(self, initial: str | None = None) -> None:
        if initial:
            await self.inbox.put(initial)
        self._task = asyncio.create_task(self._run())

    async def send(self, text: str) -> None:
        await self.inbox.put(text)

    async def interrupt(self) -> None:
        """Halt the current turn (the agent stays alive and returns to idle)."""
        expect_cli_exit()
        try:
            if self.client is not None:
                await self.client.interrupt()
        except Exception:
            pass

    async def pause(self) -> None:
        """DURABLE pause for the Claude runtime (which has no internal turn gate): mark the freeze and abort
        the in-flight turn. The _run loop then parks at the shared pause gate (wait_while_paused) instead of
        starting the next (or held) message — so a budget/conclude/board re-feed can't un-pause the swarm."""
        set_paused(self.session_id, True)
        await self.interrupt()

    async def resume(self) -> None:
        set_paused(self.session_id, False)

    async def set_model(self, model: str | None) -> None:
        try:
            if self.client is not None:
                await self.client.set_model(model or None)
        except Exception:
            pass

    async def stop(self) -> None:
        self._stop = True
        expect_cli_exit()
        release_paused(self.session_id)  # a paused+stopped loop must leave its gate immediately (no hang)
        try:
            if self.client is not None:
                await self.client.interrupt()
        except Exception:
            pass
        await self.inbox.put(None)  # unblock the loop

    async def _run(self) -> None:
        try:
            from .claude_sandbox import transport_for  # Docker sandbox: CLI inside the pentest container (or None)

            transport = transport_for(self.options, self.pentest_id)
            # Full-control sandbox: this session's Bash runs as root in the disposable container → the approval
            # gate relaxes in-container-only clauses for it (app.full_control). Decided HERE, where the transport
            # (host vs container) is chosen, so the gate can never relax a command that runs on the host.
            from . import sandbox as _sbx
            _sbx.set_sandboxed_session(self.session_id, transport is not None)
            _sbx.set_full_control_session(
                self.session_id, transport is not None
                and bool(getattr(getattr(getattr(transport, "_plan", None), "executor", None), "full_control", False)))
            async with ClaudeSDKClient(options=self.options, transport=transport) as client:
                self.client = client
                # Track the SDK's CLI subprocess (the SDK runs Bash itself): on stop its whole job/tree dies.
                from . import proc_tracker
                proc_tracker.track(self.session_id, proc_tracker.find_pid(client), self.pentest_id)
                await self.publish({"kind": "status", "session_id": self.session_id, "state": "idle"})
                while not self._stop:
                    text = await self.inbox.get()
                    if text is None or self._stop:
                        break
                    # DURABLE pause gate: a paused session HOLDS whatever was just delivered (a reporter/
                    # coordinator feed, an overseer ask-forward, a board ping, an operator message) until
                    # resume() — nothing starts a turn while frozen. Items queued meanwhile stay in inbox
                    # order and are processed, exactly once, on resume.
                    if is_paused(self.session_id) and not self._stop:  # idle because the operator froze it
                        pef = end_fields(self.session_id, "paused", "")
                        await self.publish({"kind": "status", "session_id": self.session_id,
                                            "state": "idle", **pef})
                    await wait_while_paused(self.session_id, lambda: self._stop)
                    if self._stop:
                        break
                    self._turn_end_reason, self._turn_end_detail = "completed", ""  # reset for this turn
                    turn_err: tuple[str, str] | None = None   # an SDK model error seen this turn (rate limit, …)
                    retry_at: float | None = None             # the CLI's rate-limit reset time (epoch s), if given
                    await self.publish({"kind": "status", "session_id": self.session_id, "state": "running"})
                    await client.query(text)
                    # Usage accounting: every API call's AssistantMessage carries that call's usage (deduped by
                    # message id — one call yields one message per content block), so the budget sees usage at
                    # each TOOL boundary, not only at turn end. The turn-end ResultMessage is authoritative.
                    base = (self._tok_in, self._tok_out, self._tok_cr, self._tok_cw)
                    per_call: dict[str, tuple[int, int, int, int]] = {}
                    async for msg in client.receive_response():
                        # Capture claude's OWN session id (the resume handle) from the stream — persist it once
                        # so this conversation can be continued after a restart.
                        sdk_sid = getattr(msg, "session_id", None)
                        if sdk_sid and sdk_sid != self._sdk_sid:
                            self._sdk_sid = sdk_sid
                            if self._record_resume:
                                try:
                                    self._record_resume(token=str(sdk_sid))
                                except Exception:
                                    pass
                        await _emit(self.session_id, msg, self.publish)
                        # A model error (the account's usage/rate limit, …) comes as an AssistantMessage with
                        # `error` set and the CLI's text; the ResultMessage that follows only says is_error.
                        if isinstance(msg, AssistantMessage) and getattr(msg, "error", None) and turn_err is None:
                            txt = " ".join(getattr(b, "text", "") for b in (msg.content or [])
                                           if isinstance(getattr(b, "text", None), str))
                            turn_err = claude_turn_error(msg.error, txt)
                        if _RateLimitEvent is not None and isinstance(msg, _RateLimitEvent):
                            info = getattr(msg, "rate_limit_info", None)
                            if str(getattr(info, "status", "") or "") == "rejected" and getattr(info, "resets_at", None):
                                retry_at = float(info.resets_at)
                        # Context/usage meter: Claude reports per-turn token usage on the turn-end
                        # ResultMessage — surface it like the own-loop does so the window shows context fill.
                        turn: tuple[int, int, int, int] | None = None
                        ctx = 0
                        if isinstance(msg, AssistantMessage) and getattr(msg, "usage", None)                                 and getattr(msg, "message_id", None):
                            fi, o, cr, cw = per_call[msg.message_id] = _usage_parts(msg.usage)
                            ctx = fi + cr + cw
                            turn = tuple(sum(v[i] for v in per_call.values()) for i in range(4))  # type: ignore
                        if isinstance(msg, ResultMessage):
                            # Turn-level end reason: the SDK's ResultMessage.subtype says why the turn
                            # stopped — 'error_max_turns' → turn_cap; any other error subtype → error.
                            sub = str(getattr(msg, "subtype", "") or "").lower()
                            if "max_turns" in sub:
                                self._turn_end_reason, self._turn_end_detail = "turn_cap", sub
                            elif turn_err is not None:  # rate_limit / overloaded / model_error with the CLI's text
                                self._turn_end_reason, self._turn_end_detail = turn_err
                            elif (getattr(msg, "is_error", False) or sub.startswith("error")) \
                                    and _budget_stopped(self.session_id):
                                # the budget interrupted the turn (error_during_execution): an expected end
                                self._turn_end_reason, self._turn_end_detail = \
                                    "budget", "stopped by the token / time budget"
                            elif getattr(msg, "is_error", False) or sub.startswith("error"):
                                self._turn_end_reason, self._turn_end_detail = "error", sub or "turn error"
                        if isinstance(msg, ResultMessage) and getattr(msg, "usage", None):
                            fi, o, cr, cw = _usage_parts(msg.usage)
                            summed = [sum(v[i] for v in per_call.values()) for i in range(4)]
                            # never below what was already published mid-turn (a drop would read as a reset)
                            turn = tuple(max(a, b) for a, b in zip((fi, o, cr, cw), summed))  # type: ignore
                            last = list(per_call.values())[-1] if per_call else (fi, o, cr, cw)
                            ctx = last[0] + last[2] + last[3]
                        if turn is not None:
                            fi, o, cr, cw = turn
                            self._tok_in = base[0] + fi + cr + cw  # in_tokens = ALL prompt tokens (incl. cache)
                            self._tok_out = base[1] + o
                            self._tok_cr = base[2] + cr
                            self._tok_cw = base[3] + cw
                            await self.publish({
                                "kind": "usage", "session_id": self.session_id,
                                "context_tokens": ctx,
                                "context_max": _claude_context_max(getattr(self.options, "model", None)),
                                "in_tokens": self._tok_in, "out_tokens": self._tok_out,
                                "cache_read_tokens": self._tok_cr, "cache_write_tokens": self._tok_cw,
                            })
                    if not self._stop:
                        # Carry WHY this turn stopped (turn_cap / error / completed).
                        tef = end_fields(self.session_id, self._turn_end_reason, self._turn_end_detail)
                        if retry_at and self._turn_end_reason == "rate_limit":
                            tef["retry_at"] = retry_at  # read by the rate-limit back-off (ratelimit.py)
                        await self.publish({"kind": "status", "session_id": self.session_id,
                                            "state": "idle", **tef})
                    if self._turn_end_reason == "budget":
                        # stays idle and resumable (raising the budget lets it continue); if the session ends
                        # here it ended on the budget, not on an error
                        self._end_reason, self._end_detail = "budget", self._turn_end_detail
                    if self._turn_end_reason == "model_refusal":
                        # The provider's safety system refused this conversation: re-asking it (queued feeds,
                        # the conclude fallback, a nudge) is refused again. End the session here (refusal.py).
                        self._end_reason, self._end_detail = "model_refusal", self._turn_end_detail
                        break
        except Exception as exc:
            # the budget interrupted this agent: its CLI exiting non-zero is the expected end, not an error
            budget_stop = _budget_stopped(self.session_id)
            if budget_stop and not self._stop:
                self._end_reason, self._end_detail = "budget", "stopped by the token / time budget"
            elif is_expected_exit_error(str(exc)) and not self._stop:
                self._end_reason, self._end_detail = "stopped", "the CLI exited after sonata interrupted it"
            elif not self._stop:  # a stop kills the CLI process outright; its broken pipe is not an error
                self._end_reason, self._end_detail = classify_error(exc)
                await self.publish(
                    {"kind": "error", "session_id": self.session_id,
                     "message": f"{type(exc).__name__}: {exc}{_cli_not_found_hint(exc, self.session_id)}"}
                )
        finally:
            reason = "stopped" if self._stop else getattr(self, "_end_reason", "completed")
            ef = end_fields(self.session_id, reason, getattr(self, "_end_detail", ""))
            await self.publish({"kind": "done", "session_id": self.session_id, "summary": "session ended", **ef})
            await self.publish({"kind": "status", "session_id": self.session_id, "state": "done", **ef})
            _REGISTRY.pop(self.session_id, None)
            cleanup_session(self.session_id)


# ---- an EXPECTED CLI exit is not an error ----------------------------------------------------------------------
# When sonata stops / interrupts a Claude agent (operator stop, budget exhaustion, pause) the CLI process may exit
# with code 1 and the SDK logs "Fatal error in message reader: Command failed with exit code 1" at ERROR level —
# noise in every budget-limited run (seen on Windows). Within EXPECTED_EXIT_WINDOW_S of such a stop that line is
# demoted to DEBUG; any other SDK error still logs as an error.
EXPECTED_EXIT_WINDOW_S = 60.0
_EXPECTED_EXIT_UNTIL = 0.0


def expect_cli_exit(window: float = EXPECTED_EXIT_WINDOW_S) -> None:
    global _EXPECTED_EXIT_UNTIL
    _EXPECTED_EXIT_UNTIL = max(_EXPECTED_EXIT_UNTIL, time.time() + window)


def _budget_stopped(session_id: str) -> bool:
    """The token / time budget (this agent's or the pentest's) has stopped this agent."""
    try:
        from . import budget as _budget
        return _budget.REG.agent_state(session_id) == "exhausted"
    except Exception:  # noqa: BLE001
        return False


def is_expected_exit_error(text: str) -> bool:
    """A CLI 'exit code N' failure that follows a stop sonata itself caused."""
    t = str(text or "")
    return time.time() < _EXPECTED_EXIT_UNTIL and "exit code" in t.lower() and (
        "message reader" in t.lower() or "command failed" in t.lower())


def _cli_not_found_hint(exc: BaseException, session_id: str | None = None) -> str:
    """Exit 127 is the shell's 'command not found': name the likely cause instead of a bare exit code."""
    t = str(exc or "").lower()
    if "exit code 127" not in t and "exit code: 127" not in t:
        return ""
    try:
        from . import sandbox as _sandbox
        boxed = _sandbox.sandboxed_session(session_id)
    except Exception:  # noqa: BLE001
        boxed = False
    if boxed:
        return (" — the agent CLI was not found inside the sandbox container. Use an image that ships it "
                "(`make worker-image` builds sonata-worker) as the sandbox image.")
    return " — the agent CLI (or a command it needs) was not found. Check that the runtime's CLI is installed."


class _ExpectedExitFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        try:
            msg = record.getMessage()
        except Exception:  # noqa: BLE001
            return True
        if record.levelno >= logging.ERROR and is_expected_exit_error(msg):
            record.levelno, record.levelname = logging.DEBUG, "DEBUG"
            return logging.getLogger(record.name).isEnabledFor(logging.DEBUG)
        return True


logging.getLogger("claude_agent_sdk._internal.query").addFilter(_ExpectedExitFilter())


def register(agent: AgentHandle) -> None:
    _STOPPED.discard(agent.session_id)  # a revived session is live again
    _REGISTRY[agent.session_id] = agent


def get(session_id: str) -> AgentHandle | None:
    return _REGISTRY.get(session_id)


def count_for(pentest_id: str | None) -> int:
    """How many live agents (incl. idle-but-alive ones holding a subprocess) this pentest has —
    the basis for the per-pentest spawn cap. Slots free when an agent is stopped/closed."""
    return sum(1 for a in _REGISTRY.values() if a.kind == "agent" and a.pentest_id == pentest_id)


def has_role(pentest_id: str | None, role: str) -> bool:
    """Is an agent of this role currently live for the pentest? (Used to dedup the reporter.)"""
    return any(a.pentest_id == pentest_id and a.role == role for a in _REGISTRY.values())


def count_role(pentest_id: str | None, role: str) -> int:
    """How many live agents of a given role this pentest has — the basis for the per-model concurrent
    solver cap (one Claude + one DeepSeek, not three Claudes)."""
    return sum(1 for a in _REGISTRY.values() if a.pentest_id == pentest_id and a.role == role)


def find_by_kind(pentest_id: str | None, kind: str) -> AgentHandle | None:
    """The live session of a given kind for a pentest (e.g. the overseer) — None if not running."""
    return next((a for a in _REGISTRY.values() if a.pentest_id == pentest_id and a.kind == kind), None)


def find_by_role(pentest_id: str | None, role: str) -> AgentHandle | None:
    """The live agent of a given role for a pentest (e.g. the reporter) — None if not running.
    Used to FEED late handoffs to the single reporter instead of spawning duplicates."""
    return next((a for a in _REGISTRY.values() if a.pentest_id == pentest_id and a.role == role), None)


async def broadcast_board(pentest_id: str | None, exclude_sid: str, text: str, channel: str | None = None) -> int:
    """Push a short board-update alert to every OTHER live board-eligible teammate of a pentest, so a
    discovery / dead-end reaches them in REAL TIME (not only when they next poll the board). Targeted at the
    board roles (solver / vulnerability-researcher / validator) ONLY — analysis/planner/coordinator/reporter
    must NOT be pulled in by a board ping. `channel` scopes it: None = whole pentest (CTF swarm — all solvers);
    a surface channel = only teammates on that SAME attack surface (a researcher + its validators), so a
    non-overlapping researcher is never alerted about someone else's surface. Queued on each inbox, processed
    at its next turn boundary (never interrupts an in-flight turn). Best-effort. Returns the count alerted."""
    from . import board  # lazy: avoid import order coupling
    n = 0
    for a in list(_REGISTRY.values()):
        if not (a.kind == "agent" and a.pentest_id == pentest_id and a.session_id != exclude_sid):
            continue
        if is_paused(a.session_id) or is_stopped(a.session_id):
            continue  # a frozen/stopped teammate must not be woken by a board ping (keeps pause/stop real)
        if getattr(a, "role", None) not in board.GATED_ROLES:
            continue
        if channel is not None and board.channel_for(a.session_id) != channel:
            continue  # per-surface board: only alert teammates working the SAME attack surface
        try:
            await a.send(text)
            n += 1
        except Exception:
            pass
    return n


async def stop_agent(session_id: str) -> bool:
    mark_stopped(session_id)  # latch first: no timer / feed may re-drive it from here on
    agent = _REGISTRY.get(session_id)
    if agent is None:
        await kill_tracked(session_id)  # an ended session may have left a backgrounded server behind
        return False
    await agent.stop()
    await kill_tracked(session_id)  # everything it launched, including backgrounded servers
    return True


async def stop_all_for(pentest_id: str | None) -> int:
    """Stop every live agent (cascade agents + chat/overseer) of a pentest — used by the reset action.
    Returns how many were stopped. Each agent's own run-loop pops itself from the registry as it ends."""
    sids = [a.session_id for a in list(_REGISTRY.values()) if a.pentest_id == pentest_id]
    for sid in sids:
        await stop_agent(sid)
    from . import proc_tracker
    await asyncio.to_thread(proc_tracker.kill_pentest, pentest_id)  # servers left by already-ended sessions
    return len(sids)


async def stop_all() -> int:
    """EMERGENCY STOP — halt EVERY live session across ALL pentests, immediately cutting each one's
    connection to its provider (the safety control). Returns how many were stopped."""
    sids = [a.session_id for a in list(_REGISTRY.values())]
    for sid in sids:
        await stop_agent(sid)
    return len(sids)


PAUSED_NOTE = "paused by you - the current turn was stopped. Send a message to continue."


async def pause_all() -> int:
    """PAUSE EVERY live session across ALL pentests — INTERRUPT each in-flight turn (kill its running shell,
    cancel the provider call) but keep the session ALIVE and resumable by sending it another turn. This is
    the safety control the operator actually wants: freeze the
    swarm at a crucial moment WITHOUT tearing everything down (unlike stop_all, which cuts the connections).
    Returns how many were paused. Best-effort per agent."""
    n = 0
    for a in list(_REGISTRY.values()):
        try:
            set_paused(a.session_id, True)  # latch the freeze + close the gate BEFORE interrupting (no re-feed slips in)
            pause = getattr(a, "pause", None)
            if callable(pause):
                await pause()  # also aborts the in-flight turn and parks the run loop at its gate
            else:
                await a.interrupt()  # a runtime without pause() still parks via the shared gate (wait_while_paused)
            n += 1
            try:
                from .state import bus
                await bus.publish({"kind": "note", "session_id": a.session_id, "message": PAUSED_NOTE})
            except Exception:  # noqa: BLE001
                pass
        except Exception:
            pass
    return n
