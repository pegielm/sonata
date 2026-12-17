"""CONCLUDE fallback — don't lose what an agent learned when its turn ends abnormally.

When a pipeline agent's turn ends in an `error`, on its turn cap (Claude: 'Turn cap reached') or on the own
loop's step cap ('step limit reached'), and it recorded NOTHING during that turn, we resume the SAME session
once with a short prompt asking it to bank only what it CONFIRMED (record_data / report_finding) and what is
still unknown — no new exploration. Bounded: one conclude turn per session, never for a conclude turn itself,
and a ~90 s hard cap (the turn is interrupted if it runs longer).

How it is wired (one place — orchestration.launch_agent):
  * `track_callbacks` wraps the file-store callbacks (rec_finding / rec_data / val_finding) — every runtime
    records through them, so "recorded something this turn" is runtime-agnostic (the skeptic/retest tools
    call `mark_recorded` themselves);
  * `attach(agent, role_def)` wraps `agent.publish` — every adapter publishes its status / error / note events
    through that attribute — to see turn start (status running), abnormal ends (error / cap notes) and turn
    end (status idle), and then calls `agent.send(CONCLUDE_PROMPT)`.

Runtimes: all five keep the session alive after a per-turn failure or a cap and accept `send()` (Claude
LiveAgent, own loop, Copilot, Codex, Cursor), so all five can conclude IN PLACE for errors / caps that end a
TURN. A failure that kills the whole SESSION (an exception escaping the run loop → `done`) cannot be resumed
in place and is not concluded. An explicit operator stop/close never triggers it (the adapters do not publish
`idle` once stopped, and `_stop` is checked). Switch: SETTINGS['conclude_fallback'] (default True).
"""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass, field
from typing import Any, Callable

log = logging.getLogger("pentest")

CONCLUDE_TIMEOUT = 90.0  # seconds — the conclude turn is interrupted after this

_RECORD_TOOLS_HINT = {
    (True, True): "use record_data / report_finding for evidenced items",
    (True, False): "use record_data for evidenced items",
    (False, True): "use report_finding for evidenced items",
}


def conclude_prompt(can_data: bool = True, can_finding: bool = True) -> str:
    hint = _RECORD_TOOLS_HINT.get((can_data, can_finding), "use your recording tools for evidenced items")
    return (f"Stop exploring. In ≤200 words record only what you CONFIRMED ({hint}) and what remains unknown. "
            "Do not run commands.")


CONCLUDE_PROMPT = conclude_prompt()

# In assisted/autonomous mode a TURN-CAP stop auto-continues ONCE (keep working) before the conclude
# fallback kicks in — budgets, not the turn cap, are the real brake, so a cap mid-work shouldn't lose the agent.
CONTINUE_PROMPT = ("You hit the per-turn step cap mid-task. FIRST record what you already have (findings / data / "
                   "evidence), THEN continue from where you stopped and finish your stage.")


def abnormal_reason(event: dict) -> str | None:
    """Does this event mark the CURRENT turn as having ended abnormally? → 'error' | 'turn-cap' | 'step-cap'."""
    k = event.get("kind")
    if k == "error":
        return "error"
    if k == "note":
        msg = str(event.get("message") or "").lower()
        if "turn cap reached" in msg:
            return "turn-cap"
        if "step limit reached" in msg:
            return "step-cap"
    return None


@dataclass
class SessionState:
    session_id: str
    kind: str = "agent"
    can_record: bool = True
    in_turn: bool = False
    activity: int = 0              # tool calls / text in the current turn (nothing learned → nothing to bank)
    recorded_in_turn: bool = False
    abnormal: str | None = None    # why the current turn ended badly
    concluded: bool = False        # the once-per-session guard
    in_conclude: bool = False      # the current turn IS the conclude (or auto-continue) turn
    continued: bool = False        # the once-per-session auto-continue-on-cap guard
    stopped: bool = False          # explicit operator stop / close / session ended
    turn_done: asyncio.Event | None = field(default=None, repr=False)


def should_conclude(s: Any, *, enabled: bool = True) -> bool:
    """The pure decision, from a SessionState or an equivalent dict, evaluated at a turn's end."""
    g = (lambda k, d=None: s.get(k, d)) if isinstance(s, dict) else (lambda k, d=None: getattr(s, k, d))
    return bool(
        enabled
        and g("kind", "agent") == "agent"
        and g("can_record", True)
        and g("abnormal")
        and not g("recorded_in_turn", False)
        and int(g("activity", 0) or 0) > 0
        and not g("concluded", False)
        and not g("in_conclude", False)
        and not g("stopped", False)
    )


_STATE: dict[str, SessionState] = {}


def state_for(session_id: str | None) -> SessionState | None:
    return _STATE.get(session_id or "")


def _ensure(session_id: str) -> SessionState:
    st = _STATE.get(session_id)
    if st is None:
        st = _STATE[session_id] = SessionState(session_id)
    return st


def mark_recorded(session_id: str | None) -> None:
    st = _STATE.get(session_id or "")
    if st is not None:
        st.recorded_in_turn = True


def track_callbacks(session_id: str, rec_finding: Callable, rec_data: Callable, val_finding: Callable):
    """Wrap the file-store callbacks so any successful write marks this session's turn as 'recorded'."""
    _ensure(session_id)

    def _wrap(fn: Callable) -> Callable:
        def inner(payload: dict):
            row = fn(payload)
            if row is not None:
                mark_recorded(session_id)
            return row
        return inner

    return _wrap(rec_finding), _wrap(rec_data), _wrap(val_finding)


def _enabled() -> bool:
    from .state import SETTINGS  # lazy: keep this module import-light

    return bool(SETTINGS.get("conclude_fallback", True))


def attach(agent: Any, role_def: Any = None, *, enabled: Callable[[], bool] | None = None,
           timeout: float = CONCLUDE_TIMEOUT, continue_on_cap: bool = False) -> SessionState:
    """Wrap `agent.publish` with the conclude observer. Idempotent per agent object.
    `continue_on_cap` (assisted/autonomous): a TURN-CAP end auto-continues ONCE ("record what you
    have, then keep going") instead of concluding; a second abnormal end then falls back to conclude."""
    st = _ensure(agent.session_id)
    st.kind = getattr(agent, "kind", "agent") or "agent"
    tools = list(getattr(role_def, "tools", None) or [])
    can_data, can_finding = "record_data" in tools, "report_finding" in tools
    st.can_record = (can_data or can_finding) if role_def is not None else True
    if getattr(agent, "_read_only", False) or getattr(agent, "_refusal", None):
        st.can_record = False  # Codex read-only sandbox can't reach the bridge; a refused Cursor role never ran
    if getattr(agent, "_conclude_attached", False):
        return st
    inner = agent.publish
    is_enabled = enabled or _enabled
    prompt = conclude_prompt(can_data, can_finding) if role_def is not None else CONCLUDE_PROMPT

    async def _run_conclude() -> None:
        st.turn_done = asyncio.Event()
        try:
            from .live_agents import is_stopped as _is_stopped
            if st.stopped or _is_stopped(agent.session_id):
                return
            await agent.send(prompt)
            await asyncio.wait_for(st.turn_done.wait(), timeout=timeout)
        except asyncio.TimeoutError:
            from .live_agents import is_stopped
            if st.stopped or is_stopped(agent.session_id):
                return  # the session was stopped meanwhile: nothing to interrupt, nothing to publish
            try:
                await agent.interrupt()
            except Exception:  # noqa: BLE001
                pass
            try:
                await inner({"kind": "note", "session_id": agent.session_id, "message": (
                    f"conclude step hit its {int(timeout)} s cap — interrupted.")})
            except Exception:  # noqa: BLE001
                pass
        except Exception:  # noqa: BLE001
            log.exception("conclude step failed (session=%s)", agent.session_id)

    async def publish(ev: dict) -> None:
        trigger = False
        try:
            k = ev.get("kind")
            if k == "status":
                s = ev.get("state")
                if s == "running" and not st.in_turn:
                    st.in_turn, st.activity, st.recorded_in_turn, st.abnormal = True, 0, False, None
                elif s == "idle":
                    if ev.get("end_reason") in ("rate_limit", "overloaded"):
                        # a provider rate limit / overload is not a failed turn to bank: asking again now just
                        # hits the same limit. ratelimit.py backs off and resumes the session instead.
                        st.abnormal = None
                    elif ev.get("end_reason") == "model_refusal":
                        # the provider's safety system refused this conversation: a conclude turn would be
                        # refused again (refusal.py ends the session instead).
                        st.abnormal = None
                        st.stopped = True
                    if st.in_turn:
                        st.in_turn = False
                        if st.in_conclude:
                            st.in_conclude = False
                            if st.turn_done is not None:
                                st.turn_done.set()
                        elif not getattr(agent, "_stop", False) and should_conclude(st, enabled=is_enabled()):
                            trigger = True
                elif s in ("done", "stopped"):
                    st.stopped = True
                    if st.turn_done is not None:
                        st.turn_done.set()
            elif k in ("tool_call", "assistant_text", "tool_result"):
                st.activity += 1
            elif k in ("finding", "data"):
                st.recorded_in_turn = True
            else:
                why = abnormal_reason(ev)
                if why and st.in_turn and not st.abnormal:
                    st.abnormal = why
        except Exception:  # noqa: BLE001 — the observer must never break event delivery
            log.exception("conclude observer failed (session=%s)", getattr(agent, "session_id", "?"))
        await inner(ev)
        # An OPERATOR pause/stop interrupts the turn → an abnormal end. Do NOT auto-continue or conclude a
        # frozen agent: that would re-send and defeat the freeze. The conclude/continue resumes on resume().
        from .live_agents import is_paused, is_stopped
        if trigger and not is_paused(agent.session_id) and not is_stopped(agent.session_id) \
                and not getattr(agent, "_stop", False):
            # A FIRST turn-cap end in assisted/autonomous mode auto-continues ONCE (keep working)
            # rather than concluding — the agent is told to record what it has, then finish its stage. A
            # second abnormal end (or a non-cap end) falls through to the conclude fallback below.
            if continue_on_cap and st.abnormal in ("turn-cap", "step-cap") and not st.continued \
                    and not st.concluded:
                st.continued = True
                try:
                    await inner({"kind": "note", "session_id": agent.session_id, "message": (
                        "turn cap reached — auto-continuing ONCE (record what you have first, then finish). "
                        "If it stalls again it will be asked to just conclude.")})
                except Exception:  # noqa: BLE001
                    pass
                asyncio.ensure_future(agent.send(CONTINUE_PROMPT))
                return
            st.concluded = True   # once per session — set BEFORE the turn starts
            st.in_conclude = True
            try:
                await inner({"kind": "note", "session_id": agent.session_id, "message": (
                    f"conclude fallback: the last turn ended abnormally ({st.abnormal}) without recording "
                    "anything — asking the agent once to record what it confirmed (≤200 words, no commands).")})
            except Exception:  # noqa: BLE001
                pass
            asyncio.ensure_future(_run_conclude())

    agent.publish = publish
    agent._conclude_attached = True
    return st


def forget(session_id: str) -> None:
    _STATE.pop(session_id, None)
