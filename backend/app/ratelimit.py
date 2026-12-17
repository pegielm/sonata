"""Back off and RESUME a live agent whose turn ended on a provider rate limit — every runtime, server and headless.

Before this, a Claude account usage limit ("You've hit your 5-hour limit · resets 2:50am (Europe/Berlin)") ended
the turn as a generic `error`, the conclude fallback immediately asked the agent again (and hit the same limit),
and a headless run went quiescent and reported `completed` with exit 0. Now:

  * the runtimes stamp `end_reason: "rate_limit"` on the idle status of such a turn (Claude: the SDK's
    ``AssistantMessage.error == "rate_limit"`` / a ``RateLimitEvent`` with status ``rejected`` and its
    ``resets_at``; the own loop / Copilot already did), optionally with ``retry_at`` (epoch seconds);
  * :func:`attach` (wired next to the conclude fallback in ``orchestration.launch_agent``) sees that idle status,
    works out how long to wait — the reset time the provider reported (``retry_at``, "resets 2:50am (Zone)",
    "retry after 30s", "try again in 5 minutes"), else the shared exponential backoff
    (``autonomy.backoff_delay``) — rewrites the status' ``end_detail`` to "retry after Ns — auto-resume at HH:MM"
    (the UI shows a countdown from it), publishes a note, and sends the SAME session a resume prompt when the
    wait is over. A turn that then ends normally clears the state; another rate limit backs off again
    (attempt + 1);
  * the total wait is capped by the run's deadline (``set_deadline`` — headless ``--timeout``) and by
    ``SONATA_RATE_LIMIT_MAX_WAIT_S`` (default 6 h). A wait that does not fit is not scheduled: the session is
    marked as given up, and a headless run ends with reason ``rate_limited`` (non-zero exit), never ``completed``.

Overloaded (529) ends get the same treatment with the plain backoff. A session that DIED on a rate limit (an
exception ended the whole session, status ``done``) cannot be resumed in place: it is recorded as blocked (the
server's autonomy watchdog re-launches such sessions; a headless run reports ``rate_limited``).
"""

from __future__ import annotations

import asyncio
import datetime as _dt
import logging
import os
import re
import time
from dataclasses import dataclass
from typing import Any

log = logging.getLogger("ratelimit")

TRANSIENT = frozenset({"rate_limit", "overloaded"})
RESUME_TEXT = ("[orchestrator] The model provider's rate limit has reset. Continue your task from exactly where you "
               "stopped; do not repeat work you already recorded.")
MARGIN_S = 30.0       # wait this long past a reported reset time (clock skew, the provider's own rounding)
MIN_WAIT_S = 5.0
UNKNOWN_CAP_S = 600.0  # no reset time reported: 5, 10, 20, 40 … s, capped here


def max_wait_s() -> float:
    try:
        v = float(os.environ.get("SONATA_RATE_LIMIT_MAX_WAIT_S", "") or 6 * 3600)
    except ValueError:
        v = 6 * 3600
    return max(0.0, v)


# ---------------------------------------------------------------------------------------------------------
# parsing the provider's reset hint (pure)
# ---------------------------------------------------------------------------------------------------------
_MONTHS = {m: i for i, m in enumerate(("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov",
                                       "dec"), start=1)}
_RESET_AT = re.compile(
    r"resets?\s+(?:at\s+|on\s+)?(?:(?P<mon>[A-Za-z]{3,9})\.?\s+(?P<day>\d{1,2})(?:st|nd|rd|th)?,?\s+(?:at\s+)?)?"
    r"(?P<h>\d{1,2})(?::(?P<m>\d{2}))?\s*(?P<ap>am|pm)?"
    r"(?:\s*\((?P<tz>[A-Za-z][A-Za-z0-9_+\-]*(?:/[A-Za-z0-9_+\-]+)*)\))?", re.I)
_RESET_IN = re.compile(
    r"(?:retry[ _-]?after|retry\s+in|try\s+again\s+in|resets?\s+in|available\s+in)\s*[:=]?\s*"
    r"(?P<parts>(?:\d+(?:\.\d+)?\s*(?:ms|milliseconds?|s|secs?|seconds?|m|mins?|minutes?|h|hrs?|hours?)?\s*,?\s*)+)",
    re.I)
_PART = re.compile(r"(\d+(?:\.\d+)?)\s*(ms|milliseconds?|s|secs?|seconds?|m|mins?|minutes?|h|hrs?|hours?)?", re.I)


def _tz(name: str | None):
    if not name:
        return None
    if name.upper() == "UTC":
        return _dt.timezone.utc
    try:
        from zoneinfo import ZoneInfo

        return ZoneInfo(name)
    except Exception:  # noqa: BLE001 — unknown zone / no tz database: fall back to local time
        return None


def seconds_until_reset(text: str | None, now: float | None = None) -> float | None:
    """Seconds until the limit resets, read from a provider message; None when it names no time.

    Understands "resets 2:50am (Europe/Berlin)", "resets Dec 16, 2am (UTC)", "resets at 14:30",
    "retry after 30s", "retry-after: 120", "try again in 5 minutes", "resets in 2h 15m"."""
    t = str(text or "")
    now = time.time() if now is None else float(now)
    m = _RESET_IN.search(t)
    if m:
        total = 0.0
        for n, unit in _PART.findall(m.group("parts")):
            u = (unit or "s").lower()
            mult = 0.001 if u.startswith("ms") or u.startswith("milli") else 3600.0 if u.startswith("h") else \
                60.0 if u.startswith("m") else 1.0
            total += float(n) * mult
        return max(0.0, total)
    m = _RESET_AT.search(t)
    if not m:
        return None
    hour, minute = int(m.group("h")), int(m.group("m") or 0)
    ap = (m.group("ap") or "").lower()
    if not ap and not m.group("m"):
        return None  # a bare number ("resets 5") is not a time
    if ap == "pm" and hour < 12:
        hour += 12
    elif ap == "am" and hour == 12:
        hour = 0
    if hour > 23 or minute > 59:
        return None
    tz = _tz(m.group("tz"))
    base = _dt.datetime.fromtimestamp(now, tz) if tz else _dt.datetime.fromtimestamp(now).astimezone()
    if m.group("mon") and m.group("mon")[:3].lower() in _MONTHS:
        try:
            cand = base.replace(month=_MONTHS[m.group("mon")[:3].lower()], day=int(m.group("day")), hour=hour,
                                minute=minute, second=0, microsecond=0)
        except ValueError:
            return None
        if cand.timestamp() < now - 86400:  # "Jan 2" seen in late December → next year
            cand = cand.replace(year=cand.year + 1)
    else:
        cand = base.replace(hour=hour, minute=minute, second=0, microsecond=0)
        if cand.timestamp() <= now:
            cand += _dt.timedelta(days=1)
    return max(0.0, cand.timestamp() - now)


def wait_for(detail: str | None, attempt: int, *, retry_at: float | None = None, now: float | None = None) -> float:
    """How long to wait before resuming: the provider's reported wait (+1 s for a relative "retry after N",
    +MARGIN_S for a wall-clock reset time); with none reported, 5 s doubling per repeated hit (capped)."""
    now = time.time() if now is None else now
    known = None
    if retry_at:
        known = max(0.0, float(retry_at) - now)
    if known is None:
        known = seconds_until_reset(detail, now)
    if known is not None:
        # The provider said when: wait exactly that. A relative "retry after 5s" is precise, so only a 1 s margin;
        # a wall-clock reset time ("resets 2:50am") gets MARGIN_S for clock skew and rounding. No escalating
        # floor on top — it turned "retry after 5s" into a 60 s wait on the second hit.
        relative = retry_at is not None or bool(_RESET_IN.search(str(detail or "")))
        return max(MIN_WAIT_S, known + (1.0 if relative else MARGIN_S))
    # Nothing reported: start short (free tiers clear within seconds) and double per repeated hit.
    return min(UNKNOWN_CAP_S, MIN_WAIT_S * (2 ** max(0, int(attempt))))


# ---------------------------------------------------------------------------------------------------------
# per-pentest state
# ---------------------------------------------------------------------------------------------------------
@dataclass
class _Sess:
    reason: str = "rate_limit"
    detail: str = ""
    attempt: int = 0
    waited: float = 0.0       # total seconds of back-off scheduled for this session so far
    until: float = 0.0        # epoch seconds of the scheduled resume (0 = none scheduled)
    gave_up: bool = False     # the next wait did not fit the run's deadline / the max wait
    dead: bool = False        # the whole session ended on it (cannot be resumed in place)
    task: Any = None


_STATE: dict[str, dict[str, _Sess]] = {}
_DEADLINE: dict[str, float] = {}


def set_deadline(pentest_id: str, deadline: float | None) -> None:
    """Wall-clock (epoch) deadline of a run — no wait is scheduled past it."""
    if deadline is None:
        _DEADLINE.pop(str(pentest_id), None)
    else:
        _DEADLINE[str(pentest_id)] = float(deadline)


def _sessions(pentest_id: str | None) -> dict[str, _Sess]:
    return _STATE.setdefault(str(pentest_id or ""), {})


def waiting(pentest_id: str | None) -> bool:
    """Is any session of this pentest backing off with a resume scheduled?"""
    return any(s.until and not s.gave_up and not s.dead for s in _sessions(pentest_id).values())


def blocked(pentest_id: str | None) -> dict[str, dict]:
    """Sessions whose last turn ended on a rate limit and that have not recovered since:
    {session_id: {reason, detail, attempt, waited_s, gave_up, dead, until}}."""
    return {sid: {"reason": s.reason, "detail": s.detail, "attempt": s.attempt, "waited_s": round(s.waited, 1),
                  "gave_up": s.gave_up, "dead": s.dead, "until": s.until or None}
            for sid, s in _sessions(pentest_id).items()}


def clear(pentest_id: str | None, session_id: str) -> None:
    s = _sessions(pentest_id).pop(session_id, None)
    if s is not None and s.task is not None and not s.task.done():
        s.task.cancel()


def forget_pentest(pentest_id: str | None) -> None:
    for sid in list(_sessions(pentest_id)):
        clear(pentest_id, sid)
    _STATE.pop(str(pentest_id or ""), None)
    _DEADLINE.pop(str(pentest_id or ""), None)


def _hhmm(ts: float) -> str:
    return _dt.datetime.fromtimestamp(ts).astimezone().strftime("%H:%M")


def plan(pentest_id: str | None, session_id: str, reason: str, detail: str, *, retry_at: float | None = None,
         now: float | None = None) -> _Sess:
    """Record a rate-limited turn end and decide the back-off (pure apart from the state; no task started)."""
    now = time.time() if now is None else now
    sessions = _sessions(pentest_id)
    s = sessions.get(session_id)
    if s is None:
        s = sessions[session_id] = _Sess()
    else:
        s.attempt += 1
    if s.task is not None and not s.task.done():
        s.task.cancel()
    s.task = None
    s.reason, s.detail = reason, (detail or "").strip()
    delay = wait_for(s.detail, s.attempt, retry_at=retry_at, now=now)
    budget = max_wait_s() - s.waited
    dl = _DEADLINE.get(str(pentest_id or ""))
    if dl is not None:
        budget = min(budget, dl - now)
    if delay > budget:
        s.gave_up, s.until = True, 0.0
    else:
        s.gave_up = False
        s.until = now + delay
        s.waited += delay
    return s


def attach(agent: Any, pentest_id: str | None = None) -> None:
    """Wrap `agent.publish` with the rate-limit observer. Idempotent per agent object."""
    if getattr(agent, "_ratelimit_attached", False):
        return
    inner = agent.publish
    sid = agent.session_id
    pid = pentest_id if pentest_id is not None else getattr(agent, "pentest_id", None)

    async def _resume_later(s: _Sess, delay: float) -> None:
        try:
            await asyncio.sleep(max(0.0, delay))
            from .live_agents import is_stopped

            if getattr(agent, "_stop", False) or is_stopped(sid) or _sessions(pid).get(sid) is not s:
                return
            s.until = 0.0
            await inner({"kind": "note", "session_id": sid, "pentest_id": pid,
                         "message": f"rate limit: the back-off is over - resuming this session (attempt "
                                    f"{s.attempt + 1})."})
            await agent.send(RESUME_TEXT)
        except asyncio.CancelledError:
            pass
        except Exception:  # noqa: BLE001
            log.exception("rate-limit resume failed (session=%s)", sid)

    async def publish(ev: dict) -> None:
        try:
            k = ev.get("kind")
            st = ev.get("state")
            reason = str(ev.get("end_reason") or "")
            if k == "status" and st == "idle" and reason in TRANSIENT and not getattr(agent, "_stop", False):
                now = time.time()
                s = plan(pid, sid, reason, str(ev.get("end_detail") or ""), retry_at=ev.get("retry_at"), now=now)
                what = "rate limit" if reason == "rate_limit" else "provider overloaded"
                if s.gave_up:
                    detail = (f"{what}: the reset is past this run's deadline / the max wait - not resuming "
                              f"({s.detail or 'no reset time reported'})")
                    note = (f"{what}: not resuming automatically - the next try would be beyond this run's deadline "
                            f"or SONATA_RATE_LIMIT_MAX_WAIT_S ({s.detail or 'no reset time reported'}).")
                else:
                    delay = s.until - now
                    detail = (f"retry after {int(delay)}s - auto-resume at {_hhmm(s.until)}"
                              + (f" ({s.detail})" if s.detail else ""))
                    note = (f"{what}: backing off {int(delay)}s, then resuming this session automatically at "
                            f"{_hhmm(s.until)} (attempt {s.attempt + 1})" + (f" - {s.detail}" if s.detail else ""))
                    try:
                        s.task = asyncio.get_running_loop().create_task(_resume_later(s, delay))
                    except RuntimeError:
                        s.task = None
                ev = {**ev, "end_detail": detail}
                try:
                    from .live_agents import record_end_reason

                    record_end_reason(sid, reason, detail)
                except Exception:  # noqa: BLE001
                    pass
                await inner(ev)
                await inner({"kind": "note", "session_id": sid, "pentest_id": pid, "message": note,
                             "rate_limited": True})
                return
            if k == "status" and st == "idle" and reason and reason not in TRANSIENT and reason != "paused":
                clear(pid, sid)  # a turn ended normally (or for another reason): recovered
            elif k in ("done", "status") and st in ("done", "stopped") or k == "done":
                s = _sessions(pid).get(sid)
                if reason in TRANSIENT:
                    s = s or _sessions(pid).setdefault(sid, _Sess(reason=reason))
                    s.dead, s.until, s.detail = True, 0.0, str(ev.get("end_detail") or s.detail)
                    if s.task is not None and not s.task.done():
                        s.task.cancel()
                elif s is not None and s.task is not None and not s.task.done():
                    s.task.cancel()  # stopped while backing off: nothing to resume
                    s.until = 0.0
        except Exception:  # noqa: BLE001 — the observer must never break event delivery
            log.exception("rate-limit observer failed (session=%s)", sid)
        await inner(ev)

    agent.publish = publish
    agent._ratelimit_attached = True
