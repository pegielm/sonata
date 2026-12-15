"""MODEL SAFETY REFUSAL — a turn the model provider's safety system refused is TERMINAL for that agent.

A real run: Anthropic's real-time safeguards flagged a validator's turn ("API Error: <model>'s safeguards flagged
this message …", SDK ``AssistantMessage.error == "invalid_request"``). sonata treated it as an ordinary error,
re-drove the SAME session six more times and then ran the conclude fallback into it — every one refused again.
Re-asking the same conversation cannot succeed, and repeating it is exactly the traffic the safeguard flags.

Now:
  * the runtimes classify such a turn as ``end_reason: "model_refusal"`` (``is_model_refusal`` on the error text:
    Claude ``live_agents.claude_turn_error``; every runtime's exceptions through ``live_agents.classify_error``;
    the own loop's ``finish_reason == "content_filter"``). It is NOT a rate limit: no back-off, no resume;
  * :func:`attach` (wired next to the conclude / rate-limit observers in ``orchestration.launch_agent``) sees the
    idle status of that turn, records the session as refused, latches it as stopped (so no conclude fallback,
    budget wrap-up, watchdog nudge or board ping re-drives it) and ends it; ``live_agents.end_fields`` then
    reports its end as ``model_refusal`` rather than ``stopped``;
  * the pipeline continues with the other agents; the UI shows the end reason and a headless run lists the
    refused sessions in ``summary.json`` (``model_refusals``).
"""

from __future__ import annotations

import asyncio
import logging
import re
import time
from typing import Any

log = logging.getLogger("pentest")

END_REASON = "model_refusal"

# Provider safety-system refusals (not ordinary invalid requests): Anthropic's real-time safeguards / usage
# policy, OpenAI-compatible content filters (finish_reason / error code content_filter, Azure's
# ResponsibleAIPolicyViolation / "content management policy"), Gemini's SAFETY block.
_REFUSAL_RE = re.compile(
    r"safeguards?\s+(?:flagged|blocked)|flagged\s+(?:this|the|your)\s+(?:message|request|prompt|content)|"
    r"cyber\s+verification\s+program|real[- ]time[- ]cyber[- ]safeguards|"
    r"violat\w*\s+(?:our|the|anthropic'?s|openai'?s)?\s*(?:usage|content|acceptable[- ]use)\s+polic|"
    r"\bcontent[_ ]filter(?:ed|ing)?\b|content\s+management\s+policy|responsibleaipolicyviolation|"
    r"blocked\s+(?:by|due\s+to)\s+(?:the\s+)?(?:safety|content)\s+(?:system|filter|policy|settings)|"
    r"finish_?reason[\"']?\s*[:=]\s*[\"']?safety\b|\bblock_?reason[\"']?\s*[:=]\s*[\"']?safety\b",
    re.I)


def is_model_refusal(text: str | None) -> bool:
    """Does this provider error / turn text say the model's SAFETY system refused the request?"""
    return bool(_REFUSAL_RE.search(str(text or "")))


def detail_of(text: str | None, limit: int = 300) -> str:
    """A one-line, bounded detail for the end reason (the provider's own words, request ids included)."""
    return " ".join(str(text or "").split())[:limit] or "the model provider's safety system refused the turn"


# pentest id -> {session id -> {detail, at}}: the refused sessions of a run (headless summary, status APIs).
_REFUSED: dict[str, dict[str, dict]] = {}
_SIDS: set[str] = set()


def mark(session_id: str, pentest_id: str | None, detail: str = "") -> bool:
    """Record a refused session. True the first time (so the caller notes + ends it once)."""
    first = session_id not in _SIDS
    _SIDS.add(session_id)
    _REFUSED.setdefault(pentest_id or "", {}).setdefault(session_id, {"detail": detail, "at": time.time()})
    return first


def is_refused(session_id: str | None) -> bool:
    return bool(session_id) and session_id in _SIDS


def refused_detail(session_id: str) -> str:
    for rows in _REFUSED.values():
        if session_id in rows:
            return str(rows[session_id].get("detail") or "")
    return ""


def refused(pentest_id: str | None) -> dict[str, dict]:
    """{session_id: {detail, at}} for this pentest."""
    return dict(_REFUSED.get(pentest_id or "", {}))


def forget_pentest(pentest_id: str | None) -> None:
    for sid in _REFUSED.pop(pentest_id or "", {}):
        _SIDS.discard(sid)


def reset() -> None:
    """TEST helper."""
    _REFUSED.clear()
    _SIDS.clear()


NOTE = ("model safety refusal: the model provider's safety system refused this agent's turn. Re-asking the same "
        "conversation would be refused again, so this agent is ENDED here (no retry, no conclude step); the "
        "pipeline continues with the other agents. Review the transcript, and re-run the stage on another model "
        "or with a narrower task if the work is still needed.")


def attach(agent: Any, pentest_id: str | None = None) -> None:
    """Wrap `agent.publish`: a turn that ended with end_reason 'model_refusal' records the session as refused,
    latches it as stopped (no re-driver may send to it again) and ends it. Idempotent per agent object."""
    if getattr(agent, "_refusal_attached", False):
        return
    inner = agent.publish
    sid = agent.session_id
    pid = pentest_id if pentest_id is not None else getattr(agent, "pentest_id", None)

    async def _end() -> None:
        try:
            from .live_agents import stop_agent

            await stop_agent(sid)
        except Exception:  # noqa: BLE001
            log.exception("ending a refused session failed (session=%s)", sid)

    async def publish(ev: dict) -> None:
        first = False
        try:
            if ev.get("kind") in ("status", "done") and ev.get("end_reason") == END_REASON:
                first = mark(sid, pid, str(ev.get("end_detail") or ""))
                if first:
                    from .live_agents import mark_stopped

                    mark_stopped(sid)  # latch BEFORE the idle reaches conclude / budget / watchdog observers
        except Exception:  # noqa: BLE001 — the observer must never break event delivery
            log.exception("refusal observer failed (session=%s)", sid)
        await inner(ev)
        if first:
            try:
                await inner({"kind": "note", "session_id": sid, "pentest_id": pid, "message": NOTE,
                             "model_refusal": True})
            except Exception:  # noqa: BLE001
                pass
            if ev.get("kind") == "status" and ev.get("state") == "idle":
                try:
                    asyncio.get_running_loop().create_task(_end())
                except RuntimeError:
                    pass

    agent.publish = publish
    agent._refusal_attached = True
