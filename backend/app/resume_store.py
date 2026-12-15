"""Durable per-session RESUME handles — so a conversation can be CONTINUED after a backend
restart (or after being closed), on its OWN native runtime, in the SAME window.

Live agent processes are not restored on restart (a killed process can't resume), but each
runtime CAN resume a prior conversation from a small token (all verified live across a fresh client):

  * codex    → `codex.thread_resume(thread_id)`               token = the codex thread id (th.id)
  * claude   → `ClaudeAgentOptions(resume=sdk_session_id)`    token = the SDK's session id (off the stream)
  * copilot  → `client.resume_session(session_id)`            token = the copilot session id
  * cursor   → `cursor-agent --resume <chat_id>`              token = cursor's server-side chat id
  * own-loop → replay the saved message list                  `messages` = our own message history

We persist {config + token/messages} keyed by OUR session_id in the gitignored SQLite doc store, written
when the agent obtains its token and updated as it changes. `orchestration.resume_session` reads it back on
demand and reconstructs a live agent bound to the SAME session_id, so its events append to the existing
(transcript-replayed) window — a seamless continue.
"""

from __future__ import annotations

import asyncio
import logging

from .db import db

# The handle is SPLIT: a LIGHT metadata doc (config, native token, lineage, msg_count) that
# `resumable()` can scan cheaply, and a SEPARATE heavy doc holding the own-loop message history (up to ~1 MB)
# that is only read when a session is actually resumed. The heavy write happens OFF the event loop and is
# skipped when nothing changed, so the per-turn save never stalls the loop.
_META = "resume_handles"      # light — scanned by resumable()
_HISTORY = "resume_history"   # heavy — the own-loop message list, read only on resume

log = logging.getLogger("resume_store")

# Fields that live in the LIGHT metadata doc (everything except the heavy `messages`).
_LINEAGE = ("parent_id", "role", "handover", "name", "kind")
# Last persisted history signature per session → skip a no-op rewrite (debounce).
_LAST_SIG: dict[str, tuple[int, int]] = {}


def _enrich_from_agent_meta(session_id: str, meta: dict) -> None:
    """Copy lineage fields (parent_id / role / handover / name / kind) from AGENT_META into the metadata doc
    so lineage SURVIVES a resume (the orchestration owner reads these field names). Only fills blanks."""
    try:
        from .state import AGENT_META
        am = AGENT_META.get(session_id) or {}
        for k in _LINEAGE:
            if not meta.get(k) and am.get(k) is not None:
                meta[k] = am.get(k)
    except Exception:  # noqa: BLE001
        pass


def save(session_id: str, **fields) -> dict:
    """Upsert a session's resume handle, MERGING. `messages` (the heavy own-loop history) is stored in the
    SEPARATE history doc; everything else is light metadata. None values are ignored (partial updates safe)."""
    messages = fields.pop("messages", None)
    meta = db.get(_META, session_id) or {"session_id": session_id}
    meta.update({k: v for k, v in fields.items() if v is not None})
    if messages is not None:
        meta["msg_count"] = len(messages)
        _write_history(session_id, messages)
    _enrich_from_agent_meta(session_id, meta)
    db.put(_META, session_id, meta)
    return meta


def _write_history(session_id: str, messages: list) -> None:
    db.put(_HISTORY, session_id, {"session_id": session_id, "messages": messages})


def get(session_id: str) -> dict | None:
    """The FULL handle (light metadata + heavy messages) — what the resume path reconstructs from."""
    meta = db.get(_META, session_id)
    if meta is None:
        return None
    hist = db.get(_HISTORY, session_id)
    if hist and hist.get("messages") is not None:
        return {**meta, "messages": hist["messages"]}
    return meta


def delete(session_id: str) -> None:
    db.delete(_META, session_id)
    db.delete(_HISTORY, session_id)
    _LAST_SIG.pop(session_id, None)


def mark_closed(session_id: str) -> None:
    """Flag a handle as explicitly stopped. Stopped sessions are terminal and cannot be resumed."""
    if db.get(_META, session_id):
        save(session_id, closed=True)


def resumable() -> list[dict]:
    """Handles that can be AUTO-resumed after a restart: they carry a native token (or own-loop history) and
    were not explicitly closed. Reads ONLY the light metadata (no per-doc history parse)."""
    out: list[dict] = []
    for doc in db.all(_META):
        if doc.get("closed") or doc.get("paused"):
            continue
        if doc.get("end_reason") == "model_refusal":
            continue  # the provider's safety system refused it: resuming it would be refused again (refusal.py)
        if not (doc.get("token") or doc.get("msg_count") or doc.get("messages")):
            continue  # `messages` kept for legacy docs written before the metadata/history split
        out.append({k: doc.get(k) for k in ("session_id", "pentest_id", "name", "role", "kind", "runtime",
                                             "parent_id", "handover")})
    return out


def is_paused_persisted(session_id: str) -> bool:
    """Whether this session's persisted resume handle is flagged durably paused. Reads light metadata only."""
    doc = db.get(_META, session_id)
    return bool(doc and doc.get("paused"))


def prune_pentest(pentest_id: str | None) -> int:
    """Delete every resume handle (metadata + history) of a pentest — on reset / delete / purge. Returns how
    many sessions were pruned."""
    sids = [d.get("session_id") for d in db.all(_META) if d.get("pentest_id") == pentest_id]
    for sid in sids:
        if sid:
            delete(sid)
    return len(sids)


def make_recorder(session_id: str):
    """A lightweight callback handed to an agent: it records its native resume token (small, metadata) or,
    for own-loop, its message history. The HEAVY history write is debounced (skipped when nothing changed)
    and runs OFF the event loop via a thread executor, so it never stalls the per-turn hot path."""
    def record(*, token: str | None = None, messages: list | None = None) -> None:
        if token is None and messages is None:
            return
        if token is not None:
            save(session_id, token=token)  # small — fine inline
        if messages is not None:
            sig = (len(messages), _cheap_sig(messages))
            if _LAST_SIG.get(session_id) == sig:
                return  # nothing changed since the last persist — skip the rewrite
            _LAST_SIG[session_id] = sig
            snapshot = [dict(m) for m in messages]  # copy now; the agent mutates the live list
            loop = _running_loop()
            if loop is not None:
                loop.run_in_executor(None, _persist_history_safe, session_id, snapshot)
            else:
                _persist_history_safe(session_id, snapshot)
    return record


def _persist_history_safe(session_id: str, messages: list) -> None:
    try:
        meta = db.get(_META, session_id) or {"session_id": session_id}
        meta["msg_count"] = len(messages)
        _enrich_from_agent_meta(session_id, meta)
        db.put(_META, session_id, meta)
        _write_history(session_id, messages)
    except Exception:  # noqa: BLE001 — a resume-handle write must never crash the turn
        log.exception("resume history persist failed (session=%s)", session_id)


def _cheap_sig(messages: list) -> int:
    """A cheap change signature: total content length across messages (avoids hashing a 1 MB history every
    turn while still catching appended tool output / new messages)."""
    total = 0
    for m in messages:
        total += len(str(m.get("content") or ""))
        for tc in m.get("tool_calls") or []:
            total += len(str((tc.get("function") or {}).get("arguments") or ""))
    return total


def _running_loop() -> asyncio.AbstractEventLoop | None:
    try:
        return asyncio.get_running_loop()
    except RuntimeError:
        return None
