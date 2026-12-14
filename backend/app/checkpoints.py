"""Session checkpoints — persisted snapshots of an own-loop (OpenAI runtime) agent's conversation.

Only the OpenAI runtime can snapshot / revert / merge, because it owns its message history
(`self._messages`); the Claude and Copilot SDKs own their context internally, so a live agent there isn't
durably resumable. A checkpoint is the full message list + token counters + a short preview,
written as JSON under `<outputs>/checkpoints/` so it OUTLIVES the in-memory agent: you can later fork a new
agent from it, revert a running session back to it, or merge several together.

Files are the store (same principle as the knowledge store). The heavy `messages` array lives only in the
file; list views read just the header (`_meta`) so the agent map / timeline stays cheap.
"""

from __future__ import annotations

import json
import logging
import time
import uuid
from pathlib import Path

CHECKPOINTS_SUBDIR = "checkpoints"

log = logging.getLogger("pentest")


def _dir(base: str) -> Path:
    d = Path(base) / CHECKPOINTS_SUBDIR
    d.mkdir(parents=True, exist_ok=True)
    return d


def _meta(snap: dict) -> dict:
    """The list-view header — everything but the heavy `messages` array."""
    return {k: v for k, v in snap.items() if k != "messages"}


def save(base: str, snap: dict) -> dict | None:
    """Persist a snapshot (what `OpenAIAgent.snapshot()` produces); returns its meta header, or None on
    failure (logged, not raised — a checkpoint write must never crash the agent turn)."""
    try:
        cid = snap.get("id") or uuid.uuid4().hex[:12]
        snap = {**snap, "id": cid}
        snap.setdefault("ts", time.time())
        (_dir(base) / f"{cid}.json").write_text(json.dumps(snap), encoding="utf-8")
        return _meta(snap)
    except Exception:
        log.exception("checkpoint save failed (base=%s)", base)
        return None


def list_for(base: str, session_id: str | None = None) -> list[dict]:
    """Checkpoint headers for a pentest, oldest-first. Scoped to one session when `session_id` is given."""
    out: list[dict] = []
    for f in _dir(base).glob("*.json"):
        try:
            snap = json.loads(f.read_text(encoding="utf-8"))
        except Exception:
            continue
        if session_id and snap.get("session_id") != session_id:
            continue
        out.append(_meta(snap))
    out.sort(key=lambda m: m.get("ts", 0))
    return out


def load(base: str, checkpoint_id: str) -> dict | None:
    """The FULL snapshot (incl. messages) for a checkpoint id — None if missing/corrupt."""
    f = _dir(base) / f"{checkpoint_id}.json"
    if not f.is_file():
        return None
    try:
        return json.loads(f.read_text(encoding="utf-8"))
    except Exception:
        log.exception("checkpoint load failed (id=%s)", checkpoint_id)
        return None
