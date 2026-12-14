"""WebSocket frame batching for the live event stream.

`assistant_text` / `thinking` arrive as per-token deltas; sending each as its own WebSocket frame costs a
JSON encode + a syscall + a client-side parse/dispatch per token. The socket loop instead takes whatever
is already queued, merges runs of adjacent deltas, and sends ONE JSON array per frame.

Pure functions (no I/O, no globals) so the ordering/seq rules are unit-testable.
"""

from __future__ import annotations

import asyncio
import json

# Upper bound on events folded into one frame — keeps a single frame (and the time spent building it
# without yielding to the loop) bounded during a flood.
MAX_BATCH = 256

# Kinds whose `text` is an append-only delta, so adjacent events can be concatenated losslessly.
COALESCE_KINDS = frozenset({"assistant_text", "thinking"})

# Fields that legitimately differ between two deltas of the same run. Everything else must match for a
# merge — an event carrying any other distinguishing field is passed through untouched.
_VARYING = ("text", "seq", "ts")


def _mergeable(a: dict, b: dict) -> bool:
    if a.get("kind") not in COALESCE_KINDS or a.get("kind") != b.get("kind"):
        return False
    if a.get("session_id") is None or a.get("session_id") != b.get("session_id"):
        return False
    if not isinstance(a.get("text"), str) or not isinstance(b.get("text"), str):
        return False
    if a.keys() != b.keys():
        return False
    return all(a[k] == b[k] for k in a if k not in _VARYING)


def coalesce_events(events: list[dict]) -> list[dict]:
    """Merge runs of ADJACENT same-kind, same-session text deltas into one event each.

    The merged event concatenates `text` and carries the LAST event's `seq` and `ts`: the client dedups
    on a monotonic seq and its fold only appends text, so one event standing for the whole run is
    lossless. Order is preserved and nothing is merged across an intervening event (a tool call between
    two text deltas keeps them separate). Input dicts are never mutated — they are shared with every
    other subscriber's queue.
    """
    out: list[dict] = []
    owned = False  # is out[-1] a private copy we may mutate?
    for ev in events:
        if out and _mergeable(out[-1], ev):
            if not owned:
                out[-1] = dict(out[-1])
                owned = True
            last = out[-1]
            last["text"] = last["text"] + ev["text"]
            last["seq"] = ev["seq"] if "seq" in ev else last.get("seq")
            if "ts" in ev:
                last["ts"] = ev["ts"]
            continue
        out.append(ev)
        owned = False
    return out


def drain_nowait(q: "asyncio.Queue[dict]", first: dict, cap: int = MAX_BATCH) -> list[dict]:
    """`first` plus whatever is already queued (never awaits), up to `cap` events."""
    batch = [first]
    while len(batch) < cap:
        try:
            batch.append(q.get_nowait())
        except asyncio.QueueEmpty:
            break
    return batch


# Usage events re-report CUMULATIVE counters, so on the WebSocket we send at most ~one per second per
# session (always keeping the NEWEST — the meter stays correct, the bus just carries far fewer frames).
USAGE_MIN_INTERVAL = 1.0


def throttle_usage(events: list[dict], last_sent: dict[str, float], now: float,
                   interval: float = USAGE_MIN_INTERVAL) -> list[dict]:
    """Drop all but the NEWEST `usage` per session in this batch, and drop even that one when a usage for the
    same session was sent within `interval` seconds (updating `last_sent` for what IS kept). Order is
    preserved; non-usage events pass through untouched. `last_sent` is the caller's per-connection state.
    Cumulative usage means a dropped event loses nothing — the next kept one carries the same-or-higher total.
    """
    # Index of the last usage event per session in this batch (only that one is a candidate to send).
    last_idx: dict[str, int] = {}
    for i, ev in enumerate(events):
        if ev.get("kind") == "usage":
            last_idx[ev.get("session_id") or ""] = i
    out: list[dict] = []
    for i, ev in enumerate(events):
        if ev.get("kind") != "usage":
            out.append(ev)
            continue
        sid = ev.get("session_id") or ""
        if last_idx.get(sid) != i:
            continue  # a stale intermediate usage superseded later in this same batch
        if now - last_sent.get(sid, 0.0) >= interval:
            last_sent[sid] = now
            out.append(ev)
    return out


def encode_frame(events: list[dict]) -> str:
    """One compact JSON array frame for a batch (always an array, even for a single event)."""
    return json.dumps(coalesce_events(events), separators=(",", ":"))
