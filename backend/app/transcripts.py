"""Durable agent transcripts — the persisted event stream, so a refresh or a backend restart brings the
conversation back exactly as it was left.

The whole live UI is a fold of the `AgentEvent` stream (see [events.py](events.py) + the frontend store):
replaying the SAME events rebuilds the SAME windows + lines + findings + data. So persistence is just
*recording the stream* and *replaying it on load* — no separate snapshot format to keep in sync.

Design (deliberately small, mirrors the knowledge store = files):
  * **One append-only JSONL per pentest** at `<outputs>/transcript.jsonl`. Scoped per pentest so it lives
    with that pentest's other artifacts and is wiped for free by reset (`rmtree(outputs)`) / delete.
  * **The writer never blocks `bus.publish`.** `append()` is sync + non-blocking (a queue put); a single
    background task drains the queue in batches and does the disk I/O. `assistant_text` is per-token, and
    publish is awaited in the streaming hot path, so a synchronous disk write there would stutter output.
  * **Routing**: an event is filed under a pentest via its `pentest_id` (every session's first event — its
    registration `spawned` — carries it) or a cached session→pentest map seeded by `bind()` at launch.

Replay is gap-free on the client via buffer-during-hydration (the frontend `ws.ts`), so this module stays
dumb: record, read back, report the high-water seq. Log rotation/coalescing is a later concern — for a
local single-user tool the file stays small enough to read and fold in well under a frame.
"""

from __future__ import annotations

import asyncio
import json
import logging
from pathlib import Path

TRANSCRIPT_FILE = "transcript.jsonl"

log = logging.getLogger("pentest")

# Routing tables (live-only; rebuilt as sessions launch — a dead session never emits again, so an empty
# map after restart is correct). pid → its outputs base dir; session_id → pid.
_PID_BASE: dict[str, str] = {}
_SID_PID: dict[str, str] = {}

# (pid, event) pairs waiting to be written. Bound to the app event loop on first use (FastAPI startup).
_queue: "asyncio.Queue[tuple[str, dict]]" = asyncio.Queue()
_task: asyncio.Task | None = None


def _path(base: str) -> Path:
    return Path(base) / TRANSCRIPT_FILE


def stable_base(pentest_id: str) -> str:
    """The app-owned, STABLE home of a pentest's transcript: <DATA_ROOT>/<id>/outputs. It never moves when
    the pentest's working_dir (hence its knowledge outputs dir) changes — otherwise a setup agent setting
    working_dir would move the outputs base, and the conversation would vanish on reload while the writer
    kept appending to the old location."""
    from . import state  # lazy: state imports this module
    return str(state.managed_workspace(pentest_id) / "outputs")


def base_for(pentest_id: str | None, base: str | None) -> str | None:
    """Where pentest `pentest_id`'s transcript lives, given its CURRENT outputs dir `base`. The stable
    app-owned location, unless (backward compatibility) a transcript exists ONLY at the old location
    `<outputs>/transcript.jsonl` — then it keeps being read and appended there."""
    if not pentest_id:
        return base
    stable = stable_base(pentest_id)
    try:
        if _path(stable).is_file():
            return stable
        if base and _path(base).is_file():
            return base  # legacy: written before transcripts moved to the stable location
    except OSError:
        pass
    return stable


def dir_for(pentest: dict) -> str:
    """base_for() for a pentest dict (resolves its current outputs dir without creating anything new)."""
    from . import state
    return base_for(pentest.get("id"), state._outputs_dir(pentest)) or state._outputs_dir(pentest)


def bind(session_id: str, pentest_id: str | None, base: str | None) -> None:
    """Register a session's pentest + where that pentest's transcript is written, so events for it (even
    early ones that predate the registration event) can be filed. Called at every launch site with the
    pentest's outputs dir; the transcript itself goes to `base_for(...)` (stable across working_dir edits).
    An already-bound pentest keeps its location for the life of the process."""
    if pentest_id and base:
        if pentest_id not in _PID_BASE:
            _PID_BASE[pentest_id] = base_for(pentest_id, base) or base
        _SID_PID[session_id] = pentest_id


# Event kinds we DON'T persist. `thinking` is per-token reasoning — shown live while the agent runs, but
# cosmetic and enormous (a big run can emit ~100k thinking events — most of the transcript — and replaying
# them freezes the UI). Dropping it from disk keeps the durable transcript to substantive events
# (assistant_text, tool calls/results, findings, data, status) — a reload still rebuilds the full
# conversation and actions, just not the chain-of-thought. The live stream is unaffected (bus.publish still
# emits thinking to the UI); only the disk record skips it.
_UNPERSISTED_KINDS = {"thinking"}

# Kinds that arrive as a STREAM OF TOKEN DELTAS and are coalesced into one record before hitting disk.
# Streamed `assistant_text` deltas are typically a few characters each ('I', ' now', ' have'), so they can
# make up most of a transcript that holds only a few hundred real messages. That is the same failure class
# as the `thinking` flood above (replaying tens of thousands of events instead of hundreds),
# so it gets the same treatment: the live stream still emits every delta, but the durable record stores
# one event per message. Folding a coalesced transcript yields identical UI state — `applyEvent` appends
# text either way.
_COALESCE_KINDS = {"assistant_text"}
# Kinds coalesced by REPLACEMENT: `usage` events re-report CUMULATIVE counters, so only the LATEST
# per session needs persisting — a run emitted 4,196 usage events (29%). We keep the newest and flush it when
# any other event for that session is written, or on idle, so what lands on disk is the turn-end total.
_REPLACE_KINDS = {"usage"}
# Flush a coalesced record once it reaches this size (keeps single lines sane for very long answers)…
_MAX_COALESCED = 8000
# …or when the stream goes quiet for this long, which is what actually delimits one message from the next.
_IDLE_FLUSH_S = 0.25

# (pid, session_id) → the record currently accumulating deltas.
_PENDING: dict[tuple[str, str], dict] = {}
# (pid, session_id) → the latest replace-coalesced record (usage) not yet written.
_PENDING_REPLACE: dict[tuple[str, str], dict] = {}


def append(event: dict) -> None:
    """Record one published event. Sync + non-blocking — safe to call from inside `bus.publish` on the hot
    path. Resolves the pentest from the event's `pentest_id` (cached for later events on the same session)
    or the session→pentest map; events we can't route (no known pentest) are streamed live but not stored."""
    if event.get("kind") in _UNPERSISTED_KINDS:
        return
    sid = event.get("session_id")
    if not sid:
        return
    pid = event.get("pentest_id") or _SID_PID.get(sid)
    if event.get("pentest_id"):
        _SID_PID[sid] = event["pentest_id"]  # seed the cache from a registration event
    if not pid or pid not in _PID_BASE:
        return
    try:
        _queue.put_nowait((pid, event))
    except Exception:
        log.exception("transcript append failed (session=%s)", sid)


def _absorb(pid: str, ev: dict, out: list[tuple[str, dict]]) -> None:
    """Route one event: either merge it into that session's accumulating streamed record, or (for any
    other kind) flush the accumulation first so on-disk ORDER still matches what happened, then emit it."""
    sid = ev.get("session_id") or ""
    key = (pid, sid)
    kind = ev.get("kind")
    if kind in _REPLACE_KINDS:
        # Keep only the newest usage for this session; it is written when another event flushes it or on idle.
        _PENDING_REPLACE[key] = dict(ev)
        return
    if kind not in _COALESCE_KINDS:
        held = _PENDING.pop(key, None)
        if held is not None:
            out.append((pid, held))
        repl = _PENDING_REPLACE.pop(key, None)
        if repl is not None:
            out.append((pid, repl))
        out.append((pid, ev))
        return
    cur = _PENDING.get(key)
    if cur is None:
        _PENDING[key] = dict(ev)
        return
    cur["text"] = (cur.get("text") or "") + (ev.get("text") or "")
    # Keep the LATEST seq: the merged record stands for every delta up to this point, so a client that
    # already saw those seqs still dedups correctly.
    if ev.get("seq") is not None:
        cur["seq"] = ev["seq"]
    if len(cur["text"]) >= _MAX_COALESCED:
        out.append((pid, _PENDING.pop(key)))


def _take_pending() -> list[tuple[str, dict]]:
    """Everything still accumulating — emitted when the stream goes idle, or before a read. Includes the
    held latest usage per session."""
    out = [(pid, ev) for (pid, _sid), ev in _PENDING.items()]
    out += [(pid, ev) for (pid, _sid), ev in _PENDING_REPLACE.items()]
    _PENDING.clear()
    _PENDING_REPLACE.clear()
    return out


def _write_batch(batch: list[tuple[str, dict]]) -> None:
    """Append a batch to disk, grouped by pentest so each file is opened once. A write failure is logged,
    never raised — losing a line of transcript must not kill the writer (and so all future persistence)."""
    by_pid: dict[str, list[dict]] = {}
    for pid, ev in batch:
        by_pid.setdefault(pid, []).append(ev)
    for pid, evs in by_pid.items():
        base = _PID_BASE.get(pid)
        if not base:
            continue
        # Persist in seq order: coalescing can hold a record back past a later one, so sort each
        # batch by seq before appending — the file then never has a seq inversion.
        evs = sorted(evs, key=lambda e: e.get("seq") or 0)
        try:
            Path(base).mkdir(parents=True, exist_ok=True)
            with _path(base).open("a", encoding="utf-8") as f:
                for ev in evs:
                    f.write(json.dumps(ev) + "\n")
        except Exception:
            log.exception("transcript write failed (pentest=%s)", pid)


async def _drain() -> None:
    while True:
        # When deltas are accumulating, don't block forever: a quiet gap means the message ended, so the
        # coalesced record can be written. Without this the writer would only merge whatever happened to
        # be queued at once — and if the disk keeps up, that is one delta per batch (i.e. no merging).
        try:
            if _PENDING:
                first = await asyncio.wait_for(_queue.get(), timeout=_IDLE_FLUSH_S)
            else:
                first = await _queue.get()  # only CancelledError escapes (shutdown) — let it stop the task
        except asyncio.TimeoutError:
            try:
                _write_batch(_take_pending())
            except Exception:
                log.exception("transcript idle flush failed")
            continue
        batch = [first]
        while True:  # drain the rest of the burst so the file is opened once per batch
            try:
                batch.append(_queue.get_nowait())
            except asyncio.QueueEmpty:
                break
        try:
            records: list[tuple[str, dict]] = []
            for pid, ev in batch:
                _absorb(pid, ev, records)
            if records:
                _write_batch(records)  # already swallows its own I/O errors; guard anything unforeseen
        except Exception:
            log.exception("transcript drain iteration failed")  # never let the writer die
        for _ in batch:
            _queue.task_done()  # one per get/get_nowait, so flush()'s queue.join() can complete


def start() -> None:
    """Start the background writer (idempotent). Call once on FastAPI startup, where a loop is running."""
    global _task, _queue
    loop = asyncio.get_running_loop()
    # A writer left on ANOTHER loop (a closed TestClient portal loop: its task never reached `done`) is as good as
    # none: flush() would wait forever on a queue nobody drains (a headless run hung after its last event).
    if _task is None or _task.done() or _task.get_loop() is not loop:
        # An asyncio.Queue binds to the first loop that waits on it. If the app is started again on a NEW
        # loop in the same process (several TestClient lifespans, an in-process restart, `sonata bench`), the
        # old queue would kill the writer with "bound to a different event loop" (and flush() then waited
        # forever) — so every (re)start gets a fresh queue.
        pending: list = []  # never written yet: carried over into the fresh queue
        while not _queue.empty():
            try:
                pending.append(_queue.get_nowait())
            except Exception:  # noqa: BLE001
                break
        _queue = asyncio.Queue()
        for item in pending:
            _queue.put_nowait(item)
        _task = asyncio.create_task(_drain())


async def flush() -> None:
    """Wait until everything queued so far is on disk — call before reading a transcript back for replay.
    Also forces out any still-accumulating streamed record, so a replay can't miss the tail of a message
    that hasn't gone idle yet."""
    try:
        await _queue.join()
        _write_batch(_take_pending())
    except Exception:
        log.exception("transcript flush failed")


def read_for(base: str) -> list[dict]:
    """Every persisted event for a pentest, in record order — the frontend replays these to rebuild it."""
    p = _path(base)
    if not p.is_file():
        return []
    out: list[dict] = []
    try:
        with p.open("r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    out.append(json.loads(line))
                except Exception:
                    continue  # skip a torn last line (e.g. a hard crash mid-write)
    except Exception:
        log.exception("transcript read failed (base=%s)", base)
    return out


def read_raw_json_array(base: str) -> bytes:
    """The same events as `read_for`, as an already-serialized JSON array (UTF-8 bytes) for the HTTP
    response. Each JSONL line is already one JSON value, so the array is the lines joined with commas —
    no list of dicts is built and nothing is re-serialized (the old path cost seconds of CPU and several
    in-memory copies on a multi-MB transcript).

    Every line is still syntax-checked with `json.loads` (C-speed, result discarded): a torn line is not
    only ever the LAST one — after a hard crash the next process appends straight onto the torn tail, so
    the damage ends up mid-file, and a torn prefix can even end in "}" (a closed nested object). One bad
    line spliced in would make the whole array unparseable for the client, so a shape-only check is not
    safe. Lines that obviously aren't an object are rejected before the parse."""
    p = _path(base)
    if not p.is_file():
        return b"[]"
    try:
        data = p.read_bytes()
    except Exception:
        log.exception("transcript read failed (base=%s)", base)
        return b"[]"
    good: list[bytes] = []
    for line in data.split(b"\n"):
        line = line.strip()
        if not line:
            continue
        if not (line.startswith(b"{") and line.endswith(b"}")):
            continue  # torn / foreign line — every record is written as one JSON object
        try:
            json.loads(line)
        except Exception:
            continue  # skip a torn line (e.g. a hard crash mid-write)
        good.append(line)
    return b"[" + b",".join(good) + b"]"


# ---- paging ------------------------------------------------------------------------------
# Lifecycle / meta kinds: enough for the UI to rebuild the full agent tree + each window's state WITHOUT the
# whole content history. The initial (no-param) payload returns all of these plus a tail of content events.
LIFECYCLE_KINDS = {"spawned", "status", "done", "model", "permission_request", "ask_user", "question",
                   "error", "finding", "checkpoint", "flag_gate", "note"}
_DEFAULT_TAIL = 300  # content events per session in the initial payload
_PAGE_LIMIT = 500    # default page size for before/session_id paging


class _Index:
    """A per-pentest byte-offset index of the JSONL transcript, extended incrementally as the file grows so
    paging never re-parses the whole file. Rebuilt from scratch when the file shrinks (reset) or on restart
    (the dict starts empty). Each entry: (seq, session_id, kind, byte_offset, byte_length)."""
    __slots__ = ("size", "lines")

    def __init__(self) -> None:
        self.size = 0  # bytes of COMPLETE lines indexed so far
        self.lines: list[tuple[int, str, str, int, int]] = []


_INDEX: dict[str, _Index] = {}


def _index_for(base: str) -> _Index:
    p = _path(base)
    idx = _INDEX.get(base)
    if idx is None:
        idx = _INDEX[base] = _Index()
    try:
        cur = p.stat().st_size
    except OSError:
        return idx
    if cur < idx.size:  # file shrank (reset / replaced) → rebuild from the start
        idx = _INDEX[base] = _Index()
    if cur <= idx.size:
        return idx
    try:
        with p.open("rb") as f:
            f.seek(idx.size)
            chunk = f.read()
    except OSError:
        return idx
    nl = chunk.rfind(b"\n")
    if nl < 0:
        return idx  # no complete new line yet (a torn/partial tail) — index it next time
    complete = chunk[: nl + 1]
    off = idx.size
    consumed = 0
    for line in complete.split(b"\n"):
        line_off = off + consumed
        consumed += len(line) + 1  # + the newline
        s = line.strip()
        if not (s.startswith(b"{") and s.endswith(b"}")):
            continue
        try:
            ev = json.loads(s)
        except Exception:
            continue
        idx.lines.append((int(ev.get("seq") or 0), str(ev.get("session_id") or ""),
                          str(ev.get("kind") or ""), line_off, len(line)))
    idx.size = off + len(complete)
    return idx


def _read_lines(base: str, picks: list[tuple[int, int]]) -> list[dict]:
    """Read + parse the given (offset, length) lines, in the order given."""
    if not picks:
        return []
    out: list[dict] = []
    try:
        with _path(base).open("rb") as f:
            for off, ln in picks:
                f.seek(off)
                raw = f.read(ln)
                try:
                    out.append(json.loads(raw))
                except Exception:
                    continue
    except OSError:
        log.exception("transcript page read failed (base=%s)", base)
    return out


def paged(base: str, *, since: int | None = None, before: int | None = None,
          limit: int | None = None, session_id: str | None = None) -> dict:
    """A bounded slice of the transcript for the paging API.

    * `since`            → every event with seq > since (reconnect gap-fill), any kind.
    * `before`+`session_id` → the newest `limit` CONTENT events of that session with seq < before (scroll-back).
    * no params          → the INITIAL payload: all lifecycle/meta events of every session + the last usage per
      session + the last `_DEFAULT_TAIL` content events per session, so the UI rebuilds the whole tree/state.

    Returns {events, first_seq, last_seq, has_more, sessions:{sid:{first_seq,last_seq,count}}}."""
    idx = _index_for(base)
    lines = idx.lines
    sessions: dict[str, dict] = {}
    for seq, sid, _kind, _o, _l in lines:
        s = sessions.get(sid)
        if s is None:
            sessions[sid] = {"first_seq": seq, "last_seq": seq, "count": 1}
        else:
            s["count"] += 1
            if seq < s["first_seq"]:
                s["first_seq"] = seq
            if seq > s["last_seq"]:
                s["last_seq"] = seq
    first_seq = lines[0][0] if lines else 0
    last_seq = max((l[0] for l in lines), default=0)
    picks: list[tuple[int, int]] = []
    has_more = False

    if since is not None:
        chosen = [l for l in lines if l[0] > since]
        picks = [(o, ln) for _s, _sid, _k, o, ln in chosen]
    elif before is not None and session_id:
        lim = limit or _PAGE_LIMIT
        content = [l for l in lines if l[1] == session_id and l[0] < before and l[2] not in {"usage"}]
        older = content[-lim:]
        has_more = len(content) > len(older)
        picks = [(o, ln) for _s, _sid, _k, o, ln in older]
    else:
        tail = limit or _DEFAULT_TAIL
        keep: list[tuple[int, int, int]] = []  # (seq, offset, length) de-duped by offset
        seen: set[int] = set()
        # per-session: the last usage + the last `tail` content events
        by_session_content: dict[str, list[tuple[int, int, int]]] = {}
        last_usage: dict[str, tuple[int, int, int]] = {}
        for seq, sid, kind, o, ln in lines:
            if kind in LIFECYCLE_KINDS:
                if o not in seen:
                    seen.add(o)
                    keep.append((seq, o, ln))
            elif kind == "usage":
                last_usage[sid] = (seq, o, ln)
            else:
                by_session_content.setdefault(sid, []).append((seq, o, ln))
        for u in last_usage.values():
            if u[1] not in seen:
                seen.add(u[1])
                keep.append(u)
        for sid, items in by_session_content.items():
            tailed = items[-tail:]
            if len(items) > len(tailed):
                has_more = True
            for it in tailed:
                if it[1] not in seen:
                    seen.add(it[1])
                    keep.append(it)
        keep.sort(key=lambda t: t[0])  # by seq
        picks = [(o, ln) for _seq, o, ln in keep]

    events = _read_lines(base, picks)
    events.sort(key=lambda e: e.get("seq") or 0)
    return {"events": events, "first_seq": first_seq, "last_seq": last_seq,
            "has_more": has_more, "sessions": sessions}


def drop_index(base: str) -> None:
    """Forget a pentest's cached index (on reset/delete so a rebuilt file re-indexes cleanly)."""
    _INDEX.pop(base, None)


def restore_seq(bases: list[str]) -> int:
    """The highest event `seq` across all pentests' transcripts — used on startup to lift `bus._seq` above
    it, so events from agents started AFTER a restart get fresh, larger seqs (else the client's monotonic
    dedup would drop them as 'already seen').

    Scans every line for the max rather than trusting the last one: coalescing holds a streamed record
    back until its session goes idle, so another session's event can legitimately be written after it.
    Under-reporting the high-water seq would make the client silently drop post-restart events, which is
    far more expensive than a startup file scan."""
    hi = 0
    for base in bases:
        p = _path(base)
        if not p.is_file():
            continue
        try:
            with p.open("r", encoding="utf-8") as f:
                for line in f:
                    if not line.strip():
                        continue
                    try:
                        hi = max(hi, int(json.loads(line).get("seq", 0) or 0))
                    except Exception:
                        continue  # a torn line must not abort the scan
        except Exception:
            log.exception("transcript restore_seq failed (base=%s)", base)
    return hi


def remove_for(base: str) -> None:
    """Delete a pentest's transcript file (on pentest delete, for app-owned workspaces)."""
    try:
        _path(base).unlink(missing_ok=True)
    except Exception:
        log.exception("transcript remove failed (base=%s)", base)
