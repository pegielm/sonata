"""Shaping raw tool output for a model's context window (own-loop runtime).

A tool's raw output (a shell command, a fetched page) can be megabytes, full of ANSI colour codes, or
binary. Feeding it verbatim either overflows the window or — the old `full[:8000]` behaviour — silently
drops the TAIL, which is exactly where errors, stack traces and flags tend to land. So this module:

  * strips ANSI escapes (pure noise to a model, and they break substring matches on flags),
  * clips to a budget keeping BOTH head and tail around an explicit elision marker (the model knows
    something was cut and how much),
  * spills the full text to a file under the pentest workspace so the agent can read/grep it on demand,
  * replaces binary blobs with a one-line description instead of mojibake.

Pure: no adapter imports, so it is trivially unit-testable and reusable from any runtime.
"""

from __future__ import annotations

import os
import re
import threading
from collections import OrderedDict
from pathlib import Path

# ---- bounded in-memory store of FULL tool outputs -----------------------------------------
# A tool_result event copied into the UI is capped (e.g. 4,000 chars) with a `full_ref`; the untruncated
# text is parked here so the UI can fetch it on demand (GET /api/tool-output/{ref}). Bounded by entry count
# AND total chars (LRU eviction) so a flood of big results can't grow memory without limit. Process-local
# and ephemeral — it is a convenience fetch, not durable storage (the spilled file is the durable copy).
_FULL_OUTPUTS: "OrderedDict[str, str]" = OrderedDict()
_FULL_MAX_ENTRIES = 256
_FULL_MAX_CHARS = 32_000_000
_FULL_LOCK = threading.Lock()


def store_full_output(ref: str, text: str) -> None:
    """Remember the full `text` under `ref` (LRU, bounded). A None/empty ref is ignored."""
    if not ref:
        return
    text = text or ""
    with _FULL_LOCK:
        _FULL_OUTPUTS.pop(ref, None)
        _FULL_OUTPUTS[ref] = text
        total = sum(len(v) for v in _FULL_OUTPUTS.values())
        while _FULL_OUTPUTS and (len(_FULL_OUTPUTS) > _FULL_MAX_ENTRIES or total > _FULL_MAX_CHARS):
            _k, _v = _FULL_OUTPUTS.popitem(last=False)  # drop the oldest
            total -= len(_v)


def get_full_output(ref: str) -> str | None:
    """The full text stored under `ref`, or None if it was never stored / has been evicted."""
    with _FULL_LOCK:
        val = _FULL_OUTPUTS.get(ref)
        if val is not None:
            _FULL_OUTPUTS.move_to_end(ref)  # touch: LRU
        return val


# ---- secret redaction for PERSISTED / SERVED events --------------------------------------
# What is written to transcript.jsonl and streamed/served to the UI must not carry loot values verbatim or
# raw auth headers. The model's OWN in-memory conversation (and the resume history) keep the real values —
# only the EVENT copy is redacted. A compiled matcher per pentest is cached and refreshed when the loot file
# changes (mtime), so this stays cheap on the publish hot path.
REDACT_KINDS = frozenset({"tool_call", "tool_result", "permission_request"})
_HEADER_RE = re.compile(
    r"(?im)^([ \t]*(?:Authorization|Proxy-Authorization|Cookie|Set-Cookie|X-Api-Key|Api-Key|X-Auth-Token"
    r"|Authentication)[ \t]*[:=][ \t]*)(.+)$")
_REDACT_CACHE: dict[str, tuple[float, object]] = {}
_REDACT_LOCK = threading.Lock()


def _loot_regex(base: str):
    """(compiled alternation of this pentest's loot values, {value: loot_id}) or None — cached by loot-file
    mtime so a change rebuilds it."""
    try:
        from . import loot as _loot
        loot_path = _loot._path(base)
        mtime = loot_path.stat().st_mtime
    except Exception:  # noqa: BLE001 — no loot file yet
        mtime = 0.0
    with _REDACT_LOCK:
        cached = _REDACT_CACHE.get(base)
        if cached and cached[0] == mtime:
            return cached[1]
    pack = None
    try:
        from . import loot as _loot
        rows = _loot.list_loot(base, reveal=True)
        pairs = [(str(r.get("value") or ""), r.get("id")) for r in rows]
        pairs = [(v, i) for v, i in pairs if len(v) >= 4]  # don't redact trivially short values
        pairs.sort(key=lambda p: len(p[0]), reverse=True)  # longest first so overlaps match the specific value
        if pairs:
            rx = re.compile("|".join(re.escape(v) for v, _i in pairs))
            idmap = {v: i for v, i in pairs}
            pack = (rx, idmap)
    except Exception:  # noqa: BLE001
        pack = None
    with _REDACT_LOCK:
        _REDACT_CACHE[base] = (mtime, pack)
    return pack


def redact_text(text: str, base: str) -> str:
    """Replace this pentest's loot values with ‹loot:ID› and auth-header values with ‹redacted›."""
    if not text:
        return text
    pack = _loot_regex(base)
    out = text
    if pack is not None:
        rx, idmap = pack
        out = rx.sub(lambda m: f"‹loot:{idmap.get(m.group(0), '?')}›", out)
    out = _HEADER_RE.sub(lambda m: f"{m.group(1)}‹redacted›", out)
    return out


def _redact_obj(obj, base):
    if isinstance(obj, str):
        return redact_text(obj, base)
    if isinstance(obj, dict):
        return {k: _redact_obj(v, base) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_redact_obj(v, base) for v in obj]
    return obj


def redact_event(event: dict, base: str) -> dict:
    """A redacted COPY of a persisted/served event (tool_call / tool_result / permission_request). Only the
    text-bearing fields are copied + redacted, so nested dicts shared with the model's message history are
    never mutated in place."""
    if event.get("kind") not in REDACT_KINDS or not base:
        return event
    ev = dict(event)
    if isinstance(ev.get("output"), str):
        ev["output"] = redact_text(ev["output"], base)
    if isinstance(ev.get("input"), (dict, list)):
        ev["input"] = _redact_obj(ev["input"], base)
    if isinstance(ev.get("structured_output"), (dict, list)):
        ev["structured_output"] = _redact_obj(ev["structured_output"], base)
    for k in ("reason", "rule"):
        if isinstance(ev.get(k), str):
            ev[k] = redact_text(ev[k], base)
    return ev


def drop_redactor(base: str) -> None:
    with _REDACT_LOCK:
        _REDACT_CACHE.pop(base, None)


def drop_full_outputs(prefix: str) -> int:
    """Forget every stored output whose ref starts with `prefix` (e.g. a session id or pentest scope) —
    used by reset/delete purge. Returns how many were dropped."""
    with _FULL_LOCK:
        keys = [k for k in _FULL_OUTPUTS if k.startswith(prefix)]
        for k in keys:
            _FULL_OUTPUTS.pop(k, None)
        return len(keys)

# CSI (colours, cursor moves), OSC (window titles, hyperlinks — terminated by BEL or ST), and the remaining
# two-byte escapes. Covers what real tools (nmap, ffuf, gobuster, pytest, npm) actually emit.
_ANSI_RE = re.compile(
    r"\x1b\[[0-?]*[ -/]*[@-~]"          # CSI ... final byte
    r"|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"  # OSC ... BEL | ST
    r"|\x1b[@-Z\\-_]"                    # other 2-byte escapes (ESC c, ESC M, ...)
)

# A spilled file is for later grep/read, not an archive — cap it so a runaway `yes` can't fill the disk.
SPILL_CAP = 20_000_000

_BINARY_SNIFF = 8192  # bytes/chars inspected to classify content as binary


def strip_ansi(text: str) -> str:
    """Remove ANSI escape sequences (and stray backspace-overstrike used by `man`-style bold)."""
    if not text:
        return text or ""
    text = _ANSI_RE.sub("", text)
    if "\b" in text:
        text = re.sub(r".\x08", "", text)
    return text


def is_binary(data: str | bytes) -> bool:
    """True if `data` looks binary: any NUL in the sniffed prefix, or >30% non-text characters. Errs toward
    'text' for UTF-8 (non-ASCII letters are text), so a localized page is never mistaken for a blob."""
    if not data:
        return False
    sample = data[:_BINARY_SNIFF]
    if isinstance(sample, bytes):
        if b"\x00" in sample:
            return True
        try:
            sample = sample.decode("utf-8")
        except UnicodeDecodeError as exc:
            # a multi-byte char cut at the sniff boundary is fine; garbage earlier on is not
            if exc.start < len(sample) - 4:
                sample = sample.decode("latin-1")
            else:
                sample = sample[: exc.start].decode("utf-8", errors="replace")
    if "\x00" in sample:
        return True
    bad = sum(1 for ch in sample
              if (ord(ch) < 32 and ch not in "\n\r\t\f\v\x1b\x08") or ch == "�")
    return bad / max(1, len(sample)) > 0.30


def describe_binary(data: str | bytes, what: str = "output") -> str:
    """One-line stand-in for binary content (the model can't use the bytes; it CAN act on the size/hint)."""
    n = len(data)
    return (f"[binary {what}: {n} {'bytes' if isinstance(data, bytes) else 'chars'}, not shown — inspect it "
            "with a shell tool instead (e.g. `file`, `xxd | head`, `strings | grep …`)]")


def clip(text: str, *, limit: int, head_ratio: float = 0.5) -> tuple[str, int]:
    """Fit `text` into `limit` chars keeping the HEAD and the TAIL, joined by an explicit marker line
    `[… N chars / M lines elided …]`. Returns (shown, elided_chars); elided_chars == 0 means untouched.
    Cuts are snapped to line boundaries when one is near, so the model doesn't see half a line."""
    text = text or ""
    if limit <= 0 or len(text) <= limit:
        return text, 0
    head_ratio = min(max(head_ratio, 0.0), 1.0)
    head_n = int(limit * head_ratio)
    tail_n = max(0, limit - head_n)
    head = text[:head_n]
    tail_start = len(text) - tail_n
    # snap: end the head at its last newline, start the tail after a newline (if within 20% of the budget)
    nl = head.rfind("\n")
    if nl >= 0 and head_n - nl <= max(200, head_n // 5):
        head = head[: nl + 1]
    nl2 = text.find("\n", tail_start)
    if nl2 >= 0 and nl2 - tail_start <= max(200, tail_n // 5):
        tail_start = nl2 + 1
    tail = text[tail_start:] if tail_n else ""
    middle = text[len(head): len(text) - len(tail)]
    elided = len(middle)
    if elided <= 0:
        return text, 0
    lines = middle.count("\n")
    sep_l = "" if head.endswith("\n") or not head else "\n"
    marker = f"{sep_l}[… {elided} chars / {lines} lines elided …]\n"
    return head + marker + tail, elided


def _safe_name(name: str) -> str:
    s = re.sub(r"[^A-Za-z0-9._-]+", "_", name or "output").strip("._") or "output"
    return s[:120]


def spill(text: str, *, dir: str | os.PathLike, name: str) -> Path:
    """Write the FULL `text` to <dir>/<name> (dir created) and return the path. Capped at SPILL_CAP chars
    (with a trailing marker) so a runaway command can't fill the disk."""
    from . import sandbox  # lazy; full-control sandbox: reclaim a root-owned dir and retry once

    d = Path(dir)
    p = d / _safe_name(name)
    body = text or ""
    if len(body) > SPILL_CAP:
        body = body[:SPILL_CAP] + f"\n[… spill capped at {SPILL_CAP} chars; {len(text) - SPILL_CAP} more dropped …]\n"

    def _go() -> None:
        d.mkdir(parents=True, exist_ok=True)
        p.write_text(body, encoding="utf-8", errors="replace")

    sandbox.retry_writable(p, _go)
    return p


def render_for_model(text: str, *, limit: int, spill_dir: str | os.PathLike | None, name: str,
                     root: str | os.PathLike | None = None, head_ratio: float = 0.5) -> str:
    """Strip ANSI → binary check → clip; when something was elided, spill the full (ANSI-stripped) text and
    append `Full output saved to <path> (use read_file with offset/limit or grep)`. The path is shown
    RELATIVE to `root` (the workspace) when possible, because the agent's file tools take relative paths."""
    text = strip_ansi(text or "")
    if is_binary(text):
        return describe_binary(text)
    shown, elided = clip(text, limit=limit, head_ratio=head_ratio)
    if not elided or spill_dir is None:
        return shown
    try:
        p = spill(text, dir=spill_dir, name=name)
    except OSError as exc:
        return shown + f"\n[full output could not be saved: {exc}]"
    rel: str = str(p)
    if root is not None:
        try:
            rel = p.resolve().relative_to(Path(root).resolve()).as_posix()
        except ValueError:
            pass
    return shown + f"\nFull output saved to {rel} (use read_file with offset/limit or grep)"
