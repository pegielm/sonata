"""The engagement-wide LOOT channel — captured credentials / secrets / flags / internal-host facts that
must flow ACROSS attack surfaces.

The per-surface blackboard (board.py) deliberately isolates a researcher + its validators from the other
surfaces so non-overlapping researchers don't cross-contaminate. On its own that isolation loses chains: a
password extracted via SQLi on app A would never reach the researcher on app B, who would then guess default
passwords and give up. LOOT is the opposite of the board: it is ENGAGEMENT-WIDE. A credential
found anywhere is offered everywhere a login exists.

Storage: ONE json file ``<outputs>/loot.json`` holding a list of entries (a small, human-curated set — a
flat file is plenty, and read-through like knowledge.py). Values are stored IN FULL (agents need them to
act) but REDACTED in everything operator-facing by default (UI lists, exports, the final report) — first 4
chars + length, same convention as http_tool's header redaction. An explicit ``reveal=True`` returns the
full value for the one operator who asks.

Kept dependency-free + standalone (no app imports at module load) so it is trivially unit-testable and
callable from every runtime adapter.
"""

from __future__ import annotations

import hashlib
import json
import re
import threading
from datetime import datetime, timezone
from pathlib import Path

# The loot `kind`s an agent may record. `credential` = a usable login (user+password / key pair); `secret` =
# a token / key / session cookie; `flag` = a captured CTF/engagement flag; `host-fact` = an internal-host or
# config fact worth chaining ("internal service on 127.0.0.1:8003/flag", "DNS editable in admin panel").
LOOT_KINDS = ("credential", "secret", "flag", "host-fact")

_LOCK = threading.RLock()
_FILE = "loot.json"
# Digest budget injected into later agents' launch context (titles + where it might apply, NOT the values).
DIGEST_CAP = 1200


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _norm_kind(kind: str) -> str:
    k = (kind or "").strip().lower().replace("_", "-")
    if k in ("cred", "creds", "credentials", "login", "password"):
        return "credential"
    if k in ("token", "key", "apikey", "api-key", "cookie", "session"):
        return "secret"
    if k in ("host", "fact", "hostfact", "internal", "internal-host"):
        return "host-fact"
    return k if k in LOOT_KINDS else "secret"


def _path(base: str) -> Path:
    return Path(base) / _FILE


def redact(value: str) -> str:
    """Operator-facing redaction of a loot value — first 4 chars + length, never the whole secret.
    Same convention as http_tool._redact (prefix + ellipsis), with the length so the operator can eyeball it."""
    v = str(value or "")
    if not v:
        return ""
    # never reveal more than a third of a short value (a 4-char password must not print in full)
    return f"{v[:min(4, len(v) // 3)]}…[{len(v)} chars]"


def _migrate(row: dict) -> dict:
    """Rows in the older format (no `uses` trail) had `used_by` stamped on EVERY row by every read_loot
    listing, which is meaningless. Keep that list as `listed_by_legacy` and start `used_by` fresh; it then
    only records real use (a fetched value or an explicit use_loot)."""
    if isinstance(row, dict) and "uses" not in row:
        legacy = [s for s in (row.get("used_by") or []) if s]
        if legacy:
            row["listed_by_legacy"] = legacy
        row["used_by"] = []
        row["uses"] = []
    return row


def _load(base: str) -> list[dict]:
    try:
        raw = _path(base).read_text(encoding="utf-8")
    except OSError:
        return []
    try:
        data = json.loads(raw)
    except ValueError:
        return []
    return [_migrate(r) for r in data if isinstance(r, dict)] if isinstance(data, list) else []


def _save(base: str, rows: list[dict]) -> None:
    _write_json(_path(base), rows)


def _write_json(p: Path, data: object) -> None:
    """Atomic JSON write (tmp + replace). Full-control sandbox: a root-owned outputs dir is handed back to the
    host user and the write retried once (sandbox.retry_writable)."""
    from . import sandbox  # lazy

    def _go() -> None:
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
        tmp.replace(p)

    sandbox.retry_writable(p, _go)


# Kinds whose VALUE is the identity: the same flag / secret is ONE piece of loot no matter how each agent
# phrases its title or where_found. Keying their id on the value alone collapses duplicates (e.g.
# the same captured flag recorded by several validators, each with a slightly different title). For descriptive
# kinds (host-fact / note) the value is often generic or empty, so title stays part of the key.
_VALUE_IDENTITY_KINDS = frozenset({"flag", "secret"})
# A CREDENTIAL is a (username, password) pair: two accounts sharing a password (alice/Winter2024! and
# bob/Winter2024!) are two pieces of loot. Its identity is value + the normalised username (the explicit
# `username` field, else the identifying words of the title).
_CRED_STOPWORDS = frozenset("""password passwords passwd pass pw pwd passphrase login logon creds cred credential
credentials user username usr account acct for the of on to and a an in at from via with db database ssh ftp
smb rdp web app application panel portal site default found valid working works reused reuse hash ntlm
plaintext cleartext new old is its key secret token""".split())


def _norm_user(username: str) -> str:
    return re.sub(r"\s+", " ", str(username or "").strip().lower())


def _ident_tokens(text: str) -> set[str]:
    return {t for t in re.findall(r"[\w.@\\-]+", str(text or "").lower()) if t not in _CRED_STOPWORDS
            and not t.isdigit()}


def _cred_ident(username: str, title: str) -> str:
    """The identity half of a credential's key: the explicit username, else the normalised title."""
    u = _norm_user(username)
    return f"u:{u}" if u else f"t:{' '.join(sorted(_ident_tokens(title))) or _norm_user(title)}"


def _entry_id(kind: str, value: str, title: str, username: str = "") -> str:
    """Deterministic id so the SAME loot recorded twice dedups (and so an id is stable across reloads).
    Flags / secrets: the value alone. Credentials: value + normalised username (title when no username).
    Other kinds: value + title."""
    if kind in _VALUE_IDENTITY_KINDS and value:
        key = f"{kind}|{value}"
    elif kind == "credential" and value:
        key = f"{kind}|{value}|{_cred_ident(username, title)}"
    else:
        key = f"{kind}|{value}|{title}"
    h = hashlib.sha1(key.encode("utf-8", "replace")).hexdigest()[:10]
    return f"loot-{h}"


def _same_account(row: dict, username: str, title: str, notes: str) -> bool:
    """Does an existing credential row (possibly written before `username` existed — value-only or title-keyed
    ids) describe the same account as a new record with the same value?"""
    ru, nu = _norm_user(row.get("username", "")), _norm_user(username)
    if ru and nu:
        return ru == nu
    if nu:  # legacy row without a username: the new username must be named in its title / notes
        return nu in _ident_tokens(f"{row.get('title', '')} {row.get('notes', '')}") or \
            _norm_user(row.get("title", "")) == nu
    if ru:
        return ru in _ident_tokens(f"{title} {notes}") or _norm_user(title) == ru
    a, b = _ident_tokens(row.get("title", "")), _ident_tokens(title)
    if not a or not b:
        return True  # nothing identifies either account (e.g. "password") — the old value-only behaviour
    return bool(a & b)


def _find_existing(rows: list[dict], kind: str, value: str, title: str, username: str, notes: str,
                   eid: str) -> dict | None:
    """The row a new record updates instead of duplicating. Matches by id first, then — so rows written under
    an older id scheme still dedup — by kind + value (+ the same account for credentials)."""
    hit = next((r for r in rows if r.get("id") == eid), None)
    if hit is not None or not value:
        return hit
    if kind in _VALUE_IDENTITY_KINDS:
        return next((r for r in rows if r.get("kind") == kind and r.get("value") == value), None)
    if kind == "credential":
        return next((r for r in rows if r.get("kind") == kind and r.get("value") == value
                     and _same_account(r, username, title, notes)), None)
    return None


def _shape(row: dict, *, reveal: bool) -> dict:
    """The API/operator view of a loot row — value redacted unless reveal."""
    out = dict(row)
    out["value"] = row.get("value", "") if reveal else redact(row.get("value", ""))
    out.setdefault("used_by", [])
    return out


def record(
    base: str,
    *,
    kind: str,
    title: str,
    value: str,
    where_found: str = "",
    works_on: str = "",
    notes: str = "",
    source_session_id: str | None = None,
    source_role: str | None = None,
    username: str = "",
) -> dict:
    """Record a loot entry (full value stored). Dedups on the entry's identity (see `_entry_id`; credentials
    are per username): a second record of the same loot updates its where/works_on/notes rather than piling a
    duplicate. Returns the stored row (full value)."""
    kind = _norm_kind(kind)
    value = str(value or "").strip()
    title = (str(title or "").strip() or f"{kind} (untitled)")
    username = str(username or "").strip() if kind == "credential" else ""
    eid = _entry_id(kind, value, title, username)
    now = _now()
    with _LOCK:
        rows = _load(base)
        existing = _find_existing(rows, kind, value, title, username, notes or "", eid)
        if existing is not None:
            existing.update(title=title, where_found=(where_found or existing.get("where_found", "")).strip(),
                            works_on=(works_on or existing.get("works_on", "")).strip(),
                            notes=(notes or existing.get("notes", "")).strip(), updated_at=now)
            if username and not existing.get("username"):
                existing["username"] = username
            row = existing
        else:
            row = {
                "id": eid, "kind": kind, "title": title, "value": value,
                "where_found": (where_found or "").strip(), "works_on": (works_on or "").strip(),
                "notes": (notes or "").strip(), "source_session_id": source_session_id,
                "source_role": source_role, "created_at": now, "updated_at": now, "used_by": [], "uses": [],
            }
            if username:
                row["username"] = username
            rows.append(row)
        _save(base, rows)
        return dict(row)


def list_loot(base: str, kind: str | None = None, *, reveal: bool = False) -> list[dict]:
    """All loot (optionally one kind), newest first, values redacted unless reveal."""
    rows = _load(base)
    if kind:
        k = _norm_kind(kind)
        rows = [r for r in rows if r.get("kind") == k]
    rows.sort(key=lambda r: str(r.get("created_at") or ""), reverse=True)
    if reveal:
        return [_shape(r, reveal=True) for r in rows]
    mask = _text_masker(_load(base))
    return [_mask_fields(_shape(r, reveal=False), r, mask) for r in rows]


# Free-text fields of a loot row that may QUOTE a secret ("config.py: password=…", username "alice:pw").
_TEXT_FIELDS = ("title", "where_found", "works_on", "notes", "username")


def _text_masker(rows: list[dict]):
    from . import export as _x  # lazy: export imports this module

    return _x.text_masker(rows)


def _mask_fields(shaped: dict, raw: dict, mask) -> dict:
    """A redacted row must not leak its own (or another row's) value through its free-text fields."""
    v = str(raw.get("value") or "")
    for k in _TEXT_FIELDS:
        t = shaped.get(k)
        if isinstance(t, str) and t:
            if len(v) >= 4:
                t = t.replace(v, "[value masked]")
            shaped[k] = mask(t)
    return shaped


def get(base: str, loot_id: str, *, reveal: bool = False) -> dict | None:
    row = next((r for r in _load(base) if r.get("id") == loot_id), None)
    return _shape(row, reveal=reveal) if row is not None else None


def delete(base: str, loot_id: str) -> bool:
    with _LOCK:
        rows = _load(base)
        kept = [r for r in rows if r.get("id") != loot_id]
        if len(kept) == len(rows):
            return False
        _save(base, kept)
        return True


_USE_TRAIL_CAP = 50  # per row: the `uses` history is a trail for the operator, not a log


def mark_used(base: str, loot_id: str, session_id: str | None, how: str = "") -> dict | None:
    """Record that a session USED this loot entry — it fetched the value (read_loot ids=[…]) or said how it used
    it (use_loot). Adds the session to `used_by` once and appends {session_id, how, at} to `uses` (a repeat by
    the same session with the same `how` is not appended again). Returns the updated row (full value) or None
    when the id is unknown."""
    with _LOCK:
        rows = _load(base)
        row = next((r for r in rows if r.get("id") == loot_id), None)
        if row is None:
            return None
        if not session_id:
            return dict(row)
        used = row.setdefault("used_by", [])
        changed = False
        if session_id not in used:
            used.append(session_id)
            changed = True
        how = " ".join(str(how or "").split())[:300]
        uses = row.setdefault("uses", [])
        if not any(u.get("session_id") == session_id and u.get("how") == how for u in uses):
            uses.append({"session_id": session_id, "how": how, "at": _now()})
            del uses[:-_USE_TRAIL_CAP]
            changed = True
        if changed:
            _save(base, rows)
        return dict(row)


# ---- per-session read tracking ("new since my last read") ---------------------------------------------
_READS_FILE = "loot_reads.json"


def _reads_path(base: str) -> Path:
    return Path(base) / _READS_FILE


def _load_reads(base: str) -> dict:
    try:
        data = json.loads(_reads_path(base).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def last_read(base: str, session_id: str | None) -> dict | None:
    """{"at": iso, "seen": {loot_id: updated_at}} for a session that has read the loot before, else None."""
    if not session_id:
        return None
    r = _load_reads(base).get(session_id)
    return r if isinstance(r, dict) else None


def note_read(base: str, session_id: str | None, rows: list[dict]) -> None:
    """Remember which loot versions `session_id` has now seen (id → updated_at) and when."""
    if not session_id:
        return
    with _LOCK:
        reads = _load_reads(base)
        prev = reads.get(session_id) if isinstance(reads.get(session_id), dict) else {}
        seen = dict(prev.get("seen") or {})
        for r in rows:
            if r.get("id"):
                seen[r["id"]] = r.get("updated_at") or r.get("created_at") or ""
        reads[session_id] = {"at": _now(), "seen": seen}
        _write_json(_reads_path(base), reads)


def is_new_for(row: dict, read: dict | None) -> bool:
    """Has this row been recorded / updated since the session's last read?"""
    if not read:
        return True
    seen = read.get("seen") or {}
    return seen.get(row.get("id")) != (row.get("updated_at") or row.get("created_at") or "")


def query(base: str, *, kind: str | None = None, target: str | None = None, text: str | None = None,
          since: str | None = None) -> list[dict]:
    """Loot rows (FULL values — callers redact) filtered by kind, a target (substring of works_on / where_found
    / title / notes), free text (any field but the value), and `since` (ISO time: created/updated after it).
    Newest first."""
    rows = _load(base)
    if kind:
        k = _norm_kind(kind)
        rows = [r for r in rows if r.get("kind") == k]
    if target:
        t = target.strip().lower()
        rows = [r for r in rows if t in " ".join(str(r.get(f) or "") for f in (
            "works_on", "where_found", "title", "notes")).lower()]
    if text:
        q = text.strip().lower()
        rows = [r for r in rows if q in " ".join(str(r.get(f) or "") for f in (
            "id", "kind", "title", "username", "where_found", "works_on", "notes")).lower()]
    if since:
        rows = [r for r in rows if str(r.get("updated_at") or r.get("created_at") or "") > since]
    rows.sort(key=lambda r: str(r.get("created_at") or ""), reverse=True)
    return rows


def has_any(base: str, kinds: tuple[str, ...] = LOOT_KINDS) -> bool:
    return any(r.get("kind") in kinds for r in _load(base))


def _one_line(row: dict) -> str:
    bits = [f"[{row.get('kind')}] {row.get('title')}" + (f" (user {row['username']})" if row.get("username")
                                                         else "")]
    if row.get("works_on"):
        bits.append(f"works on: {row['works_on']}")
    elif row.get("where_found"):
        bits.append(f"from: {row['where_found']}")
    return " — ".join(bits)


def digest(base: str, *, cap: int = DIGEST_CAP) -> str:
    """A short digest of the current loot (titles + where it might apply, NOT the values) for injection into a
    later agent's launch context. '' when there is no loot. Bounded to `cap` chars."""
    rows = list_loot(base)  # redacted
    if not rows:
        return ""
    lines = ["LOOT found elsewhere in THIS engagement (fetch a value with read_loot(ids=[\"<id>\"]) before giving "
             "up on any login): output of one surface is input to the next."]
    for r in rows:
        line = "- " + _one_line(r) + f"  (id={r.get('id')})"
        if sum(len(x) + 1 for x in lines) + len(line) > cap:
            lines.append(f"- … and {len(rows) - (len(lines) - 1)} more (read_loot)")
            break
        lines.append(line)
    return "\n".join(lines)


def alert_text(kind: str, title: str, where_found: str, source_role: str | None, source_surface: str | None) -> str:
    """The engagement-wide push-alert a researcher/hunter/validator receives when loot is recorded anywhere."""
    src = source_surface or where_found or (source_role or "another surface")
    return (f"[LOOT · {kind}] New {kind} recorded from {src}: {title}. "
            "If you are testing a login/auth surface, try it — read_loot(since=\"last\") lists what is new, "
            "read_loot(ids=[\"<id>\"]) returns the value.")
