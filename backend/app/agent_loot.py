"""The `record_loot` and `read_loot` agent tools — ONE implementation shared by every runtime that exposes
them (Claude in-process, the own loop, Copilot, the Codex/Cursor bridge), in the style of ``agent_verdicts`` /
``agent_target``.

  * record_loot(kind, title, value, where_found?, works_on?, notes?) — the moment a researcher/hunter/validator
    obtains a credential, secret, flag or internal-host fact, it records it to the ENGAGEMENT-WIDE loot
    channel (loot.py). The value is stored in full (teammates need it to act) but shown redacted to the
    operator. ``run_record`` returns (model_facing_text, row_or_None); the adapter broadcasts an alert for a
    returned row (each runtime has its own live-agent reach).
  * read_loot(kind?, target?, query?, since?, all?, ids?) — a COMPACT INDEX of the engagement loot (id, kind,
    title, target, username, MASKED value) filtered by kind / target / free text; ``ids=[…]`` returns the FULL
    values of just those entries (and records this session on their ``used_by`` — fetching a value is using
    it). Per-session read tracking: a repeat call with no filters lists only what is new since the session's
    last read, and with nothing new returns one line ("No new loot since <time> …"). Listing never touches
    ``used_by`` (stamping every row on every listing would make ``used_by`` meaningless).
  * use_loot(id, how) — record that this session used an entry and how ("logged in to app-B /admin as svc").
    Returns the value too. ``run_use`` — adapters register it like read_loot (``use_granted`` = read_granted).
"""

from __future__ import annotations

from typing import Any

from . import loot as _loot
from .envelope import frame as _frame

# Roles that get the loot tools: the ones that obtain OR consume loot — the researcher/hunter, the validator,
# the CTF solver, the retester (re-tries a finding), the generic security role, and the reporter (read-only,
# so it can reference "see loot entry <id>" instead of printing secrets).
LOOT_ROLES = frozenset({"vulnerability-researcher", "validator", "solver", "retester", "security", "reporter"})
# Roles that may WRITE loot (reporter is read-only — it synthesises, it doesn't capture new loot).
LOOT_WRITE_ROLES = LOOT_ROLES - {"reporter"}

RECORD_DESCRIPTION = (
    "Record LOOT to the engagement-wide channel the MOMENT you obtain it: a credential (a usable login), a "
    "secret (token / key / session cookie), a flag, or a host-fact (an internal service / config fact worth "
    "chaining, e.g. 'internal service on 127.0.0.1:8003/flag'). Loot is shared across ALL attack surfaces — a "
    "password you extract here is offered to every teammate testing a login elsewhere. Store the ACTUAL value; "
    "it is kept full for teammates and shown redacted to the operator."
)
RECORD_PARAMS: dict[str, Any] = {
    "kind": {"type": "string", "enum": list(_loot.LOOT_KINDS), "description": "credential | secret | flag | host-fact"},
    "title": {"type": "string", "description": "short label, e.g. 'admin password' or 'DB user app-user'"},
    "value": {"type": "string", "description": "the ACTUAL credential/secret/flag/fact value (stored in full)"},
    "username": {"type": "string", "description": "for kind=credential: the account name the password belongs "
                 "to (two accounts sharing a password are kept as two entries)"},
    "where_found": {"type": "string", "description": "where you obtained it (surface / endpoint / finding)"},
    "works_on": {"type": "string", "description": "optional: where it is known or likely to work (a host/login)"},
    "notes": {"type": "string", "description": "optional: username it pairs with, format, caveats"},
}
RECORD_REQUIRED = ["kind", "title", "value"]
RECORD_BRIDGE_EXAMPLE = ('  record_loot (share a credential/secret/flag across surfaces) → {"tool":"record_loot",'
                         '"args":{"kind":"credential","title":"admin pw","value":"...","where_found":"app-A SQLi",'
                         '"works_on":"app-B login"}}\n')

READ_DESCRIPTION = (
    "Look up the LOOT found ANYWHERE in this engagement — credentials, secrets, flags, internal-host facts. "
    "Returns a compact INDEX (id, kind, title, target, username, masked value); filter it with kind / target / "
    "query. To get the actual values pass ids=[\"loot-…\"] (only the entries you are about to try). A repeat call "
    "without filters lists only what is NEW since your last read (pass all=true for everything). Check it "
    "before testing a login/authentication surface and before giving up on one — a credential found on another "
    "surface often unlocks yours — but do not poll it: new loot is pushed to you as an alert."
)
READ_PARAMS: dict[str, Any] = {
    "kind": {"type": "string", "enum": list(_loot.LOOT_KINDS), "description": "optional: only this kind"},
    "target": {"type": "string", "description": "optional: only loot whose works_on / where_found / title "
               "mentions this host, app or surface (e.g. '10.0.0.5:8080', 'admin panel')"},
    "query": {"type": "string", "description": "optional: free-text filter (title, username, notes, id)"},
    "since": {"type": "string", "description": "optional: 'last' = only entries new/updated since your last "
              "read_loot; or an ISO-8601 time"},
    "all": {"type": "boolean", "description": "optional: list every matching entry, not only the new ones"},
    "ids": {"type": "array", "items": {"type": "string"},
            "description": "optional: return the FULL values of these loot ids (from the index) — use this right "
                           "before you try a credential/secret"},
}
READ_REQUIRED: list[str] = []
READ_BRIDGE_EXAMPLE = ('  read_loot (index of credentials/secrets found elsewhere; ids=[…] for values) → {"tool":'
                       '"read_loot","args":{"target":"app-B"}} then {"tool":"read_loot","args":{"ids":["loot-…"]}}\n')

USE_DESCRIPTION = (
    "Record that you USED a loot entry and how (e.g. 'logged in to app-B /admin as svc — worked' or 'tried on "
    "ssh 10.0.0.5 — rejected'). Returns the entry's value. Call it once per real use; the operator's attack "
    "chain is built from these notes."
)
USE_PARAMS: dict[str, Any] = {
    "id": {"type": "string", "description": "the loot id (loot-…)"},
    "how": {"type": "string", "description": "where / how you used it and whether it worked"},
}
USE_REQUIRED = ["id", "how"]
USE_BRIDGE_EXAMPLE = ('  use_loot (say where you used a loot entry) → {"tool":"use_loot","args":{"id":"loot-…",'
                      '"how":"app-B login as admin — worked"}}\n')


def record_granted(role_def: Any) -> bool:
    return getattr(role_def, "key", None) in LOOT_WRITE_ROLES


def read_granted(role_def: Any) -> bool:
    return getattr(role_def, "key", None) in LOOT_ROLES


def use_granted(role_def: Any) -> bool:
    """use_loot goes with read_loot (minus the read-only reporter: it does not use credentials)."""
    return getattr(role_def, "key", None) in LOOT_WRITE_ROLES


def bridge_examples(role_def: Any) -> str:
    """The bridge-helper examples (Codex/Cursor preamble) for whichever loot tools this role holds. The bridge
    adapters now dispatch `use_loot`, so it is advertised alongside read_loot for the roles that hold it."""
    return (RECORD_BRIDGE_EXAMPLE if record_granted(role_def) else "") + (
        READ_BRIDGE_EXAMPLE if read_granted(role_def) else "") + (
        USE_BRIDGE_EXAMPLE if use_granted(role_def) else "")


def _base(pentest_id: str | None, base: str | None) -> str | None:
    from .state import PENTESTS, _outputs_dir

    if base is not None:
        return base
    p = PENTESTS.get(pentest_id or "")
    return _outputs_dir(p) if p else None


def run_record(args: dict, *, pentest_id: str | None, session_id: str | None = None, source_role: str | None = None,
               base: str | None = None) -> tuple[str, dict | None]:
    """Record one loot entry. Returns (model_facing_text, stored_row_or_None). The row (with FULL value) lets
    the adapter broadcast an engagement-wide alert; it is never published to the UI with the value."""
    a = args if isinstance(args, dict) else {}
    b = _base(pentest_id, base)
    if not b:
        return "ERROR: no pentest context for record_loot.", None
    value = str(a.get("value") or "").strip()
    if not value:
        return "ERROR: record_loot needs the actual `value` (the credential/secret/flag) — nothing recorded.", None
    row = _loot.record(
        b, kind=str(a.get("kind") or "secret"), title=str(a.get("title") or ""), value=value,
        where_found=str(a.get("where_found") or ""), works_on=str(a.get("works_on") or ""),
        notes=str(a.get("notes") or ""), source_session_id=session_id, source_role=source_role,
        username=str(a.get("username") or ""),
    )
    # ORCHESTRATOR MODE: a NEW credential/secret is pushed to the queue at once (urgent_record) so the
    # orchestrator can chain it across the other targets/surfaces without waiting for the finish digest.
    try:
        from .state import PENTESTS
        from . import orchestrator as _orch
        p = PENTESTS.get(pentest_id or "")
        if p and _orch.enabled(p) and row.get("kind") in ("credential", "secret"):
            _orch.enqueue(pentest_id, "urgent_record", {
                "digest": f"New {row['kind']} in loot (id {row['id']}): {row['title']} — "
                          f"from {row.get('where_found') or 'n/a'}; check which other targets/surfaces it unlocks.",
                "loot_id": row["id"]}, agent_id=session_id)
    except Exception:  # best-effort — never fail the record over the queue
        pass
    msg = (f"Recorded loot '{row['title']}' ({row['kind']}, id {row['id']}) to the engagement-wide channel — "
           "teammates testing a login elsewhere have been alerted. The value is stored in full for them and "
           "shown redacted to the operator.")
    return msg, row


def _ids_arg(v: Any) -> list[str]:
    if isinstance(v, str):
        v = [x for x in v.replace(";", ",").split(",")]
    if not isinstance(v, (list, tuple)):
        return []
    return [s for s in dict.fromkeys(str(x or "").strip() for x in v) if s]


def _truthy(v: Any) -> bool:
    return v is True or str(v or "").strip().lower() in ("true", "1", "yes", "on")


def _extra(r: dict, *, notes: bool) -> str:
    return " · ".join(x for x in (
        f"from {r['where_found']}" if r.get("where_found") else "",
        f"works on {r['works_on']}" if r.get("works_on") else "",
        (r.get("notes") or "") if notes else "") if x)


_INDEX_CAP = 60  # index lines per call; the rest is summarised (filter with kind / target / query)


def run_read(args: dict, *, pentest_id: str | None, session_id: str | None = None,
             base: str | None = None) -> str:
    """read_loot — see the module doc. Index by default (masked values); full values only for ``ids``."""
    a = args if isinstance(args, dict) else {}
    b = _base(pentest_id, base)
    if not b:
        return "ERROR: no pentest context for read_loot."
    kind = str(a.get("kind") or "").strip() or None
    target = str(a.get("target") or "").strip() or None
    text = str(a.get("query") or "").strip() or None
    ids = _ids_arg(a.get("ids") if a.get("ids") is not None else a.get("id"))
    if ids:  # full values for exactly these entries — fetching a value is using it
        rows = {r["id"]: r for r in _loot.query(b)}
        lines, missing = [], []
        for i in ids:
            r = rows.get(i)
            if r is None:
                missing.append(i)
                continue
            _loot.mark_used(b, i, session_id, "value fetched with read_loot")
            who = f" (user {r['username']})" if r.get("username") else ""
            ex = _extra(r, notes=True)
            lines.append(f"- [{r['kind']}] {r['title']}{who} = {r.get('value', '')}" + (f"  ({ex})" if ex else "")
                         + f"  [id={r['id']}]")
        _loot.note_read(b, session_id, [rows[i] for i in ids if i in rows])
        head = f"LOOT values ({len(lines)}):" if lines else "No loot entry matches those ids."
        tail = (f"\nUnknown id(s): {', '.join(missing)} — call read_loot without ids for the index."
                if missing else "")
        return head + ("\n" + _frame("loot-values", "\n".join(lines)) if lines else "") + tail
    every = _loot.query(b)
    if not every:
        return ("No loot recorded yet in this engagement. As soon as you obtain a credential / secret / flag / "
                "internal-host fact, call record_loot so teammates on other surfaces can use it.")
    since = str(a.get("since") or "").strip()
    read = _loot.last_read(b, session_id)
    filtered = bool(kind or target or text)
    only_new = since.lower() in ("last", "new", "last-read") or (not since and not filtered and not _truthy(a.get("all"))
                                                                  and read is not None)
    rows = _loot.query(b, kind=kind, target=target, text=text,
                       since=since if since and since.lower() not in ("last", "new", "last-read") else None)
    if only_new:
        rows = [r for r in rows if _loot.is_new_for(r, read)]
    if not rows:
        if only_new:
            when = (read or {}).get("at") or "your last read"
            return (f"No new loot since {when} ({len(every)} entr{'y' if len(every) == 1 else 'ies'} in total; "
                    "all=true lists them, ids=[…] returns values).")
        return "No loot matches those filters (call read_loot with no arguments for the full index)."
    scope = "new since your last read" if only_new else "matching" if filtered or since else "in this engagement"
    lines = [f"LOOT index — {len(rows)} entr{'y' if len(rows) == 1 else 'ies'} {scope} (values masked; "
             "read_loot(ids=[\"<id>\"]) returns the full value of the ones you will try):"]
    for r in rows[:_INDEX_CAP]:
        who = f" user={r['username']}" if r.get("username") else ""
        ex = _extra(r, notes=False)
        lines.append(f"- {r['id']} [{r['kind']}] {r['title']}{who} value={_loot.redact(r.get('value', ''))}"
                     + (f"  ({ex})" if ex else ""))
    if len(rows) > _INDEX_CAP:
        lines.append(f"- … {len(rows) - _INDEX_CAP} more — narrow with kind / target / query.")
    _loot.note_read(b, session_id, rows)
    return lines[0] + "\n" + _frame("loot-index", "\n".join(lines[1:]))


def run_use(args: dict, *, pentest_id: str | None, session_id: str | None = None, base: str | None = None) -> str:
    """use_loot(id, how) — record this session's use of one loot entry; returns its value."""
    a = args if isinstance(args, dict) else {}
    b = _base(pentest_id, base)
    if not b:
        return "ERROR: no pentest context for use_loot."
    lid = str(a.get("id") or a.get("loot_id") or "").strip()
    how = str(a.get("how") or a.get("note") or "").strip()
    if not lid:
        return "ERROR: use_loot needs the loot `id` (from read_loot)."
    if not how:
        return "ERROR: use_loot needs `how` — where you used it and whether it worked."
    row = _loot.mark_used(b, lid, session_id, how)
    if row is None:
        return f"ERROR: no loot entry '{lid}' — call read_loot for the index."
    return f"Noted: you used {lid} ({row.get('kind')}: {row.get('title')}) — {how}. Value: {row.get('value', '')}"
