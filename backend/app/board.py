"""The shared team BLACKBOARD — the swarm's cooperation layer.

A board entry is just a knowledge-store `note` with a canonical title PREFIX (FACT / DEAD-END / PRIMITIVE /
STUCK / OPERATOR DIRECTIVE). The whole point of the board is that agents POST insights and READ teammates'
insights; agents rarely use the generic `record_data kind='note'` for this, so we give both
runtimes a dedicated, low-friction pair of tools — `write_board(kind, text)` and `read_board()` — over this
same store. Kept here (not in an adapter) so the Claude runtime and the own-loop runtime share ONE definition
and a Claude solver + a DeepSeek solver genuinely cooperate on one board.
"""

from __future__ import annotations

# board `kind` argument -> the title PREFIX the read-grouping + the sibling-alert key off.
# 'intent': a solver declares what it's ABOUT to work on, so teammates pick something
# else instead of overlapping — self-declared coordination, no coordinator handing out assignments.
_PREFIX = {
    "fact": "FACT",
    "dead-end": "DEAD-END",
    "deadend": "DEAD-END",
    "primitive": "PRIMITIVE",
    "stuck": "STUCK",
    "intent": "INTENT",
    "directive": "OPERATOR DIRECTIVE",
}
# The kinds an agent may post (shown in the tool enum). 'directive' is operator-only, so not offered.
BOARD_KINDS = ["fact", "dead-end", "primitive", "intent", "stuck"]

# Roles that get the board tools. In CTF the swarm SOLVERs share ONE global board (they all work the same
# challenge). In pentest/bug-bounty the researchers + validators also cooperate — but on a PER-ATTACK-SURFACE
# board (a "channel"), NOT globally: the planner fans out NON-OVERLAPPING surfaces, so a global board would
# cross-contaminate (an auth researcher pinged about a SQLi thread). Isolation is done by CHANNELS (below),
# not by role — a role here with NO channel bound sees the whole pentest's board (the CTF case, unchanged);
# a role WITH a channel bound sees only its channel + un-channelled (global) notes. Analysis/planner/
# coordinator/reporter still get NO board (the code-analysis-started-solving failure).
GATED_ROLES = {"solver", "vulnerability-researcher", "validator"}

# --- per-surface channels (pentest/bugbounty) ------------------------------------------------------------
# session_id -> channel key. A channel scopes a note's visibility + its sibling-alert to the agents working
# the SAME attack surface (a researcher + the validators of its findings). Bound at spawn (orchestration);
# CTF solvers are never bound, so channel_for() returns None and the board stays global — identical to before.
_CHANNEL: dict[str, str] = {}
_CHAN_TAG = "chan:"  # a note tagged 'chan:<key>' belongs to that channel; an untagged note is global.


def bind_channel(session_id: str, channel: str | None) -> None:
    if channel:
        _CHANNEL[session_id] = channel


def channel_for(session_id: str | None) -> str | None:
    return _CHANNEL.get(session_id or "")


def channel_tags(channel: str | None) -> list[str]:
    """The tag(s) to stamp on a board note so it's filed under this channel (empty = global)."""
    return [f"{_CHAN_TAG}{channel}"] if channel else []


def _row_channel(row: dict) -> str | None:
    for t in row.get("tags") or []:
        if isinstance(t, str) and t.startswith(_CHAN_TAG):
            return t[len(_CHAN_TAG):]
    return None


def _visible(reader_channel: str | None, row: dict) -> bool:
    """A reader on `reader_channel` sees: everything when it has NO channel (global reader = the CTF case,
    unchanged); otherwise only its OWN channel's notes + un-channelled (global) notes."""
    if reader_channel is None:
        return True
    rc = _row_channel(row)
    return rc is None or rc == reader_channel


_ALERT_PREFIXES = ("FACT:", "DEAD-END:", "PRIMITIVE:", "STUCK:", "INTENT:", "OPERATOR DIRECTIVE")


def note_title(kind: str, text: str) -> str:
    """The canonical note title for a board post: '<PREFIX>: <one-line summary>'. The full text is the body."""
    prefix = _PREFIX.get((kind or "").strip().lower(), "FACT")
    first_line = next((ln for ln in (text or "").strip().splitlines() if ln.strip()), "")
    return f"{prefix}: {first_line.strip()[:140] or '(no summary)'}"


def is_alert_title(title: str) -> bool:
    """Whether a note title is a high-value board signal that should AUTO-ALERT teammates."""
    return (title or "").upper().startswith(_ALERT_PREFIXES)


def format_board(base: str, channel: str | None = None) -> str:
    """Render the board for `read_board`: solving INSIGHTS only (operator directives, dead-ends, verified
    facts/primitives, captured flags), grouped + prioritised. Server-side, so there is no path guessing.
    `channel` scopes what's shown: None → the WHOLE pentest's board (CTF / global reader, unchanged); a
    surface channel → only that surface's notes + un-channelled (global) ones."""
    from .knowledge import knowledge

    try:
        rows = knowledge.list_data(base)
    except Exception:
        rows = []
    directives, deadends, facts, intents, stuck, flags = [], [], [], [], [], []
    for r in rows:
        if not _visible(channel, r):
            continue
        k = r.get("kind")
        title = (r.get("title") or "").strip()
        body = (r.get("body") or "").strip()
        src = r.get("source_role") or "?"
        one = f"- {title}" + (f" — {body[:240]}" if body else "")
        if k == "flag":
            flags.append(f"- {title}  [{', '.join(r.get('tags') or []) or 'unverified'}]")
        elif k == "note":
            t = title.upper()
            if t.startswith("OPERATOR DIRECTIVE"):
                directives.append(one)
            elif t.startswith("DEAD-END"):
                deadends.append(one)
            elif t.startswith(("FACT:", "PRIMITIVE:")):
                facts.append(one)
            elif t.startswith("INTENT:"):
                intents.append(f"- [{src}] {title}")
            elif t.startswith("STUCK"):
                stuck.append(one)
    # Operator directives are the operator's own words and stay outside the frame; everything else was posted
    # by agents that read target content, so it is framed as untrusted data (envelope.py).
    head = []
    if directives:
        head.append("OPERATOR DIRECTIVES (highest priority):\n" + "\n".join(directives))
    parts = []
    if flags:
        parts.append("FLAGS (verify before trusting):\n" + "\n".join(flags))
    if deadends:
        parts.append("DEAD-ENDS — do NOT retry:\n" + "\n".join(deadends))
    if facts:
        parts.append("VERIFIED FACTS / PRIMITIVES — build on these:\n" + "\n".join(facts))
    if intents:
        parts.append("IN PROGRESS — teammates already on these (pick something ELSE):\n" + "\n".join(intents))
    if stuck:
        parts.append("STUCK reports:\n" + "\n".join(stuck))
    if parts:
        from .envelope import frame
        head.append(frame("team-board", "\n\n".join(parts)))
    return "\n\n".join(head) or "(board empty — no solving insights posted yet)"


def alert_text(role_key: str, title: str) -> str:
    """The push-alert a teammate receives when someone posts to the board."""
    return (f"[TEAMMATE SIGNAL · {role_key}] {title}\nCall read_board and factor this in — "
            "don't retry a dead-end; build on a verified fact/primitive.")
