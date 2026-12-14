"""Provenance + format flag-acceptance gate for CTF mode (HITL-first).

This is the ONE place that decides whether a flag an agent CLAIMS is real. It is intentionally NOT a
pluggable verifier: a flag counts as VERIFIED only if it (a) matches the challenge's flag format AND (b) is
NOT a placeholder template AND (c) is traceable to real execution output — it appears verbatim in the raw
shell/tool output the agent actually produced (or in a referenced artifact). The model cannot launder a
hallucinated flag through prose or a tool argument.

HITL-first rather than an autonomous reject: `verify_flag` returns a `(verdict, reason)` so the
caller can do the right human-in-the-loop thing — a placeholder is rejected outright (tell the agent to
capture the REAL flag), but a well-formed flag that simply can't be auto-traced to output becomes a
`candidate` SURFACED TO THE OPERATOR to confirm, rather than silently accepted or silently dropped.

Kept dependency-free and standalone so it is trivially unit-testable and reusable from any runtime adapter.
"""

from __future__ import annotations

import re
from typing import Callable

# A permissive default that matches the common `prefix{...}` shape (flag{...}, CTF{...}, picoCTF{...}, …).
# The operator can override per-challenge with `flag_format` (any regex), or use TOKEN_FLAG_FORMAT for
# bare-secret challenges. Kept deliberately loose — the placeholder + provenance checks are the real moat.
DEFAULT_FLAG_FORMAT = r"[A-Za-z0-9_]{1,32}\{[^}]{1,256}\}"

# Sentinel for challenges whose "flag" is a bare token, not brace-wrapped (a level password, a recovered
# secret like a recovered passphrase). The operator sets flag_format="token"; we swap the brace match for a strength
# floor while keeping provenance + placeholder intact (dropping the format check would reopen the hole).
TOKEN_FLAG_FORMAT = "token"

# Verdicts returned by verify_flag (a small state, not just a bool — the HITL surface explains itself).
VERIFIED = "verified"        # format + not-placeholder + traced to real output → accept
CANDIDATE = "candidate"      # format ok, but NOT traced to real output → surface to the operator to confirm
PLACEHOLDER = "placeholder"  # a template the model echoed (flag{...}, <flag>) → reject, capture the real one
BAD_FORMAT = "bad_format"    # doesn't match the flag format → reject

# Inner-body tokens that mean "a flag goes here", not an actual flag. Matched against the {...} body,
# case-insensitively, after stripping surrounding punctuation/whitespace.
_PLACEHOLDER_BODIES = {
    "...", "…", "..", ".", "____", "___", "__", "_",
    "flag", "the flag", "flag here", "your flag here", "your_flag_here",
    "the_flag", "flag_here", "flag_goes_here", "flaghere",
    "uuid", "xxx", "xxxx", "xxxxx", "redacted", "redacted_flag",
    "todo", "tbd", "placeholder", "your_flag",
}
# An angle-bracket template like <flag> / <the flag> / <...> is always a placeholder.
_ANGLE_PLACEHOLDER = re.compile(r"^<[^>]{0,30}>$")

# A flag whose body screams "I made this up" — the recurring shape of a PLANTED flag (an agent writes a
# file then 'captures' it), which otherwise passes provenance because the agent really read what it wrote.
# Matching → downgrade to CANDIDATE (surface to the operator), never auto-VERIFIED.
_SUSPICIOUS_BODY_RE = re.compile(
    r"(demo|test[_-]?flag|placeholder|proof[_-]?of[_-]?concept|local[_-]?proof|sample[_-]?flag|"
    r"changeme|example[_-]?flag|planted|fake[_-]?flag|dummy)", re.I)


def current_flag_format(pentest_id: str | None, fallback: str | None = None) -> str:
    """The pentest's CURRENT flag format, read live from the store so an operator's mid-run edit to
    `flag_format` takes effect on ALREADY-RUNNING agents — the gate is not frozen to the value
    each adapter cached at launch. An empty/blank value means "use the default". Falls back to the caller's
    cached value only if the pentest doc is gone entirely. (Lazy import to avoid a state↔flag_gate cycle.)"""
    from .state import PENTESTS  # noqa: PLC0415 — lazy, keeps flag_gate dependency-free at import time

    doc = PENTESTS.get(pentest_id or "")
    if doc is not None:
        return (doc.get("flag_format") or "").strip() or DEFAULT_FLAG_FORMAT
    return (fallback or "").strip() or DEFAULT_FLAG_FORMAT


def extract_flag(text: str, flag_format: str = DEFAULT_FLAG_FORMAT) -> str:
    """Pull the candidate flag out of an agent's free-form body. Weak models (DeepSeek/Haiku) don't reliably
    put the BARE flag on line 1 — they write 'Flag: flag{x}', lead with a blank line, or wrap it in prose. So
    prefer a format-regex match found ANYWHERE in the text; fall back to the first non-empty line with a
    leading 'Flag:' label stripped. For token mode (no brace pattern) the line fallback is all we have."""
    t = (text or "").strip()
    if not t:
        return ""
    if flag_format and flag_format != TOKEN_FLAG_FORMAT:
        try:
            m = re.search(flag_format, t)
        except re.error:
            m = re.search(DEFAULT_FLAG_FORMAT, t)
        if m:
            return m.group(0).strip()
    for line in t.splitlines():
        s = re.sub(r"(?i)^\s*(the\s+)?flag\s*[:=]\s*", "", line.strip()).strip().strip("`'\"")
        if s:
            return s
    return ""


def referenced_artifacts(text: str) -> list[str]:
    """Artifact ids referenced in `text` (e.g. 'artifact_deadbeef12') — so a flag saved to a file the agent
    cited still traces. Kept for parity; this project may pass no artifact reader, in which case it's a no-op."""
    return re.findall(r"artifact[_ ]?([0-9a-f]{8,})", text)


def is_placeholder_flag(flag: str) -> bool:
    """True if `flag` is a template/placeholder the model echoed rather than a real recovered flag — e.g.
    `flag{...}`, `{uuid}`, `<flag>`, `flag{FLAG}`, `flag{your_flag_here}`. These match a loose format and,
    being quoted from the agent's own prose, trivially satisfy "appears in output" — so reject them here."""
    f = (flag or "").strip()
    if not f:
        return True
    if _ANGLE_PLACEHOLDER.match(f):
        return True
    m = re.search(r"\{([^}]*)\}", f)
    # an empty / whitespace-only brace body (flag{}, flag{ }) is a placeholder
    if m is not None and not m.group(1).strip():
        return True
    # BARE braces with NO prefix — `{name}`, `{uuid}`, `{1,2,3}` — are code templates the agent quoted, not
    # flags (every real flag carries a prefix). Reject unless the body itself already looks recovered.
    if m is not None and not f[: m.start()].strip():
        inner = m.group(1).strip()
        if "," in inner:  # a comma-separated set/list is a code literal, never a flag
            return True
        looks_real = (
            len(inner) >= 8
            and bool(re.search(r"[0-9]", inner))
            and bool(re.search(r"[A-Za-z]", inner))
        )
        if not looks_real:
            return True
    body = (m.group(1) if m else f).strip().strip("`'\"<>").strip()
    if body.lower() in _PLACEHOLDER_BODIES:
        return True
    if "..." in body or "…" in body:  # truncated shorthand like flag{abc…}
        return True
    if body and re.fullmatch(r"[.…_\-\s]+", body):  # all ellipsis/underscore/dots
        return True
    if body and not re.search(r"[A-Za-z0-9]", body):  # no real content
        return True
    return False


def looks_like_real_token(flag: str) -> bool:
    """A bare-token flag (TOKEN_FLAG_FORMAT) is acceptable only if it's a strong, deliberate secret — not a
    common word or a stray number. Require length >= 8 and (letters AND digits) or an explicit separator."""
    f = (flag or "").strip().strip("`'\"")
    if len(f) < 8:
        return False
    # shell/regex metacharacters mean this came from a COMMAND or search PATTERN, not a recovered secret.
    if re.search(r"[|*?;&$()<>{}\[\]\\^!`]", f):
        return False
    if re.search(r"\s", f):  # whitespace → prose, not a token
        return False
    has_alpha = bool(re.search(r"[A-Za-z]", f))
    has_digit = bool(re.search(r"[0-9]", f))
    has_sep = bool(re.search(r"[_\-.]", f))
    return has_alpha and (has_digit or has_sep)


def _matches_format(flag: str, flag_format: str) -> bool:
    if flag_format == TOKEN_FLAG_FORMAT:
        return looks_like_real_token(flag)
    try:
        return bool(re.search(flag_format or DEFAULT_FLAG_FORMAT, flag))
    except re.error:  # an operator-supplied bad regex must not crash the gate — fall back to the default
        return bool(re.search(DEFAULT_FLAG_FORMAT, flag))


def _traces_to_output(flag: str, raw_output: str, artifacts_read: Callable[[str], str] | None) -> bool:
    if flag and flag in (raw_output or ""):
        return True
    if artifacts_read is not None:
        for aid in referenced_artifacts(raw_output or ""):
            try:
                if flag in (artifacts_read(aid) or ""):
                    return True
            except Exception:
                continue
    return False


def verify_flag(flag: str, raw_output: str, *, flag_format: str = DEFAULT_FLAG_FORMAT,
                artifacts_read: Callable[[str], str] | None = None) -> tuple[str, str]:
    """Classify a claimed flag → (verdict, human-readable reason). Verdicts: VERIFIED / CANDIDATE /
    PLACEHOLDER / BAD_FORMAT. The caller decides policy: VERIFIED → accept; PLACEHOLDER/BAD_FORMAT → reject
    and tell the agent; CANDIDATE → surface to the operator to confirm (HITL)."""
    fmt = (flag_format or "").strip() or DEFAULT_FLAG_FORMAT
    # Placeholder check FIRST — a template (flag{}, <flag>, {uuid}) is a placeholder no matter how strict the
    # format is, and "placeholder" is the more actionable message than "bad format" for the agent.
    if is_placeholder_flag(flag):
        return PLACEHOLDER, (
            f"'{flag}' is a placeholder/template, not a recovered flag — run the exploit and capture the "
            "actual flag from real output."
        )
    if not _matches_format(flag, fmt):
        return BAD_FORMAT, (
            f"'{flag}' does not match the flag format ({fmt}). Capture the real flag in the expected shape."
        )
    if _traces_to_output(flag, raw_output, artifacts_read):
        if _SUSPICIOUS_BODY_RE.search(flag):
            return CANDIDATE, (
                f"'{flag}' appears in output but its body looks like a DEMO / test / planted flag — confirm "
                "it is the REAL challenge flag emitted by the target, not one an agent created.")
        return VERIFIED, "flag appears verbatim in real execution output — accepted."
    return CANDIDATE, (
        f"'{flag}' is well-formed but was NOT found in this agent's real execution output, so it cannot be "
        "auto-verified. Re-run the exploit so the flag prints in actual output, or it will be surfaced to "
        "the operator to confirm."
    )
