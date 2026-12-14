"""The `skeptic_verdict` and `retest_verdict` agent tools — one implementation shared by every runtime that
exposes them (Claude in-process tools, the own loop, Copilot, the Codex/Cursor bridge), in the style of
``agent_target``. Each ``run_*`` returns ``(model_facing_text, row_or_None)``; the adapter publishes the
``finding`` event for a returned row (each runtime has its own publish path).

  * skeptic_verdict(finding_id, verdict, reason, citation?) — the SKEPTIC role only. Gated by
    finding_gate.gate_skeptic (never refute high/critical; refuted needs a file:line citation). A refuted
    finding whose status is still 'open' becomes status 'refuted' (it is then not sent to a validator —
    skeptic.spawn_guard); every other verdict leaves the status alone.
  * retest_verdict(finding_id, verdict, notes, evidence_id?) — the RETESTER role only. Gated by
    finding_gate.gate_retest ('fixed' needs proof of a real re-run). Writes retest_verdict / retest_notes /
    retest_at and appends to retest_history; NEVER changes the finding's original status.
"""

from __future__ import annotations

import os
from datetime import datetime, timezone
from typing import Any

from . import finding_gate as _fg

SKEPTIC_DESCRIPTION = (
    "Record your verdict on ONE candidate finding after trying to REFUTE it from the source: 'survives' "
    "(nothing blocks it), 'doubtful' (a control might block it / not every route checked), or 'refuted' (a "
    "control blocks it on EVERY route to the sink — `citation` = file:line of that control is REQUIRED). "
    "`reason` is always required. High/critical findings can never be refuted (recorded as doubtful)."
)
SKEPTIC_PARAMS: dict[str, Any] = {
    "finding_id": {"type": "string", "description": "the id of the finding (from your context)"},
    "verdict": {"type": "string", "enum": list(_fg.SKEPTIC_VERDICTS)},
    "reason": {"type": "string", "description": "what you checked and why it survives / is doubtful / is refuted"},
    "citation": {"type": "string", "description": "file:line of the blocking control (comma-separated if "
                 "several routes) — REQUIRED for 'refuted'"},
}
SKEPTIC_REQUIRED = ["finding_id", "verdict", "reason"]
SKEPTIC_BRIDGE_EXAMPLE = ('  skeptic_verdict (refute a candidate from source) → {"tool":"skeptic_verdict","args":'
                          '{"finding_id":"finding-…","verdict":"survives|doubtful|refuted","reason":"...",'
                          '"citation":"src/x.py:42"}}\n')

RETEST_DESCRIPTION = (
    "Record whether a previously validated finding is FIXED on the CURRENT target, after re-running its "
    "recorded reproduction: 'fixed' | 'still-vulnerable' | 'inconclusive', with `notes`. 'fixed' needs "
    "`evidence_id` of the captured re-run (http_request's ev-… id, or a record_data evidence row) that "
    "touches the target — otherwise it is recorded as 'inconclusive'. Never changes the finding's status."
)
RETEST_PARAMS: dict[str, Any] = {
    "finding_id": {"type": "string", "description": "the id of the finding you re-tested"},
    "verdict": {"type": "string", "enum": list(_fg.RETEST_VERDICTS)},
    "notes": {"type": "string", "description": "what you re-ran and what the target returned"},
    "evidence_id": {"type": "string", "description": "id of the captured re-run (http_request ev-… id or a "
                    "record_data kind='evidence' row) — REQUIRED for 'fixed'"},
}
RETEST_REQUIRED = ["finding_id", "verdict", "notes"]
RETEST_BRIDGE_EXAMPLE = ('  retest_verdict (is the validated finding fixed now?) → {"tool":"retest_verdict","args":'
                         '{"finding_id":"finding-…","verdict":"fixed|still-vulnerable|inconclusive",'
                         '"notes":"...","evidence_id":"ev-…"}}\n')


def skeptic_granted(role_def: Any) -> bool:
    from .roles import TOOL_SKEPTIC_VERDICT

    return TOOL_SKEPTIC_VERDICT in (getattr(role_def, "tools", None) or [])


def retest_granted(role_def: Any) -> bool:
    from .roles import TOOL_RETEST_VERDICT

    return TOOL_RETEST_VERDICT in (getattr(role_def, "tools", None) or [])


def bridge_examples(role_def: Any) -> str:
    """The bridge-helper examples (Codex/Cursor preamble) for whichever verdict tools this role holds."""
    return (SKEPTIC_BRIDGE_EXAMPLE if skeptic_granted(role_def) else "") + (
        RETEST_BRIDGE_EXAMPLE if retest_granted(role_def) else "")


def _ctx(pentest_id: str | None, base: str | None) -> tuple[str | None, str | None]:
    """(outputs base dir, target_address) for the pentest."""
    from .state import PENTESTS, _outputs_dir

    p = PENTESTS.get(pentest_id or "") or {}
    if base is None and p:
        base = _outputs_dir(p)
    return base, p.get("target_address")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _mark(session_id: str | None) -> None:
    try:
        from . import conclude

        conclude.mark_recorded(session_id)
    except Exception:  # noqa: BLE001
        pass


def run_skeptic(args: dict, *, pentest_id: str | None, session_id: str | None = None,
                base: str | None = None) -> tuple[str, dict | None]:
    from .knowledge import knowledge

    a = args if isinstance(args, dict) else {}
    base, _target = _ctx(pentest_id, base)
    if not base:
        return "ERROR: no pentest context for skeptic_verdict.", None
    fid = str(a.get("finding_id") or a.get("id") or "").strip()
    f = knowledge.get_finding(base, fid) if fid else None
    if f is None:
        return f"ERROR: no finding with id '{fid}'.", None
    reason = str(a.get("reason") or "").strip()
    citation = str(a.get("citation") or "").strip()
    requested = str(a.get("verdict") or "").strip().lower()
    verdict, why = _fg.gate_skeptic(requested, severity=f.get("severity") or "", reason=reason, citation=citation)
    if not verdict:
        return f"ERROR: {why}", None
    patch: dict = {
        "skeptic_verdict": verdict,
        "skeptic_reason": reason + (f" [gate: {why}]" if why else ""),
        "skeptic_citation": citation,
    }
    if verdict == _fg.SKEPTIC_REFUTED and (f.get("status") or "open") == _fg.OPEN:
        patch["status"] = _fg.REFUTED  # not sent to a validator (skeptic.spawn_guard)
    row = knowledge.update_finding(base, f["id"], patch)
    if row is None:
        return f"ERROR: could not update finding '{fid}'.", None
    _mark(session_id)
    msg = f"Skeptic verdict on '{row['title']}': {verdict}."
    if why:
        msg += f" NOTE: {why}"
    if verdict == _fg.SKEPTIC_REFUTED:
        msg += " It is marked refuted and will NOT be sent to a validator."
    else:
        msg += " Send it to a validator."
    return msg, row


def run_retest(args: dict, *, pentest_id: str | None, session_id: str | None = None, base: str | None = None,
               exec_output: str = "") -> tuple[str, dict | None]:
    from .knowledge import knowledge

    a = args if isinstance(args, dict) else {}
    base, target = _ctx(pentest_id, base)
    if not base:
        return "ERROR: no pentest context for retest_verdict.", None
    fid = str(a.get("finding_id") or a.get("id") or "").strip()
    f = knowledge.get_finding(base, fid) if fid else None
    if f is None:
        return f"ERROR: no finding with id '{fid}'.", None
    notes = str(a.get("notes") or "").strip()
    evid = str(a.get("evidence_id") or "").strip()
    requested = str(a.get("verdict") or "").strip().lower()
    ev_text, ev_err = "", ""
    if _fg.is_http_evidence_id(evid):
        ev_text, ev_err = _fg.http_evidence(os.path.join(base, "evidence"), evid)
    elif evid:
        ev_text = knowledge.read_body(base, evid) or ""
    verdict, why = _fg.gate_retest(requested, evidence_text=ev_text, evidence_error=ev_err,
                                   exec_output=exec_output or "", targets=_fg.retest_targets(f, target))
    at = _now()
    entry = {"at": at, "verdict": verdict, "requested": requested or None, "notes": notes,
             "evidence_id": evid or None, "gate_reason": why or None, "session_id": session_id}
    row = knowledge.update_finding(base, f["id"], {
        "retest_verdict": verdict, "retest_notes": notes + (f" [gate: {why}]" if why else ""),
        "retest_at": at, "retest_entry": entry,
    })
    if row is None:
        return f"ERROR: could not update finding '{fid}'.", None
    _mark(session_id)
    msg = f"Retest of '{row['title']}' recorded as {verdict} (status unchanged: {row.get('status')})."
    if why:
        msg = f"⚠ {msg} {why}"
    return msg, row
