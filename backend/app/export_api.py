"""Export routes — the report / findings in portable formats, and the run timeline.

  GET /api/pentests/{pid}/export?format=sarif|json|csv|markdown|html
        [&status=validated,open…] [&min_severity=low|medium|high|critical] [&include_unvalidated=true|false]
        [&inline=true]      (serve for viewing in a tab — the "Print / Save as PDF" path — not as a download)
        [&mask_secrets=true|false]  (default true: raw loot values in finding / report text → [loot:<id> masked];
                                     false requires &confirm_unmasked=true)
  GET /api/pentests/{pid}/export/timeline?format=markdown|json
  GET /api/pentests/{pid}/report/check     report hygiene issues (export.report_issues)

Kept on its own `APIRouter` (one `include_router` line in main.py). Read-only. All rendering lives in
[export.py](export.py) as pure functions; this module only gathers the inputs and sets the headers.
"""

from __future__ import annotations

from fastapi import APIRouter, HTTPException
from fastapi.responses import Response

from . import export as X
from . import loot as loot_store
from . import transcripts
from .knowledge import knowledge
from .state import PENTESTS, _outputs_dir

router = APIRouter()

# The exported HTML carries attacker-influenced text and is served from the app's own origin, so on top of
# the renderer's escaping the response is locked down: nothing may load or run, whatever slipped through.
_HARDENING = {
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


def _pentest(pid: str) -> dict:
    pentest = PENTESTS.get(pid)
    if pentest is None:
        raise HTTPException(status_code=404, detail="pentest not found")
    return pentest


def _respond(body: str, content_type: str, name: str, inline: bool) -> Response:
    headers = dict(_HARDENING)
    headers["Content-Disposition"] = f'{"inline" if inline else "attachment"}; filename="{name}"'
    return Response(content=body.encode("utf-8"), media_type=content_type, headers=headers)


@router.get("/api/pentests/{pid}/export/timeline")
async def export_timeline(pid: str, format: str = "markdown", inline: bool = False) -> Response:
    pentest = _pentest(pid)
    fmt = (format or "").strip().lower()
    if fmt == "md":
        fmt = "markdown"
    if fmt not in X.TIMELINE_FORMATS:
        raise HTTPException(status_code=400, detail=f"unknown format '{format}' — use one of: "
                                                    + ", ".join(X.TIMELINE_FORMATS))
    await transcripts.flush()  # include whatever is still queued for the writer
    events = transcripts.read_for(transcripts.dir_for(pentest))
    body = X.timeline_to_json(pentest, events) if fmt == "json" else X.timeline_to_markdown(pentest, events)
    ext, ctype = X.TIMELINE_FORMATS[fmt]
    return _respond(body, ctype, X.filename(pentest, ext, suffix="timeline"), inline)


@router.get("/api/pentests/{pid}/report/check")
async def report_check(pid: str) -> dict:
    """Report hygiene: raw loot values in the report text, validated findings without evidence / with a missing
    PoC file, report sections citing no finding (and validated findings no section cites). Read-only.

    → {"ok": bool, "counts": {"loot_value": n, "missing_evidence": n, "unlinked_finding": n},
       "issues": [{kind, loot_id?, finding_id?, section?, detail}]}"""
    pentest = _pentest(pid)
    issues = X.report_issues(pentest)
    counts = {k: sum(1 for i in issues if i["kind"] == k)
              for k in ("loot_value", "missing_evidence", "unlinked_finding")}
    return {"ok": not issues, "counts": counts, "issues": issues}


@router.get("/api/pentests/{pid}/export")
async def export_pentest(pid: str, format: str = "markdown", status: str | None = None,
                         min_severity: str | None = None, include_unvalidated: bool = True,
                         inline: bool = False, mask_secrets: bool = True,
                         confirm_unmasked: bool = False) -> Response:
    pentest = _pentest(pid)
    if not mask_secrets and not confirm_unmasked:
        # an UNMASKED export (raw credentials / flags in the file) needs the operator's explicit confirmation,
        # not just a flipped query parameter
        raise HTTPException(status_code=400, detail="mask_secrets=false writes raw secrets into the export: add "
                                                    "confirm_unmasked=true to confirm")
    fmt = (format or "").strip().lower()
    if fmt == "md":
        fmt = "markdown"
    if fmt not in X.FORMATS:
        raise HTTPException(status_code=400, detail=f"unknown format '{format}' — use one of: " + ", ".join(X.FORMATS))
    base = _outputs_dir(pentest)
    try:
        findings = X.filter_findings(knowledge.list_findings(base), statuses=X.parse_statuses(status),
                                     min_severity=min_severity, include_unvalidated=include_unvalidated)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    reports = [r for r in knowledge.list_data(base) if r.get("kind") == "report"]
    ext, ctype = X.FORMATS[fmt]
    # raw values so `mask_secrets` can find them in the text; the loot appendix itself is always redacted
    loot = loot_store.list_loot(base, reveal=True)
    return _respond(X.render(fmt, pentest, findings, reports, loot=loot, mask_secrets=mask_secrets), ctype,
                    X.filename(pentest, ext), inline)
