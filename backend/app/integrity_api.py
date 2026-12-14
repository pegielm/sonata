"""GET /api/pentests/{pid}/integrity — the mechanical integrity check over a pentest's findings.

Kept on its own `APIRouter` (one `include_router` line in main.py) so the route lives next to the checks it
exposes instead of growing main.py. Read-only: it reports, it never repairs.
"""

from __future__ import annotations

from fastapi import APIRouter, HTTPException

from . import audit
from .state import PENTESTS, _outputs_dir

router = APIRouter()


@router.get("/api/pentests/{pid}/integrity")
async def pentest_integrity(pid: str, full: bool = False) -> list[dict]:
    """Rows shaped exactly like `sonata audit`: [{level: error|warn|info, code, item, detail}], most severe
    first; [] = clean. Default = the per-finding integrity checks (see `audit.integrity`); `?full=true`
    returns the whole contradiction audit (integrity + duplicates-by-title, orphans, silent surfaces)."""
    pentest = PENTESTS.get(pid)
    if pentest is None:
        raise HTTPException(status_code=404, detail="pentest not found")
    base = _outputs_dir(pentest)
    return audit.audit(base) if full else audit.integrity(base)
