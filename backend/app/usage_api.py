"""Per-pentest usage / budget endpoint (``budget``) on its own APIRouter — one ``include_router`` line in main.py.

  GET /api/pentests/{pid}/usage   token totals, cost ESTIMATE, budget state, concurrency, per-agent rows
"""

from __future__ import annotations

from fastapi import APIRouter, HTTPException

from . import budget
from .state import PENTESTS

router = APIRouter()


@router.get("/api/pentests/{pid}/usage")
async def pentest_usage(pid: str) -> dict:
    if pid not in PENTESTS:
        raise HTTPException(status_code=404, detail="pentest not found")
    budget.ensure_started()  # accounting is live from here on even if no agent has launched since startup
    return budget.usage_snapshot(pid)
