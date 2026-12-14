"""Autonomy endpoints (app/autonomy.py) on their own APIRouter — one ``include_router`` line in main.py.

  GET /api/pentests/{pid}/autonomy             level, watchdog, counters, pending_human, state
  GET /api/pentests/{pid}/autonomy-log?limit=  the decision log (who decided each automatic approval/answer)
"""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query

from . import autonomy
from .schemas import AllowRuleBody
from .state import PENTESTS

router = APIRouter()


def _pentest(pid: str) -> dict:
    p = PENTESTS.get(pid)
    if p is None:
        raise HTTPException(status_code=404, detail="pentest not found")
    return p


@router.get("/api/pentests/{pid}/autonomy")
async def pentest_autonomy(pid: str) -> dict:
    p = _pentest(pid)
    if autonomy.unattended(p) or autonomy.watchdog_on(p):
        autonomy.ensure_started()  # the policy is live from here on even if no agent has launched since startup
    return autonomy.status(pid)


@router.get("/api/pentests/{pid}/autonomy-log")
async def pentest_autonomy_log(pid: str, limit: int = Query(200, ge=1, le=5000)) -> list[dict]:
    return autonomy.read_log(_pentest(pid), limit)  # oldest → newest, the last `limit` decisions


@router.post("/api/pentests/{pid}/autonomy/allow-rule")
async def pentest_allow_rule(pid: str, body: AllowRuleBody) -> dict:
    """Add (allow=true) or remove (allow=false) a command/scope rule id from the pentest's allow-list.
    A request escalated ONLY for allow-listed rules is then auto-approved (never one in NEVER_ALLOWLIST)."""
    from . import command_policy as cp
    from .db import db

    p = _pentest(pid)
    rid = (body.rule_id or "").strip()
    if not rid:
        return {"ok": False, "reason": "rule_id required"}
    if body.allow and rid in cp.NEVER_ALLOWLIST:
        return {"ok": False, "reason": f"rule {rid!r} can never be allow-listed (NEVER_ALLOWLIST)"}
    cur = [str(x) for x in (p.get("allowed_rule_ids") or []) if str(x)]
    if body.allow:
        if rid not in cur:
            cur.append(rid)
    else:
        cur = [x for x in cur if x != rid]
    p["allowed_rule_ids"] = cur
    try:
        db.put("pentests", pid, p)
    except Exception:
        pass
    return {"ok": True, "allowed_rule_ids": cur}
