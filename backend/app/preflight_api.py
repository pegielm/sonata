"""REST surface for :mod:`app.preflight` (and the fix-apply action).

Three routes, all mounted before the greedy UI mount in main.py:
  * ``POST /api/preflight?probe=&verify=``        — check an arbitrary draft (body = a pentest draft dict).
  * ``GET  /api/pentests/{pid}/preflight?...``    — check a stored engagement.
  * ``POST /api/pentests/{pid}/preflight/apply``  — apply one check's suggested ``fix.patch`` and persist.

``probe`` (contacts each in-scope target once) and ``verify`` (real model/MCP/bridge/workspace round-trips)
are both opt-in and never implicit. The response is always ``{checks, summary}`` (apply also echoes the
updated ``pentest``).
"""

from __future__ import annotations

from fastapi import APIRouter, Body, HTTPException

from . import preflight
from .db import db
from .schemas import PreflightApplyBody
from .state import PENTESTS

router = APIRouter()


def _result(checks: list[dict]) -> dict:
    return {"checks": checks, "summary": preflight.summary(checks)}


@router.post("/api/preflight")
async def preflight_draft(body: dict = Body(default_factory=dict), probe: bool = False,
                          verify: bool = False) -> dict:
    """Preflight an arbitrary draft (the body is a pentest draft; every field optional)."""
    checks = await preflight.run(dict(body or {}), probe=probe, verify=verify)
    return _result(checks)


@router.get("/api/pentests/{pid}/preflight")
async def preflight_pentest(pid: str, probe: bool = False, verify: bool = False) -> dict:
    pentest = PENTESTS.get(pid)
    if pentest is None:
        raise HTTPException(status_code=404, detail="pentest not found")
    checks = await preflight.run(pentest, probe=probe, verify=verify)
    res = _result(checks)
    res["summary"]["authorization_prompt"] = preflight.authorization_prompt(pentest)
    res["summary"]["authorization_confirmed_at"] = pentest.get("authorization_confirmed_at")
    return res


@router.post("/api/pentests/{pid}/preflight/apply")
async def preflight_apply(pid: str, body: PreflightApplyBody) -> dict:
    """Apply the ``fix.patch`` of one check to the stored engagement (shallow-merge, persist), then re-run the
    static preflight so the UI/agent sees the effect."""
    pentest = PENTESTS.get(pid)
    if pentest is None:
        raise HTTPException(status_code=404, detail="pentest not found")
    checks = preflight.run_static(pentest)
    fix = preflight.find_fix(checks, body.check_id)
    if fix is None:
        raise HTTPException(status_code=404, detail=f"no applicable fix for check {body.check_id!r}")
    patch = fix.get("patch") or {}
    # status is never patchable through a fix.
    patch = {k: v for k, v in patch.items() if k != "status"}
    from . import relocate
    auth_before = preflight.auth_snapshot(pentest)
    relocate.apply_change(pentest, lambda: pentest.update(patch))
    preflight.invalidate_authorization(pentest, auth_before)
    db.put("pentests", pid, pentest)
    checks = preflight.run_static(pentest)
    return {"pentest": _public(pentest), **_result(checks)}


def _public(pentest: dict | None) -> dict | None:
    """target_env values are write-only (main.public_pentest)."""
    if not isinstance(pentest, dict):
        return pentest
    env = pentest.get("target_env")
    return {**pentest, "target_env": {k: "********" for k in env}} if isinstance(env, dict) and env else pentest
