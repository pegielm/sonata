"""Retest + coverage endpoints on their own APIRouter (one ``include_router`` line in main.py).

  POST /api/pentests/{pid}/retest     body {finding_ids?: [...]} (default: every finding with status 'validated')
       → launches ONE `retester` (a validator in retest mode) per finding, up to the per-pentest agent cap.
       ← {pentest_id, launched: [{id, name, role, finding_id}], skipped: [{finding_id, reason}]}
  GET  /api/pentests/{pid}/coverage   → coverage.compute(base) (file-index vs plans / findings / evidence)
"""

from __future__ import annotations

from fastapi import APIRouter, HTTPException

from . import coverage
from .knowledge import knowledge
from .schemas import RetestBody
from .state import PENTESTS, _outputs_dir

router = APIRouter()

RETEST_ROLE = "retester"


def _pentest(pid: str) -> dict:
    p = PENTESTS.get(pid)
    if p is None:
        raise HTTPException(status_code=404, detail="pentest not found")
    return p


def select_findings(findings: list[dict], finding_ids: list[str] | None) -> tuple[list[dict], list[dict]]:
    """(to_retest, skipped). No ids → every validated finding. Ids match the finding id (or its title)."""
    if not finding_ids:
        return [f for f in findings if (f.get("status") or "").lower() == "validated"], []
    by_key: dict[str, dict] = {}
    for f in findings:
        by_key.setdefault(str(f.get("id") or ""), f)
        by_key.setdefault(str(f.get("title") or "").strip().lower(), f)
    out, skipped, seen = [], [], set()
    for raw in finding_ids:
        key = str(raw or "").strip()
        f = by_key.get(key) or by_key.get(key.lower()) or by_key.get(f"finding-{key}")
        if f is None:
            skipped.append({"finding_id": key, "reason": "not found"})
        elif f["id"] not in seen:
            seen.add(f["id"])
            out.append(f)
    return out, skipped


def retest_context(f: dict) -> str:
    def cut(s: object, n: int) -> str:
        s = str(s or "").strip()
        return s if len(s) <= n else s[:n] + " …"

    return (
        f"RETEST this previously validated finding (id={f['id']}): \"{f.get('title')}\" [{f.get('severity')}] "
        f"at {f.get('location') or '?'}.\n"
        f"Recorded reproduction:\n{cut(f.get('reproduction'), 2000) or '(none recorded)'}\n"
        f"PoC file: {f.get('poc_path') or '(none)'} · original evidence: {f.get('evidence_id') or '(none)'}\n"
        f"Detail: {cut(f.get('detail'), 500)}\n"
        f"Re-run that reproduction against the CURRENT target, capture the real output as evidence, then call "
        f"retest_verdict('{f['id']}', verdict, notes, evidence_id). Do not change the finding's status."
    )


def _seat(pentest: dict) -> dict:
    agents = pentest.get("agents", []) or []
    return (next((a for a in agents if a.get("role") == RETEST_ROLE), None)
            or next((a for a in agents if a.get("role") == "validator"), None) or {})


@router.post("/api/pentests/{pid}/retest")
async def retest(pid: str, body: RetestBody | None = None) -> dict:
    from . import orchestration  # lazy: orchestration imports the adapters
    from .live_agents import count_for as live_count_for
    from . import state

    pentest = _pentest(pid)
    base = _outputs_dir(pentest)
    todo, skipped = select_findings(knowledge.list_findings(base), (body.finding_ids if body else None))
    seat = _seat(pentest)
    try:  # the per-pentest cap (budget.max_agents honours a per-pentest override when present)
        from . import budget as _budget

        cap = int(_budget.max_agents(pentest))
    except Exception:  # noqa: BLE001
        cap = state.MAX_AGENTS_PER_PENTEST
    from . import orchestrator as _orch
    orch_mode = _orch.enabled(pentest)
    launched: list[dict] = []
    for f in todo:
        if live_count_for(pid) >= cap:
            skipped.append({"finding_id": f["id"], "reason": f"agent limit ({cap}) reached"})
            continue
        # ORCHESTRATOR MODE: a retest launch becomes a PROPOSAL the orchestrator decides, like any other spawn.
        if orch_mode:
            prop = _orch.create_proposal(
                pid, role=RETEST_ROLE, brief=retest_context(f),
                target=str(f.get("location") or "") or None, requested_by="operator-retest",
                reason=f"operator requested retest of finding {f['id']}", refs=f["id"],
                model=seat.get("model"), runtime=(seat.get("runtime") or "claude"),
                provider_id=seat.get("provider_id"),
                extra={"name": f"retest: {str(f.get('title') or f['id'])[:34]}", "parent_id": None, "depth": 0,
                       "mcp_ids": seat.get("mcp_ids"), "reasoning_effort": seat.get("reasoning_effort")})
            orchestration.schedule_proposal_timeout(pentest, prop["id"])
            launched.append({"proposal_id": prop["id"], "queued": True, "role": RETEST_ROLE,
                             "finding_id": f["id"]})
            continue
        info = await orchestration.launch_agent(
            pentest, role_key=RETEST_ROLE, name=f"retest: {str(f.get('title') or f['id'])[:34]}",
            context=retest_context(f), refs=f["id"], model=seat.get("model"),
            runtime=(seat.get("runtime") or "claude"), provider_id=seat.get("provider_id"),
            mcp_ids=seat.get("mcp_ids"), reasoning_effort=seat.get("reasoning_effort"), parent_id=None, depth=0,
        )
        if isinstance(info, dict) and info.get("error"):
            skipped.append({"finding_id": f["id"], "reason": str(info["error"])})
            continue
        launched.append({**{k: info.get(k) for k in ("id", "name", "role")}, "finding_id": f["id"]})
    return {"pentest_id": pid, "launched": launched, "skipped": skipped}


@router.get("/api/pentests/{pid}/coverage")
async def get_coverage(pid: str) -> dict:
    from . import finding_gate
    from .state import AGENT_META

    pentest = _pentest(pid)
    base = _outputs_dir(pentest)
    out = coverage.compute(base)
    # Per-target coverage summary — black-box / multi-target engagements: one row per in-scope
    # application (untested | tested-no-findings | findings), so a surface silently skipped is visible.
    targets = finding_gate.engagement_targets(pentest)
    if (pentest.get("mode") == "bugbounty") or len(targets) > 1:
        live = [m for m in AGENT_META.values() if m.get("pentest_id") == pid]
        out["targets"] = coverage.per_target(base, targets, coverage.researcher_metas(base, pid, live))
    return out
