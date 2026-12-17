"""ORCHESTRATOR MODE — the per-pentest queue, proposal ledger, decision log and engagement state note that
back the "orchestrator controls the engagement" feature (off by default; `pentest["orchestrator_mode"]`).

The orchestrator IS the overseer session with an extended prompt + tools (orchestration.make_overseer_controls
+ prompts). This module owns the *data*: a persisted work queue the orchestrator drains one batch at a time, a
ledger of spawn proposals it decides, a decision log for operator visibility/override, and a single structured
state note re-injected at the top of every orchestrator turn.

Design notes
------------
* Agents never BLOCK on the orchestrator. When they finish, when they want to spawn, when they are blocked, or
  when they record something urgent, an item is ENQUEUED here and the agent carries on (a spawn request returns
  immediately with ``queued: True``). The orchestrator drains the queue on its own cadence.
* The queue is persisted (db collection ``orchestrator``) so it survives a restart — exactly like autonomy's
  ``_DOCS``. Everything in this module is pure/sync; the launching and handover live in orchestration.py, and
  the timeout fallback is driven there too. This keeps the ordering / coalescing / proposal state machine
  table-testable.

Item kinds + priority (lower number drains first):
    operator_directive   0   announce-to-all text
    spawn_proposal       1   a pipeline next-stage spawn OR an agent's spawn request, awaiting a decision
    agent_question       1   a blocked / ask-forwarded agent question
    urgent_record        2   a finding recorded CRITICAL, or a new credential/secret in loot (pushed at once)
    agent_finished       3   a finish digest (reviewed after the fact)
"""

from __future__ import annotations

import asyncio
import logging
import time
import uuid

log = logging.getLogger("pentest")

COLLECTION = "orchestrator"

# Item kinds and their drain priority (operator_directive first, agent_finished last).
PRIORITY: dict[str, int] = {
    "operator_directive": 0,
    "spawn_proposal": 1,
    "agent_question": 1,
    "urgent_record": 2,
    "agent_finished": 3,
}
ITEM_KINDS = frozenset(PRIORITY)

# A drained turn is bounded by item count AND a rough character budget so one turn can't be flooded.
DEFAULT_BATCH_ITEMS = 12
DEFAULT_BATCH_CHARS = 16000
STATE_NOTE_CAP = 6000
DECISIONS_CAP = 200
DEFAULT_DECISION_TIMEOUT_S = 180.0

DECISIONS = ("approve", "modify", "reject", "handover", "auto_proceed")

_DOCS: dict[str, dict] = {}


def purge_pentest(pid: str | None) -> None:
    """Forget a pentest's orchestrator state: its persisted queue/decisions doc, the in-memory cache, and the
    busy latch. Called by main.purge_pentest_state on reset / delete. Best-effort."""
    if not pid:
        return
    try:
        from .db import db
        db.delete(COLLECTION, pid)
    except Exception:  # noqa: BLE001
        log.exception("orchestrator doc purge failed (pentest=%s)", pid)
    _DOCS.pop(pid, None)
    _BUSY.pop(pid, None)


# ==========================================================================================================
# Settings.
# ==========================================================================================================
def enabled(pentest: dict | None) -> bool:
    return bool((pentest or {}).get("orchestrator_mode"))


def decision_timeout_s(pentest: dict | None) -> float:
    """Seconds a proposal waits before auto-proceeding; 0 = never proceed without a decision."""
    v = (pentest or {}).get("orchestrator_decision_timeout_s")
    if v is None:
        return DEFAULT_DECISION_TIMEOUT_S
    try:
        f = float(v)
    except (TypeError, ValueError):
        return DEFAULT_DECISION_TIMEOUT_S
    return f if f >= 0 else DEFAULT_DECISION_TIMEOUT_S


def gates_helpers(pentest: dict | None) -> bool:
    return bool((pentest or {}).get("orchestrator_gates_helpers"))


# Runtimes on which the orchestrator's decision/control tools (decide_proposal, skip/hold/release_stage,
# update_engagement_state, …) are wired. On any other runtime the overseer can chat + run the basic controls,
# but it CANNOT decide proposals — which would stall the engagement silently — so orchestrator mode requires
# one of these for its seat (validated at preflight + flagged at launch; never a silent degradation).
ORCHESTRATOR_RUNTIMES = ("claude", "openai")


def runtime_supports_controls(runtime: str | None) -> bool:
    return (runtime or "claude") in ORCHESTRATOR_RUNTIMES


def overseer_seat(pentest: dict | None) -> dict:
    """{runtime, model, provider_id} the orchestrator (overseer) runs on: an explicit 'overseer' / 'orchestrator'
    roster seat; else the ROSTER's own runtime/model (the first seat on a runtime that wires the decision tools)
    — not the CLI's default model, which `engage --orchestrator --model X` silently used before. The pentest's
    `orchestrator_model` (engage --orchestrator-model) overrides the model."""
    p = pentest or {}
    seats = [a for a in (p.get("agents") or []) if isinstance(a, dict)]
    seat = next((a for a in seats if (a.get("role") or "").strip().lower() in ("overseer", "orchestrator")
                 and (a.get("runtime") or "").strip()), None)
    if seat is None:
        seat = next((a for a in seats if runtime_supports_controls((a.get("runtime") or "").strip().lower() or None)
                     and (a.get("model") or a.get("runtime"))), None)
    out = {"runtime": ((seat or {}).get("runtime") or "claude").strip().lower(),
           "model": (seat or {}).get("model") or None, "provider_id": (seat or {}).get("provider_id") or None}
    if not runtime_supports_controls(out["runtime"]):
        out = {"runtime": "claude", "model": None, "provider_id": None}
    if (p.get("orchestrator_model") or "").strip():
        out["model"] = p["orchestrator_model"].strip()
    return out


# ==========================================================================================================
# Persistence (mirrors autonomy._doc / _save).
# ==========================================================================================================
def _doc(pid: str) -> dict:
    d = _DOCS.get(pid)
    if d is None:
        try:
            from .db import db
            d = db.get(COLLECTION, pid) or {}
        except Exception:
            d = {}
        d.setdefault("id", pid)
        d.setdefault("queue", [])
        d.setdefault("proposals", {})
        d.setdefault("decisions", [])
        d.setdefault("state_note", "")
        d.setdefault("held_stages", {})     # stage -> {until_agent, reason, at} (proposals wait, no timeout)
        d.setdefault("skipped_stages", {})  # stage -> {reason, at} (satisfied-by-decision; downstream still runs)
        _DOCS[pid] = d
    return d


def _save(pid: str) -> None:
    try:
        from .db import db
        db.put(COLLECTION, pid, _doc(pid))
    except Exception:
        log.exception("orchestrator state persist failed (pentest=%s)", pid)


def reset() -> None:
    """TEST helper: forget all in-memory orchestrator state."""
    _DOCS.clear()


def _publish(ev: dict) -> None:
    """Fire-and-forget bus publish usable from sync code (like orchestration.set_spawn_paused). No-op when
    there is no running loop (sync test context) — the state is already persisted either way."""
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return
    try:
        from .state import bus
        loop.create_task(bus.publish(ev))
    except Exception:
        log.exception("orchestrator bus publish failed")


# ==========================================================================================================
# Queue — pure ordering / coalescing + persisted enqueue / drain.
# ==========================================================================================================
def priority_of(item: dict) -> int:
    return PRIORITY.get(item.get("kind") or "", 9)


def _dedup_key(item: dict):
    """Coalescing key: at most one finish digest and one question per agent (the latest wins). Proposals and
    urgent records stay distinct (different proposals / different secrets), keyed by their own id."""
    kind = item.get("kind")
    if kind in ("agent_finished", "agent_question"):
        return (kind, item.get("agent_id"))
    return ("id", item.get("id"))


def coalesce(items: list[dict]) -> list[dict]:
    """Collapse duplicate items for the same agent, keeping the LATEST (highest created_at). Order among the
    survivors is otherwise preserved (insertion order)."""
    latest: dict = {}
    for it in items:
        k = _dedup_key(it)
        cur = latest.get(k)
        if cur is None or float(it.get("created_at") or 0) >= float(cur.get("created_at") or 0):
            latest[k] = it
    keep_ids = {id(v) for v in latest.values()}
    return [it for it in items if id(it) in keep_ids]


def order_queue(items: list[dict]) -> list[dict]:
    """Stable order by (priority, created_at) — highest priority (lowest number) and oldest first."""
    return sorted(items, key=lambda it: (priority_of(it), float(it.get("created_at") or 0)))


def plan_batch(items: list[dict], *, max_items: int = DEFAULT_BATCH_ITEMS,
               size_cap: int = DEFAULT_BATCH_CHARS) -> tuple[list[dict], list[dict]]:
    """Split the queue into (batch, remaining): coalesce, order by priority, then take items until `max_items`
    or the cumulative size exceeds `size_cap`. At least one item is always taken so nothing gets stuck."""
    ordered = order_queue(coalesce(items))
    batch: list[dict] = []
    used = 0
    for it in ordered:
        sz = len(_item_text(it))
        if batch and (len(batch) >= max_items or used + sz > size_cap):
            break
        batch.append(it)
        used += sz
    taken = {id(it) for it in batch}
    remaining = [it for it in ordered if id(it) not in taken]
    return batch, remaining


def _item_text(item: dict) -> str:
    p = item.get("payload") or {}
    return str(p.get("digest") or p.get("brief") or p.get("question") or p.get("text") or p.get("summary") or "")


def enqueue(pid: str, kind: str, payload: dict, *, agent_id: str | None = None) -> dict:
    """Append one work item (coalescing duplicates), persist, and publish a queue event. Returns the item."""
    if kind not in ITEM_KINDS:
        raise ValueError(f"unknown orchestrator item kind {kind!r}")
    item = {"id": uuid.uuid4().hex[:12], "kind": kind, "agent_id": agent_id,
            "created_at": time.time(), "payload": payload or {}}
    d = _doc(pid)
    d["queue"] = coalesce(list(d["queue"]) + [item])
    _save(pid)
    _publish({"kind": "orchestrator_queue", "pentest_id": pid, "item_kind": kind,
              "agent_id": agent_id, "queue_len": len(d["queue"])})
    return item


def queue_len(pid: str) -> int:
    return len(_doc(pid)["queue"])


def take_batch(pid: str, *, max_items: int = DEFAULT_BATCH_ITEMS,
               size_cap: int = DEFAULT_BATCH_CHARS) -> list[dict]:
    """Remove and return the next batch for ONE orchestrator turn (the rest stays queued + persisted)."""
    d = _doc(pid)
    batch, remaining = plan_batch(d["queue"], max_items=max_items, size_cap=size_cap)
    d["queue"] = remaining
    _save(pid)
    return batch


# ==========================================================================================================
# Proposals — every spawn in orchestrator mode is a proposal the orchestrator decides.
# ==========================================================================================================
def create_proposal(pid: str, *, role: str, brief: str = "", target: str | None = None,
                     requested_by: str = "", reason: str = "", model: str | None = None,
                     runtime: str | None = None, provider_id: str | None = None,
                     refs: str | None = None, extra: dict | None = None, proposer: str | None = None) -> dict:
    """Record a pending spawn proposal and enqueue a spawn_proposal work item that references it. The caller
    (orchestration) keeps the launch spec in `extra` so it can relaunch on approval without a live closure.
    `requested_by` is attribution (whose work it continues); `proposer` is the agent session that ASKED for the
    spawn — the only one told how it was decided (platform-made proposals — validation coverage, the watchdog,
    an operator retest — have none, so no agent gets a notice about a spawn it never requested)."""
    prop = {
        "id": uuid.uuid4().hex[:12], "role": role, "brief": brief, "target": target,
        "requested_by": requested_by, "proposer": proposer or "", "reason": reason, "created_at": time.time(),
        "status": "pending",
        "decided_by": None, "decided_at": None, "decision": None, "decision_reason": "",
        "spec": {"role": role, "context": brief, "target": target, "refs": refs, "model": model,
                 "runtime": runtime, "provider_id": provider_id, **(extra or {})},
    }
    d = _doc(pid)
    d["proposals"][prop["id"]] = prop
    _save(pid)
    enqueue(pid, "spawn_proposal", {"proposal_id": prop["id"], "role": role, "brief": brief,
                                    "target": target, "requested_by": requested_by, "reason": reason},
            agent_id=requested_by or None)
    _publish({"kind": "orchestrator_proposal", "pentest_id": pid, "proposal": _public_proposal(prop)})
    return prop


def get_proposal(pid: str, proposal_id: str) -> dict | None:
    return _doc(pid)["proposals"].get(proposal_id)


def pending_proposals(pid: str) -> list[dict]:
    return [p for p in _doc(pid)["proposals"].values() if p.get("status") == "pending"]


def _public_proposal(prop: dict) -> dict:
    """Operator/UI view of a proposal (the launch spec is kept server-side only)."""
    return {k: prop.get(k) for k in ("id", "role", "brief", "target", "requested_by", "reason",
                                     "created_at", "status", "decided_by", "decided_at", "decision",
                                     "decision_reason")}


def decide_proposal(pid: str, proposal_id: str, decision: str, *, by: str = "orchestrator",
                    reason: str = "", role: str | None = None, brief: str | None = None,
                    target: str | None = None, model: str | None = None,
                    handover_to: str | None = None) -> dict | None:
    """Apply a decision to a pending proposal and log it. Returns a RESOLUTION dict for the caller to act on:
        {"action": "launch", "spec": {...}}         approve / modify / auto_proceed → launch with this spec
        {"action": "handover", "session_id": sid, "brief": ...}  deliver the brief to a live session instead
        {"action": "reject", "reason": ...}          nothing is launched
    or None if the proposal is unknown / already decided. `reject` requires a reason."""
    if decision not in DECISIONS:
        raise ValueError(f"unknown decision {decision!r}")
    prop = get_proposal(pid, proposal_id)
    if prop is None or prop.get("status") != "pending":
        return None
    if decision == "reject" and not (reason or "").strip():
        return {"action": "error", "reason": "a reject decision requires a reason"}
    spec = dict(prop.get("spec") or {})
    if decision == "modify":
        if role:
            spec["role"] = role
        if brief is not None:
            spec["context"] = brief
        if target is not None:
            spec["target"] = target
        if model is not None:
            spec["model"] = model
    status = {"approve": "approved", "modify": "modified", "reject": "rejected",
              "handover": "handed_over", "auto_proceed": "auto_proceeded"}[decision]
    prop.update(status=status, decision=decision, decided_by=by, decided_at=time.time(),
                decision_reason=reason or "")
    _record_decision(pid, {"proposal_id": proposal_id, "role": spec.get("role"), "decision": decision,
                           "reason": reason or "", "decided_by": by, "created_at": prop.get("created_at"),
                           "decided_at": prop["decided_at"], "requested_by": prop.get("requested_by"),
                           # carry the full proposal so the decision-log detail panel survives a reload
                           "brief": spec.get("context") or prop.get("brief") or "",
                           "target": spec.get("target") if spec.get("target") is not None else prop.get("target"),
                           "status": prop.get("status")})
    _save(pid)
    _publish({"kind": "orchestrator_decision", "pentest_id": pid, "proposal": _public_proposal(prop)})
    if decision == "reject":
        return {"action": "reject", "reason": reason, "proposal": prop}
    if decision == "handover":
        return {"action": "handover", "session_id": handover_to, "brief": spec.get("context") or "",
                "proposal": prop}
    return {"action": "launch", "spec": spec, "proposal": prop}


def _record_decision(pid: str, entry: dict) -> None:
    d = _doc(pid)
    d["decisions"] = (list(d["decisions"]) + [entry])[-DECISIONS_CAP:]


def decisions(pid: str, limit: int = 50) -> list[dict]:
    return list(_doc(pid)["decisions"])[-max(1, int(limit)):]


# ==========================================================================================================
# Pipeline control — skip / hold / release a stage.
# ==========================================================================================================
def skip_stage(pid: str, stage: str, reason: str = "") -> dict:
    """Record a stage (role) as satisfied-by-decision so no agent is spawned for it, but downstream stages
    still run (they are agent-driven). A later proposal for this stage is auto-rejected at the spawn point."""
    d = _doc(pid)
    d["skipped_stages"][stage] = {"reason": reason or "skipped by orchestrator", "at": time.time()}
    _save(pid)
    _record_decision(pid, {"proposal_id": None, "role": stage, "decision": "skip",
                           "reason": reason or "", "decided_by": "orchestrator", "decided_at": time.time(),
                           "brief": "", "target": None, "status": "skipped"})
    _publish({"kind": "orchestrator_stage", "pentest_id": pid, "stage": stage, "action": "skip"})
    return d["skipped_stages"][stage]


def is_stage_skipped(pid: str, stage: str | None) -> bool:
    return bool(stage) and stage in _doc(pid)["skipped_stages"]


def hold_stage(pid: str, stage: str, *, until_agent: str | None = None, reason: str = "") -> dict:
    """Hold a stage until release_stage (or until a named agent finishes). Its proposals wait without the
    timeout proceeding."""
    d = _doc(pid)
    d["held_stages"][stage] = {"until_agent": until_agent, "reason": reason or "held by orchestrator",
                               "at": time.time()}
    _save(pid)
    _publish({"kind": "orchestrator_stage", "pentest_id": pid, "stage": stage, "action": "hold",
              "until_agent": until_agent})
    return d["held_stages"][stage]


def release_stage(pid: str, stage: str) -> bool:
    d = _doc(pid)
    existed = d["held_stages"].pop(stage, None) is not None
    if existed:
        _save(pid)
        _publish({"kind": "orchestrator_stage", "pentest_id": pid, "stage": stage, "action": "release"})
    return existed


def is_stage_held(pid: str, stage: str | None) -> bool:
    return bool(stage) and stage in _doc(pid)["held_stages"]


def release_holds_for_agent(pid: str, session_id: str) -> list[str]:
    """When an agent finishes, release any stage held `until_agent=<that session>`. Returns released stages."""
    d = _doc(pid)
    released = [st for st, h in list(d["held_stages"].items()) if h.get("until_agent") == session_id]
    for st in released:
        release_stage(pid, st)
    return released


def held_stages(pid: str) -> dict:
    return dict(_doc(pid)["held_stages"])


def skipped_stages(pid: str) -> dict:
    return dict(_doc(pid)["skipped_stages"])


# ==========================================================================================================
# Engagement state note — re-injected at the top of every orchestrator turn, survives compaction.
# ==========================================================================================================
def get_state_note(pid: str) -> str:
    return str(_doc(pid).get("state_note") or "")


def set_state_note(pid: str, text: str) -> str:
    """Replace the single structured engagement-state note (size-capped). Returns the stored text."""
    s = str(text or "")
    if len(s) > STATE_NOTE_CAP:
        s = s[:STATE_NOTE_CAP] + "\n…[state note truncated]"
    d = _doc(pid)
    d["state_note"] = s
    _save(pid)
    _publish({"kind": "orchestrator_state_note", "pentest_id": pid, "chars": len(s)})
    return s


# ==========================================================================================================
# Drain-to-turn: busy tracking + rendering one orchestrator message from a batch.
# ==========================================================================================================
_BUSY: dict[str, bool] = {}  # pid -> an orchestrator turn is in flight (items accumulate while True)


def set_busy(pid: str, on: bool) -> None:
    _BUSY[pid] = bool(on)


def is_busy(pid: str) -> bool:
    return bool(_BUSY.get(pid))


def render_turn(pid: str, batch: list[dict]) -> str:
    """Render ONE orchestrator message: the engagement STATE NOTE first (hard prepend, every turn), then the
    pending proposals WITH ids, then the drained batch items."""
    parts: list[str] = ["[ORCHESTRATOR TURN] Work from the queue below; decide every proposal."]
    note = get_state_note(pid)
    parts.append("\n=== ENGAGEMENT STATE NOTE ===\n" + (note or "(empty — set it with update_engagement_state)"))
    pend = pending_proposals(pid)
    if pend:
        parts.append("\n=== PENDING SPAWN PROPOSALS (decide each with decide_proposal) ===")
        for p in pend:
            parts.append(f"- proposal {p['id']}: role={p.get('role')} requested_by={p.get('requested_by') or '?'} "
                         f"target={p.get('target') or 'n/a'} — {(p.get('brief') or '')[:200]} "
                         f"(reason: {p.get('reason') or 'n/a'})")
    parts.append("\n=== QUEUE BATCH ===")
    for it in batch:
        parts.append(f"- [{it['kind']}] " + _item_text(it)[:1200])
    hs = held_stages(pid)
    if hs:
        parts.append("\nHELD stages (proposals waiting, no timeout): " + ", ".join(hs))
    return "\n".join(parts)


# ==========================================================================================================
# Snapshot for the API (GET /api/pentests/{pid}/orchestrator).
# ==========================================================================================================
def status(pid: str, pentest: dict | None, *, live: bool, paused: bool, stopped: bool,
           over_budget: bool) -> str:
    """Operator-facing orchestrator status: absent | stopped | paused | over_budget | busy | idle."""
    if not live:
        return "absent" if not stopped else "stopped"
    if stopped:
        return "stopped"
    if paused:
        return "paused"
    if over_budget:
        return "over_budget"
    return "busy" if is_busy(pid) else "idle"


def snapshot(pid: str, pentest: dict | None = None, *, extra: dict | None = None) -> dict:
    d = _doc(pid)
    out = {
        "enabled": enabled(pentest),
        "decision_timeout_s": decision_timeout_s(pentest),
        "gates_helpers": gates_helpers(pentest),
        "queue": [{"id": it["id"], "kind": it["kind"], "agent_id": it.get("agent_id"),
                   "created_at": it.get("created_at"),
                   "summary": _item_text(it)[:200]} for it in order_queue(d["queue"])],
        "proposals": [_public_proposal(p) for p in pending_proposals(pid)],
        "decisions": decisions(pid, 50),
        "state_note": get_state_note(pid),
        "held_stages": held_stages(pid),
        "skipped_stages": skipped_stages(pid),
    }
    out.update(extra or {})
    return out
