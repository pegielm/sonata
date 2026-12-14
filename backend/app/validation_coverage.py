"""VALIDATION COVERAGE: a pipeline-level guarantee that every reported finding reaches a validator, and that
the ONE reporter runs after validation has settled.

Why it exists: handing findings to validators was left entirely to the researcher's own `spawn_agent` calls.
In real runs a researcher reported 2-3 findings, spawned a validator for one of them (or was refused by the
active-agent cap and told "do NOT retry"), then went idle. Nothing ever validated the rest, and the first
validator to finish spawned the reporter for "a batch of one finding" while other findings were still open.

What it does (pentest / bug-bounty modes, only when the pipeline advances on its own, i.e. `auto_proceed` is
on or orchestrator mode is on; a supervised run keeps the operator in charge of phase transitions):

  * SWEEP: when an agent goes idle/done, after a short debounce, every finding that is still `open` (not a
    duplicate), has had NO validation attempt, is not covered by a live validator or a pending orchestrator
    proposal, and whose author is no longer working, is batched PER SURFACE (author + endpoint/root cause) and
    handed to a validator. The SAME limits as an agent spawn apply: budget exhausted / runaway ceiling / wrap-up
    band (critical/high only) / active-agent cap (`admission_error`) / `max_validators_per_parent` (running
    validators per author) / spawn depth / skeptic refutations. In orchestrator mode the batch becomes a spawn
    PROPOSAL instead. Each finding is swept at most once (it counts as a validation attempt toward
    `max_validations_per_finding`), so nothing is validated twice by this path.
  * REPORTER ONCE: the first reporter spawn of a pentest is DEFERRED while validation is still unsettled
    (validators working, or findings the sweep can still hand out). The hand-off contexts are accumulated and
    the reporter launches once, when the sweep finds validation settled (or after `reporter_defer_max_s`, so a
    stuck validator cannot hold the report back forever). Later validations still reach the live reporter via
    the existing debounced feed in orchestration.py.
  * `settle(final=True)` is what `sonata engage` calls before declaring the run quiescent: it sweeps without
    waiting for authors (nothing is running), releases the deferred reporter, and, when no reporter was ever
    requested but findings exist and the roster has a reporter seat, launches one, so a headless run never
    ends "completed" with findings that could still have been validated or reported.
"""

from __future__ import annotations

import asyncio
import logging
import re
import time
from typing import Any, Awaitable, Callable

log = logging.getLogger("validation_coverage")

SWEEP_DELAY_S = 3.0             # debounce after an idle/done transition before sweeping
REPORTER_DEFER_MAX_S = 900.0    # a deferred reporter launches anyway after this long (pentest: reporter_defer_max_s)
BATCH_MAX = 4                   # findings per sweep validator (one surface)
_WORKING = frozenset({"running", "waiting_user", "starting", "queued"})
_TRANSIENT_PREFIX = "Active-agent limit"

Launch = Callable[..., Awaitable[dict | None]]

_LOCKS: dict[str, asyncio.Lock] = {}
_LOCK_LOOPS: dict[str, Any] = {}
_TIMERS: dict[str, asyncio.Task] = {}
_DEFERRED: dict[str, dict] = {}       # pid -> {"spec": {...}, "ctx": [...], "feeders": [...], "since": t, "timer": task}
_LAUNCHERS: dict[str, Launch] = {}    # pid -> launch function override (headless test runtime)
_PARENTS: dict[str, str] = {}         # sid of a validator this module started -> its author (parent)
_consumer: asyncio.Task | None = None


# ---------------------------------------------------------------------------------------------------------
# small helpers
# ---------------------------------------------------------------------------------------------------------
def _orchn():
    from . import orchestration
    return orchestration


def _pentest_live(pentest: dict) -> dict:
    from .state import PENTESTS
    return PENTESTS.get(pentest.get("id") or "", pentest)


def applies(pentest: dict | None) -> bool:
    """Is the guarantee active for this pentest? Pentest / bug-bounty, and the pipeline advances on its own."""
    if not pentest:
        return False
    from . import orchestrator as _orch
    if (pentest.get("mode") or "pentest") not in ("pentest", "bugbounty"):
        return False
    return bool(pentest.get("auto_proceed")) or _orch.enabled(pentest)


def register_launcher(pid: str, launch: Launch | None) -> None:
    """Use `launch` (same signature as orchestration.launch_agent) for agents this module starts for `pid`.
    `sonata engage` registers its launcher so a test runtime is honoured; None removes the override."""
    if launch is None:
        _LAUNCHERS.pop(pid, None)
    else:
        _LAUNCHERS[pid] = launch


def _launcher(pid: str) -> Launch:
    return _LAUNCHERS.get(pid) or _orchn().launch_agent


def _lock(pid: str) -> asyncio.Lock:
    loop = asyncio.get_running_loop()
    if pid not in _LOCKS or _LOCK_LOOPS.get(pid) is not loop:
        _LOCKS[pid] = asyncio.Lock()
        _LOCK_LOOPS[pid] = loop
    return _LOCKS[pid]


def _sess(sid: str | None) -> dict:
    from . import budget as _budget
    return _budget.REG.sessions.get(sid or "") or {}


def _meta(sid: str | None) -> dict:
    from .state import AGENT_META
    return AGENT_META.get(sid or "") or {}


def _is_working(sid: str | None) -> bool:
    """Is this session (still) doing work: running / waiting on a human / starting / queued?"""
    if not sid:
        return False
    from .live_agents import get as live_get, is_stopped
    st = _sess(sid).get("status")
    if st in ("queued", "starting"):
        return True
    if st is not None and st not in _WORKING:
        return False
    # running / waiting, or not reported yet (a session that was just launched): working while it is live
    return live_get(sid) is not None and not is_stopped(sid)


def _role(sid: str) -> str:
    from .live_agents import get as live_get
    return str(_sess(sid).get("role") or _meta(sid).get("role") or getattr(live_get(sid), "role", "") or "")


def _pid_sessions(pid: str) -> list[str]:
    from . import budget as _budget
    from .live_agents import _REGISTRY
    from .state import AGENT_META
    sids = {s["sid"] for s in list(_budget.REG.sessions.values()) if s.get("pid") == pid}
    sids |= {sid for sid, m in list(AGENT_META.items()) if m.get("pentest_id") == pid}
    sids |= {a.session_id for a in list(_REGISTRY.values()) if getattr(a, "pentest_id", None) == pid}
    return sorted(sids)


def _parent(sid: str) -> str | None:
    return _sess(sid).get("parent") or _meta(sid).get("parent_id") or _PARENTS.get(sid)


def _working_validators(pid: str, *, parent: str | None = None, exclude: str | None = None) -> list[str]:
    out = []
    for sid in _pid_sessions(pid):
        if sid == exclude or _role(sid) != "validator" or not _is_working(sid):
            continue
        if parent is not None and _parent(sid) != parent:
            continue
        out.append(sid)
    return out


def _covered_ids(pid: str) -> set[str]:
    """Finding ids a LIVE validator was scoped to, or a pending orchestrator validator proposal carries."""
    from . import orchestrator as _orch
    from .live_agents import get as live_get, is_stopped
    from .state import AGENT_META
    out: set[str] = set()
    for sid, m in list(AGENT_META.items()):
        if m.get("pentest_id") == pid and m.get("role") == "validator" and live_get(sid) is not None \
                and not is_stopped(sid):
            out |= set(m.get("handover_refs") or [])
    try:
        for prop in _orch.pending_proposals(pid):
            if prop.get("role") == "validator":
                out |= set((prop.get("spec") or {}).get("batch_finding_ids") or [])
    except Exception:  # noqa: BLE001
        pass
    return out


def _surface(f: dict) -> str:
    """The attack surface a finding belongs to: its root-cause key's first segment, else its location's file."""
    rck = str(f.get("root_cause_key") or "").strip().lower()
    if rck:
        return rck.split(":", 1)[0] or rck
    loc = str(f.get("location") or "").strip().lower()
    loc = re.split(r"[\s(]", loc, 1)[0] if loc else ""
    return re.sub(r":\d.*$", "", loc) or "general"


def candidates(pentest: dict) -> list[dict]:
    """Findings that still need a validator: status open, not a duplicate, no validation attempt yet, and not
    covered by a live validator / pending proposal."""
    from .knowledge import knowledge
    from .state import _outputs_dir
    orch = _orchn()
    pid = pentest.get("id") or ""
    try:
        rows = knowledge.list_findings(_outputs_dir(pentest))
    except Exception:  # noqa: BLE001
        return []
    covered = _covered_ids(pid)
    out = []
    for f in rows:
        fid = f.get("id")
        if not fid or f.get("duplicate_of"):
            continue
        if (f.get("status") or "open").strip().lower() != "open":
            continue
        if orch._validation_count(pid, fid) > 0 or fid in covered:
            continue
        out.append(f)
    return out


def _seat(pentest: dict, role: str) -> dict:
    return next((a for a in (pentest.get("agents") or [])
                 if a.get("role") == role and (a.get("runtime") or "").strip()), {})


def _launch_kw(pentest: dict, role: str, parent: str | None) -> dict:
    """model / runtime / provider for a module-started agent: the roster seat for `role`, else its parent's."""
    seat = _seat(pentest, role)
    if seat:
        return {"model": seat.get("model") or None, "runtime": seat["runtime"].strip(),
                "provider_id": seat.get("provider_id"), "mcp_ids": seat.get("mcp_ids"),
                "reasoning_effort": seat.get("reasoning_effort") or None}
    m, s = _meta(parent), _sess(parent)
    rt = m.get("runtime") or s.get("runtime")
    if not rt:  # no parent known: the first roster seat's runtime (headless rosters are uniform)
        first = next((a for a in (pentest.get("agents") or []) if (a.get("runtime") or "").strip()), {})
        return {"model": first.get("model") or None, "runtime": (first.get("runtime") or "claude").strip(),
                "provider_id": first.get("provider_id"), "mcp_ids": None, "reasoning_effort": None}
    return {"model": m.get("model") or s.get("model"), "runtime": rt, "provider_id": m.get("provider_id"),
            "mcp_ids": None, "reasoning_effort": None}


# ---------------------------------------------------------------------------------------------------------
# planning (pure) + sweep (acts)
# ---------------------------------------------------------------------------------------------------------
def plan(pentest: dict, *, final: bool = False, exclude: str | None = None) -> list[dict]:
    """Batches of uncovered findings with a verdict each: 'go' (can be handed to a validator now), 'wait'
    (transiently blocked: its author is still working, the active-agent cap, the per-author validator cap, a
    live skeptic) or 'blocked' (will not be validated by this path: budget exhausted, runaway ceiling, wrap-up
    band for a non-critical/high batch, spawning paused, depth limit). No side effects."""
    from . import budget as _budget
    from . import skeptic as _skeptic
    orch = _orchn()
    p = _pentest_live(pentest)
    pid = p.get("id") or ""
    groups: dict[tuple[str, str], list[dict]] = {}
    out: list[dict] = []
    skeptic_live = _skeptic.enabled(p) and any(
        _role(s) == "skeptic" and _is_working(s) for s in _pid_sessions(pid))
    for f in candidates(p):
        src = str(f.get("source_session_id") or "")
        if not final and src and src != exclude and _is_working(src):
            out.append({"fids": [f["id"]], "findings": [f], "source": src, "verdict": "wait",
                        "why": "its author is still working"})
            continue
        if skeptic_live and not f.get("skeptic_verdict"):
            out.append({"fids": [f["id"]], "findings": [f], "source": src, "verdict": "wait",
                        "why": "a skeptic is still reviewing"})
            continue
        groups.setdefault((src, _surface(f)), []).append(f)
    hard = _budget.spawn_block_reason(p)
    if not hard and _budget.launched_count(pid) >= _budget.total_launch_cap(p):
        hard = "runaway ceiling reached"
    if not hard and p.get("spawn_paused"):
        hard = "spawning is paused"
    wrapup = _budget.in_wrapup_band(p)
    cap_pp = orch._md_int(p, "max_validators_per_parent", 2)
    planned_pp: dict[str, int] = {}
    admit = None if hard else _budget.admission_error(p, "validator")
    for (src, surface), fs in groups.items():
        for i in range(0, len(fs), BATCH_MAX):
            chunk = fs[i:i + BATCH_MAX]
            b = {"fids": [f["id"] for f in chunk], "findings": chunk, "source": src, "surface": surface,
                 "verdict": "go", "why": ""}
            depth = (orch._depth_of(src) + 1) if src else 1
            b["depth"] = depth
            if hard:
                b.update(verdict="blocked", why=hard)
            elif wrapup and not any((f.get("severity") or "").lower() in ("critical", "high") for f in chunk):
                b.update(verdict="blocked", why="budget wrap-up band: only critical/high findings are validated")
            elif depth >= orch._depth_limit(p):
                b.update(verdict="blocked", why="spawn depth limit")
            elif admit:
                b.update(verdict="wait" if admit.startswith(_TRANSIENT_PREFIX) else "blocked", why=admit[:120])
            elif src and len(_working_validators(pid, parent=src, exclude=exclude)) + planned_pp.get(src, 0) >= cap_pp:
                b.update(verdict="wait", why=f"{cap_pp} validator(s) already running for this author")
            if b["verdict"] == "go":
                planned_pp[src] = planned_pp.get(src, 0) + 1
            out.append(b)
    return out


def _context(batch: dict) -> str:
    lines = [f"- {f['id']}: [{f.get('severity') or '?'}] {f.get('title') or 'untitled'} "
             f"({f.get('location') or 'n/a'})" for f in batch["findings"]]
    return ("VALIDATION COVERAGE: these reported finding(s) on one attack surface were never handed to a "
            "validator. Validate EVERY id below (refute from the source first, then a safe live PoC), calling "
            "validate_finding with a verdict for each:\n" + "\n".join(lines))


async def _start_validator(p: dict, batch: dict) -> dict:
    from . import budget as _budget
    from . import orchestrator as _orch
    from . import skeptic as _skeptic
    from .state import _outputs_dir, bus
    orch = _orchn()
    pid = p.get("id") or ""
    src = batch.get("source") or None
    fids = batch["fids"]
    name = f"validator: {batch.get('surface') or 'coverage'}"[:60]
    args = {"refs": ",".join(fids), "context": _context(batch), "name": name}
    guard = _skeptic.spawn_guard(_outputs_dir(p), "validator", args, {})
    if guard.get("error"):
        orch._bump_validation(pid, fids)  # skeptic-refuted: never re-swept
        return {"error": guard["error"]}
    args = guard.get("args", args)
    args = {**args, "context": args["context"] + orch._validator_retry_context(_outputs_dir(p), fids)}
    kw = _launch_kw(p, "validator", src)
    orch._bump_validation(pid, fids)  # one attempt, whatever happens next: this path never re-sweeps a finding
    if _orch.enabled(p):
        prop = _orch.create_proposal(
            pid, role="validator", brief=args["context"], target=args["refs"], requested_by=src or "",
            reason="validation coverage: reported finding(s) not yet handed to a validator", refs=args["refs"],
            model=kw["model"], runtime=kw["runtime"], provider_id=kw["provider_id"],
            extra={"name": name, "parent_id": src, "parent_refs": None, "depth": batch["depth"],
                   "mcp_ids": kw["mcp_ids"], "reasoning_effort": kw["reasoning_effort"], "batch_finding_ids": fids})
        orch.schedule_proposal_timeout(p, prop["id"])
        res: dict = {"proposal_id": prop["id"]}
    else:
        launch = _launcher(pid)
        res = await _budget.admit_spawn(p, src, "validator", name, lambda _sid: launch(
            p, role_key="validator", name=name, context=args["context"], refs=args["refs"], model=kw["model"],
            runtime=kw["runtime"], provider_id=kw["provider_id"], parent_id=src, parent_refs=None,
            depth=batch["depth"], mcp_ids=kw["mcp_ids"], reasoning_effort=kw["reasoning_effort"], session_id=_sid))
        res = res if isinstance(res, dict) else {"error": "no agent started"}
    if res.get("id") and src:
        _PARENTS[res["id"]] = src
    if not res.get("error"):
        verb = "proposed to the orchestrator" if res.get("proposal_id") else "handed to a validator"
        await bus.publish({"kind": "note", "pentest_id": pid, "session_id": src or res.get("id") or "",
                           "message": f"validation coverage: {len(fids)} unvalidated finding(s) {verb} "
                                      f"({', '.join(fids)})."})
    return res


async def sweep(pentest: dict, *, final: bool = False) -> dict:
    """Hand every eligible uncovered finding to a validator (see `plan`), then release a deferred reporter when
    validation has settled. Returns {"spawned": [...], "waiting": n, "blocked": n, "reporter": bool}."""
    out = {"spawned": [], "waiting": 0, "blocked": 0, "reporter": False}
    p = _pentest_live(pentest)
    pid = p.get("id") or ""
    if not pid or not applies(p):
        return out
    from . import budget as _budget
    async with _lock(pid):
        for b in plan(p, final=final):
            if b["verdict"] == "go":
                # Re-check admission per batch: an earlier batch of this sweep may have taken the last slot.
                refused = _budget.admission_error(p, "validator")
                if refused:
                    out["waiting" if refused.startswith(_TRANSIENT_PREFIX) else "blocked"] += len(b["fids"])
                    continue
                try:
                    res = await _start_validator(p, b)
                except Exception:  # noqa: BLE001
                    log.exception("validation coverage: starting a validator failed (pentest=%s)", pid)
                    continue
                if not res.get("error"):
                    out["spawned"].append({"fids": b["fids"], **res})
            elif b["verdict"] == "wait":
                out["waiting"] += len(b["fids"])
            else:
                out["blocked"] += len(b["fids"])
        # The end-of-run settle forces the reporter out only when it started no new validator (those run first;
        # the next settle releases it). Mid-run, the reporter waits until validation has settled.
        out["reporter"] = await _maybe_release_reporter(p, force=final and not out["spawned"])
    return out


def settled(pentest: dict, *, exclude: str | None = None) -> bool:
    """Has validation settled? No validator (other than `exclude`) is working, no validator proposal is
    pending, and no uncovered finding can still be (or is about to be) handed to a validator."""
    from . import orchestrator as _orch
    p = _pentest_live(pentest)
    pid = p.get("id") or ""
    if _working_validators(pid, exclude=exclude):
        return False
    try:
        if any(x.get("role") == "validator" for x in _orch.pending_proposals(pid)):
            return False
    except Exception:  # noqa: BLE001
        pass
    return not any(b["verdict"] in ("go", "wait") for b in plan(p, exclude=exclude))


# ---------------------------------------------------------------------------------------------------------
# reporter once
# ---------------------------------------------------------------------------------------------------------
def is_deferred(pid: str | None) -> bool:
    return bool(pid) and pid in _DEFERRED


def defer_reporter(pentest: dict, spec: dict, ctx: str, requester: str | None) -> None:
    """Hold the pentest's FIRST reporter until validation settles; later requests add their context."""
    pid = pentest.get("id") or ""
    d = _DEFERRED.get(pid)
    if d is None:
        d = _DEFERRED[pid] = {"spec": dict(spec), "ctx": [], "feeders": [], "since": time.monotonic()}
        try:
            delay = float(pentest.get("reporter_defer_max_s") or REPORTER_DEFER_MAX_S)
        except (TypeError, ValueError):
            delay = REPORTER_DEFER_MAX_S
        try:
            d["timer"] = asyncio.get_running_loop().create_task(_defer_timeout(pid, delay))
        except RuntimeError:
            d["timer"] = None
    if ctx:
        d["ctx"].append(ctx)
    if requester and requester not in d["feeders"]:
        d["feeders"].append(requester)
    kick(pentest)


async def _defer_timeout(pid: str, delay: float) -> None:
    try:
        await asyncio.sleep(delay)
        from .state import PENTESTS
        p = PENTESTS.get(pid)
        if p is not None and pid in _DEFERRED:
            log.info("validation coverage: reporter deferred for %.0fs - launching it anyway (pentest=%s)", delay, pid)
            async with _lock(pid):
                await _maybe_release_reporter(p, force=True)
    except asyncio.CancelledError:
        pass
    except Exception:  # noqa: BLE001
        log.exception("validation coverage: deferred-reporter timeout failed (pentest=%s)", pid)


def _reporter_ever(pid: str) -> bool:
    from . import budget as _budget
    return _budget._reporter_launched(pid)


async def _maybe_release_reporter(p: dict, *, force: bool = False) -> bool:
    """Launch the deferred reporter once validation settled (or `force`). With `force` and NO reporter ever
    requested, launch one when there are findings and the roster has a reporter seat (headless end of run)."""
    from .knowledge import knowledge
    from .state import _outputs_dir
    pid = p.get("id") or ""
    d = _DEFERRED.get(pid)
    if d is None:
        if not force or _reporter_ever(pid) or not any(a.get("role") == "reporter" for a in p.get("agents") or []):
            return False
        try:
            if not knowledge.list_findings(_outputs_dir(p)):
                return False
        except Exception:  # noqa: BLE001
            return False
        d = {"spec": {"name": "reporter", "parent_id": None, "depth": 1}, "ctx": [], "feeders": []}
    elif not force and not settled(p):
        return False
    _DEFERRED.pop(pid, None)
    t = d.get("timer")
    if t is not None and not t.done() and t is not asyncio.current_task():
        t.cancel()
    return await _launch_reporter(p, d)


def _reporter_context(d: dict) -> str:
    parts = ["Validation has SETTLED for this engagement: write the final report now. Read outputs/findings/ "
             "and outputs/validation/ for the COMPLETE set and cover EVERY finding with its real status "
             "(validated, needs-info, refuted, or still open), not only the ones named below."]
    if d.get("ctx"):
        parts.append("Hand-offs received while validation was running:\n- " + "\n- ".join(d["ctx"]))
    return "\n\n".join(parts)


async def _launch_reporter(p: dict, d: dict) -> bool:
    from . import budget as _budget
    from . import orchestrator as _orch
    from .state import AGENT_META, bus
    orch = _orchn()
    pid = p.get("id") or ""
    spec = d.get("spec") or {}
    parent = spec.get("parent_id")
    kw = _launch_kw(p, "reporter", parent)
    for k in ("model", "runtime", "provider_id", "mcp_ids", "reasoning_effort"):
        if spec.get(k) is not None and not _seat(p, "reporter"):
            kw[k] = spec[k]
    ctx = _reporter_context(d)
    name = spec.get("name") or "reporter"
    depth = int(spec.get("depth") or ((orch._depth_of(parent) + 1) if parent else 1))
    try:
        if _orch.enabled(p):
            prop = _orch.create_proposal(
                pid, role="reporter", brief=ctx, requested_by=parent or "", reason="final report (validation settled)",
                refs=spec.get("refs"), model=kw["model"], runtime=kw["runtime"], provider_id=kw["provider_id"],
                extra={"name": name, "parent_id": parent, "parent_refs": spec.get("parent_refs"), "depth": depth,
                       "mcp_ids": kw["mcp_ids"], "reasoning_effort": kw["reasoning_effort"]})
            orch.schedule_proposal_timeout(p, prop["id"])
            res: dict = {"proposal_id": prop["id"]}
        else:
            launch = _launcher(pid)
            res = await _budget.admit_spawn(p, parent, "reporter", name, lambda _sid: launch(
                p, role_key="reporter", name=name, context=ctx, refs=spec.get("refs"), model=kw["model"],
                runtime=kw["runtime"], provider_id=kw["provider_id"], parent_id=parent,
                parent_refs=spec.get("parent_refs"), depth=depth, mcp_ids=kw["mcp_ids"],
                reasoning_effort=kw["reasoning_effort"], session_id=_sid))
            res = res if isinstance(res, dict) else {"error": "no agent started"}
    except Exception:  # noqa: BLE001
        log.exception("validation coverage: launching the reporter failed (pentest=%s)", pid)
        return False
    if res.get("error"):
        log.warning("validation coverage: reporter not started (pentest=%s): %s", pid, res.get("error"))
        return False
    rid = res.get("id")
    if rid:  # the data edges from every validator that asked for the report
        meta = AGENT_META.get(rid)
        for f in d.get("feeders") or []:
            if f == parent:
                continue
            if meta is not None and f not in meta.setdefault("feeders", []):
                meta["feeders"].append(f)
            await bus.publish({"kind": "handoff", "session_id": rid, "from_id": f, "pentest_id": pid})
    return True


# ---------------------------------------------------------------------------------------------------------
# triggers
# ---------------------------------------------------------------------------------------------------------
def kick(pentest: dict, delay: float | None = None) -> None:
    """Schedule a (debounced) sweep for this pentest."""
    pid = pentest.get("id") or ""
    if not pid:
        return
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return
    t = _TIMERS.get(pid)
    if t is not None and not t.done():
        t.cancel()
    _TIMERS[pid] = loop.create_task(_delayed_sweep(pid, SWEEP_DELAY_S if delay is None else delay))


async def _delayed_sweep(pid: str, delay: float) -> None:
    try:
        await asyncio.sleep(delay)
        from .state import PENTESTS
        p = PENTESTS.get(pid)
        if p is not None:
            await sweep(p)
    except asyncio.CancelledError:
        pass
    except Exception:  # noqa: BLE001
        log.exception("validation coverage sweep failed (pentest=%s)", pid)


async def on_event(ev: dict) -> None:
    """Bus tap: an agent going idle/done may leave findings nobody handed to a validator."""
    if ev.get("kind") != "status" or ev.get("state") not in ("idle", "done"):
        return
    sid = ev.get("session_id") or ""
    if not sid or (_sess(sid).get("kind") or _meta(sid).get("session_kind") or "agent") != "agent":
        return
    pid = ev.get("pentest_id") or _sess(sid).get("pid") or _meta(sid).get("pentest_id")
    if not pid:
        from . import transcripts
        pid = transcripts._SID_PID.get(sid)
    from .state import PENTESTS
    p = PENTESTS.get(pid or "")
    if p is not None and applies(p):
        kick(p)


def ensure_started() -> None:
    """Start the bus consumer on the running loop (idempotent; restarts if its loop went away)."""
    global _consumer
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return
    if _consumer is not None and not _consumer.done() and _consumer.get_loop() is loop:
        return
    _consumer = loop.create_task(_consume())


async def _consume() -> None:
    from .state import bus
    q = bus.subscribe()
    try:
        while True:
            if getattr(q, "lagged", False):
                bus.unsubscribe(q)
                q = bus.subscribe()
            ev = await q.get()
            try:
                await on_event(ev)
            except Exception:  # noqa: BLE001
                log.exception("validation coverage event handling failed")
    finally:
        bus.unsubscribe(q)


async def settle(pentest: dict) -> dict:
    """End-of-run settle for `sonata engage`: sweep without waiting for authors, then release the reporter
    (forced). Returns the sweep result; anything started means the run is not over yet."""
    p = _pentest_live(pentest)
    pid = p.get("id") or ""
    t = _TIMERS.pop(pid, None)
    if t is not None and not t.done():
        t.cancel()
    return await sweep(p, final=True)


def unvalidated(pentest: dict) -> list[dict]:
    """Findings still open with no validation attempt (for the run summary)."""
    return candidates(_pentest_live(pentest))


def reset(pid: str | None = None) -> None:
    """Forget per-pentest state (tests / pentest reset)."""
    for d in (_DEFERRED, _LAUNCHERS, _LOCKS, _LOCK_LOOPS):
        if pid is None:
            d.clear()
        else:
            d.pop(pid, None)
    for k in ([pid] if pid else list(_TIMERS)):
        t = _TIMERS.pop(k, None)
        if t is not None and not t.done():
            t.cancel()
