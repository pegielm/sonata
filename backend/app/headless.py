"""`sonata engage` — a headless, CI-friendly engagement (no UI, no WebSocket).

HOW IT DRIVES THE APP: in-process, against the orchestration layer DIRECTLY — not by spinning up uvicorn.
`launch_agent` (orchestration.py), the event bus (state.py), the knowledge store (knowledge.py), the
permission broker (permissions.py) and the transcript writer (transcripts.py) are all plain asyncio objects,
so we reuse the EXACT code paths the REST/WS layer wraps, minus the HTTP shell. We:

  1. create a pentest in the shared in-memory state (+ persist it, so overseer/state lookups resolve),
  2. load a preset or build a default roster for the mode, with the requested runtime/model,
  3. force `auto_proceed` on (there is no operator to gate phase transitions),
  4. launch the first stage, then FOLLOW THE EVENT BUS — answering every human gate per the `--approve`
     policy — until the pipeline is quiescent (no running/waiting sessions for N seconds) or the timeout hits,
  5. write report.md / findings.json / summary.json / transcript.jsonl to the output dir. Secrets are MASKED in
     all four by default (raw loot values, scope-text credentials, flags outside CTF mode — the server export's
     masker); `--no-mask` writes them raw, `--no-mask-transcript` copies the raw transcript.

HUMAN GATES (no operator present) — ONE implementation shared with the server (autonomy.py `headless_policy`):
  * `never` (default) — DENY every permission request; answer ask_user with a fixed "proceed autonomously" line
               (or, with --instructions, the standing-instructions fallback answer). A question that asks for
               APPROVAL / an escalation (autonomy.is_escalation_request: an approval ask, post-exploitation of the
               host running the target, a destructive action) is REFUSED instead (autonomy.ESCALATION_REFUSED),
               under every --approve value except `all`, unless the standing instructions pre-authorize it.
  * `safe`   — the server's ASSISTED policy: approve only what autonomy.classify_permission calls safe
               (command policy allows it, no legacy sudo/destructive pattern, hosts in scope, GET/HEAD/OPTIONS);
               deny the rest (there is no human to escalate to).
  * `all`    — auto_approve_risky: approve everything (prints a prominent warning at start).
  `--autonomy` sets the pentest's level (the launch-time "unattended" prompt paragraph) and, when --approve is
  not given, picks it: supervised → never, assisted/autonomous → safe.

FAKE RUNTIME (offline tests): `set_launch_override(fn)` swaps `launch_agent` for a test double, so the whole
flow — gate policy, quiescence, outputs, exit codes — runs with no model calls. See tests/test_headless.py.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import re
import shutil
import sys
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Awaitable, Callable

from . import autonomy as _autonomy
from . import command_policy as _cp
from . import ratelimit as _ratelimit
from . import refusal as _refusal

# ---- gate policy: lives in autonomy.py (shared with the server) -----------------------------------

# Severity ranking for --fail-on.
_SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

# ---- fake-runtime injection point (tests only) ----------------------------------------------------
_LAUNCH_OVERRIDE: Callable[..., Awaitable[dict | None]] | None = None


def set_launch_override(fn: Callable[..., Awaitable[dict | None]] | None) -> None:
    """TEST-ONLY hook: use `fn` instead of orchestration.launch_agent, so the full engagement flow can run
    offline with a fake agent factory. Pass None to restore the real launcher."""
    global _LAUNCH_OVERRIDE
    _LAUNCH_OVERRIDE = fn


# --------------------------------------------------------------------------------------------------
# Config + result.
# --------------------------------------------------------------------------------------------------
@dataclass
class EngageConfig:
    name: str
    mode: str = "pentest"            # pentest | ctf | bugbounty
    target: str | None = None
    # Multi-target engagements: every in-scope application; `target` stays the primary (first).
    targets: list[str] = field(default_factory=list)
    working_dir: str | None = None
    scope: str | None = None
    # Target lifecycle fields passed straight through to the pentest (target_manager.py uses them).
    target_start_cmd: str | None = None
    target_health_url: str | None = None
    target_cwd: str | None = None    # where the managed target runs (default: the working dir)
    # Isolation (sandbox.py): "off" runs agents on the host; "docker" runs them in the per-pentest container.
    sandbox: str = "off"
    sandbox_image: str | None = None
    sandbox_network: str = "bridge"
    sandbox_strict: bool = False
    # Full control inside the container (sandbox.py FULL CONTROL): agents run as root in the docker sandbox and
    # in-container-only approval clauses relax (app.full_control). Requires sandbox="docker".
    sandbox_full_control: bool = False
    preset: str | None = None
    runtime: str = "claude"
    model: str | None = None
    provider_id: str | None = None
    flag_format: str | None = None
    approve: str = "never"           # never | safe | all
    autonomy: str | None = None      # supervised | assisted | autonomous (pentest level; see autonomy.py)
    instructions: str | None = None  # standing instructions (autonomy.py) — used to answer ask_user
    max_agents: int | None = None
    timeout_minutes: float | None = None
    token_budget: int | None = None        # whole-pentest billable-equivalent token cap (budget.py `token_budget`)
    agent_token_budget: int | None = None  # per-agent billable-equivalent token cap (budget.py)
    # The last reserve_pct % of a budget is kept for validators + the reporter (budget.reserve_pct; None = default)
    reserve_pct: float | None = None
    # Orchestrator mode (orchestrator.py): the overseer drives the engagement (queue + proposals). Off = the
    # unchanged pipeline. The decision timeout / token budget are optional tuning knobs.
    orchestrator_mode: bool = False
    orchestrator_decision_timeout_s: float | None = None
    orchestrator_token_budget: int | None = None
    orchestrator_model: str | None = None  # the overseer's model (default: the roster's --model)
    out: str | None = None
    fail_on: str | None = None       # info|low|medium|high|critical → exit 2 at/above
    as_json: bool = False
    keep_running: bool = False
    force: bool = False              # launch despite blocking preflight errors (otherwise exit 4)
    quiescence_seconds: float = 8.0
    # Stop a pipeline stage once it has handed off (spawned a child) and gone idle. An OPTIMISATION only (frees
    # its subprocess): the shared admission rule (budget.admission_error) already ignores handed-off idle agents
    # for the `--max-agents` cap. See _RELEASE_KEEP.
    release_finished: bool = True
    # Secret hygiene of the output files: raw loot values (credentials / secrets; flags too outside CTF mode),
    # credentials written into the scope text and flag markers are masked in report.md / findings.json /
    # summary.json — the same masker as the server export. `mask_transcript` also masks transcript.jsonl (on by
    # default; off = the raw transcript, as the agents saw it).
    mask_outputs: bool = True
    mask_transcript: bool = True


@dataclass
class EngageResult:
    reason: str                      # completed | timeout | interrupted | error | rate_limited | budget_exhausted
    exit_code: int
    pentest_id: str
    out_dir: str
    findings: list[dict] = field(default_factory=list)
    flags: list[str] = field(default_factory=list)
    agents_run: int = 0
    duration_s: float = 0.0
    errors: list[str] = field(default_factory=list)
    summary: dict[str, Any] = field(default_factory=dict)


# --------------------------------------------------------------------------------------------------
# Roster building.
# --------------------------------------------------------------------------------------------------
_DEFAULT_ROSTERS: dict[str, list[str]] = {
    "pentest": ["code-analysis", "attack-surface-planner", "vulnerability-researcher", "validator", "reporter"],
    "bugbounty": ["recon-explorer", "attack-surface-planner", "vulnerability-researcher", "validator", "reporter"],
    # CTF: the analysis stage hands off to the coordinator, which fans out as many solvers as there are
    # solver seats. One solver seat keeps the default swarm small (and cheap) for CI.
    "ctf": ["code-analysis", "ctf-coordinator", "solver"],
}


def build_roster(cfg: EngageConfig, presets: list[dict] | None = None) -> list[dict]:
    """A list of roster seats ({role, name, runtime, model, provider_id, …}). A `--preset` wins (used
    verbatim); otherwise the mode's default roles, each on the requested runtime/model."""
    if cfg.preset:
        preset = next((p for p in (presets or []) if (p.get("name") or "") == cfg.preset), None)
        if preset is None:
            raise ValueError(f"preset not found: {cfg.preset!r}")
        seats = list(preset.get("agents") or [])
        if not seats:
            raise ValueError(f"preset {cfg.preset!r} has an empty roster")
        return seats
    roles = _DEFAULT_ROSTERS.get(cfg.mode)
    if not roles:
        raise ValueError(f"unknown mode: {cfg.mode!r} (expected pentest | ctf | bugbounty)")
    return [
        {"id": role, "name": role, "role": role, "system_prompt": "",
         "runtime": cfg.runtime, "model": cfg.model, "provider_id": cfg.provider_id}
        for role in roles
    ]


# --------------------------------------------------------------------------------------------------
# The engagement runner.
# --------------------------------------------------------------------------------------------------
class _Logger:
    """Compact live log to stderr: `[mm:ss] message`."""

    def __init__(self, start: float, stream=None) -> None:
        self._start = start
        self._stream = stream or sys.stderr

    def __call__(self, msg: str) -> None:
        t = time.monotonic() - self._start
        try:
            print(f"[{int(t // 60):02d}:{int(t % 60):02d}] {msg}", file=self._stream, flush=True)
        except Exception:
            pass


_LOOPBACK_IN_REASON = re.compile(r"\b(?:127(?:\.\d{1,3}){3}|localhost|0\.0\.0\.0|\[?::1\]?)(?::\d+)?\b", re.I)


def deny_message(v, *, launched_local_app: bool = False) -> str:
    """The text a DENIED agent reads: why (the policy verdict), plus — when it tried to run, or reach, a local copy
    of the target (a loopback destination after it launched a local app server) — not to run local copies."""
    msg = f"no operator present (--approve policy): {v.why}"
    reasons = "; ".join(v.reasons or ())
    if reasons:
        msg += f" ({_clip(reasons, 300)})"
    from . import command_policy as _cp

    local = v.category == _cp.LOCAL_APP_RULE_ID or (
        launched_local_app and v.category in ("out-of-scope", "port-unknown", "unknown-destination")
        and bool(_LOOPBACK_IN_REASON.search(reasons + " " + v.why)))
    return msg + (". " + _cp.LOCAL_COPY_HINT if local else "")


async def _resolve_gate(ev: dict, policy: str, log: _Logger, pentest: dict | None = None, *,
                        launched_local_app: bool = False) -> None:
    """Answer a pending human gate (permission_request / ask_user) via the broker, per the shared policy.
    `launched_local_app`: this session earlier ran a local web-app server (a copy of the target) — a denial of
    a loopback destination then tells it explicitly not to run local copies."""
    from .permissions import broker

    rid = ev.get("request_id")
    if not rid:
        return
    gp = _autonomy.headless_policy(policy, pentest)
    kind = ev.get("kind")
    if kind == "ask_user":
        d = _autonomy.decide_question(str(ev.get("question") or ""), gp)
        broker.resolve(rid, {"answer": d.answer})
        if d.answer == _autonomy.ESCALATION_REFUSED:
            log(f"ask_user[{ev.get('session_id','?')[:6]}] -> REFUSED (approval / escalation request, no operator "
                "present; pre-authorize with --approve all or standing instructions)")
        else:
            log(f"ask_user[{ev.get('session_id','?')[:6]}] -> autonomous answer")
        return
    # permission_request
    from . import sandbox as _sbx
    v = _autonomy.classify_permission(ev.get("tool") or "", ev.get("input") or {}, ev.get("reason"), pentest,
                                      in_container=_sbx.full_control_session(ev.get("session_id")))
    allow = _autonomy.decide_permission(v, gp).action == "approve"
    broker.resolve(rid, {"allow": allow, "message": None if allow else deny_message(
        v, launched_local_app=launched_local_app)})
    verb = "APPROVED" if allow else "DENIED"
    log(f"gate[{ev.get('session_id','?')[:6]}] {verb}: {ev.get('tool','?')} ({_clip(ev.get('reason') or '', 240)})")


def _clip(text: str, limit: int) -> str:
    """One line of at most `limit` characters, cut at a word boundary (never mid-token, e.g. mid host:port)."""
    t = " ".join(str(text or "").split())
    if len(t) <= limit:
        return t
    cut = t[:limit].rsplit(" ", 1)[0] if " " in t[:limit] else t[:limit]
    return cut.rstrip(",;:") + " ..."


async def run_engagement(cfg: EngageConfig, *, log_stream=None) -> EngageResult:
    """Run one headless engagement. Whatever happens (completion, error, timeout, interrupt, an exception), the
    per-pentest Docker sandbox container and any still-live session are cleaned up unless --keep-running."""
    from . import auth
    from . import validation_coverage as _vc

    # There is no API server in a headless run: decide the process token WITHOUT the server's "Sign in:" line
    # (it printed a port-less URL carrying the token into engage logs).
    auth.configure_quiet()
    start = time.monotonic()
    log = _Logger(start, log_stream)
    run: dict[str, Any] = {}
    try:
        return await _run_engagement(cfg, log, start, run)
    finally:
        pid = run.get("pid")
        if pid:
            _vc.reset(pid)
            if not cfg.keep_running:
                await _stop_sessions(pid)
                await _remove_sandbox(pid, run.get("pentest"), log)


async def _stop_sessions(pid: str) -> None:
    try:
        from .live_agents import stop_all_for
        await stop_all_for(pid)
    except Exception:  # noqa: BLE001
        pass


async def _remove_sandbox(pid: str, pentest: dict | None, log: "_Logger") -> None:
    """Remove the per-pentest sandbox container (`sonata-<pid>`) this run created. No docker call when the run
    never used the sandbox."""
    from . import sandbox as _sandbox
    if not _sandbox.enabled(pentest):
        return
    try:
        removed = await asyncio.to_thread(_sandbox.stop_sync, pentest, pid)
    except Exception as exc:  # noqa: BLE001
        log(f"warning: could not remove the sandbox container {_sandbox.container_name(pid)}: {exc}")
        return
    if removed:
        log(f"sandbox: removed container {_sandbox.container_name(pid)}")


async def _run_engagement(cfg: EngageConfig, log: "_Logger", start: float, run: dict) -> EngageResult:
    from . import budget as _budget
    from . import orchestration as orch
    from . import transcripts
    from . import validation_coverage as _vc
    from .db import db
    from .knowledge import knowledge
    from .state import PENTESTS, _outputs_dir, bus

    launch = _LAUNCH_OVERRIDE or orch.launch_agent
    _load_providers()

    if cfg.approve == "all":
        log("!!! --approve all: EVERY permission request will be auto-approved (destructive actions included) !!!")
    if cfg.sandbox_full_control:
        if cfg.sandbox != "docker":
            log("warning: --sandbox-full-control has no effect without --sandbox docker")
        else:
            log("!!! --sandbox-full-control: agents run as ROOT inside the Docker container (can install tools); "
                "in-container commands are auto-approved - scope, self-guard and host-credential gates still "
                "apply !!!")

    # 1. create the pentest in shared state (+ persist, so state/overseer lookups resolve by id).
    pid = uuid.uuid4().hex[:12]
    pentest: dict[str, Any] = {
        "id": pid, "name": cfg.name, "mode": cfg.mode, "target_address": cfg.target,
        "targets": list(cfg.targets or ([cfg.target] if cfg.target else [])),
        # --dir is the ONLY way source reaches the agents; a relative one is resolved now (not later against
        # whatever directory a runtime happens to start in).
        "working_dir": str(Path(cfg.working_dir).expanduser().resolve()) if cfg.working_dir else None,
        "scope": cfg.scope, "flag_format": cfg.flag_format,
        "target_start_cmd": cfg.target_start_cmd, "target_health_url": cfg.target_health_url,
        "target_cwd": cfg.target_cwd,
        "sandbox": cfg.sandbox, "sandbox_image": cfg.sandbox_image,
        "sandbox_network": cfg.sandbox_network, "sandbox_strict": bool(cfg.sandbox_strict),
        "sandbox_full_control": bool(cfg.sandbox_full_control),
        "token_budget": cfg.token_budget, "agent_token_budget": cfg.agent_token_budget,
        **({"reserve_pct": cfg.reserve_pct} if cfg.reserve_pct is not None else {}),
        "orchestrator_mode": bool(cfg.orchestrator_mode),
        "orchestrator_decision_timeout_s": cfg.orchestrator_decision_timeout_s,
        "orchestrator_token_budget": cfg.orchestrator_token_budget,
        **({"orchestrator_model": cfg.orchestrator_model} if cfg.orchestrator_model else {}),
        "flag_gate": True, "auto_proceed": True, "agents": [],
        # The headless runner answers its own gates (below); the server-side autonomy task leaves it alone.
        "_headless": True, "autonomy": cfg.autonomy, "standing_instructions": cfg.instructions,
    }
    PENTESTS[pid] = pentest
    run.update(pid=pid, pentest=pentest)
    try:
        db.put("pentests", pid, pentest)
    except Exception:
        pass
    if not pentest["working_dir"]:
        # No --dir: a FRESH, EMPTY workspace under the data dir — never the directory sonata was started from
        # (which may hold a copy of the target's source a black-box run must not see).
        from .state import _data_dir

        log(f"workspace: {_data_dir(pentest)} (fresh, no source - pass --dir for a white-box run)")

    # 2. roster.
    try:
        roster = build_roster(cfg, _load_presets())
    except ValueError as exc:
        log(f"error: {exc}")
        return _error_result(pid, cfg, str(exc), start)
    pentest["agents"] = roster
    first = roster[0]
    log(f"engagement '{cfg.name}' [{cfg.mode}] - roster: {', '.join(s.get('role','?') for s in roster)}")

    # 2b. PREFLIGHT gate: refuse to launch on blocking errors unless --force. Skipped when a test launch
    # override is installed (the fake launcher means we're not really exercising runtimes/environment).
    if _LAUNCH_OVERRIDE is None and not cfg.force:
        from . import preflight
        checks = preflight.run_static(pentest)
        errs = [c for c in checks if c.get("level") == "error"]
        if errs:
            for c in errs:
                log(f"preflight error [{c['id']}]: {c['title']} — {c['detail']}")
            log("refusing to launch (use --force to override).")
            return _error_result(pid, cfg, "preflight errors: " + "; ".join(c["id"] for c in errs), start)

    # 3. per-pentest agent cap override (the imported constant is bound in orchestration at import).
    if cfg.max_agents:  # the per-pentest cap (budget.max_agents) — no more rebinding the global constant
        try:
            pentest["max_agents"] = int(cfg.max_agents)
        except (TypeError, ValueError):
            pass

    base = _outputs_dir(pentest)
    transcripts.start()
    transcripts.bind(pid, pid, base)  # pid->base so events routed by pentest_id persist to transcript.jsonl

    # 4. subscribe BEFORE launching so no early event is missed.
    q = bus.subscribe()
    # Validation coverage (validation_coverage.py): every reported finding reaches a validator and the reporter
    # runs once validation settled. Agents it starts go through THIS run's launcher.
    _vc.register_launcher(pid, launch)
    _vc.ensure_started()

    sessions: dict[str, dict] = {}       # sid -> {role, name, state}
    usage: dict[str, dict] = {}          # sid -> {in_tokens, out_tokens, context_tokens}
    flags: list[str] = []
    errors: list[str] = []
    finding_sids: set[str] = set()
    last_activity = time.monotonic()
    reason = "completed"

    def _work() -> None:
        nonlocal last_activity
        last_activity = time.monotonic()

    async def _handle(ev: dict) -> None:
        nonlocal last_activity
        kind = ev.get("kind")
        sid = ev.get("session_id") or ""
        if kind == "spawned":
            sessions.setdefault(sid, {})
            sessions[sid].update({"role": ev.get("role"), "name": ev.get("name"), "state": "running"})
            par = ev.get("parent_id")
            if par:
                sessions.setdefault(par, {})["handed_off"] = True
            log(f"stage: {ev.get('role') or ev.get('session_kind') or '?'} ({ev.get('name') or sid[:6]})")
            _work()
        elif kind == "status":
            sessions.setdefault(sid, {})["state"] = ev.get("state")
            if ev.get("end_reason") == _refusal.END_REASON and not sessions[sid].get("refused"):
                sessions[sid]["refused"] = True
                log(f"REFUSED[{sid[:6]}] model safety refusal - agent {sessions[sid].get('role') or '?'} "
                    f"({sessions[sid].get('name') or sid[:6]}) ended, not retried; the pipeline continues "
                    f"({_clip(str(ev.get('end_detail') or ''), 160)})")
            # a stage idle on a provider rate limit is backing off (ratelimit.py) — not finished, never released
            rate_limited = str(ev.get("end_reason") or "") in _ratelimit.TRANSIENT
            if cfg.release_finished and not rate_limited and _releasable(sessions.get(sid) or {}, ev.get("state")):
                sessions[sid]["released"] = True
                log(f"released finished stage {sessions[sid].get('role')} ({sessions[sid].get('name') or sid[:6]})")
                asyncio.get_running_loop().create_task(_release(sid))
            # EVERY transition restarts the quiet window — an agent that just went idle may be resumed a moment
            # later (the conclude fallback's "bank what you confirmed" turn, a reporter follow-up). Counting only
            # running/waiting let a long tool-heavy turn age `last_activity`, so its idle ended the run at once
            # and the conclude turn was killed before it could record anything.
            _work()
        elif kind == "note":
            if ev.get("rate_limited"):
                log(f"[{sid[:6]}] {str(ev.get('message') or '')[:240]}")
            _work()
        elif kind == "finding":
            f = ev.get("finding") or {}
            finding_sids.add(sid)
            log(f"FINDING [{f.get('severity','?')}] {f.get('title','?')}")
            _work()
        elif kind == "data":
            entry = ev.get("entry") or {}
            if entry.get("kind") == "flag":
                log(f"flag recorded: {entry.get('title','flag')}")
            _work()
        elif kind == "flag_gate":
            verdict, flag = ev.get("verdict"), ev.get("flag")
            log(f"FLAG {verdict}: {flag}")
            if str(verdict).lower() in ("verified",) and flag:
                flags.append(str(flag))
            _work()
        elif kind == "tool_call":
            inp = ev.get("input") if isinstance(ev.get("input"), dict) else {}
            if _cp.local_app_launch(str(inp.get("command") or "")):
                sessions.setdefault(sid, {})["local_app"] = True  # it started (or tried) a local app server
        elif kind == "usage":
            usage[sid] = {"in_tokens": ev.get("in_tokens", 0), "out_tokens": ev.get("out_tokens", 0),
                          "context_tokens": ev.get("context_tokens", 0)}
        if kind in ("usage", "spawned", "status", "model", "finding", "data", "handoff"):
            # Idempotent w/ the bus consumer — but a budget TRANSITION is reported only to whichever ingests the
            # event first, so its follow-up actions (wrap-up / interrupt / pentest exhausted) must be applied here
            # too, or a headless run silently dropped them and overshot its budget.
            acts = _budget.REG.ingest({**ev, "pentest_id": ev.get("pentest_id") or pid})
            if acts:
                await _budget.apply(acts)
        if cfg.orchestrator_mode:
            # Orchestrator mode: the server taps the bus in autonomy.on_event, which a headless run does not
            # start — without this the orchestrator was never fed its queue (finish digests, proposals).
            try:
                await orch.orchestrator_on_event(ev)
            except Exception:  # noqa: BLE001
                pass
        if kind == "error":
            msg = str(ev.get("message") or "")
            errors.append(msg)
            log(f"ERROR[{sid[:6]}] {msg[:160]}")
        elif kind in ("ask_user", "permission_request"):
            inp = ev.get("input") if isinstance(ev.get("input"), dict) else {}
            if kind == "permission_request" and _cp.local_app_launch(str(inp.get("command") or "")):
                sessions.setdefault(sid, {})["local_app"] = True
            await _resolve_gate(ev, cfg.approve, log, pentest,
                                launched_local_app=bool((sessions.get(sid) or {}).get("local_app")))
            _work()

    # 4b. managed target (--target-start-cmd): start it BEFORE the first stage — recon / code-analysis have no
    # target_status tool, so without this a black-box run maps a target that is not up yet.
    managed = bool((cfg.target_start_cmd or "").strip())
    if managed:
        try:
            from . import target_manager
            st = await target_manager.start(pid, wait=True)
            log(f"target: {st.get('state')} ({(st.get('health') or {}).get('target') or 'no health check'})")
        except Exception as exc:  # noqa: BLE001 — a broken target is reported, the run still proceeds
            log(f"warning: managed target failed to start: {type(exc).__name__}: {exc}")

    # 5. launch the first stage.
    try:
        res = await launch(pentest, role_key=first.get("role"), name=first.get("name"),
                           model=first.get("model"), runtime=(first.get("runtime") or "claude"),
                           provider_id=first.get("provider_id"), depth=0)
    except Exception as exc:  # noqa: BLE001
        bus.unsubscribe(q)
        await _stop_target(pid, managed)
        log(f"error launching first stage: {type(exc).__name__}: {exc}")
        return _error_result(pid, cfg, f"launch failed: {exc}", start, out_base=base)
    if not res or (isinstance(res, dict) and res.get("error")):
        bus.unsubscribe(q)
        await _stop_target(pid, managed)
        detail = (res or {}).get("error") if isinstance(res, dict) else "no agent started"
        log(f"error: {detail}")
        return _error_result(pid, cfg, str(detail), start, out_base=base)

    # 6. follow the bus until quiescent / timeout / interrupted.
    deadline = (start + cfg.timeout_minutes * 60.0) if cfg.timeout_minutes else None
    # rate-limit back-offs never wait past the run's deadline (wall clock)
    _ratelimit.set_deadline(pid, (time.time() + (deadline - time.monotonic())) if deadline is not None else None)
    try:
        while True:
            # Drain everything currently queued (keeps us ahead of a token-delta flood → no bus lag).
            try:
                ev = await asyncio.wait_for(q.get(), timeout=0.2)
            except asyncio.TimeoutError:
                ev = None
            while ev is not None:
                await _handle(ev)
                try:
                    ev = q.get_nowait()
                except asyncio.QueueEmpty:
                    ev = None
            if getattr(q, "lagged", False):
                log("warning: event stream lagged (very chatty run) - results still captured from disk")
                q.lagged = False  # type: ignore[attr-defined]
            now = time.monotonic()
            if deadline is not None and now >= deadline:
                if _ratelimit.waiting(pid):
                    reason = "rate_limited"
                    log("timeout reached while agents wait for the provider's rate limit to reset - stopping")
                else:
                    reason = "timeout"
                    log("timeout reached - stopping")
                break
            # an agent backing off from a rate limit is still working (its resume is scheduled)
            active = any(s.get("state") in ("running", "waiting_user") for s in sessions.values()) \
                or _ratelimit.waiting(pid)
            if sessions and not active and (now - last_activity) >= cfg.quiescence_seconds:
                # Not done while a reported finding can still be handed to a validator, or the reporter has
                # not run after validation settled: settle first, and keep following the bus if it started work.
                settled = await _vc.settle(pentest)
                if settled["spawned"] or settled["reporter"]:
                    n = sum(len(b.get("fids") or []) for b in settled["spawned"])
                    log(f"validation coverage: {n} unvalidated finding(s) handed to "
                        f"{len(settled['spawned'])} validator(s)" if settled["spawned"]
                        else "validation settled - starting the final reporter")
                    _work()
                    continue
                left = settled["waiting"] + settled["blocked"]
                if left:
                    log(f"warning: {left} finding(s) left without a validator (limits/budget) - see findings.json")
                reason = "completed"
                log("pipeline quiescent - finishing")
                break
    except (KeyboardInterrupt, asyncio.CancelledError):
        reason = "interrupted"
        log("interrupted - stopping cleanly and writing outputs")
    finally:
        bus.unsubscribe(q)

    # 7. stop live sessions (unless --keep-running) + flush the transcript.
    if not cfg.keep_running:
        try:
            from .live_agents import stop_all_for
            await stop_all_for(pid)
        except Exception:
            pass
    if not cfg.keep_running:
        await _stop_target(pid, managed)
    try:
        await transcripts.flush()
    except Exception:
        pass

    # 8. gather results + write outputs.
    findings = _safe_list(lambda: knowledge.list_findings(base))
    data_rows = _safe_list(lambda: knowledge.list_data(base))
    for d in data_rows:  # flags recorded as data rows, in addition to any VERIFIED flag_gate events
        if d.get("kind") == "flag":
            body = str(d.get("body") or "")
            first_line = body.splitlines()[0].strip() if body else ""
            if first_line and first_line not in flags:
                flags.append(first_line)

    # Every agent died on an error before using a single token (e.g. the runtime is not logged in →
    # "model error: authentication_failed") — that is a broken run, not a clean "completed, 0 findings" (it
    # exited 0 and `sonata bench` scored it as a genuine 0% recall).
    used = sum(int(u.get("in_tokens") or 0) + int(u.get("out_tokens") or 0) for u in usage.values())
    # Agents still blocked by the provider's rate limit (backing off, given up because the reset is past the
    # deadline / max wait, or dead on it): the run did NOT complete — never report it as "completed".
    # The pentest budget ran out: never "completed" (it exited 0 with the reporter never run and findings
    # unvalidated) — its own reason + exit code, and summary.json says what was left undone.
    from . import budget as _budget_mod

    budget_exhausted = _budget_mod.REG.pentest_state(pid) == "exhausted"
    if budget_exhausted and reason in ("completed", "timeout"):
        reason = "budget_exhausted"
        log(f"budget exhausted ({_budget_mod.REG.pentest_reason(pid) or 'tokens'}) - the run did not finish its "
            "pipeline; see summary.json budget / findings.unvalidated")
    rl_blocked = _ratelimit.blocked(pid)
    if reason in ("completed", "timeout") and rl_blocked:
        reason = "rate_limited"
    if reason == "rate_limited":
        log(f"error: {len(rl_blocked)} agent(s) stopped by the model provider's rate limit"
            + (f" - {next(iter(rl_blocked.values())).get('detail')}" if rl_blocked else ""))
    if reason == "completed" and errors and used == 0 and not findings and not data_rows:
        reason = "error"
        log("error: every agent failed before using any tokens - see the errors above")

    duration = time.monotonic() - start
    out_dir = _resolve_out_dir(cfg)
    summary = _build_summary(cfg, pentest, findings, flags, usage, sessions, errors, reason, duration)
    if rl_blocked:
        summary["rate_limited"] = {"sessions": rl_blocked}
    _ratelimit.forget_pentest(pid)
    # Agents the model provider's safety system refused (refusal.py): ended, never retried — listed so the
    # operator can review them; the run itself is not failed by them.
    refused = _refusal.refused(pid)
    summary["model_refusals"] = {"count": len(refused), "sessions": [
        {"session_id": rsid, "role": (sessions.get(rsid) or {}).get("role"),
         "name": (sessions.get(rsid) or {}).get("name"), "detail": row.get("detail") or ""}
        for rsid, row in refused.items()]}
    if refused:
        log(f"warning: {len(refused)} agent(s) ended on a model safety refusal - see summary.json model_refusals")
    _refusal.forget_pentest(pid)
    summary["findings"]["unvalidated"] = len(_safe_list(lambda: _vc.unvalidated(pentest)))
    reporter_ran = _budget_mod._reporter_launched(pid)
    summary["budget"].update({
        "state": _budget_mod.REG.pentest_state(pid), "exhausted": budget_exhausted,
        "exhausted_by": _budget_mod.REG.pentest_reason(pid) if budget_exhausted else None,
        "reserve_pct": _budget_mod.reserve_pct(pentest), "reporter_ran": reporter_ran})
    if findings and not reporter_ran:
        summary.setdefault("warnings", []).append("no reporter ran - report.md is an auto-generated digest")
        log("warning: no reporter ran - report.md is an auto-generated findings digest")
    _write_outputs(out_dir, base, findings, data_rows, summary, mode=cfg.mode, scope_text=pentest.get("scope"),
                   mask=cfg.mask_outputs, mask_transcript=cfg.mask_transcript)

    result = EngageResult(
        reason=reason, exit_code=_exit_code(reason, findings, cfg.fail_on),
        pentest_id=pid, out_dir=str(out_dir), findings=findings, flags=flags,
        agents_run=len(sessions), duration_s=duration, errors=errors, summary=summary,
    )
    log(f"done: reason={reason} agents={len(sessions)} findings={len(findings)} flags={len(flags)} "
        f"-> {out_dir} (exit {result.exit_code})")
    return result


# Roles that keep receiving work after they go idle (the ONE reporter is fed every later validation; the CTF
# coordinator is fed every solver report) — never released.
_RELEASE_KEEP = frozenset({"reporter", "ctf-coordinator"})


def _releasable(sess: dict, state: str | None) -> bool:
    """A stage that has handed off (spawned at least one child) and gone idle is finished. Without a human to
    message it, keeping it alive only holds a subprocess. (Idle handed-off agents do not block admission — see the shared
    rule budget.counts_toward_cap — so this release is purely a resource optimisation.)"""
    return (state == "idle" and bool(sess.get("handed_off")) and not sess.get("released")
            and (sess.get("role") or "") not in _RELEASE_KEEP)


async def _release(sid: str) -> None:
    try:
        from .live_agents import stop_agent
        await asyncio.sleep(0.5)  # let the idle transition's own bookkeeping (budget, conclude) settle first
        await stop_agent(sid)
    except Exception:  # noqa: BLE001
        pass


async def _stop_target(pid: str, managed: bool) -> None:
    """Stop the managed target this run started (a Popen child outlives us on Windows otherwise)."""
    if not managed:
        return
    try:
        from . import target_manager
        await target_manager.stop(pid)
    except Exception:  # noqa: BLE001
        pass


# --------------------------------------------------------------------------------------------------
# Output assembly.
# --------------------------------------------------------------------------------------------------
def _build_summary(cfg: EngageConfig, pentest: dict, findings: list[dict], flags: list[str],
                   usage: dict[str, dict], sessions: dict[str, dict], errors: list[str],
                   reason: str, duration: float) -> dict[str, Any]:
    by_sev: dict[str, int] = {}
    by_status: dict[str, int] = {}
    for f in findings:
        by_sev[f.get("severity") or "?"] = by_sev.get(f.get("severity") or "?", 0) + 1
        by_status[f.get("status") or "?"] = by_status.get(f.get("status") or "?", 0) + 1
    # Token totals + cost estimate from the SAME accounting as GET /api/pentests/{pid}/usage (app/budget.py:
    # cumulative-counter normalisation across adapter restarts). `usage` (last raw event) is kept per agent.
    from . import budget as _budget

    acct = _budget.usage_snapshot(pentest.get("id") or "") if pentest.get("id") else None
    per_agent = {a["session_id"]: a for a in (acct or {}).get("agents", [])}
    tok_in = acct["tokens"]["in"] if acct else sum(u.get("in_tokens", 0) for u in usage.values())
    tok_out = acct["tokens"]["out"] if acct else sum(u.get("out_tokens", 0) for u in usage.values())
    usage = {sid: {**usage.get(sid, {}), **({"in_tokens": per_agent[sid]["in"], "out_tokens": per_agent[sid]["out"],
                                             "cost_usd": per_agent[sid]["cost_usd"]} if sid in per_agent else {})}
             for sid in set(usage) | set(per_agent)}
    return {
        "name": cfg.name,
        "mode": cfg.mode,
        "pentest_id": pentest.get("id"),
        "exit_reason": reason,
        "duration_seconds": round(duration, 2),
        "agents_run": len(sessions),
        "agents": [{"session_id": sid, "role": s.get("role"), "name": s.get("name"),
                    "tokens": usage.get(sid, {})} for sid, s in sessions.items()],
        "findings": {
            "total": len(findings),
            "by_severity": by_sev,
            "by_status": by_status,
        },
        "flags": flags,
        # total_in = ALL prompt tokens, cache reads included (a cached prefix is re-counted on every call), so it
        # is NOT what --token-budget meters: budget_equivalent is (fresh + cache writes + 0.1 x cache reads + out),
        # the number the budget is enforced against (budget.py).
        "tokens": {"total_in": tok_in, "total_out": tok_out, "total": tok_in + tok_out,
                   "cache_read": (acct or {}).get("tokens", {}).get("cache_read", 0),
                   "cache_write": (acct or {}).get("tokens", {}).get("cache_write", 0),
                   "fresh_in": max(0, tok_in - (acct or {}).get("tokens", {}).get("cache_read", 0)
                                   - (acct or {}).get("tokens", {}).get("cache_write", 0)),
                   "budget_equivalent": (acct or {}).get("tokens", {}).get("budget_equivalent", tok_in + tok_out)},
        "budget": {"token_budget": cfg.token_budget,
                   "used_pct": ((acct or {}).get("budget") or {}).get("used_pct")},
        "cost_usd_estimate": (acct or {}).get("cost_usd"),
        "cost_complete": (acct or {}).get("cost_complete", False),
        "errors": errors,
    }


def _build_report_md(cfg: EngageConfig, data_rows: list[dict], findings: list[dict]) -> str:
    """Reporter output = knowledge rows of kind 'report' (Executive Summary first). Fall back to a minimal
    findings digest when no reporter ran."""
    reports = [d for d in data_rows if d.get("kind") == "report"]
    if reports:
        # Executive Summary first, then the rest in recorded order.
        reports.sort(key=lambda r: (0 if "executive" in str(r.get("title", "")).lower() else 1,
                                    str(r.get("created_at") or "")))
        parts = [f"# {cfg.name} — final report\n"]
        for r in reports:
            parts.append(f"## {r.get('title', 'Report')}\n\n{r.get('body', '').strip()}\n")
        return "\n".join(parts)
    # No reporter: synthesize a compact report from findings so the artifact is never empty.
    lines = [f"# {cfg.name} — report (auto-generated, no reporter ran)\n",
             f"Mode: {cfg.mode}. Findings: {len(findings)}.\n"]
    for f in findings:
        lines.append(f"## [{f.get('severity','?')}] {f.get('title','untitled')}  "
                     f"({f.get('status','?')})\n")
        if f.get("location"):
            lines.append(f"- Location: `{f['location']}`")
        if f.get("detail"):
            lines.append(f"\n{str(f['detail']).strip()}\n")
    return "\n".join(lines)


# A CTF-style flag marker (FLAG{…}, HTB{…}, ACME-CTF{…}): loot in a pentest / bug-bounty report.
_FLAG_MARKER = re.compile(r"(?<![A-Za-z0-9_$])[A-Z][A-Z0-9_-]{2,24}\{[^{}\s]{3,160}\}")


def output_masker(base: str, *, mode: str = "pentest", scope_text: str | None = None,
                  flags: list[str] | tuple[str, ...] = (), data_rows: list[dict] | None = None):
    """The ``str -> str`` masker for headless outputs — the server export's masker (export.text_masker over the raw
    loot) plus the scope-text credentials; outside CTF mode flags are loot too (loot kind 'flag', recorded flag
    rows and any FLAG{…}-style marker)."""
    from . import export as _x
    from . import loot as _loot

    try:
        raw = _loot.list_loot(base, reveal=True) if base else []
    except Exception:  # noqa: BLE001
        raw = []
    ctf = mode == "ctf"
    extra = list(_x.scope_secret_values(scope_text))
    if not ctf:
        extra += [str(f) for f in flags or () if str(f or "").strip()]
        for d in data_rows or []:
            if d.get("kind") == "flag":
                first = str(d.get("body") or "").strip().splitlines()[:1]
                extra += first
    kinds = frozenset({"credential", "secret"}) if ctf else _x._SECRET_KINDS
    base_mask = _x.text_masker(raw, extra=extra, kinds=kinds)
    if ctf:
        return base_mask
    return lambda text: _FLAG_MARKER.sub("[flag masked]", base_mask(text)) if isinstance(text, str) else text


def _write_outputs(out_dir: Path, base: str, findings: list[dict], data_rows: list[dict],
                   summary: dict[str, Any], *, mode: str | None = None, scope_text: str | None = None,
                   mask: bool = True, mask_transcript: bool = True) -> None:
    from . import export as _x

    out_dir.mkdir(parents=True, exist_ok=True)
    cfg_name = summary.get("name", "engagement")
    mode = mode or str(summary.get("mode", "pentest"))
    masker = output_masker(base, mode=mode, scope_text=scope_text, flags=summary.get("flags") or [],
                           data_rows=data_rows) if mask else (lambda t: t)
    summary = {**summary, "masking": {"outputs": bool(mask), "transcript": bool(mask and mask_transcript)}}
    # report.md
    _cfg = EngageConfig(name=str(cfg_name), mode=mode)
    (out_dir / "report.md").write_text(masker(_build_report_md(_cfg, data_rows, findings)), encoding="utf-8")
    # findings.json
    (out_dir / "findings.json").write_text(json.dumps(_x.mask_tree(findings, masker), indent=2), encoding="utf-8")
    # summary.json
    (out_dir / "summary.json").write_text(json.dumps(_x.mask_tree(summary, masker), indent=2), encoding="utf-8")
    # transcript.jsonl (copy if present, else an empty file so the artifact set is always complete)
    src = Path(base) / "transcript.jsonl"
    if summary.get("pentest_id"):  # transcripts live in the stable app-owned dir (legacy: <outputs>/)
        from . import transcripts as _tr
        src = Path(_tr.base_for(str(summary["pentest_id"]), base) or base) / "transcript.jsonl"
    dst = out_dir / "transcript.jsonl"
    try:
        if src.is_file() and mask and mask_transcript:
            _mask_jsonl(src, dst, masker)
        elif src.is_file():
            shutil.copyfile(src, dst)  # --no-mask-transcript: the raw transcript, as the agents saw it
        else:
            dst.write_text("", encoding="utf-8")
    except Exception:
        dst.write_text("", encoding="utf-8")


def _mask_jsonl(src: Path, dst: Path, masker) -> None:
    """Copy a JSONL file line by line with every string value masked (unparseable lines: masked as text)."""
    from . import export as _x

    with open(src, "r", encoding="utf-8", errors="replace") as fin, open(dst, "w", encoding="utf-8") as fout:
        for line in fin:
            raw = line.rstrip("\n")
            if not raw.strip():
                fout.write(line)
                continue
            try:
                fout.write(json.dumps(_x.mask_tree(json.loads(raw), masker), ensure_ascii=False) + "\n")
            except ValueError:
                fout.write(masker(raw) + "\n")


def _resolve_out_dir(cfg: EngageConfig) -> Path:
    if cfg.out:
        return Path(cfg.out).expanduser()
    stamp = time.strftime("%Y%m%d-%H%M%S")
    return Path.cwd() / f"sonata-run-{stamp}"


EXIT_BUDGET_EXHAUSTED = 6


def _exit_code(reason: str, findings: list[dict], fail_on: str | None) -> int:
    if reason == "error":
        return 4
    if reason == "rate_limited":
        return 5
    if reason == "budget_exhausted":
        return EXIT_BUDGET_EXHAUSTED
    if reason == "timeout":
        return 3
    # completed / interrupted → check the severity threshold
    if fail_on:
        threshold = _SEV_RANK.get(fail_on.lower())
        if threshold is not None and any(
                _SEV_RANK.get(str(f.get("severity", "")).lower(), -1) >= threshold for f in findings):
            return 2
    return 0


def _error_result(pid: str, cfg: EngageConfig, detail: str, start: float,
                  out_base: str | None = None) -> EngageResult:
    duration = time.monotonic() - start
    out_dir = _resolve_out_dir(cfg)
    summary = {"name": cfg.name, "mode": cfg.mode, "pentest_id": pid, "exit_reason": "error",
               "duration_seconds": round(duration, 2), "agents_run": 0,
               "findings": {"total": 0, "by_severity": {}, "by_status": {}},
               "flags": [], "tokens": {"total_in": 0, "total_out": 0, "total": 0},
               "errors": [detail]}
    _write_outputs(out_dir, out_base or "", [], [], summary)
    return EngageResult(reason="error", exit_code=4, pentest_id=pid, out_dir=str(out_dir),
                        errors=[detail], duration_s=duration, summary=summary)


def _safe_list(fn: Callable[[], list[dict]]) -> list[dict]:
    try:
        return fn() or []
    except Exception:
        return []


def _load_providers() -> None:
    """Load the saved AI connections (Settings → Connections) into the in-memory registry, as the server does at
    startup: `--provider <id>` and preflight look connections up there, and without this an engage run never
    saw any (preflight: "No OpenAI-compatible connection"). Connections already present are kept."""
    try:
        from .db import db
        from .state import PROVIDERS
        for pr in db.all("providers"):
            if pr.get("id"):
                PROVIDERS.setdefault(pr["id"], pr)
    except Exception:  # noqa: BLE001
        import logging
        logging.getLogger(__name__).exception("could not load provider connections")


def _load_presets() -> list[dict]:
    try:
        from .db import db
        return db.all("presets")
    except Exception:
        return []


# --------------------------------------------------------------------------------------------------
# CLI.
# --------------------------------------------------------------------------------------------------
def build_arg_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="sonata engage",
                                 description="Run a headless engagement (no UI). CI-friendly.")
    ap.add_argument("--name", required=True, help="engagement name")
    ap.add_argument("--mode", default="pentest", choices=["pentest", "ctf", "bugbounty"],
                    help="engagement mode (default pentest)")
    ap.add_argument("--target", action="append",
                    help="target URL / address — repeat for a multi-target engagement (the first is primary)")
    ap.add_argument("--dir", dest="working_dir", help="target source working directory")
    ap.add_argument("--scope", help="scope text, or @file to read it from a file")
    ap.add_argument("--preset", help="a saved roster preset to run (by name)")
    ap.add_argument("--runtime", default="claude", help="agent runtime (claude|copilot|codex|cursor|openai)")
    ap.add_argument("--model", help="model id for the roster")
    ap.add_argument("--provider", dest="provider_id", help="provider connection id (for runtime=openai)")
    ap.add_argument("--flag-format", dest="flag_format", help="CTF flag format (regex)")
    ap.add_argument("--approve", default=None, choices=["never", "safe", "all"],
                    help="human-gate policy (default never; or derived from --autonomy)")
    ap.add_argument("--autonomy", default=None, choices=list(_autonomy.LEVELS),
                    help="pentest autonomy level; without --approve: supervised=never, assisted/autonomous=safe")
    ap.add_argument("--instructions", default=None,
                    help="standing instructions (TEXT, or @file) used to answer agent questions")
    ap.add_argument("--max-agents", dest="max_agents", type=int, help="per-pentest agent cap")
    ap.add_argument("--timeout", dest="timeout_minutes", type=float, help="overall timeout in minutes")
    ap.add_argument("--token-budget", dest="token_budget", type=int,
                    help="whole-engagement token cap, metered as billable-equivalent tokens (fresh input + cache "
                         "writes + 0.1 x cache reads + output); at 85%% agents wrap up, at the cap spawning stops")
    ap.add_argument("--orchestrator", dest="orchestrator_mode", action="store_true",
                    help="orchestrator mode: the overseer drives the engagement (queue + spawn proposals)")
    ap.add_argument("--orchestrator-model", dest="orchestrator_model",
                    help="model for the orchestrator (overseer) seat (default: --model, on the roster's runtime)")
    ap.add_argument("--orchestrator-timeout", dest="orchestrator_decision_timeout_s", type=float,
                    help="seconds a spawn proposal waits before auto-proceeding (0 = never; default 180)")
    ap.add_argument("--orchestrator-token-budget", dest="orchestrator_token_budget", type=int,
                    help="separate token budget for the orchestrator seat (so coordination can't starve workers)")
    ap.add_argument("--reserve-pct", dest="reserve_pct", type=float,
                    help="percent of the token/time budget kept for validators + the reporter (default 15): past "
                         "(100-N)%% no new research agents start")
    ap.add_argument("--agent-token-budget", dest="agent_token_budget", type=int,
                    help="per-agent token cap (billable-equivalent, as --token-budget); an agent over it is told "
                         "to wrap up, then interrupted")
    ap.add_argument("--target-start-cmd", dest="target_start_cmd",
                    help="managed target: foreground start command (agents start it via target_status)")
    ap.add_argument("--target-health-url", dest="target_health_url", help="managed target: health URL")
    ap.add_argument("--target-cwd", dest="target_cwd",
                    help="managed target: directory the start command runs in (default the working dir)")
    ap.add_argument("--sandbox", default="off", choices=["off", "docker"],
                    help="where agents run: off = on the host (default), docker = in the per-pentest container")
    ap.add_argument("--sandbox-image", dest="sandbox_image", help="Docker image for --sandbox docker")
    ap.add_argument("--sandbox-network", dest="sandbox_network", default="bridge",
                    choices=["bridge", "none", "host"], help="container network for --sandbox docker")
    ap.add_argument("--sandbox-strict", dest="sandbox_strict", action="store_true",
                    help="refuse workers that cannot run in the container instead of running them on the host")
    ap.add_argument("--sandbox-full-control", dest="sandbox_full_control", action="store_true",
                    help="with --sandbox docker: agents run as ROOT inside the container and may install tools; "
                         "in-container commands are auto-approved (scope / self-guard / host-credential gates "
                         "stay). Lowers safety — see the README")
    ap.add_argument("--out", help="output directory (default ./sonata-run-<timestamp>/)")
    ap.add_argument("--fail-on", dest="fail_on", choices=list(_SEV_RANK),
                    help="exit 2 when a finding at/above this severity lands")
    ap.add_argument("--json", dest="as_json", action="store_true", help="print summary.json to stdout at the end")
    ap.add_argument("--keep-running", dest="keep_running", action="store_true",
                    help="do not stop live sessions at the end")
    ap.add_argument("--force", action="store_true",
                    help="launch even when preflight finds blocking errors (otherwise exit 4)")
    ap.add_argument("--keep-finished", dest="keep_finished", action="store_true",
                    help="keep finished stages alive (by default a stage that handed off and went idle is stopped "
                         "so it stops counting toward --max-agents)")
    ap.add_argument("--no-mask", dest="mask_outputs", action="store_false",
                    help="write RAW loot values into report.md / findings.json / summary.json (default: masked like "
                         "the server export - credentials, secrets, scope-text passwords; flags too outside CTF)")
    ap.add_argument("--mask-transcript", dest="mask_transcript", action=argparse.BooleanOptionalAction,
                    default=True, help="mask the same secrets in transcript.jsonl (default on; --no-mask-transcript "
                                       "copies the raw transcript)")
    ap.add_argument("--quiescence", dest="quiescence_seconds", type=float, default=8.0,
                    help="seconds of no running/waiting sessions that count as 'done' (default 8)")
    return ap


def _read_scope(scope: str | None) -> str | None:
    if scope and scope.startswith("@"):
        try:
            return Path(scope[1:]).expanduser().read_text(encoding="utf-8")
        except Exception as exc:  # noqa: BLE001
            print(f"warning: could not read scope file {scope[1:]}: {exc}", file=sys.stderr)
            return None
    return scope


def _targets_arg(raw: object) -> tuple[str | None, list[str]]:
    """`--target` is repeatable (append) → (primary, all). A plain string (programmatic callers) still works."""
    vals = [raw] if isinstance(raw, str) else list(raw or [])
    vals = [str(v).strip() for v in vals if str(v or "").strip()]
    return (vals[0] if vals else None), vals


def config_from_args(args: argparse.Namespace) -> EngageConfig:
    autonomy = getattr(args, "autonomy", None)
    approve = getattr(args, "approve", None) or ("safe" if autonomy in ("assisted", "autonomous") else "never")
    return EngageConfig(
        name=args.name, mode=args.mode, target=_targets_arg(args.target)[0], targets=_targets_arg(args.target)[1],
        working_dir=args.working_dir,
        scope=_read_scope(args.scope), preset=args.preset, runtime=args.runtime, model=args.model,
        provider_id=args.provider_id, flag_format=args.flag_format, approve=approve,
        autonomy=autonomy, instructions=_read_scope(getattr(args, "instructions", None)),
        max_agents=args.max_agents, timeout_minutes=args.timeout_minutes, out=args.out,
        token_budget=args.token_budget, agent_token_budget=args.agent_token_budget,
        reserve_pct=getattr(args, "reserve_pct", None),
        orchestrator_mode=getattr(args, "orchestrator_mode", False),
        orchestrator_decision_timeout_s=getattr(args, "orchestrator_decision_timeout_s", None),
        orchestrator_token_budget=getattr(args, "orchestrator_token_budget", None),
        orchestrator_model=getattr(args, "orchestrator_model", None),
        target_start_cmd=args.target_start_cmd, target_health_url=args.target_health_url,
        target_cwd=args.target_cwd,
        sandbox=getattr(args, "sandbox", "off") or "off", sandbox_image=getattr(args, "sandbox_image", None),
        sandbox_network=getattr(args, "sandbox_network", "bridge") or "bridge",
        sandbox_strict=bool(getattr(args, "sandbox_strict", False)),
        sandbox_full_control=bool(getattr(args, "sandbox_full_control", False)),
        fail_on=args.fail_on, as_json=args.as_json, keep_running=args.keep_running,
        force=getattr(args, "force", False),
        quiescence_seconds=args.quiescence_seconds,
        release_finished=not getattr(args, "keep_finished", False),
        mask_outputs=bool(getattr(args, "mask_outputs", True)),
        mask_transcript=bool(getattr(args, "mask_transcript", True)),
    )


def preflight_main(argv: list[str] | None = None) -> int:
    """`sonata preflight` — run the deterministic checks over a draft config (same flags as `engage`) or an
    existing pentest (`--pentest ID`), print them, and exit 0 when ready (no errors) else 1."""
    import argparse as _argparse

    from . import preflight
    ap = _argparse.ArgumentParser(prog="sonata preflight",
                                  description="Deterministic preflight for an engagement config.")
    ap.add_argument("--pentest", help="an existing pentest id to check (overrides the config flags)")
    ap.add_argument("--name", default="preflight")
    ap.add_argument("--mode", default="pentest", choices=["pentest", "ctf", "bugbounty"])
    ap.add_argument("--target", action="append", help="in-scope target (repeatable)")
    ap.add_argument("--dir", dest="working_dir")
    ap.add_argument("--scope")
    ap.add_argument("--preset")
    ap.add_argument("--runtime", default="claude")
    ap.add_argument("--model")
    ap.add_argument("--provider", dest="provider_id")
    ap.add_argument("--flag-format", dest="flag_format")
    ap.add_argument("--autonomy", default=None, choices=list(_autonomy.LEVELS))
    ap.add_argument("--sandbox", default="off", choices=["off", "docker"],
                    help="where agents would run (docker: agent CLIs run in the sandbox image, not on the host)")
    ap.add_argument("--sandbox-image", dest="sandbox_image")
    ap.add_argument("--sandbox-network", dest="sandbox_network", default="bridge", choices=["bridge", "none", "host"])
    ap.add_argument("--sandbox-strict", dest="sandbox_strict", action="store_true")
    ap.add_argument("--sandbox-full-control", dest="sandbox_full_control", action="store_true")
    ap.add_argument("--probe", action="store_true", help="contact each in-scope target once (consent implied)")
    ap.add_argument("--json", dest="as_json", action="store_true")
    args = ap.parse_args(argv)
    from . import auth
    _quarantine_env()
    auth.configure_quiet()  # no API server here: no sign-in URL / token on the console

    if args.pentest:
        from .db import db
        pentest = db.get("pentests", args.pentest)
        if not pentest:
            print(f"no pentest with id {args.pentest!r}", file=sys.stderr)
            return 2
    else:
        cfg = EngageConfig(name=args.name, mode=args.mode, target=_targets_arg(args.target)[0],
                           targets=_targets_arg(args.target)[1], working_dir=args.working_dir,
                           scope=_read_scope(args.scope), preset=args.preset, runtime=args.runtime,
                           model=args.model, provider_id=args.provider_id, flag_format=args.flag_format,
                           autonomy=args.autonomy)
        try:
            roster = build_roster(cfg, _load_presets())
        except ValueError:
            roster = []
        pentest = {"id": "preflight", "name": cfg.name, "mode": cfg.mode, "target_address": cfg.target,
                   "targets": cfg.targets, "working_dir": cfg.working_dir, "scope": cfg.scope,
                   "flag_format": cfg.flag_format, "autonomy": cfg.autonomy, "agents": roster,
                   "sandbox": args.sandbox, "sandbox_image": args.sandbox_image,
                   "sandbox_network": args.sandbox_network, "sandbox_strict": bool(args.sandbox_strict),
                   "sandbox_full_control": bool(args.sandbox_full_control)}
    checks = asyncio.run(preflight.run(pentest, probe=args.probe))
    summary = preflight.summary(checks)
    if args.as_json:
        print(json.dumps({"checks": checks, "summary": summary}, indent=2))
    else:
        for c in checks:
            print(f"[{c['level'].upper():5}] {c['id']}: {c['title']} — {c['detail']}")
        print(f"\n{summary['errors']} error(s), {summary['warnings']} warning(s), {summary['infos']} info(s) "
              f"— {'READY' if summary['ready'] else 'NOT READY'}")
    return 0 if summary["ready"] else 1


def _quarantine_env() -> None:
    """Headless entry points start no API server (whose lifespan does this): move credential-looking variables
    (CLAUDE_CODE_OAUTH_TOKEN, API keys…) out of os.environ before any agent can be spawned; each runtime gets
    back only its own via envguard.runtime_auth. Skipped under the unit tests (they monkeypatch env vars)."""
    from . import auth, envguard
    if not auth.testing():
        envguard.quarantine()


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    cfg = config_from_args(args)
    _quarantine_env()
    try:
        result = asyncio.run(run_engagement(cfg))
    except KeyboardInterrupt:
        print("interrupted before outputs could be written", file=sys.stderr)
        return 4
    if cfg.as_json:
        print(json.dumps(result.summary, indent=2))
    else:
        s = result.summary
        print(f"\n{result.reason.upper()} - {s['findings']['total']} finding(s), {len(result.flags)} flag(s), "
              f"{result.agents_run} agent(s) in {result.duration_s:.1f}s")
        print(f"outputs: {result.out_dir}")
    return result.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
