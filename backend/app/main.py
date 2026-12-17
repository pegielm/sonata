"""FastAPI app — the backend's REST + WebSocket API (the product boundary).

This module is the **HTTP/WS layer**: route handlers + startup. The agent logic was split out for
readability — the routes call into it:
  * **[orchestration.py]** — `launch_agent` (the one path that starts every agent: role-gated options +
    file-store callbacks, `refs` scoping, the chosen runtime, a `spawned` event), the spawn/overseer/
    ask-forward machinery, and OpenAI-connection resolution. **Self-chaining pipeline**: each role's agent
    spawns the next (`spawn_agent` tool); `prompts.phase_gate` injects "ask the operator before advancing"
    unless `auto_proceed` is on.
  * **[prompts.py]** — the shared agent prose (scaffold + mode banners + scope, phase-gate, overseer/chat).
  * **[state.py]** — shared in-memory state (pentests/roster/blueprints/providers/settings) + the event bus
    + workspace path helpers. **[schemas.py]** — the request bodies.
  * **Knowledge store = files** ([knowledge.py]) under `<workspace>/outputs/**`; findings + data + the final
    report are markdown rows the UI reads back. Structural state is persisted in SQLite ([db.py]) and
    restored on startup. **HITL** via the `PermissionBroker` ([permissions.py]); the **overseer** is an
    additive control-plane that drives the pentest and answers forwarded agent questions.

Run WITHOUT `--reload` (the long-lived WS loops block graceful reload).
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import time
import uuid

from fastapi import FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response
from starlette.middleware.gzip import GZipMiddleware

from .schemas import (
    AssistantBody,
    AutoBody,
    BlueprintBody,
    ClaudeAgentBody,
    CommandBody,
    DataBody,
    DecisionBody,
    FindingPatch,
    McpServerBody,
    MergeBody,
    ModelBody,
    OrchestratorDecideBody,
    OrchestratorSettingsBody,
    PauseBody,
    PentestBody,
    PresetBody,
    ProviderBody,
    ContextWindowBody,
    ReasoningBody,
    AnnounceBody,
    StopAllBody,
    StopSelectedBody,
    RevertBody,
    RosterBody,
    SessionIdsBody,
    SessionMessageBody,
    SettingsBody,
)
from . import checkpoints
from . import mcp as mcp_mod
from . import resume_store
from . import stream
from . import transcripts
from .claude_adapter import set_auto_approve
from .db import db
from .knowledge import knowledge
from .openai_adapter import OpenAIAgent
from .live_agents import PAUSED_NOTE, get as get_live, register as register_live, stop_agent, stop_all_for
from .permissions import broker, cancel_pending_on_stop
from .orchestration import (
    fork_from_checkpoint as _fork_from_checkpoint,
    launch_agent as _launch_agent,
    launch_assistant,
    merge_sessions as _merge_sessions,
    openai_connections as _openai_connections,
    _DEFAULT_BASE,
    _OPENAI_KINDS,
)
from .state import (
    AGENT_META,
    BLUEPRINTS,
    PENTESTS,
    PROVIDERS,
    SETTINGS,
    bus,
    _is_managed_dir,
    _outputs_dir,
)

log = logging.getLogger("pentest")


from contextlib import asynccontextmanager  # noqa: E402 — kept beside its only user (the lifespan)


@asynccontextmanager
async def _lifespan(_app: FastAPI):
    """App lifespan (replaces the deprecated `@app.on_event` startup/shutdown pair). Order matters:
    startup restores state then starts the transcript writer; shutdown drains it. The two steps are
    plain module-level coroutines defined further down (resolved at call time, not import time)."""
    from . import auth as _auth, envguard as _envguard

    if not _auth.testing():  # (the unit tests monkeypatch env vars per test; they test envguard directly)
        _envguard.quarantine()  # credentials leave os.environ before any agent / shell can be spawned
    _auth.startup()  # decide the API token now (prints the sign-in URL) — a no-op after cli's configure()
    await _restore_state()
    # Autonomy: the opt-in `auto_resume_on_restart` pass (a no-op by default; the watchdog itself starts
    # lazily, only when an assisted/autonomous pentest launches an agent).
    from . import autonomy as _autonomy

    try:
        await _autonomy.startup()
    except Exception:
        log.exception("autonomy startup failed")
    from . import notify as _notify

    _notify.start()  # operator webhook tap on the event bus (a no-op per event while notifications are off)
    try:
        yield
    finally:
        await _flush_transcripts()
        # shutdown hooks: append further cleanup one-liners below (they run in order, after the flush).
        # Managed targets first (they may be what a sandboxed shell is talking to), then the sandbox
        # containers. Each is isolated so one failing cleanup can't strand the other's processes.
        from . import sandbox, target_manager, tracing

        tracing.shutdown()  # flush pending spans/metrics (no-op when tracing is off; never raises)
        from . import browser_tool, budget  # headless Chromium contexts; persist usage totals

        for _cleanup in (_autonomy.shutdown, target_manager.shutdown, sandbox.shutdown, browser_tool.shutdown,
                         budget.shutdown, _notify.shutdown):
            try:
                await _cleanup()
            except Exception:
                log.exception("shutdown cleanup failed: %s", getattr(_cleanup, "__module__", _cleanup))


# Interactive API docs (/docs, /redoc) load their JS/CSS from a public CDN, so they are OFF unless the
# operator opts in with SONATA_API_DOCS=1. /openapi.json (behind auth like every route) stays available.
_API_DOCS = (os.environ.get("SONATA_API_DOCS") or "").strip().lower() in ("1", "true", "yes")
app = FastAPI(title="sonata — pentest orchestration", lifespan=_lifespan,
              docs_url="/docs" if _API_DOCS else None, redoc_url="/redoc" if _API_DOCS else None)

from .auth import dev_origins as _auth_dev_origins  # noqa: E402

app.add_middleware(
    CORSMiddleware,
    allow_origins=sorted(_auth_dev_origins()),
    allow_methods=["*"],
    allow_headers=["*"],
)
# Transcripts / data / findings are large, highly repetitive JSON (~10x smaller gzipped). HTTP only — the
# middleware passes websocket scopes through untouched.
app.add_middleware(GZipMiddleware, minimum_size=1024)
# Auth + loopback Host/Origin guard (auth.py) — added last so it is OUTERMOST: HTTP and /ws alike.
from .auth import AuthMiddleware  # noqa: E402
app.add_middleware(AuthMiddleware)


# ---- Pentests (structural state lives in state.py; rehydrated from SQLite on startup) ----


@app.get("/api/health")
async def health() -> dict:
    return {"ok": True}


def _subtree(sid: str) -> list[str]:
    """`sid` followed by every session it (transitively) spawned, parents before children (AGENT_META)."""
    out, todo = [sid], [sid]
    while todo:
        cur = todo.pop(0)
        for child, m in list(AGENT_META.items()):
            if m.get("parent_id") == cur and child not in out:
                out.append(child)
                todo.append(child)
    return out


async def _teardown_idle_pentests(pids, *, stop_targets: bool = False) -> list[str]:
    """After a stop: for every pentest that has NO live (non-stopping) session left, close its browser-tool
    sessions, kill any process its (even already-ended) sessions left running, and remove its sandbox
    container. Managed targets are the thing under test and are stopped only when `stop_targets`."""
    from . import browser_tool, live_agents as _la, proc_tracker, sandbox as _sbx, target_manager
    done: list[str] = []
    for pid in {p for p in pids if p}:
        if any(a.pentest_id == pid and not _la.is_stopped(a.session_id) for a in list(_la._REGISTRY.values())):
            continue
        for sid in [s for s in list(browser_tool._SESSIONS)
                    if (AGENT_META.get(s) or {}).get("pentest_id") == pid]:
            try:
                await browser_tool.close_session(sid)
            except Exception:
                log.exception("browser session close failed (session=%s)", sid)
        try:
            await asyncio.to_thread(proc_tracker.kill_pentest, pid)
            await _sbx.remove(pid)
            if stop_targets:
                await target_manager.stop(pid)
        except Exception:
            log.exception("pentest teardown failed (pentest=%s)", pid)
        done.append(pid)
    return done


async def _stop_sessions(session_ids, *, cascade: bool = True) -> list[str]:
    """Stop the named sessions — by default with every agent they spawned (the whole subtree). Terminal:
    each is closed, its pending approvals are denied, its in-flight request/command is cancelled, every
    process it launched (backgrounded servers too) is killed, its queued child spawns are dropped, and no
    timer may re-feed it. Returns the ids of the sessions that were live and are now stopped."""
    from . import budget as _budget
    order: list[str] = []
    for sid in dict.fromkeys(session_ids):
        for x in (_subtree(sid) if cascade else [sid]):
            if x not in order:
                order.append(x)
    named = set(session_ids)
    stopped: list[str] = []
    pids = set()
    for sid in order:
        live = get_live(sid) is not None
        pids.add((AGENT_META.get(sid) or {}).get("pentest_id") or getattr(get_live(sid), "pentest_id", None))
        resume_store.mark_closed(sid)
        if live or sid in named:
            await bus.publish({"kind": "status", "session_id": sid, "state": "stopped"})
        if await stop_agent(sid):
            stopped.append(sid)
    try:
        _budget.drop_queued_for(order)
    except Exception:
        log.exception("dropping queued spawns failed")
    await _teardown_idle_pentests(pids)
    return stopped


def _background_note(sid: str) -> dict:
    """What a pause leaves running: the in-flight foreground command is killed, but servers the session
    backgrounded earlier are deliberately left up (stop kills them)."""
    from . import proc_tracker
    n = proc_tracker.alive(sid)
    if not n:
        return {}
    return {"background_running": n,
            "message": f"paused: {n} background process(es) this session started are still running "
                       "(stop kills them)."}


@app.post("/api/pause-all")
async def pause_all_sessions() -> dict:
    """SAFETY — PAUSE every live agent/chat across ALL pentests: interrupt each in-flight turn (kill running
    shells, cancel provider calls) but keep the sessions ALIVE and resumable. This
    is the freeze-the-swarm control that doesn't lose work (unlike stop-all)."""
    from .live_agents import pause_all
    sids = [sid for sid in AGENT_META if get_live(sid) is not None]
    affected_pids = {(AGENT_META.get(sid) or {}).get("pentest_id") for sid in sids}
    n = await pause_all()
    for sid in sids:
        await bus.publish({"kind": "status", "session_id": sid, "state": "paused", **_background_note(sid)})
    # Freeze NEW spawns too. pause_all() only interrupts the agents that exist this instant; in an autonomous
    # run the overseer launches replacements a moment later, so the swarm keeps moving and the operator sees
    # "pause didn't work". Pausing spawning on every affected pentest makes the freeze real; it's reversible
    # (resume the sessions you want, then re-enable spawning from the pentest's controls).
    from .orchestration import set_spawn_paused
    for pid in affected_pids:
        set_spawn_paused(pid, True)  # publishes a spawn_paused event per pentest
    return {"ok": True, "paused": n, "spawn_paused": [p for p in affected_pids if p]}


@app.post("/api/stop-all")
async def stop_all_sessions(body: StopAllBody | None = None) -> dict:
    """SAFETY — immediately stop every live agent/chat across ALL pentests (cut all provider connections).
    Also PAUSE automatic spawning on every affected pentest: without this, an autonomous pipeline's overseer
    re-launches a replacement the instant a stopped agent's slot frees, so the operator can never actually
    halt the swarm (the exact "couldn't stop the agents" failure). Pausing is reversible from the UI."""
    from .live_agents import stop_all
    sids = [sid for sid in AGENT_META if get_live(sid) is not None]
    affected_pids = {(AGENT_META.get(sid) or {}).get("pentest_id") for sid in sids}
    for sid in sids:
        resume_store.mark_closed(sid)
        await bus.publish({"kind": "status", "session_id": sid, "state": "stopped"})
    from .live_agents import _REGISTRY as _reg
    from . import budget as _budget, proc_tracker
    all_live = [a.session_id for a in list(_reg.values())]
    affected_pids |= {a.pentest_id for a in list(_reg.values())}
    n = await stop_all()
    from .orchestration import set_spawn_paused
    for pid in affected_pids:
        set_spawn_paused(pid, True)  # publishes a spawn_paused event per pentest
    _budget.drop_queued_for(set(all_live) | set(AGENT_META))  # nothing queued may start on its own later
    await asyncio.to_thread(proc_tracker.kill_everything)   # incl. servers left by sessions that already ended
    await _teardown_idle_pentests(affected_pids, stop_targets=bool(body and body.stop_targets))
    return {"ok": True, "stopped": n, "stopped_ids": all_live,
            "spawn_paused": [p for p in affected_pids if p]}


@app.post("/api/exit")
async def exit_app() -> dict:
    """Clean shutdown — pause live sessions and preserve their native resume handles. App shutdown is not an
    explicit user stop, so every non-closed conversation remains resumable on the next launch."""
    from .live_agents import pause_all
    sids = [sid for sid in AGENT_META if get_live(sid) is not None]
    n = await pause_all()
    for sid in sids:
        await bus.publish({"kind": "status", "session_id": sid, "state": "paused"})
    await transcripts.flush()

    async def _bye() -> None:
        await asyncio.sleep(0.3)  # let the HTTP response flush first
        os._exit(0)

    asyncio.create_task(_bye())
    return {"ok": True, "paused": n, "exiting": True}


@app.get("/api/runtimes")
async def list_runtimes() -> list[dict]:
    """The agent runtimes the operator can pick (the 'provider'), each with its selectable models — so the
    config UI shows provider → models → options consistently. Models are fetched LIVE: Copilot via
    the CLI (`client.list_models()`), Claude via the Anthropic /v1/models API when a key is available (else a
    curated fallback — the login-only setup has no key to query with). Both cached. `default` = blank resolve."""
    from .claude_adapter import list_claude_models
    from .copilot_adapter import COPILOT_DEFAULT_MODEL, list_copilot_models
    from .cursor_adapter import CURSOR_DEFAULT_MODEL, list_cursor_models
    from .codex_adapter import CODEX_DEFAULT_MODEL, list_codex_models

    # A configured Claude/Anthropic connection's key lets us query /v1/models live; else env, else fallback.
    claude_key = next(
        (p.get("api_key") for p in PROVIDERS.values()
         if p.get("kind") in ("claude", "anthropic") and p.get("api_key")),
        None,
    )
    copilot_models = await list_copilot_models()
    claude_models = await list_claude_models(claude_key)
    cursor_models = await list_cursor_models()
    codex_models = await list_codex_models()
    runtimes = [
        {
            "key": "claude",
            "label": "Claude Code",
            "models": claude_models,
            "default": "",  # blank = your Claude login default
            "note": "runs on your Claude plan (claude-agent-sdk)",
            "capabilities": {"resume": True, "model_switch": "live", "usage": True, "compact": False, "mcp": True},
        },
        {
            "key": "copilot",
            "label": "Copilot CLI",
            "models": copilot_models,
            "default": COPILOT_DEFAULT_MODEL,
            "note": "runs on your GitHub Copilot subscription (github-copilot-sdk)",
            "capabilities": {"resume": True, "model_switch": "next_session", "usage": True, "compact": False, "mcp": True},
        },
        {
            "key": "cursor",
            "label": "Cursor CLI",
            "models": cursor_models,
            "default": CURSOR_DEFAULT_MODEL,
            "note": "runs on your Cursor subscription (cursor-agent CLI; native tools, no MCP yet)",
            "capabilities": {"resume": True, "model_switch": "next_turn", "usage": True, "compact": False, "mcp": False},
        },
        {
            "key": "codex",
            "label": "Codex SDK",
            "models": codex_models,
            "default": CODEX_DEFAULT_MODEL,
            "note": "runs on your ChatGPT/Codex subscription (openai-codex Python SDK; in-process, native multi-turn)",
            "capabilities": {"resume": True, "model_switch": "next_turn", "usage": True, "compact": False, "mcp": True},
        },
    ]
    # Each configured OpenAI-compatible connection is a selectable provider (runtime='openai').
    _fallback_model = {"deepseek": "deepseek-chat", "openai": "gpt-4o-mini", "ollama": "llama3.1"}
    for p in _openai_connections():
        if not p.get("api_key") and p.get("kind") != "ollama":
            continue  # needs a key (ollama local is the exception)
        models = [m.strip() for m in (p.get("models") or "").split(",") if m.strip()]
        if not models and p.get("kind") in _fallback_model:
            models = [_fallback_model[p["kind"]]]
        runtimes.append({
            "key": f"openai:{p['id']}",
            "label": p.get("name") or p.get("kind"),
            "models": models,
            "default": models[0] if models else "",
            "runtime": "openai",
            "provider_id": p["id"],
            "note": f"OpenAI-compatible · {p.get('kind')} ({p.get('base_url') or _DEFAULT_BASE.get(p.get('kind',''), '')})",
            "capabilities": {"resume": True, "model_switch": "next_turn", "usage": True, "compact": True, "mcp": False},
        })
    # Which shell each runtime runs commands in, and whether `agent_shells` influences it. Only the
    # own-loop (openai) tools are OURS — they honour the setting; the SDK/CLI runtimes run their own Bash tool.
    from . import operator_shell as _opsh
    _default_shell = _opsh.default_shell()
    _sdk_shell_note = (f"the SDK/CLI runs its own Bash tool; on Windows it uses Git Bash "
                       f"(CLAUDE_CODE_GIT_BASH_PATH) — the agent_shells setting does NOT change it")
    for rt in runtimes:
        if rt.get("runtime") == "openai" or rt["key"].startswith("openai:"):
            rt["shell"] = {"honors_agent_shells": True, "default": _default_shell,
                           "note": "run_shell honours the enabled shells; pick per-command with `shell`"}
        else:
            rt["shell"] = {"honors_agent_shells": False, "default": _default_shell if rt["key"] == "claude" else None,
                           "note": _sdk_shell_note if rt["key"] == "claude"
                           else "this runtime's CLI runs commands with its own shell; agent_shells does not apply"}
    return runtimes


@app.get("/api/roles")
async def list_roles() -> list[dict]:
    """The canonical role definitions (so the UI can show each role's built-in prompt/task when
    configuring an agent — the prompt that drives it if you leave the custom prompt blank)."""
    from .roles import ROLES

    return [
        {
            "key": r.key,
            "label": r.label,
            "prompt": r.prompt,
            "task": r.task,
            "consumes": r.consumes,
            "produces": r.produces,
            "spawns": r.spawns,
            "tier": getattr(r, "tier", "heavy"),
        }
        for r in ROLES.values()
    ]


@app.get("/api/pentests")
async def list_pentests() -> list[dict]:
    return [public_pentest(p) for p in PENTESTS.values()]


@app.get("/api/pentests/{pid}")
async def get_pentest(pid: str) -> dict:
    """One engagement record (cheap) — the UI refreshes a single pentest after a `setup_update` event."""
    pentest = PENTESTS.get(pid)
    if pentest is None:
        raise HTTPException(status_code=404, detail="pentest not found")
    return _with_scope_warning(pentest)


def _scope_warning(pentest: dict) -> str | None:
    """Like benchmark.scope_problem, for the server: does the parsed scope put the pentest's OWN target out of
    scope? (Then every request to it would be denied as 'outside the engagement scope'.) Advisory only."""
    target = (pentest.get("target_address") or "").strip()
    text = pentest.get("scope") or ""
    if not target or not text.strip():
        return None
    try:
        from . import scope as _scope

        sc = _scope.parse_scope(target, text)
        if not sc.is_defined:
            return None
        bad = []
        for tok in target.replace(",", " ").split():
            ep = _scope.endpoint_from_url(tok) if "://" in tok else _scope.parse_endpoint(tok)
            if ep is not None and not sc.evaluate(ep).ok:
                bad.append(tok)
    except Exception:
        return None
    if not bad:
        return None
    return (f"The scope text puts the pentest's own target ({', '.join(bad)}) OUT of scope, so agents would be "
            "denied every request to it. Name the target as in scope, and state exclusions explicitly "
            "('exclude X' / 'Out of scope: X') — on their own line or sentence.")


# target_env values are write-only (like provider keys): the API shows the KEYS, never the values. A PUT
# that sends a value back as this placeholder keeps the stored value.
ENV_MASK = "********"


def public_pentest(pentest: dict) -> dict:
    env = pentest.get("target_env")
    if isinstance(env, dict) and env:
        return {**pentest, "target_env": {k: ENV_MASK for k in env}}
    return pentest


def _keep_masked_env(new: dict, old: dict | None) -> None:
    env = new.get("target_env")
    if not isinstance(env, dict):
        return
    prev = (old or {}).get("target_env") or {}
    new["target_env"] = {k: (prev.get(k, "") if v == ENV_MASK else v) for k, v in env.items()}


def _with_scope_warning(pentest: dict) -> dict:
    w = _scope_warning(pentest)
    out = public_pentest(pentest)
    return {**out, "scope_warning": w} if w else out


@app.post("/api/pentests")
async def create_pentest(body: PentestBody) -> dict:
    pid = uuid.uuid4().hex[:12]
    pentest = {"id": pid, **body.model_dump(), "agents": []}
    PENTESTS[pid] = pentest
    db.put("pentests", pid, pentest)
    return _with_scope_warning(pentest)  # advisory only — never rejects, never persisted


@app.get("/api/sessions/live")
async def list_all_live_sessions() -> list[dict]:
    """Every currently-live session across ALL pentests (each carries its own pentest_id). The frontend
    registers these on load so a live event for a pentest it hasn't hydrated attributes to the RIGHT
    pentest, instead of auto-registering under whatever pentest is active. Each carries its ALL pending permission requests and last end_reason."""
    from . import live_agents as _la
    return [{**m, "pending": _la.pending_requests_for(sid)}
            for sid, m in AGENT_META.items() if get_live(sid) is not None]


@app.get("/api/sessions/resumable")
async def list_resumable_sessions() -> list[dict]:
    """Sessions that are NOT currently live but CAN be continued on their native runtime.
    After a backend restart the live set is empty, so the frontend uses this to mark unfinished, un-closed
    windows 'ready' (resume by messaging) instead of a dead 'ended'."""
    live = {sid for sid in AGENT_META if get_live(sid) is not None}
    return [h for h in resume_store.resumable() if h.get("session_id") not in live]


@app.put("/api/pentests/{pid}")
async def update_pentest(pid: str, body: PentestBody) -> dict:
    if pid not in PENTESTS:
        raise HTTPException(status_code=404, detail="pentest not found")
    # Preserve the assigned-agents roster across edits to the pentest fields.
    agents = PENTESTS[pid].get("agents", [])
    # Preserve lifecycle status across a plain edit — a draft stays a draft (it is flipped only by the
    # /activate path, which runs preflight first); a normal PUT never silently activates a draft.
    status = PENTESTS[pid].get("status", "active")
    keep = {k: PENTESTS[pid][k] for k in ("authorization_confirmed_at",) if k in PENTESTS[pid]}
    old_base = _outputs_dir(PENTESTS[pid])
    from . import preflight as _pf
    auth_before = _pf.auth_snapshot(PENTESTS[pid])
    new = {"id": pid, **body.model_dump(), "agents": agents, "status": status, **keep}
    _keep_masked_env(new, PENTESTS[pid])
    PENTESTS[pid] = new
    _pf.invalidate_authorization(PENTESTS[pid], auth_before)
    if _is_managed_dir(old_base):  # working_dir changed away from the app-owned dir → migrate runtime files
        from . import relocate
        relocate.relocate_outputs(old_base, _outputs_dir(PENTESTS[pid]))
    db.put("pentests", pid, PENTESTS[pid])
    return _with_scope_warning(PENTESTS[pid])


@app.put("/api/pentests/{pid}/agents")
async def set_roster(pid: str, body: RosterBody) -> list:
    if pid not in PENTESTS:
        raise HTTPException(status_code=404, detail="pentest not found")
    PENTESTS[pid]["agents"] = body.agents
    db.put("pentests", pid, PENTESTS[pid])
    return PENTESTS[pid]["agents"]


def purge_pentest_state(pid: str, *, keep_config: bool) -> dict:
    """Clear EVERY per-pentest / per-session store so reset and delete don't leave stale state:
    usage (budget), autonomy counters/log + pending, orchestrator queue/decisions, resume handles, the
    pause/stop latches + model-dedup + pending permission requests, the proc tracker, the transcript paging
    index, and the full-output store. `keep_config=True` (reset) keeps the pentest config + roster + its
    AGENT_META window entries; delete (keep_config=False) also drops those.

    Modules we cannot edit are cleared through their public store API; those lacking a per-pentest clear are
    reported (budget / autonomy / orchestrator have no `purge_pentest` — we clear their doc collection + the
    in-memory cache directly here). Best-effort: a failure in one store never blocks the others."""
    from . import live_agents as _la
    from . import resume_store as _rs
    from . import tool_output as _to
    from . import proc_tracker as _pt

    report: dict = {}
    sids = _la.purge_pentest(pid)  # pause/stop latches, model-dedup, pending permission requests
    report["sessions"] = sids
    # resume handles (metadata + heavy history)
    try:
        report["resume_pruned"] = _rs.prune_pentest(pid)
    except Exception:  # noqa: BLE001
        log.exception("resume prune failed (pentest=%s)", pid)
    # full tool-output store (keyed by "<sid>:<call_id>") + transcript paging index
    for sid in sids:
        _to.drop_full_outputs(f"{sid}:")
    try:
        import app.transcripts as _tr
        from . import state as _state
        for base in (_outputs_dir(PENTESTS[pid]) if pid in PENTESTS else None, _tr.stable_base(pid)):
            if base:
                _tr.drop_index(base)
                _to.drop_redactor(base)  # Forget the compiled loot matcher
        _state.forget_loot_base(pid)
    except Exception:  # noqa: BLE001
        pass
    # proc tracker: kill + forget anything the pentest's sessions left running
    try:
        import asyncio as _aio
        _aio.get_event_loop()  # ensure a loop; kill_pentest is sync-safe
        _pt.kill_pentest(pid)
    except Exception:  # noqa: BLE001
        pass
    # budget usage, autonomy counters/log+pending, orchestrator queue/decisions — each module owns its
    # per-pentest clear (public purge_pentest), so main never reaches into their private stores.
    for _mod_name in ("budget", "autonomy", "orchestrator"):
        try:
            _mod = __import__(f"{__package__}.{_mod_name}", fromlist=["purge_pentest"])
            _mod.purge_pentest(pid)
        except Exception:  # noqa: BLE001
            log.exception("%s purge failed (pentest=%s)", _mod_name, pid)
    if not keep_config:
        for sid in [s for s, m in list(AGENT_META.items()) if m.get("pentest_id") == pid]:
            AGENT_META.pop(sid, None)
    return report


@app.delete("/api/pentests/{pid}")
async def delete_pentest(pid: str) -> dict:
    await _cleanup_target_sandbox(pid)  # stop its managed target + remove its sandbox container (no-op if unused)
    purge_pentest_state(pid, keep_config=False)  # Clear all ancillary per-pentest/session state
    pentest = PENTESTS.pop(pid, None)
    db.delete("pentests", pid)
    # Only remove knowledge files for app-owned workspaces — never delete a user's working dir.
    if pentest is not None:
        base = _outputs_dir(pentest)
        if _is_managed_dir(base):
            await transcripts.flush()  # don't let a queued write re-create the file after we remove it
            transcripts.remove_for(base)  # knowledge.clear only wipes section dirs; the transcript sits at base
        await transcripts.flush()
        transcripts.remove_for(transcripts.stable_base(pid))  # the stable app-owned transcript (always ours)
        transcripts._PID_BASE.pop(pid, None)
        knowledge.clear(base, only_managed=_is_managed_dir(base))
    return {"ok": True}


@app.post("/api/pentests/{pid}/reset")
async def reset_pentest(pid: str) -> dict:
    """Reset a pentest to base: stop ALL its live agents, drop their spawn metadata, and wipe the ENTIRE
    knowledge store (data / findings / report / solution) under outputs/. Keeps the pentest config + the
    agent roster so it can be re-run from scratch. Destructive — the UI double-confirms.
    Only outputs/ (the agent artifacts) is removed, never the user's source dir (its parent)."""
    pentest = PENTESTS.get(pid)
    if pentest is None:
        raise HTTPException(status_code=404, detail="pentest not found")
    stopped = await stop_all_for(pid)
    await _cleanup_target_sandbox(pid)  # stop its managed target + remove its sandbox container (no-op if unused)
    for sid in [s for s, m in list(AGENT_META.items()) if m.get("pentest_id") == pid]:
        AGENT_META.pop(sid, None)
    purge_pentest_state(pid, keep_config=True)  # Usage/autonomy/orchestrator/resume/latches/indexes
    import shutil

    base = _outputs_dir(pentest)
    await transcripts.flush()  # agents are stopped; drain so no queued write re-creates the transcript
    tbase = transcripts.dir_for(pentest)
    shutil.rmtree(base, ignore_errors=True)  # removes a legacy transcript.jsonl that lives at base too
    transcripts.remove_for(tbase)  # …and the stable app-owned one
    _outputs_dir(pentest)  # recreate the now-empty outputs dir
    return {"ok": True, "stopped": stopped}


# ---- Session checkpoints (own-loop runtime: snapshot / revert / fork / merge the conversation) ----


@app.get("/api/pentests/{pid}/checkpoints")
async def list_checkpoints(pid: str, session_id: str | None = None) -> list[dict]:
    """Checkpoint headers for a pentest (oldest-first), optionally scoped to one session. The UI draws a pip
    per checkpoint on the session timeline; the heavy message history stays in the file until fork/revert."""
    pentest = PENTESTS.get(pid)
    if pentest is None:
        raise HTTPException(status_code=404, detail="pentest not found")
    return checkpoints.list_for(_outputs_dir(pentest), session_id)


@app.post("/api/pentests/{pid}/checkpoints/{cid}/fork")
async def fork_checkpoint(pid: str, cid: str) -> dict:
    """Start a NEW agent seeded from this checkpoint's history (works even if the source session has ended)."""
    pentest = PENTESTS.get(pid)
    if pentest is None:
        raise HTTPException(status_code=404, detail="pentest not found")
    snap = checkpoints.load(_outputs_dir(pentest), cid)
    if snap is None:
        raise HTTPException(status_code=404, detail="checkpoint not found")
    return await _fork_from_checkpoint(pentest, snap)


@app.post("/api/pentests/{pid}/merge")
async def merge_pentest_sessions(pid: str, body: MergeBody) -> dict:
    """Start a NEW agent seeded from a SUMMARY of several live own-loop sessions (e.g. two validators → a
    reporter). Each source is summarized via its own connection; the merged agent gets a data edge from each."""
    pentest = PENTESTS.get(pid)
    if pentest is None:
        raise HTTPException(status_code=404, detail="pentest not found")
    return await _merge_sessions(pentest, body.session_ids, body.role, body.model, body.provider_id)


# ---- Agent blueprints (reusable agent definitions; stored in state.py) ----


@app.get("/api/blueprints")
async def list_blueprints() -> list[dict]:
    return list(BLUEPRINTS.values())


@app.post("/api/blueprints")
async def create_blueprint(body: BlueprintBody) -> dict:
    bid = uuid.uuid4().hex[:12]
    BLUEPRINTS[bid] = {"id": bid, **body.model_dump()}
    db.put("blueprints", bid, BLUEPRINTS[bid])
    return BLUEPRINTS[bid]


@app.put("/api/blueprints/{bid}")
async def update_blueprint(bid: str, body: BlueprintBody) -> dict:
    if bid not in BLUEPRINTS:
        raise HTTPException(status_code=404, detail="blueprint not found")
    BLUEPRINTS[bid] = {"id": bid, **body.model_dump()}
    db.put("blueprints", bid, BLUEPRINTS[bid])
    return BLUEPRINTS[bid]


@app.delete("/api/blueprints/{bid}")
async def delete_blueprint(bid: str) -> dict:
    BLUEPRINTS.pop(bid, None)
    db.delete("blueprints", bid)
    return {"ok": True}


# ---- Pipeline presets (a saved roster you can load into any pentest; stored in SQLite) ----


@app.get("/api/presets")
async def list_presets() -> list[dict]:
    return db.all("presets")


@app.post("/api/presets")
async def create_preset(body: PresetBody) -> dict:
    sid = uuid.uuid4().hex[:12]
    doc = {"id": sid, **body.model_dump()}
    db.put("presets", sid, doc)
    return doc


@app.put("/api/presets/{sid}")
async def update_preset(sid: str, body: PresetBody) -> dict:
    """Rename / overwrite an existing preset in place (the manager's edit + the Dashboard's 'overwrite'),
    so modifying a preset doesn't leave a stale duplicate. 404 if it's gone."""
    if not db.get("presets", sid):
        raise HTTPException(status_code=404, detail="preset not found")
    doc = {"id": sid, **body.model_dump()}
    db.put("presets", sid, doc)
    return doc


@app.delete("/api/presets/{sid}")
async def delete_preset(sid: str) -> dict:
    db.delete("presets", sid)
    return {"ok": True}


# ---- Provider connections (AI / LLM) + app settings (stored in state.py) ----


def _provider_public(p: dict) -> dict:
    """Never leak the api key — expose only whether one is set."""
    return {
        "id": p["id"],
        "name": p["name"],
        "kind": p["kind"],
        "base_url": p.get("base_url"),
        "models": p.get("models"),
        "context_window": p.get("context_window"),          # operator's MANUAL override (tokens) or null
        "context_windows": p.get("context_windows") or {},  # AUTO per-model windows pulled from /models
        "reasoning_effort": p.get("reasoning_effort"),       # per-connection default reasoning effort
        "thinking": p.get("thinking") if isinstance(p.get("thinking"), bool) else None,  # true|false|null
        # per-model metadata from /models: {model: {context_window?, max_output_tokens?,
        # effort?: {supported_levels?, default_level?}}} — lets the UI offer only valid effort levels
        "model_meta": p.get("model_meta") or {},
        "has_key": bool(p.get("api_key")),
    }


@app.get("/api/providers")
async def list_providers() -> list[dict]:
    return [_provider_public(p) for p in PROVIDERS.values()]


@app.post("/api/providers")
async def create_provider(body: ProviderBody) -> dict:
    pid = uuid.uuid4().hex[:12]
    PROVIDERS[pid] = {"id": pid, **body.model_dump()}
    db.put("providers", pid, PROVIDERS[pid])  # stored with the key; never returned (see _provider_public)
    return _provider_public(PROVIDERS[pid])


@app.delete("/api/providers/{pid}")
async def delete_provider(pid: str) -> dict:
    PROVIDERS.pop(pid, None)
    db.delete("providers", pid)
    return {"ok": True}


@app.post("/api/providers/{pid}/context-window")
async def set_provider_context_window(pid: str, body: ContextWindowBody) -> dict:
    """Manually set (or clear) a connection's context-window override — the adjustable field in Settings →
    Connections. The own-loop uses it for the usage meter and the auto-compact threshold; clearing it falls
    back to the built-in per-model estimate. (The Test button auto-fills this from the provider's /models.)"""
    p = PROVIDERS.get(pid)
    if p is None:
        raise HTTPException(status_code=404, detail="connection not found")
    cw = body.context_window
    # Validate the MANUAL override server-side: null or 0 CLEARS it (fall back to auto/built-in);
    # a negative or absurd value is rejected with a 422 so a typo can't force constant compaction or mask a
    # real overflow. The ceiling is generous (10M) — above any real model's window.
    _MAX_CTX = 10_000_000
    if cw is None or cw == 0:
        p["context_window"] = None
    elif not isinstance(cw, int) or cw < 0:
        raise HTTPException(status_code=422, detail="context_window must be a positive integer (or 0/null to clear)")
    elif cw > _MAX_CTX:
        raise HTTPException(status_code=422, detail=f"context_window is implausibly large (max {_MAX_CTX:,})")
    else:
        p["context_window"] = int(cw)
    db.put("providers", pid, p)
    return _provider_public(p)


_NON_CHAT_MODEL_RE = re.compile(r"whisper|\btts\b|-tts|orpheus|speech|audio|transcri|embed|rerank|guard|moderation|"
                                r"dall-e|image-gen|stable-diffusion", re.I)


def order_models(previous: list[str], live: list[str], non_chat: set[str] | frozenset[str] = frozenset()) -> list[str]:
    """The refreshed model list of a connection. Its FIRST entry is the connection's default model, so: the
    models the operator had listed (still offered) keep their place at the front, then the provider's other
    models with speech / TTS / guard / embedding ones last — Groq lists whisper first, which became the default
    agent model and cannot hold a conversation. `non_chat`: ids the provider's metadata says do not answer in
    text (OpenRouter lists a music model first); names are matched as a fallback."""
    live_set = set(live)
    kept = [m for m in previous if m in live_set]
    rest = [m for m in live if m not in set(kept)]
    rest.sort(key=lambda m: m in non_chat or bool(_NON_CHAT_MODEL_RE.search(m)))  # stable within each group
    return kept + rest


async def _probe_openai_models(base_url: str, api_key: str | None) -> list[dict]:
    """GET <base>/models on an OpenAI-compatible endpoint — verifies the key AND returns the live models with
    their metadata ({id, context_window?, max_output_tokens?, effort_supported_levels?, effort_default_level?};
    see provider_models.parse_models)."""
    from . import provider_models
    return await provider_models.probe(base_url, api_key)


@app.post("/api/providers/{pid}/test")
async def test_provider(pid: str) -> dict:
    """Verify a connection's key works AND refresh its live model list (used by the Settings 'test' button).
    On success the fetched models are stored on the connection, so the agent dropdowns stay up to date."""
    p = PROVIDERS.get(pid)
    if p is None:
        raise HTTPException(status_code=404, detail="connection not found")
    kind = (p.get("kind") or "").strip()
    key = p.get("api_key")
    base = (p.get("base_url") or "").strip() or _DEFAULT_BASE.get(kind, "")
    ctx_windows: dict[str, int] = {}  # context window auto-pulled PER MODEL from the provider's /models
    try:
        if kind in ("claude", "anthropic"):
            # The Claude runtime authenticates via the Claude Code CLI login (your Claude subscription), so a
            # connection here needs no API key. With a key set we verify it against Anthropic's /v1/models;
            # without one we return the known model list (login is exercised for real only when an agent runs).
            from .claude_adapter import list_claude_models
            models = await list_claude_models(key, force=True)
        elif kind in ("copilot", "github-copilot"):
            # The Copilot runtime authenticates via the GitHub Copilot CLI login. Testing = start the CLI and
            # list its models; success means the `copilot` CLI is installed AND you're logged in.
            from .copilot_adapter import probe_copilot
            models = await probe_copilot()
        elif kind == "cursor":
            # The Cursor runtime authenticates via the cursor-agent CLI login (or an optional CURSOR_API_KEY).
            # Testing = run one real headless turn — the only probe that catches an expired headless auth.
            from .cursor_adapter import probe_cursor
            models = await probe_cursor()
        elif kind == "codex":
            # The Codex runtime authenticates via the Codex CLI login (ChatGPT/Codex subscription, shared
            # ~/.codex). Testing = run one real turn through the SDK — the only probe that exercises auth.
            from .codex_adapter import probe_codex
            models = await probe_codex()
        elif kind in _OPENAI_KINDS:
            if not base:
                return {"ok": False, "detail": "no base_url for this connection"}
            if not key and kind != "ollama":
                return {"ok": False, "detail": "no api key set"}
            probed = await _probe_openai_models(base, key)
            models = [m["id"] for m in probed]
            # Auto-fill the context window PER MODEL from the provider's /models. Storing one value
            # per model (not a single min() across the whole connection) means a small model on the connection
            # does not drag the window down for a large one — `_ctx_max()` looks up the model actually in
            # use. This goes to a SEPARATE field (`context_windows`) so it never overwrites the operator's
            # manual `context_window` override. For DeepSeek both current models report 1,048,576.
            ctx_windows = {m["id"]: int(m["context_window"]) for m in probed if m.get("context_window")}
        else:
            return {"ok": False, "detail": f"testing not supported for kind '{kind}'"}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "detail": f"{type(exc).__name__}: {str(exc)[:200]}"}
    if models:  # refresh the stored model list so the dropdowns reflect what's actually available
        prev = [m.strip() for m in str(p.get("models") or "").split(",") if m.strip()]
        models = order_models(prev, models, {m["id"] for m in probed if m.get("text_output") is False}
                              if kind in _OPENAI_KINDS else frozenset())
        p["models"] = ",".join(models)
    if kind in _OPENAI_KINDS:
        from . import provider_models
        provider_models.clear_failure(pid)  # Test re-arms the lazy pull after a cached failure
        provider_models.store(p, probed)    # per-model windows + max_output_tokens + effort levels
    if models or ctx_windows or p.get("model_meta"):
        db.put("providers", pid, p)
    # Name the window of the connection's default model, else the largest: the provider's first-listed model
    # may be a speech or guard model (Groq lists whisper first, 448 tokens), which misreads as the chat window.
    dflt = str(p.get("model") or "")
    sample = (dflt, ctx_windows[dflt]) if dflt in ctx_windows else \
        max(ctx_windows.items(), key=lambda kv: kv[1], default=None)
    detail = (f"connection OK - {len(models)} models"
              + (f", context auto {sample[1]:,} ({sample[0]})" if sample else ""))
    return {"ok": True, "detail": detail, "models": models,
            "context_window": p.get("context_window"),       # the manual override (unchanged by this call)
            "context_windows": p.get("context_windows") or {},  # auto per-model map for the UI to display
            "model_meta": p.get("model_meta") or {}}


# ---- External MCP servers — configure once, attach per-agent to native runtimes ----
@app.get("/api/mcp-servers")
async def list_mcp_servers() -> list[dict]:
    return mcp_mod.list_public()


@app.post("/api/mcp-servers")
async def create_mcp_server(body: McpServerBody) -> dict:
    """Create or edit (when `id` is set) an MCP server. Secrets (env/headers) persist server-side only."""
    return mcp_mod.create(body.model_dump(exclude_none=True))


@app.delete("/api/mcp-servers/{sid}")
async def delete_mcp_server(sid: str) -> dict:
    mcp_mod.delete(sid)
    return {"ok": True}


@app.post("/api/mcp-servers/{sid}/test")
async def test_mcp_server(sid: str) -> dict:
    """Connect + list_tools — the operator's 'does IDA/Burp actually work?' preflight (returns tool names)."""
    from .state import MCP_SERVERS
    cfg = MCP_SERVERS.get(sid)
    if cfg is None:
        raise HTTPException(status_code=404, detail="mcp server not found")
    return await mcp_mod.probe(cfg)


from fastapi import Header as _BridgeHeader  # noqa: E402 — used only by the agent-tool bridge below


@app.post("/api/session/{sid}/agent-tool")
async def agent_tool_bridge(sid: str, body: dict,
                            x_bridge_token: str | None = _BridgeHeader(default=None)) -> dict:
    """Internal localhost bridge: the Cursor/Codex runtimes' helper POSTs a pipeline tool call {tool, args}
    here, and we route it to the live agent's handle_tool — which runs the same callbacks + publishes the
    same finding/data events as every other runtime. This is how a Cursor or Codex agent (whose only native
    tools are shell/file) records findings/data, validates, and spawns. Only a live bridge session accepts it,
    and only with that session's per-session token (X-Bridge-Token, baked into its helper) — otherwise any
    local process could post findings/flags as any session."""
    from . import bridge_auth
    from .cursor_adapter import CursorAgent
    from .codex_adapter import CodexAgent
    from .live_agents import get as live_get
    if not bridge_auth.check(sid, x_bridge_token):
        raise HTTPException(status_code=401, detail="missing or invalid bridge token for this session")
    agent = live_get(sid)
    if not isinstance(agent, (CursorAgent, CodexAgent)):
        raise HTTPException(status_code=404, detail="no live cursor/codex session with that id")
    return await agent.handle_tool(str(body.get("tool", "")), body.get("args") or {})


def _settings_with_shells() -> dict:
    # The shell facts are DERIVED (not persisted): every selectable shell with {kind, available, path, python,
    # workspace_path_example}, so the UI only offers installed ones, plus the default + enabled list.
    from . import operator_shell as _opsh
    rep = _opsh.shells_report()
    from . import notify as _notify
    from . import research as _research
    from . import claude_auth as _claude_auth
    # The notification webhook URL, the research keys and the Claude token are secrets: the API returns only
    # whether each is set.
    return {**SETTINGS, "notify": _notify.public_view(SETTINGS), "research": _research.public_view(SETTINGS),
            "claude": _claude_auth.public_view(SETTINGS),
            "shells": rep["available"],
            "shell_default": rep["default"],
            "enabled_shells": [s["kind"] for s in rep["shells"]]}


@app.get("/api/settings")
async def get_settings() -> dict:
    return _settings_with_shells()


@app.put("/api/settings")
async def update_settings(body: SettingsBody) -> dict:
    if body.tier_count is not None:
        SETTINGS["tier_count"] = body.tier_count
    if body.tiers is not None:
        SETTINGS["tiers"] = body.tiers
    if body.auto_compact is not None:
        SETTINGS["auto_compact"] = body.auto_compact
    if body.auto_compact_at is not None:
        SETTINGS["auto_compact_at"] = max(0.5, min(0.95, body.auto_compact_at))
    if body.terminal_cmd is not None:
        SETTINGS["terminal_cmd"] = body.terminal_cmd.strip()
    if body.conclude_fallback is not None:
        SETTINGS["conclude_fallback"] = body.conclude_fallback
    if body.lessons_enabled is not None:
        SETTINGS["lessons_enabled"] = body.lessons_enabled
    if body.prices is not None:
        SETTINGS["prices"] = body.prices
    if body.auto_resume_on_restart is not None:
        SETTINGS["auto_resume_on_restart"] = body.auto_resume_on_restart
    if body.powershell_tool is not None:
        SETTINGS["powershell_tool"] = body.powershell_tool
    # agent_shells (`SettingsBody.agent_shells: list[str] | None`), read with getattr so an older schema
    # without the field is still safe. Unknown values → 422.
    shells = getattr(body, "agent_shells", None)
    if shells is not None:
        from . import operator_shell as _opsh
        valid = {"auto", *_opsh.AGENT_SHELL_KINDS}
        cleaned = [str(s).strip().lower() for s in shells if str(s).strip()]
        bad = [s for s in cleaned if s not in valid]
        if bad:
            raise HTTPException(status_code=422, detail=f"unknown shell(s): {', '.join(bad)} "
                                f"(allowed: {', '.join(sorted(valid))})")
        SETTINGS["agent_shells"] = cleaned or ["auto"]
    notify_patch = getattr(body, "notify", None)
    if notify_patch is not None:
        from . import notify as _notify
        try:
            SETTINGS["notify"] = _notify.merge_update(SETTINGS.get("notify"), notify_patch)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
    research_patch = getattr(body, "research", None)
    if research_patch is not None:
        from . import research as _research
        try:
            SETTINGS["research"] = _research.merge_update(SETTINGS.get("research"), research_patch)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
    claude_patch = getattr(body, "claude", None)
    if claude_patch is not None:
        from . import claude_auth as _claude_auth
        try:
            SETTINGS["claude"] = _claude_auth.merge_update(SETTINGS.get("claude"), claude_patch)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
    db.put("settings", "singleton", SETTINGS)
    return _settings_with_shells()


@app.post("/api/settings/notify/test")
async def test_notification() -> dict:
    """Send one test message to the configured webhook (even while notifications are switched off)."""
    from . import notify as _notify

    msg = _notify.build_message("test", "", title="Test notification from sonata",
                                detail="If you can read this, notifications reach you.")
    return await _notify.send(msg, force=True)


async def _restore_state() -> None:  # startup — called by `_lifespan` (defined above `app`)
    """Rehydrate the structural state from SQLite so the app comes back as it was left.
    Live agent sessions are NOT restored (a killed agent process can't resume); only the
    durable entities are. Knowledge-store data is restored implicitly: it lives in files on disk."""
    for p in db.all("pentests"):
        p.setdefault("status", "active")  # records predating guided setup are active (launchable) by default
        PENTESTS[p["id"]] = p
    for b in db.all("blueprints"):
        BLUEPRINTS[b["id"]] = b
    for pr in db.all("providers"):
        PROVIDERS[pr["id"]] = pr
    mcp_mod.load()  # external MCP servers
    s = db.get("settings", "singleton")
    if s:
        SETTINGS.update(s)
    # Persisted transcripts: lift the event seq above the highest one ever recorded, so agents
    # started AFTER this restart get fresh, larger seqs (else the client's monotonic dedup, primed from the
    # replayed old transcript, would silently drop their events). Then start the background writer.
    bases = [_outputs_dir(p) for p in PENTESTS.values()] + [transcripts.dir_for(p) for p in PENTESTS.values()]
    bus.bump_seq_to(transcripts.restore_seq(bases))
    transcripts.start()


async def _flush_transcripts() -> None:  # shutdown — called by `_lifespan` (defined above `app`)
    """Drain the transcript writer so a graceful stop loses nothing queued."""
    await transcripts.flush()


# ---- Real Claude agents (claude-agent-sdk) + human-in-the-loop ----


# Findings + knowledge rows are persisted as FILES under each pentest's workspace.
# These helpers resolve a pid → its data dir for the file store.


def _base_for(pid: str) -> str | None:
    pentest = PENTESTS.get(pid)
    return _outputs_dir(pentest) if pentest is not None else None


@app.get("/api/pentests/{pid}/findings")
async def list_findings(pid: str) -> list[dict]:
    base = _base_for(pid)
    return knowledge.list_findings(base) if base else []


@app.post("/api/pentests/{pid}/findings")
async def create_finding(pid: str, body: FindingPatch) -> dict:
    """Operator-created finding (manual entry, written to the findings/ dir like agent ones)."""
    base = _base_for(pid)
    if base is None:
        raise HTTPException(status_code=404, detail="pentest not found")
    return knowledge.write_finding(base, {**body.model_dump(exclude_none=True), "source_role": "operator"})


@app.put("/api/pentests/{pid}/findings/{fid}")
async def update_finding(pid: str, fid: str, body: FindingPatch) -> dict:
    base = _base_for(pid)
    row = knowledge.update_finding(base, fid, body.model_dump(exclude_none=True)) if base else None
    if row is None:
        raise HTTPException(status_code=404, detail="finding not found")
    return row


@app.delete("/api/pentests/{pid}/findings/{fid}")
async def delete_finding(pid: str, fid: str) -> dict:
    base = _base_for(pid)
    return {"ok": bool(base) and knowledge.delete_item(base, fid)}


@app.post("/api/pentests/{pid}/pause-spawning")
async def pause_spawning(pid: str, body: PauseBody) -> dict:
    """Toggle the per-pentest spawn pause. When on, agents can't auto-spawn — the operator drives
    the pipeline manually (e.g. validating findings one at a time)."""
    from .orchestration import set_spawn_paused
    set_spawn_paused(pid, body.on)  # sets + persists + publishes the spawn_paused event
    return {"ok": pid in PENTESTS, "spawn_paused": body.on}


@app.post("/api/pentests/{pid}/auto-proceed")
async def set_auto_proceed(pid: str, body: PauseBody) -> dict:
    """Toggle the phase gate: off (default) = agents ask before each phase; on = hands-off cascade."""
    if pid in PENTESTS:
        PENTESTS[pid]["auto_proceed"] = body.on
        db.put("pentests", pid, PENTESTS[pid])
    return {"ok": pid in PENTESTS, "auto_proceed": body.on}


@app.post("/api/pentests/{pid}/overseer-intercept")
async def set_overseer_intercept(pid: str, body: PauseBody) -> dict:
    """Toggle whether a live overseer intercepts agents' questions. On (default): agent ask_user is forwarded
    to the overseer to answer on the operator's behalf. Off: questions go straight to the operator."""
    if pid in PENTESTS:
        PENTESTS[pid]["overseer_intercept"] = body.on
        db.put("pentests", pid, PENTESTS[pid])
    return {"ok": pid in PENTESTS, "overseer_intercept": body.on}


# ---- Orchestrator mode (orchestrator.py) ----
@app.get("/api/pentests/{pid}/orchestrator")
async def get_orchestrator(pid: str) -> dict:
    """The orchestrator's state for the operator UI: {enabled, decision_timeout_s, gates_helpers, queue,
    proposals (pending), decisions (recent), state_note}."""
    from . import orchestrator as _orch
    from . import budget as _budget
    if pid not in PENTESTS:
        raise HTTPException(status_code=404, detail="pentest not found")
    ov = None
    from .live_agents import find_by_kind as _fbk, is_paused as _ip, is_stopped as _ist
    ag = _fbk(pid, "overseer")
    live = paused = stopped = False
    if ag is not None:
        ov = ag.session_id
        live = True
        paused = _ip(ov)
        stopped = _ist(ov)
    over = _budget.orchestrator_over_budget(pid, PENTESTS[pid])
    status = _orch.status(pid, PENTESTS[pid], live=live, paused=paused, stopped=stopped, over_budget=over)
    limit = _budget.limits(PENTESTS[pid]).orchestrator_token_budget
    budget_blk = {"used": int(round(_budget.orchestrator_used(pid))), "limit": limit,
                  "state": _budget.orchestrator_state(pid, PENTESTS[pid])}
    return {"session_id": ov, "status": status, "budget": budget_blk,
            **_orch.snapshot(pid, PENTESTS[pid])}


@app.post("/api/pentests/{pid}/orchestrator/proposals/{proposal_id}/decide")
async def decide_orchestrator_proposal(pid: str, proposal_id: str, body: OrchestratorDecideBody) -> dict:
    """Operator decide/override of a pending spawn proposal (same actions as the orchestrator's tool)."""
    from .orchestration import resolve_proposal
    if pid not in PENTESTS:
        raise HTTPException(status_code=404, detail="pentest not found")
    res = await resolve_proposal(PENTESTS[pid], proposal_id, body.decision, by="operator",
                                 reason=body.reason or "", role=body.role, brief=body.brief,
                                 target=body.target, model=body.model, handover_to=body.handover_to)
    if res.get("error"):
        raise HTTPException(status_code=422, detail=res["error"])
    return res


@app.post("/api/pentests/{pid}/orchestrator/settings")
async def set_orchestrator_settings(pid: str, body: OrchestratorSettingsBody) -> dict:
    """Toggle orchestrator mode / decision timeout on a running pentest. Turning the mode OFF flushes every
    pending proposal through the normal pipeline rule (auto_proceed) so nothing is left stranded."""
    from . import orchestrator as _orch
    from .orchestration import resolve_proposal
    if pid not in PENTESTS:
        raise HTTPException(status_code=404, detail="pentest not found")
    was_on = bool(PENTESTS[pid].get("orchestrator_mode"))
    if body.orchestrator_mode is not None:
        PENTESTS[pid]["orchestrator_mode"] = bool(body.orchestrator_mode)
    if body.orchestrator_decision_timeout_s is not None:
        PENTESTS[pid]["orchestrator_decision_timeout_s"] = body.orchestrator_decision_timeout_s
    db.put("pentests", pid, PENTESTS[pid])
    flushed = []
    if was_on and body.orchestrator_mode is False:
        for prop in _orch.pending_proposals(pid):
            res = await resolve_proposal(PENTESTS[pid], prop["id"], "auto_proceed", by="operator",
                                         reason="orchestrator mode turned off — proceeding by the normal rule")
            flushed.append({"proposal_id": prop["id"], "ok": bool(res.get("ok"))})
    return {"ok": True, "orchestrator_mode": PENTESTS[pid].get("orchestrator_mode"),
            "orchestrator_decision_timeout_s": PENTESTS[pid].get("orchestrator_decision_timeout_s"),
            "flushed": flushed}


@app.post("/api/pentests/{pid}/findings/{fid}/validate")
async def validate_finding_endpoint(pid: str, fid: str) -> dict:
    """Operator-launched validator scoped to ONE finding (the 'validate' button) — lets the user spawn
    validators one after another, independent of the auto-chain / pause state."""
    pentest = PENTESTS.get(pid)
    if pentest is None:
        raise HTTPException(status_code=404, detail="pentest not found")
    base = _outputs_dir(pentest)
    f = next((x for x in knowledge.list_findings(base) if x["id"] == fid), None)
    if f is None:
        raise HTTPException(status_code=404, detail="finding not found")
    context = (
        f"Validate this SPECIFIC finding (id={f['id']}): \"{f['title']}\" [{f['severity']}] at "
        f"{f.get('location') or '?'}.\nDetail: {(f.get('detail') or '')[:500]}\n"
        f"Build a safe proof of concept to confirm or refute it, record evidence with record_data, then "
        f"call validate_finding('{f['id']}', status, reproduction)."
    )
    model = next((a.get("model") for a in pentest.get("agents", []) if a.get("role") == "validator"), None)
    info = await _launch_agent(
        pentest, role_key="validator", name=f"validator: {f['title'][:34]}",
        context=context, model=model, parent_id=None, depth=0,
    )
    return {**info, "pentest_id": pid}


# ---- Pentest data (the file-backed knowledge store / blackboard) ----


@app.get("/api/pentests/{pid}/transcript")
async def get_transcript(pid: str, request: Request, since: int | None = None, before: int | None = None,
                         limit: int | None = None, session_id: str | None = None,
                         full: bool = False) -> Response:
    """The pentest's recorded event stream. The frontend replays events through the same fold that
    builds the live UI. Flush first so queued writes are on disk.

    Paging keeps a page load / reconnect from shipping the whole multi-MB file. It is OPT-IN, so the
    bare endpoint keeps returning the legacy whole-file JSON array (the frontend's existing contract):
    * no paging param (and no `full`) → the legacy whole-file JSON array (unchanged behaviour).
    * `full=true` → the legacy whole-file JSON array, explicitly.
    * any of `since` / `before` / `limit` / `session_id` present → the paged envelope {events, first_seq,
      last_seq, has_more, sessions}: `since=<seq>` only newer events (WebSocket reconnect gap-fill);
      `before=<seq>&session_id=<sid>` older content events of one session (scroll-back), `limit` per page; no
      bound given → a BOUNDED initial payload (every session's lifecycle/meta events + last usage + the last N
      content events per session, so the agent tree + state rebuild).
    The response is gzipped when the client accepts it. A byte-offset index (built incrementally) means paging
    never re-parses the whole file."""
    base = _base_for(pid)
    if base is None:
        return Response(content=b"[]", media_type="application/json")
    await transcripts.flush()
    base = transcripts.base_for(pid, base) or base  # stable app-owned location (legacy: <outputs>/)
    accepts_gzip = "gzip" in (request.headers.get("accept-encoding") or "").lower()

    paged = since is not None or before is not None or limit is not None or session_id is not None
    if full or not paged:
        body = await asyncio.to_thread(transcripts.read_raw_json_array, base)
        return _maybe_gzip(body, accepts_gzip)

    payload = await asyncio.to_thread(
        transcripts.paged, base, since=since, before=before, limit=limit, session_id=session_id)
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    return _maybe_gzip(body, accepts_gzip)


def _maybe_gzip(body: bytes, accepts_gzip: bool) -> Response:
    """gzip the JSON body when the client accepts it (a multi-MB transcript compresses heavily)."""
    if accepts_gzip and len(body) > 1024:
        import gzip as _gzip
        return Response(content=_gzip.compress(body, 5), media_type="application/json",
                        headers={"Content-Encoding": "gzip", "Vary": "Accept-Encoding"})
    return Response(content=body, media_type="application/json")


@app.get("/api/pentests/{pid}/tool-output/{ref:path}")
async def get_full_tool_output(pid: str, ref: str) -> Response:
    """The FULL text of a tool result whose UI copy was truncated. `ref` is the `full_ref` on the
    tool_result event (`<session_id>:<call_id>`). 404 if it was never stored or has been evicted (the stored
    copy is a bounded, ephemeral convenience — the spilled file under the workspace is the durable copy)."""
    from . import tool_output as _to
    text = _to.get_full_output(ref)
    if text is None:
        raise HTTPException(status_code=404, detail="output not available (evicted or never stored)")
    return Response(content=text, media_type="text/plain; charset=utf-8")


@app.get("/api/pentests/{pid}/data")
async def list_data(pid: str) -> list[dict]:
    base = _base_for(pid)
    return knowledge.list_data(base) if base else []


@app.post("/api/pentests/{pid}/data")
async def create_data(pid: str, body: DataBody) -> dict:
    """Operator-created knowledge row. Does NOT broadcast — the acting client updates locally
    (broadcasting a synthetic "operator" session would auto-register a phantom terminal window)."""
    base = _base_for(pid)
    if base is None:
        raise HTTPException(status_code=404, detail="pentest not found")
    return knowledge.write_data(
        base,
        kind=body.kind,
        title=body.title,
        body=body.body,
        location=(body.location or ""),
        tags=body.tags or [],
        source_role="operator",
    )


@app.put("/api/pentests/{pid}/data/{eid}")
async def update_data(pid: str, eid: str, body: DataBody) -> dict:
    base = _base_for(pid)
    row = knowledge.update_data(base, eid, body.model_dump(exclude_none=True)) if base else None
    if row is None:
        raise HTTPException(status_code=404, detail="data entry not found")
    return row  # no broadcast — acting client updates locally (see create_data)


@app.delete("/api/pentests/{pid}/data/{eid}")
async def delete_data(pid: str, eid: str) -> dict:
    base = _base_for(pid)
    return {"ok": bool(base) and knowledge.delete_item(base, eid)}


def _mode_first_stage(mode: str) -> str:
    from . import preflight
    stages = preflight._PIPELINES.get((mode or "pentest").strip().lower(), preflight._PIPELINES["pentest"])
    return stages[0] if stages else ""


def _guard_launch(pentest: dict, role_key: str | None, *, force: bool, parent_id: str | None) -> None:
    """Refuse an operator launch of a DRAFT engagement, and run the static preflight on a FIRST-STAGE root
    launch — a 409 with the failing checks unless `force`. Child spawns (parent_id set) and non-first-stage
    seats are not gated (the first stage's preflight already covered the engagement)."""
    pid = pentest.get("id")
    stored = PENTESTS.get(pid or "")
    if stored is None:
        return  # ad-hoc / unsaved launch (e.g. a bare chat) — nothing to gate against
    if stored.get("status", "active") == "draft":
        raise HTTPException(status_code=409, detail="This engagement is a draft — finish guided setup and "
                            "activate it before launching agents.")
    if parent_id is not None:
        return  # a child spawn inherits the engagement that already passed preflight
    first = _mode_first_stage(stored.get("mode") or "pentest")
    if not role_key or role_key != first:
        return
    from . import preflight
    checks = preflight.run_static(stored)
    if not force and any(c.get("level") == "error" for c in checks):
        raise HTTPException(status_code=409, detail={
            "detail": "Preflight found blocking errors. Resolve them or launch with force=true.",
            "checks": checks, "summary": preflight.summary(checks)})


@app.post("/api/agents/claude")
async def spawn_claude(body: ClaudeAgentBody, force: bool = False) -> dict:
    pentest = PENTESTS.get(body.pentest_id or "", {"id": body.pentest_id})
    # `force` is accepted both as a query param (?force=true) and as a body field; either one bypasses.
    _guard_launch(pentest, body.role, force=(force or body.force), parent_id=body.parent_id)
    info = await _launch_agent(
        pentest,
        role_key=body.role,
        name=body.name,
        system_prompt=body.system_prompt,
        task_override=body.task,
        model=body.model,
        runtime=(body.runtime or "claude"),
        provider_id=body.provider_id,
        cwd_override=body.cwd,
        # parent_id set = a child spawned from an existing agent's window (creates a map edge via the
        # `spawned` event); None = a user-launched root (the UI adds its own window from this response).
        parent_id=body.parent_id,
        depth=0,
        mcp_ids=body.mcp_ids,
        reasoning_effort=body.reasoning_effort,
    )
    return {"id": info["id"], "name": info["name"], "pentest_id": body.pentest_id, "role": info["role"]}


@app.post("/api/sessions/{sid}/resume")
async def resume_session_endpoint(sid: str) -> dict:
    """Continue a paused session on its native runtime, bound to the same Sonata session id."""
    from .orchestration import resume_session
    return await resume_session(sid)


_RESUME_GUIDANCE = (
    "Resume the paused run. Re-read the shared board and your task notes first, account for any operator "
    "directives or target changes, then continue from the interrupted work without repeating completed steps."
)


@app.post("/api/sessions/pause-selected")
async def pause_selected_sessions(body: SessionIdsBody) -> dict:
    """Pause exactly the named live sessions. This is intentionally scoped; there is no implicit select-all."""
    results: dict[str, dict] = {}
    for sid in dict.fromkeys(body.session_ids):
        agent = get_live(sid)
        if agent is None:
            results[sid] = {"ok": False, "reason": "session is not live"}
            continue
        try:
            from .live_agents import set_paused
            set_paused(sid, True)  # DURABLE freeze: no re-feed (budget/conclude/board/watchdog) restarts it
            pause = getattr(agent, "pause", None)
            if callable(pause):
                await pause()
            else:
                await agent.interrupt()
            note = _background_note(sid)
            await bus.publish({"kind": "status", "session_id": sid, "state": "paused", **note})
            results[sid] = {"ok": True, "background_running": note.get("background_running", 0)}
        except Exception as exc:
            results[sid] = {"ok": False, "reason": f"{type(exc).__name__}: {exc}"}
    return {"ok": all(r["ok"] for r in results.values()) if results else True, "results": results}


# Per-session resume/revive serialization: without this, two concurrent revive/resume calls for one
# session both see it "not live", both reconstruct an agent, and the pentest ends up with TWO live agents for
# one id (and two _RESUME_GUIDANCE turns). A lock per session makes the check-then-spawn atomic.
_RESUME_LOCKS: dict[str, asyncio.Lock] = {}


def _resume_lock(sid: str) -> asyncio.Lock:
    lk = _RESUME_LOCKS.get(sid)
    if lk is None:
        lk = asyncio.Lock()
        _RESUME_LOCKS[sid] = lk
    return lk


async def _resume_one(sid: str, *, revive: bool) -> dict:
    """Continue a single paused/stopped session on its native runtime. `revive` un-closes a session that was
    explicitly STOPPED (the operator asked to bring it back) — otherwise a closed session is refused. Serialized
    per session and idempotent: a second concurrent call sees the session already live and refuses cleanly
    instead of spawning a duplicate agent or re-injecting the resume guidance."""
    from .orchestration import resume_session
    from .live_agents import set_paused, is_paused
    async with _resume_lock(sid):
        handle = resume_store.get(sid)
        if handle and handle.get("closed"):
            if not revive:
                return {"ok": False, "reason": "session was explicitly stopped — use revive to bring it back"}
            if not (handle.get("token") or handle.get("messages")):
                return {"ok": False, "reason": "no resume handle — this session cannot be continued"}
            resume_store.save(sid, closed=False)  # lift the terminal 'stopped' flag so resume_session accepts it
        agent = get_live(sid)
        if agent is None:
            resumed = await resume_session(sid)
            if resumed.get("error"):
                return {"ok": False, "reason": resumed["error"]}
            agent = get_live(sid)
        if agent is None:
            return {"ok": False, "reason": "no usable connection — provider session could not be restored"}
        try:
            set_paused(sid, False)  # lift the durable freeze first, so the run loop leaves its pause gate
            resume = getattr(agent, "resume", None)
            if callable(resume):
                await resume()
            await agent.send(_RESUME_GUIDANCE)
            return {"ok": True}
        except Exception as exc:
            return {"ok": False, "reason": f"{type(exc).__name__}: {exc}"}


def _spawn_paused_map(session_ids) -> dict:
    """The current `spawn_paused` state of every pentest that owns one of these sessions — so a resume/revive
    response lets the UI reconcile the pentest's spawn-pause without a reload."""
    out: dict[str, bool] = {}
    for sid in session_ids:
        pid = (AGENT_META.get(sid) or {}).get("pentest_id")
        if pid and pid in PENTESTS:
            out[pid] = bool(PENTESTS[pid].get("spawn_paused"))
    return out


@app.post("/api/sessions/resume-selected")
async def resume_selected_sessions(body: SessionIdsBody) -> dict:
    """Resume exactly the named paused sessions, restoring native provider sessions when the app restarted.
    A session that was explicitly STOPPED is refused here — use revive-selected to bring one of those back.
    `spawn_paused` reports the owning pentests' current spawn-pause state (unchanged here — use resume-all to
    also lift a pentest's spawn pause)."""
    ids = list(dict.fromkeys(body.session_ids))
    results = {sid: await _resume_one(sid, revive=False) for sid in ids}
    return {"ok": all(r["ok"] for r in results.values()) if results else True, "results": results,
            "spawn_paused": _spawn_paused_map(ids)}


@app.post("/api/sessions/revive-selected")
async def revive_selected_sessions(body: SessionIdsBody) -> dict:
    """Bring STOPPED sessions back: un-close each, restore its provider/own-loop conversation and continue it.
    This is the explicit operator action behind the 'Resume' control for stopped agents — it reuses the
    persisted resume handle (native token or own-loop message history), so the window picks up where it left
    off instead of starting a blank agent. `spawn_paused` reports the owning pentests' current state."""
    ids = list(dict.fromkeys(body.session_ids))
    results = {sid: await _resume_one(sid, revive=True) for sid in ids}
    return {"ok": all(r["ok"] for r in results.values()) if results else True, "results": results,
            "spawn_paused": _spawn_paused_map(ids)}


@app.post("/api/pentests/{pid}/resume-all")
async def resume_all_sessions(pid: str) -> dict:
    """Lift a whole pentest's freeze: un-pause EVERY paused session it owns (live ones and, after a
    restart, persisted-paused ones) AND clear the pentest's `spawn_paused` so agents may auto-spawn again.
    The inverse of the per-pentest effect of pause-all. Publishes the spawn_paused event via set_spawn_paused."""
    from .orchestration import set_spawn_paused
    from .live_agents import is_paused
    # Every session of this pentest that is frozen: live-and-paused, or persisted-paused after a restart.
    sids = [sid for sid, m in AGENT_META.items() if m.get("pentest_id") == pid
            and (is_paused(sid) or resume_store.is_paused_persisted(sid))]
    results = {sid: await _resume_one(sid, revive=False) for sid in dict.fromkeys(sids)}
    set_spawn_paused(pid, False)
    return {"ok": pid in PENTESTS, "resumed": results,
            "spawn_paused": False, "pentest_id": pid}


@app.post("/api/permissions/{request_id}")
async def resolve_permission(request_id: str, body: DecisionBody) -> dict:
    ok = broker.resolve(
        request_id,
        {"allow": bool(body.allow), "message": body.message, "answer": body.answer},
    )
    return {"ok": ok}


# ---- Assistants: REAL quick chat + overseer (LiveAgent-backed, conversational) ----


@app.post("/api/assistants")
async def create_assistant(body: AssistantBody) -> dict:
    return await launch_assistant(body)


@app.post("/api/sessions/{sid}/message")
async def session_message(sid: str, body: SessionMessageBody) -> dict:
    """Send a follow-up turn to any live session (agent / chat / overseer).
    With interrupt=True, halt the current turn first and process this message next."""
    agent = get_live(sid)
    if agent is None:
        return {"ok": False, "reason": "session is not live"}
    # Record the operator's turn into the durable transcript (the RAW text, not the overseer's state-wrapped
    # form) so the user side of the conversation survives a refresh/restart. The live client already shows it
    # optimistically, so it renders this only on replay (see the store's user_text handling).
    await bus.publish({"kind": "user_text", "session_id": sid, "text": body.text,
                       "context": body.context,
                       "pentest_id": getattr(agent, "pentest_id", None)})
    # A question of this session is WAITING for the operator (ask_user, a setup consent question): the message IS
    # the answer. Queuing it as a new turn instead left the agent blocked on the question — and a setup session
    # ended without the operator's answer ever reaching it.
    if not body.interrupt and body.context is None:
        from .state import OPEN_QUESTIONS

        open_q = [r for r in OPEN_QUESTIONS.get(sid, []) if broker.is_pending(r)]
        OPEN_QUESTIONS[sid] = open_q
        if open_q and broker.resolve(open_q[-1], {"allow": True, "message": None, "answer": body.text}):
            return {"ok": True, "answered": open_q[-1]}
    text = body.text
    if body.context is not None:
        context_label = "live pentest state and attached context" if agent.kind == "overseer" else "operator-attached pentest context"
        text = f"[{context_label}]\n{json.dumps(body.context)}\n\nOperator: {body.text}"
    from .live_agents import is_paused
    held = is_paused(sid)
    await agent.send(text)  # queued; the run loop's pause gate HOLDS it until resume (delivered in order, once)
    if held:
        # A message typed to a paused agent is HELD, not run. Tell the UI so it can show it queued
        # instead of appearing to do nothing. Event shape: {"kind":"message_held","session_id","pentest_id"}.
        await bus.publish({"kind": "message_held", "session_id": sid,
                           "pentest_id": getattr(agent, "pentest_id", None),
                           "message": "session is paused — your message is held and will be delivered on resume."})
    elif body.interrupt:
        await agent.interrupt()
    return {"ok": True}


@app.post("/api/sessions/{sid}/command")
async def session_command(sid: str, body: CommandBody) -> dict:
    """Slash commands for a live session. `compact`/`clear`/`fork` are real on the OpenAI runtime (we own the
    message history); other runtimes manage context internally, so those return a friendly 'not supported'."""
    agent = get_live(sid)
    if agent is None:
        return {"ok": False, "reason": "session is not live"}
    cmd = (body.cmd or "").strip().lower()
    if cmd == "fork":
        if not isinstance(agent, OpenAIAgent):
            return {"ok": False, "reason": "fork (history clone) is only supported on the OpenAI runtime"}
        if getattr(agent, "_in_turn", False):  # cloning a mid-turn list would hand the child a dangling tool_call
            return {"ok": False, "reason": "the agent is mid-turn — pause it first, then fork"}
        nid = uuid.uuid4().hex[:12]
        child = agent.fork(nid)
        register_live(cancel_pending_on_stop(child))  # stop cancels its pending HITL requests, like every path
        pentest = PENTESTS.get(agent.pentest_id or "")
        if pentest is not None:
            transcripts.bind(nid, agent.pentest_id, _outputs_dir(pentest))
        await bus.publish({
            "kind": "spawned", "session_id": nid, "name": f"{agent.role}-fork", "role": agent.role,
            "session_kind": "agent", "parent_id": sid, "handover": "forked conversation", "handover_refs": [],
            "model": child.model, "runtime": "openai", "provider_id": None, "pentest_id": agent.pentest_id,
        })
        asyncio.create_task(child.start(None))  # resumes from the cloned history; awaits your next message
        return {"ok": True, "id": nid}
    if hasattr(agent, "command"):
        return await agent.command(cmd, body.arg)  # type: ignore[attr-defined]
    return {"ok": False, "reason": f"/{cmd} is not supported on the {getattr(agent, 'runtime', '?')} runtime"}


@app.post("/api/sessions/{sid}/interrupt")
async def session_interrupt(sid: str) -> dict:
    agent = get_live(sid)
    if agent is not None:
        await agent.interrupt()
        await bus.publish({"kind": "status", "session_id": sid, "state": "paused"})
        # Say so in the transcript: without it a paused agent just went quiet and looked broken.
        await bus.publish({"kind": "note", "session_id": sid, "message": PAUSED_NOTE})
    return {"ok": agent is not None}


@app.post("/api/sessions/{sid}/exec")
async def session_exec(sid: str, body: dict) -> dict:
    """Operator command-runner: run a shell command the OPERATOR typed in this window's terminal pane, in
    the agent's workspace, streaming its output into the same event bus (name 'operator'). Fire-and-forget —
    it streams live; stop it with /exec-stop. Runs concurrently with the agent (separate process)."""
    from . import operator_shell
    agent = get_live(sid)
    meta = AGENT_META.get(sid) or {}
    cwd = getattr(agent, "cwd", None) if agent is not None else None
    if not cwd:  # window whose agent already ended: fall back to the pentest's working dir
        pt = PENTESTS.get(meta.get("pentest_id") or "") or {}
        cwd = pt.get("working_dir") or None
    command = str((body or {}).get("command", ""))
    if not command.strip():
        return {"ok": False, "reason": "empty command"}
    asyncio.create_task(operator_shell.run(sid, command, cwd, meta.get("pentest_id"), bus.publish))
    return {"ok": True}


@app.post("/api/sessions/{sid}/exec-stop")
async def session_exec_stop(sid: str) -> dict:
    """Kill the operator command running in this window's terminal (process tree) — the mid-run stop."""
    from . import operator_shell
    return {"ok": await operator_shell.stop(sid)}


@app.post("/api/sessions/{sid}/open-terminal")
async def session_open_terminal(sid: str) -> dict:
    """Open a REAL interactive terminal (Windows Terminal / cmd) in this agent's workspace — for top/vim/etc.
    the streaming runner can't handle. Localhost only, on the operator's own machine."""
    from . import operator_shell
    agent = get_live(sid)
    meta = AGENT_META.get(sid) or {}
    cwd = getattr(agent, "cwd", None) if agent is not None else None
    if not cwd:
        cwd = (PENTESTS.get(meta.get("pentest_id") or "") or {}).get("working_dir") or None
    ok, detail = operator_shell.open_terminal(cwd, SETTINGS.get("terminal_cmd"))
    return {"ok": ok, "detail": detail}


@app.post("/api/sessions/{sid}/revert")
async def session_revert(sid: str, body: RevertBody) -> dict:
    """Revert a live own-loop session back to a checkpoint's history (only when idle — reverting mid-turn
    would desync the in-flight request; the operator should pause first)."""
    agent = get_live(sid)
    if not isinstance(agent, OpenAIAgent):
        return {"ok": False, "reason": "revert is only supported on a live OpenAI-runtime session"}
    if getattr(agent, "_in_turn", False):
        return {"ok": False, "reason": "session is mid-turn — pause it first, then revert"}
    pentest = PENTESTS.get(agent.pentest_id or "")
    if pentest is None:
        return {"ok": False, "reason": "pentest not found for this session"}
    snap = checkpoints.load(_outputs_dir(pentest), body.checkpoint_id)
    if snap is None:
        raise HTTPException(status_code=404, detail="checkpoint not found")
    agent.restore(snap)
    await bus.publish({"kind": "assistant_text", "session_id": sid,
                       "text": f"\n[reverted to checkpoint {body.checkpoint_id} — "
                       f"{snap.get('msg_count', '?')} messages restored]\n", "delta": True})
    return {"ok": True, "msg_count": snap.get("msg_count")}


@app.post("/api/sessions/{sid}/model")
async def session_model(sid: str, body: ModelBody) -> dict:
    agent = get_live(sid)
    if agent is not None:
        await agent.set_model(body.model)
    handle = resume_store.get(sid)
    if handle is not None:
        resume_store.save(sid, model=body.model or "")
    return {"ok": agent is not None or handle is not None, "model": body.model}


_EFFORTS = ("none", "minimal", "low", "medium", "high", "xhigh", "max")


def _reasoning_patch(body: ReasoningBody) -> dict:
    """The fields the request actually carried → {reasoning_effort?: str|None, thinking?: bool|None}.
    Absent fields are not touched; an explicit null clears. Unknown effort values are a 422."""
    out: dict = {}
    if "reasoning_effort" in body.model_fields_set:
        eff = (body.reasoning_effort or "").strip().lower() or None
        if eff is not None and eff not in _EFFORTS:
            raise HTTPException(status_code=422, detail=f"reasoning_effort must be one of {', '.join(_EFFORTS)} or null")
        out["reasoning_effort"] = eff
    if "thinking" in body.model_fields_set:
        out["thinking"] = body.thinking
    return out


@app.post("/api/sessions/{sid}/reasoning")
async def session_reasoning(sid: str, body: ReasoningBody) -> dict:
    """Per-session override of reasoning effort and/or the thinking toggle, mirroring the model setter.
    Body {reasoning_effort?, thinking?}: an absent field is unchanged, null clears it back to the seat /
    connection default. Applies live to an own-loop session (from its next model call) and persists on the
    resume handle. `applied` is false for a runtime that does not take these (Claude/Copilot/Codex/Cursor)."""
    patch = _reasoning_patch(body)
    agent = get_live(sid)
    handle = resume_store.get(sid)
    applied = False
    if isinstance(agent, OpenAIAgent):
        if "reasoning_effort" in patch:
            agent.reasoning_effort = patch["reasoning_effort"]
        if "thinking" in patch:
            agent.thinking = patch["thinking"]
        applied = True
    if handle is not None:
        save: dict = {}
        if "reasoning_effort" in patch:
            save["reasoning_effort"] = patch["reasoning_effort"] or ""
        if "thinking" in patch:
            save["thinking"] = patch["thinking"] if patch["thinking"] is not None else ""
        if save:
            resume_store.save(sid, **save)
            handle = resume_store.get(sid) or handle
    if isinstance(agent, OpenAIAgent):
        eff, th = agent.reasoning_effort, agent.thinking
    else:
        h = handle or {}
        eff = h.get("reasoning_effort") or None
        th = h.get("thinking") if isinstance(h.get("thinking"), bool) else None
    return {"ok": applied or handle is not None, "reasoning_effort": eff, "thinking": th, "applied": applied}


@app.post("/api/providers/{pid}/reasoning")
async def set_provider_reasoning(pid: str, body: ReasoningBody) -> dict:
    """Per-connection DEFAULT reasoning effort / thinking toggle (same body rules as the session endpoint).
    New own-loop sessions on this connection start with it; a roster seat's effort and a per-session
    override take precedence."""
    p = PROVIDERS.get(pid)
    if p is None:
        raise HTTPException(status_code=404, detail="connection not found")
    p.update(_reasoning_patch(body))
    db.put("providers", pid, p)
    return {"ok": True, **_provider_public(p)}  # carries reasoning_effort + thinking (and the rest of the record)


@app.post("/api/sessions/{sid}/auto")
async def session_auto(sid: str, body: AutoBody) -> dict:
    set_auto_approve(sid, body.on)
    return {"ok": True}


@app.post("/api/sessions/{sid}/stop")
async def session_stop(sid: str, cascade: bool = True) -> dict:
    """Explicit stop is terminal (use revive to bring a session back). By default it CASCADES to every agent
    this session spawned; `?cascade=false` stops only this one. `stopped` lists the sessions actually stopped."""
    stopped = await _stop_sessions([sid], cascade=cascade)
    return {"ok": sid in stopped, "stopped": stopped}


@app.post("/api/sessions/stop-selected")
async def stop_selected_sessions(body: StopSelectedBody) -> dict:
    """Stop exactly the named sessions and (unless `cascade` is false) the agents they spawned."""
    stopped = await _stop_sessions(body.session_ids, cascade=body.cascade)
    results = {sid: ({"ok": True} if sid in stopped else {"ok": False, "reason": "session is not live"})
               for sid in dict.fromkeys(body.session_ids)}
    return {"ok": all(r["ok"] for r in results.values()) if results else True,
            "results": results, "stopped": stopped}


ANNOUNCE_PREFIX = "\U0001F4E2 OPERATOR ANNOUNCEMENT: "


@app.post("/api/pentests/{pid}/announce")
async def announce(pid: str, body: AnnounceBody) -> dict:
    """Operator announcement. With `session_ids`: delivered live to exactly those sessions, nothing pinned.
    Without: pinned as a global OPERATOR DIRECTIVE note on the shared board AND delivered to every live
    session of the pentest. Per session: "delivered", "held" (paused — queued by the hold gate, delivered on
    resume) or "not_live"."""
    from .live_agents import _REGISTRY as _reg, is_paused, is_stopped
    if pid not in PENTESTS:
        raise HTTPException(status_code=404, detail="pentest not found")
    text = (body.text or "").strip()
    if not text:
        raise HTTPException(status_code=422, detail="text must not be empty")
    pinned = False
    if body.session_ids is None:
        base = _base_for(pid)
        try:
            pinned = bool(base) and knowledge.write_data(
                base, kind="note", title="OPERATOR DIRECTIVE: " + text.split("\n")[0][:120], body=text,
                location="", tags=[], source_role="operator") is not None
        except Exception:
            log.exception("pinning the operator directive failed (pentest=%s)", pid)
        # ORCHESTRATOR MODE: an announce-to-all is also an operator_directive the orchestrator must act on
        # (highest queue priority).
        try:
            from . import orchestrator as _orch
            if _orch.enabled(PENTESTS.get(pid)):
                _orch.enqueue(pid, "operator_directive", {"text": text})
        except Exception:
            log.exception("enqueuing the operator directive failed (pentest=%s)", pid)
        targets = [a.session_id for a in list(_reg.values()) if a.pentest_id == pid]
    else:
        targets = list(dict.fromkeys(body.session_ids))
    results: dict[str, str] = {}
    for sid in targets:
        agent = get_live(sid)
        if agent is None or is_stopped(sid) or getattr(agent, "pentest_id", None) != pid:
            results[sid] = "not_live"
            continue
        msg = ANNOUNCE_PREFIX + text
        try:
            await bus.publish({"kind": "user_text", "session_id": sid, "text": msg, "context": None,
                               "pentest_id": pid})
            held = is_paused(sid)
            await agent.send(msg)
            if held:
                await bus.publish({"kind": "message_held", "session_id": sid, "pentest_id": pid,
                                   "message": "session is paused — the announcement is held and will be "
                                              "delivered on resume."})
            results[sid] = "held" if held else "delivered"
        except Exception:
            log.exception("announce delivery failed (session=%s)", sid)
            results[sid] = "not_live"
    return {"ok": True, "results": results, "pinned": pinned}


@app.websocket("/ws")
async def ws(websocket: WebSocket) -> None:
    await websocket.accept()
    q = bus.subscribe()
    usage_last: dict[str, float] = {}  # per-session last-sent time → throttle usage to ~1/s
    last_seq = 0                       # highest seq this client has been sent → resync hint
    try:
        while True:
            if q.lagged:
                # This client fell too far behind and the bus stopped feeding it (the per-subscriber queue is
                # bounded in state.EventBus). Tell it to re-sync from the last seq it has — the client refetches
                # GET /transcript?since=<last_seq> to fill the gap — then close so it reconnects for live events.
                try:
                    await websocket.send_text(stream.encode_frame(
                        [{"kind": "resync", "since": last_seq}]))
                except Exception:  # noqa: BLE001
                    pass
                await websocket.close(code=1013)
                break
            first = await q.get()
            # One frame per burst: everything already queued, adjacent text deltas merged, usage throttled.
            batch = stream.drain_nowait(q, first)
            batch = stream.throttle_usage(batch, usage_last, time.time())
            if not batch:
                continue  # the whole burst was throttled-away usage — nothing to send this tick
            for ev in batch:
                s = ev.get("seq")
                if isinstance(s, int) and s > last_seq:
                    last_seq = s
            await websocket.send_text(stream.encode_frame(batch))
    except WebSocketDisconnect:
        pass
    finally:
        bus.unsubscribe(q)


# ---- built frontend (SPA) --------------------------------------------------------------------------
# Mounted LAST, on purpose: a StaticFiles mount at "/" is greedy, so it must be registered AFTER every
# /api/* route and the /ws websocket above or it would shadow them.
#
# This is what makes a plain `pip install` usable — one process, one URL, no Node at runtime. It is
# entirely OPTIONAL: if frontend/dist doesn't exist (nobody ran `npm run build`) the API still serves
# normally and we log how to get the UI. We deliberately do NOT build the frontend at install time —
# that would force a Node toolchain onto every install and break source builds without it.
def _ui_dir() -> "Path | None":
    """The built SPA directory, if there is one. Checks an explicit override first (SONATA_UI_DIR, for
    packaged/containerised layouts), then the source checkout's frontend/dist."""
    from pathlib import Path as _P

    override = (os.environ.get("SONATA_UI_DIR") or "").strip()
    if override:
        p = _P(override)
        return p if (p / "index.html").is_file() else None
    from .cli import find_repo

    repo = find_repo()
    if repo is not None:
        p = repo / "frontend" / "dist"
        if (p / "index.html").is_file():
            return p
    return None


def _mount_ui() -> None:
    ui = _ui_dir()
    if ui is None:
        log.info("[ui] no built frontend found - API only. Build it with `npm run build` in frontend/, "
                 "or run `sonata --frontend` for the Vite dev server.")
        return

    from fastapi.responses import FileResponse
    from fastapi.staticfiles import StaticFiles

    index = ui / "index.html"

    class _SPAStatics(StaticFiles):
        """Serve built assets, but fall back to index.html for unknown paths so client-side routes
        (deep links / refresh on a sub-route) work instead of 404ing."""

        async def get_response(self, path: str, scope):  # type: ignore[override]
            response = await super().get_response(path, scope)
            if response.status_code == 404:
                response = FileResponse(index)
            # index.html names the hashed asset files of THIS build: never let a browser reuse a stale copy
            # (after an update it kept loading the previous build's CSS/JS). Hashed assets stay cacheable.
            if not path.startswith("assets/"):
                response.headers["Cache-Control"] = "no-cache"
            return response

    app.mount("/", _SPAStatics(directory=str(ui), html=True), name="ui")
    log.info("[ui] serving built frontend from %s", ui)


from .integrity_api import router as _integrity_router  # noqa: E402 — GET /api/pentests/{pid}/integrity
app.include_router(_integrity_router)  # must stay BEFORE the greedy "/" UI mount below
from .export_api import router as _export_router  # noqa: E402 — GET /api/pentests/{pid}/export[/timeline]
app.include_router(_export_router)  # report/finding export; also before the UI mount
from .target_api import cleanup_pentest as _cleanup_target_sandbox, router as _target_router  # noqa: E402
app.include_router(_target_router)  # /api/pentests/{pid}/target[/start|/stop|/restart]; before the UI mount
from .retest_api import router as _retest_router  # noqa: E402 — POST .../retest, GET .../coverage
app.include_router(_retest_router)  # before the UI mount
from .usage_api import router as _usage_router  # noqa: E402 — GET /api/pentests/{pid}/usage
app.include_router(_usage_router)  # before the UI mount
from .lessons_api import router as _lessons_router  # noqa: E402 — GET/PUT/DELETE /api/lessons[/{id}]
app.include_router(_lessons_router)  # before the UI mount
from .autonomy_api import router as _autonomy_router  # noqa: E402 — GET /api/pentests/{pid}/autonomy[-log]
app.include_router(_autonomy_router)  # before the UI mount
from .sandbox_api import router as _sandbox_router  # noqa: E402 — GET .../sandbox, POST .../sandbox/stop
app.include_router(_sandbox_router)  # before the UI mount
from .loot_api import router as _loot_router  # noqa: E402 — GET .../loot, DELETE .../loot/{id} (engagement-wide loot)
app.include_router(_loot_router)  # before the UI mount
from .preflight_api import router as _preflight_router  # noqa: E402 — POST /api/preflight, GET .../preflight, apply
app.include_router(_preflight_router)  # before the UI mount
from .setup_api import router as _setup_router  # noqa: E402 — POST .../activate, POST /api/pentests/setup
app.include_router(_setup_router)  # before the UI mount
from .traffic_api import router as _traffic_router  # noqa: E402 — GET .../traffic[/{eid}], POST .../replay
app.include_router(_traffic_router)  # before the UI mount

_mount_ui()
