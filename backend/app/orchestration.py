"""Agent orchestration — the one path that starts every agent, plus the spawn/overseer/ask-forward
machinery and the OpenAI-connection resolution.

Split out of main.py so the REST layer stays thin: the routes (`spawn_claude`, `create_assistant`,
`validate_finding`, the overseer control-plane) call into here. This module owns the agent lifecycle; it
imports the shared state ([state.py](state.py)) and prompt prose ([prompts.py](prompts.py)) but never
imports main, so there's no circular dependency.

Key entry points:
  * `launch_agent(...)` — start a pipeline agent (user- or agent-spawned); builds role-gated options +
    file-store callbacks, scopes the child to its handed-over `refs`, runs the chosen runtime, and (for
    agent spawns / overseer launches) announces a `spawned` event. `runtime` inherits down the cascade.
  * `launch_assistant(body)` — start a quick-chat or overseer assistant session.
"""

from __future__ import annotations

import asyncio
import logging
import os
import uuid

from . import board
from . import loot as _loot
from . import agent_loot as _agent_loot
from . import agent_extra as _agent_extra
from . import agent_research as _agent_research
from . import research as _research
from . import autonomy as _autonomy
from . import budget as _budget
from . import checkpoints
from . import lessons as _lessons
from . import conclude as _conclude
from . import finding_gate
from . import envelope as _envelope
from . import mcp as mcp_mod
from . import orchestrator as _orch
from . import pacing as _pacing
from . import resume_store
from . import sandbox as _sandbox
from . import skeptic as _skeptic
from . import transcripts
from . import validation_coverage as _vc
from .claude_adapter import build_options
from .copilot_adapter import CopilotAgent
from .cursor_adapter import CursorAgent
from .codex_adapter import CodexAgent
from .db import db
from .knowledge import knowledge
from .live_agents import (
    LiveAgent,
    count_for as live_count_for,
    count_role as live_count_role,
    find_by_kind as live_find_by_kind,
    find_by_role as live_find_by_role,
    get as live_get,
    register as _register_live,
)
from .openai_adapter import OpenAIAgent
from .permissions import broker, cancel_pending_on_stop


from .live_agents import is_stopped as _is_stopped  # noqa: E402


def register_live(agent) -> None:
    # Stopping/closing a session resolves its pending ask_user / permission requests (deny / "no answer")
    # instead of leaving the agent blocked forever on a dead session.
    _register_live(cancel_pending_on_stop(agent))
    # Lazy context-window pull: an own-loop session on a connection+model with no manual override and no
    # auto-pulled window fetches /models once in the background and applies it when it arrives.
    if isinstance(agent, OpenAIAgent) and getattr(agent, "_ctx_window", None) is None:
        from . import provider_models
        provider_models.schedule_lazy_pull(getattr(agent, "provider_id", None), getattr(agent, "model", None), agent)
from .roles import role_for
from .schemas import AssistantBody
from . import prompts
from .state import (
    AGENT_META,
    MAX_SPAWN_DEPTH,
    PENTESTS,
    PROVIDERS,
    bus,
    _data_dir,
    _dir_listing,
    _outputs_dir,
    _resolve_cwd,
)

log = logging.getLogger("pentest")

# OpenAI-compatible providers and their default API base (so the user need not type a base_url for known
# ones). Any connection whose kind is in here is selectable as an "openai" runtime.
# `gemini`/`antigravity` route through Gemini's OpenAI-compatibility layer — Google Antigravity's models ARE
# Gemini (its `agy` CLI can't be driven headless: no --output-format json + non-TTY stdout bug), so we reach
# the same models via the API and get the full own-loop (streaming, all pentest tools, pause, checkpoints).
_OPENAI_KINDS = {"openai", "deepseek", "ollama", "openai-compatible", "openrouter", "groq", "together",
                 "mistral", "gemini", "antigravity"}
_GEMINI_OPENAI_BASE = "https://generativelanguage.googleapis.com/v1beta/openai/"
_DEFAULT_BASE = {
    "openai": "https://api.openai.com/v1",
    "deepseek": "https://api.deepseek.com",
    "openrouter": "https://openrouter.ai/api/v1",
    "groq": "https://api.groq.com/openai/v1",
    "together": "https://api.together.xyz/v1",
    "mistral": "https://api.mistral.ai/v1",
    "ollama": "http://localhost:11434/v1",
    "gemini": _GEMINI_OPENAI_BASE,
    "antigravity": _GEMINI_OPENAI_BASE,  # Antigravity = Gemini models via the API
}


def make_callbacks(base: str, target_address: str | None = None, targets: list[str] | None = None,
                   source_dir: str | None = None, session_id: str | None = None,
                   pentest: dict | None = None):
    """Per-spawn file-store callbacks (persist + return the canonical row; the adapter publishes).
    A write failure must be LOGGED, not silently swallowed — otherwise a systematic failure (bad path,
    perms, YAML) would show id-less rows in the UI with nothing on disk, invisible until restart.

    `target_address` (the pentest's live target) feeds the finding_gate's SOFT provenance check so a
    validation whose evidence never touches the target can be surfaced to the operator.

    Returns (rec_finding, rec_data, val_finding, rec_checkpoint). The checkpoint writer is only handed to
    the OpenAI runtime (the others can't snapshot their SDK-owned context)."""

    def rec_finding(f: dict) -> dict | None:
        try:
            if session_id and not f.get("source_session_id"):
                f = {**f, "source_session_id": session_id}
            row = knowledge.write_finding(base, f)
            # ORCHESTRATOR MODE: a CRITICAL finding is pushed to the queue at once (urgent_record), not left
            # for the finish digest, so the orchestrator can react (e.g. chain it) immediately.
            if row and pentest is not None and _orch.enabled(pentest) \
                    and (row.get("severity") or "").lower() == "critical":
                try:
                    _orch.enqueue(pentest.get("id"), "urgent_record", {
                        "digest": f"CRITICAL finding recorded by {session_id or '?'}: "
                                  f"{row.get('title')} (id {row.get('id')}, {row.get('location') or 'n/a'})",
                        "finding_id": row.get("id")}, agent_id=session_id)
                except Exception:
                    log.exception("orchestrator urgent_record (finding) enqueue failed")
            return row
        except Exception:
            log.exception("write_finding failed (base=%s)", base)
            return None

    def rec_data(e: dict) -> dict | None:
        try:
            return knowledge.write_data(
                base,
                kind=e.get("kind", "note"),
                title=e.get("title", "untitled"),
                body=e.get("body", ""),
                location=e.get("location", ""),
                tags=e.get("tags") or [],
                source_role=e.get("source_role"),
                source_session_id=e.get("session_id") or session_id,
            )
        except Exception:
            log.exception("write_data failed (base=%s)", base)
            return None

    def val_finding(p: dict) -> dict | None:
        # The VALIDATION MOAT (finding_gate): a validator's 'validated' only sticks when it is backed by a
        # linked, non-empty evidence row with captured target output — otherwise it is downgraded to
        # 'needs-info' (the research-noise filter). poc_path is persisted too.
        try:
            evid = (p.get("evidence_id") or "").strip()
            ev_err = ""
            if finding_gate.is_http_evidence_id(evid):  # an http_request record: verify it exists + hash-checks
                ev_text, ev_err = finding_gate.http_evidence(os.path.join(base, "evidence"), evid)
            else:  # an older record_data(kind='evidence') prose row — unchanged
                ev_text = knowledge.read_body(base, evid) if evid else ""
            # Multi-target engagements: the evidence may reference ANY in-scope target (or the
            # finding's own location host), not just the primary target_address, so a finding on one
            # target is not rejected for failing to mention the primary target's host.
            loc = ""
            existing = {}
            try:
                existing = knowledge.get_finding(base, p.get("id", "")) or {}
                loc = existing.get("location") or ""
            except Exception:
                loc = ""
            hosts_override = None
            if targets:
                hosts_override = finding_gate.engagement_target_hosts(targets, loc)
            # WHITE-BOX source-backed validation: a conclusively code-proven vuln whose live PoC is blocked by
            # the environment can validate on a file:line citation when the engagement has source to cite.
            source_available = bool((source_dir or "").strip())
            status, provenance, reason = finding_gate.gate_validation(
                p.get("status") or "open", evidence_text=ev_text or "", target_address=target_address,
                evidence_error=ev_err, target_hosts_override=hosts_override,
                source_proof=bool(p.get("source_proof")), citation=str(p.get("citation") or ""),
                source_available=source_available,
                source_dir=source_dir, evidence_id=evid,
                poc_path=str(p.get("poc_path") or ""), outputs_dir=base,
                finding=existing, reproduction=str(p.get("reproduction") or ""),
            )
            patch = {
                "status": status,
                "reproduction": p.get("reproduction"),
                "poc_path": p.get("poc_path"),
                "evidence_id": evid or None,
                "provenance": provenance or None,
                "gate_reason": reason or None,
                # cited exploitable code block(s) for a source-backed validation (kept whenever provided).
                "citation": str(p.get("citation") or "").strip() or None,
                # reasoned needs-info: kept only while the finding IS needs-info ("" clears a stale reason).
                "needs_info_reason": (finding_gate.coerce_needs_info_reason(p.get("needs_info_reason")) or None)
                if status == finding_gate.NEEDS_INFO else "",
                "next_step": p.get("next_step"),
                # the validation trail credits the VALIDATOR (not the finding's author) with this verdict
                "validated_by": session_id or None,
            }
            return knowledge.update_finding(base, p.get("id", ""), patch)
        except Exception:
            log.exception("update_finding failed (base=%s)", base)
            return None

    def rec_checkpoint(snap: dict) -> dict | None:
        return checkpoints.save(base, snap)  # already logs+swallows internally

    return rec_finding, rec_data, val_finding, rec_checkpoint


# ---- OpenAI-compatible connection resolution ----
def openai_connections() -> list[dict]:
    """Configured OpenAI-compatible connections (the providers the 'openai' runtime can use)."""
    return [p for p in PROVIDERS.values() if p.get("kind") in _OPENAI_KINDS]


def effective_context_window(p: dict, model: str | None) -> int | None:
    """The context window (tokens) to hand the own-loop for THIS model. The operator's MANUAL
    override (`context_window`) wins when set; otherwise the value AUTO-pulled per model from the provider's
    /models (`context_windows[model]`); otherwise None → the adapter's built-in per-model estimate. Keeping
    manual and auto in separate fields is what stops an auto-pull from overwriting a value the operator set
    or cleared."""
    manual = p.get("context_window")
    if isinstance(manual, (int, float)) and manual and int(manual) > 0:
        return int(manual)
    auto = (p.get("context_windows") or {}).get((model or "").strip())
    if isinstance(auto, (int, float)) and auto and int(auto) > 0:
        return int(auto)
    return None


def resolve_openai_conn(provider_id: str | None, model_override: str | None) -> dict | None:
    """Resolve a provider connection to (base_url, api_key, model) for the OpenAI runtime. Falls back to
    the first usable OpenAI-compatible connection when no provider_id is given. `context_window` is resolved
    PER the chosen model (manual override → auto per-model → None)."""
    p = PROVIDERS.get(provider_id or "")
    if not p or p.get("kind") not in _OPENAI_KINDS:
        p = next((x for x in openai_connections() if x.get("api_key")), None)
    if not p:
        return None
    models = [m.strip() for m in (p.get("models") or "").split(",") if m.strip()]
    base_url = (p.get("base_url") or "").strip() or _DEFAULT_BASE.get(p.get("kind", ""))
    model = (model_override or "").strip() or (models[0] if models else None)
    return {
        "provider_id": p.get("id"),
        "base_url": base_url,
        "api_key": p.get("api_key"),
        "model": model,
        "context_window": effective_context_window(p, model),
        # Per-connection DEFAULT reasoning effort. The layering mirrors `model`: this connection
        # default is the fallback, a roster seat's own effort overrides it, and a live per-session change
        # (session reasoning endpoint) overrides that. None here → no effort sent unless a seat/session sets one.
        "reasoning_effort": (p.get("reasoning_effort") or "").strip().lower() or None,
        # Per-connection thinking toggle (True/False), None = the provider's own default.
        "thinking": p.get("thinking") if isinstance(p.get("thinking"), bool) else None,
    }


def resolve_claude_conn(provider_id: str | None) -> dict | None:
    """A ``claude``-kind connection that carries a ``base_url`` routes the CLAUDE (SDK) runtime through an
    Anthropic-compatible GATEWAY (e.g. ``https://gateway.example.com`` serving its own model ids) instead of
    the operator's ambient CLI login. Returns {base_url, api_key} for a
    gateway connection, or None (→ normal CLI login) when the connection has no base_url or isn't claude-kind."""
    p = PROVIDERS.get(provider_id or "")
    if not p or p.get("kind") != "claude":
        return None
    base_url = (p.get("base_url") or "").strip()
    if not base_url:
        return None  # CLI login (ambient) — no gateway override
    return {"provider_id": p.get("id"), "base_url": base_url, "api_key": (p.get("api_key") or "").strip() or None}


def _count_by(items: list[dict], key: str) -> dict:
    out: dict[str, int] = {}
    for it in items:
        out[it.get(key) or "?"] = out.get(it.get(key) or "?", 0) + 1
    return out


# Roles for which two LIVE agents on the SAME scope are almost always wasted duplicate work (one surface,
# one finding, one code map). reporter / ctf-coordinator have their own single-instance feed logic above;
# solver has its own swarm caps; so they are deliberately absent here.
_DEDUP_ROLES = frozenset({
    "code-analysis", "recon-explorer", "device-overview", "attack-surface-planner",
    "vulnerability-researcher", "validator", "skeptic",
})

# Pipeline-critical roles: if one of these is missing from a defined roster, that is a PREFLIGHT
# failure, not a silent spawn-time block — so they are NEVER refused here (a reporter must always be able to
# run). Any OTHER role absent from a non-empty roster is refused at the spawn point (log + event), rather than
# launched inheriting the parent's runtime.
PIPELINE_CRITICAL_ROLES = frozenset({
    "code-analysis", "recon-explorer", "device-overview", "attack-surface-planner",
    "vulnerability-researcher", "validator", "reporter", "ctf-coordinator", "solver", "retester",
})


# Per-pentest validation-attempt counter: finding_id -> attempts. In-memory (resets on restart); the
# caps are a runaway guard, not a durable ledger.
_VALIDATIONS: dict[str, dict[str, int]] = {}


def _md_int(pentest: dict, key: str, default: int) -> int:
    v = pentest.get(key)
    return v if isinstance(v, int) and v > 0 else default


def _validation_count(pid: str | None, fid: str) -> int:
    return int((_VALIDATIONS.get(pid or "") or {}).get(fid, 0))


def _bump_validation(pid: str | None, fids: list[str], n: int = 1) -> None:
    d = _VALIDATIONS.setdefault(pid or "", {})
    for f in fids:
        d[f] = d.get(f, 0) + n


# Debounced reporter feed: pid -> {"ctx": [lines], "task": task, "sid": reporter_sid}. Late
# validations are coalesced into ONE update turn instead of one per validator.
_REPORTER_FEED: dict[str, dict] = {}
REPORTER_DEBOUNCE_DEFAULT_S = 20.0


def _reporter_debounce_s(pentest: dict) -> float:
    v = pentest.get("reporter_update_debounce_s")
    try:
        f = float(v)
    except (TypeError, ValueError):
        return REPORTER_DEBOUNCE_DEFAULT_S
    return f if f >= 0 else REPORTER_DEBOUNCE_DEFAULT_S


async def _reporter_window(pid: str, delay: float) -> None:
    """The quiet window after a leading-edge feed: once it elapses, flush anything that accumulated during it
    as ONE combined update (nothing accumulated → the flush is a no-op). Reset by each feed in the window."""
    try:
        await asyncio.sleep(delay)
        await _flush_reporter_feed(pid)
    except asyncio.CancelledError:
        pass
    except Exception:
        log.exception("reporter debounce flush failed (pentest=%s)", pid)


async def _feed_reporter_debounced(pentest: dict, reporter_sid: str, ctx: str) -> None:
    """Incremental reporter feed with LEADING-EDGE delivery + trailing coalesce: the first feed in a
    quiet period is delivered right away (the reporter starts updating immediately), then a
    `reporter_update_debounce_s` window opens; further feeds arriving in that window are accumulated and sent
    as ONE combined update when it elapses (each resets the window). This avoids one (costly) reporter turn
    PER finished validator without delaying the first update."""
    pid = pentest.get("id") or ""
    delay = _reporter_debounce_s(pentest)
    st = _REPORTER_FEED.setdefault(pid, {"ctx": [], "task": None, "sid": reporter_sid})
    st["sid"] = reporter_sid
    if ctx:
        st["ctx"].append(ctx)
    if delay <= 0:  # debounce disabled → just send this one now
        await _flush_reporter_feed(pid)
        return
    t = st.get("task")
    active = t is not None and not t.done()
    if active:
        t.cancel()  # within the window: a newer validation landed → reset the quiet window, keep accumulating
    else:
        await _flush_reporter_feed(pid)  # leading edge: deliver this update immediately
    try:
        st["task"] = asyncio.get_running_loop().create_task(_reporter_window(pid, delay))
    except RuntimeError:  # no running loop (unit test calling the flush path directly)
        if active:
            await _flush_reporter_feed(pid)


async def _flush_reporter_feed(pid: str) -> None:
    st = _REPORTER_FEED.get(pid)
    if not st or not st.get("ctx"):
        return
    sid = st.get("sid")
    ctxs = st["ctx"]
    st["ctx"] = []
    st["task"] = None
    rep = live_get(sid or "")
    if rep is None or _is_stopped(sid or ""):
        return
    joined = "\n- ".join(c for c in ctxs if c)
    try:
        await rep.send(
            f"ADDITIONAL VALIDATED FINDING(S) ({len(ctxs)}) — fold these into the report so it covers ALL "
            f"validated findings (not just the first):\n- {joined}\n\nRe-read outputs/findings/ and "
            "outputs/validation/ for the complete set, then update the final report and the executive summary "
            "to include every validated finding.")
    except Exception:
        log.exception("flushing the reporter feed failed (pentest=%s)", pid)


def _validator_fids(base: str, args: dict) -> list[str]:
    """The finding ids this validator spawn is for — from its refs, else finding ids named in its context."""
    terms = [t for t in str(args.get("refs") or "").split(",") if t.strip()]
    try:
        ids = knowledge.resolve_refs(base, terms) if terms else []
        if not ids:
            ctx = str(args.get("context") or "")
            ids = [f["id"] for f in knowledge.list_findings(base) if f.get("id") and f["id"] in ctx]
    except Exception:
        ids = []
    return ids


def _finding_severities(base: str, fids: list[str]) -> list[str]:
    out = []
    for f in fids:
        try:
            row = knowledge.get_finding(base, f) or {}
        except Exception:
            row = {}
        out.append((row.get("severity") or "").strip().lower())
    return out


def _find_live_validator_for(pid: str, fids: list[str]):
    """A LIVE validator already covering one of these findings (same surface / root cause). Matched
    on its handover_refs (the finding ids it was scoped to) intersecting `fids`."""
    want = set(fids)
    if not want:
        return None
    for sid, m in list(AGENT_META.items()):
        if m.get("pentest_id") != pid or m.get("role") != "validator":
            continue
        if set(m.get("handover_refs") or []) & want and live_get(sid) is not None and not _is_stopped(sid):
            return live_get(sid)
    return None


def _validator_retry_context(base: str, fids: list[str]) -> str:
    """For a RE-validation: the previous validator's recorded verdict / evidence id / note per
    finding, so the retry builds on it instead of starting over. '' when nothing prior exists."""
    lines: list[str] = []
    for f in fids:
        try:
            row = knowledge.get_finding(base, f) or {}
        except Exception:
            continue
        if not row:
            continue
        status = row.get("status") or ""
        bits = [f"status={status}"]
        if row.get("evidence_id"):
            bits.append(f"evidence_id={row['evidence_id']}")
        if row.get("gate_reason"):
            bits.append(f"gate={row['gate_reason']}")
        if row.get("needs_info_reason"):
            bits.append(f"needs_info={row['needs_info_reason']}")
        if row.get("next_step"):
            bits.append(f"next_step={row['next_step']}")
        if len(bits) > 1:
            lines.append(f"- {f}: " + ", ".join(bits))
    if not lines:
        return ""
    return ("\n\nPRIOR VALIDATION on these findings — READ their evidence rows and build on this, do NOT start "
            "over:\n" + "\n".join(lines))


def _scope_key(refs, name, context) -> str:
    """A normalized key for what an agent is scoped to — its explicit refs first (finding/surface ids),
    else its name, else its context. Two live agents of the same role with the same key are duplicates."""
    for v in (refs, name, context):
        if isinstance(v, (list, tuple, set)):
            v = " ".join(str(x) for x in sorted(str(y) for y in v))
        s = " ".join(str(v or "").split()).lower()
        if s:
            return s[:200]
    return ""


async def launch_agent(
    pentest: dict,
    *,
    role_key: str | None,
    name: str | None = None,
    system_prompt: str | None = None,
    task_override: str | None = None,
    context: str | None = None,
    refs: str | None = None,
    model: str | None = None,
    runtime: str = "claude",
    provider_id: str | None = None,
    cwd_override: str | None = None,
    parent_id: str | None = None,
    parent_refs: list[str] | None = None,  # the parent's own handover — inherited by "narrow" roles
    depth: int = 0,
    announce: bool = False,
    mcp_ids: list[str] | None = None,
    reasoning_effort: str | None = None,    # low|medium|high — inherits down the cascade like model
    session_id: str | None = None,          # resume: reuse an existing session id → same window
    resume_token: str | None = None,        # native resume handle (codex thread / claude+copilot session / cursor chat)
    resume_messages: list | None = None,    # own-loop: the saved message history to replay
    resume: bool = False,                   # True → start idle (no fresh task); continue the prior conversation
) -> dict:
    """The one launch path for ALL agents — user-launched (spawn_claude), and agent-spawned
    (spawn_agent tool). Builds the role-gated options + file callbacks + a spawn callback for the next
    depth, starts the agent on the chosen `runtime` (claude | copilot), and (for agent-spawned children)
    announces it with a `spawned` event. `runtime` inherits down the cascade so a Copilot researcher's
    validators/reporter also run on Copilot — never silently falling back to the Claude plan."""
    session_id = session_id or uuid.uuid4().hex[:12]
    # Mode-aware: in CTF mode the researcher's spawn target becomes `solver`. Children re-enter
    # this function via the spawn callback, so resolving here threads the mode through the whole cascade.
    role_def = role_for(role_key, pentest.get("mode") or "pentest", skeptic=_skeptic.enabled(pentest))
    name = name or f"{role_def.key}-{session_id[:4]}"
    pid = pentest.get("id")

    base = _outputs_dir(pentest)  # artifacts go under <workspace>/outputs/
    cwd = _resolve_cwd(cwd_override) if cwd_override else _data_dir(pentest)
    # Register this pentest's host-side workspace roots so the inline-script gate treats writes UNDER the
    # workspace (its data dir + outputs) as safe (relative-path equivalent) instead of escalating them.
    try:
        from . import script_scan as _script_scan
        _script_scan.set_workspace_roots([r for r in (pentest.get("working_dir"), base, cwd) if r])
    except Exception:
        log.debug("set_workspace_roots failed", exc_info=True)
    transcripts.bind(session_id, pid, base)  # file this session's events under its pentest, from the first one

    # PER-ATTACK-SURFACE BOARD CHANNEL (pentest/bug-bounty only): a vulnerability-researcher +
    # the validators of its findings cooperate on ONE surface-scoped board, kept separate from other surfaces
    # so non-overlapping researchers don't cross-contaminate. A researcher opens a fresh channel (its own sid);
    # a validator (or a feedback researcher) INHERITS its parent's channel. CTF solvers are never bound → the
    # swarm keeps ONE global board (unchanged). Analysis/planner/coordinator get no board tools at all.
    if (pentest.get("mode") or "pentest") in ("pentest", "bugbounty") and role_def.key in (
            "vulnerability-researcher", "validator"):
        parent_ch = board.channel_for(parent_id) if parent_id else None
        board.bind_channel(session_id, parent_ch or session_id)

    # Per-agent PRIVATE scratch dir: each agent works under outputs/work/<role-sid>/ so agents don't
    # clobber each other's scratch files. Shared deliverables (findings/validation/knowledge) still go to the
    # shared store; cooperation is via the board, not shared scratch. Created best-effort.
    work_dir = os.path.join(base, "work", f"{role_def.key}-{session_id[:6]}")
    try:
        os.makedirs(work_dir, exist_ok=True)
    except Exception:
        work_dir = None  # fall back to the shared outputs/work in the prompt
    try:  # agents Glob outputs/findings/*.md for dedup before the first finding exists (a "does not exist" error)
        os.makedirs(os.path.join(base, "findings"), exist_ok=True)
    except Exception:
        pass
    # A custom prompt overrides the role's wording but NOT its tool grants.
    _autonomy.prepare_launch(pentest)  # autonomy level → phase gate auto-advance + policy task (no-op if supervised)
    sys_prompt = (
        prompts.scaffold(pentest, cwd, _dir_listing(cwd), runtime=runtime, work_dir=work_dir)
        + (system_prompt or role_def.prompt)
        + prompts.phase_gate(role_def, pentest)
        + _agent_extra.prompt_hints(role_def, runtime)  # one line per granted browser / propose_lesson tool
        + (_agent_research.prompt_hint(role_def, runtime)  # cve_lookup / web_search / fetch_page
           if _research.enabled_for(pentest) else "")
        + _pacing.prompt_block(pentest, role_def)  # noise profile rate flags ('' when off or no shell)
        + prompts.autonomy_note(_autonomy.level(pentest), pentest.get("standing_instructions"))  # '' if supervised
    )
    task = task_override or role_def.task

    # How much upstream data the child gets. Three tiers, narrowest first:
    #  1. the parent named SPECIFIC entries (`refs`) → exactly those, WITH bodies inlined;
    #  2. no refs but a "narrow" role (validator/researcher: works ONE item) → INHERIT the parent's refs,
    #     so a validator spawned per-finding stops receiving every finding in the pentest;
    #  3. otherwise a genuinely broad role (planner/reporter) → an INDEX of the consumed kinds (titles +
    #     ids + on-disk paths, NO bodies). It reads the few paths it needs. This replaced a ~30 KB inline
    #     dump per child, which was both a token bill and context-rot distractor load.
    ref_ids = knowledge.resolve_refs(base, [r for r in (refs or "").split(",")]) if refs else []
    inherited = False
    if not ref_ids and role_def.scope == "narrow" and parent_refs:
        ref_ids = list(parent_refs)
        inherited = True
    if ref_ids:
        # A scoped child gets a STRUCTURED, size-capped handover (finding ids + cited location +
        # bounded excerpts + what was already tried) so it relies on this instead of re-reading source.
        upstream = knowledge.handover_context(base, ref_ids)
        handover_refs = ref_ids
    else:
        upstream = knowledge.digest(base, role_def.consumes, index_only=True)
        handover_refs = knowledge.refs_for(base, role_def.consumes)  # ids for the map edge → Pentest Data
    if upstream:
        how = (
            "index of what exists — Read an entry's [path] when you need its full content"
            if not ref_ids
            else ("scoped handover inherited from your parent" if inherited else "scoped handover")
        )
        # Written by earlier agents from target content → framed as untrusted data (envelope.py).
        task += (
            f"\n\n--- upstream knowledge handed to you (from ./outputs/) · {how} ---\n"
            + _envelope.frame("upstream-knowledge", upstream)
            + "\n--- end upstream knowledge ---"
        )
    if context:  # the scoped assignment a parent handed down
        task += f"\n\n--- your specific assignment ---\n{context}\n--- end assignment ---"
    # LOOT digest: the engagement-wide credentials/secrets/flags/host-facts found on OTHER surfaces,
    # injected into every later researcher/hunter/validator so cross-surface chaining happens WITHOUT first
    # needing a read_loot call (a password found on app A must reach the researcher on app B).
    if not resume and role_def.key in _agent_loot.LOOT_ROLES:
        _ld = _loot.digest(base)
        if _ld:
            task += (f"\n\n--- loot found elsewhere in this engagement ---\n{_envelope.frame('loot', _ld)}"
                     "\n--- end loot ---")
    if not resume:  # cross-engagement lessons for analysis/planner/researcher roles ('' when none match / off)
        task += _lessons.prompt_block(pentest, role_def.key)

    rec_finding, rec_data, val_finding, rec_checkpoint = make_callbacks(base, pentest.get("target_address"), finding_gate.engagement_targets(pentest), pentest.get("working_dir"), session_id=session_id, pentest=pentest)
    # conclude fallback (conclude.py): a write through any of these marks "this turn recorded something".
    rec_finding, rec_data, val_finding = _conclude.track_callbacks(session_id, rec_finding, rec_data, val_finding)
    rec_resume = resume_store.make_recorder(session_id)  # persist the native resume token
    # External MCP servers attached to THIS agent — resolved once, translated per runtime below.
    # `mcp_ids=None` at the call site → fall back to the servers marked attach-by-default. Children inherit
    # the same effective ids (like model/runtime), so a solver's helpers keep IDA/Burp end-to-end.
    eff_mcp_ids = mcp_ids if mcp_ids is not None else mcp_mod.default_ids()
    mcp_cfgs = mcp_mod.resolve(eff_mcp_ids)
    # Children inherit this agent's model AND runtime (a haiku/copilot run stays haiku/copilot end-to-end).
    spawn_cb = make_spawn_callback(
        pentest, session_id, depth, role_def.spawns, model, runtime, provider_id, eff_mcp_ids,
        reasoning_effort, parent_refs=handover_refs)
    # Docker sandbox: is this worker contained? sandbox_strict + not containerizable → refused (fail closed).
    sbx_plan = _sandbox.worker_plan(pentest, runtime, cwd)
    if sbx_plan.refusal:
        await bus.publish({"kind": "error", "session_id": session_id, "message": sbx_plan.refusal})
        await bus.publish({"kind": "status", "session_id": session_id, "state": "done"})
        return {"id": session_id, "name": name, "role": role_def.key, "error": sbx_plan.refusal}
    if runtime == "openai":
        conn = resolve_openai_conn(provider_id, model)
        if not conn or not (conn["api_key"] and conn["base_url"] and conn["model"]):
            await bus.publish({"kind": "error", "session_id": session_id, "message": (
                "No usable OpenAI-compatible connection — add one in Settings (base_url + api_key + a model).")})
            await bus.publish({"kind": "status", "session_id": session_id, "state": "done"})
            return {"id": session_id, "name": name, "role": role_def.key, "error": "no openai connection"}
        provider_id = conn["provider_id"]
        agent = OpenAIAgent(
            session_id, bus.publish,
            system_prompt=sys_prompt, model=conn["model"], base_url=conn["base_url"], api_key=conn["api_key"], context_window=conn.get("context_window"), thinking=conn.get("thinking"), provider_id=conn.get("provider_id"),
            cwd=cwd, pentest_id=pid, role=role_def, kind="agent",
            record_finding=rec_finding, record_data=rec_data, validate_finding=val_finding,
            record_checkpoint=rec_checkpoint,
            spawn_agent=spawn_cb, on_ask_user=make_ask_forwarder(pentest),
            flag_format=pentest.get("flag_format"), flag_gate=pentest.get("flag_gate", True),
            reasoning_effort=reasoning_effort or conn.get("reasoning_effort"),  # seat override else connection default
            record_resume=rec_resume, resume_messages=resume_messages,
        )
        model = conn["model"]  # so the spawned-event + inheritance reflect the resolved model
    elif runtime == "copilot":
        agent = CopilotAgent(
            session_id, bus.publish,
            system_prompt=sys_prompt, model=model, cwd=cwd, pentest_id=pid, role=role_def, kind="agent",
            record_finding=rec_finding, record_data=rec_data, validate_finding=val_finding,
            spawn_agent=spawn_cb, on_ask_user=make_ask_forwarder(pentest),
            mcp_servers=(mcp_mod.to_copilot(mcp_cfgs) or None),
            record_resume=rec_resume, resume_token=resume_token,
        )
    elif runtime == "cursor":
        # Cursor runs on its own subscription/login; a `cursor` connection may carry an api_key (headless
        # CURSOR_API_KEY) but is optional when the CLI is logged in. The pipeline tools reach Cursor over the
        # localhost HTTP bridge (a per-agent helper dropped under <outputs>/.tools) → handle_tool.
        cur = next((x for x in PROVIDERS.values() if x.get("kind") == "cursor"), {})
        agent = CursorAgent(
            session_id, bus.publish,
            system_prompt=sys_prompt, model=model, cwd=cwd, pentest_id=pid, api_key=cur.get("api_key"),
            role=role_def, kind="agent", tools_dir=os.path.join(base, ".tools"),
            flag_format=pentest.get("flag_format"), flag_gate=pentest.get("flag_gate", True),
            record_finding=rec_finding, record_data=rec_data, validate_finding=val_finding,
            spawn_agent=spawn_cb, on_ask_user=make_ask_forwarder(pentest),
            record_resume=rec_resume, resume_token=resume_token,
        )
    elif runtime == "codex":
        # Codex runs on the operator's ambient `codex login` (ChatGPT/Codex subscription) via the official
        # openai-codex Python SDK — in-process + async, native multi-turn. A `codex` connection is optional
        # (no api_key needed). Pipeline tools reach it over the SAME localhost HTTP bridge as Cursor.
        cdx = next((x for x in PROVIDERS.values() if x.get("kind") == "codex"), {})
        agent = CodexAgent(
            session_id, bus.publish,
            system_prompt=sys_prompt, model=model, cwd=cwd, pentest_id=pid, api_key=cdx.get("api_key"),
            role=role_def, kind="agent", tools_dir=os.path.join(base, ".tools"),
            flag_format=pentest.get("flag_format"), flag_gate=pentest.get("flag_gate", True),
            record_finding=rec_finding, record_data=rec_data, validate_finding=val_finding,
            spawn_agent=spawn_cb, on_ask_user=make_ask_forwarder(pentest),
            mcp_config=(mcp_mod.to_codex(mcp_cfgs) if mcp_cfgs else None),
            reasoning_effort=reasoning_effort,
            record_resume=rec_resume, resume_token=resume_token,
        )
    else:
        extra_mcp, extra_allowed = mcp_mod.to_claude(mcp_cfgs)
        from .claude_adapter import role_max_turns
        _gw = resolve_claude_conn(provider_id)  # an Anthropic-compatible gateway, else None (CLI login)
        opts = build_options(
            session_id,
            bus.publish,
            system_prompt=sys_prompt,
            model=model,
            cwd=cwd,
            pentest_id=pid,
            role=role_def,
            max_turns=role_max_turns(role_def, pentest),
            record_finding=rec_finding,
            record_data=rec_data,
            validate_finding=val_finding,
            spawn_agent=spawn_cb,
            on_ask_user=make_ask_forwarder(pentest),
            extra_mcp=extra_mcp,
            extra_allowed=extra_allowed,
            resume=resume_token,
            effort=reasoning_effort,
            anthropic_base_url=(_gw or {}).get("base_url"),
            anthropic_api_key=(_gw or {}).get("api_key"),
        )
        agent = LiveAgent(session_id, bus.publish, opts, kind="agent", pentest_id=pid, role=role_def.key,
                          record_resume=rec_resume)
    # conclude fallback: one 'bank what you confirmed' turn after an abnormal end. In assisted/autonomous mode
    # a turn/step-cap end auto-continues ONCE first — budgets are the brake, not the per-turn cap.
    _conclude.attach(agent, role_def, continue_on_cap=_autonomy.unattended(pentest))
    # rate-limit back-off: a turn that ended on the provider's rate limit is resumed in place once the limit
    # resets (capped by the run's deadline) instead of being concluded / treated as finished (ratelimit.py).
    from . import ratelimit as _ratelimit
    _ratelimit.attach(agent, pid)
    # model safety refusal: terminal for this agent — recorded, latched as stopped (nothing re-drives it, not
    # even the conclude fallback above) and ended; the pipeline continues (refusal.py). Outermost observer.
    from . import refusal as _refusal
    _refusal.attach(agent, pid)
    register_live(agent)
    # LINEAGE: a RE-LAUNCH of an existing session (resume_session, or any re-entry that reuses the
    # session_id) carries NO parent_id / context / refs, so the second `spawned` event would blank the agent
    # map and break budget's hand-off detection (the transcript showed planner→researcher edges reset to
    # parent_id: null). Preserve the ORIGINAL spawn meta's parent_id/handover/handover_refs when this call did
    # not supply them, so re-emitting `spawned` keeps the lineage.
    _prior = AGENT_META.get(session_id)
    eff_parent = parent_id if parent_id is not None else (_prior or {}).get("parent_id")
    eff_handover = context or (_prior or {}).get("handover") or role_def.label
    eff_handover_refs = handover_refs or (_prior or {}).get("handover_refs") or []
    # A readable name is what the operator sees on the map and what the dedup guard keys on. When a spawn
    # didn't name the child, derive one from its scope (refs → context) so it isn't a nameless clone of its
    # role — preserve an explicit name / a prior one on resume.
    eff_name = (name or (_prior or {}).get("name") or "").strip()
    if not eff_name:
        hint = _scope_key(refs, None, context)
        eff_name = f"{role_def.key}: {hint[:60]}" if hint else role_def.key
    # Record the spawn metadata so the UI can reconcile this agent after a WS reconnect (the /api/sessions/live
    # snapshot reads this) — the same payload as the `spawned` event below.
    spawn_meta = {
        "session_id": session_id, "name": eff_name, "role": role_def.key, "session_kind": "agent",
        "parent_id": eff_parent, "handover": eff_handover, "handover_refs": eff_handover_refs,
        "model": model, "runtime": runtime, "provider_id": provider_id, "pentest_id": pid,
        "scope_key": _scope_key(refs, name, context),
    }
    if _prior and _prior.get("feeders"):  # keep any data-edge feeders recorded on the prior launch
        spawn_meta["feeders"] = _prior["feeders"]
    AGENT_META[session_id] = spawn_meta
    # Persist the resume config so this session can be CONTINUED on its native runtime after a
    # restart — the token/messages are filled in later by the adapter (rec_resume). Own-loop passes its
    # replay messages straight through here.
    resume_store.save(session_id, pentest_id=pid, runtime=runtime, model=model, provider_id=provider_id,
                      role=role_def.key, kind="agent", name=eff_name, mcp_ids=eff_mcp_ids,
                      reasoning_effort=reasoning_effort, messages=resume_messages,
                      # LINEAGE: persist parent + handover so a resume after restart re-announces with
                      # the original lineage (save() merges + ignores None, so this never wipes other fields).
                      parent_id=eff_parent, handover=eff_handover, handover_refs=eff_handover_refs or None)
    # Announce EVERY agent (incl. operator-launched roots, parent_id=None) — not only agent-spawned children.
    # The registration event makes the session self-describing in the transcript (correct pentest + kind on
    # replay) and is the authoritative attribution that stops a live event from a sibling pentest landing on
    # the wrong one. The client de-dups: a root it already added from the HTTP response is upgraded, not
    # duplicated. (`announce` is retained as a no-op flag for call-site readability.)
    _budget.on_launch(spawn_meta, pentest)  # accounting + effective (hierarchical) budget, before it starts
    _vc.ensure_started()  # validation coverage: sweep findings nobody handed to a validator (no-op if supervised)
    await bus.publish({"kind": "spawned", **spawn_meta})
    await _autonomy.after_launch(pentest, session_id)  # the auto_approve_risky warning note (unattended only)
    # Docker sandbox: say where this worker's effects happen (in the container, or — when it cannot be
    # containerized and the pentest is not strict — on the HOST) so the operator isn't misled.
    _sandbox.record_worker(pid, session_id, sbx_plan)
    if sbx_plan.note:
        await bus.publish({"kind": "note", "session_id": session_id, "message": sbx_plan.note})
    # MCP is wired only on the native runtimes (claude/copilot/codex). If servers were attached to a
    # cursor/openai agent, say so in its window rather than silently dropping them.
    if mcp_cfgs and runtime in ("openai", "cursor"):
        names = ", ".join(c["name"] for c in mcp_cfgs)
        await bus.publish({"kind": "note", "session_id": session_id, "message": (
            f"MCP server(s) [{names}] are not wired on the '{runtime}' runtime yet — attach them to a "
            "claude / copilot / codex agent instead. Running without MCP.")})
    if resume:
        # CONTINUE: the agent rehydrated its prior conversation from its native handle — start it
        # IDLE (no fresh role task) so it just waits for the operator's next message in the same window.
        await bus.publish({"kind": "note", "session_id": session_id,
                           "message": "session resumed — send a message to continue the conversation."})
        asyncio.create_task(agent.start(None))
    else:
        asyncio.create_task(agent.start(task))
    return {"id": session_id, "name": eff_name, "role": role_def.key}


# How many solver workers a CTF coordinator may spawn across the WHOLE run (all waves) before it must stop
# and ask the operator — the hard backstop against a swarm going in circles (concurrent count is capped
# separately, per model). Tuned small for a HITL-first run; raise for harder challenges.
MAX_SOLVER_SPAWNS = 6


def make_spawn_callback(
    pentest: dict, parent_id: str, depth: int, allowed_roles: list[str], model: str | None,
    runtime: str = "claude", provider_id: str | None = None, mcp_ids: list[str] | None = None,
    reasoning_effort: str | None = None, parent_refs: list[str] | None = None,
):
    """The spawn_agent callback handed to an agent at `depth`; its children are at depth+1.
    `allowed_roles` is the parent role's `spawns` list — the only child roles it may create.
    `model` + `runtime` + `provider_id` are the parent's, inherited by children (a cascade stays on the
    same runtime/connection — a Copilot/DeepSeek run never silently falls back to the Claude plan).
    `mcp_ids` (the parent's attached MCP servers) and `reasoning_effort` inherit too, so a solver's helpers
    keep IDA/Burp + the same effort — unless a matching roster seat pins its own."""

    # Per-role round-robin counter for the heterogeneous-swarm override (e.g. two 'solver' seats → the
    # coordinator's solvers alternate Claude / DeepSeek). Lives in the callback closure, so it persists
    # across this agent's turns/waves.
    spawn_counts: dict[str, int] = {}

    async def spawn(args: dict) -> dict | None:
        pid = pentest.get("id")
        if PENTESTS.get(pid, pentest).get("spawn_paused"):
            return {"error": (
                "The operator has PAUSED automatic spawning for this pentest. Do NOT spawn or retry — "
                "report that you are ready to hand off and stop; the operator will continue manually."
            )}
        # Per-pentest override (schemas.max_spawn_depth) wins; else the platform default. Re-read from the
        # live pentest so a mid-run change takes effect on the next spawn without a relaunch.
        _md = PENTESTS.get(pid, pentest).get("max_spawn_depth")
        depth_limit = _md if isinstance(_md, int) and _md > 0 else MAX_SPAWN_DEPTH
        if depth >= depth_limit:
            return {"error": f"Spawn depth limit ({depth_limit}) reached — STOP spawning, do not retry."}
        role = (args.get("role") or (allowed_roles[0] if allowed_roles else "")).strip()
        if role not in allowed_roles:
            return {"error": f"You may only spawn: {', '.join(allowed_roles) or '(none)'}. STOP, do not retry."}
        # ROLE-NOT-IN-ROSTER guard: with a DEFINED roster, a non-critical role absent from it is NOT
        # launched (it would inherit the parent's runtime, a silent surprise). Pipeline-critical roles missing
        # from the roster fail PREFLIGHT instead, so they are never blocked here.
        _roster = PENTESTS.get(pid, pentest).get("agents") or []
        _roster_roles = {a.get("role") for a in _roster if a.get("role")}
        if _roster_roles and role not in _roster_roles and role not in PIPELINE_CRITICAL_ROLES \
                and not args.get("_helper"):
            await bus.publish({"kind": "role_not_in_roster", "pentest_id": pid, "role": role,
                               "requested_by": parent_id})
            log.info("refusing spawn of '%s' — not in the roster (pentest=%s)", role, pid)
            return {"error": (
                f"Role '{role}' is not in this engagement's roster, so it will NOT be launched. Use a role that "
                "IS configured, or ask the operator to add a seat for it.")}
        # Shared admission (budget.admission_error): active-agent cap (finished, handed-off idle stages do NOT
        # count), runaway ceiling, budget wrap-up band. Feeding the live reporter / coordinator launches nothing,
        # so it is never refused here.
        if not (role in ("reporter", "ctf-coordinator") and live_find_by_role(pid, role) is not None):
            refused = _budget.admission_error(PENTESTS.get(pid, pentest), role)
            if refused:
                if role == "validator" and _vc.applies(PENTESTS.get(pid, pentest)):
                    refused += (" Your reported findings are NOT lost: the platform hands every unvalidated "
                                "finding to a validator automatically when a slot frees (validation coverage).")
                return {"error": refused}
        # SKEPTIC routing (skeptic.py): one skeptic per batch; no validator for a skeptic-refuted finding.
        guard = _skeptic.spawn_guard(_outputs_dir(PENTESTS.get(pid, pentest)), role, args, spawn_counts)
        if guard.get("error"):
            return {"error": guard["error"]}
        args = guard.get("args", args)
        # SOLVER SWARM CAPS — keep the swarm small and stop it circling. (1) at most ONE solver PER MODEL at
        # a time (concurrent cap = number of configured solver seats); (2) a TOTAL cap across all waves —
        # when hit, the coordinator must STOP, post a STUCK summary, and ask the operator instead of looping.
        if role == "solver":
            seats = [a for a in PENTESTS.get(pid, pentest).get("agents", [])
                     if a.get("role") == "solver" and (a.get("runtime") or "").strip()]
            max_concurrent = max(1, len(seats))
            if live_count_role(pid, "solver") >= max_concurrent:
                return {"error": (
                    f"A solver per model is already running (max {max_concurrent}). Do NOT spawn another now "
                    "— wait for one to finish, call read_board, and re-plan from what they found.")}
            n = spawn_counts.get("solver_total", 0)
            if n >= MAX_SOLVER_SPAWNS:
                return {"error": (
                    f"The swarm has already run {n} solvers without a VERIFIED flag — it is going in circles. "
                    "STOP spawning. Post a 'STUCK: <what was tried + why it failed>' note, then use ask_user "
                    "to get the operator's direction (or a missing target / credential).")}
            spawn_counts["solver_total"] = n + 1
        # ONE reporter per pentest, fed ALL findings. Validators finish asynchronously, so instead of
        # blocking late handoffs (which dropped findings from the report), FEED them to the live reporter:
        # send it the new validated finding as a follow-up turn so it folds it into the report. Only spawn a
        # reporter if none is alive (the first handoff, or after the operator closed it).
        if role == "reporter":
            # REPORTER ONCE, AFTER VALIDATION (validation_coverage.py): while the first reporter is deferred,
            # further hand-offs only add their context to it.
            p_rep = PENTESTS.get(pid, pentest)
            if _vc.is_deferred(pid):
                _vc.defer_reporter(p_rep, {}, (args.get("context") or "").strip(), parent_id)
                return {"queued": True, "deferred": True, "role": "reporter", "message": (
                    "The final reporter starts once validation of every finding has settled; your hand-off was "
                    "added to it. Do NOT retry — finish your summary.")}
            rep = live_find_by_role(pid, "reporter")
            if rep is not None and _is_stopped(rep.session_id):
                rep = None  # stopping: do not feed it (and do not resume it below — its handle is closed)
            # EXACTLY ONE reporter per pentest. Two validators finishing at different times would otherwise
            # each spawn one (the first may already have gone idle/exited when the second finishes). If a
            # reporter was launched earlier but is no longer live, RESUME it and feed it rather than spawning
            # a second — so the map + report stay single-reporter.
            prior = None
            if rep is None:
                prior = next((sid for sid, m in AGENT_META.items()
                              if m.get("pentest_id") == pid and m.get("role") == "reporter"), None)
                if prior and not _is_stopped(prior):
                    try:
                        await resume_session(prior)
                        rep = live_get(prior)
                    except Exception:
                        log.exception("resuming the prior reporter failed (pentest=%s)", pid)
                        rep = None
            if rep is not None:
                ctx = (args.get("context") or "another finding has been validated").strip()
                # DEBOUNCED incremental update: rather than one reporter turn PER finished validator,
                # coalesce late validations into ONE update turn.
                await _feed_reporter_debounced(PENTESTS.get(pid, pentest), rep.session_id, ctx)
                # Record + announce the data edge (this validator → the reporter) so the map shows the data
                # path from EVERY validator, not just the one that spawned the reporter.
                meta = AGENT_META.get(rep.session_id)
                if meta is not None and parent_id and parent_id not in meta.setdefault("feeders", []):
                    meta["feeders"].append(parent_id)
                await bus.publish({"kind": "handoff", "session_id": rep.session_id,
                                   "from_id": parent_id, "pentest_id": pid})
                return {"id": rep.session_id, "name": "reporter", "role": "reporter",
                        "queued": True}
            # The FIRST reporter of the pentest: if validation has not settled yet (validators working, or
            # findings that can still be handed to one), defer it — it launches once, with every hand-off.
            if rep is None and not prior and _vc.applies(p_rep) and not _vc.settled(p_rep, exclude=parent_id):
                _vc.defer_reporter(p_rep, {
                    "name": args.get("name"), "refs": args.get("refs"), "model": model, "runtime": runtime,
                    "provider_id": provider_id, "mcp_ids": mcp_ids, "reasoning_effort": reasoning_effort,
                    "parent_id": parent_id, "parent_refs": parent_refs, "depth": depth + 1,
                }, (args.get("context") or "").strip(), parent_id)
                return {"queued": True, "deferred": True, "role": "reporter", "message": (
                    "Validation is still running on other findings, so the final reporter will start once it has "
                    "settled (your hand-off is included). Do NOT retry — finish your summary.")}
        # ONE live CTF coordinator per run, kept alive to re-plan the swarm. A solver reporting back spawns
        # role="ctf-coordinator" → FEED the live coordinator a follow-up turn (don't spawn a duplicate), so
        # the loop continues: solver finishes → coordinator re-reads the board → dispatches the next wave.
        if role == "ctf-coordinator":
            coord = live_find_by_role(pid, "ctf-coordinator")
            if coord is not None and not _is_stopped(coord.session_id):
                ctx = (args.get("context") or "a solver finished its angle").strip()
                try:
                    await coord.send(
                        "SOLVER REPORT — a swarm worker finished. Re-read the board "
                        "(outputs/overview/notes/*.md for new FACT / DEAD-END notes), then decide the next "
                        "move: dispatch fresh solvers for the best un-tried angles, retire dead ends, or STOP "
                        f"if a flag is VERIFIED. If the swarm is stuck or needs a decision, ask the operator.\n{ctx}"
                    )
                except Exception:
                    log.exception("feeding the live ctf-coordinator failed (pentest=%s)", pid)
                meta = AGENT_META.get(coord.session_id)
                if meta is not None and parent_id and parent_id not in meta.setdefault("feeders", []):
                    meta["feeders"].append(parent_id)
                await bus.publish({"kind": "handoff", "session_id": coord.session_id,
                                   "from_id": parent_id, "pentest_id": pid})
                return {"id": coord.session_id, "name": "ctf-coordinator", "role": "ctf-coordinator",
                        "queued": True}
        # VALIDATOR FAN-OUT: cap validators, batch per surface, and hand new findings to a validator
        # already covering that surface instead of spawning a clone. Validators were 52-56% of input tokens.
        p_live = PENTESTS.get(pid, pentest)
        if role == "validator":
            base = _outputs_dir(p_live)
            fids = _validator_fids(base, args)
            # (a) nothing left to prove: every finding this spawn is for is already VALIDATED — typically a
            # duplicate report that the store merged into an existing, validated finding (knowledge.write_finding).
            if fids and not args.get("_decided") and all(
                    (knowledge.get_finding(base, f) or {}).get("status") == "validated" for f in fids):
                return {"error": (
                    f"finding(s) {', '.join(fids)} are already VALIDATED (a duplicate report is merged into the "
                    "existing finding, not validated again) — no validator is needed. Do NOT spawn one; continue "
                    "with your other work.")}
            # (e) wrap-up band: only validators for a critical/high finding start now.
            if _budget.in_wrapup_band(p_live) and fids:
                if not any(s in ("critical", "high") for s in _finding_severities(base, fids)):
                    return {"error": (
                        "Pentest is in the budget WRAP-UP band — only validators for CRITICAL/HIGH findings "
                        "start now. Record/validate what you have and summarise; do NOT spawn or retry.")}
            # (c) max_validations_per_finding: a third attempt needs an operator/orchestrator decision.
            mvpf = _md_int(p_live, "max_validations_per_finding", 2)
            over = [f for f in fids if _validation_count(pid, f) >= mvpf]
            if over and not args.get("_decided"):
                return {"error": (
                    f"finding(s) {', '.join(over)} already had {mvpf} validation attempt(s) — a further attempt "
                    "needs an operator/orchestrator decision, not an automatic re-spawn. Do NOT retry; record "
                    "what you have and move on.")}
            # (b) hand to an existing live validator on this surface rather than spawning a clone.
            existing = _find_live_validator_for(pid, fids)
            if existing is not None and not _orch.enabled(p_live):
                retry = _validator_retry_context(base, fids)
                try:
                    await existing.send(
                        "ADDITIONAL FINDING(S) TO VALIDATE on the surface you already own — work through these "
                        f"too, sharing your auth/session/setup: {', '.join(fids) or (args.get('context') or '')}"
                        + retry)
                except Exception:
                    log.exception("handing findings to the existing validator failed (pentest=%s)", pid)
                _bump_validation(pid, fids)
                meta = AGENT_META.get(existing.session_id)
                if meta is not None and parent_id and parent_id not in meta.setdefault("feeders", []):
                    meta["feeders"].append(parent_id)
                merged = sorted(set((meta or {}).get("handover_refs") or []) | set(fids)) if meta else fids
                if meta is not None:
                    meta["handover_refs"] = merged
                await bus.publish({"kind": "handoff", "session_id": existing.session_id,
                                   "from_id": parent_id, "pentest_id": pid})
                return {"id": existing.session_id, "name": "validator", "role": "validator", "queued": True,
                        "handed_to_existing": True}
            # (c) max_validators_per_parent: cap the number of LIVE validators one researcher spawns.
            cap_pp = _md_int(p_live, "max_validators_per_parent", 2)
            if parent_id:
                live_pp = sum(1 for sid, m in AGENT_META.items()
                              if m.get("pentest_id") == pid and m.get("role") == "validator"
                              and m.get("parent_id") == parent_id and live_get(sid) is not None
                              and not _is_stopped(sid))
                if live_pp >= cap_pp:
                    return {"error": (
                        f"You already have {cap_pp} validator(s) running — do NOT spawn another. Batch the "
                        "remaining findings for one surface into ONE validator (pass all their ids), or wait for "
                        "a running validator to finish and hand it the next batch.")}
            # (d) a retry carries the previous validator's notes/evidence; and record the attempt(s).
            if fids:
                retry = _validator_retry_context(base, fids)
                if retry:
                    args = {**args, "context": (str(args.get("context") or "").rstrip() + retry)}
                args.setdefault("_batch_fids", fids)
                if existing is not None:  # orchestrator mode: suggest the handover target in the proposal
                    args.setdefault("_suggested_handover_to", existing.session_id)
                _bump_validation(pid, fids)
        # (c) optional per-role live-agent cap (max_agents_per_role), any role.
        _mapr = (p_live.get("max_agents_per_role") or {}) if isinstance(p_live.get("max_agents_per_role"), dict) else {}
        if role in _mapr:
            try:
                cap_r = int(_mapr[role])
            except (TypeError, ValueError):
                cap_r = 0
            if cap_r > 0 and live_count_role(pid, role) >= cap_r:
                return {"error": (
                    f"Per-role cap reached: {cap_r} '{role}' agent(s) already live. Do NOT spawn another — wait "
                    "for one to finish or hand the work to a live one.")}
        # DUPLICATE-SPAWN GUARD: don't launch a second agent of a pipeline role onto work a LIVE sibling is
        # already doing (same role + same scope). This keeps black-box fan-out (enumeration → source → analysis
        # → chain) from spawning clones that redo each other's work. Scope = explicit refs, else name, else
        # context; an empty scope collides only with another empty-scope agent of that role (e.g. two whole-
        # target code-analysis). Distinct refs/surfaces/findings differ, so legitimate parallel work is allowed.
        # Only LIVE siblings count — a finished agent's scope is free to revisit (e.g. re-validate later).
        if role in _DEDUP_ROLES:
            cand = _scope_key(args.get("refs"), args.get("name"), args.get("context"))
            for sid, m in AGENT_META.items():
                if (m.get("pentest_id") == pid and m.get("role") == role
                        and m.get("scope_key", "") == cand and live_get(sid) is not None):
                    return {"error": (
                        f"A {role} is ALREADY LIVE on this exact scope ({cand or 'the whole target'}). "
                        "Do NOT spawn a duplicate — it would redo the same work. Wait for it to finish and "
                        "read_board / read its output, or scope a new agent to DIFFERENT work (other refs, "
                        "surface, or finding).")}
        # Per-role runtime (HETEROGENEOUS SWARM): the operator can put MULTIPLE roster seats on the same role
        # with different runtimes — e.g. two 'solver' seats (Claude + DeepSeek). The coordinator's solvers
        # then ROUND-ROBIN across those engines, so the swarm is genuinely heterogeneous. A single seat → that
        # runtime; no configured seat → inherit the PARENT's runtime (never a silent fallback — only an
        # explicit roster runtime overrides). NB: the provenance flag gate only fires on the openai/own-loop
        # runtime, so a Claude solver's flag is recorded ungated; a DeepSeek solver's flag is gated.
        c_model, c_runtime, c_provider, c_mcp, c_effort = model, runtime, provider_id, mcp_ids, reasoning_effort
        seats = [a for a in PENTESTS.get(pid, pentest).get("agents", [])
                 if a.get("role") == role and (a.get("runtime") or "").strip()]
        if seats:
            i = spawn_counts.get(role, 0)
            seat = seats[i % len(seats)]
            spawn_counts[role] = i + 1
            c_runtime = seat["runtime"].strip()
            c_model = seat.get("model") or None
            c_provider = seat.get("provider_id")
            if seat.get("mcp_ids") is not None:  # a roster seat may pin its own MCP servers
                c_mcp = seat.get("mcp_ids")
            if seat.get("reasoning_effort") is not None:  # a roster seat may pin its own effort
                c_effort = seat.get("reasoning_effort") or None
        # ORCHESTRATOR MODE (orchestrator.py): the spawn does NOT happen here — it becomes a PROPOSAL the
        # orchestrator decides. The requesting agent does not block: it gets {queued: True} and carries on. The
        # proposal carries the full launch spec so it can be relaunched on approval without a live closure.
        # (Helper subagents pass _helper=True and skip this unless orchestrator_gates_helpers is set.)
        _p_live = PENTESTS.get(pid, pentest)
        if _orch.enabled(_p_live) and not (args.get("_helper") and not _orch.gates_helpers(_p_live)):
            # A stage the orchestrator SKIPPED is satisfied-by-decision: no agent is spawned for it (downstream
            # stages, which are agent-driven, still run). Don't even create a proposal.
            if _orch.is_stage_skipped(pid, role):
                return {"queued": False, "skipped": True, "role": role, "message": (
                    f"The orchestrator has SKIPPED the '{role}' stage — it is satisfied by decision, so no "
                    "agent is spawned for it. Do NOT retry; continue with the rest of your work.")}
            # A validator proposal carries the BATCH of finding ids + a SUGGESTED existing validator to
            # hand them to, so the orchestrator can approve a batched handover in one decision.
            _batch = args.get("_batch_fids")
            _sugg = args.get("_suggested_handover_to")
            prop = _orch.create_proposal(
                pid, role=role, brief=str(args.get("context") or ""),
                target=str(args.get("target") or args.get("refs") or "") or None,
                requested_by=parent_id or "", proposer=parent_id or "", reason="agent spawn request",
                refs=args.get("refs"),
                model=c_model, runtime=c_runtime, provider_id=c_provider,
                extra={"name": args.get("name"), "parent_id": parent_id, "parent_refs": parent_refs,
                       "depth": depth + 1, "mcp_ids": c_mcp, "reasoning_effort": c_effort,
                       **({"batch_finding_ids": _batch} if _batch else {}),
                       **({"suggested_handover_to": _sugg} if _sugg else {})})
            schedule_proposal_timeout(_p_live, prop["id"])
            return {"queued": True, "proposal_id": prop["id"], "role": role, "message": (
                "Spawn PROPOSED to the orchestrator — it decides whether to approve, modify, reject, or hand "
                "over to a live agent. Do NOT wait or retry; continue other work and record what you handed off.")}
        try:
            # Pacing (app/budget.py): unpaced → launches now; max_concurrent / spawn_delay_s → may QUEUE (FIFO).
            return await _budget.admit_spawn(PENTESTS.get(pid, pentest), parent_id, role, args.get("name"), lambda _sid: launch_agent(
                pentest, role_key=role, name=args.get("name"), context=args.get("context"),
                refs=args.get("refs"), model=c_model, runtime=c_runtime, provider_id=c_provider,
                parent_id=parent_id, parent_refs=parent_refs, depth=depth + 1, mcp_ids=c_mcp,
                reasoning_effort=c_effort, session_id=_sid,
            ))
        except Exception:
            log.exception("spawn_agent failed (pentest=%s)", pid)
            return {"error": "spawn failed (internal error)"}

    return spawn


def set_spawn_paused(pid: str | None, on: bool) -> None:
    """Single source of truth for a pentest's `spawn_paused` flag. Sets it, persists it, and
    PUBLISHES a `spawn_paused` bus event so the UI updates without a reload — whatever path changed it
    (pause-all, stop-all, the pause-spawning endpoint, resume-all, or the overseer's pause_spawning tool).
    The publish is scheduled (fire-and-forget) so this stays a plain sync call usable from the overseer's
    synchronous control callbacks and from the async REST handlers alike.
    Event shape: {"kind": "spawn_paused", "pentest_id": <id>, "spawn_paused": <bool>}."""
    if not pid or pid not in PENTESTS:
        return
    PENTESTS[pid]["spawn_paused"] = bool(on)
    db.put("pentests", pid, PENTESTS[pid])
    try:
        asyncio.ensure_future(bus.publish(
            {"kind": "spawn_paused", "pentest_id": pid, "spawn_paused": bool(on)}))
    except RuntimeError:  # no running loop (sync test context) — the flag is still set + persisted
        pass


# ==========================================================================================================
# ORCHESTRATOR MODE — proposal resolution, timeout fallback, finish digest, helper subagents, event tap.
# ==========================================================================================================
_LAST_TEXT: dict[str, str] = {}  # sid -> last assistant text (the finish digest's "final summary")


def _depth_of(sid: str | None) -> int:
    """Walk AGENT_META parent links to this session's spawn depth (root = 0). Bounded to avoid a cycle hang."""
    d = 0
    cur = sid
    seen: set[str] = set()
    while cur and cur not in seen:
        seen.add(cur)
        parent = (AGENT_META.get(cur) or {}).get("parent_id")
        if not parent:
            break
        d += 1
        cur = parent
        if d > 64:
            break
    return d


def _depth_limit(pentest: dict) -> int:
    md = pentest.get("max_spawn_depth")
    return md if isinstance(md, int) and md > 0 else MAX_SPAWN_DEPTH


async def _inform_requester(pentest: dict, prop: dict, text: str) -> None:
    """Tell the agent that PROPOSED a spawn how its proposal was resolved (if it is still live). Only the proposer:
    a platform-made proposal (validation coverage, the watchdog, a retest) notifies nobody — its `requested_by`
    is attribution, and that session never asked for the spawn. Proposals stored before `proposer` existed fall
    back to requested_by for an agent's own spawn request only."""
    if "proposer" in prop:
        rid = prop.get("proposer") or ""
    else:
        rid = prop.get("requested_by") if prop.get("reason") == "agent spawn request" else ""
    agent = live_get(rid or "")
    if agent is None or _is_stopped(rid or ""):
        return
    try:
        await agent.send(f"[orchestrator] {text}")
    except Exception:
        log.exception("informing the spawn requester failed (session=%s)", rid)


async def _relaunch_from_spec(pentest: dict, spec: dict) -> dict:
    """Launch an agent from a stored proposal spec, re-checking admission / depth (same rules as a live spawn)."""
    pid = pentest.get("id")
    role = spec.get("role") or ""
    refused = _budget.admission_error(PENTESTS.get(pid, pentest), role)
    if refused:
        return {"error": refused}
    depth = int(spec.get("depth") or 0)
    if depth >= _depth_limit(PENTESTS.get(pid, pentest)):
        return {"error": f"Spawn depth limit ({_depth_limit(PENTESTS.get(pid, pentest))}) reached."}
    return await _budget.admit_spawn(
        PENTESTS.get(pid, pentest), spec.get("parent_id"), role, spec.get("name"),
        lambda _sid: launch_agent(
            PENTESTS.get(pid, pentest), role_key=role, name=spec.get("name"), context=spec.get("context"),
            refs=spec.get("refs"), model=spec.get("model"), runtime=spec.get("runtime") or "claude",
            provider_id=spec.get("provider_id"), parent_id=spec.get("parent_id"),
            parent_refs=spec.get("parent_refs"), depth=depth, mcp_ids=spec.get("mcp_ids"),
            reasoning_effort=spec.get("reasoning_effort"), session_id=_sid))


async def resolve_proposal(pentest: dict, proposal_id: str, decision: str, *, by: str = "orchestrator",
                           reason: str = "", role: str | None = None, brief: str | None = None,
                           target: str | None = None, model: str | None = None,
                           handover_to: str | None = None) -> dict:
    """Decide a pending spawn proposal and ACT: approve/modify/auto_proceed → launch; handover → deliver the
    brief to a live session; reject → nothing launched. Used by the orchestrator's tool, the operator-override
    API, and the timeout fallback. Idempotent: a proposal already decided returns an error."""
    pid = pentest.get("id")
    res = _orch.decide_proposal(pid, proposal_id, decision, by=by, reason=reason, role=role, brief=brief,
                                target=target, model=model, handover_to=handover_to)
    if res is None:
        return {"error": "unknown or already-decided proposal"}
    if res.get("action") == "error":
        return {"error": res.get("reason")}
    prop = res.get("proposal") or {}
    if res["action"] == "reject":
        # FINAL REPORTER GUARANTEE: the engagement must always produce a report. A rejected reporter proposal
        # is still launched (the orchestrator can shape it, but it cannot cancel the deliverable).
        if prop.get("role") == "reporter":
            log.info("reporter proposal %s rejected — launching it anyway (final reporter guaranteed)", proposal_id)
            launched = await _relaunch_from_spec(PENTESTS.get(pid, pentest), prop.get("spec") or {})
            await _inform_requester(PENTESTS.get(pid, pentest), prop,
                                    "your reporter spawn was rejected, but a final report is guaranteed — it was "
                                    "launched anyway.")
            return {"ok": "error" not in launched, "decision": "reject-but-reporter-guaranteed",
                    "proposal_id": proposal_id, **launched}
        await _inform_requester(PENTESTS.get(pid, pentest), prop,
                                f"your spawn of '{prop.get('role')}' was rejected: {reason}. Do not retry it.")
        return {"ok": True, "decision": "reject", "proposal_id": proposal_id}
    if res["action"] == "handover":
        # Fall back to the batched-validation SUGGESTED target when the orchestrator approves a
        # handover without naming one (the proposal already carried the existing validator to hand to).
        sid = res.get("session_id") or (prop.get("spec") or {}).get("suggested_handover_to")
        agent = live_get(sid or "")
        if agent is None or _is_stopped(sid or ""):
            # the handover target is gone — fall back to launching the spec so the work still happens.
            launched = await _relaunch_from_spec(PENTESTS.get(pid, pentest), prop.get("spec") or {})
            return {"ok": "error" not in launched, "decision": "handover-fallback-launch", **launched}
        try:
            await agent.send("[orchestrator handover] Take on this work instead of a new agent being spawned:\n"
                             + (res.get("brief") or prop.get("brief") or ""))
        except Exception:
            log.exception("orchestrator handover delivery failed (session=%s)", sid)
            return {"error": "handover delivery failed"}
        await _inform_requester(PENTESTS.get(pid, pentest), prop,
                                f"your spawn of '{prop.get('role')}' was handed to live agent {sid}.")
        return {"ok": True, "decision": "handover", "session_id": sid, "proposal_id": proposal_id}
    # approve / modify / auto_proceed
    launched = await _relaunch_from_spec(PENTESTS.get(pid, pentest), res.get("spec") or {})
    if launched.get("error"):
        return {"ok": False, "decision": decision, "error": launched["error"], "proposal_id": proposal_id}
    await _inform_requester(PENTESTS.get(pid, pentest), prop,
                            f"your spawn of '{(res.get('spec') or {}).get('role')}' was "
                            + ("auto-proceeded (timeout)" if by == "timeout" else f"{decision}d")
                            + f" → agent {launched.get('id')}.")
    return {"ok": True, "decision": decision, "by": by, **launched, "proposal_id": proposal_id}


def schedule_proposal_timeout(pentest: dict, proposal_id: str) -> None:
    """Fallback so the engagement can't stall: a proposal undecided after orchestrator_decision_timeout_s
    auto-proceeds by the normal pipeline rule (logged decided_by=timeout). timeout=0 → never. While the
    pentest's spawning is paused, it waits (no timeout proceeds)."""
    pid = pentest.get("id")
    timeout = _orch.decision_timeout_s(pentest)
    if timeout <= 0:
        return

    async def _run() -> None:
        try:
            await asyncio.sleep(timeout)
            # Wait out any spawn pause (no timeout proceeds while paused), polling until decided / unpaused.
            while PENTESTS.get(pid, pentest).get("spawn_paused"):
                prop = _orch.get_proposal(pid, proposal_id)
                if not prop or prop.get("status") != "pending":
                    return
                await asyncio.sleep(2.0)
            prop = _orch.get_proposal(pid, proposal_id)
            if not prop or prop.get("status") != "pending":
                return
            await resolve_proposal(PENTESTS.get(pid, pentest), proposal_id, "auto_proceed", by="timeout",
                                   reason="auto-proceeded (timeout) — no orchestrator decision in time")
        except asyncio.CancelledError:
            raise
        except Exception:
            log.exception("proposal timeout fallback failed (pentest=%s, proposal=%s)", pid, proposal_id)

    try:
        asyncio.ensure_future(_run())
    except RuntimeError:
        pass  # no running loop (sync test context) — tests drive the fallback via resolve_proposal directly


def build_finish_digest(base: str, session_id: str, *, summary: str = "", next_ask: str = "",
                        body_cap: int = 300) -> str:
    """One compact digest for an agent that finished: its final summary + every finding / loot / data entry it
    authored this session (ids, titles, severity/kind, target; bodies truncated; secrets referenced by id and
    MASKED) + what it asked for next. Records are already saved — this is review after the fact."""
    from . import loot as _loot
    meta = AGENT_META.get(session_id) or {}
    lines = [f"AGENT FINISHED — {meta.get('name') or session_id} (role {meta.get('role') or '?'}, session "
             f"{session_id})"]
    if summary.strip():
        lines.append("Final summary: " + summary.strip()[:600])
    findings = [f for f in knowledge.list_findings(base) if f.get("source_session_id") == session_id]
    if findings:
        lines.append(f"Findings authored ({len(findings)}):")
        for f in findings:
            lines.append(f"  - [{f.get('severity')}] {f.get('title')} (id {f.get('id')}, status "
                         f"{f.get('status')}, {f.get('location') or 'n/a'})")
    data = [d for d in knowledge.list_data(base) if d.get("source_session_id") == session_id]
    if data:
        lines.append(f"Data authored ({len(data)}):")
        for d in data:
            body = (d.get("body") or "").replace("\n", " ")[:body_cap]
            lines.append(f"  - [{d.get('kind')}] {d.get('title')} (id {d.get('id')}): {body}")
    loot_rows = [r for r in _loot.list_loot(base, reveal=False) if r.get("source_session_id") == session_id]
    if loot_rows:
        lines.append(f"Loot captured ({len(loot_rows)}) — values MASKED, read by id with read_loot:")
        for r in loot_rows:
            lines.append(f"  - [{r.get('kind')}] {r.get('title')} = {r.get('value')} (id {r.get('id')}; "
                         f"from {r.get('where_found') or 'n/a'})")
    if next_ask.strip():
        lines.append("Asked for next: " + next_ask.strip()[:400])
    # Everything after the header is the agent's own words / records → framed as untrusted data (envelope.py).
    return lines[0] + ("\n" + _envelope.frame("agent-report", "\n".join(lines[1:])) if len(lines) > 1 else "")


# ---- helper subagents (spawn_subagent) ----
HELPER_MAX_ACTIVE = 3    # default concurrent helpers per parent agent
HELPER_MAX_TOTAL = 6     # default concurrent helpers per pentest
HELPER_WAIT_TIMEOUT_S = 90.0


def _live_helpers(pid: str | None, parent_id: str | None = None) -> int:
    from .live_agents import _REGISTRY
    return sum(1 for a in _REGISTRY.values()
               if getattr(a, "role", None) == "helper" and a.pentest_id == pid
               and (parent_id is None or (AGENT_META.get(a.session_id) or {}).get("parent_id") == parent_id))


def helper_admission_error(pentest: dict, parent_id: str | None) -> str | None:
    """Caps that gate a helper spawn: per-parent + per-pentest concurrency, max depth, shared admission."""
    pid = pentest.get("id")
    per_parent = pentest.get("helper_max_active")
    per_parent = per_parent if isinstance(per_parent, int) and per_parent > 0 else HELPER_MAX_ACTIVE
    per_pentest = pentest.get("helper_max_total")
    per_pentest = per_pentest if isinstance(per_pentest, int) and per_pentest > 0 else HELPER_MAX_TOTAL
    if _live_helpers(pid, parent_id) >= per_parent:
        return (f"Helper limit reached: you already have {per_parent} helper(s) running. Wait for one to "
                "finish before spawning another.")
    if _live_helpers(pid) >= per_pentest:
        return f"Pentest helper limit reached ({per_pentest} concurrent). Wait for a helper to finish."
    if _depth_of(parent_id) + 1 >= _depth_limit(pentest):
        return f"Spawn depth limit ({_depth_limit(pentest)}) reached — a helper cannot be spawned here."
    return _budget.admission_error(pentest, "helper")


async def _await_session_result(session_id: str, timeout: float) -> tuple[str, bool]:
    """Collect a session's assistant text until it goes done/idle (or timeout). Returns (result, timed_out).
    The caller MUST have subscribed the bus BEFORE the session started to avoid missing early output — this
    helper subscribes itself, so launch the session AFTER calling into the wrapper that uses it."""
    from .state import bus
    q = bus.subscribe()
    texts: list[str] = []
    timed_out = False
    deadline = asyncio.get_event_loop().time() + max(1.0, timeout)
    try:
        while True:
            remaining = deadline - asyncio.get_event_loop().time()
            if remaining <= 0:
                timed_out = True
                break
            try:
                ev = await asyncio.wait_for(q.get(), timeout=remaining)
            except asyncio.TimeoutError:
                timed_out = True
                break
            if ev.get("session_id") != session_id:
                continue
            if ev.get("kind") == "assistant_text":
                texts.append(ev.get("text") or "")
            elif ev.get("kind") in ("done",) or (ev.get("kind") == "status"
                                                 and ev.get("state") in ("done", "idle")):
                break
    finally:
        try:
            bus.unsubscribe(q)
        except Exception:
            pass
    return ("".join(texts)[-4000:], timed_out)


async def spawn_helper(pentest: dict, *, parent_id: str | None, task: str, context: str | None = None,
                       wait: bool = False, parent_role: str | None = None) -> dict:
    """Start a role-less HELPER subagent for a short, bounded job. It inherits the parent's runtime/
    connection (unless a 'helper' roster seat is configured), gets the standard tools but CANNOT spawn, and is
    capped by the helper_* limits. wait=True returns its final result (bounded by a timeout, then a handle);
    wait=False returns immediately and the result is delivered to the parent as a message when it finishes."""
    pid = pentest.get("id")
    task = str(task or "").strip()
    if not task:
        return {"error": "spawn_subagent needs a `task`."}
    refused = helper_admission_error(PENTESTS.get(pid, pentest), parent_id)
    if refused:
        return {"error": refused}
    # Inherit the parent's runtime/model/connection unless a 'helper' roster seat overrides.
    parent_meta = AGENT_META.get(parent_id or "") or {}
    seat = next((a for a in PENTESTS.get(pid, pentest).get("agents", [])
                 if a.get("role") == "helper" and (a.get("runtime") or "").strip()), None)
    runtime = (seat or {}).get("runtime") or parent_meta.get("runtime") or "claude"
    model = (seat or {}).get("model") if seat else parent_meta.get("model")
    provider_id = (seat or {}).get("provider_id") if seat else parent_meta.get("provider_id")
    ctx = task if not context else f"{task}\n\nContext from your parent:\n{context}"
    depth = _depth_of(parent_id) + 1
    budget_note = ("\n[You have a small token/step budget — be fast and specific.]")

    async def _launch(_sid: str | None) -> dict:
        return await launch_agent(
            PENTESTS.get(pid, pentest), role_key="helper", name=f"helper-{(parent_meta.get('role') or 'agent')}",
            context=ctx + budget_note, model=model, runtime=runtime, provider_id=provider_id,
            parent_id=parent_id, depth=depth, session_id=_sid)

    if not wait:
        res = await _budget.admit_spawn(PENTESTS.get(pid, pentest), parent_id, "helper", None, _launch)
        sid = res.get("id") if isinstance(res, dict) else None
        if sid and parent_id:
            asyncio.ensure_future(_deliver_helper_result(pentest, parent_id, sid))
        return {"ok": "error" not in (res or {}), "handle": sid, "role": "helper",
                "message": "Helper started; its result will be delivered to you as a message when it finishes.",
                **(res or {})}
    # wait=True: subscribe first, launch, then await the result (bounded).
    res = await _budget.admit_spawn(PENTESTS.get(pid, pentest), parent_id, "helper", None, _launch)
    sid = res.get("id") if isinstance(res, dict) else None
    if not sid:
        return {"error": "helper launch failed", **(res or {})}
    result, timed_out = await _await_session_result(sid, HELPER_WAIT_TIMEOUT_S)
    if timed_out:
        return {"ok": True, "handle": sid, "timed_out": True, "result": result,
                "message": "Helper is still running; its final result will arrive as a message."}
    return {"ok": True, "handle": sid, "result": result}


async def _deliver_helper_result(pentest: dict, parent_id: str, helper_sid: str) -> None:
    """Await a no-wait helper's result and deliver it to the parent (through the hold gate if the parent is
    paused; dropped with a log note if the parent is gone)."""
    result, timed_out = await _await_session_result(helper_sid, HELPER_WAIT_TIMEOUT_S * 4)
    parent = live_get(parent_id)
    if parent is None or _is_stopped(parent_id):
        log.info("helper %s finished but parent %s is gone — result dropped", helper_sid, parent_id)
        return
    head = "[helper result]" if not timed_out else "[helper result — truncated/timed out]"
    try:
        await parent.send(f"{head} subagent {helper_sid} finished:\n{result or '(no textual result)'}")
    except Exception:
        log.exception("delivering helper result to parent failed (parent=%s)", parent_id)


async def orchestrator_on_event(ev: dict) -> None:
    """Bus tap (called from autonomy.on_event) that drives the orchestrator for an orchestrator-mode pentest:
      * tracks each agent's last assistant text (the finish digest's "final summary");
      * enqueues a finish digest when an AGENT session goes done;
      * when the OVERSEER (orchestrator) session goes idle/done, marks it not-busy and re-drains if items remain;
      * when a new queue item arrives (`orchestrator_queue`), drains it into the orchestrator's next turn.
    Urgent records (critical finding / new loot) are enqueued at the source. No-op when the mode is off."""
    kind = ev.get("kind")
    sid = ev.get("session_id") or ""
    # A new queue item (enqueued from anywhere) — try to drain it into the orchestrator's next turn.
    if kind == "orchestrator_queue":
        pid = ev.get("pentest_id")
        p = PENTESTS.get(pid or "")
        if p and _orch.enabled(p):
            await maybe_drain_orchestrator(p)
        return
    if not sid:
        return
    if kind == "assistant_text":
        _LAST_TEXT[sid] = (ev.get("text") or "")[-2000:]
        return
    # The orchestrator session finishing a turn → free it and re-drain whatever accumulated while it was busy.
    meta = AGENT_META.get(sid) or {}
    if meta.get("session_kind") == "overseer" and kind == "status" and ev.get("state") in ("done", "idle"):
        pid = ev.get("pentest_id") or meta.get("pentest_id")
        p = PENTESTS.get(pid or "")
        if p and _orch.enabled(p):
            _orch.set_busy(pid, False)
            await maybe_drain_orchestrator(p)
        return
    if kind != "status" or ev.get("state") != "done":
        return
    pid = ev.get("pentest_id") or meta.get("pentest_id")
    p = PENTESTS.get(pid or "")
    if not p or not _orch.enabled(p):
        return
    if meta.get("session_kind") != "agent" or meta.get("role") == "helper":
        return  # helpers are listed in the parent's digest, not reviewed as their own finish
    # Release any stage held `until_agent=<this session>` (its gating work is done).
    try:
        _orch.release_holds_for_agent(pid, sid)
    except Exception:
        log.exception("releasing holds for finished agent failed (session=%s)", sid)
    try:
        digest = build_finish_digest(_outputs_dir(p), sid, summary=_LAST_TEXT.get(sid, ""),
                                     next_ask=meta.get("handover") or "")
        _orch.enqueue(pid, "agent_finished", {"digest": digest, "summary": _LAST_TEXT.get(sid, "")}, agent_id=sid)
    except Exception:
        log.exception("orchestrator finish digest enqueue failed (session=%s)", sid)
    _LAST_TEXT.pop(sid, None)


# ---- drain: queue → one orchestrator turn ----
async def _ensure_orchestrator(pentest: dict):
    """Return the live orchestrator (overseer) session, (re)starting it when the mode is on, items are waiting,
    and it has died — unless spawning is paused or it was explicitly stopped. Returns the LiveAgent or None."""
    pid = pentest.get("id")
    ov = live_find_by_kind(pid, "overseer")
    if ov is not None and not _is_stopped(ov.session_id):
        return ov
    if PENTESTS.get(pid, pentest).get("spawn_paused"):
        return None  # don't (re)start a seat while the operator has spawning paused
    # A prior overseer that was explicitly stopped stays stopped (the operator closed it on purpose).
    prior = next((sid for sid, m in AGENT_META.items()
                  if m.get("pentest_id") == pid and m.get("session_kind") == "overseer"), None)
    if prior and _is_stopped(prior):
        return None
    if prior:
        try:
            await resume_session(prior)
            ov = live_get(prior)
            if ov is not None:
                return ov
        except Exception:
            log.exception("resuming the orchestrator session failed (pentest=%s)", pid)
    # No overseer ever ran for this pentest — start one on the configured seat, else the roster's runtime/model.
    seat = _orch.overseer_seat(PENTESTS.get(pid, pentest))
    try:
        body = AssistantBody(pentest_id=pid, kind="overseer", model=seat.get("model"),
                             runtime=seat.get("runtime") or "claude", provider_id=seat.get("provider_id"))
        await launch_assistant(body)
    except Exception:
        log.exception("launching the orchestrator session failed (pentest=%s)", pid)
        return None
    return live_find_by_kind(pid, "overseer")


async def _flush_proposals_over_budget(pentest: dict) -> None:
    """The orchestrator's token bucket is exhausted — it stops taking batches. Pending proposals must not stall,
    so proceed each by the normal pipeline rule (unless its stage is held) and say why."""
    pid = pentest.get("id")
    for prop in _orch.pending_proposals(pid):
        if _orch.is_stage_held(pid, prop.get("role")):
            continue
        await resolve_proposal(PENTESTS.get(pid, pentest), prop["id"], "auto_proceed", by="budget",
                               reason="orchestrator token budget exhausted — proceeding by the normal pipeline rule")


async def maybe_drain_orchestrator(pentest: dict) -> None:
    """Drain the next queue batch into ONE orchestrator turn, when the orchestrator is idle (not busy, paused or
    stopped) and within its token budget. Accumulates while busy (re-drained on turn end). Over budget → it
    stops taking batches and pending proposals fall back by the normal rule."""
    pid = pentest.get("id")
    if not _orch.enabled(pentest) or _orch.queue_len(pid) == 0:
        return
    if _budget.orchestrator_over_budget(pid, PENTESTS.get(pid, pentest)):
        await bus.publish({"kind": "note", "pentest_id": pid, "message": (
            "Orchestrator token budget exhausted — it will stop taking batches; pending proposals proceed by "
            "the normal pipeline rule.")})
        await _flush_proposals_over_budget(PENTESTS.get(pid, pentest))
        return
    if _orch.is_busy(pid):
        return  # a turn is in flight; items accumulate and re-drain when it ends
    ov = await _ensure_orchestrator(PENTESTS.get(pid, pentest))
    if ov is None:
        return
    from .live_agents import is_paused as _is_paused
    if _is_paused(ov.session_id) or _is_stopped(ov.session_id):
        return
    _orch.set_busy(pid, True)
    try:
        batch = _orch.take_batch(pid)
        if not batch:
            _orch.set_busy(pid, False)
            return
        await ov.send(_orch.render_turn(pid, batch))
    except Exception:
        _orch.set_busy(pid, False)
        log.exception("orchestrator drain failed (pentest=%s)", pid)


def make_overseer_controls(pentest: dict):
    """Control-plane callbacks for the overseer — they call the SAME logic as the REST endpoints, so
    there's one source of truth. The two hard parts (routing agent spawn-approvals through the overseer,
    and event-ingest) are deferred; this slice is purely additive — the manual UI is untouched."""
    pid = pentest.get("id")

    def set_auto_proceed(on: bool) -> None:
        if pid in PENTESTS:
            PENTESTS[pid]["auto_proceed"] = on
            db.put("pentests", pid, PENTESTS[pid])

    def pause_spawning(on: bool) -> None:
        set_spawn_paused(pid, on)  # sets + persists + publishes the spawn_paused event

    async def launch(role: str, context: str | None) -> dict | None:
        role = (role or "").strip()
        if not role:
            return {"error": "no role given — call launch_agent with role='<a role from the roster>'."}
        refused = _budget.admission_error(PENTESTS.get(pid, pentest), role)
        if refused:
            return {"error": refused}
        # Use the roster agent's FULL config (runtime + provider_id + model) — not just the model — so an
        # overseer-launched agent runs on the configured runtime (e.g. DeepSeek), not the claude default
        # with a foreign model id (which caused model_not_found).
        cfg = next((a for a in PENTESTS.get(pid, pentest).get("agents", []) if a.get("role") == role), {})
        try:
            res = await launch_agent(
                PENTESTS.get(pid, pentest), role_key=role,
                context=context, model=cfg.get("model"), runtime=(cfg.get("runtime") or "claude"),
                provider_id=cfg.get("provider_id"), parent_id=None, depth=0, announce=True,
                mcp_ids=cfg.get("mcp_ids"),  # the roster seat's MCP servers — e.g. solver gets IDA/Burp
                reasoning_effort=cfg.get("reasoning_effort"),  # the seat's effort
            )
            # launch_agent returns {"error": ...} for a soft failure (e.g. no usable connection) — pass the
            # REAL reason back to the overseer (and thus the operator) instead of a generic "launch failed".
            if isinstance(res, dict) and res.get("error"):
                return {"error": f"could not launch {role}: {res['error']}"}
            return res
        except Exception as exc:  # noqa: BLE001
            log.exception("overseer launch_agent failed (pentest=%s)", pid)
            return {"error": f"launch of '{role}' failed: {type(exc).__name__}: {exc}"}

    def get_state() -> dict:
        p = PENTESTS.get(pid, pentest)
        base = _outputs_dir(p)
        findings = knowledge.list_findings(base)
        state = {
            "settings": {"auto_proceed": p.get("auto_proceed", False), "spawn_paused": p.get("spawn_paused", False)},
            "roster": [{"role": a.get("role"), "name": a.get("name"), "model": a.get("model")} for a in p.get("agents", [])],
            "live_agents": live_count_for(pid),
            "findings": {
                "total": len(findings),
                "by_status": _count_by(findings, "status"),
                "by_severity": _count_by(findings, "severity"),
            },
            "data_rows": len(knowledge.list_data(base)),
        }
        # ORCHESTRATOR MODE: re-inject the engagement state note + pending proposals/queue so the orchestrator
        # sees the current state at the top of every turn (it calls get_state, and it is fed on each message).
        if _orch.enabled(p):
            state["orchestrator"] = {
                "state_note": _orch.get_state_note(pid),
                "pending_proposals": [_orch._public_proposal(pr) for pr in _orch.pending_proposals(pid)],
                "queue_len": _orch.queue_len(pid),
                "live_agents_detail": list_live_agents(),
            }
        return state

    def answer_agent(request_id: str, answer: str) -> bool:
        ok = broker.resolve(request_id, {"answer": answer})
        if ok:
            _autonomy.record_overseer_answer(request_id, answer)  # logs it if autonomy deferred it to the overseer
        return ok

    # ---- orchestrator-mode controls ----
    def list_live_agents() -> list[dict]:
        from .live_agents import _REGISTRY
        out = []
        for a in _REGISTRY.values():
            if a.pentest_id != pid or a.kind != "agent":
                continue
            m = AGENT_META.get(a.session_id) or {}
            out.append({"session_id": a.session_id, "role": a.role, "name": m.get("name"),
                        "handover": m.get("handover"), "parent_id": m.get("parent_id")})
        return out

    async def decide(proposal_id: str, decision: str, **kw) -> dict:
        return await resolve_proposal(PENTESTS.get(pid, pentest), proposal_id, decision,
                                      by="orchestrator", **kw)

    def update_state_note(text: str) -> str:
        return _orch.set_state_note(pid, text)

    def read_coverage() -> dict:
        from . import coverage as _cov
        p = PENTESTS.get(pid, pentest)
        base = _outputs_dir(p)
        try:
            out = _cov.compute(base)
            out["targets"] = _cov.per_target(base, finding_gate.engagement_targets(p),
                                             _cov.researcher_metas(base, pid))
            return out
        except Exception:
            log.exception("read_coverage failed (pentest=%s)", pid)
            return {"error": "coverage unavailable"}

    async def stop_subtree(session_id: str) -> dict:
        """Stop a branch/agent subtree (cascade)."""
        from .live_agents import stop_agent
        try:
            await stop_agent(session_id, cascade=True)
            return {"ok": True, "stopped": session_id}
        except Exception as exc:  # noqa: BLE001
            return {"error": f"stop failed: {exc}"}

    def skip_stage(stage: str, reason: str = "") -> dict:
        """Mark a pipeline stage satisfied-by-decision (no agent spawned for it; downstream still runs)."""
        _orch.skip_stage(pid, (stage or "").strip(), reason)
        return {"ok": True, "stage": stage, "action": "skip"}

    def hold_stage(stage: str, until_agent: str | None = None, reason: str = "") -> dict:
        """Hold a stage — its spawn proposals wait (no timeout proceeds) until release_stage or the named agent
        finishes."""
        _orch.hold_stage(pid, (stage or "").strip(), until_agent=until_agent or None, reason=reason)
        return {"ok": True, "stage": stage, "action": "hold", "until_agent": until_agent}

    def release_stage(stage: str) -> dict:
        existed = _orch.release_stage(pid, (stage or "").strip())
        # Any proposals for this stage that would have been due now proceed via the normal timeout fallback.
        return {"ok": True, "stage": stage, "action": "release", "was_held": existed}

    def review_finding(finding_id: str, action: str, reason: str = "", duplicate_of: str = "") -> dict:
        """Record-review through the existing finding update path: dismiss / duplicate_of /
        request-retest-or-follow-up (the latter two are surfaced as a status + note the pipeline reads)."""
        base = _outputs_dir(PENTESTS.get(pid, pentest))
        patch: dict = {}
        if action == "duplicate":
            patch = {"status": "refuted", "duplicate_of": duplicate_of or "", "gate_reason": reason or "duplicate"}
        elif action == "dismiss":
            patch = {"status": "refuted", "gate_reason": reason or "dismissed by orchestrator"}
        elif action in ("retest", "follow-up"):
            patch = {"next_step": reason or f"orchestrator requested {action}"}
        else:
            return {"error": f"unknown review action {action!r} (duplicate | dismiss | retest | follow-up)"}
        row = knowledge.update_finding(base, finding_id, patch)
        return {"ok": row is not None, "finding_id": finding_id, "action": action}

    return {
        "set_auto_proceed": set_auto_proceed,
        "pause_spawning": pause_spawning,
        "launch_agent": launch,
        "get_state": get_state,
        "answer_agent": answer_agent,
        # orchestrator-mode extensions (the tools below register only when this flag is set; harmless otherwise)
        "_orchestrator_mode": _orch.enabled(PENTESTS.get(pid, pentest)),
        "decide_proposal": decide,
        "update_state_note": update_state_note,
        "list_live_agents": list_live_agents,
        "read_coverage": read_coverage,
        "stop_subtree": stop_subtree,
        "review_finding": review_finding,
        "skip_stage": skip_stage,
        "hold_stage": hold_stage,
        "release_stage": release_stage,
    }


def make_ask_forwarder(pentest: dict):
    """When an agent asks a question, forward it to the live overseer (if any) so it can answer on the
    operator's behalf. Additive: the question still shows in the agent's window and the operator can
    answer there — whoever resolves the broker first wins. No-op when no overseer is running."""
    pid = pentest.get("id")

    async def forward(info: dict) -> None:
        # Intercept toggle: when off, agent questions go straight to the operator (the overseer is not fed).
        if not PENTESTS.get(pid, pentest).get("overseer_intercept", True):
            return
        ov = live_find_by_kind(pid, "overseer")
        if ov is None or _is_stopped(ov.session_id):
            return
        q = info.get("question", "")
        rid = info.get("request_id", "")
        sid = info.get("session_id", "")
        if not _autonomy.forward_question(PENTESTS.get(pid, pentest), q):
            return  # autonomous mode routes a needs-a-human question to the operator, not the overseer
        msg = (
            f"[An agent needs a decision] Agent session {sid} asks: \"{q}\".\n"
            f"Answer it on the operator's behalf by calling answer_agent('{rid}', '<your answer>') using "
            "their standing guidance. If you lack guidance or it's a major/destructive decision, ask the "
            "operator (ask_user) first, then answer. (The operator may also answer directly in the agent's "
            "window — whoever answers first wins.)"
        ) + _autonomy.overseer_hint(PENTESTS.get(pid, pentest))
        try:
            await ov.send(msg)
        except Exception:
            log.exception("ask-forward to overseer failed (pentest=%s)", pid)

    return forward


async def launch_assistant(
    body: AssistantBody, *, session_id: str | None = None, resume_token: str | None = None,
    resume_messages: list | None = None, resume: bool = False,
) -> dict:
    """Start a quick-chat or overseer assistant session (LiveAgent-backed, conversational). The overseer
    additionally gets the control-plane tools (launch/pause/auto-proceed/answer). With resume=* it CONTINUES
    an existing session (same id → same window) on its native runtime."""
    aid = session_id or uuid.uuid4().hex[:12]
    pentest = PENTESTS.get(body.pentest_id or "", {"id": body.pentest_id})
    cwd = _data_dir(pentest)
    base = _outputs_dir(pentest)
    transcripts.bind(aid, body.pentest_id, base)
    overseer_controls = None
    if body.kind == "overseer":
        system_prompt = prompts.OVERSEER_SYSTEM_PROMPT + (
            prompts.ORCHESTRATOR_PROMPT if _orch.enabled(pentest) else "")
        overseer_controls = make_overseer_controls(pentest)
    else:
        system_prompt = prompts.chat_system_prompt(cwd)
    rec_finding, rec_data, val_finding, rec_checkpoint = make_callbacks(base, pentest.get("target_address"), finding_gate.engagement_targets(pentest), pentest.get("working_dir"))
    rec_resume = resume_store.make_recorder(aid)  # persist the native resume token
    runtime = body.runtime or "claude"
    # External MCP servers attached to this chat/overseer — same per-agent model as pipeline agents.
    mcp_cfgs = mcp_mod.resolve(body.mcp_ids if body.mcp_ids is not None else mcp_mod.default_ids())
    if runtime == "openai":
        conn = resolve_openai_conn(body.provider_id, body.model)
        if not conn or not (conn["api_key"] and conn["base_url"] and conn["model"]):
            return {"error": "No usable OpenAI-compatible connection — add one in Settings.",
                    "kind": body.kind, "pentest_id": body.pentest_id}
        agent = OpenAIAgent(
            aid, bus.publish,
            system_prompt=system_prompt, model=conn["model"], base_url=conn["base_url"], api_key=conn["api_key"], context_window=conn.get("context_window"), thinking=conn.get("thinking"), provider_id=conn.get("provider_id"),
            cwd=cwd, pentest_id=body.pentest_id, role=None, kind=body.kind,
            record_finding=rec_finding, record_data=rec_data, validate_finding=val_finding,
            record_checkpoint=rec_checkpoint,
            overseer_controls=overseer_controls,
            record_resume=rec_resume, resume_messages=resume_messages,
        )
    elif runtime == "copilot":
        agent = CopilotAgent(
            aid, bus.publish,
            system_prompt=system_prompt, model=body.model, cwd=cwd, pentest_id=body.pentest_id,
            role=None, kind=body.kind,
            record_finding=rec_finding, record_data=rec_data, validate_finding=val_finding,
            overseer_controls=overseer_controls,
            mcp_servers=(mcp_mod.to_copilot(mcp_cfgs) or None),
            record_resume=rec_resume, resume_token=resume_token,
        )
    elif runtime == "cursor":
        cur = next((x for x in PROVIDERS.values() if x.get("kind") == "cursor"), {})
        agent = CursorAgent(
            aid, bus.publish,
            system_prompt=system_prompt, model=body.model, cwd=cwd, pentest_id=body.pentest_id,
            api_key=cur.get("api_key"), role=None, kind=body.kind,
            record_finding=rec_finding, record_data=rec_data, validate_finding=val_finding,
            overseer_controls=overseer_controls,
            record_resume=rec_resume, resume_token=resume_token,
        )
    elif runtime == "codex":
        cdx = next((x for x in PROVIDERS.values() if x.get("kind") == "codex"), {})
        agent = CodexAgent(
            aid, bus.publish,
            system_prompt=system_prompt, model=body.model, cwd=cwd, pentest_id=body.pentest_id,
            api_key=cdx.get("api_key"), role=None, kind=body.kind,
            record_finding=rec_finding, record_data=rec_data, validate_finding=val_finding,
            overseer_controls=overseer_controls,
            mcp_config=(mcp_mod.to_codex(mcp_cfgs) if mcp_cfgs else None),
            record_resume=rec_resume, resume_token=resume_token,
        )
    else:
        extra_mcp, extra_allowed = mcp_mod.to_claude(mcp_cfgs)
        _gw = resolve_claude_conn(body.provider_id)  # an Anthropic-compatible gateway, else CLI login
        opts = build_options(
            aid,
            bus.publish,
            system_prompt=system_prompt,
            model=body.model,
            cwd=cwd,
            pentest_id=body.pentest_id,
            record_finding=rec_finding,
            record_data=rec_data,
            validate_finding=val_finding,
            overseer_controls=overseer_controls,
            extra_mcp=extra_mcp,
            extra_allowed=extra_allowed,
            resume=resume_token,
            anthropic_base_url=(_gw or {}).get("base_url"),
            anthropic_api_key=(_gw or {}).get("api_key"),
        )
        agent = LiveAgent(aid, bus.publish, opts, kind=body.kind, pentest_id=body.pentest_id,
                          record_resume=rec_resume)
    register_live(agent)
    # Record meta + announce so the assistant (chat / overseer) is in the durable transcript and reconciles
    # after a WS reconnect, exactly like an agent. `session_kind` rebuilds it as a chat/overseer (not an agent
    # window) on replay; AGENT_META makes it appear in the /api/sessions/live snapshot so it isn't wrongly marked
    # ended while still alive.
    name = "overseer" if body.kind == "overseer" else "quick chat"
    meta = {
        "session_id": aid, "name": name, "role": None, "session_kind": body.kind, "parent_id": None,
        "handover": None, "handover_refs": [], "model": body.model, "runtime": runtime,
        "provider_id": body.provider_id, "pentest_id": body.pentest_id,
    }
    AGENT_META[aid] = meta
    _budget.on_launch(meta, PENTESTS.get(body.pentest_id or ""))  # starts the usage consumer: assistants are reported
    # Persist resume config so a chat/overseer can be continued after a restart.
    resume_store.save(aid, pentest_id=body.pentest_id, runtime=runtime, model=body.model,
                      provider_id=body.provider_id, role=None, kind=body.kind, name=name,
                      mcp_ids=(body.mcp_ids if body.mcp_ids is not None else mcp_mod.default_ids()),
                      messages=resume_messages)
    await bus.publish({"kind": "spawned", **meta})
    if mcp_cfgs and runtime in ("openai", "cursor"):
        names = ", ".join(c["name"] for c in mcp_cfgs)
        await bus.publish({"kind": "note", "session_id": aid, "message": (
            f"MCP server(s) [{names}] are not wired on the '{runtime}' runtime yet — use a claude / copilot / "
            "codex chat instead. Running without MCP.")})
    # ORCHESTRATOR MODE: the decision/control tools are only wired on claude/openai. On any other runtime the
    # overseer cannot decide proposals, which would stall the engagement — say so loudly (not silently).
    if body.kind == "overseer" and _orch.enabled(pentest) and not _orch.runtime_supports_controls(runtime):
        await bus.publish({"kind": "note", "session_id": aid, "message": (
            f"Orchestrator mode is ON but this seat runs on '{runtime}', which does not wire the orchestrator "
            f"decision tools (decide_proposal, skip/hold/release_stage). Run the orchestrator on one of "
            f"{', '.join(_orch.ORCHESTRATOR_RUNTIMES)} — proposals here will fall back to the timeout rule.")})
    if resume:
        await bus.publish({"kind": "note", "session_id": aid,
                           "message": "session resumed — send a message to continue the conversation."})
    asyncio.create_task(agent.start(None))
    return {"id": aid, "kind": body.kind, "pentest_id": body.pentest_id, "runtime": (body.runtime or "claude")}


async def launch_setup(
    pentest: dict, *, runtime: str = "claude", model: str | None = None, provider_id: str | None = None,
    seed_text: str | None = None, session_id: str | None = None, resume_token: str | None = None,
    resume_messages: list | None = None, resume: bool = False,
) -> dict:
    """Start (or resume) a guided-SETUP session — a conversational, LiveAgent-backed session like a chat, but
    with ``role='setup'`` (so the setup tools register on every runtime) and ``kind='setup'``. It configures a
    DRAFT; it has no shell/file/web/spawn tools. `seed_text` becomes the operator's first message."""
    aid = session_id or uuid.uuid4().hex[:12]
    pid = pentest.get("id")
    role_def = role_for("setup", pentest.get("mode") or "pentest")
    cwd = _data_dir(pentest)
    base = _outputs_dir(pentest)
    transcripts.bind(aid, pid, base)
    system_prompt = prompts.SETUP_SYSTEM_PROMPT
    rec_finding, rec_data, val_finding, rec_checkpoint = make_callbacks(
        base, pentest.get("target_address"), finding_gate.engagement_targets(pentest), pentest.get("working_dir"))
    rec_resume = resume_store.make_recorder(aid)
    runtime = runtime or "claude"
    mcp_cfgs: list = []  # the setup agent gets no external MCP servers (configuration only)
    if runtime == "openai":
        conn = resolve_openai_conn(provider_id, model)
        if not conn or not (conn["api_key"] and conn["base_url"] and conn["model"]):
            return {"error": "No usable OpenAI-compatible connection — add one in Settings.",
                    "kind": "setup", "pentest_id": pid}
        provider_id = conn["provider_id"]
        agent = OpenAIAgent(
            aid, bus.publish, system_prompt=system_prompt, model=conn["model"], base_url=conn["base_url"],
            api_key=conn["api_key"], context_window=conn.get("context_window"), thinking=conn.get("thinking"), provider_id=conn.get("provider_id"), cwd=cwd, pentest_id=pid, role=role_def, kind="setup",
            record_finding=rec_finding, record_data=rec_data, validate_finding=val_finding,
            record_checkpoint=rec_checkpoint, record_resume=rec_resume, resume_messages=resume_messages)
        model = conn["model"]
    elif runtime == "copilot":
        agent = CopilotAgent(
            aid, bus.publish, system_prompt=system_prompt, model=model, cwd=cwd, pentest_id=pid,
            role=role_def, kind="setup", record_finding=rec_finding, record_data=rec_data,
            validate_finding=val_finding, record_resume=rec_resume, resume_token=resume_token)
    elif runtime == "cursor":
        cur = next((x for x in PROVIDERS.values() if x.get("kind") == "cursor"), {})
        agent = CursorAgent(
            aid, bus.publish, system_prompt=system_prompt, model=model, cwd=cwd, pentest_id=pid,
            api_key=cur.get("api_key"), role=role_def, kind="setup", tools_dir=os.path.join(base, ".tools"),
            record_finding=rec_finding, record_data=rec_data, validate_finding=val_finding,
            record_resume=rec_resume, resume_token=resume_token)
    elif runtime == "codex":
        cdx = next((x for x in PROVIDERS.values() if x.get("kind") == "codex"), {})
        agent = CodexAgent(
            aid, bus.publish, system_prompt=system_prompt, model=model, cwd=cwd, pentest_id=pid,
            api_key=cdx.get("api_key"), role=role_def, kind="setup", tools_dir=os.path.join(base, ".tools"),
            record_finding=rec_finding, record_data=rec_data, validate_finding=val_finding,
            record_resume=rec_resume, resume_token=resume_token)
    else:
        from .claude_adapter import role_max_turns
        opts = build_options(
            aid, bus.publish, system_prompt=system_prompt, model=model, cwd=cwd, pentest_id=pid,
            role=role_def, record_finding=rec_finding, record_data=rec_data, validate_finding=val_finding,
            resume=resume_token)
        agent = LiveAgent(aid, bus.publish, opts, kind="setup", pentest_id=pid, role=role_def.key,
                          record_resume=rec_resume)
    register_live(agent)
    name = pentest.get("name") or "guided setup"
    meta = {
        "session_id": aid, "name": name, "role": "setup", "session_kind": "setup", "parent_id": None,
        "handover": None, "handover_refs": [], "model": model, "runtime": runtime,
        "provider_id": provider_id, "pentest_id": pid,
    }
    AGENT_META[aid] = meta
    _budget.on_launch(meta, pentest)  # starts the usage consumer so the setup session's tokens are counted
    resume_store.save(aid, pentest_id=pid, runtime=runtime, model=model, provider_id=provider_id,
                      role="setup", kind="setup", name=name, messages=resume_messages)
    await bus.publish({"kind": "spawned", **meta})
    if seed_text and not resume:
        await bus.publish({"kind": "user_text", "session_id": aid, "text": seed_text, "pentest_id": pid})
    if resume:
        await bus.publish({"kind": "note", "session_id": aid,
                           "message": "setup session resumed — send a message to continue configuring."})
    asyncio.create_task(agent.start(seed_text if not resume else None))
    return {"id": aid, "kind": "setup", "pentest_id": pid, "runtime": runtime, "name": name}


async def resume_session(session_id: str) -> dict:
    """resume_session + re-apply the session's own thinking override (saved by the reasoning endpoint)."""
    res = await _resume_session(session_id)
    h = resume_store.get(session_id) or {}
    agent = live_get(session_id)
    if isinstance(h.get("thinking"), bool) and isinstance(agent, OpenAIAgent):
        agent.thinking = h["thinking"]
    return res


async def _resume_session(session_id: str) -> dict:
    """CONTINUE a paused session on its NATIVE runtime after a restart. Reads the persisted resume
    handle, finds its pentest, and reconstructs a live agent bound to the SAME session_id — so its events
    append to the existing (transcript-replayed) window and the conversation continues seamlessly. No-op if
    it's already live."""
    if live_get(session_id) is not None:
        return {"id": session_id, "already_live": True}
    h = resume_store.get(session_id)
    if not h:
        return {"error": "This session can't be continued — no resume handle was saved (it predates resume "
                         "support, or never completed a turn). Start a new agent instead."}
    if h.get("closed"):
        return {"error": "This session was explicitly stopped and cannot be resumed."}
    pid = h.get("pentest_id")
    pentest = PENTESTS.get(pid or "", {"id": pid})
    kind = h.get("kind") or "agent"
    if kind == "setup":
        return await launch_setup(pentest, runtime=h.get("runtime") or "claude", model=h.get("model"),
                                  provider_id=h.get("provider_id"), session_id=session_id,
                                  resume_token=h.get("token"), resume_messages=h.get("messages"), resume=True)
    if kind in ("chat", "overseer"):
        body = AssistantBody(pentest_id=pid, kind=kind, model=h.get("model"),
                             runtime=h.get("runtime") or "claude", provider_id=h.get("provider_id"),
                             mcp_ids=h.get("mcp_ids"))
        return await launch_assistant(body, session_id=session_id, resume_token=h.get("token"),
                                      resume_messages=h.get("messages"), resume=True)
    return await launch_agent(
        pentest, role_key=h.get("role"), name=h.get("name"),
        model=h.get("model"), runtime=h.get("runtime") or "claude", provider_id=h.get("provider_id"),
        mcp_ids=h.get("mcp_ids"), reasoning_effort=h.get("reasoning_effort"), session_id=session_id,
        # LINEAGE: re-apply the ORIGINAL parent + handover saved in the resume handle, so the
        # re-emitted `spawned` event keeps the agent map / budget hand-off edges after a restart (instead of
        # re-announcing with parent_id: null + a generic handover). Tolerant of absence.
        parent_id=h.get("parent_id"), context=h.get("handover"),
        resume_token=h.get("token"), resume_messages=h.get("messages"), resume=True,
    )


# ---- checkpoint fork + conversation merge (own-loop runtime only — we own the message history) ----
async def _announce_openai_spawn(
    agent: OpenAIAgent, *, name: str, parent_id: str | None, handover: str, model: str | None,
    provider_id: str | None = None, feeders: list[str] | None = None,
) -> dict:
    """Register an own-loop agent, record its spawn meta (for WS-reconnect reconcile), and announce it so the
    UI draws its window + map edge. Mirrors launch_agent's tail for the fork/merge entry points."""
    meta = {
        "session_id": agent.session_id, "name": name, "role": agent.role, "session_kind": "agent",
        "parent_id": parent_id, "handover": handover, "handover_refs": [], "model": model,
        "runtime": "openai", "provider_id": provider_id, "pentest_id": agent.pentest_id,
    }
    if feeders:
        meta["feeders"] = list(feeders)
    register_live(agent)
    AGENT_META[agent.session_id] = meta
    await bus.publish({"kind": "spawned", **meta})
    return meta


async def fork_from_checkpoint(pentest: dict, snap: dict, parent_id: str | None = None) -> dict:
    """Spawn a NEW agent seeded from a checkpoint's history. If the source session is still live we clone it
    via its own fork() (carries its exact config/connection); otherwise we reconstruct from the snapshot, so a
    checkpoint stays forkable even after its agent is gone. The fork starts idle and awaits your next turn."""
    pid = pentest.get("id")
    refused = _budget.admission_error(pentest, snap.get("role"))
    if refused:
        return {"error": refused}
    src_sid = snap.get("session_id")
    new_id = uuid.uuid4().hex[:12]
    transcripts.bind(new_id, pid, _outputs_dir(pentest))  # persist the fork's transcript (even after restart)
    live = live_get(src_sid or "")
    if isinstance(live, OpenAIAgent):
        agent = live.fork(new_id, messages=snap.get("messages"))
    else:
        base = _outputs_dir(pentest)
        cwd = _data_dir(pentest)
        conn = resolve_openai_conn(None, snap.get("model"))
        if not conn or not (conn["api_key"] and conn["base_url"] and conn["model"]):
            return {"error": "No usable OpenAI-compatible connection to revive this checkpoint."}
        role_def = role_for(snap.get("role"), pentest.get("mode") or "pentest")
        rec_finding, rec_data, val_finding, rec_checkpoint = make_callbacks(base, pentest.get("target_address"), finding_gate.engagement_targets(pentest), pentest.get("working_dir"))
        # Same as the main launch path: carry the source's reasoning effort and give the fork its own resume
        # handle (the checkpoint records the effort; older checkpoints fall back to the source's handle).
        effort = snap.get("reasoning_effort") or (resume_store.get(src_sid or "") or {}).get("reasoning_effort")
        spawn_cb = make_spawn_callback(pentest, new_id, 0, role_def.spawns, conn["model"], "openai",
                                       conn["provider_id"], reasoning_effort=effort)
        msgs = snap.get("messages") or [{"role": "system", "content": ""}]
        agent = OpenAIAgent(
            new_id, bus.publish,
            system_prompt=msgs[0].get("content", ""), model=conn["model"], base_url=conn["base_url"],
            api_key=conn["api_key"], context_window=conn.get("context_window"), thinking=conn.get("thinking"), provider_id=conn.get("provider_id"), cwd=cwd, pentest_id=pid, role=role_def, kind="agent",
            record_finding=rec_finding, record_data=rec_data, validate_finding=val_finding,
            record_checkpoint=rec_checkpoint, spawn_agent=spawn_cb, on_ask_user=make_ask_forwarder(pentest),
            flag_format=pentest.get("flag_format"), flag_gate=pentest.get("flag_gate", True),
            reasoning_effort=effort, record_resume=resume_store.make_recorder(new_id),
        )
        resume_store.save(new_id, pentest_id=pid, runtime="openai", model=conn["model"],
                          provider_id=conn["provider_id"], role=role_def.key, kind="agent",
                          name=f"{role_def.key}-fork", reasoning_effort=effort)
        agent._messages = [dict(m) for m in msgs]
        agent._tok_in = int(snap.get("tok_in", 0) or 0)
        agent._tok_out = int(snap.get("tok_out", 0) or 0)
        agent._ctx = int(snap.get("ctx", 0) or 0)
    meta = await _announce_openai_spawn(
        agent, name=f"{agent.role or 'session'}-fork", parent_id=parent_id or src_sid,
        handover=f"forked from checkpoint {snap.get('id')}", model=agent.model)
    asyncio.create_task(agent.start(None))
    return {"id": new_id, "name": meta["name"], "role": agent.role}


async def merge_sessions(
    pentest: dict, source_ids: list[str], role_key: str | None = None,
    model: str | None = None, provider_id: str | None = None,
) -> dict:
    """Start a NEW agent seeded from a SUMMARY of several live own-loop sessions (e.g. validator A + B →
    a reporter). Each source is summarized via its own connection (plain text, so no tool-call pairing to
    corrupt); the merged agent gets a target role and a data edge from every source on the map."""
    pid = pentest.get("id")
    refused = _budget.admission_error(pentest, role_key)
    if refused:
        return {"error": refused}
    sources = [s for s in (live_get(sid) for sid in (source_ids or [])) if isinstance(s, OpenAIAgent)]
    if len(sources) < 2:
        return {"error": "merge needs at least 2 live OpenAI-runtime sessions"}
    parts: list[str] = []
    for s in sources:
        try:
            summ = await s.summarize()
        except Exception:
            log.exception("merge summarize failed (session=%s)", s.session_id)
            summ = "(summary unavailable)"
        parts.append(f"### From {s.role or s.kind} · session {s.session_id}\n{summ}")
    base = _outputs_dir(pentest)
    cwd = _data_dir(pentest)
    role_def = role_for((role_key or sources[0].role), pentest.get("mode") or "pentest")
    conn = resolve_openai_conn(provider_id, model)
    if not conn or not (conn["api_key"] and conn["base_url"] and conn["model"]):
        s0 = sources[0]  # fall back to the first source's connection
        conn = {"provider_id": None, "base_url": s0.base_url, "api_key": s0.api_key, "model": model or s0.model}
    new_id = uuid.uuid4().hex[:12]
    _merge_work = os.path.join(base, "work", f"{role_def.key}-{new_id[:6]}")
    try:
        os.makedirs(_merge_work, exist_ok=True)
    except Exception:
        _merge_work = None
    sys_prompt = (
        prompts.scaffold(pentest, cwd, _dir_listing(cwd), runtime="openai", work_dir=_merge_work)
        + role_def.prompt + prompts.phase_gate(role_def, pentest)
    )
    transcripts.bind(new_id, pid, base)  # persist the merged session's transcript
    rec_finding, rec_data, val_finding, rec_checkpoint = make_callbacks(base, pentest.get("target_address"), finding_gate.engagement_targets(pentest), pentest.get("working_dir"))
    effort = sources[0].reasoning_effort  # inherit like model does down a cascade (the primary source's)
    spawn_cb = make_spawn_callback(pentest, new_id, 0, role_def.spawns, conn["model"], "openai",
                                   conn["provider_id"], reasoning_effort=effort)
    agent = OpenAIAgent(
        new_id, bus.publish, system_prompt=sys_prompt, model=conn["model"], base_url=conn["base_url"],
        api_key=conn["api_key"], context_window=conn.get("context_window"), thinking=conn.get("thinking"), provider_id=conn.get("provider_id"), cwd=cwd, pentest_id=pid, role=role_def, kind="agent",
        record_finding=rec_finding, record_data=rec_data, validate_finding=val_finding,
        record_checkpoint=rec_checkpoint, spawn_agent=spawn_cb, on_ask_user=make_ask_forwarder(pentest),
        flag_format=pentest.get("flag_format"), flag_gate=pentest.get("flag_gate", True),
        reasoning_effort=effort, record_resume=resume_store.make_recorder(new_id),
    )
    resume_store.save(new_id, pentest_id=pid, runtime="openai", model=conn["model"],
                      provider_id=conn["provider_id"], role=role_def.key, kind="agent",
                      name=f"{role_def.key}-merge", reasoning_effort=effort)
    seed = (
        f"[Merged context — you are seeded from {len(sources)} prior agent sessions. Their work is summarized "
        f"below; act as the {role_def.label or role_def.key}, using ALL of it. Re-read ./outputs/ for the "
        f"authoritative artifacts, then carry out your task: {role_def.task}]\n\n" + "\n\n".join(parts)
    )
    feeders = [s.session_id for s in sources[1:]]
    meta = await _announce_openai_spawn(
        agent, name=f"{role_def.key}-merge", parent_id=sources[0].session_id,
        handover=f"merged {len(sources)} sessions", model=conn["model"], provider_id=conn["provider_id"],
        feeders=feeders)
    for s in sources[1:]:  # a data edge from each non-parent source too (the map's dashed feeder edges)
        await bus.publish({"kind": "handoff", "session_id": new_id, "from_id": s.session_id, "pentest_id": pid})
    # Seed as the FIRST turn (not a bare history message) so the merged agent immediately works on its role
    # task — a merge exists to produce a combined artifact (e.g. validators A+B → the reporter writes up both).
    asyncio.create_task(agent.start(seed))
    return {"id": new_id, "name": meta["name"], "role": role_def.key}
