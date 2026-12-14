"""CodexAgent — a fifth agent runtime, co-equal to the Claude / Copilot / OpenAI / Cursor runtimes.

Drives **OpenAI Codex** through its OFFICIAL Python SDK (`openai-codex`) — in-process + async, unlike the
Cursor subprocess runtime. `AsyncCodex` spawns Codex's bundled binary and speaks JSON-RPC over stdio; we
hold ONE `AsyncCodex` + ONE `Thread` per agent for its whole lifetime, so multi-turn is NATIVE (the same
thread object across turns — no `--resume` juggling). Auth is AMBIENT: the operator's `codex login` /
ChatGPT-Codex subscription (shared `~/.codex`), so a `codex` connection needs NO API key (like Cursor).

SDK behaviour this adapter relies on:
  * `ApprovalMode.deny_all` + `Sandbox.full_access` = fully autonomous — a shell command runs with NO approval
    prompt (deny_all never blocks; it just never escalates) AND can reach the backend on localhost (network is
    a SEPARATE sandbox axis from the filesystem; only `full_access` guarantees it — which the localhost
    pipeline-tools bridge REQUIRES). A non-git `cwd` works (pentest data dirs aren't repos).
  * Turn events (`turn.stream()` yields `Notification`s keyed by `.method`):
      turn/started · item/started · item/completed · item/agentMessage/delta ·
      item/commandExecution/outputDelta · thread/tokenUsage/updated · turn/completed
    `item/completed` → `payload.item.root.type` ∈ {userMessage, reasoning, agentMessage, commandExecution};
    fields: AgentMessageThreadItem.text · CommandExecutionThreadItem.{command, aggregated_output, exit_code}.

Codex runs on its native tools (shell / apply_patch / file ops, in its sandbox) PLUS this platform's
pipeline tools (record_data / report_finding / validate_finding / spawn_agent) over the SAME localhost HTTP
bridge as Cursor (a per-agent `run.py` helper + a preamble in `developer_instructions`; Codex has a shell
tool, so it runs the helper). There is NO mid-tool permission gate (deny_all never prompts) — the same
honest posture as Cursor. A possible alternative: `thread_start(config=...)` can inject a PER-THREAD MCP
server with the session id baked into its args/env, which avoids the shared-config session-id problem that
forces the shell bridge on Cursor.
"""

from __future__ import annotations

import asyncio
import logging
import os
import uuid
from typing import Any, Awaitable, Callable

from . import agent_http, agent_target, board, bridge_auth, live_agents
from . import agent_verdicts
from . import agent_loot as _agent_loot


def _subagent_bridge_example(role_def) -> str:
    """The spawn_subagent bridge example when this role may spawn helpers."""
    from . import agent_subagent as _asub
    return _asub.BRIDGE_EXAMPLE if _asub.granted(role_def) else ""
from . import confinement as _conf
from . import envguard as _envguard
from . import sandbox as _dsandbox  # the Docker execution sandbox (not Codex's own `Sandbox` presets)
from .claude_adapter import _SEVERITIES
from .cursor_adapter import _bridge_note, _helper_source  # reuse the proven bridge helper + preamble
from .finding_gate import gate_message as _gate_msg
from . import finding_gate as _fg
from .flag_gate import BAD_FORMAT, CANDIDATE, PLACEHOLDER, VERIFIED, current_flag_format, extract_flag, verify_flag
from .roles import DATA_KINDS, TOOL_RECORD_DATA, TOOL_REPORT_FINDING, TOOL_VALIDATE_FINDING, Role, get_role

log = logging.getLogger("codex_adapter")
Publish = Callable[[dict], Awaitable[None]]

# The SDK is an OPTIONAL dependency — the backend must still boot (and every other runtime keep working) if
# `openai-codex` isn't installed. We import lazily-guarded and surface a clear error only when a codex agent
# is actually launched or its connection is tested.
try:  # pragma: no cover - import guard
    from openai_codex import ApprovalMode, AsyncCodex, Sandbox

    _CODEX_IMPORT_ERR: Exception | None = None
except Exception as _e:  # noqa: BLE001
    ApprovalMode = AsyncCodex = Sandbox = None  # type: ignore[assignment]
    _CODEX_IMPORT_ERR = _e


# Codex model ids (a fallback list for the picker; blank DEFAULT = the account's default model, which always
# resolves — so a spent premium quota never hard-fails, mirroring Cursor's `auto`). The `-codex` tiers are the
# coding-tuned models. Pick a specific one in the UI when you want to pin it.
# Static FALLBACK only — used when the live SDK query below is unavailable. The real list is fetched live
# (the hardcoded list drifted: it offered gpt-5.3-codex, which a ChatGPT-account Codex rejects with a 400,
# and missed gpt-5.5 / gpt-5.4-mini that the account actually has).
CODEX_MODELS = ["", "gpt-5.5", "gpt-5.4-mini"]
CODEX_DEFAULT_MODEL = ""  # blank -> account default

_codex_models_cache: list[str] | None = None


async def list_codex_models(force: bool = False) -> list[str]:
    """LIVE selectable Codex models via the SDK's `codex.models()` — the account's REAL models (e.g. gpt-5.5,
    gpt-5.4-mini), not a hardcoded list that drifts out of sync. Blank ('') stays first = account default.
    Cached after a successful fetch; a failed fetch returns the static fallback WITHOUT caching (so it retries).
    Refresh with force=True (the Settings 'test' button does)."""
    global _codex_models_cache
    if _codex_models_cache is not None and not force:
        return _codex_models_cache
    if AsyncCodex is None:
        return list(CODEX_MODELS)
    try:
        async with AsyncCodex(config=_host_codex_config()) as codex:
            resp = await asyncio.wait_for(codex.models(), timeout=30)
        ids = [getattr(m, "id", None) for m in (getattr(resp, "data", None) or [])]
        ids = [i for i in ids if i]
        if ids:
            _codex_models_cache = [""] + ids  # keep blank=account-default first
            return _codex_models_cache
    except Exception:
        log.exception("codex models() failed; using static fallback")
    return list(CODEX_MODELS)


async def probe_codex() -> list[str]:
    """A genuine CONNECTION TEST for the Codex runtime (Settings 'test' button): run ONE real turn through
    the SDK — the only check that actually exercises ambient auth (`codex login`). RAISES on failure so the
    caller reports a real verdict."""
    if AsyncCodex is None:
        raise RuntimeError(f"openai-codex SDK not installed — `pip install openai-codex` ({_CODEX_IMPORT_ERR})")
    async with AsyncCodex(config=_host_codex_config()) as codex:
        thread = await codex.thread_start(sandbox=Sandbox.read_only, approval_mode=ApprovalMode.deny_all)
        res = await asyncio.wait_for(thread.run("Reply with exactly: OK"), timeout=90)
    txt = (getattr(res, "final_response", "") or "").strip()
    if not txt:
        raise RuntimeError("codex did not complete a turn (auth/quota? run `codex login`)")
    return await list_codex_models(force=True)  # refresh + return the account's REAL live models


def codex_sandbox_for(role: Any) -> str:
    """The Codex sandbox preset NAME for a role: 'read_only' when its no_tools denies shell or write
    (openai_codex/_sandbox.py: Sandbox.read_only = file reads, no writes; the preset's ReadOnlySandboxPolicy
    has networkAccess=False), else 'full_access' (unchanged — the localhost bridge needs network)."""
    return "read_only" if _conf.is_confined(_conf.role_confinement(role)) else "full_access"


_READONLY_NOTE = (
    "\n\n[RUNTIME NOTE — Codex, READ-ONLY SANDBOX] This role is static-only: your sandbox is read-only (no "
    "file writes, no network). You may read files and run read-only inspection commands. The platform's "
    "pipeline tools (record_data / report_finding / spawn_agent / ask_user) are NOT reachable from this "
    "sandbox — put your complete results (findings with severity, location, detail, reproduction; and the "
    "recommended next step) in your FINAL message, and stop.\n"
)


def _reasoning_text(root: Any) -> str:
    """Best-effort human-readable text from a ReasoningThreadItem (Codex usually redacts raw reasoning but a
    `summary` is often present). Flattens summary/content parts to a string; returns '' when nothing useful."""
    parts: list[str] = []
    for attr in ("summary", "content"):
        val = getattr(root, attr, None)
        if not val:
            continue
        seq = val if isinstance(val, (list, tuple)) else [val]
        for item in seq:
            if isinstance(item, str):
                parts.append(item)
            else:
                t = getattr(item, "text", None) or getattr(getattr(item, "root", None), "text", None)
                if t:
                    parts.append(str(t))
    return "\n".join(p for p in parts if p and p.strip()).strip()


def _codex_error_text(err: Any) -> str:
    """Human-readable message from a Codex TurnError. Its `.message` is often a JSON blob
    ({"error":{"message":"…"}}) — dig out the inner message so the operator sees 'model not supported',
    not a raw payload dump."""
    if err is None:
        return "codex turn error"
    raw = str(getattr(err, "message", "") or err)
    try:
        import json as _json
        obj = _json.loads(raw)
        inner = (obj.get("error") or {}).get("message") or obj.get("message")
        if inner:
            return f"codex: {inner}"
    except Exception:
        pass
    return f"codex turn error: {raw[:240]}"


def _jsonable(value: Any) -> Any:
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, dict):
        return {str(k): _jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(v) for v in value]
    if hasattr(value, "model_dump"):
        return _jsonable(value.model_dump())
    if hasattr(value, "__dict__"):
        return {str(k): _jsonable(v) for k, v in vars(value).items() if not str(k).startswith("_")}
    return str(value)


def _mcp_result_data(result: Any) -> tuple[str, Any]:
    """Return a readable fallback and the original JSON-compatible MCP payload."""
    structured = getattr(result, "structured_content", None) or getattr(result, "structuredContent", None)
    if structured is None and isinstance(result, dict):
        structured = result.get("structuredContent") or result.get("structured_content")
    content = getattr(result, "content", None)
    if content is None and isinstance(result, dict):
        content = result.get("content")
    if content is None:
        return "", _jsonable(structured)
    seq = content if isinstance(content, (list, tuple)) else [content]
    parts: list[str] = []
    for item in seq:
        if isinstance(item, str):
            parts.append(item)
        elif isinstance(item, dict):
            parts.append(str(item.get("text") or item.get("data") or item))
        else:
            t = getattr(item, "text", None)
            parts.append(str(t) if t is not None else str(item))
    payload = structured if structured is not None else content
    return "\n".join(p for p in parts if p and str(p).strip()).strip(), _jsonable(payload)


def _host_codex_config() -> Any:
    """CodexConfig for a host (non-sandboxed) Codex: the default launch + only Codex's own credential."""
    from openai_codex import CodexConfig

    return CodexConfig(env=_envguard.runtime_auth("codex"))


class CodexAgent:
    """LiveAgent-compatible surface (session_id/kind/pentest_id/role + start/send/interrupt/stop/set_model)
    so the registry helpers and endpoints treat a Codex agent identically to Claude/Copilot/OpenAI/Cursor."""

    def __init__(
        self,
        session_id: str,
        publish: Publish,
        *,
        system_prompt: str,
        model: str | None,
        cwd: str,
        pentest_id: str | None,
        api_key: str | None = None,
        role: Role | str | None = None,
        kind: str = "agent",
        tools_dir: str | None = None,   # where to drop the bridge helper (usually <outputs>/.tools)
        flag_format: str | None = None,
        flag_gate: bool = True,
        # Pipeline callbacks — reached via the HTTP bridge (handle_tool), so Codex records findings/data,
        # validates, and spawns natively, exactly like the other runtimes.
        record_finding: Callable[[dict], dict | None] | None = None,
        record_data: Callable[[dict], dict | None] | None = None,
        validate_finding: Callable[[dict], dict | None] | None = None,
        spawn_agent: Callable[[dict], Awaitable[dict | None]] | None = None,
        overseer_controls: dict[str, Any] | None = None,
        on_ask_user: Callable[[dict], Awaitable[None]] | None = None,
        mcp_config: dict[str, Any] | None = None,  # {"mcp_servers": {...}} overlay for thread_start
        reasoning_effort: str | None = None,       # none|minimal|low|medium|high — thread config
        record_resume: Callable[..., None] | None = None,  # persist the resume token
        resume_token: str | None = None,                   # a prior codex thread id → thread_resume it
    ):
        self.session_id = session_id
        self.publish = publish
        self.kind = kind
        self.pentest_id = pentest_id
        self.role_def = role if isinstance(role, Role) else get_role(role)
        self.role = self.role_def.key
        self.runtime = "codex"
        self._turn_end_reason = "completed"  # Why the last turn stopped (idle status)
        self._turn_end_detail = ""
        self.system_prompt = system_prompt
        self.model = model
        self.cwd = cwd
        self.api_key = (api_key or "").strip() or None  # ambient auth by default; reserved for future key use
        self.flag_format = (flag_format or "").strip() or None
        self.flag_gate_on = bool(flag_gate)
        self._cb_finding = record_finding
        self._cb_data = record_data
        self._cb_validate = validate_finding
        self._cb_spawn = spawn_agent
        self._overseer = overseer_controls
        self._on_ask_user = on_ask_user
        self._mcp_config = mcp_config or None
        self._reasoning_effort = (reasoning_effort or "").strip().lower() or None
        self._record_resume = record_resume
        self._resume_token = (resume_token or "").strip() or None  # codex thread id to resume

        self.inbox: asyncio.Queue = asyncio.Queue()
        self._stop = False
        self._killed = False           # current turn interrupted deliberately (not a crash)
        self._task: asyncio.Task | None = None
        self._codex: Any = None        # AsyncCodex, held open for the agent's life
        self._thread: Any = None       # AsyncThread, native multi-turn (created on the first turn)
        self._turn: Any = None         # current AsyncTurnHandle (for interrupt)
        self._last_model: str | None = None
        # Untruncated tail of REAL command output — the flag provenance gate checks a captured flag against
        # THIS, not the 8000-char display truncation (a real flag can land past the display cut).
        self._raw_full: list[str] = []
        self._cmd_out: dict[str, str] = {}   # item_id -> streamed command output (assembled for provenance)
        self._tools_dir = tools_dir
        self._helper_path: str | None = None
        self._tool_dir: str | None = None
        # Role confinement: a static-only role runs in Codex's READ-ONLY sandbox (no writes, no network).
        self._sandbox_name = codex_sandbox_for(self.role_def)
        self._read_only = self._sandbox_name == "read_only"
        # Docker sandbox (sandbox.py "sandboxed workers"): with a CliPlan `codex app-server` runs INSIDE the
        # pentest container via CodexConfig.launch_args_override (openai_codex/client.py CodexClient.start).
        self._sbx: _dsandbox.CliPlan | None = None
        self._sbx_err: str | None = None
        try:
            self._sbx = _dsandbox.cli_plan_for(pentest_id, "codex", cwd)
        except _dsandbox.SandboxError as exc:
            self._sbx_err = str(exc)

    def _sandbox(self) -> Any:
        return getattr(Sandbox, self._sandbox_name) if Sandbox is not None else None

    def _cpath(self, text: str) -> str:
        """Host workspace paths → /workspace when the app-server runs in the Docker sandbox (else unchanged)."""
        return self._sbx.to_container(text) if self._sbx else text

    async def _codex_config(self) -> Any:
        """CodexConfig that launches `codex app-server --listen stdio://` INSIDE the pentest container
        (launch_args_override replaces the whole argv — openai_codex/client.py CodexClient.start). Ensures the
        container first; raises SandboxError (fail closed) when Docker is unavailable."""
        from openai_codex import CodexConfig

        assert self._sbx is not None
        await asyncio.to_thread(self._sbx.ensure)
        argv, _ = self._sbx.argv([_dsandbox.CLI_SPECS["codex"].cmd, "app-server", "--listen", "stdio://"])
        return CodexConfig(launch_args_override=tuple(argv), cwd=self.cwd, env=_envguard.runtime_auth("codex"))

    # ---------- lifecycle (mirrors LiveAgent / CursorAgent) ----------
    async def start(self, initial: str | None = None) -> None:
        if not self._read_only:  # the bridge can't work from a read-only, no-network sandbox
            self._write_helper()
        if initial:
            await self.inbox.put(initial)
        self._task = asyncio.create_task(self._run())

    def _write_helper(self) -> None:
        """Drop the per-agent bridge helper (concurrency-safe: named by this session id). Best-effort — if it
        can't be written, the agent still runs on native tools. Identical mechanism to the Cursor runtime.
        Issues a FRESH bridge token every time (start and every resume rewrite this file at the same path)."""
        if self._cb_data is None and self._cb_finding is None and self._cb_spawn is None:
            return  # a chat/overseer Codex session with no pipeline callbacks — no bridge needed
        root = self._tools_dir or os.path.join(self.cwd, ".pt_tools")
        try:
            self._tool_dir = os.path.join(root, self.session_id)
            os.makedirs(self._tool_dir, exist_ok=True)
            self._helper_path = os.path.join(self._tool_dir, "run.py")
            port = os.environ.get("PENTEST_BRIDGE_PORT", "8000")
            host = self._sbx.bridge_host if self._sbx else "127.0.0.1"  # in-container → host.docker.internal
            url = f"http://{host}:{port}/api/session/{self.session_id}/agent-tool"
            with open(self._helper_path, "w", encoding="utf-8") as f:
                f.write(_helper_source(url, bridge_auth.issue(self.session_id)))
        except Exception:
            log.exception("codex bridge helper write failed (session=%s)", self.session_id)
            bridge_auth.revoke(self.session_id)
            self._helper_path = self._tool_dir = None

    async def send(self, text: str) -> None:
        await self.inbox.put(text)

    async def set_model(self, model: str | None) -> None:
        # Codex model is applied per-turn (thread.turn(model=...)); record it for the NEXT turn.
        self.model = model

    async def interrupt(self) -> None:
        """Halt the in-flight turn. The thread stays alive; the next turn continues the SAME Codex
        conversation (context preserved) — this is 'pause'."""
        self._killed = True
        turn = self._turn
        if turn is not None:
            try:
                await turn.interrupt()
            except Exception:
                log.exception("codex turn interrupt failed (session=%s)", self.session_id)

    async def pause(self) -> None:
        """DURABLE pause: mark the freeze and interrupt the in-flight turn. The _run loop then parks at the
        shared pause gate (live_agents.wait_while_paused) rather than starting the next (or held) message, so
        no re-feed un-pauses it. Held messages run, in order, on resume()."""
        live_agents.set_paused(self.session_id, True)
        await self.interrupt()

    async def resume(self) -> None:
        live_agents.set_paused(self.session_id, False)

    async def stop(self) -> None:
        self._stop = True
        live_agents.release_paused(self.session_id)  # leave the pause gate at once (no hang on stop-while-paused)
        await self.interrupt()
        await self.inbox.put(None)  # unblock the loop

    # ---------- the run loop (one AsyncCodex + Thread for the whole session) ----------
    async def _run(self) -> None:
        try:
            await self.publish({"kind": "status", "session_id": self.session_id, "state": "idle"})
            if AsyncCodex is None:
                await self.publish({"kind": "error", "session_id": self.session_id, "message": (
                    f"openai-codex SDK not installed — `pip install openai-codex` ({_CODEX_IMPORT_ERR})")})
                return
            if self._read_only:
                await self.publish({"kind": "note", "session_id": self.session_id, "message": (
                    f"'{self.role}' is a static-only role: on Codex it runs in the READ-ONLY sandbox (no file "
                    "writes, no network), so it cannot reach the pipeline bridge — its results arrive in its final "
                    "message, not as recorded findings/data. Use Claude or the own-loop runtime for this role "
                    "if you need structured records.")})
            if self._sbx_err:  # sandbox_strict and not containerizable: never fall back to the host
                await self.publish({"kind": "error", "session_id": self.session_id, "message": self._sbx_err})
                return
            # The SDK starts the CLI from os.environ.copy() (already quarantined by envguard) + config.env: add
            # back only Codex's own credential. Codex's default shell_environment_policy keeps *KEY*/*TOKEN*
            # variables out of the shells it runs.
            self._codex = (AsyncCodex(config=await self._codex_config()) if self._sbx
                           else AsyncCodex(config=_host_codex_config()))
            await self._codex.__aenter__()
            if not self._sbx:
                from . import proc_tracker
                proc_tracker.track(self.session_id, proc_tracker.find_pid(self._codex), self.pentest_id)
            while not self._stop:
                text = await self.inbox.get()
                if text is None or self._stop:
                    break
                # DURABLE pause gate: hold a delivered message while frozen; nothing starts a turn
                # until resume(). Queued items stay in order and run exactly once on resume.
                if live_agents.is_paused(self.session_id) and not self._stop:  # idle because the operator froze it
                    pef = live_agents.end_fields(self.session_id, "paused", "")
                    await self.publish({"kind": "status", "session_id": self.session_id, "state": "idle", **pef})
                await live_agents.wait_while_paused(self.session_id, lambda: self._stop)
                if self._stop:
                    break
                self._turn_end_reason, self._turn_end_detail = "completed", ""  # reset for this turn
                await self.publish({"kind": "status", "session_id": self.session_id, "state": "running"})
                await self._run_turn(text)
                if not self._stop:
                    # Carry WHY this turn stopped onto the idle status.
                    tef = live_agents.end_fields(self.session_id, self._turn_end_reason, self._turn_end_detail)
                    await self.publish({"kind": "status", "session_id": self.session_id, "state": "idle", **tef})
        except Exception as exc:  # noqa: BLE001
            self._end_reason, self._end_detail = live_agents.classify_error(exc)
            await self.publish({"kind": "error", "session_id": self.session_id,
                                "message": f"{type(exc).__name__}: {exc}"})
        finally:
            bridge_auth.revoke(self.session_id)  # the helper's token dies with the session
            if self._codex is not None:
                try:
                    await self._codex.__aexit__(None, None, None)
                except Exception:
                    log.exception("codex shutdown failed (session=%s)", self.session_id)
            if self._sbx is not None:  # the local docker client is gone; kill the app-server inside the container
                await asyncio.to_thread(self._sbx.kill)
            reason = "stopped" if getattr(self, "_stop", False) else getattr(self, "_end_reason", "completed")
            ef = live_agents.end_fields(self.session_id, reason, getattr(self, "_end_detail", ""))
            await self.publish({"kind": "done", "session_id": self.session_id, "summary": "session ended", **ef})
            await self.publish({"kind": "status", "session_id": self.session_id, "state": "done", **ef})
            live_agents._REGISTRY.pop(self.session_id, None)
            live_agents.cleanup_session(self.session_id)

    async def _run_turn(self, text: str) -> None:
        model = (self.model or "").strip() or None
        # First turn: create the thread with the system prompt + bridge preamble as developer_instructions
        # (Codex keeps them for every later turn on this thread — the native multi-turn context).
        if self._thread is None:
            _board_ok = self.role_def.key in board.GATED_ROLES
            if self._read_only:
                note = _READONLY_NOTE
            elif self._helper_path:
                note = _bridge_note(self._helper_path, self._tool_dir, board_tools=_board_ok,
                                    target_tool=agent_target.granted(self.role_def),
                                    extra_examples=agent_verdicts.bridge_examples(self.role_def)
                                    + _agent_loot.bridge_examples(self.role_def)
                                    + _subagent_bridge_example(self.role_def),
                                    ).replace("Cursor CLI", "Codex")
            else:
                note = ("\n\n[RUNTIME NOTE — Codex] You have shell + file tools only. Write any structured "
                        "output as markdown under ./outputs/. ask_user / spawn_agent are unavailable — state "
                        "blockers in your final message and stop.\n")
            try:
                if self._resume_token:
                    # CONTINUE a prior conversation: codex persists the thread (~/.codex), so
                    # thread_resume rehydrates its full history — no need to re-send developer_instructions.
                    # A confined role re-asserts its read-only sandbox on resume (thread_resume accepts
                    # `sandbox`, openai_codex/api.py) rather than trusting whatever the stored thread had.
                    self._thread = await self._codex.thread_resume(
                        self._resume_token, **({"sandbox": self._sandbox()} if self._read_only else {}))
                    self._resume_token = None  # one-shot: later turns reuse the live thread object
                else:
                    # Config overlay merges MCP servers + reasoning effort (the config.toml
                    # `model_reasoning_effort` key). Only sent when non-empty.
                    cfg = dict(self._mcp_config or {})
                    if self._reasoning_effort:
                        cfg["model_reasoning_effort"] = self._reasoning_effort
                    self._thread = await self._codex.thread_start(
                        model=model,
                        # full filesystem + network (bridge posts to :8000) — or READ-ONLY for a static role
                        sandbox=self._sandbox(),
                        approval_mode=ApprovalMode.deny_all,  # never prompt for approval (headless-safe)
                        # in the container the app-server sees /workspace, not the host path
                        cwd=self._sbx.container_cwd() if self._sbx else self.cwd,
                        developer_instructions=self._cpath(self.system_prompt + note),
                        **({"config": cfg} if cfg else {}),
                    )
            except Exception as exc:  # noqa: BLE001
                await self.publish({"kind": "error", "session_id": self.session_id,
                                    "message": self._friendly_err("thread_start", exc, model)})
                return
            # Persist the codex thread id so this conversation can be resumed after a restart.
            tid = getattr(self._thread, "id", None)
            if tid and self._record_resume:
                try:
                    self._record_resume(token=str(tid))
                except Exception:
                    log.exception("record_resume failed (session=%s)", self.session_id)
            if model and model != self._last_model:
                self._last_model = model
                await self.publish({"kind": "model", "session_id": self.session_id, "model": model})

        self._killed = False
        self._cmd_out.clear()  # command item-ids are per-turn; bound this buffer to the current turn
        try:
            # A confined role pins read-only on EVERY turn too (turn() accepts `sandbox`, openai_codex/api.py),
            # so no per-turn default can widen it.
            self._turn = await self._thread.turn(
                self._cpath(text), model=model, **({"sandbox": self._sandbox()} if self._read_only else {}))
            async for ev in self._turn.stream():
                try:
                    await self._emit(ev)
                except Exception:
                    log.exception("codex emit failed (session=%s)", self.session_id)
        except Exception as exc:  # noqa: BLE001
            if not self._killed and not self._stop:
                await self.publish({"kind": "error", "session_id": self.session_id,
                                    "message": self._friendly_err("turn", exc, model)})
        finally:
            self._turn = None

    def _friendly_err(self, where: str, exc: Exception, model: str | None) -> str:
        """A readable error, with a quota/model hint when Codex reports usage limits or an unavailable model."""
        msg = f"{type(exc).__name__}: {exc}"
        low = msg.lower()
        if any(k in low for k in ("usage limit", "quota", "rate limit", "too many requests", "insufficient")):
            return (f"Codex model '{model or 'default'}' is unavailable — {msg}. Leave the model blank to use "
                    "your account default, or check your ChatGPT/Codex plan usage.")
        if "unauthor" in low or "login" in low or "credential" in low or "auth" in low:
            return f"Codex auth failed ({where}) — run `codex login`. ({msg})"
        return f"codex {where} failed: {msg}"

    # ---------- event normalization: Codex SDK Notification -> AgentEvent ----------
    async def _emit(self, ev: Any) -> None:
        method = getattr(ev, "method", None)
        payload = getattr(ev, "payload", None)
        sid = self.session_id
        if payload is None:
            return
        if method == "error":
            # A TURN error (e.g. an unsupported model → HTTP 400) arrives as a stream event, NOT an exception —
            # so if we don't surface it here the turn just ends silently and the agent looks like it "did
            # nothing" (the exact "codex not working" symptom). Publish it so the operator sees the real reason.
            if getattr(payload, "will_retry", False):
                return  # transient; codex will retry — don't alarm the operator
            await self.publish({"kind": "error", "session_id": sid,
                                "message": _codex_error_text(getattr(payload, "error", None))})
            return
        if method == "item/commandExecution/outputDelta":
            # Assemble streamed command output per item so the provenance gate sees the REAL, untruncated text.
            iid = str(getattr(payload, "item_id", "") or "")
            delta = getattr(payload, "delta", None)
            if iid and delta:
                self._cmd_out[iid] = (self._cmd_out.get(iid, "") + str(delta))[-200_000:]
            return
        if method == "thread/tokenUsage/updated":
            # Context/usage meter: codex reports token usage per turn — surface it like the own-loop
            # so the window shows context fill. `last` = this turn, `total` = cumulative across the thread.
            tu = getattr(payload, "token_usage", None)
            if tu is not None:
                last = getattr(tu, "last", None)
                total = getattr(tu, "total", None)
                await self.publish({
                    "kind": "usage", "session_id": sid,
                    "context_tokens": int(getattr(last, "total_tokens", 0) or 0),
                    "context_max": int(getattr(tu, "model_context_window", 0) or 0),
                    "in_tokens": int(getattr(total, "input_tokens", 0) or 0),
                    "out_tokens": int(getattr(total, "output_tokens", 0) or 0),
                    # TokenUsageBreakdown.cached_input_tokens is a SUBSET of input_tokens (OpenAI semantics)
                    "cache_read_tokens": int(getattr(total, "cached_input_tokens", 0) or 0),
                })
            return
        if method in ("item/agentMessage/delta", "turn/started"):
            return  # deltas are folded into the completed item; turn markers aren't surfaced
        if method != "item/completed":
            return
        item = getattr(payload, "item", None)
        root = getattr(item, "root", None)
        rt = getattr(root, "type", None)
        if rt == "agentMessage":
            txt = (getattr(root, "text", "") or "").rstrip()
            if txt:
                await self.publish({"kind": "assistant_text", "session_id": sid, "text": txt + "\n", "delta": True})
        elif rt == "reasoning":
            txt = _reasoning_text(root)
            if txt:
                await self.publish({"kind": "thinking", "session_id": sid, "text": txt})
        elif rt == "commandExecution":
            call_id = str(getattr(root, "id", "") or "")
            command = getattr(root, "command", "") or ""
            exit_code = getattr(root, "exit_code", None)
            output = str(getattr(root, "aggregated_output", "") or "") or self._cmd_out.get(call_id, "")
            is_err = exit_code not in (0, None)
            await self.publish({"kind": "tool_call", "session_id": sid, "call_id": call_id,
                                "name": "shell", "input": {"command": command}})
            if output and not is_err:
                self._raw_full.append(output)          # untruncated — for the flag provenance gate
                if len(self._raw_full) > 60:
                    self._raw_full = self._raw_full[-60:]
            await self.publish({"kind": "tool_result", "session_id": sid, "call_id": call_id,
                                "output": output[:8000], "is_error": is_err})
        elif rt == "mcpToolCall":
            # An external MCP tool call (IDA Pro / Burp / …). Surface it as a tool_call + tool_result
            # so it's visible in the window. Deliberately NOT appended to self._raw_full: an MCP result is a
            # TOOL result, not the target emitting real execution output, so the flag gate stays blind to it.
            server = str(getattr(root, "server", "") or "")
            tool = str(getattr(root, "tool", "") or "")
            call_id = str(getattr(root, "id", "") or "")
            args = getattr(root, "arguments", None)
            if isinstance(args, dict):
                inp = args
            elif hasattr(args, "model_dump"):
                inp = args.model_dump()
            else:
                inp = {"arguments": str(args)} if args is not None else {}
            err = getattr(root, "error", None)
            is_err = err is not None
            out, structured = ((str(getattr(err, "message", "") or "error"), None)
                               if is_err else _mcp_result_data(getattr(root, "result", None)))
            await self.publish({"kind": "tool_call", "session_id": sid, "call_id": call_id,
                                "name": tool or "mcp", "server_name": server or None, "input": inp})
            await self.publish({"kind": "tool_result", "session_id": sid, "call_id": call_id,
                                "output": out[:8000], "is_error": is_err,
                                "structured_output": structured, "content_type": "application/json",
                                "server_name": server or None})
        # userMessage (the echo of our own prompt) and any other item types are not surfaced.

    def _raw_output(self) -> str:
        """Recent REAL command output (untruncated tail) — what the flag provenance gate verifies against."""
        return "\n".join(self._raw_full)[-200_000:]

    # ---------- pipeline tools over the HTTP bridge ----------
    # SECURITY / SYNC: this method is intentionally a faithful copy of CursorAgent.handle_tool — same callbacks,
    # same events, and the SAME flag-provenance gate. The gate must NEVER be weakened: a flag is only VERIFIED
    # when it appears in real execution output (self._raw_output()). Keep this in lockstep with the Cursor copy.
    async def handle_tool(self, tool: str, args: dict) -> dict:
        """Execute a pipeline tool the Codex agent invoked through the bridge helper. Runs the SAME file-store
        callbacks and publishes the SAME finding/data events as every other runtime, so a Codex agent records
        findings/data, validates, and advances the pipeline natively. Returns {"ok","result"}; `result` is the
        text the helper prints back to the agent. `spawn_agent` respects the phase gate (auto_proceed): OFF
        (default) hands off to the operator instead of auto-launching (Codex can't ask_user)."""
        tool = (tool or "").strip()
        args = args if isinstance(args, dict) else {}
        sid, pid, rd = self.session_id, self.pentest_id, self.role_def
        try:
            if tool == "record_data":
                if TOOL_RECORD_DATA not in rd.tools:
                    return {"ok": False, "result": "record_data is not available to your role."}
                kind = str(args.get("kind", "note")).strip().lower()
                if kind not in DATA_KINDS:
                    kind = "note"
                title = str(args.get("title", "")).strip() or "untitled"
                body = str(args.get("body", "")).strip()
                tags = [t.strip() for t in str(args.get("tags", "")).split(",") if t.strip()]
                if kind == "flag" and self.flag_gate_on:
                    fmt = current_flag_format(self.pentest_id, self.flag_format)  # live: mid-run edits apply
                    flag = extract_flag(body, fmt)
                    verdict, reason = verify_flag(flag, self._raw_output(), flag_format=fmt)
                    await self.publish({"kind": "flag_gate", "session_id": sid, "pentest_id": pid,
                                        "verdict": verdict, "flag": flag, "reason": reason})
                    if verdict == PLACEHOLDER:
                        return {"ok": False,
                                "result": f"FLAG REJECTED (placeholder): {reason} NOT recorded — capture the real flag."}
                    tag = VERIFIED if verdict == VERIFIED else CANDIDATE
                    tags = [t for t in tags if t not in (VERIFIED, CANDIDATE, PLACEHOLDER, BAD_FORMAT)] + [tag]
                    if tag == CANDIDATE:
                        body += ("\n\n> [provenance gate: CANDIDATE — not auto-verified from real execution "
                                 "output; surfaced to the operator to confirm]")
                entry = {"session_id": sid, "pentest_id": pid, "source_role": rd.key, "kind": kind,
                         "title": title, "body": body, "location": str(args.get("location", "")).strip(),
                         "tags": tags}
                row = (self._cb_data(entry) if self._cb_data else None) or entry
                row.setdefault("pentest_id", pid)
                await self.publish({"kind": "data", "session_id": sid, "entry": row})
                if rd.key in board.GATED_ROLES and (kind == "flag" or (kind == "note" and board.is_alert_title(title))):
                    try:
                        await live_agents.broadcast_board(pid, sid, board.alert_text(rd.key, title),
                                                          channel=board.channel_for(sid))
                    except Exception:
                        log.exception("board broadcast failed (pentest=%s)", pid)
                rid = f", id {row.get('id')}" if row.get("id") else ""
                if kind == "flag":
                    if not self.flag_gate_on:
                        return {"ok": True, "result": f"Recorded flag '{title}' (provenance gate OFF — as-is){rid}."}
                    return {"ok": True, "result": f"Recorded flag '{title}' tagged '{tags[-1]}'{rid}."}
                return {"ok": True, "result": f"Recorded {kind} '{title}' into the knowledge store{rid}."}

            if tool == "report_finding":
                if TOOL_REPORT_FINDING not in rd.tools:
                    return {"ok": False, "result": "report_finding is not available to your role."}
                sev = str(args.get("severity", "info")).strip().lower()
                _reject = _fg.reject_finding(str(args.get("title", "")), str(args.get("detail", "")), sev,
                                             impact=str(args.get("impact", "")),
                                             reproduction=str(args.get("reproduction", "")))
                if _reject:
                    return {"ok": False, "result": _reject}
                finding = {
                    "session_id": sid, "pentest_id": pid, "source_role": rd.key,
                    "title": str(args.get("title", "")).strip() or "untitled finding",
                    "severity": sev if sev in _SEVERITIES else "info",
                    "location": str(args.get("location", "")).strip(), "detail": str(args.get("detail", "")).strip(),
                    "impact": str(args.get("impact", "")).strip(), "reproduction": str(args.get("reproduction", "")).strip(),
                    "poc_path": str(args.get("poc_path", "")).strip(), "mitigation": str(args.get("mitigation", "")).strip(),
                    "cvss": str(args.get("cvss", "")).strip(), "cwe": str(args.get("cwe", "")).strip(),
                    **_fg.extra_finding_fields(args),
                }
                row = (self._cb_finding(finding) if self._cb_finding else None) or {**finding, "id": uuid.uuid4().hex[:12]}
                row.setdefault("pentest_id", pid)
                await self.publish({"kind": "finding", "session_id": sid, "finding": row})
                return {"ok": True, "result": f"Recorded finding '{row['title']}' ({row['severity']}), id {row.get('id')}." + _fg.duplicate_note(row)}

            if tool == "validate_finding":
                if TOOL_VALIDATE_FINDING not in rd.tools:
                    return {"ok": False, "result": "validate_finding is not available to your role."}
                patch = {"id": str(args.get("finding_id", "")).strip(),
                         "status": str(args.get("status", "open")).strip().lower(),
                         "reproduction": str(args.get("reproduction", "")).strip() or None,
                         "poc_path": str(args.get("poc_path", "")).strip() or None,
                         "evidence_id": str(args.get("evidence_id", "")).strip() or None,
                         **_fg.extra_validation_fields(args)}
                row = self._cb_validate(patch) if self._cb_validate else None
                if row is None:
                    return {"ok": False, "result": f"No finding with id '{patch['id']}' to update."}
                row.setdefault("pentest_id", pid)
                await self.publish({"kind": "finding", "session_id": sid, "finding": row})
                return {"ok": True, "result": _gate_msg(patch["status"], row)}

            if tool == "spawn_agent":
                if not (rd.spawns and self._cb_spawn is not None):
                    return {"ok": False, "result": "spawning is not available to your role."}
                from .state import PENTESTS  # lazy: read the live phase-gate setting
                auto = bool((PENTESTS.get(pid or "", {}) or {}).get("auto_proceed"))
                if not auto:
                    # Phase gate ON (auto-proceed off, the default): Codex can't ask_user, so instead of
                    # silently bypassing the operator-gated transition, hand off — the operator launches next.
                    return {"ok": True, "result": (
                        "PHASE GATE is ON (auto-proceed off): I did NOT auto-launch the next stage — the "
                        "operator gates phase transitions. In your FINAL message, name the next role + the "
                        "handoff context so the operator can launch it. (Turn ON auto-proceed to let this "
                        "Codex agent advance the pipeline itself.)")}
                res = await self._cb_spawn({"role": args.get("role"), "context": args.get("context"),
                                            "name": args.get("name"), "refs": args.get("refs")})
                if not res or res.get("error"):
                    return {"ok": False, "result": (res or {}).get("error", "spawn failed")}
                if res.get("queued"):
                    return {"ok": True, "result": f"Handed off to the existing {res['role']}. Do not spawn another."}
                return {"ok": True, "result": f"Spawned {res['role']} agent '{res['name']}' (id {res['id']})."}

            if tool == "read_board":
                if rd.key not in board.GATED_ROLES:
                    return {"ok": False, "result": "read_board is not available to your role."}
                base = os.path.join(self.cwd, "outputs")
                return {"ok": True, "result": board.format_board(base, board.channel_for(sid))}

            if tool == "write_board":
                if rd.key not in board.GATED_ROLES:
                    return {"ok": False, "result": "write_board is not available to your role."}
                text = str(args.get("text", "")).strip()
                if not text:
                    return {"ok": False, "result": "empty text — nothing posted."}
                ch = board.channel_for(sid)
                title = board.note_title(str(args.get("kind", "fact")), text)
                entry = {"session_id": sid, "pentest_id": pid, "source_role": rd.key, "kind": "note",
                         "title": title, "body": text, "location": "", "tags": board.channel_tags(ch)}
                row = (self._cb_data(entry) if self._cb_data else None) or entry
                row.setdefault("pentest_id", pid)
                await self.publish({"kind": "data", "session_id": sid, "entry": row})
                n = 0
                try:
                    n = await live_agents.broadcast_board(pid, sid, board.alert_text(rd.key, title), channel=ch)
                except Exception:
                    log.exception("board broadcast failed (pentest=%s)", pid)
                return {"ok": True, "result": f"Posted '{title}'." + (f" Alerted {n} teammate(s)." if n else "")}

            if tool == "http_request":
                if not agent_http.granted(rd):
                    return {"ok": False, "result": "http_request is not available to your role."}
                # approve=None: the bridge helper can't wait for a human, so a gated request is REFUSED.
                out = await agent_http.run(args, session_id=sid, pentest_id=pid, cwd=self.cwd, approve=None)
                ok = not out.startswith(("ERROR", "REFUSED", "DENIED"))
                if ok:  # real target output → flag provenance, like a shell command's output
                    self._raw_full = (self._raw_full + [out])[-60:]
                return {"ok": ok, "result": out}

            if tool == "target_status":
                if not agent_target.granted(rd):
                    return {"ok": False, "result": "target_status is not available to your role."}
                out = await agent_target.run(args, pentest_id=pid)
                return {"ok": not out.startswith("ERROR"), "result": out}

            if tool in ("skeptic_verdict", "retest_verdict"):  # shared impl (agent_verdicts), role-gated
                if not (agent_verdicts.skeptic_granted(rd) if tool == "skeptic_verdict"
                        else agent_verdicts.retest_granted(rd)):
                    return {"ok": False, "result": f"{tool} is not available to your role."}
                out, row = (agent_verdicts.run_skeptic(args, pentest_id=pid, session_id=sid)
                            if tool == "skeptic_verdict" else
                            agent_verdicts.run_retest(args, pentest_id=pid, session_id=sid,
                                                      exec_output=self._raw_output()))
                if row is not None:
                    row.setdefault("pentest_id", pid)
                    await self.publish({"kind": "finding", "session_id": sid, "finding": row})
                return {"ok": row is not None, "result": out}

            if tool in ("record_loot", "read_loot", "use_loot"):  # engagement-wide loot channel (agent_loot)
                from . import agent_loot as _al
                if tool == "record_loot":
                    if not _al.record_granted(rd):
                        return {"ok": False, "result": "record_loot is not available to your role."}
                    out, row = _al.run_record(args, pentest_id=pid, session_id=sid, source_role=rd.key)
                    if row is not None:
                        from . import loot as _loot_mod
                        try:
                            await live_agents.broadcast_board(pid, sid, _loot_mod.alert_text(
                                row["kind"], row["title"], row.get("where_found", ""), rd.key,
                                board.channel_for(sid)), channel=None)
                        except Exception:
                            log.exception("loot broadcast failed (pentest=%s)", pid)
                    return {"ok": row is not None, "result": out}
                if tool == "use_loot":
                    if not _al.use_granted(rd):
                        return {"ok": False, "result": "use_loot is not available to your role."}
                    return {"ok": True, "result": _al.run_use(args, pentest_id=pid, session_id=sid)}
                if not _al.read_granted(rd):
                    return {"ok": False, "result": "read_loot is not available to your role."}
                return {"ok": True, "result": _al.run_read(args, pentest_id=pid, session_id=sid)}

            from . import agent_setup as _asetup  # guided-setup tools (role 'setup'); consent gates can't wait
            if _asetup.granted(rd) and tool in _asetup.TOOLS:
                async def _ask(_q: str) -> str:  # the bridge can't block for a human → decline consent gates
                    return ""
                out = await _asetup.run(tool, args, pentest_id=pid, session_id=sid, publish=self.publish,
                                        ask=_ask)
                return {"ok": not out.startswith("ERROR"), "result": out}

            from . import agent_extra  # browser + propose_lesson (role-gated; shared with every runtime)
            extra = await agent_extra.bridge_dispatch(self, tool, args)
            if extra is not None:
                return extra
            from . import agent_research  # cve_lookup / web_search / fetch_page (public internet; role-gated)
            rres = await agent_research.bridge_dispatch(self, tool, args)
            if rres is not None:
                return rres
            from . import agent_subagent  # spawn_subagent helper (shared with every runtime)
            sub = await agent_subagent.bridge_dispatch(self, tool, args)
            if sub is not None:
                return sub

            if tool == "ask_user":
                return {"ok": False, "result": (
                    "ask_user is not available in the Codex runtime. State your question / blocker clearly in "
                    "your FINAL message and stop — the operator will respond.")}
            return {"ok": False, "result": f"unknown tool '{tool}'"}
        except Exception as exc:  # noqa: BLE001
            log.exception("codex handle_tool failed (session=%s, tool=%s)", sid, tool)
            return {"ok": False, "result": f"tool error: {type(exc).__name__}: {exc}"}
