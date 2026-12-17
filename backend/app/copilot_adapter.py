"""CopilotAgent — a second agent runtime, co-equal to the Claude `LiveAgent`.

It drives GitHub Copilot via the official **out-of-process** Python SDK (`github-copilot-sdk`,
`mode='copilot-cli'` → spawns the `copilot` CLI and talks JSON-RPC) and normalizes it into the SAME
`AgentEvent` stream + the SAME pipeline tools + the SAME PermissionBroker gate as the Claude runtime.
Purpose: run the orchestrator on the user's Copilot subscription (e.g. claude-haiku-4.5 / gpt-5-mini)
without spending the Claude plan.

SDK behaviour this adapter relies on:
  * `on_permission_request`, `on_event`, and custom-tool handlers all fire on the **main asyncio loop /
    same thread** — so awaiting a broker Future works exactly like the Claude PreToolUse hook, and
    `publish` needs no cross-thread marshalling.
  * Built-in tools (shell/write/read) surface as `tool.execution_start` / `tool.execution_complete`
    SessionEvents; `session.idle` = turn end (NOT session end); custom `@define_tool(skip_permission=True)`
    round-trips. Real model ids come from `client.list_models()`.

The shared callbacks (record_finding / record_data / validate_finding / spawn_agent / on_ask_user /
overseer_controls) are runtime-agnostic and built once in main; here we just expose them as Copilot tools.
"""

from __future__ import annotations

import asyncio
import logging
import os
import uuid
from typing import Any, Awaitable, Callable, Literal

from pydantic import BaseModel, Field

from copilot import CopilotClient, ToolResult, define_tool
from copilot.session import PermissionDecisionApproveOnce

from . import envguard as _envguard
from .claude_adapter import (_AUTO_APPROVE, _SEVERITIES, _escalation_reason, _id_note, hard_deny_reason,
                             host_protected_reason)
from . import board as _board
from . import loot as _loot
from . import confinement as _conf
from . import sandbox as _sandbox
from .finding_gate import FINDING_STATUSES
from .finding_gate import gate_message as _gate_msg
from . import finding_gate as _fg
from .flag_gate import current_flag_format
from .permissions import broker
from .roles import (
    DATA_KINDS,
    TOOL_RECORD_DATA,
    TOOL_REPORT_FINDING,
    TOOL_VALIDATE_FINDING,
    Role,
    get_role,
)

log = logging.getLogger("copilot_adapter")
Publish = Callable[[dict], Awaitable[None]]

# Registry shared with the Claude runtime, so count_for/has_role/find_by_kind/stop_agent see both.
from . import live_agents  # noqa: E402  (avoid a circular import at module load)

# --- a "deny" decision: prefer an explicit reject (with feedback) if the SDK exposes one ---
try:  # pragma: no cover - depends on SDK version
    from copilot.session import PermissionDecisionReject as _Reject  # type: ignore

    def _deny(msg: str):
        return _Reject(feedback=msg)
except Exception:  # fall back to the documented default-deny
    from copilot.session import PermissionDecisionUserNotAvailable as _Unavail  # type: ignore

    def _deny(_msg: str):
        return _Unavail()


# Static FALLBACK only (used when the live `client.list_models()` query below is unavailable). The dropdown
# uses the LIVE list; this is just a sane default set of current ids. Copilot's id space differs from the
# Claude SDK's (e.g. "claude-haiku-4.5" not "claude-haiku-4-5").
COPILOT_MODELS = [
    "auto", "claude-haiku-4.5", "gpt-5.4-mini", "gpt-5-mini", "gemini-3.1-pro-preview",
]
_COPILOT_MODELS = set(COPILOT_MODELS)
COPILOT_DEFAULT_MODEL = "claude-haiku-4.5"  # cheap default for testing the orchestrator


_models_cache: list[str] | None = None


async def list_copilot_models(force: bool = False) -> list[str]:
    """Live model list from the Copilot CLI (`client.list_models()`), cached after the first call.
    Falls back to the static `COPILOT_MODELS` if the CLI/login isn't available. Starting a client is
    ~slow (the CLI unpacks once), so we cache — call `force=True` to refresh."""
    global _models_cache
    if _models_cache is not None and not force:
        return _models_cache
    try:
        client = CopilotClient(log_level="error", env=_envguard.runtime_env("copilot"))
        await client.start()
        try:
            models = await client.list_models()
            ids = [i for i in (getattr(m, "id", None) or str(m) for m in models) if i]
        finally:
            try:
                await client.stop()
            except Exception:
                pass
        if ids:
            _models_cache = ids  # cache ONLY a real, non-empty live result
            return ids
    except Exception:
        log.exception("copilot list_models failed; using static fallback")
    # Fallback is NOT cached — so a transient CLI-not-ready failure at startup doesn't stick the dropdown on
    # the stale static list forever (the next call, or the Settings 'test', retries the live query).
    return list(COPILOT_MODELS)


async def probe_copilot() -> list[str]:
    """A genuine CONNECTION TEST for the Copilot runtime (used by the Settings 'test' button): start the
    Copilot CLI client and list its live models. Unlike `list_copilot_models`, this RAISES on failure (CLI
    not installed / not logged in) instead of silently falling back — so the caller can report a real
    ok/bad verdict. Refreshes the cache on success."""
    global _models_cache
    client = CopilotClient(log_level="error", env=_envguard.runtime_env("copilot"))
    await client.start()  # raises if the `copilot` CLI is missing or the user isn't logged in
    try:
        models = await client.list_models()
        ids = [getattr(m, "id", None) or str(m) for m in models]
        ids = [i for i in ids if i] or list(COPILOT_MODELS)
    finally:
        try:
            await client.stop()
        except Exception:
            pass
    _models_cache = ids
    return ids


def copilot_model(model: str | None) -> str:
    """Best-effort map whatever model id the agent carries onto a valid Copilot model id."""
    if not model:
        return COPILOT_DEFAULT_MODEL
    m = model.strip()
    if m in _COPILOT_MODELS:
        return m
    low = m.lower()
    if low.startswith("gpt"):
        return "gpt-5-mini"
    if low.startswith("gemini"):
        return "gemini-3.1-pro-preview"
    return COPILOT_DEFAULT_MODEL  # claude-* (with SDK-style ids) and anything unknown


# ---- tool parameter schemas (Pydantic; the SDK derives the JSON schema from these) ----
class _AskUser(BaseModel):
    question: str = Field(description="the decision/clarification you need from the operator")


# Enums sourced from the canonical constants, so the Copilot schemas can't drift from the other runtimes.
_Severity = Literal[tuple(_SEVERITIES)]  # type: ignore[valid-type]
_DataKind = Literal[tuple(DATA_KINDS)]  # type: ignore[valid-type]
_FindingStatus = Literal[tuple(FINDING_STATUSES)]  # type: ignore[valid-type]
_BoardKind = Literal[tuple(_board.BOARD_KINDS)]  # type: ignore[valid-type]


class _ReportFinding(BaseModel):
    title: str = Field(description="short, specific finding name")
    severity: _Severity = Field(description="one of: " + ", ".join(_SEVERITIES))
    detail: str = Field(description="what the issue is and why it is exploitable")
    location: str = Field("", description="file:line, URL, endpoint, or component")
    impact: str = Field("", description="what an attacker gains / business impact")
    reproduction: str = Field("", description="reproduction in two labelled parts — 'Setup:' then 'Run:' "
                              "(exact commands, or manual steps if no code is needed)")
    poc_path: str = Field("", description="workspace-relative path to the PoC code file (e.g. "
                          "outputs/validation/sqli_poc.py); omit if none")
    mitigation: str = Field("", description="how to fix it")
    cvss: str = Field("", description="CVSS v3.1 vector or base score; 'unknown' if unsure")
    cwe: str = Field("", description="CWE id e.g. CWE-89; 'unknown' if unsure")
    root_cause_key: str = Field("", description=_fg.FINDING_EXTRA_DESCRIPTIONS["root_cause_key"])
    sink: str = Field("", description=_fg.FINDING_EXTRA_DESCRIPTIONS["sink"])
    threat_actor: str = Field("", description=_fg.FINDING_EXTRA_DESCRIPTIONS["threat_actor"])
    boundary: str = Field("", description=_fg.FINDING_EXTRA_DESCRIPTIONS["boundary"])


class _RecordData(BaseModel):
    kind: _DataKind = Field(description="which kind of row: " + ", ".join(DATA_KINDS))
    title: str = Field(description="short label for this row")
    body: str = Field(description="the details, in markdown")
    location: str = Field("", description="optional file/path/url/component it concerns")
    tags: str = Field("", description="optional comma-separated tags")


class _WriteBoard(BaseModel):
    kind: _BoardKind = Field(description=" | ".join(_board.BOARD_KINDS))
    text: str = Field(description="the insight, one or two sentences (not a re-description of the challenge)")


class _ValidateFinding(BaseModel):
    finding_id: str = Field(description="the id of the finding to update")
    status: _FindingStatus = Field(description=" | ".join(FINDING_STATUSES))
    reproduction: str = Field("", description="the PoC steps you executed, as 'Setup:' then 'Run:'")
    poc_path: str = Field("", description="workspace-relative path to the PoC code file you wrote; omit if none")
    evidence_id: str = Field("", description="id of the record_data(kind='evidence') row holding the CAPTURED "
                             "target output that proves this — REQUIRED to reach 'validated' (no evidence → "
                             "recorded as 'needs-info', not validated)")
    needs_info_reason: str = Field("", description=_fg.VALIDATION_EXTRA_DESCRIPTIONS["needs_info_reason"])
    next_step: str = Field("", description=_fg.VALIDATION_EXTRA_DESCRIPTIONS["next_step"])


class _SkepticVerdict(BaseModel):
    finding_id: str = Field(description="the id of the finding (from your context)")
    verdict: Literal[tuple(_fg.SKEPTIC_VERDICTS)] = Field(description=" | ".join(_fg.SKEPTIC_VERDICTS))  # type: ignore[valid-type]
    reason: str = Field(description="what you checked and why it survives / is doubtful / is refuted")
    citation: str = Field("", description="file:line of the blocking control — REQUIRED for 'refuted'")


class _RetestVerdict(BaseModel):
    finding_id: str = Field(description="the id of the finding you re-tested")
    verdict: Literal[tuple(_fg.RETEST_VERDICTS)] = Field(description=" | ".join(_fg.RETEST_VERDICTS))  # type: ignore[valid-type]
    notes: str = Field(description="what you re-ran and what the target returned")
    evidence_id: str = Field("", description="id of the captured re-run (http_request ev-… / evidence row) — "
                             "REQUIRED for 'fixed'")


class _RecordLoot(BaseModel):
    kind: Literal[tuple(_loot.LOOT_KINDS)] = Field(description=" | ".join(_loot.LOOT_KINDS))  # type: ignore[valid-type]
    title: str = Field(description="short label, e.g. 'admin password' or 'DB user app-user'")
    value: str = Field(description="the ACTUAL credential/secret/flag/fact value (stored in full)")
    where_found: str = Field("", description="where you obtained it (surface / endpoint / finding)")
    works_on: str = Field("", description="optional: where it is known or likely to work (a host/login)")
    notes: str = Field("", description="optional: username it pairs with, format, caveats")


class _ReadLoot(BaseModel):
    kind: str = Field("", description="optional: only this loot kind (credential | secret | flag | host-fact)")
    target: str = Field("", description="optional: only loot mentioning this host/app/surface")
    query: str = Field("", description="optional: free-text filter (title, username, notes, id)")
    since: str = Field("", description="optional: 'last' = only entries new since your last read_loot, or ISO-8601")
    all: bool = Field(False, description="optional: list every matching entry, not only the new ones")
    ids: list[str] = Field(default_factory=list,
                           description="optional: return FULL values of these loot ids (from the index)")


class _UseLoot(BaseModel):
    id: str = Field(description="the loot id (loot-…)")
    how: str = Field(description="where / how you used it and whether it worked")


class _SpawnAgent(BaseModel):
    role: str = Field(description="the child's role")
    context: str = Field(description="the specific scoped assignment / handover for this child")
    name: str = Field("", description="short name for the child agent")
    refs: str = Field("", description="comma-separated EXACT titles of the data entries you hand this child")


class _OnOff(BaseModel):
    on: bool = Field(description="true to enable/pause, false to disable/resume")


class _LaunchAgent(BaseModel):
    role: str = Field(description="the agent's role (e.g. code-analysis, validator)")
    context: str = Field("", description="the scoped assignment for the agent")


class _SpawnSubagent(BaseModel):
    task: str = Field(description="the ONE bounded task for the helper sub-agent")
    context: str = Field("", description="optional extra context / data the helper needs")
    wait: bool = Field(False, description="true = block for the helper's result (bounded); false = return now")


class _CveLookup(BaseModel):
    cve_id: str = Field("", description="one or more CVE ids, e.g. 'CVE-2021-41773 CVE-2021-42013'")
    cpe: str = Field("", description="a CPE 2.3 string, e.g. cpe:2.3:a:apache:http_server:2.4.49")
    product: str = Field("", description="product name as in CPE, e.g. http_server, openssh, nginx")
    vendor: str = Field("", description="optional vendor as in CPE, e.g. apache")
    version: str = Field("", description="the version you observed, e.g. 2.4.49")
    package: str = Field("", description="a library/package name (with ecosystem) → OSV.dev")
    ecosystem: str = Field("", description="OSV ecosystem: PyPI, npm, Maven, Go, crates.io, …")
    kev_only: bool = Field(False, description="only CVEs known to be exploited in the wild (CISA KEV)")
    limit: int = Field(10, description="max CVEs to show (max 20)")


class _WebSearch(BaseModel):
    query: str = Field(description="the search query (≤300 chars; never target names or engagement data)")
    count: int = Field(8, description="number of results (max 10)")


class _FetchPage(BaseModel):
    url: str = Field(description="full http(s) URL of a public page")
    max_chars: int = Field(20000, description="max characters returned (max 60000)")


class _Browser(BaseModel):
    action: str = Field(description="goto | click | type | select | press | wait_for | back | content | html | "
                        "eval | screenshot | cookies | console | network")
    url: str = Field("", description="goto: full http(s) URL")
    selector: str = Field("", description="CSS/Playwright selector (click, type, select, wait_for, html)")
    text: str | None = Field(None, description="click: visible text · type: the text to enter")
    value: str = Field("", description="select: the option value or label to choose")
    key: str = Field("", description="press: a key name, e.g. Enter")
    ms: int | None = Field(None, description="wait_for: milliseconds to wait (max 10000)")
    js: str = Field("", description="eval: a JS expression / arrow function evaluated in the page")


class _Empty(BaseModel):
    pass


class _SetupArgs(BaseModel):
    """Flexible param bag for the guided-setup tools (one model covers all six; each tool reads its own)."""
    patch: dict | None = Field(default=None, description="update_setup: fields to set (+ set_roster/set_seat/load_preset)")
    reason: str | None = Field(default=None, description="update_setup: one-line why")
    probe: bool | None = Field(default=None, description="run_preflight: contact in-scope targets once")
    verify: bool | None = Field(default=None, description="run_preflight: run live readiness checks")
    check_id: str | None = Field(default=None, description="apply_fix: the check id to apply")
    runtime: str | None = Field(default=None, description="test_runtime: which runtime")
    provider_id: str | None = Field(default=None, description="test_runtime: openai connection id")
    summary: str | None = Field(default=None, description="finish_setup: compact summary")
    start: bool | None = Field(default=None, description="finish_setup: launch the first stage on activation")


class _AnswerAgent(BaseModel):
    request_id: str = Field(description="the request_id from a forwarded question")
    answer: str = Field(description="your answer on the operator's behalf")


class CopilotAgent:
    """LiveAgent-compatible surface (session_id/kind/pentest_id/role + start/send/stop) so the existing
    registry helpers and endpoints treat it identically to a Claude agent."""

    def __init__(
        self,
        session_id: str,
        publish: Publish,
        *,
        system_prompt: str,
        model: str | None,
        cwd: str,
        pentest_id: str | None,
        role: Role | str | None = None,
        kind: str = "agent",
        record_finding: Callable[[dict], dict | None] = lambda _f: None,
        record_data: Callable[[dict], dict | None] = lambda _e: None,
        validate_finding: Callable[[dict], dict | None] = lambda _p: None,
        spawn_agent: Callable[[dict], Awaitable[dict | None]] | None = None,
        overseer_controls: dict[str, Any] | None = None,
        on_ask_user: Callable[[dict], Awaitable[None]] | None = None,
        mcp_servers: dict[str, Any] | None = None,  # external MCP servers attached to this agent
        record_resume: Callable[..., None] | None = None,  # persist the resume token
        resume_token: str | None = None,                   # a prior copilot session id → resume_session it
    ):
        self.session_id = session_id
        self.publish = publish
        self.kind = kind
        self.pentest_id = pentest_id
        self.role_def = role if isinstance(role, Role) else get_role(role)
        self.role = self.role_def.key
        self.runtime = "copilot"
        self._turn_end_reason = "completed"  # Why the last turn stopped (idle status)
        self._turn_end_detail = ""
        self.system_prompt = system_prompt
        self.model = model
        self.cwd = cwd
        self._cb_finding = record_finding
        self._cb_data = record_data
        self._cb_validate = validate_finding
        self._cb_spawn = spawn_agent
        self._overseer = overseer_controls
        self._on_ask_user = on_ask_user
        self._mcp_servers = mcp_servers or None
        self._record_resume = record_resume
        self._resume_token = (resume_token or "").strip() or None  # copilot session id to resume

        self.inbox: asyncio.Queue = asyncio.Queue()
        self._out: asyncio.Queue = asyncio.Queue()  # normalized events, drained in order
        self._idle = asyncio.Event()
        self._stop = False
        self._client: CopilotClient | None = None
        self._sbx: Any = None  # sandbox.CliPlan when the runtime runs inside the pentest's Docker container
        self._session: Any = None
        self._task: asyncio.Task | None = None
        self._last_model: str | None = None
        self._tok_in = 0
        self._tok_out = 0
        self._last_usage: tuple[int, int, int] | None = None
        # Role confinement: a static-only role's shell/write/url permission requests are DENIED.
        self._confine = _conf.role_confinement(self.role_def)
        # Flag provenance: bounded tail of REAL execution output (shell / web-fetch tool completions).
        self._exec_out = _conf.ExecOutputBuffer()
        self._exec_calls: dict[str, bool] = {}  # tool_call_id -> is an execution-class (non-MCP) tool
        self._tools = self._build_tools()

    # ---------- lifecycle (mirrors LiveAgent) ----------
    async def start(self, initial: str | None = None) -> None:
        if initial:
            await self.inbox.put(initial)
        self._task = asyncio.create_task(self._run())

    async def send(self, text: str) -> None:
        await self.inbox.put(text)

    async def interrupt(self) -> None:
        # Use the SESSION's turn-scoped abort() — "Abort the currently processing message in this session".
        # NOT client.force_stop(): that stops the whole Copilot runtime, which breaks this session AND every
        # other/new Copilot chat (e.g. OSError [Errno 22] on the next start). abort() halts just the current
        # turn and leaves the session usable.
        try:
            if self._session is not None:
                await self._session.abort()
        except Exception:
            log.exception("copilot session.abort failed (session=%s)", self.session_id)
        # The run loop blocks on `_idle.wait()` for the whole turn; abort() should emit an idle/abort event that
        # sets it, but set it here too so the loop ALWAYS returns to idle and can be resumed. Idempotent.
        self._idle.set()

    async def set_model(self, model: str | None) -> None:
        # Copilot model is fixed per session; record it for the next session (no live swap).
        self.model = model

    async def pause(self) -> None:
        """DURABLE pause: mark the freeze and abort the in-flight turn. The _run loop then parks at the shared
        pause gate (live_agents.wait_while_paused) instead of starting the next (or held) message — so no
        re-feed un-pauses the swarm. Held messages flow, in order, on resume()."""
        live_agents.set_paused(self.session_id, True)
        await self.interrupt()

    async def resume(self) -> None:
        live_agents.set_paused(self.session_id, False)

    async def stop(self) -> None:
        self._stop = True
        live_agents.release_paused(self.session_id)  # leave the pause gate at once (no hang on stop-while-paused)
        broker.cancel_session(self.session_id)  # unblock a pending ask_user / permission gate
        try:
            if self._session is not None:
                await self._session.abort()  # halt the turn (the _run finally disconnects the client cleanly)
        except Exception:
            pass
        self._idle.set()  # unblock a turn stuck on _idle.wait() so the loop reaches the None sentinel and exits
        await self.inbox.put(None)

    # ---------- the run loop ----------
    async def _run(self) -> None:
        drain = asyncio.create_task(self._drain())
        try:
            # Docker sandbox (sandbox.py "sandboxed workers"): the copilot runtime runs INSIDE the pentest
            # container — RuntimeConnection.for_stdio(path=<docker>, args=<exec … copilot>) (copilot/client.py:
            # the SDK spawns [path, *args, --headless, …, --stdio]). SandboxError (strict refusal / Docker
            # missing) is reported below and nothing runs on the host (fail closed).
            self._sbx = _sandbox.cli_plan_for(self.pentest_id, "copilot", self.cwd)
            _sandbox.set_sandboxed_session(self.session_id, self._sbx is not None)
            _sandbox.set_full_control_session(self.session_id, bool(self._sbx is not None
                                                                    and self._sbx.executor.full_control))
            _cp_env = _envguard.runtime_env("copilot")  # scrubbed env + only Copilot's own GitHub token
            if self._sbx is not None:
                from copilot import RuntimeConnection

                await asyncio.to_thread(self._sbx.ensure)
                argv, _ = self._sbx.argv([_sandbox.CLI_SPECS["copilot"].cmd])
                self._client = CopilotClient(working_directory=self.cwd, log_level="error", env=_cp_env,
                                             connection=RuntimeConnection.for_stdio(path=argv[0], args=argv[1:]))
            else:
                self._client = CopilotClient(working_directory=self.cwd, log_level="error", env=_cp_env)
            await self._client.start()
            if self._sbx is None:
                from . import proc_tracker
                proc_tracker.track(self.session_id, proc_tracker.find_pid(self._client), self.pentest_id)
            _common = dict(
                on_permission_request=self._on_permission,
                model=copilot_model(self.model),
                tools=self._tools,
                streaming=True,
                on_event=self._on_event,
                # anchor file tools to the pentest workspace, not the git root (/workspace in the container)
                working_directory=self._sbx.container_cwd() if self._sbx else self.cwd,
                **({"mcp_servers": self._mcp_servers} if self._mcp_servers else {}),
            )
            if self._resume_token:
                # CONTINUE a prior conversation — copilot keeps the session; resume_session rehydrates
                # its full history. No system_message (the resumed session already has it).
                self._session = await self._client.resume_session(self._resume_token, **_common)
            else:
                self._session = await self._client.create_session(
                    system_message={"content": self._sbx.to_container(self.system_prompt) if self._sbx
                                    else self.system_prompt}, **_common)
            # Persist the copilot session id so this conversation can be resumed after a restart.
            _cs = getattr(self._session, "session_id", None) or self._resume_token
            if _cs and self._record_resume:
                try:
                    self._record_resume(token=str(_cs))
                except Exception:
                    log.exception("record_resume failed (session=%s)", self.session_id)
            self._q({"kind": "status", "session_id": self.session_id, "state": "idle"})
            while not self._stop:
                text = await self.inbox.get()
                if text is None or self._stop:
                    break
                # DURABLE pause gate: hold a delivered message while the session is frozen; nothing
                # starts a turn until resume(). Queued items stay in order and run exactly once on resume.
                if live_agents.is_paused(self.session_id) and not self._stop:  # idle because the operator froze it
                    pef = live_agents.end_fields(self.session_id, "paused", "")
                    self._q({"kind": "status", "session_id": self.session_id, "state": "idle", **pef})
                await live_agents.wait_while_paused(self.session_id, lambda: self._stop)
                if self._stop:
                    break
                self._turn_end_reason, self._turn_end_detail = "completed", ""  # reset for this turn
                self._q({"kind": "status", "session_id": self.session_id, "state": "running"})
                self._idle.clear()
                # Per-TURN error handling: a single bad turn (e.g. an OSError from the copilot pipe) must NOT
                # end the whole session — report it and stay alive so the operator can send another message.
                try:
                    await self._session.send(self._sbx.to_container(text) if self._sbx else text)
                    await self._idle.wait()  # set by on_event on session.idle/error (turn end)
                except Exception as exc:  # noqa: BLE001
                    self._turn_end_reason, self._turn_end_detail = live_agents.classify_error(exc)
                    self._q({"kind": "error", "session_id": self.session_id,
                             "message": f"turn failed ({type(exc).__name__}): {exc} — session still alive, send again."})
                if not self._stop:
                    # Carry WHY this turn stopped (rate_limit / overloaded / error / completed)
                    # onto the idle status, so the UI and the autonomy watchdog backoff see it per turn.
                    tef = live_agents.end_fields(self.session_id, self._turn_end_reason, self._turn_end_detail)
                    self._q({"kind": "status", "session_id": self.session_id, "state": "idle", **tef})
        except Exception as exc:  # noqa: BLE001
            self._end_reason, self._end_detail = live_agents.classify_error(exc)
            self._q({"kind": "error", "session_id": self.session_id,
                     "message": f"{type(exc).__name__}: {exc}"})
        finally:
            reason = "stopped" if getattr(self, "_stop", False) else getattr(self, "_end_reason", "completed")
            ef = live_agents.end_fields(self.session_id, reason, getattr(self, "_end_detail", ""))
            self._q({"kind": "done", "session_id": self.session_id, "summary": "session ended", **ef})
            self._q({"kind": "status", "session_id": self.session_id, "state": "done", **ef})
            try:
                if self._client is not None:
                    await self._client.stop()
            except Exception:
                pass
            if self._sbx is not None:  # the local docker client is gone; kill the runtime inside the container
                await asyncio.to_thread(self._sbx.kill)
            self._out.put_nowait(None)  # stop the drain
            try:
                await drain
            except Exception:
                pass
            live_agents._REGISTRY.pop(self.session_id, None)
            live_agents.cleanup_session(self.session_id)

    def _q(self, event: dict) -> None:
        """Queue an event for in-order publishing (callbacks are on the main loop, so this is safe)."""
        self._out.put_nowait(event)

    async def _drain(self) -> None:
        while True:
            e = await self._out.get()
            if e is None:
                break
            try:
                await self.publish(e)
            except Exception:
                log.exception("publish failed (session=%s)", self.session_id)

    # ---------- event normalization: SessionEvent -> AgentEvent ----------
    def _on_event(self, ev: Any) -> None:
        try:
            t = ev.type.value if hasattr(ev.type, "value") else str(ev.type)
            data = getattr(ev, "data", None)
            sid = self.session_id
            usage = getattr(data, "usage", None)
            if usage:
                u = usage if isinstance(usage, dict) else (
                    usage.model_dump() if hasattr(usage, "model_dump") else vars(usage)
                )
                def _u(*keys: str) -> int:
                    for key in keys:
                        try:
                            if u.get(key) is not None:
                                return int(u[key] or 0)
                        except Exception:
                            pass
                    return 0
                ctx = _u("input_tokens", "inputTokens", "prompt_tokens", "promptTokens", "total_tokens", "totalTokens")
                out = _u("output_tokens", "outputTokens", "completion_tokens", "completionTokens")
                cap = _u("context_window", "contextWindow", "model_context_window", "modelContextWindow")
                marker = (ctx, out, cap)
                if marker != self._last_usage and (ctx or out):
                    self._last_usage = marker
                    self._tok_in += ctx
                    self._tok_out += out
                    self._q({"kind": "usage", "session_id": sid, "context_tokens": ctx,
                             "context_max": cap, "in_tokens": self._tok_in, "out_tokens": self._tok_out})
            if t == "assistant.message":
                model = getattr(data, "model", None)
                if model and model != self._last_model:
                    self._last_model = model
                    self._q({"kind": "model", "session_id": sid, "model": model})
                content = (getattr(data, "content", "") or "").strip()
                if content:
                    self._q({"kind": "assistant_text", "session_id": sid, "text": content + "\n", "delta": True})
            elif t == "assistant.reasoning":
                content = getattr(data, "content", "") or ""
                if content.strip():
                    self._q({"kind": "thinking", "session_id": sid, "text": content})
            elif t == "tool.execution_start":
                _cid = getattr(data, "tool_call_id", "") or ""
                _name = getattr(data, "tool_name", "") or "tool"
                # SDK ToolExecutionStartData{tool_call_id, tool_name, mcp_server_name, ...}
                # (copilot/generated/session_events.py). An MCP tool is never execution provenance.
                if _cid:
                    self._exec_calls[_cid] = (not getattr(data, "mcp_server_name", None)
                                              and _conf.is_execution_tool(_name))
                    if len(self._exec_calls) > 500:
                        self._exec_calls.pop(next(iter(self._exec_calls)))
                self._q({
                    "kind": "tool_call", "session_id": sid,
                    "call_id": _cid,
                    "name": _name,
                    "input": getattr(data, "arguments", {}) or {},
                })
            elif t == "tool.execution_complete":
                result = getattr(data, "result", None)
                _cid = getattr(data, "tool_call_id", "") or ""
                _is_exec = self._exec_calls.pop(_cid, False) or getattr(data, "shell_execution", None) is not None
                if _is_exec and bool(getattr(data, "success", True)):
                    self._exec_out.add(_provenance_text(result))
                self._q({
                    "kind": "tool_result", "session_id": sid,
                    "call_id": getattr(data, "tool_call_id", "") or "",
                    "output": _result_text(result, getattr(data, "error", None)),
                    "is_error": not bool(getattr(data, "success", True)),
                    "structured_output": _structured_result(result),
                    "content_type": "application/json",
                })
            elif t == "session.error":
                msg = getattr(data, "message", None) or "session error"
                # Classify the turn's end reason (rate_limit / overloaded / model_error / error) so the idle
                # status that follows carries it.
                self._turn_end_reason, self._turn_end_detail = live_agents.classify_error(RuntimeError(msg))
                self._q({"kind": "error", "session_id": sid, "message": msg})
                self._idle.set()
            elif t in ("session.idle", "abort", "session.shutdown"):
                self._idle.set()
        except Exception:
            log.exception("on_event normalize failed (session=%s)", self.session_id)

    # ---------- the selective-escalation permission gate (shared regex + broker) ----------
    async def _on_permission(self, request: Any, *_a: Any, **_k: Any) -> Any:
        # Role confinement FIRST — structural, so it applies even under auto-approve. `request.kind` is
        # the SDK's PermissionRequest*.kind ClassVar ('shell' / 'write' / 'url' / ...), verified in
        # copilot/generated/session_events.py (PermissionRequestShell / PermissionRequestWrite / ...Url).
        denial = _conf.copilot_permission_denial(str(getattr(request, "kind", "") or ""), self._confine)
        if denial:
            return _deny(denial)
        cmd = getattr(request, "full_command_text", "") or ""
        # PermissionRequestUrl carries `.url` (copilot/generated/session_events.py) — scope-checked like WebFetch.
        url = str(getattr(request, "url", "") or "") if str(getattr(request, "kind", "")) == "url" else ""
        kind = str(getattr(request, "kind", "") or "")
        # File reads / writes (PermissionRequestRead.path / PermissionRequestWrite.file_name, plus
        # resolved_path when the SDK gives one): confined like the Claude runtime's native file tools.
        fpath = ""
        if kind in ("read", "write") and getattr(self, "_sbx", None) is None:  # in-container paths: the
            # sandbox's own mounts confine those
            fpath = str(getattr(request, "resolved_path", None) or getattr(request, "path", None)
                        or getattr(request, "file_name", None) or "")
        ftool, finp = ("Write" if kind == "write" else "Read"), {"file_path": fpath}
        _boxed = getattr(self, "_sbx", None) is not None
        _cwd = getattr(self, "cwd", None)
        hard = (hard_deny_reason("Bash", {"command": cmd}, pentest_id=self.pentest_id, cwd=_cwd,
                                 sandboxed=_boxed) if cmd
                else hard_deny_reason("WebFetch", {"url": url}, pentest_id=self.pentest_id) if url
                else hard_deny_reason(ftool, finp, pentest_id=self.pentest_id, cwd=self.cwd) if fpath else None)
        if hard:  # never asked, never auto-approved
            return _deny(f"REFUSED: {hard}")
        if cmd:
            tool = "Bash"
            # Full-control sandbox: the Copilot CLI (and its shell) runs as root inside the disposable container
            # → in-container-only clauses relax (app.full_control); scope / self-guard / credentials do not.
            sbx = getattr(self, "_sbx", None)
            in_box = bool(sbx is not None and getattr(getattr(sbx, "executor", None), "full_control", False))
            reason = _escalation_reason("Bash", {"command": cmd}, pentest_id=self.pentest_id, cwd=_cwd,
                                        sandboxed=_boxed,
                                        **({"shell": "bash", "in_container": True} if in_box else {}))
            inp = {"command": cmd}
        elif url:
            tool = "WebFetch"
            reason, inp = _escalation_reason("WebFetch", {"url": url}, pentest_id=self.pentest_id), {"url": url}
        elif fpath:
            tool, inp = ftool, finp
            reason = _escalation_reason(ftool, finp, pentest_id=self.pentest_id, cwd=self.cwd)
        else:
            tool, reason, inp = "shell", None, {}
        if reason is None or (self.session_id in _AUTO_APPROVE and not host_protected_reason(reason)):
            return PermissionDecisionApproveOnce()  # agents run freely; escalate only on sudo/destructive/scope
        request_id, fut = broker.create(self.session_id)
        # Consult the autonomy policy BEFORE surfacing — with "auto-approve risky actions" ON (or any
        # in-scope write under the pentest's policy) the request is auto-approved with NO permission_request /
        # waiting_user flip, only a coalesced `auto_approved` note. This is the SAME pre-decision the Claude and
        # own-loop paths make, so no runtime asks the operator for something the policy would have approved.
        auto = live_agents.auto_decide_permission(self.session_id, self.pentest_id, tool, inp, reason)
        if auto is not None:
            broker.resolve(request_id, {"allow": True, "message": None})

            async def _pub(e: dict) -> None:
                self._q(e)
            await live_agents.emit_auto_approved(_pub, self.session_id, self.pentest_id, tool,
                                                 auto.get("rule"), reason)
            await fut
            return PermissionDecisionApproveOnce()
        fields = live_agents.permission_request_fields(request_id, tool, inp, reason, None)
        live_agents.register_pending(request_id, {**fields, "session_id": self.session_id,
                                                  "pentest_id": self.pentest_id})
        self._q({"kind": "permission_request", "session_id": self.session_id, **fields})
        self._q({"kind": "status", "session_id": self.session_id, "state": "waiting_user"})
        try:
            decision = await fut
        finally:
            live_agents.resolve_pending(request_id)
            self._q({"kind": "permission_resolved", "session_id": self.session_id, "request_id": request_id})
        self._q({"kind": "status", "session_id": self.session_id, "state": "running"})
        if decision.get("allow"):
            return PermissionDecisionApproveOnce()
        return _deny(decision.get("message") or "denied by operator")

    async def _tool_approval(self, tool: str, inp: dict, reason: str) -> dict:
        """Operator gate for a custom tool (the browser's out-of-scope goto): the SAME autonomy pre-decision and
        permission_request flow as `_on_permission`, returning {allow, message}."""
        request_id, fut = broker.create(self.session_id)
        auto = live_agents.auto_decide_permission(self.session_id, self.pentest_id, tool, inp, reason)
        if auto is not None:
            broker.resolve(request_id, {"allow": True, "message": None})

            async def _pub(e: dict) -> None:
                self._q(e)
            await live_agents.emit_auto_approved(_pub, self.session_id, self.pentest_id, tool,
                                                 auto.get("rule"), reason)
            return await fut
        fields = live_agents.permission_request_fields(request_id, tool, inp, reason, None)
        live_agents.register_pending(request_id, {**fields, "session_id": self.session_id,
                                                  "pentest_id": self.pentest_id})
        self._q({"kind": "permission_request", "session_id": self.session_id, **fields})
        self._q({"kind": "status", "session_id": self.session_id, "state": "waiting_user"})
        try:
            decision = await fut
        finally:
            live_agents.resolve_pending(request_id)
            self._q({"kind": "permission_resolved", "session_id": self.session_id, "request_id": request_id})
        self._q({"kind": "status", "session_id": self.session_id, "state": "running"})
        return decision

    # ---------- pipeline tools (same callbacks as Claude, gated by the same role) ----------
    def _build_tools(self) -> list[Any]:
        sid = self.session_id
        pid = self.pentest_id
        role_key = self.role_def.key

        async def ask_user(params: _AskUser, _inv: Any) -> ToolResult:
            request_id, fut = broker.create(sid)
            self._q({"kind": "ask_user", "session_id": sid, "request_id": request_id, "question": params.question})
            if self._on_ask_user:
                try:
                    await self._on_ask_user({"request_id": request_id, "question": params.question, "session_id": sid})
                except Exception:
                    pass
            self._q({"kind": "status", "session_id": sid, "state": "waiting_user"})
            decision = await fut
            self._q({"kind": "status", "session_id": sid, "state": "running"})
            return ToolResult(text_result_for_llm=decision.get("answer") or "(no answer provided)")

        async def report_finding(params: _ReportFinding, _inv: Any) -> ToolResult:
            sev = (params.severity or "info").strip().lower()
            _reject = _fg.reject_finding(params.title or "", params.detail or "", sev,
                                         impact=params.impact or "", reproduction=params.reproduction or "")
            if _reject:
                return ToolResult(text_result_for_llm=_reject, result_type="failure")
            finding = {
                "session_id": sid, "pentest_id": pid, "source_role": role_key,
                "title": (params.title or "").strip() or "untitled finding",
                "severity": sev if sev in _SEVERITIES else "info",
                "location": params.location.strip(), "detail": params.detail.strip(),
                "impact": params.impact.strip(), "reproduction": params.reproduction.strip(),
                "poc_path": params.poc_path.strip(),
                "mitigation": params.mitigation.strip(), "cvss": params.cvss.strip(), "cwe": params.cwe.strip(),
                **_fg.extra_finding_fields(params.model_dump()),
            }
            row = self._cb_finding(finding) or {**finding, "id": uuid.uuid4().hex[:12]}
            row.setdefault("pentest_id", pid)
            self._q({"kind": "finding", "session_id": sid, "finding": row})
            return ToolResult(text_result_for_llm=f"Recorded finding '{row['title']}' ({row['severity']}){_id_note(row)}." + _fg.duplicate_note(row))

        async def record_data(params: _RecordData, _inv: Any) -> ToolResult:
            kind = (params.kind or "note").strip().lower()
            if kind not in DATA_KINDS:
                kind = "note"
            title = (params.title or "").strip() or "untitled"
            body = params.body.strip()
            tags = [t.strip() for t in params.tags.split(",") if t.strip()]
            gate_on = kind == "flag" and _conf.pentest_flag_gate_on(pid)
            if gate_on:
                # Flag provenance gate — same semantics as own-loop/Codex/Cursor, against the REAL
                # execution output captured from tool.execution_complete events.
                g = _conf.gate_flag_entry(body, tags, self._exec_out.text(), current_flag_format(pid, None))
                self._q({"kind": "flag_gate", "session_id": sid, "pentest_id": pid,
                         "verdict": g["verdict"], "flag": g["flag"], "reason": g["reason"]})
                if g["rejected"]:
                    return ToolResult(text_result_for_llm=(
                        f"FLAG REJECTED (placeholder): {g['reason']} NOT recorded — capture the real flag."),
                        result_type="failure")
                body, tags = g["body"], g["tags"]
            entry = {
                "session_id": sid, "pentest_id": pid, "source_role": role_key, "kind": kind,
                "title": title, "body": body, "location": params.location.strip(), "tags": tags,
            }
            row = self._cb_data(entry) or entry
            row.setdefault("pentest_id", pid)
            self._q({"kind": "data", "session_id": sid, "entry": row})
            # Board alert — the same gate + call as the Claude / Codex / Cursor record_data.
            if role_key in _board.GATED_ROLES and (kind == "flag" or (kind == "note" and _board.is_alert_title(title))):
                try:
                    await live_agents.broadcast_board(pid, sid, _board.alert_text(role_key, title),
                                                      channel=_board.channel_for(sid))
                except Exception:
                    log.exception("board broadcast failed (pentest=%s)", pid)
            if gate_on:
                return ToolResult(text_result_for_llm=f"Recorded flag '{title}' tagged '{tags[-1]}'{_id_note(row)}.")
            return ToolResult(text_result_for_llm=f"Recorded {kind} '{title}' into the knowledge store{_id_note(row)}.")

        # read_board / write_board — the team blackboard (same store/format as every other runtime), so a
        # Copilot solver genuinely cooperates with Claude / DeepSeek / Cursor / Codex teammates.
        async def read_board(_params: _Empty, _inv: Any) -> ToolResult:
            from . import board as _b
            base = os.path.join(self.cwd, "outputs")
            return ToolResult(text_result_for_llm=_b.format_board(base, _b.channel_for(sid)))

        async def write_board(params: _WriteBoard, _inv: Any) -> ToolResult:
            from . import board as _b
            text = (params.text or "").strip()
            if not text:
                return ToolResult(text_result_for_llm="empty text — nothing posted.", result_type="failure")
            ch = _b.channel_for(sid)
            title = _b.note_title(params.kind, text)
            entry = {"session_id": sid, "pentest_id": pid, "source_role": role_key, "kind": "note",
                     "title": title, "body": text, "location": "", "tags": _b.channel_tags(ch)}
            row = (self._cb_data(entry) if self._cb_data else None) or entry
            row.setdefault("pentest_id", pid)
            self._q({"kind": "data", "session_id": sid, "entry": row})
            n = 0
            try:
                n = await live_agents.broadcast_board(pid, sid, _b.alert_text(role_key, title), channel=ch)
            except Exception:
                log.exception("board broadcast failed (pentest=%s)", pid)
            return ToolResult(text_result_for_llm=f"Posted '{title}'." + (f" Alerted {n} teammate(s)." if n else ""))

        async def validate_finding(params: _ValidateFinding, _inv: Any) -> ToolResult:
            patch = {
                "id": params.finding_id.strip(), "status": (params.status or "open").strip().lower(),
                "reproduction": params.reproduction.strip() or None,
                "poc_path": params.poc_path.strip() or None,
                "evidence_id": params.evidence_id.strip() or None,
                **_fg.extra_validation_fields(params.model_dump()),
            }
            row = self._cb_validate(patch)
            if row is None:
                return ToolResult(text_result_for_llm=f"No finding with id '{patch['id']}' to update.",
                                  result_type="failure")
            row.setdefault("pentest_id", pid)
            self._q({"kind": "finding", "session_id": sid, "finding": row})
            return ToolResult(text_result_for_llm=_gate_msg(patch["status"], row))

        from . import agent_verdicts as _av  # skeptic_verdict / retest_verdict (shared with every runtime)

        def _verdict_result(out: str, row: dict | None) -> ToolResult:
            if row is None:
                return ToolResult(text_result_for_llm=out, result_type="failure")
            row.setdefault("pentest_id", pid)
            self._q({"kind": "finding", "session_id": sid, "finding": row})
            return ToolResult(text_result_for_llm=out)

        async def skeptic_verdict(params: _SkepticVerdict, _inv: Any) -> ToolResult:
            return _verdict_result(*_av.run_skeptic(params.model_dump(), pentest_id=pid, session_id=sid))

        async def retest_verdict(params: _RetestVerdict, _inv: Any) -> ToolResult:
            return _verdict_result(*_av.run_retest(params.model_dump(), pentest_id=pid, session_id=sid,
                                                   exec_output=self._exec_out.text()))

        from . import agent_loot as _al  # record_loot / read_loot — engagement-wide loot channel (loot.py)

        async def record_loot(params: _RecordLoot, _inv: Any) -> ToolResult:
            out, row = _al.run_record(params.model_dump(), pentest_id=pid, session_id=sid, source_role=role_key)
            if row is not None:
                try:
                    await live_agents.broadcast_board(pid, sid, _loot.alert_text(
                        row["kind"], row["title"], row.get("where_found", ""), role_key,
                        _board.channel_for(sid)), channel=None)  # engagement-wide: every surface
                except Exception:
                    log.exception("loot broadcast failed (pentest=%s)", pid)
            return ToolResult(text_result_for_llm=out, **({"result_type": "failure"} if row is None else {}))

        async def read_loot(params: _ReadLoot, _inv: Any) -> ToolResult:
            return ToolResult(text_result_for_llm=_al.run_read(params.model_dump(), pentest_id=pid, session_id=sid))

        async def use_loot(params: _UseLoot, _inv: Any) -> ToolResult:
            return ToolResult(text_result_for_llm=_al.run_use(params.model_dump(), pentest_id=pid, session_id=sid))

        async def spawn_agent(params: _SpawnAgent, _inv: Any) -> ToolResult:
            if self._cb_spawn is None:
                return ToolResult(text_result_for_llm="spawning is not available here.", result_type="failure")
            res = await self._cb_spawn({"role": params.role, "context": params.context,
                                        "name": params.name, "refs": params.refs})
            if not res or res.get("error"):
                return ToolResult(text_result_for_llm=(res or {}).get("error", "spawn failed"), result_type="failure")
            if res.get("queued"):  # handed to an already-running agent (the single reporter) — don't spawn another
                return ToolResult(text_result_for_llm=(
                    f"Handed this off to the existing {res['role']} (it will fold it in). Do not spawn another."
                ))
            return ToolResult(text_result_for_llm=f"Spawned {res['role']} agent '{res['name']}' (id {res['id']}).")

        # overseer control tools
        async def set_auto_proceed(params: _OnOff, _inv: Any) -> ToolResult:
            self._overseer["set_auto_proceed"](params.on)
            return ToolResult(text_result_for_llm=f"auto-proceed set to {params.on}.")

        async def pause_spawning(params: _OnOff, _inv: Any) -> ToolResult:
            self._overseer["pause_spawning"](params.on)
            return ToolResult(text_result_for_llm=f"spawn pause set to {params.on}.")

        async def launch_agent(params: _LaunchAgent, _inv: Any) -> ToolResult:
            res = await self._overseer["launch_agent"](params.role, params.context or None)
            if not res or res.get("error"):
                return ToolResult(text_result_for_llm=(res or {}).get("error", "launch failed"), result_type="failure")
            return ToolResult(text_result_for_llm=f"Launched {res['role']} agent '{res['name']}'.")

        async def get_state(_params: _Empty, _inv: Any) -> ToolResult:
            import json as _json
            return ToolResult(text_result_for_llm=_json.dumps(self._overseer["get_state"]()))

        async def answer_agent(params: _AnswerAgent, _inv: Any) -> ToolResult:
            ok = self._overseer["answer_agent"](params.request_id, params.answer)
            return ToolResult(text_result_for_llm="Answered the agent." if ok else "No such pending request.")

        from . import agent_subagent as _asub  # spawn_subagent helper (shared with every runtime)

        async def spawn_subagent(params: _SpawnSubagent, _inv: Any) -> ToolResult:
            out = await _asub.run(params.model_dump(), pentest_id=pid, parent_session_id=sid,
                                  parent_role=getattr(rd, "key", None))
            return ToolResult(text_result_for_llm=out,
                              **({"result_type": "failure"} if out.startswith("ERROR") else {}))

        def mk(name, desc, ptype, handler):
            return define_tool(name=name, description=desc, params_type=ptype, handler=handler,
                               skip_permission=True)

        from . import agent_research as _ares  # cve_lookup / web_search / fetch_page (public internet)

        def _research_handler(tname: str):
            async def handler(params: BaseModel, _inv: Any) -> ToolResult:
                out = await _ares.run(tname, params.model_dump(), pentest_id=pid, session_id=sid)
                return ToolResult(text_result_for_llm=out, **({"result_type": "failure"} if _ares.failed(out) else {}))
            return handler

        from . import agent_extra as _ax  # browser (the http_request roles; same gate as every runtime)
        from . import browser_tool as _bt

        async def browser(params: _Browser, _inv: Any) -> ToolResult:
            args = {k: v for k, v in params.model_dump().items() if v not in (None, "")}
            out = await _bt.run(args, session_id=sid, pentest_id=pid, cwd=self.cwd,
                                approve=lambda reason, inp: self._tool_approval("browser", inp, reason))
            failed = _ax._failed(out)
            if not failed:
                self._exec_out.add(out)  # real target output → flag provenance
            return ToolResult(text_result_for_llm=out, **({"result_type": "failure"} if failed else {}))

        tools = [mk("ask_user", "Ask the human operator for a decision, clarification, or help whenever you are "
                    "unsure, blocked, or a judgement call is needed — instead of guessing.", _AskUser, ask_user)]
        rd = self.role_def
        if TOOL_REPORT_FINDING in rd.tools:
            tools.append(mk("report_finding", "Record a CONFIRMED security finding so it appears in the operator's "
                            "Vulnerabilities view. Be specific; avoid duplicates; put 'unknown' if unsure about "
                            "cvss/cwe.", _ReportFinding, report_finding))
        if TOOL_RECORD_DATA in rd.tools:
            tools.append(mk("record_data", "Record a STRUCTURED row into the shared pentest knowledge store so "
                            "downstream agents build on it. NOT for vulnerabilities (use report_finding).",
                            _RecordData, record_data))
        from . import board as _b
        if rd.key in _b.GATED_ROLES:  # the shared team blackboard (solver / researcher / validator cooperation)
            tools.append(mk("read_board", "Read the team BLACKBOARD — teammates' shared solving insights (operator "
                            "directives, dead-ends already ruled out, verified facts/primitives, what others are on "
                            "now, captured flags). Call before a direction and whenever stuck.", _Empty, read_board))
            tools.append(mk("write_board", "Post a SOLVING INSIGHT to the team blackboard (auto-alerts teammates). "
                            "kind: fact you VERIFIED / dead-end you ruled out / primitive you gained / intent (what "
                            "you're about to do) / stuck. Keep it to the insight.", _WriteBoard, write_board))
        if TOOL_VALIDATE_FINDING in rd.tools:
            tools.append(mk("validate_finding", "Confirm or refute an EXISTING finding by id (updates it; does not "
                            "create a new one).", _ValidateFinding, validate_finding))
        if _av.skeptic_granted(rd):
            tools.append(mk("skeptic_verdict", _av.SKEPTIC_DESCRIPTION, _SkepticVerdict, skeptic_verdict))
        if _av.retest_granted(rd):
            tools.append(mk("retest_verdict", _av.RETEST_DESCRIPTION, _RetestVerdict, retest_verdict))
        if _al.record_granted(rd):
            tools.append(mk("record_loot", _al.RECORD_DESCRIPTION, _RecordLoot, record_loot))
        if _al.read_granted(rd):
            tools.append(mk("read_loot", _al.READ_DESCRIPTION, _ReadLoot, read_loot))
        if _al.use_granted(rd):
            tools.append(mk("use_loot", _al.USE_DESCRIPTION, _UseLoot, use_loot))
        if _ax.browser_granted(rd):
            tools.append(mk("browser", _bt.DESCRIPTION, _Browser, browser))
        for _tn, _model, _desc in (("cve_lookup", _CveLookup, _ares.CVE_DESCRIPTION),
                                   ("web_search", _WebSearch, _ares.SEARCH_DESCRIPTION),
                                   ("fetch_page", _FetchPage, _ares.FETCH_DESCRIPTION)):
            if _ares.granted(_tn, rd):
                tools.append(mk(_ares.COPILOT_NAMES[_tn], _desc, _model, _research_handler(_tn)))
        from . import agent_setup as _asetup  # guided-setup tools (role 'setup' only)
        if _asetup.granted(rd):
            async def _setup_ask(q: str) -> str:
                request_id, fut = broker.create(sid)
                self._q({"kind": "ask_user", "session_id": sid, "request_id": request_id, "question": q})
                if self._on_ask_user:
                    try:
                        await self._on_ask_user({"request_id": request_id, "question": q, "session_id": sid})
                    except Exception:
                        pass
                self._q({"kind": "status", "session_id": sid, "state": "waiting_user"})
                d = await fut
                self._q({"kind": "status", "session_id": sid, "state": "running"})
                return (d or {}).get("answer") or ""

            async def _setup_pub(ev: dict) -> None:
                self._q(ev)

            def _mk_setup(tname: str):
                async def handler(params: _SetupArgs, _inv: Any) -> ToolResult:
                    out = await _asetup.run(tname, params.model_dump(exclude_none=True), pentest_id=pid,
                                            session_id=sid, publish=_setup_pub, ask=_setup_ask)
                    return ToolResult(text_result_for_llm=out,
                                      **({"result_type": "failure"} if out.startswith("ERROR") else {}))
                return handler

            for _sn, _sspec in _asetup.TOOLS.items():
                tools.append(mk(_sn, _sspec["description"], _SetupArgs, _mk_setup(_sn)))
        if rd.spawns and self._cb_spawn is not None:
            tools.append(mk("spawn_agent", "Spawn the next-stage agent (or fan out scoped sub-agents) attached to "
                            "you, to advance the pipeline yourself. If you get a 'limit reached' result, STOP.",
                            _SpawnAgent, spawn_agent))
        if _asub.granted(rd, kind=self.kind):
            tools.append(mk("spawn_subagent", _asub.DESCRIPTION, _SpawnSubagent, spawn_subagent))
        if self._overseer is not None:
            tools += [
                mk("set_auto_proceed", "Toggle the phase gate (on=auto-advance, off=ask first).", _OnOff, set_auto_proceed),
                mk("pause_spawning", "Pause/resume automatic agent spawning.", _OnOff, pause_spawning),
                mk("launch_agent", "Launch a pentest agent (appears in the operator's UI).", _LaunchAgent, launch_agent),
                mk("get_state", "Get the current state of this pentest (agents, findings, settings).", _Empty, get_state),
                mk("answer_agent", "Answer an agent's forwarded question on the operator's behalf.", _AnswerAgent, answer_agent),
            ]
        return tools


def _provenance_text(result: Any) -> str:
    """Untruncated text of a tool-completion result (ToolExecutionCompleteResult{content, detailed_content})
    for the flag provenance buffer — both fields, since either may carry the full command output."""
    if result is None:
        return ""
    if isinstance(result, dict):
        parts = [result.get("detailedContent") or result.get("detailed_content"), result.get("content")]
    else:
        parts = [getattr(result, "detailed_content", None), getattr(result, "content", None)]
    return "\n".join(str(p) for p in parts if p)


def _result_text(result: Any, error: Any) -> str:
    if error:
        return str(error)
    if result is None:
        return ""
    if isinstance(result, dict):
        return str(result.get("content") or result.get("detailedContent") or result)
    return str(getattr(result, "content", None) or result)


def _structured_result(result: Any) -> Any:
    if result is None or isinstance(result, (str, int, float, bool)):
        return None
    if isinstance(result, dict):
        return result.get("detailedContent") or result.get("structuredContent") or result
    if isinstance(result, (list, tuple)):
        return list(result)
    if hasattr(result, "model_dump"):
        return result.model_dump()
    value = getattr(result, "detailed_content", None) or getattr(result, "detailedContent", None)
    return value if isinstance(value, (dict, list)) else None
