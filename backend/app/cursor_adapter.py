"""CursorAgent — a fourth agent runtime, co-equal to the Claude / Copilot / OpenAI runtimes.

It drives **Cursor's headless terminal agent** (`cursor-agent -p --output-format stream-json`) as an
out-of-process, ONE-SHOT-PER-TURN subprocess and normalizes its NDJSON event stream into the SAME
`AgentEvent` stream + the SAME registry surface as every other runtime. Purpose: run the orchestrator on
the operator's Cursor subscription (gpt-5.x / sonnet / opus / gemini / …) without spending the Claude plan.

CLI behaviour this adapter relies on:
  * `cursor-agent -p` is ONE-SHOT — the process exits after the terminal `{"type":"result"}` event. So a
    session is NOT a long-lived process; multi-turn is server-side: the first turn's `system`/init event
    yields Cursor's **chat id**, and every later turn re-invokes with `--resume <chatId>` (Cursor keeps the
    conversation server-side — a resumed turn recalls prior tool output verbatim).
  * Stream shapes: `system`(init: session_id + resolved model) · `thinking`(delta/completed) ·
    `assistant`(message.content[].text — a full message per chunk; we do NOT pass --stream-partial-output) ·
    `tool_call`(started/completed; the tool object's sole key names it, e.g. `shellToolCall`, with `.args`
    and `.result.success`) · `result`(turn end + camelCase `usage`).
  * There is NO `--system-prompt` and NO `--mcp-config` flag. So the system prompt is injected as a preamble
    on the FIRST turn (it persists across `--resume`), and external tools would require a `.cursor/mcp.json`
    MCP server.

Cursor runs on its OWN built-in tools (shell / read / write / edit). It streams thinking + tool calls +
assistant text into the UI, is fully multi-turn, pausable (interrupt kills the in-flight turn's process tree,
the session stays alive to resume), and killable. Cursor can only receive external tools via an MCP server
(and a per-workspace `.cursor/mcp.json` is shared by concurrent agents), so this platform's pipeline tools
are exposed through a small localhost HTTP BRIDGE instead: a per-agent `run.py` helper the model calls from
its shell (see `_bridge_note`). Without the helper, a runtime-note preamble redirects the agent to WRITE
findings/notes as markdown under ./outputs/ instead of calling tools it doesn't have.
"""

from __future__ import annotations

import asyncio
import glob
import json
import logging
import os
import re
import shutil
import uuid
from typing import Any, Awaitable, Callable

from . import agent_http
from . import agent_target
from . import agent_verdicts
from . import agent_loot as _agent_loot


def _subagent_bridge_example(role_def) -> str:
    """The spawn_subagent bridge example when this role may spawn helpers."""
    from . import agent_subagent as _asub
    return _asub.BRIDGE_EXAMPLE if _asub.granted(role_def) else ""
from . import board
from . import bridge_auth
from . import confinement as _conf
from . import sandbox as _sandbox
from .claude_adapter import _SEVERITIES
from .finding_gate import gate_message as _gate_msg
from . import finding_gate as _fg
from .flag_gate import BAD_FORMAT, CANDIDATE, PLACEHOLDER, VERIFIED, current_flag_format, extract_flag, verify_flag
from .roles import DATA_KINDS, TOOL_RECORD_DATA, TOOL_REPORT_FINDING, TOOL_VALIDATE_FINDING, Role, get_role

log = logging.getLogger("cursor_adapter")
Publish = Callable[[dict], Awaitable[None]]

# Registry shared with the other runtimes, so count_for/has_role/find_by_role see Cursor agents too.
from . import live_agents  # noqa: E402  (avoid a circular import at module load)


# Cursor model ids (a fallback list; the live list comes from `cursor-agent models`). `auto` is FIRST and the
# default: it always resolves to an available model, so it keeps working even when the premium quota is spent
# (Cursor then routes to composer / an included model). Pick a specific model in the UI when quota is available.
CURSOR_MODELS = [
    "auto", "composer-2.5", "gpt-5.2", "gpt-5.3-codex", "claude-sonnet-5-thinking-high",
    "claude-opus-4-8-thinking-high", "gemini-3.1-pro",
]
CURSOR_DEFAULT_MODEL = "auto"

_ANSI = re.compile(r"\x1b\[[0-9;]*m")


def _clean_err(raw: str) -> str:
    """Strip ANSI colour codes and return the last few non-empty stderr lines (cursor prints its errors —
    e.g. the usage-limit ActionRequiredError — coloured, on stderr)."""
    lines = [ln.strip() for ln in _ANSI.sub("", raw or "").splitlines() if ln.strip()]
    return " / ".join(lines[-4:])[:400]

_models_cache: list[str] | None = None
_prefix_cache: list[str] | None = None


# ── CLI resolution ───────────────────────────────────────────────────────────
def _cursor_prefix() -> list[str]:
    """The argv PREFIX that runs Cursor's headless CLI, resolved once and cached.

    On Windows the `cursor-agent` shim is a `.ps1`/`.cmd`; we spawn `node.exe index.js` from the newest
    versioned install directly instead — no PowerShell/cmd layer, so the process tree kills cleanly on
    pause/stop. Elsewhere (or with an explicit override) we use the resolved `cursor-agent` binary."""
    global _prefix_cache
    if _prefix_cache is not None:
        return _prefix_cache
    override = os.environ.get("CURSOR_AGENT_BIN")
    if override:
        _prefix_cache = [override]
        return _prefix_cache
    if os.name == "nt":
        root = os.path.join(os.environ.get("LOCALAPPDATA", ""), "cursor-agent")
        # top-level install (node.exe + index.js next to the shim)
        if os.path.isfile(os.path.join(root, "index.js")) and os.path.isfile(os.path.join(root, "node.exe")):
            _prefix_cache = [os.path.join(root, "node.exe"), os.path.join(root, "index.js")]
            return _prefix_cache
        vroot = os.path.join(root, "versions")
        if os.path.isdir(vroot):
            # version dirs are YYYY.MM.DD[-…]; newest by a best-effort numeric date key, else lexicographic.
            def _key(p: str):
                m = re.match(r"(\d{4})\.(\d{1,2})\.(\d{1,2})", os.path.basename(p))
                return int("%04d%02d%02d" % (int(m[1]), int(m[2]), int(m[3]))) if m else 0
            for v in sorted(glob.glob(os.path.join(vroot, "*")), key=_key, reverse=True):
                node, idx = os.path.join(v, "node.exe"), os.path.join(v, "index.js")
                if os.path.isfile(node) and os.path.isfile(idx):
                    _prefix_cache = [node, idx]
                    return _prefix_cache
    cmd = shutil.which("cursor-agent") or shutil.which("agent")
    if not cmd:
        raise RuntimeError("cursor-agent CLI not found (install it, or set CURSOR_AGENT_BIN)")
    _prefix_cache = [cmd]
    return _prefix_cache


def _parse_models(text: str) -> list[str]:
    """`cursor-agent models` prints `<id> - <Description>` lines under an 'Available models' header."""
    out: list[str] = []
    for line in (text or "").splitlines():
        m = re.match(r"^([A-Za-z0-9][\w.\-]*)\s+-\s+\S", line.strip())
        if m:
            out.append(m.group(1))
    return out


async def _run_cli(argv: list[str], timeout: float, env: dict | None = None) -> str:
    """Run a short Cursor CLI command to completion, returning its stdout (raises on timeout)."""
    proc = await asyncio.create_subprocess_exec(
        *argv, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE, env=env,
    )
    try:
        out, _err = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        try:
            proc.kill()
        except Exception:
            pass
        raise RuntimeError(f"cursor CLI timed out after {timeout:.0f}s")
    return (out or b"").decode("utf-8", "replace")


async def list_cursor_models(force: bool = False) -> list[str]:
    """Live model list from `cursor-agent models`, cached after the first call. Falls back to the static
    `CURSOR_MODELS` if the CLI/login isn't available. Call `force=True` to refresh."""
    global _models_cache
    if _models_cache is not None and not force:
        return _models_cache
    try:
        out = await _run_cli(_cursor_prefix() + ["models"], timeout=45)
        _models_cache = _parse_models(out) or list(CURSOR_MODELS)
    except Exception:
        log.exception("cursor list_models failed; using static fallback")
        _models_cache = list(CURSOR_MODELS)
    return _models_cache


async def probe_cursor() -> list[str]:
    """A genuine CONNECTION TEST for the Cursor runtime (Settings 'test' button): run one real headless
    turn — the only probe that actually exercises auth+quota (a `models`/`status` call only proves the
    binary unpacks; headless auth can be expired even when `cursor-agent status` shows logged-in). RAISES on
    failure so the caller reports a real verdict. Refreshes the model cache on success."""
    prefix = _cursor_prefix()
    out = await _run_cli(
        prefix + ["-p", "--output-format", "json", "--force", "--trust", "Reply with exactly: OK"],
        timeout=90,
    )
    if '"result"' not in out:
        raise RuntimeError("cursor-agent did not complete a turn (auth/quota?) — run `cursor-agent status`")
    try:
        models = _parse_models(await _run_cli(prefix + ["models"], timeout=45))
    except Exception:
        models = []
    global _models_cache
    if models:
        _models_cache = models
    return models or list(CURSOR_MODELS)


def cursor_model(model: str | None) -> str:
    """Normalize the agent's model id for `--model` (Cursor accepts its own ids incl. parameterized ones,
    so we pass whatever the operator selected; blank falls through to the account default)."""
    return (model or "").strip()


# The Python helper we drop per-agent so Cursor can call the platform's pipeline tools over a localhost HTTP
# bridge. It reads a JSON envelope {"tool","args"} from a per-agent request file (the model writes it with its
# file tool — no shell escaping), POSTs it to the backend, prints the text result, then deletes the request
# file. Session id + URL + request path are baked in per agent, so it's concurrency-safe and cross-shell.
# `token` is this session's bridge secret (bridge_auth.issue) — sent as X-Bridge-Token so no OTHER local
# process can post findings/flags as this session. Rewritten (with a fresh token) on every start/resume.
_HELPER_TEMPLATE = '''import json, os, sys, urllib.request
URL = "{url}"
TOKEN = "{token}"
if len(sys.argv) < 2:
    print("usage: python run.py <request.json>"); sys.exit(1)
REQ = sys.argv[1]
try:
    with open(REQ, "r", encoding="utf-8") as f:
        payload = json.load(f)
except Exception as e:
    print("BRIDGE ERROR: could not read", REQ, "->", e); sys.exit(1)
try:
    r = urllib.request.Request(URL, data=json.dumps(payload).encode("utf-8"),
                               headers={{"Content-Type": "application/json", "X-Bridge-Token": TOKEN}},
                               method="POST")
    with urllib.request.urlopen(r, timeout=40) as resp:
        out = json.load(resp)
    print(out.get("result") or json.dumps(out))
    sys.exit(0 if out.get("ok") else 2)
except Exception as e:
    print("BRIDGE ERROR:", e); sys.exit(1)
finally:
    try: os.remove(REQ)
    except Exception: pass
'''


def _helper_source(url: str, token: str) -> str:
    """The bridge helper's source for one session (URL + that session's bridge token baked in)."""
    return _HELPER_TEMPLATE.format(url=url, token=token)


def cursor_confinement_refusal(role: Any) -> str | None:
    """`cursor-agent -p` has no flag verified in this codebase that makes its shell/file tools read-only
    (only --force / --trust are used, and dropping --force is not documented to deny anything reliably). So a
    role whose no_tools denies shell or write is REFUSED on Cursor — fail closed rather than run it
    unconfined. Returns the operator-facing error, or None when the role may run."""
    conf = _conf.role_confinement(role)
    if not _conf.is_confined(conf):
        return None
    key = getattr(role, "key", "this role")
    return (f"Refusing to launch '{key}' on the Cursor runtime: this role is static-only (no shell / no file "
            "writes) and cursor-agent offers no verified way to enforce that, so it would run UNCONFINED. "
            "Relaunch it on the Claude or OpenAI-compatible (own-loop) runtime, which enforce the role's tool "
            "restrictions structurally (Copilot and Codex enforce them too).")


def _bridge_note(helper: str, tool_dir: str, board_tools: bool = False, target_tool: bool = False,
                 extra_examples: str = "") -> str:
    """The FIRST-turn preamble (persists via --resume): Cursor has its native shell/file tools AND the
    platform pipeline tools via the bridge helper. Teaches the write-fresh-json → run-helper protocol.
    A NEW request file per call (the helper consumes it) sidesteps overwrite/edit-on-deleted-file thrash.
    `board_tools` adds the team blackboard (read_board/write_board) for board-eligible roles (solver/…)."""
    board_line = (
        '  read_board (teammates\' shared solving insights) → {"tool":"read_board","args":{}}\n'
        '  write_board (post an insight; auto-alerts teammates) → {"tool":"write_board","args":'
        '{"kind":"fact|dead-end|primitive|intent|stuck","text":"..."}}\n'
        "COOPERATE via the board: call read_board BEFORE you start a direction and whenever stuck; write_board "
        "your facts / dead-ends / primitives the MOMENT you find them (a dead-end stops the whole swarm "
        "looping). Keep each post to the insight, not a re-description of the challenge.\n"
        if board_tools else ""
    )
    return (
        "\n\n[RUNTIME NOTE — Cursor CLI] Your built-in tools are shell + file read / write / edit. This "
        "platform's PIPELINE TOOLS (record_data, report_finding, validate_finding, spawn_agent, http_request"
        + (", read_board, write_board" if board_tools else "") + ") are available "
        "through a small local BRIDGE. To call one:\n"
        f'  1. Use your file WRITE tool to create a NEW json file in  {tool_dir}  (a fresh name each call — '
        'c1.json, c2.json, …) containing exactly:  {"tool": "<name>", "args": { ... }}\n'
        f'  2. Run:  python "{helper}" "<the json file you just wrote>"\n'
        "  3. Read the printed result — it confirms success (or returns an id / error).\n"
        "IMPORTANT: write a NEW file for EACH call (the bridge consumes/deletes it) — never reuse or edit a "
        "previous request file. Use the bridge for EVERY structured output so it reaches the operator's UI:\n"
        '  record_data → {"tool":"record_data","args":{"kind":"tech","title":"...","body":"...(markdown)"}}\n'
        '  report_finding → {"tool":"report_finding","args":{"title":"...","severity":"high","detail":"...",'
        '"location":"file:line","impact":"...","reproduction":"Setup: ...\\nRun: ...","mitigation":"..."}}\n'
        '  spawn_agent (advance the pipeline) → {"tool":"spawn_agent","args":{"role":"...","context":"..."}}\n'
        + agent_http.BRIDGE_EXAMPLE
        + "  (http_request: GET/HEAD/OPTIONS to in-scope hosts only on this runtime — other requests need the "
        "operator; pass the returned evidence_id to validate_finding)\n"
        + (agent_target.BRIDGE_EXAMPLE if target_tool else "")
        + extra_examples
        + board_line
        + "The arg fields match this platform's tools (see the role guidance above for WHAT to record). "
        "ask_user is NOT available — if blocked or a decision is needed, state it in your FINAL message and "
        "stop. You may also write analysis files under ./outputs/, but findings/data/spawns MUST go through "
        "the bridge.\n"
    )


class CursorAgent:
    """LiveAgent-compatible surface (session_id/kind/pentest_id/role + start/send/interrupt/stop/set_model)
    so the existing registry helpers and endpoints treat it identically to a Claude/Copilot/OpenAI agent."""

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
        tools_dir: str | None = None,   # where to drop the bridge helper + request file (usually <outputs>/.tools)
        flag_format: str | None = None,
        flag_gate: bool = True,
        # The pipeline callbacks — reached via the HTTP bridge (handle_tool), so Cursor records findings/data,
        # validates, and spawns natively, exactly like the other runtimes.
        record_finding: Callable[[dict], dict | None] | None = None,
        record_data: Callable[[dict], dict | None] | None = None,
        validate_finding: Callable[[dict], dict | None] | None = None,
        spawn_agent: Callable[[dict], Awaitable[dict | None]] | None = None,
        overseer_controls: dict[str, Any] | None = None,
        on_ask_user: Callable[[dict], Awaitable[None]] | None = None,
        record_resume: Callable[..., None] | None = None,  # persist the resume token
        resume_token: str | None = None,                   # a prior cursor chat id → --resume it
    ):
        self.session_id = session_id
        self.publish = publish
        self.kind = kind
        self.pentest_id = pentest_id
        self.role_def = role if isinstance(role, Role) else get_role(role)
        self.role = self.role_def.key
        self.runtime = "cursor"
        self._turn_end_reason = "completed"  # Why the last turn stopped (idle status)
        self._turn_end_detail = ""
        self.system_prompt = system_prompt
        self.model = model
        self.cwd = cwd
        self.api_key = (api_key or "").strip() or None
        self.flag_format = (flag_format or "").strip() or None
        self.flag_gate_on = bool(flag_gate)
        self._cb_finding = record_finding
        self._cb_data = record_data
        self._cb_validate = validate_finding
        self._cb_spawn = spawn_agent
        self._overseer = overseer_controls
        self._on_ask_user = on_ask_user
        self._record_resume = record_resume

        self.inbox: asyncio.Queue = asyncio.Queue()
        self._stop = False
        # Resume: a saved cursor chat id → --resume it on the first turn (server-side history intact).
        self._chat_id: str | None = (resume_token or "").strip() or None  # Cursor's server-side chat id (for --resume)
        # has the system-prompt preamble been sent? On resume the chat already has it, so skip re-sending.
        self._started = bool(self._chat_id)
        self._proc: asyncio.subprocess.Process | None = None
        self._killed = False            # the current turn's process was killed by interrupt/stop (not a crash)
        self._task: asyncio.Task | None = None
        # Docker sandbox (sandbox.py "sandboxed workers"): with a CliPlan the CLI runs INSIDE the pentest's
        # container (`cursor-agent` from the worker image), so the host CLI is not needed. A strict-mode
        # refusal (or Docker missing) is reported by _run and nothing is started (fail closed).
        self._sbx: _sandbox.CliPlan | None = None
        self._sbx_err: str | None = None
        try:
            self._sbx = _sandbox.cli_plan_for(pentest_id, "cursor", cwd)
        except _sandbox.SandboxError as exc:
            self._sbx_err = str(exc)
        self._prefix = [_sandbox.CLI_SPECS["cursor"].cmd] if (self._sbx or self._sbx_err) else _cursor_prefix()
        self._think_buf: list[str] = []
        self._last_model: str | None = None
        self._saw_result = False
        self._tok_in = 0   # cumulative prompt tokens (usage meter — cursor reports usage on `result`)
        self._tok_out = 0  # cumulative completion tokens
        # Untruncated tail of real tool output — the provenance gate checks a captured flag against THIS, not
        # the 8000-char display truncation (a real flag can land past the display cut / in nested ssh stdout).
        self._raw_full: list[str] = []
        self._tools_dir = tools_dir
        self._helper_path: str | None = None
        self._tool_dir: str | None = None   # this agent's private request-file dir (under tools_dir/<sid>)
        self._refusal: str | None = None    # set by start() when the role can't be confined on Cursor

    # ---------- lifecycle (mirrors LiveAgent / CopilotAgent) ----------
    async def start(self, initial: str | None = None) -> None:
        self._refusal = cursor_confinement_refusal(self.role_def)  # fail closed for static-only roles
        if not self._refusal:
            self._write_helper()
        if initial:
            await self.inbox.put(initial)
        self._task = asyncio.create_task(self._run())

    def _write_helper(self) -> None:
        """Drop the per-agent bridge helper + reserve its request path (concurrency-safe: both are named by
        this session id). Best-effort — if it can't be written, the agent still runs on native tools.
        Issues a FRESH bridge token every time (start and every resume rewrite this file at the same path)."""
        if self._cb_data is None and self._cb_finding is None and self._cb_spawn is None:
            return  # a chat/overseer Cursor session with no pipeline callbacks — no bridge needed
        root = self._tools_dir or os.path.join(self.cwd, ".pt_tools")
        try:
            # a PER-AGENT dir keyed by session id → no cross-agent request-file collision in a shared workspace
            self._tool_dir = os.path.join(root, self.session_id)
            os.makedirs(self._tool_dir, exist_ok=True)
            self._helper_path = os.path.join(self._tool_dir, "run.py")
            port = os.environ.get("PENTEST_BRIDGE_PORT", "8000")
            host = self._sbx.bridge_host if self._sbx else "127.0.0.1"  # in-container → host.docker.internal
            url = f"http://{host}:{port}/api/session/{self.session_id}/agent-tool"
            with open(self._helper_path, "w", encoding="utf-8") as f:
                f.write(_helper_source(url, bridge_auth.issue(self.session_id)))
        except Exception:
            log.exception("cursor bridge helper write failed (session=%s)", self.session_id)
            bridge_auth.revoke(self.session_id)
            self._helper_path = self._tool_dir = None

    async def send(self, text: str) -> None:
        await self.inbox.put(text)

    async def set_model(self, model: str | None) -> None:
        # Cursor's model is per-invocation; record it for the NEXT turn (no live swap mid-turn).
        self.model = model

    async def interrupt(self) -> None:
        """Halt the in-flight turn (kill its process tree). The session stays alive and returns to idle;
        the next turn resumes the same Cursor chat, so context is preserved — this is 'pause'."""
        await self._terminate_tree()

    async def pause(self) -> None:
        """DURABLE pause: mark the freeze and kill the in-flight turn's process tree. The _run loop then parks
        at the shared pause gate (live_agents.wait_while_paused) rather than starting the next (or held)
        message, so no re-feed un-pauses it. Held messages run, in order, on resume()."""
        live_agents.set_paused(self.session_id, True)
        await self._terminate_tree()

    async def resume(self) -> None:
        live_agents.set_paused(self.session_id, False)

    async def stop(self) -> None:
        self._stop = True
        live_agents.release_paused(self.session_id)  # leave the pause gate at once (no hang on stop-while-paused)
        await self._terminate_tree()
        await self.inbox.put(None)  # unblock the loop

    async def _terminate_tree(self) -> None:
        proc = self._proc
        if proc is None or proc.returncode is not None:
            return
        self._killed = True  # so the run loop doesn't misreport this deliberate kill as a crash
        if self._sbx is not None and getattr(self, "_exec_id", None):
            # killing the local `docker exec` client does NOT kill the CLI inside the container — kill its group
            await asyncio.to_thread(self._sbx.kill, self._exec_id)
        try:
            if os.name == "nt":
                # node spawns child shells for tool calls — kill the WHOLE tree (a hung run_shell must die).
                killer = await asyncio.create_subprocess_exec(
                    "taskkill", "/PID", str(proc.pid), "/T", "/F",
                    stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL,
                )
                await killer.wait()
            else:
                proc.terminate()
        except Exception:
            pass
        try:
            proc.kill()
        except Exception:
            pass

    # ---------- the run loop (one subprocess per turn) ----------
    async def _run(self) -> None:
        try:
            if self._refusal:  # fail closed: never run a static-only role unconfined
                await self.publish({"kind": "error", "session_id": self.session_id, "message": self._refusal})
                return
            if self._sbx_err:  # sandbox_strict and not containerizable: never fall back to the host
                await self.publish({"kind": "error", "session_id": self.session_id, "message": self._sbx_err})
                return
            await self.publish({"kind": "status", "session_id": self.session_id, "state": "idle"})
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
                if not self._started:
                    # inject the system prompt (+ bridge/native note) as a preamble; persists across --resume.
                    _board_ok = self.role_def.key in board.GATED_ROLES
                    note = (_bridge_note(self._helper_path, self._tool_dir, board_tools=_board_ok,
                                         target_tool=agent_target.granted(self.role_def),
                                         extra_examples=agent_verdicts.bridge_examples(self.role_def)
                                         + _agent_loot.bridge_examples(self.role_def)
                                         + _subagent_bridge_example(self.role_def))
                            if self._helper_path
                            else "\n\n[RUNTIME NOTE — Cursor CLI] You have shell + file read/write/edit only. "
                                 "Write any structured output as markdown files under ./outputs/. ask_user / "
                                 "spawn_agent are unavailable — state blockers in your final message and stop.\n")
                    text = self.system_prompt + note + "\n\n[YOUR TASK]\n" + text
                    self._started = True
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
            reason = "stopped" if getattr(self, "_stop", False) else getattr(self, "_end_reason", "completed")
            ef = live_agents.end_fields(self.session_id, reason, getattr(self, "_end_detail", ""))
            await self.publish({"kind": "done", "session_id": self.session_id, "summary": "session ended", **ef})
            await self.publish({"kind": "status", "session_id": self.session_id, "state": "done", **ef})
            live_agents._REGISTRY.pop(self.session_id, None)
            live_agents.cleanup_session(self.session_id)

    async def _run_turn(self, text: str) -> None:
        args = ["-p", "--output-format", "stream-json", "--force", "--trust"]
        m = cursor_model(self.model)
        if m:
            args += ["--model", m]
        if self._chat_id:
            args += ["--resume", self._chat_id]
        args.append(text)  # prompt is the trailing positional arg (no `--` separator)
        from . import envguard  # lazy

        env = envguard.runtime_env("cursor")  # scrubbed: no backend secrets, only Cursor's own key
        if self.api_key:
            env["CURSOR_API_KEY"] = self.api_key
        argv = [*self._prefix, *args]
        self._exec_id = None
        if self._sbx is not None:  # run INSIDE the pentest container (fails closed if Docker is unavailable)
            try:
                await asyncio.to_thread(self._sbx.ensure)
                argv, self._exec_id = self._sbx.argv(argv, env)
            except _sandbox.SandboxError as exc:
                await self.publish({"kind": "error", "session_id": self.session_id, "message": str(exc)})
                return
        try:
            proc = await asyncio.create_subprocess_exec(
                *argv, cwd=self.cwd,
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE, env=env,
            )
        except Exception as exc:  # noqa: BLE001
            await self.publish({"kind": "error", "session_id": self.session_id,
                                "message": f"cursor spawn failed: {exc}"})
            return
        self._proc = proc
        if self._sbx is None:
            from . import proc_tracker
            proc_tracker.track(self.session_id, proc.pid, self.pentest_id)  # its shells inherit the job/group
        self._saw_result = False
        self._killed = False
        stderr_chunks: list[bytes] = []

        async def _read_err() -> None:
            try:
                while True:
                    chunk = await proc.stderr.read(4096)
                    if not chunk:
                        break
                    stderr_chunks.append(chunk)
            except Exception:
                pass

        err_task = asyncio.create_task(_read_err())
        buf = b""
        try:
            # Read raw chunks and split NDJSON ourselves — a single tool_call line can be very large, which
            # would trip StreamReader.readline()'s buffer limit; read(n) has no such cap.
            while True:
                chunk = await proc.stdout.read(65536)
                if not chunk:
                    break
                buf += chunk
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    try:
                        await self._emit_line(line.decode("utf-8", "replace"))
                    except Exception:
                        log.exception("cursor emit_line failed (session=%s)", self.session_id)
            if buf.strip():
                try:
                    await self._emit_line(buf.decode("utf-8", "replace"))
                except Exception:
                    log.exception("cursor emit_line failed (session=%s)", self.session_id)
        finally:
            await self._flush_think()
            await proc.wait()
            try:
                await err_task
            except Exception:
                pass
            self._proc = None
            if self._sbx is not None and self._exec_id:  # reap anything the turn left in the container
                await asyncio.to_thread(self._sbx.kill, self._exec_id)
                self._exec_id = None
        if proc.returncode not in (0, None) and not self._saw_result and not self._stop and not self._killed:
            raw = b"".join(stderr_chunks).decode("utf-8", "replace")
            tail = _clean_err(raw)
            low = raw.lower()
            if "usage limit" in low or "actionrequirederror" in low or "different model" in low:
                msg = (f"Cursor model '{cursor_model(self.model) or 'default'}' is unavailable — {tail}. "
                       "Switch this agent's model to 'auto' or 'composer-2.5' (your premium Cursor quota is "
                       "likely spent).")
            else:
                msg = f"cursor-agent exited {proc.returncode}: {tail or '(no stderr)'}"
            await self.publish({"kind": "error", "session_id": self.session_id, "message": msg})

    # ---------- event normalization: Cursor NDJSON -> AgentEvent ----------
    async def _flush_think(self) -> None:
        if self._think_buf:
            txt = "".join(self._think_buf).strip()
            self._think_buf = []
            if txt:
                await self.publish({"kind": "thinking", "session_id": self.session_id, "text": txt})

    async def _emit_line(self, line: str) -> None:
        line = line.strip()
        if not line or not line.startswith("{"):
            return
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            return
        t = ev.get("type")
        sid = self.session_id
        if t == "system":
            chat = ev.get("session_id")
            if chat and not self._chat_id:
                self._chat_id = chat  # Cursor's chat id — used for --resume on the next turn
                if self._record_resume:  # persist it so this conversation can be resumed after a restart
                    try:
                        self._record_resume(token=str(chat))
                    except Exception:
                        log.exception("record_resume failed (session=%s)", self.session_id)
            model = ev.get("model")
            if model and model != self._last_model:
                self._last_model = model
                await self.publish({"kind": "model", "session_id": sid, "model": model})
            return
        if t == "thinking":
            sub = ev.get("subtype")
            if sub == "delta":
                self._think_buf.append(ev.get("text", "") or "")
            elif sub == "completed":
                await self._flush_think()
            return
        # any non-thinking content flushes buffered thinking first, so ordering in the UI stays correct
        await self._flush_think()
        if t == "assistant":
            for b in (ev.get("message", {}) or {}).get("content", []) or []:
                if b.get("type") == "text" and (b.get("text") or "").strip():
                    await self.publish({"kind": "assistant_text", "session_id": sid,
                                        "text": b["text"].rstrip() + "\n", "delta": True})
        elif t == "tool_call":
            tc = ev.get("tool_call") or {}
            sub = ev.get("subtype")
            call_id = str(ev.get("call_id") or "")
            if sub == "started":
                name, inp = _tool_call_info(tc)
                await self.publish({"kind": "tool_call", "session_id": sid, "call_id": call_id,
                                    "name": name, "input": inp})
            elif sub == "completed":
                out, is_err = _tool_result_info(tc)
                structured = None
                if out.lstrip().startswith(("{", "[")):
                    try:
                        structured = json.loads(out)
                    except Exception:
                        pass
                if out and not is_err:
                    self._raw_full.append(out)          # untruncated — for the flag provenance gate
                    if len(self._raw_full) > 60:
                        self._raw_full = self._raw_full[-60:]
                await self.publish({"kind": "tool_result", "session_id": sid, "call_id": call_id,
                                    "output": out[:8000], "is_error": is_err,
                                    "structured_output": structured,
                                    "content_type": "application/json" if structured is not None else None})
        elif t == "result":
            self._saw_result = True
            # Context/usage meter: cursor reports token usage on the terminal `result` event.
            # Key spelling isn't documented, so read defensively (camelCase + snake_case) and no-op if absent.
            u = ev.get("usage")
            if isinstance(u, dict):
                def _g(*keys: str) -> int:
                    for k in keys:
                        v = u.get(k)
                        if v is not None:
                            try:
                                return int(v)
                            except (TypeError, ValueError):
                                pass
                    return 0
                cr = _g("cache_read_input_tokens", "cacheReadInputTokens", "cacheReadTokens", "cachedInputTokens")
                cw = _g("cache_creation_input_tokens", "cacheCreationInputTokens", "cacheWriteInputTokens",
                        "cacheWriteTokens")
                ctx = _g("input_tokens", "inputTokens") + cr + cw  # in_tokens = ALL prompt tokens (incl. cache)
                out = _g("output_tokens", "outputTokens")
                if ctx or out:
                    self._tok_in += ctx
                    self._tok_out += out
                    self._tok_cr = getattr(self, "_tok_cr", 0) + cr
                    self._tok_cw = getattr(self, "_tok_cw", 0) + cw
                    await self.publish({
                        "kind": "usage", "session_id": self.session_id,
                        "context_tokens": ctx,
                        "context_max": _g("context_window", "contextWindow", "model_context_window"),
                        "in_tokens": self._tok_in, "out_tokens": self._tok_out,
                        "cache_read_tokens": self._tok_cr, "cache_write_tokens": self._tok_cw,
                    })

    def _raw_output(self) -> str:
        """Recent REAL tool output (untruncated tail) — what the flag provenance gate verifies against."""
        return "\n".join(self._raw_full)[-200_000:]

    # ---------- pipeline tools over the HTTP bridge (same callbacks + events as the other runtimes) ----------
    async def handle_tool(self, tool: str, args: dict) -> dict:
        """Execute a pipeline tool the Cursor agent invoked through the bridge helper. Runs the SAME
        file-store callbacks and publishes the SAME finding/data events as Claude/Copilot/OpenAI, so a Cursor
        agent records findings/data, validates, and advances the pipeline natively. Returns {"ok","result"};
        `result` is the text the helper prints back to the agent. `spawn_agent` respects the phase gate
        (auto_proceed): OFF (default) hands off to the operator instead of auto-launching."""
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
                    # Phase gate ON (auto-proceed off, the default): Cursor can't ask_user, so instead of
                    # silently bypassing the operator-gated transition, hand off — the operator launches next.
                    return {"ok": True, "result": (
                        "PHASE GATE is ON (auto-proceed off): I did NOT auto-launch the next stage — the "
                        "operator gates phase transitions. In your FINAL message, name the next role + the "
                        "handoff context so the operator can launch it. (Turn ON auto-proceed to let this "
                        "Cursor agent advance the pipeline itself.)")}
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
                    "ask_user is not available in the Cursor runtime. State your question / blocker clearly in "
                    "your FINAL message and stop — the operator will respond.")}
            return {"ok": False, "result": f"unknown tool '{tool}'"}
        except Exception as exc:  # noqa: BLE001
            log.exception("cursor handle_tool failed (session=%s, tool=%s)", sid, tool)
            return {"ok": False, "result": f"tool error: {type(exc).__name__}: {exc}"}


# ── tool-object helpers (Cursor's tool_call shapes) ──
def _tool_call_info(tc: dict) -> tuple[str, dict]:
    """(tool_name, input_dict) from a `tool_call` object. Shapes:
    {"shellToolCall": {"args": {...}}} | {"readToolCall": {"args": {...}}} | {"function": {"name","arguments"}}."""
    if not isinstance(tc, dict) or not tc:
        return ("tool", {})
    key = next(iter(tc))
    body = tc.get(key) or {}
    if key == "function" and isinstance(body, dict):
        return (str(body.get("name", "function")), {"arguments": str(body.get("arguments", ""))[:2000]})
    name = key[:-8] if key.endswith("ToolCall") else key  # shellToolCall -> shell
    inp: dict = {}
    args = body.get("args") if isinstance(body, dict) else None
    if isinstance(args, dict):
        for k in ("command", "path", "file_path", "query", "url", "description", "content"):
            v = args.get(k)
            if v not in (None, ""):
                inp[k] = str(v)[:2000] if k == "content" else v
        if not inp:  # fallback: shallow scalar args only (skip huge nested parse blobs)
            inp = {k: v for k, v in args.items() if isinstance(v, (str, int, float, bool)) and str(v)[:400]}
    return (name or "tool", inp)


def _tool_result_info(tc: dict) -> tuple[str, bool]:
    """(output_text, is_error) from a completed `tool_call` object's `.result`. Output is capped generously
    (not at the 8000-char display width) so the flag provenance buffer sees the real command output."""
    if not isinstance(tc, dict) or not tc:
        return ("", False)
    body = tc.get(next(iter(tc))) or {}
    res = body.get("result") if isinstance(body, dict) else None
    if isinstance(res, dict):
        succ = res.get("success")
        if isinstance(succ, dict):
            out = str(succ.get("stdout") or succ.get("content") or succ.get("path") or "")
            stderr = str(succ.get("stderr") or "")
            if stderr:
                out = (out + "\n" + stderr) if out else stderr
            return (out[:200_000], False)
        err = res.get("error") or res.get("failure")
        if err is not None:
            return (str(err)[:8000], True)
    return ("", False)
