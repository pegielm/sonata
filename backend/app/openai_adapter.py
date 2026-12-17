"""OpenAIAgent — a third agent runtime: any OpenAI-compatible API (DeepSeek / OpenAI / OpenRouter / Groq /
Ollama / …), co-equal to the Claude and Copilot runtimes.

Unlike the Claude/Copilot SDKs (which ship the agent loop AND built-in file/shell tools), a raw
OpenAI-compatible endpoint gives us only chat-completions. So here WE own the loop and WE implement the
agent's "do work" tools (read_file/list_dir/grep/run_shell/write_file) — every one broker-gated through the
SAME selective-escalation policy. The pipeline tools (report_finding/record_data/spawn_agent/ask_user/
validate_finding) are the SAME runtime-agnostic callbacks the other runtimes use.

Everything runs in-process on the main asyncio loop (no subprocess, no callbacks-on-other-threads), so the
HITL broker-await works directly.
"""

from __future__ import annotations

import asyncio
import email.utils
import json
import logging
import os
import posixpath
import random
import re
import shutil
import subprocess
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any, Awaitable, Callable

import httpx
import openai
from openai import AsyncOpenAI

from . import tool_output as _to
from . import workspace_tools as _wt
from .claude_adapter import (_AUTO_APPROVE, _SEVERITIES, _escalation_reason, _pentest_doc, hard_deny_reason,
                             host_protected_reason)
from . import agent_http
from . import agent_target
from . import agent_extra as _agent_extra  # browser + propose_lesson tools (shared registration)
from . import budget as _budget  # token/time budgets: wrap-up, final recording step, stop
from . import sandbox as _sandbox
from . import proc_tracker as _proc_tracker
from .finding_gate import gate_message as _gate_msg
from . import finding_gate as _fg
from .flag_gate import BAD_FORMAT, CANDIDATE, PLACEHOLDER, VERIFIED, current_flag_format, extract_flag, verify_flag
from .permissions import broker
from .roles import (
    DATA_KINDS,
    TOOL_RECORD_DATA,
    TOOL_REPORT_FINDING,
    TOOL_VALIDATE_FINDING,
    Role,
    get_role,
)
from . import board
from . import live_agents

log = logging.getLogger("openai_adapter")


class ModelRefusalError(RuntimeError):
    """The provider's safety system refused the response (finish_reason content_filter / a structured refusal).
    Never retried; classified as end_reason 'model_refusal' (live_agents.classify_error, refusal.py)."""


Publish = Callable[[dict], Awaitable[None]]

# Per-turn tool-round bound. By default an own-loop turn is UNCAPPED (parity with the Claude runtime, whose
# role_max_turns returns None): the real brakes are budgets (own_loop_gate), the phase gate, the per-pentest
# agent cap and the repeat-breaker. _STEP_CEILING is NOT a working cap — it is a pure anti-runaway backstop so
# a loop with no budget set can't spin literally forever; normal thorough work finishes far below it. An
# explicit per-pentest `max_turns` override (the knob the UI shows) replaces it when you want a real cap.
_STEP_CEILING = 400  # hard safety backstop for an otherwise-uncapped own-loop turn
_WRAPUP_STEPS = 2  # the last N rounds get a "record your results now" instruction so the cap isn't a silent loss
_SHELL_TIMEOUT = 90  # default run_shell timeout (s); the agent may ask for more, up to _SHELL_TIMEOUT_MAX
_SHELL_TIMEOUT_MAX = 600
_SHELL_LOG_CAP = 50_000_000  # bytes of shell output before the command is killed (a runaway `yes` fills the disk)
_SHELL_MODEL_CAP = 12_000  # chars of shell output shown to the model (head + tail; the full text is spilled)
_UI_OUTPUT_CAP = 4_000  # chars of a tool result copied into the UI tool_result event (full text via full_ref)
_GREP_MAX = 100
_TOOL_TEXT_CAP = 20_000  # chars of a grep/glob listing shown to the model
_WEB_CAP = 20_000  # chars returned from web_fetch / web_search
_KEEP_TOOL_RESULTS = 6  # newest tool results kept verbatim when the in-turn guard elides old ones
_RETRY_ATTEMPTS = 4  # total attempts per model call for transient provider errors
_RETRY_BASE = 1.0  # seconds; exponential base for the retry backoff (tests set it to 0)
_RETRY_CAP = 30.0
_PROV_CAP = 4_000_000  # chars of full execution output retained for the flag provenance check

# The orchestrator's wrap-up instruction for the last _WRAPUP_STEPS rounds of a turn.
_WRAPUP_MSG = ("[orchestrator] You are about to hit this turn's tool-step limit. Record your results NOW with "
               "the pipeline tools (report_finding / record_data / write_board / validate_finding as your role "
               "allows) — no new exploration. Then summarise what is done and what remains.")
_REPEAT_NUDGE = ("\n\n[orchestrator] You have made this identical call 3 times with the same result; change "
                 "approach.")


# ---------- pure helpers (loop-independent; unit-tested in tests/test_openai_loop.py) ----------

# Environment variables NEVER handed to an agent's shell: provider/API credentials the backend itself holds.
# A model that runs `env` (or a malicious target that tricks it into exfiltrating it) must not see them.
# The patterns and the scrubbing live in envguard.py (which also quarantines them out of os.environ).
from .envguard import SCRUB_ENV_PATTERNS  # noqa: E402,F401 — re-exported (tests, sandbox)


def scrub_env(env: dict[str, str] | None = None) -> dict[str, str]:
    """A COPY of `env` (default: os.environ) minus every variable matching SCRUB_ENV_PATTERNS (and
    SONATA_TOKEN)."""
    from . import envguard

    return envguard.scrub(env)


_WEB_FETCH_MAX_HOPS = 5
_WEB_FETCH_UA = "sonata/0.1.0 (authorized testing)"


async def fetch_checked(url: str, pentest: dict | None, *, approved_first: bool = False,
                        transport: Any = None) -> tuple[Any, str | None]:
    """The own-loop `web_fetch` GET with redirects followed BY HAND: every hop is checked before it is sent
    (the backend itself is always refused; an undefined scope refuses loopback / link-local; a defined scope
    must cover each redirect target). ``approved_first``: the operator approved the FIRST URL (out of scope),
    so only the hard self check applies to it. Returns (response, None) or (None, error text)."""
    from . import http_tool as _ht
    from . import scope as _scope
    from . import self_guard as _sg
    from urllib.parse import urljoin, urlsplit

    sc = _scope.parse_scope(pentest.get("target_address"), pentest.get("scope")) if pentest else None
    cur = url
    try:
        async with httpx.AsyncClient(follow_redirects=False, timeout=20, transport=transport) as cl:
            for hop in range(_WEB_FETCH_MAX_HOPS + 1):
                if hop == 0 and approved_first:
                    try:
                        u = urlsplit(cur)
                        port = u.port or (443 if u.scheme == "https" else 80)
                    except ValueError:
                        return None, f"ERROR: malformed url {cur!r}"
                    refusal = _sg.self_reason(u.hostname, port)
                else:
                    refusal = _ht._scope_refusal(sc, cur)
                if refusal:
                    what = "redirect to " if hop else ""
                    return None, f"REFUSED: {what}{cur}: {refusal}"
                r = await cl.get(cur, headers={"User-Agent": _WEB_FETCH_UA})
                loc = r.headers.get("location")
                if r.status_code in (301, 302, 303, 307, 308) and loc:
                    cur = urljoin(cur, loc)
                    continue
                return r, None
    except Exception as exc:  # noqa: BLE001
        return None, f"ERROR: web_fetch failed: {type(exc).__name__}: {exc}"
    return None, f"ERROR: web_fetch stopped after {_WEB_FETCH_MAX_HOPS} redirects (last: {cur})"


def _exc_text(exc: BaseException) -> str:
    body = getattr(exc, "body", None)
    try:
        b = json.dumps(body) if body is not None else ""
    except (TypeError, ValueError):
        b = str(body)
    return f"{exc} {b}".lower()


_CTX_ERR_MARKERS = ("context length", "context_length", "maximum context", "context window", "too many tokens",
                    "prompt is too long", "reduce the length", "input is too long", "token limit")


def is_context_length_error(exc: BaseException) -> bool:
    """A provider 400/413 saying the prompt no longer fits — recoverable by compacting, NOT by retrying as-is."""
    if not isinstance(exc, openai.APIStatusError) or exc.status_code not in (400, 413):
        return False
    t = _exc_text(exc)
    return any(m in t for m in _CTX_ERR_MARKERS)


def provider_message(exc: BaseException, limit: int = 300) -> str:
    """The provider's own error message (``body.error.message``), whitespace-collapsed and without upgrade
    upsells — the full str(exc) is mostly the SDK's prefix and was cut off before the limit numbers."""
    body = getattr(exc, "body", None)
    msg = ""
    if isinstance(body, dict):
        err = body.get("error") if isinstance(body.get("error"), dict) else body
        msg = str(err.get("message") or "") if isinstance(err, dict) else ""
        # OpenRouter: the message is a generic "Provider returned error"; the upstream's own text is metadata.raw
        meta = err.get("metadata") if isinstance(err, dict) else None
        raw = meta.get("raw") if isinstance(meta, dict) else None
        if isinstance(raw, str) and raw.strip() and raw.strip() not in msg:
            msg = f"{msg}: {raw.strip()}" if msg else raw.strip()
    msg = " ".join((msg or str(exc)).split())
    msg = re.split(r"\s+(?:Need more tokens\?|Upgrade to|Visit https?://)", msg, maxsplit=1)[0]
    return msg[:limit]


_TOO_LARGE_RE = re.compile(r"request too large|request is too large", re.I)
_PER_MINUTE_RE = re.compile(r"tokens per minute|\btpm\b", re.I)
_LIMIT_REQ_RE = re.compile(r"limit\s+(\d+)\D+?requested\s+(\d+)", re.I)


def request_exceeds_rate_window(exc: BaseException) -> tuple[int, int] | None:
    """(limit, requested) when ONE request is larger than the provider's per-minute token allowance (Groq's free
    tier: 413 "Request too large … tokens per minute (TPM): Limit 8000, Requested 8814"). Waiting never helps —
    the request must shrink, or the plan / model must change. None otherwise."""
    if not isinstance(exc, openai.APIStatusError):
        return None
    t = _exc_text(exc)
    if not ((exc.status_code == 413 or _TOO_LARGE_RE.search(t)) and _PER_MINUTE_RE.search(t)) \
            or exc.status_code == 429:
        return None
    m = _LIMIT_REQ_RE.search(t)
    return (int(m.group(1)), int(m.group(2))) if m else (0, 0)


class RequestTooLargeForPlanError(RuntimeError):
    """A single request exceeds the provider's per-minute token allowance, even after compacting."""


def is_retryable(exc: BaseException) -> bool:
    """Transient provider failure worth retrying: connection errors/timeouts, a dropped stream, 408/409/429,
    5xx. NOT auth/permission/bad-request (retrying can't fix those) and not an exhausted quota (a 429 that
    says insufficient_quota will fail identically forever)."""
    if isinstance(exc, (asyncio.CancelledError, ModelRefusalError)):
        return False
    from . import refusal as _refusal
    if _refusal.is_model_refusal(_exc_text(exc)):  # a safety refusal is refused again on retry
        return False
    if isinstance(exc, (openai.APITimeoutError, openai.APIConnectionError)):
        return True
    if isinstance(exc, openai.APIStatusError):
        code = exc.status_code
        if code == 429 and ("insufficient_quota" in _exc_text(exc)):
            return False
        return code in (408, 409, 429) or code >= 500
    if isinstance(exc, openai.APIError):  # error event mid-stream (no HTTP status) — usually a provider hiccup
        return True
    return isinstance(exc, (httpx.TransportError, TimeoutError, ConnectionError))


def retry_after_seconds(exc: BaseException) -> float | None:
    """The server's Retry-After hint (retry-after-ms / retry-after seconds or HTTP date), clamped to 0..120."""
    resp = getattr(exc, "response", None)
    headers = getattr(resp, "headers", None)
    if not headers:
        return None
    val: float | None = None
    try:
        ms = headers.get("retry-after-ms")
        if ms:
            val = float(ms) / 1000.0
        else:
            ra = headers.get("retry-after")
            if ra:
                try:
                    val = float(ra)
                except ValueError:
                    dt = email.utils.parsedate_to_datetime(ra)
                    val = dt.timestamp() - time.time()
    except Exception:  # noqa: BLE001 — a malformed header just means "no hint"
        return None
    if val is None:
        return None
    return max(0.0, min(val, 120.0))


def backoff_delays(attempts: int = _RETRY_ATTEMPTS, *, base: float | None = None, cap: float = _RETRY_CAP,
                   rng: Callable[[], float] = random.random) -> list[float]:
    """Sleep before each RETRY (attempts-1 values): exponential base*2^i, capped, with 'equal jitter'
    (half fixed, half random) so a swarm of agents hitting the same 429 doesn't retry in lockstep."""
    b = _RETRY_BASE if base is None else base
    out = []
    for i in range(max(0, attempts - 1)):
        d = min(cap, b * (2 ** i))
        out.append(d / 2 + rng() * d / 2)
    return out


def parse_tool_args(raw: str | None) -> tuple[dict | None, str | None]:
    """Model tool-call arguments → (args, None), or (None, error-text-for-the-model). An empty string means
    'no arguments' (some providers send '' for zero-arg tools). Malformed JSON is NOT coerced to {} — that
    would execute e.g. report_finding with no fields and record an 'untitled finding'."""
    s = (raw or "").strip()
    if not s:
        return {}, None
    try:
        v = json.loads(s)
    except json.JSONDecodeError as exc:
        return None, (f"ERROR: arguments were not valid JSON: {exc.msg} (line {exc.lineno} col {exc.colno}). "
                      "Re-send the call with valid JSON.")
    if not isinstance(v, dict):
        return None, (f"ERROR: arguments must be a JSON object, got {type(v).__name__}. Re-send the call with "
                      "valid JSON.")
    return v, None


def is_error_result(text: str) -> bool:
    """Tool results the UI should flag red: explicit errors, operator denials, policy refusals."""
    return (text or "").lstrip().startswith(("ERROR:", "DENIED", "REFUSED:", "FLAG REJECTED"))


# Tools whose output is REAL execution output for the flag provenance gate. Everything else (board reads,
# ask_user answers, record_data/report_finding echoes, web_search snippets, listings) is text the agent or a
# teammate could have typed — counting it would let a flag verify itself.
EXEC_TOOLS = frozenset({"run_shell", "run_powershell", "web_fetch", "http_request", "browser", "read_file", "grep"})


def counts_as_provenance(name: str, args: dict | None, root: str | os.PathLike | None = None) -> bool:
    """True if this call's output counts as provenance. read_file/grep count only for TARGET files: anything
    under outputs/ is agent-written (notes, PoCs, planted flags) and must not vouch for itself."""
    if name not in EXEC_TOOLS:
        return False
    if name in ("run_shell", "run_powershell", "web_fetch", "http_request", "browser"):
        return True
    raw = str((args or {}).get("path", ".") or ".")
    if root is not None:
        try:
            r = Path(root).resolve()
            p = Path(raw)
            rp = (p if p.is_absolute() else r / p).resolve()
            out = (r / "outputs").resolve()
            return not (rp == out or out in rp.parents)
        except (OSError, RuntimeError):
            return False
    norm = posixpath.normpath(raw.replace("\\", "/"))
    return not (norm == "outputs" or norm.startswith("outputs/"))


def provenance_text(messages: list[dict], root: str | os.PathLike | None = None) -> str:
    """Concatenated content of the tool messages produced by execution-class tools (see EXEC_TOOLS) — what
    the flag gate checks a claimed flag against. Tool messages are attributed via their assistant tool_call."""
    calls: dict[str, tuple[str, dict | None]] = {}
    for m in messages:
        if m.get("role") == "assistant":
            for tc in m.get("tool_calls") or []:
                fn = tc.get("function") or {}
                args, _err = parse_tool_args(fn.get("arguments"))
                calls[tc.get("id") or ""] = (fn.get("name") or "", args)
    parts = []
    for m in messages:
        if m.get("role") != "tool":
            continue
        name, args = calls.get(m.get("tool_call_id") or "", ("", None))
        if args is not None and counts_as_provenance(name, args, root):
            parts.append(str(m.get("content") or ""))
    return "\n".join(parts)


_ELIDED_PREFIX = "[tool output elided to save context"


def elide_old_tool_results(messages: list[dict], keep_last: int = _KEEP_TOOL_RESULTS,
                           min_chars: int = 800) -> tuple[list[dict], int]:
    """Replace the bodies of all but the newest `keep_last` tool results with a short marker (keeping any
    'Full output saved to …' pointer). Tool messages stay in place, so tool_call/tool_result pairing — which
    the API validates — is untouched. Returns (new list, chars saved); the input is not mutated."""
    tool_idx = [i for i, m in enumerate(messages) if m.get("role") == "tool"]
    old = set(tool_idx[:-keep_last] if keep_last > 0 else tool_idx)
    out: list[dict] = []
    saved = 0
    for i, m in enumerate(messages):
        c = m.get("content")
        if i in old and isinstance(c, str) and len(c) >= min_chars and not c.startswith(_ELIDED_PREFIX):
            ptr = re.search(r"Full output saved to \S+", c)
            marker = (f"{_ELIDED_PREFIX} — {len(c)} chars; re-run or read the saved file if needed]"
                      + (f" ({ptr.group(0)})" if ptr else ""))
            saved += len(c) - len(marker)
            m = {**m, "content": marker}
        out.append(m)
    return out, max(0, saved)


def estimate_tokens(messages: list[dict]) -> int:
    """Rough token count (chars/3 — deliberately pessimistic for code/JSON-heavy pentest traffic)."""
    n = 0
    for m in messages:
        n += len(str(m.get("content") or ""))
        for tc in m.get("tool_calls") or []:
            n += len(str((tc.get("function") or {}).get("arguments") or "")) + 20
        n += 8
    return n // 3


# Knowledge-store ids look like "<kind>-<slug>" (knowledge.py); fallback rows carry a 12-hex uuid.
_ID_RE = re.compile(
    r"\b((?:" + "|".join(re.escape(k) for k in sorted({"finding", *DATA_KINDS})) + r")-[a-z0-9][a-z0-9_-]{1,100})\b"
    r"|\b(?:id|finding_id|evidence_id)\W{0,3}([0-9a-f]{12})\b")


def collect_ids(messages: list[dict], limit: int = 60) -> list[str]:
    """Finding/evidence/data row ids mentioned anywhere in the history (newest kept), so a compaction summary
    can't lose the ids a validator needs to reference."""
    seen: dict[str, None] = {}
    for m in messages:
        texts = [str(m.get("content") or "")]
        texts += [str((tc.get("function") or {}).get("arguments") or "") for tc in m.get("tool_calls") or []]
        for t in texts:
            for a, b in _ID_RE.findall(t):
                k = (a or b).rstrip("-_")
                seen.pop(k, None)
                seen[k] = None
    ids = list(seen)
    return ids[-limit:]


def first_task_message(messages: list[dict]) -> dict | None:
    """The original task: the first user message after the system prompt."""
    for m in messages[1:]:
        if m.get("role") == "user":
            return m
    return None


def _render_msg(m: dict, tool_cap: int = 2000) -> str:
    c = str(m.get("content") or "")
    if m.get("role") == "tool":
        c = _to.clip(c, limit=tool_cap, head_ratio=0.4)[0]
    calls = ""
    if m.get("tool_calls"):
        calls = " " + "; ".join(
            f"called {(tc.get('function') or {}).get('name')}({str((tc.get('function') or {}).get('arguments') or '')[:300]})"
            for tc in m["tool_calls"])
    return f"{m.get('role')}: {c}{calls}".strip()


def build_summary_input(messages: list[dict], max_chars: int = 50_000) -> str:
    """What the summarizer sees: the ORIGINAL TASK, the ids mentioned anywhere, then the MOST RECENT work
    that fits the budget (oldest dropped first — the old `convo[:max_chars]` kept the oldest and lost the
    newest work, which is exactly what the agent needs to continue)."""
    task = first_task_message(messages)
    head = ""
    if task is not None:
        head = "ORIGINAL TASK:\n" + _to.clip(str(task.get("content") or ""), limit=8000)[0] + "\n\n"
    ids = collect_ids(messages)
    if ids:
        head += "IDS REFERENCED (keep these verbatim): " + ", ".join(ids) + "\n\n"
    budget = max(1000, max_chars - len(head))
    rest = [m for m in messages[1:] if m is not task and (m.get("content") or m.get("tool_calls"))]
    picked: list[str] = []
    used = 0
    for m in reversed(rest):
        r = _render_msg(m)
        if used + len(r) + 2 > budget:
            if not picked:  # the newest message alone is over budget — keep its tail
                picked.append(r[-budget:])
            break
        picked.append(r)
        used += len(r) + 2
    dropped = len(rest) - len(picked)
    body = "\n\n".join(reversed(picked))
    if dropped > 0:
        body = f"[… {dropped} older messages omitted …]\n\n" + body
    return head + "RECENT WORK (oldest → newest):\n" + body


def _as_int(v: Any, default: int, lo: int | None = None, hi: int | None = None) -> int:
    try:
        n = int(v) if v is not None and str(v).strip() != "" else default
    except (TypeError, ValueError):
        n = default
    if lo is not None:
        n = max(lo, n)
    if hi is not None:
        n = min(hi, n)
    return n


def _as_bool(v: Any, default: bool) -> bool:
    if v is None:
        return default
    if isinstance(v, str):
        return v.strip().lower() in ("1", "true", "yes", "on")
    return bool(v)


def _html_to_text(html: str) -> str:
    """Best-effort HTML → readable text (drop scripts/styles/tags, unescape entities, collapse whitespace).
    Good enough to feed docs/program pages to an agent without a heavy dependency."""
    import html as _html

    html = re.sub(r"(?is)<(script|style|noscript|svg|head)\b.*?</\1>", " ", html)
    html = re.sub(r"(?is)<br\s*/?>", "\n", html)
    html = re.sub(r"(?is)</(p|div|li|tr|h[1-6])>", "\n", html)
    text = re.sub(r"(?s)<[^>]+>", " ", html)
    text = _html.unescape(text)
    text = re.sub(r"[ \t]+", " ", text)
    text = re.sub(r"\n\s*\n\s*\n+", "\n\n", text)
    return text.strip()

# Approximate context-window sizes (tokens) for the usage meter AND the auto-compact threshold (we compact at
# ~80% of this). Getting it WRONG is expensive in BOTH directions: too low self-inflicts constant compaction
# (losing context, re-doing work, role drift) even though the provider would happily accept the prompt; too
# high risks a real "context length exceeded" 400. Best-effort by model-id prefix — MOST SPECIFIC FIRST, since
# the lookup returns on the first startswith() match (so "deepseek-flash" must precede the generic "deepseek").
# DeepSeek figures follow the official api-docs.deepseek.com docs (pricing table, create-chat-completion
# reference and list-models). The current model ids are deepseek-flash
# (= DeepSeek-V4.1-Flash-1017) and deepseek-v4-pro; BOTH serve a 1,048,576-token (1M) window with 393216
# (384K) max output. The legacy ids deepseek-v4-flash / -vision-exp are retired aliases served by Flash, so
# the "deepseek-v4" prefix (1M) covers them. deepseek-chat / deepseek-reasoner are V3-era legacy ids
# (documented 128K = 131072) and no longer appear in the current catalog; the generic "deepseek" fallback
# stays at the conservative legacy 131072 (an under-estimate only compacts a little early — safe), but the
# auto-pull from /models supplies the real per-model window for any configured connection.
_CTX_MAX = {
    "deepseek-flash": 1_048_576, "deepseek-v4": 1_048_576, "deepseek-reasoner": 131072,
    "deepseek-chat": 131072, "deepseek": 131072,
    "gpt-4o-mini": 128000, "gpt-4o": 128000, "gpt-4.1": 1_000_000, "gpt-4": 128000,
    "gpt-5": 256000, "o1": 200000, "o3": 200000, "llama": 131072, "qwen": 131072,
    "gemini": 1_000_000, "mistral": 131072,
}


def _context_max(model: str | None) -> int:
    m = (model or "").lower()
    for k, v in _CTX_MAX.items():
        if m.startswith(k):
            return v
    return 128000
# Prefer a POSIX shell (Git Bash on Windows) so agents' bash-isms (2>/dev/null, &&, grep, `cmd &`) work and
# servers can be backgrounded; fall back to the platform default shell when bash isn't on PATH. The ONE
# resolver (operator_shell.resolve_shell) picks Git Bash first on Windows and NEVER a WSL/System32 launcher
# (which can't cd to a Windows workspace path or run Windows python — the cause of the /mnt/c mangling);
# honours a SONATA_SHELL override. _BASH is the POSIX shell path passed to the executor; when the host has
# only cmd/PowerShell, _BASH is None and the executor runs through the platform default shell.
from . import operator_shell as _operator_shell
_SHELL_EXE, _SHELL_KIND = _operator_shell.resolve_shell()
# The executor runs `[_BASH, '-lc', cmd]` (sandbox.LocalExecutor); for WSL that is the System32 bash.exe
# launcher, not wsl.exe. None on a cmd-only host → the executor uses the platform default shell.
_BASH, _ = _operator_shell.executor_bash()
# A SEPARATE PowerShell tool is offered only when Sonata runs on Windows AND pwsh/powershell is on PATH — on a
# Windows target the native tooling (Get-*, CIM/WMI, .NET) is PowerShell, which Git Bash can't drive. It is
# host-only: the run_powershell tool is withheld whenever the pentest's Docker (Linux) sandbox is on, so
# "isolation" disables it. Prefer cross-platform pwsh over Windows PowerShell when both exist.
_POWERSHELL = (shutil.which("pwsh") or shutil.which("powershell")) if os.name == "nt" else None


def _fn(name: str, desc: str, props: dict, required: list[str]) -> dict:
    return {"type": "function", "function": {
        "name": name, "description": desc,
        "parameters": {"type": "object", "properties": props, "required": required},
    }}


class OpenAIAgent:
    """LiveAgent-compatible surface (session_id/kind/pentest_id/role + start/send/stop)."""

    def __init__(
        self,
        session_id: str,
        publish: Publish,
        *,
        system_prompt: str,
        model: str | None,
        base_url: str | None,
        api_key: str | None,
        cwd: str,
        pentest_id: str | None,
        role: Role | str | None = None,
        kind: str = "agent",
        context_window: int | None = None,  # per-connection override of the model's context size (tokens)
        record_finding: Callable[[dict], dict | None] = lambda _f: None,
        record_data: Callable[[dict], dict | None] = lambda _e: None,
        validate_finding: Callable[[dict], dict | None] = lambda _p: None,
        record_checkpoint: Callable[[dict], dict | None] = lambda _s: None,
        spawn_agent: Callable[[dict], Awaitable[dict | None]] | None = None,
        overseer_controls: dict[str, Any] | None = None,
        on_ask_user: Callable[[dict], Awaitable[None]] | None = None,
        flag_format: str | None = None,
        flag_gate: bool = True,
        reasoning_effort: str | None = None,               # none|low|medium|high|max — sent when set
        thinking: bool | None = None,                      # explicit thinking toggle; None = provider default
        provider_id: str | None = None,                    # the connection this session runs on
        record_resume: Callable[..., None] | None = None,  # persist the message history for resume
        resume_messages: list | None = None,               # a saved message list to continue from
    ):
        self.session_id = session_id
        self.publish = publish
        self.kind = kind
        self.pentest_id = pentest_id
        # Per-connection context-window override (Settings → Connections / pulled from the provider's /models).
        # When a positive int, it REPLACES the built-in _context_max() estimate everywhere (usage meter +
        # auto-compact threshold), so a stale table never forces needless compaction on a large-context model.
        self._ctx_window = context_window if (isinstance(context_window, int) and context_window > 0) else None
        # CTF flag format (regex, or the "token" sentinel) + whether the provenance gate is active. The gate
        # checks record_data(kind='flag') against real execution output; OFF records flags as-is, ungated.
        self.flag_format = (flag_format or "").strip() or None
        self.flag_gate_on = bool(flag_gate)
        self.reasoning_effort = (reasoning_effort or "").strip().lower() or None
        self.thinking = thinking if isinstance(thinking, bool) else None
        self.provider_id = provider_id
        self.role_def = role if isinstance(role, Role) else get_role(role)
        self.role = self.role_def.key
        self.runtime = "openai"
        self.model = (model or "").strip() or None
        self.base_url = (base_url or "").strip() or None
        # DeepSeek needs special handling in the tool loop: in thinking mode WITH tools, the
        # assistant's reasoning_content of EVERY prior turn must be sent back or the API 400s; and `thinking`/
        # effort are DeepSeek-native. Detect it by model id or base_url so we never send DeepSeek-specific
        # message fields to a plain OpenAI-compatible provider.
        self._is_deepseek = (self.model or "").lower().startswith("deepseek") or "deepseek" in (self.base_url or "").lower()
        self.api_key = (api_key or "").strip() or None
        self.cwd = cwd
        self._cb_finding = record_finding
        self._cb_data = record_data
        self._cb_validate = validate_finding
        self._cb_checkpoint = record_checkpoint
        self._cb_spawn = spawn_agent
        self._overseer = overseer_controls
        self._on_ask_user = on_ask_user
        self._record_resume = record_resume

        self.inbox: asyncio.Queue = asyncio.Queue()
        self._tok_in = 0  # cumulative prompt tokens (cost awareness)
        self._tok_out = 0  # cumulative completion tokens
        self._ctx = 0  # tokens in the current context (last request's prompt size)
        self._stop = False
        self._stop_turn = False  # cooperative interrupt of the current turn
        self._paused = False  # DURABLE pause (operator freeze): hold at the turn gate until resume(), survives re-feeds
        self._resume_evt = asyncio.Event()  # set = may run; cleared by pause(), set by resume()
        self._resume_evt.set()
        self._in_turn = False  # True while a turn runs — revert/snapshot are only clean at a turn boundary
        self._task: asyncio.Task | None = None
        self._turn_task: asyncio.Task | None = None  # the in-flight turn — cancelled on interrupt for INSTANT pause
        self._proc: subprocess.Popen | None = None  # the live run_shell child (so interrupt/stop can KILL it)
        self._proc_ex: Any = None  # the sandbox.Executor that spawned self._proc (knows how to kill it)
        self._streamed = False  # set by a tool that already streamed its output to the UI (skip the generic publish)
        self._full_output: str | None = None  # set by a tool whose FULL output exceeds what the model was shown
        self._call_id: str | None = None  # the call id of the tool currently executing (chunk tagging)
        self._last_model: str | None = None  # last `model` event emitted — re-emit only on change
        self._end_reason = "completed"  # Why the session ended; stop()/errors override it
        self._end_detail = ""
        self._turn_end_reason = "completed"  # Why the LAST turn stopped (idle status)
        self._turn_end_detail = ""
        # Full execution output (pre-clip, pre-elision) for the flag provenance gate. Kept beside the messages
        # because the context guard / compaction rewrite tool messages — a flag must still trace afterwards.
        self._prov_log: list[str] = []
        self._ctx_mark: int | None = None  # len(self._messages) when self._ctx was last measured by usage
        self._repeat: tuple[str, str, int] | None = None  # (call signature, result, consecutive count)
        self._spill_n = 0
        self._client: AsyncOpenAI | None = None  # tests inject a stub before start(); _run builds the real one
        # Resume: continue from a saved message history (own-loop = we own the messages). The saved
        # list already includes the system message; else start fresh with just the system message.
        self._messages: list[dict] = ([dict(m) for m in resume_messages]
                                      if resume_messages else [{"role": "system", "content": system_prompt}])
        self._tools, self._handlers = self._build_tools()

    # ---------- lifecycle ----------
    async def start(self, initial: str | None = None) -> None:
        if initial:
            await self.inbox.put(initial)
        self._task = asyncio.create_task(self._run())

    async def send(self, text: str) -> None:
        await self.inbox.put(text)

    async def interrupt(self) -> None:
        # INSTANT pause: set the cooperative flag, hard-kill any in-flight shell, AND cancel the running turn
        # task — cancellation aborts whatever the turn is awaiting RIGHT NOW (a slow web_fetch, a long
        # reasoning stream, the gap between checks), instead of waiting for the next chunk/tool boundary.
        # The _run loop catches the cancellation and heals the message history so the next turn is valid.
        self._stop_turn = True
        self._kill_tree()
        self._cancel_turn()

    def _cancel_turn(self) -> None:
        t = self._turn_task
        if t is not None and not t.done():
            t.cancel()

    async def pause(self) -> None:
        # DURABLE pause: abort the current turn AND latch a flag so the _run loop parks at the turn gate
        # instead of starting the next turn. interrupt() alone only aborts ONE turn — the very next inbox
        # item (a budget wrap-up, a conclude nudge, a board broadcast) would immediately start a fresh turn
        # and the swarm would "un-pause" itself. This holds until resume() (or stop()).
        self._paused = True
        self._resume_evt.clear()
        live_agents.set_paused(self.session_id, True)  # keep the runtime-agnostic freeze set/gate in sync
        self._stop_turn = True
        self._kill_tree()
        self._cancel_turn()

    async def resume(self) -> None:
        # Lift a durable pause: the _run loop leaves the turn gate and processes the next (or held) message.
        self._paused = False
        self._resume_evt.set()
        live_agents.set_paused(self.session_id, False)

    async def set_model(self, model: str | None) -> None:
        self.model = (model or "").strip() or self.model

    async def stop(self) -> None:
        self._stop = True
        # CRITICAL: release the durable pause gate. A paused agent parks in _run at
        # `while self._paused and not self._stop: await self._resume_evt.wait()`; without setting the event
        # here the loop would wait forever after stop() — its finally never runs, no `done` event fires, and
        # the registry/_PAUSED are never cleaned. Clearing + setting makes the gate fall through so the loop
        # sees _stop and exits at once.
        self._paused = False
        self._resume_evt.set()
        live_agents.release_paused(self.session_id)
        self._kill_tree()  # don't let a running shell block the turn for up to the full timeout
        self._cancel_turn()
        await self.inbox.put(None)

    def _kill_tree(self) -> None:
        """Kill the in-flight run_shell child AND its whole process group/tree (so a backgrounded server
        started by the command dies too). Cross-platform: process-group signal on POSIX, taskkill /T on Windows."""
        proc = self._proc
        if proc is None or proc.poll() is not None:
            return
        # The executor that spawned it knows how to kill it (host tree kill, or the sandbox's in-container kill).
        (getattr(self, "_proc_ex", None) or _sandbox.LOCAL).kill(proc)

    # ---------- slash commands (we own the message history, so these are real) ----------
    async def command(self, cmd: str, arg: str | None = None) -> dict:
        # These rewrite/snapshot the message history; doing so mid-turn would split a tool_call/tool_result
        # pair (compact/clear reassign the list out from under the running turn; checkpoint would persist a
        # dangling tool_call that 400s a later fork/revert). Auto-compact is fine — it fires AFTER the turn,
        # when _in_turn is already False.
        if cmd in ("clear", "compact", "checkpoint") and self._in_turn:
            return {"ok": False, "reason": "the agent is mid-turn — pause it first, then retry"}
        if cmd == "clear":
            self._messages = self._messages[:1]  # keep the system message
            self._ctx = 0
            await self.publish({"kind": "assistant_text", "session_id": self.session_id,
                                "text": "\n[history cleared — the agent keeps its role/tools]\n", "delta": True})
            return {"ok": True}
        if cmd == "compact":
            return await self._compact()
        if cmd == "checkpoint":
            meta = await self._save_checkpoint((arg or "manual").strip() or "manual")
            return {"ok": meta is not None, "checkpoint": meta}
        return {"ok": False, "reason": f"unknown command /{cmd}"}

    async def _compact(self, *, in_turn: bool = False) -> dict:
        """Replace the history with [system, original task, summary]. Safe mid-turn ONLY at a model-call
        boundary (every tool_call already has its result) — that is the only place the in-turn guard calls it."""
        if len(self._messages) <= 2 or self._client is None:
            return {"ok": True, "note": "nothing to compact"}
        n = len(self._messages) - 1
        await self._save_checkpoint("pre-compact")  # so the operator can revert the compaction
        try:
            summary = await self.summarize()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "reason": f"compact failed: {exc}"}
        # Keep the ORIGINAL task verbatim (clipped if huge, e.g. a merge seed): a summary paraphrases it, and
        # repeated compactions would otherwise drift away from what the operator actually asked for.
        new = [self._messages[0]]
        task = first_task_message(self._messages)
        if task is not None:
            new.append({"role": "user", "content": _to.clip(str(task.get("content") or ""), limit=12_000)[0]})
        tail = ("\n\n[You were mid-task when the context was compacted — continue from where you left off.]"
                if in_turn else "")
        new.append({"role": "user", "content": f"[Conversation so far, compacted]\n{summary}{tail}"})
        self._messages = new
        self._ctx = 0
        self._ctx_mark = None
        await self.publish({"kind": "assistant_text", "session_id": self.session_id,
                            "text": f"\n[compacted {n} messages → summary]\n", "delta": True})
        return {"ok": True}

    async def summarize(self, max_chars: int = 50000) -> str:
        """LLM-summarize the conversation so far WITHOUT mutating it — shared by /compact and the
        conversation merge. Returns plain text (so seeding it into another agent never splits a
        tool_call/tool_result pair the way a verbatim history copy would). The input favours the MOST RECENT
        work within `max_chars`, always carries the original task, and the ids mentioned are appended to the
        result verbatim (a summarizer that drops `finding-xyz` would strand a validator)."""
        if self._client is None:
            return "(no client)"
        if not any(m.get("content") or m.get("tool_calls") for m in self._messages[1:]):
            return "(empty conversation)"
        convo = build_summary_input(self._messages, max_chars)
        resp = await self._with_retries(lambda: self._client.chat.completions.create(
            model=self.model, stream=False, messages=[
                {"role": "system", "content": "Summarize this agent work-session concisely but completely, "
                 "preserving key facts, decisions, findings, exact file paths/ids, commands run, and open "
                 "tasks. Weight the most recent work most — it is what the agent continues from. Output "
                 "ONLY the summary."},
                {"role": "user", "content": convo}]))
        out = resp.choices[0].message.content or "(empty)"
        ids = [i for i in collect_ids(self._messages) if i not in out]
        if ids:
            out += "\n\nIds referenced in this session: " + ", ".join(ids)
        return out

    async def _with_retries(self, factory: Callable[[], Awaitable[Any]]) -> Any:
        """Await factory() with the transient-error retry policy (non-streaming calls)."""
        delays = backoff_delays()
        for attempt in range(len(delays) + 1):
            try:
                return await factory()
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001
                if not is_retryable(exc) or attempt >= len(delays):
                    raise
                await asyncio.sleep(max(delays[attempt], retry_after_seconds(exc) or 0.0))

    def fork(self, new_id: str, messages: list[dict] | None = None) -> "OpenAIAgent":
        """A real branch: a new agent with this one's full config + a COPY of a history — the live
        conversation, or a checkpoint's `messages` when given (fork-from-checkpoint)."""
        src = messages if messages is not None else self._messages
        a = OpenAIAgent(
            new_id, self.publish,
            system_prompt=src[0].get("content", "") if src else self._messages[0].get("content", ""),
            model=self.model, base_url=self.base_url,
            api_key=self.api_key, cwd=self.cwd, pentest_id=self.pentest_id, role=self.role_def, kind=self.kind,
            context_window=self._ctx_window, thinking=self.thinking, provider_id=self.provider_id,
            record_finding=self._cb_finding, record_data=self._cb_data, validate_finding=self._cb_validate,
            record_checkpoint=self._cb_checkpoint,
            spawn_agent=self._cb_spawn, overseer_controls=self._overseer, on_ask_user=self._on_ask_user,
            flag_format=self.flag_format, flag_gate=self.flag_gate_on,
            # Same as the normal launch path: carry the reasoning effort, and give the branch its OWN resume
            # handle (keyed by the new id — reusing ours would overwrite the parent's saved history).
            reasoning_effort=self.reasoning_effort,
            record_resume=self._fork_resume_recorder(new_id),
        )
        a._messages = [dict(m) for m in src]  # clone history
        a._tok_in, a._tok_out, a._ctx = self._tok_in, self._tok_out, self._ctx
        if messages is None:  # a live-history fork shares our provenance; a checkpoint fork predates some of it
            a._prov_log = list(self._prov_log)
        return a

    def _fork_resume_recorder(self, new_id: str) -> Callable[..., None] | None:
        """A resume recorder for a fork, plus its launch config, so the branch is resumable like any session
        (only when this session itself records resume handles)."""
        if self._record_resume is None:
            return None
        try:
            from . import resume_store  # lazy: keep this leaf adapter free of import-order coupling
            resume_store.save(new_id, pentest_id=self.pentest_id, runtime="openai", model=self.model,
                              role=self.role, kind=self.kind, reasoning_effort=self.reasoning_effort)
            return resume_store.make_recorder(new_id)
        except Exception:  # noqa: BLE001 — a missing resume handle must never block the fork itself
            log.exception("fork resume handle failed (session=%s)", new_id)
            return None

    def _raw_output(self) -> str:
        """This agent's REAL execution output — the content of tool messages from EXECUTION-class tools only
        (run_shell, web_fetch, read_file/grep of target files; see EXEC_TOOLS), plus the full pre-clip output
        log. The flag gate checks a claimed flag against THIS, never the model's prose, a board read, an
        ask_user answer or a record_data echo — so a flag can't be laundered into 'output' and verify itself."""
        live = provenance_text(self._messages, self.cwd)
        return live + ("\n" + "\n".join(self._prov_log) if self._prov_log else "")

    def _record_provenance(self, text: str) -> None:
        if not text:
            return
        self._prov_log.append(text[-_PROV_CAP:])
        total = sum(len(t) for t in self._prov_log)
        while len(self._prov_log) > 1 and total > _PROV_CAP:  # drop the oldest first
            total -= len(self._prov_log.pop(0))

    def _spill_dir(self) -> Path:
        """Where full tool outputs are saved: outputs/work/<session>/tool-output (agent-readable, and excluded
        from provenance because it lives under outputs/ — the gate already got the full text at exec time)."""
        return Path(self.cwd) / "outputs" / "work" / self.session_id / "tool-output"

    def _spill_name(self, tool: str, ext: str = "log") -> str:
        self._spill_n += 1
        return f"{tool}-{self._spill_n:03d}-{int(time.time())}.{ext}"

    # ---------- checkpoints (own-loop only: we hold the history, so we can snapshot/restore/fork it) ----------
    def _preview(self) -> str:
        """A short human label for the checkpoint list — the last substantive text in the conversation."""
        for m in reversed(self._messages):
            t = (m.get("content") or "").strip()
            if t:
                return t[:140]
        return "(no text yet)"

    def snapshot(self, label: str = "manual") -> dict:
        """A persistable picture of this session: full message history + token counters + a preview.
        Clean only at a turn boundary — a mid-turn snapshot could split a tool_call/tool_result pair."""
        return {
            "id": uuid.uuid4().hex[:12],
            "session_id": self.session_id,
            "label": label,
            "role": self.role,
            "model": self.model,
            "kind": self.kind,
            "reasoning_effort": self.reasoning_effort,  # so a cold fork-from-checkpoint keeps it
            "ts": time.time(),
            "msg_count": len(self._messages),
            "tok_in": self._tok_in, "tok_out": self._tok_out, "ctx": self._ctx,
            "context_max": self._ctx_max(),
            "preview": self._preview(),
            "messages": [dict(m) for m in self._messages],
        }

    async def _save_checkpoint(self, label: str) -> dict | None:
        """Snapshot → persist via the file-store callback → announce so the UI drops a pip on the timeline."""
        snap = self.snapshot(label)
        meta = self._cb_checkpoint(snap)  # writes <outputs>/checkpoints/<id>.json, returns the header
        if meta is not None:
            await self.publish({"kind": "checkpoint", "session_id": self.session_id, "checkpoint": meta})
        return meta

    def restore(self, snap: dict) -> None:
        """Replace the live history with a checkpoint's (a revert). The caller guarantees we're idle
        (`not self._in_turn`) — restoring mid-turn would desync the in-flight request."""
        msgs = snap.get("messages") or []
        if msgs:
            self._messages = [dict(m) for m in msgs]
            self._tok_in = int(snap.get("tok_in", self._tok_in) or 0)
            self._tok_out = int(snap.get("tok_out", self._tok_out) or 0)
            self._ctx = int(snap.get("ctx", 0) or 0)

    async def _maybe_auto_compact(self) -> None:
        """At a turn boundary, if context is near full, compact (which checkpoints first) — so a long session
        controllably summarizes itself instead of silently overflowing the model's window. Off via Settings."""
        enabled, at = self._compact_policy()
        if not enabled:
            return
        cap = self._ctx_max()
        if cap > 0 and self._ctx > 0 and (self._ctx / cap) >= at and len(self._messages) > 3:
            await self.publish({"kind": "assistant_text", "session_id": self.session_id,
                                "text": f"\n[auto-compact: context {self._ctx}/{cap} ≥ {int(at * 100)}% — "
                                "checkpointing and summarizing]\n", "delta": True})
            await self.command("compact")  # command('compact') saves a pre-compact checkpoint itself

    @staticmethod
    def _compact_policy() -> tuple[bool, float]:
        """(auto-compact enabled, fill fraction that triggers it) from Settings."""
        from .state import SETTINGS  # lazy: keep this leaf adapter free of import-order coupling
        try:
            at = float(SETTINGS.get("auto_compact_at", 0.8) or 0.8)
        except (TypeError, ValueError):
            at = 0.8
        return bool(SETTINGS.get("auto_compact", True)), at

    def _estimate_ctx(self) -> int:
        """Tokens the NEXT request will carry: the provider's last measured prompt size plus an estimate for
        what was appended since (tool results); a pure char estimate when there's no usage to anchor on
        (some providers never report usage, and elision/compaction invalidate the last measurement)."""
        if self._ctx and self._ctx_mark is not None and self._ctx_mark <= len(self._messages):
            return self._ctx + estimate_tokens(self._messages[self._ctx_mark:])
        return estimate_tokens(self._messages)

    async def _guard_context(self) -> None:
        """IN-TURN guard (before every model call): a single long turn can overflow the window long before the
        between-turns auto-compact sees it. Cheap step first — elide OLD tool-result bodies (the newest few
        stay intact) — and only if that's not enough, a full compaction."""
        enabled, at = self._compact_policy()
        if not enabled:
            return
        cap = self._ctx_max()
        est = self._estimate_ctx()
        if cap <= 0 or est / cap < at:
            return
        await self._shrink_context(reason=f"context ~{est}/{cap} tokens ≥ {int(at * 100)}%", at=at)

    async def _shrink_context(self, *, reason: str, at: float | None = None, force: bool = False) -> None:
        msgs, saved = elide_old_tool_results(self._messages, keep_last=_KEEP_TOOL_RESULTS)
        if saved:
            self._messages = msgs
            self._ctx_mark = None  # the measured prompt size no longer describes this history
            await self.publish({"kind": "assistant_text", "session_id": self.session_id, "delta": True,
                                "text": f"\n[context guard: {reason} — elided {saved} chars of old tool output]\n"})
        cap = self._ctx_max()
        still_full = at is not None and cap > 0 and self._estimate_ctx() / cap >= at
        if (force or still_full) and len(self._messages) > 3:
            await self.publish({"kind": "assistant_text", "session_id": self.session_id, "delta": True,
                                "text": "\n[context guard: still too large — checkpointing and summarizing]\n"})
            await self._compact(in_turn=True)

    async def _run(self) -> None:
        try:
            if not self.api_key or not self.base_url or not self.model:
                raise RuntimeError(
                    "OpenAI-compatible runtime needs a connection with base_url + api_key + model "
                    "(configure it in Settings)."
                )
            if self._client is None:
                # max_retries=0: the turn loop owns retry/backoff (it also covers a stream dropping MID-response,
                # which the SDK's request-level retry can't) — stacking both would multiply the attempts.
                self._client = AsyncOpenAI(base_url=self.base_url, api_key=self.api_key, max_retries=0)
            await self.publish({"kind": "status", "session_id": self.session_id, "state": "idle"})
            while not self._stop:
                text = await self.inbox.get()
                if text is None or self._stop:
                    break
                # DURABLE pause gate: a paused agent HOLDS whatever was just delivered (a re-feed from the
                # budget wrap-up, a conclude nudge, a board broadcast, an operator message) until resume().
                # Without this, pause()/interrupt() only aborts the in-flight turn and the next queued item
                # starts another turn — the swarm the operator just froze keeps working.
                if self._paused and not self._stop:
                    # Going idle because the operator froze the swarm — say so on the status,
                    # so the UI and the autonomy watchdog see 'paused', not a bare idle.
                    pef = live_agents.end_fields(self.session_id, "paused", "")
                    await self.publish({"kind": "status", "session_id": self.session_id, "state": "idle", **pef})
                    while self._paused and not self._stop:
                        await self._resume_evt.wait()
                if self._stop:
                    break
                self._messages.append({"role": "user", "content": text})
                self._turn_end_reason, self._turn_end_detail = "completed", ""  # reset for this turn
                await self.publish({"kind": "status", "session_id": self.session_id, "state": "running"})
                if self.model and self.model != self._last_model:  # emit `model` only when it changes
                    self._last_model = self.model
                    await self.publish({"kind": "model", "session_id": self.session_id, "model": self.model})
                self._stop_turn = False
                self._in_turn = True
                # Run the turn as a cancellable task so interrupt()/stop() can abort it INSTANTLY (mid-tool,
                # mid-stream) rather than only at the next cooperative check.
                self._turn_task = asyncio.ensure_future(self._agent_turn())
                try:
                    await self._turn_task
                except asyncio.CancelledError:
                    self._heal_dangling_tool_calls()  # keep history valid for the operator's next message
                except Exception as exc:  # noqa: BLE001
                    # Per-TURN failure (non-retryable provider error, retries exhausted, a bug in a tool path):
                    # report it but keep the SESSION alive and idle, like the Copilot runtime — the operator can
                    # just message it again instead of losing the whole conversation.
                    log.warning("turn failed (session=%s): %s", self.session_id, exc)
                    self._heal_dangling_tool_calls()
                    self._turn_end_reason, self._turn_end_detail = live_agents.classify_error(exc)
                    await self.publish({"kind": "error", "session_id": self.session_id,
                                        "message": f"turn failed ({type(exc).__name__}): {exc} — session still "
                                                   "alive, send a message to continue."})
                finally:
                    self._in_turn = False
                    self._turn_task = None
                if not self._stop:
                    await self._maybe_auto_compact()  # controlled self-summarize near the context limit
                    if self._record_resume:  # persist the message history so this session can be resumed
                        try:
                            self._record_resume(messages=[dict(m) for m in self._messages])
                        except Exception:
                            log.exception("record_resume failed (session=%s)", self.session_id)
                    # Carry WHY this turn stopped onto the idle status: turn_cap / budget /
                    # rate_limit / overloaded / error, or 'completed' for a normal finish.
                    tef = live_agents.end_fields(self.session_id, self._turn_end_reason, self._turn_end_detail)
                    await self.publish({"kind": "status", "session_id": self.session_id, "state": "idle", **tef})
        except Exception as exc:  # noqa: BLE001
            self._end_reason, self._end_detail = live_agents.classify_error(exc)
            await self.publish({"kind": "error", "session_id": self.session_id,
                                "message": f"{type(exc).__name__}: {exc}"})
        finally:
            # AUTO-CHECKPOINT ON END (own-loop only): snapshot the final history so the operator can explicitly
            # fork completed work with its context. Heal first so we never persist a dangling tool_call, and skip an
            # empty/system-only history. Best-effort — a checkpoint failure must not block the shutdown.
            try:
                self._heal_dangling_tool_calls()
                if len(self._messages) > 1:
                    await self._save_checkpoint("auto: session end")
            except Exception:  # noqa: BLE001
                pass
            reason = "stopped" if self._stop else self._end_reason
            ef = live_agents.end_fields(self.session_id, reason, self._end_detail)
            await self.publish({"kind": "done", "session_id": self.session_id, "summary": "session ended", **ef})
            await self.publish({"kind": "status", "session_id": self.session_id, "state": "done", **ef})
            live_agents._REGISTRY.pop(self.session_id, None)
            live_agents.cleanup_session(self.session_id)  # Clear the freeze set/gate at session end

    # ---------- the agent loop (own-loop: stream, assemble tool calls, execute, repeat) ----------
    async def _model_step(self) -> tuple[str, dict[int, dict], str]:
        """One model call (stream fully consumed) with the retry policy: transient errors back off and retry
        (honouring Retry-After); a context-length error compacts once and retries; anything else raises to
        _run's per-turn handler (session stays alive). Returns (content, tool_calls, reasoning_content)."""
        delays = backoff_delays()
        attempt = 0
        shrunk = False
        while True:
            try:
                return await self._stream_once()
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001
                if self._stop or self._stop_turn:
                    return "", {}, ""
                if is_context_length_error(exc) and not shrunk:
                    shrunk = True
                    await self.publish({"kind": "note", "session_id": self.session_id,
                                        "message": "provider says the context is too long — compacting and retrying"})
                    await self._shrink_context(reason="provider context-length error", force=True)
                    continue
                too_large = request_exceeds_rate_window(exc)
                if too_large is not None:
                    lim, req = too_large
                    sizes = f" ({req:,} tokens; the limit is {lim:,} per minute)" if lim else ""
                    if not shrunk:
                        shrunk = True
                        await self.publish({"kind": "note", "session_id": self.session_id, "message": (
                            f"this request is larger than the provider's per-minute token limit{sizes} — "
                            "compacting and retrying")})
                        await self._shrink_context(reason="request larger than the per-minute limit", force=True)
                        continue
                    raise RequestTooLargeForPlanError(
                        f"a single request is larger than {self.model}'s per-minute token limit on this provider "
                        f"plan{sizes}, even after compacting, so it can never be sent. Use a model or plan with a "
                        "higher per-minute limit.") from exc
                if not is_retryable(exc) or attempt >= len(delays):
                    raise
                delay = max(delays[attempt], retry_after_seconds(exc) or 0.0)
                attempt += 1
                status = getattr(exc, "status_code", None)
                what = "rate limited by the provider" if status == 429 else \
                    f"provider error ({type(exc).__name__})"
                await self.publish({"kind": "note", "session_id": self.session_id, "message": (
                    f"{what}: {provider_message(exc)} — waiting {delay:.0f}s, retry {attempt}/{len(delays)}")})
                await asyncio.sleep(delay)

    async def _stream_once(self) -> tuple[str, dict[int, dict], str]:
        sid = self.session_id
        stream = await self._client.chat.completions.create(
            model=self.model, messages=self._messages, tools=_budget.tools_for(self), stream=True,
            stream_options={"include_usage": True},
            **self._reasoning_kwargs(),
        )
        content = ""
        reasoning_acc = ""  # DeepSeek: the assistant's reasoning_content for THIS turn (must be echoed back next turn)
        refusal_acc = ""    # OpenAI structured refusal text (delta.refusal)
        finish = ""
        tcs: dict[int, dict] = {}
        async for chunk in stream:
            if self._stop or self._stop_turn:
                # Operator hit pause/stop mid-generation. Abort the in-flight HTTP request (a bare
                # break keeps draining the body) and bail — without this check the model could stream
                # for 10-60s (e.g. DeepSeek reasoning) before pause took effect.
                try:
                    await stream.close()
                except Exception:  # noqa: BLE001
                    pass
                break
            if getattr(chunk, "usage", None):
                await self._emit_usage(chunk.usage)
            if not chunk.choices:
                continue
            finish = str(getattr(chunk.choices[0], "finish_reason", None) or finish or "")
            delta = chunk.choices[0].delta
            if delta is None:
                continue
            ref = getattr(delta, "refusal", None)
            if isinstance(ref, str) and ref:
                refusal_acc += ref
            reasoning = getattr(delta, "reasoning_content", None)
            if reasoning:
                reasoning_acc += reasoning
                await self.publish({"kind": "thinking", "session_id": sid, "text": reasoning})
            if delta.content:
                content += delta.content
                await self.publish({"kind": "assistant_text", "session_id": sid,
                                    "text": delta.content, "delta": True})
            for tc in (delta.tool_calls or []):
                slot = tcs.setdefault(tc.index, {"id": "", "name": "", "args": ""})
                if tc.id:
                    slot["id"] = tc.id
                if tc.function and tc.function.name:
                    slot["name"] = tc.function.name
                if tc.function and tc.function.arguments:
                    slot["args"] += tc.function.arguments
        if not (self._stop or self._stop_turn) and (finish == "content_filter" or (refusal_acc and not content
                                                                                    and not tcs)):
            # The provider's SAFETY system stopped / refused the response: terminal for this agent (refusal.py).
            raise ModelRefusalError(f"content_filter: the provider's safety system refused the response"
                                    + (f" - {refusal_acc.strip()[:200]}" if refusal_acc.strip() else ""))
        return content, tcs, reasoning_acc

    def _reasoning_kwargs(self) -> dict:
        """The thinking / reasoning-effort request parameters, sent only when the operator set them.

        DeepSeek (api-docs.deepseek.com, create-chat-completion + thinking_mode): `thinking` is
        {"type": "enabled"|"disabled"} (not an OpenAI SDK argument, so it travels in extra_body) and
        `reasoning_effort` is none|low|high|max (medium maps to high server-side). PRECEDENCE: when `thinking`
        is given it decides the mode and overrides reasoning_effort; effort then only sets the depth. So:
        thinking=False sends thinking disabled and NO effort; thinking=True sends thinking enabled plus the
        effort unless the effort is "none" (which would contradict it and is dropped); thinking=None sends the
        effort alone (where "none" turns thinking off) or nothing (provider default: thinking on, effort high).

        Other OpenAI-compatible providers have no `thinking` parameter — only the generic `reasoning_effort`
        is sent ("max" is DeepSeek-only and is sent as "high"); an explicit thinking toggle is not sent."""
        eff, th = self.reasoning_effort, self.thinking
        kw: dict = {}
        if self._is_deepseek:
            if th is not None:
                kw["extra_body"] = {"thinking": {"type": "enabled" if th else "disabled"}}
            if eff and th is not False and not (th is True and eff == "none"):
                kw["reasoning_effort"] = eff
            return kw
        if eff:
            kw["reasoning_effort"] = "high" if eff == "max" else eff
        return kw

    def _ctx_max(self) -> int:
        """The model's context window (tokens) for the usage meter and the auto-compact threshold. A positive
        per-connection override (Settings → Connections, optionally pulled from the provider's /models) wins;
        otherwise the built-in best-effort estimate by model-id prefix."""
        return self._ctx_window or _context_max(self.model)

    def _max_steps(self) -> int:
        """The per-turn tool-round bound. Honour the pentest's `max_turns` override (the same knob the UI shows
        and the Claude runtime reads via role_max_turns) so own-loop and Claude agents obey ONE operator
        setting. When it's UNSET there is no low hidden cap — we fall back to the high _STEP_CEILING backstop,
        so DeepSeek/own-loop agents run until the task is done (or a budget/phase/stop brake fires), matching
        the Claude runtime instead of silently stopping at 50."""
        try:
            from .state import PENTESTS  # lazy: avoid import-order coupling in this leaf adapter
            p = PENTESTS.get(self.pentest_id or "") or {}
            if getattr(self.role_def, "key", None) == "helper":  # Helper's own step cap
                from . import budget as _b
                return _b.helper_step_cap(p)
            override = p.get("max_turns")
            if isinstance(override, int) and override > 0:
                return override
        except Exception:  # noqa: BLE001 — a lookup failure must never break the turn
            pass
        return _STEP_CEILING

    async def _agent_turn(self) -> None:
        sid = self.session_id
        self._repeat = None
        max_steps = self._max_steps()
        for step in range(max_steps):
            if self._stop or self._stop_turn:
                return
            if step == max_steps - _WRAPUP_STEPS:
                # Approaching the cap: tell the model to bank its results, so hitting the limit loses nothing.
                self._messages.append({"role": "user", "content": _WRAPUP_MSG})
            if not await _budget.own_loop_gate(self):  # budgets (app/budget.py): wrap-up → final step → stop
                self._turn_end_reason, self._turn_end_detail = "budget", "token/time budget reached"
                return
            await self._guard_context()
            content, tcs, reasoning = await self._model_step()
            if self._stop or self._stop_turn:
                # Interrupted mid-stream: keep any finished assistant text, but DROP a half-assembled
                # tool_calls array — appending a tool_call with no matching tool result makes the NEXT
                # request 400. The operator's follow-up message then resumes cleanly from here.
                if content:
                    self._messages.append(self._assistant_msg(content, reasoning))
                return
            if not tcs:
                self._messages.append(self._assistant_msg(content, reasoning))
                if content:
                    await self.publish({"kind": "assistant_text", "session_id": sid, "text": "\n", "delta": True})
                return
            ordered = [tcs[i] for i in sorted(tcs)]
            self._messages.append(self._assistant_msg(content or None, reasoning, tool_calls=[
                {"id": s["id"], "type": "function", "function": {"name": s["name"], "arguments": s["args"]}}
                for s in ordered]))
            for s in ordered:
                args, arg_err = parse_tool_args(s["args"])
                tc_ev = {"kind": "tool_call", "session_id": sid, "call_id": s["id"], "name": s["name"],
                         "input": args if args is not None else {"_invalid_json": s["args"][:2000]}}
                # Tag a shell tool_call with the shell it will run in (frontend contract).
                if s["name"] in ("run_shell", "run_powershell"):
                    want = (args or {}).get("shell") if isinstance(args, dict) else None
                    tc_ev["shell"] = (want or ("powershell" if s["name"] == "run_powershell"
                                               else _operator_shell.default_shell()))
                await self.publish(tc_ev)
                self._streamed = False  # run_shell sets this when it has already streamed its output live
                self._full_output = None
                self._call_id = s["id"]  # so a streaming tool (run_shell) tags every chunk with its call id
                if arg_err is not None:
                    result = arg_err  # never execute a call whose arguments we couldn't parse
                else:
                    result = await self._exec_tool(s["name"], args)
                    if counts_as_provenance(s["name"], args, self.cwd):
                        self._record_provenance(self._full_output or result)
                    result = self._note_repeat(s["name"], args, result)
                if not self._streamed:
                    structured = None
                    if result.lstrip().startswith(("{", "[")):
                        try:
                            structured = json.loads(result)
                        except Exception:
                            pass
                    ev = {"kind": "tool_result", "session_id": sid, "call_id": s["id"],
                          "output": result[:_UI_OUTPUT_CAP], "is_error": is_error_result(result)}
                    # Truncation marker: when the UI copy is cut, say so explicitly — the ORIGINAL
                    # length and a ref the UI can fetch the full text by (GET /api/tool-output/{ref}). The full
                    # text is parked in a bounded in-memory store so a big grep/read_file/web_fetch result is
                    # retrievable instead of silently losing its tail.
                    if len(result) > _UI_OUTPUT_CAP:
                        ref = f"{sid}:{s['id']}"
                        _to.store_full_output(ref, self._full_output or result)
                        ev["truncated"] = True
                        ev["full_len"] = len(result)
                        ev["full_ref"] = ref
                    # Attach the JSON view ONLY for genuine JSON. Sending structured_output: null for a text
                    # result (http_request / web_fetch / read_file …) made the UI render an empty JSON tree and
                    # hide the readable text, since `null !== undefined`. Omit the keys entirely for text.
                    if structured is not None:
                        ev["structured_output"] = structured
                        ev["content_type"] = "application/json"
                    await self.publish(ev)
                self._messages.append({"role": "tool", "tool_call_id": s["id"], "content": result})
                # honour a pause/stop the operator triggered DURING the tool (e.g. killing a hung shell)
                if self._stop or self._stop_turn:
                    return
        # Step cap reached with the model still calling tools. History is valid (every call has its result),
        # so say so and go idle — the operator's next message continues the same conversation.
        self._turn_end_reason = "turn_cap"
        self._turn_end_detail = f"{max_steps} tool rounds in one turn"
        await self.publish({"kind": "note", "session_id": sid, "message": (
            f"step limit reached ({max_steps} tool rounds in one turn) — the agent paused; send a message "
            "to let it continue.")})

    def _assistant_msg(self, content: str | None, reasoning: str | None,
                       tool_calls: list | None = None) -> dict:
        """Build the assistant message to append. For DeepSeek in thinking mode WITH tools, the docs require
        the assistant's `reasoning_content` of every prior turn to be sent back in subsequent requests or the
        API returns 400; appending it on the message keeps it in the history we replay. We attach it ONLY for
        DeepSeek (other OpenAI-compatible providers neither need nor expect it) and only when there are tool
        calls (reasoning_content is not carried forward in plain chat — it would just be ignored)."""
        msg: dict = {"role": "assistant", "content": content}
        if tool_calls:
            msg["tool_calls"] = tool_calls
        if reasoning and self._is_deepseek and tool_calls:
            msg["reasoning_content"] = reasoning
        return msg

    def _note_repeat(self, name: str, args: dict, result: str) -> str:
        """Loop breaker: the same tool + args returning the same result 3× in a row gets a nudge appended."""
        try:
            sig = name + "\x00" + json.dumps(args, sort_keys=True, default=str)
        except (TypeError, ValueError):
            sig = name + "\x00" + repr(args)
        prev = self._repeat
        n = prev[2] + 1 if prev and prev[0] == sig and prev[1] == result else 1
        self._repeat = (sig, result, n)
        return result + _REPEAT_NUDGE if n >= 3 else result

    def _heal_dangling_tool_calls(self) -> None:
        """After an interrupt cancels a turn mid tool-loop, the last assistant message may carry tool_calls
        whose tool results were never appended — the NEXT chat request would 400 ('tool_call without
        response'). Append a synthetic '[interrupted]' result for any unfilled tool_call so the operator's
        follow-up message resumes cleanly. (A cancel mid-STREAM appends no assistant message, so there's
        nothing dangling — the loop just bails.)"""
        msgs = self._messages
        for i in range(len(msgs) - 1, -1, -1):
            m = msgs[i]
            if m.get("role") != "assistant":
                continue
            tcs = m.get("tool_calls")
            if not tcs:
                return  # the last assistant turn made no tool calls — nothing to heal
            have = {msgs[j].get("tool_call_id") for j in range(i + 1, len(msgs))
                    if msgs[j].get("role") == "tool"}
            for tc in tcs:
                if tc.get("id") not in have:
                    msgs.append({"role": "tool", "tool_call_id": tc["id"],
                                 "content": "[interrupted by operator]"})
            return

    async def _emit_usage(self, usage: Any) -> None:
        self._ctx = int(getattr(usage, "prompt_tokens", 0) or 0)  # current context fill (this request)
        self._ctx_mark = len(self._messages)  # usage arrives before the reply is appended → this request's size
        self._tok_in += self._ctx
        self._tok_out += int(getattr(usage, "completion_tokens", 0) or 0)
        ev = {
            "kind": "usage", "session_id": self.session_id,
            "context_tokens": self._ctx, "context_max": self._ctx_max(),
            "in_tokens": self._tok_in, "out_tokens": self._tok_out,
        }
        # Cached prompt tokens (OpenAI-compatible: prompt_tokens_details.cached_tokens, a SUBSET of prompt_tokens)
        # — only when the provider reports it; otherwise the event carries no breakdown (budget falls back).
        details = getattr(usage, "prompt_tokens_details", None)
        cached = details.get("cached_tokens") if isinstance(details, dict) else getattr(details, "cached_tokens", None)
        if cached is not None or getattr(self, "_tok_cr", None) is not None:
            try:
                self._tok_cr = int(getattr(self, "_tok_cr", 0) or 0) + int(cached or 0)
            except (TypeError, ValueError):
                self._tok_cr = int(getattr(self, "_tok_cr", 0) or 0)
            ev["cache_read_tokens"] = self._tok_cr
        # Reasoning tokens: DeepSeek/o-series report usage.completion_tokens_details.reasoning_tokens
        # (a SUBSET of completion_tokens). Surface the cumulative count when the provider reports it.
        cdet = getattr(usage, "completion_tokens_details", None)
        rtok = cdet.get("reasoning_tokens") if isinstance(cdet, dict) else getattr(cdet, "reasoning_tokens", None)
        if rtok:
            try:
                self._tok_reasoning = int(getattr(self, "_tok_reasoning", 0) or 0) + int(rtok)
                ev["reasoning_tokens"] = self._tok_reasoning
            except (TypeError, ValueError):
                pass
        await self.publish(ev)

    # ---------- tool execution ----------
    async def _exec_tool(self, name: str, args: dict) -> str:
        handler = self._handlers.get(name)
        if handler is None:
            return f"ERROR: unknown tool '{name}'"
        denied = _budget.deny_tool(self, name)  # exhausted budget: only recording tools in the final step
        if denied:
            return denied
        # Docker sandbox ON: file tools confined to the mounted workspace, network tools refused without a
        # container network, no browser (sandbox.own_loop_guard). A no-op when the sandbox is off.
        refused = _sandbox.own_loop_guard(self.pentest_id, self.cwd, name, args)
        if refused:
            return refused
        try:
            return await handler(args)
        except Exception as exc:  # noqa: BLE001
            log.exception("tool %s failed (session=%s)", name, self.session_id)
            return f"ERROR: {type(exc).__name__}: {exc}"

    async def _approval(self, tool: str, inp: dict, reason: str) -> dict:
        """Gate a tool on the operator. DECIDE the autonomy policy FIRST — if it auto-approves, resolve
        silently and emit a lightweight `auto_approved` note, with NO permission_request / waiting_user flip.
        Only a request that must reach a human surfaces as a permission_request (with the contract fields)."""
        request_id, fut = broker.create(self.session_id)
        shell = inp.get("shell") if isinstance(inp, dict) else None
        auto = live_agents.auto_decide_permission(self.session_id, self.pentest_id, tool, inp, reason)
        if auto is not None:
            broker.resolve(request_id, {"allow": True, "message": None})
            await live_agents.emit_auto_approved(self.publish, self.session_id, self.pentest_id, tool,
                                                 auto.get("rule"), reason)
            return await fut  # resolves immediately — no status flip, no permission_request
        fields = live_agents.permission_request_fields(request_id, tool, inp, reason, shell)
        live_agents.register_pending(request_id, {**fields, "session_id": self.session_id,
                                                  "pentest_id": self.pentest_id})
        await self.publish({"kind": "permission_request", "session_id": self.session_id, **fields})
        await self.publish({"kind": "status", "session_id": self.session_id, "state": "waiting_user"})
        try:
            decision = await fut
        finally:
            live_agents.resolve_pending(request_id)
            await self.publish({"kind": "permission_resolved", "session_id": self.session_id,
                                "request_id": request_id})
        await self.publish({"kind": "status", "session_id": self.session_id, "state": "running"})
        return decision

    def _resolve(self, path: str) -> Path:
        p = Path(path)
        return p if p.is_absolute() else (Path(self.cwd) / path)

    # ---------- tool set: pipeline tools (role-gated) + work tools ----------
    def _build_tools(self) -> tuple[list[dict], dict[str, Callable[[dict], Awaitable[str]]]]:
        sid, pid, role_key = self.session_id, self.pentest_id, self.role_def.key
        rd = self.role_def
        tools: list[dict] = []
        H: dict[str, Callable[[dict], Awaitable[str]]] = {}

        # ----- pipeline tools (same callbacks + events as the other runtimes) -----
        async def ask_user(a: dict) -> str:
            request_id, fut = broker.create(sid)  # tagged: stopping this session resolves it
            await self.publish({"kind": "ask_user", "session_id": sid, "request_id": request_id,
                                "question": str(a.get("question", ""))})
            if self._on_ask_user:
                try:
                    await self._on_ask_user({"request_id": request_id, "question": a.get("question", ""), "session_id": sid})
                except Exception:
                    pass
            await self.publish({"kind": "status", "session_id": sid, "state": "waiting_user"})
            decision = await fut
            await self.publish({"kind": "status", "session_id": sid, "state": "running"})
            return decision.get("answer") or "(no answer provided)"
        tools.append(_fn("ask_user", "Ask the human operator for a decision/clarification/help when unsure, "
                         "blocked, or a judgement call is needed.", {"question": {"type": "string"}}, ["question"]))
        H["ask_user"] = ask_user

        if TOOL_REPORT_FINDING in rd.tools:
            async def report_finding(a: dict) -> str:
                sev = str(a.get("severity", "info")).strip().lower()
                _reject = _fg.reject_finding(str(a.get("title", "")), str(a.get("detail", "")), sev,
                                             impact=str(a.get("impact", "")), reproduction=str(a.get("reproduction", "")))
                if _reject:
                    return _reject
                finding = {
                    "session_id": sid, "pentest_id": pid, "source_role": role_key,
                    "title": (str(a.get("title", "")).strip() or "untitled finding"),
                    "severity": sev if sev in _SEVERITIES else "info",
                    "location": str(a.get("location", "")).strip(), "detail": str(a.get("detail", "")).strip(),
                    "impact": str(a.get("impact", "")).strip(), "reproduction": str(a.get("reproduction", "")).strip(),
                    "poc_path": str(a.get("poc_path", "")).strip(), "mitigation": str(a.get("mitigation", "")).strip(),
                    "cvss": str(a.get("cvss", "")).strip(), "cwe": str(a.get("cwe", "")).strip(),
                    **_fg.extra_finding_fields(a),
                }
                row = self._cb_finding(finding) or {**finding, "id": uuid.uuid4().hex[:12]}
                row.setdefault("pentest_id", pid)
                await self.publish({"kind": "finding", "session_id": sid, "finding": row})
                # the id goes back to the model: validators / validate_finding need it to reference this row
                return (f"Recorded finding '{row['title']}' ({row['severity']}) — id {row.get('id')}."
                        + _fg.duplicate_note(row))
            tools.append(_fn("report_finding", "Record a CONFIRMED security finding (Vulnerabilities view). "
                             "reproduction as 'Setup:' then 'Run:'; poc_path = workspace-relative PoC file.", {
                "title": {"type": "string"}, "severity": {"type": "string", "enum": _SEVERITIES},
                "detail": {"type": "string"}, "location": {"type": "string"}, "impact": {"type": "string"},
                "reproduction": {"type": "string"}, "poc_path": {"type": "string"},
                "mitigation": {"type": "string"}, "cvss": {"type": "string"}, "cwe": {"type": "string"},
                **_fg.FINDING_EXTRA_SCHEMA},
                ["title", "severity", "detail"]))
            H["report_finding"] = report_finding

        if TOOL_RECORD_DATA in rd.tools:
            async def record_data(a: dict) -> str:
                kind = str(a.get("kind", "note")).strip().lower()
                if kind not in DATA_KINDS:
                    kind = "note"
                title = (str(a.get("title", "")).strip() or "untitled")
                body = str(a.get("body", "")).strip()
                tags = [t.strip() for t in str(a.get("tags", "")).split(",") if t.strip()]
                # CTF PROVENANCE GATE (optional): a claimed flag is only trusted if it traces to this agent's
                # REAL execution output. Only an obvious PLACEHOLDER (flag{...}, <flag>) is rejected; a
                # wrong/unknown format or an untraced flag is RECORDED as a CANDIDATE and surfaced to the
                # operator (so a real flag is never silently dropped just because flag_format was off).
                if kind == "flag" and self.flag_gate_on:
                    fmt = current_flag_format(self.pentest_id, self.flag_format)  # live: mid-run edits apply
                    flag = extract_flag(body, fmt)  # robust to 'Flag: …' / blank first line / prose
                    verdict, reason = verify_flag(flag, self._raw_output(), flag_format=fmt)
                    await self.publish({"kind": "flag_gate", "session_id": sid, "pentest_id": pid,
                                        "verdict": verdict, "flag": flag, "reason": reason})
                    if verdict == PLACEHOLDER:
                        return f"FLAG REJECTED (placeholder): {reason} NOT recorded — capture the real flag."
                    tag = VERIFIED if verdict == VERIFIED else CANDIDATE
                    tags = [t for t in tags if t not in (VERIFIED, CANDIDATE, PLACEHOLDER, BAD_FORMAT)] + [tag]
                    if tag == CANDIDATE:
                        body += ("\n\n> [provenance gate: CANDIDATE — not auto-verified from real execution "
                                 "output; surfaced to the operator to confirm]")
                entry = {
                    "session_id": sid, "pentest_id": pid, "source_role": role_key, "kind": kind,
                    "title": title, "body": body, "location": str(a.get("location", "")).strip(), "tags": tags,
                }
                row = self._cb_data(entry) or entry
                row.setdefault("pentest_id", pid)
                await self.publish({"kind": "data", "session_id": sid, "entry": row})
                # AUTO-ALERT teammates on a high-value signal (cooperation is PUSH, not just poll): a flag, or
                # a FACT / DEAD-END / PRIMITIVE / STUCK / OPERATOR DIRECTIVE note. Queued on each sibling's
                # inbox (processed at its next turn — never interrupts in-flight work).
                if role_key in board.GATED_ROLES and (
                        kind == "flag" or (kind == "note" and board.is_alert_title(title))):
                    try:
                        await live_agents.broadcast_board(pid, sid, board.alert_text(role_key, title),
                                                          channel=board.channel_for(sid))
                    except Exception:
                        log.exception("board broadcast failed (pentest=%s)", pid)
                rid = f" — id {row['id']}" if row.get("id") else ""  # validate_finding(evidence_id=…) needs it
                if kind == "flag":
                    if not self.flag_gate_on:
                        return f"Recorded flag '{title}'{rid} (provenance gate OFF — recorded as-is, unverified)."
                    return (f"Recorded flag '{title}'{rid} tagged '{tags[-1]}'. "
                            + ("VERIFIED — traced to real output." if tags[-1] == VERIFIED
                               else "CANDIDATE — surfaced to the operator; re-run so the flag prints in real "
                                    "output to auto-verify."))
                return f"Recorded {kind} '{title}'{rid} into the knowledge store."
            tools.append(_fn("record_data", "Record a STRUCTURED row into the shared knowledge store (NOT for "
                             "vulnerabilities — use report_finding).", {
                "kind": {"type": "string", "enum": DATA_KINDS}, "title": {"type": "string"},
                "body": {"type": "string"}, "location": {"type": "string"}, "tags": {"type": "string"}},
                ["kind", "title", "body"]))
            H["record_data"] = record_data

        if TOOL_VALIDATE_FINDING in rd.tools:
            async def validate_finding(a: dict) -> str:
                patch = {"id": str(a.get("finding_id", "")).strip(),
                         "status": str(a.get("status", "open")).strip().lower(),
                         "reproduction": str(a.get("reproduction", "")).strip() or None,
                         "poc_path": str(a.get("poc_path", "")).strip() or None,
                         "evidence_id": str(a.get("evidence_id", "")).strip() or None,
                         **_fg.extra_validation_fields(a)}
                row = self._cb_validate(patch)
                if row is None:
                    return f"ERROR: no finding with id '{patch['id']}' to update."
                row.setdefault("pentest_id", pid)
                await self.publish({"kind": "finding", "session_id": sid, "finding": row})
                return _gate_msg(patch["status"], row)
            tools.append(_fn("validate_finding", "Confirm/refute an EXISTING finding by id (updates it). "
                             "reproduction as 'Setup:'/'Run:'; poc_path = the PoC file you ran. To reach "
                             "'validated' you MUST set evidence_id to a record_data(kind='evidence') row "
                             "holding the CAPTURED target output — no evidence → recorded as 'needs-info'.", {
                "finding_id": {"type": "string"},
                "status": {"type": "string", "enum": ["validated", "refuted", "needs-info", "open"]},
                "reproduction": {"type": "string"}, "poc_path": {"type": "string"},
                "evidence_id": {"type": "string"}, **_fg.VALIDATION_EXTRA_SCHEMA}, ["finding_id", "status"]))
            H["validate_finding"] = validate_finding

        if rd.spawns and self._cb_spawn is not None:
            async def spawn_agent(a: dict) -> str:
                res = await self._cb_spawn({"role": str(a.get("role", "")), "context": str(a.get("context", "")),
                                            "name": str(a.get("name", "")), "refs": str(a.get("refs", ""))})
                if not res or res.get("error"):
                    return f"ERROR: {(res or {}).get('error', 'spawn failed')}"
                if res.get("queued"):
                    return f"Handed off to the existing {res['role']} (it will fold it in). Do not spawn another."
                return f"Spawned {res['role']} agent '{res['name']}' (id {res['id']})."
            tools.append(_fn("spawn_agent", "Spawn the next-stage agent (or fan out scoped sub-agents) to advance "
                             "the pipeline. If you get a 'limit reached' result, STOP.", {
                "role": {"type": "string", "enum": rd.spawns}, "context": {"type": "string"},
                "name": {"type": "string"}, "refs": {"type": "string"}}, ["role", "context"]))
            H["spawn_agent"] = spawn_agent

        if self._overseer is not None:
            async def set_auto_proceed(a: dict) -> str:
                self._overseer["set_auto_proceed"](bool(a.get("on")))
                return f"auto-proceed set to {bool(a.get('on'))}."

            async def pause_spawning(a: dict) -> str:
                self._overseer["pause_spawning"](bool(a.get("on")))
                return f"spawn pause set to {bool(a.get('on'))}."

            async def launch_agent(a: dict) -> str:
                res = await self._overseer["launch_agent"](str(a.get("role", "")), a.get("context"))
                if not res or res.get("error"):
                    return f"ERROR: {(res or {}).get('error', 'launch failed')}"
                return f"Launched {res['role']} agent '{res['name']}'."

            async def get_state(_a: dict) -> str:
                return json.dumps(self._overseer["get_state"]())

            async def answer_agent(a: dict) -> str:
                ok = self._overseer["answer_agent"](str(a.get("request_id", "")), str(a.get("answer", "")))
                return "Answered the agent." if ok else "No such pending request."
            tools += [
                _fn("set_auto_proceed", "Toggle the phase gate (on=auto-advance).", {"on": {"type": "boolean"}}, ["on"]),
                _fn("pause_spawning", "Pause/resume automatic spawning.", {"on": {"type": "boolean"}}, ["on"]),
                _fn("launch_agent", "Launch a pentest agent.", {"role": {"type": "string"}, "context": {"type": "string"}}, ["role"]),
                _fn("get_state", "Get this pentest's state.", {}, []),
                _fn("answer_agent", "Answer an agent's forwarded question.", {"request_id": {"type": "string"}, "answer": {"type": "string"}}, ["request_id", "answer"]),
            ]
            H.update(set_auto_proceed=set_auto_proceed, pause_spawning=pause_spawning,
                     launch_agent=launch_agent, get_state=get_state, answer_agent=answer_agent)

            if self._overseer.get("_orchestrator_mode"):
                async def decide_proposal(a: dict) -> str:
                    res = await self._overseer["decide_proposal"](
                        str(a.get("proposal_id", "")), str(a.get("decision", "")),
                        reason=str(a.get("reason", "")), role=a.get("role"), brief=a.get("brief"),
                        target=a.get("target"), model=a.get("model"), handover_to=a.get("handover_to"))
                    return json.dumps(res)

                async def update_engagement_state(a: dict) -> str:
                    self._overseer["update_state_note"](str(a.get("text", "")))
                    return "engagement state note updated."

                async def list_live_agents(_a: dict) -> str:
                    return json.dumps(self._overseer["list_live_agents"]())

                async def read_coverage(_a: dict) -> str:
                    return json.dumps(self._overseer["read_coverage"]())

                async def stop_subtree(a: dict) -> str:
                    return json.dumps(await self._overseer["stop_subtree"](str(a.get("session_id", ""))))

                async def review_finding(a: dict) -> str:
                    return json.dumps(self._overseer["review_finding"](
                        str(a.get("finding_id", "")), str(a.get("action", "")),
                        reason=str(a.get("reason", "")), duplicate_of=str(a.get("duplicate_of", ""))))

                async def skip_stage(a: dict) -> str:
                    return json.dumps(self._overseer["skip_stage"](str(a.get("stage", "")),
                                                                   str(a.get("reason", ""))))

                async def hold_stage(a: dict) -> str:
                    return json.dumps(self._overseer["hold_stage"](str(a.get("stage", "")),
                                                                   a.get("until_agent"), str(a.get("reason", ""))))

                async def release_stage(a: dict) -> str:
                    return json.dumps(self._overseer["release_stage"](str(a.get("stage", ""))))
                tools += [
                    _fn("decide_proposal", "Decide a pending spawn PROPOSAL: approve as-is, modify (role/brief/"
                        "target/model), reject (reason required — e.g. duplicate/already-covered), handover (give "
                        "the brief to a live agent via handover_to), or auto_proceed.",
                        {"proposal_id": {"type": "string"}, "decision": {"type": "string",
                         "enum": ["approve", "modify", "reject", "handover", "auto_proceed"]},
                         "reason": {"type": "string"}, "role": {"type": "string"}, "brief": {"type": "string"},
                         "target": {"type": "string"}, "model": {"type": "string"},
                         "handover_to": {"type": "string"}}, ["proposal_id", "decision"]),
                    _fn("update_engagement_state", "Overwrite the single engagement STATE NOTE (targets, coverage "
                        "per surface, open leads, credentials found + where tried, decisions pending). It is "
                        "re-injected at the top of every turn — keep it current and concise.",
                        {"text": {"type": "string"}}, ["text"]),
                    _fn("list_live_agents", "List live agents with role/name/brief/parent for this pentest.", {}, []),
                    _fn("read_coverage", "Read coverage per surface/target + file-index gaps for this pentest.", {}, []),
                    _fn("stop_subtree", "Stop a dead-end branch/agent subtree (cascade) by session id.",
                        {"session_id": {"type": "string"}}, ["session_id"]),
                    _fn("review_finding", "Record review: action = duplicate (set duplicate_of) | dismiss (reason) "
                        "| retest | follow-up.", {"finding_id": {"type": "string"}, "action": {"type": "string"},
                        "reason": {"type": "string"}, "duplicate_of": {"type": "string"}},
                        ["finding_id", "action"]),
                    _fn("skip_stage", "Mark a pipeline STAGE (role) satisfied-by-decision: no agent is spawned for "
                        "it (a later proposal is auto-rejected), downstream stages still run.",
                        {"stage": {"type": "string"}, "reason": {"type": "string"}}, ["stage"]),
                    _fn("hold_stage", "HOLD a stage (role): its proposals wait (no timeout proceeds) until "
                        "release_stage, or until the agent in until_agent finishes.",
                        {"stage": {"type": "string"}, "until_agent": {"type": "string"},
                         "reason": {"type": "string"}}, ["stage"]),
                    _fn("release_stage", "Release a stage you held; its waiting proposals proceed again.",
                        {"stage": {"type": "string"}}, ["stage"]),
                ]
                H.update(decide_proposal=decide_proposal, update_engagement_state=update_engagement_state,
                         list_live_agents=list_live_agents, read_coverage=read_coverage,
                         stop_subtree=stop_subtree, review_finding=review_finding,
                         skip_stage=skip_stage, hold_stage=hold_stage, release_stage=release_stage)

        # ----- work tools (we implement them; respect role no_tools + the escalation gate) -----
        no = set(rd.no_tools)

        async def read_file(a: dict) -> str:
            # Numbered, paged reads (offset/limit) so a file of any size is fully readable; off the event loop
            # because a multi-MB file would otherwise stall every other agent's stream.
            return await asyncio.to_thread(
                _wt.read_file, self.cwd, str(a.get("path", "")),
                _as_int(a.get("offset"), 1, lo=1), _as_int(a.get("limit"), 400, lo=1, hi=_wt.READ_MAX_LIMIT))

        async def glob_files(a: dict) -> str:
            res = await asyncio.to_thread(_wt.glob, self.cwd, str(a.get("pattern", "")),
                                          _as_int(a.get("max_results"), 200, lo=1, hi=2000))
            return _to.clip(res, limit=_TOOL_TEXT_CAP)[0]

        async def list_dir(a: dict) -> str:
            raw = str(a.get("path", "."))
            p = self._resolve(raw)
            if not p.exists():
                return (f"ERROR: path not found: {raw}. Don't invent absolute paths — start from '.' (the "
                        "workspace root) and drill down: list_dir('.'), then list_dir('./src'), etc.")
            if not p.is_dir():
                return f"ERROR: not a directory: {raw} (it's a file — use read_file)."
            out = []
            for e in sorted(p.iterdir())[:200]:
                out.append(e.name + ("/" if e.is_dir() else ""))
            return "\n".join(out) or "(empty)"

        async def grep(a: dict) -> str:
            # ignore_case defaults to TRUE here (unlike workspace_tools.grep) — the old tool was always
            # case-insensitive and existing prompts/agents rely on that.
            res = await asyncio.to_thread(
                _wt.grep, self.cwd, str(a.get("pattern", "")), str(a.get("path", ".") or "."),
                (str(a.get("glob")).strip() or None) if a.get("glob") else None,
                _as_int(a.get("context"), 0, lo=0, hi=10), _GREP_MAX, _as_bool(a.get("ignore_case"), True))
            return _to.clip(res, limit=_TOOL_TEXT_CAP)[0]

        async def web_fetch(a: dict) -> str:
            url = str(a.get("url", "")).strip()
            if not url:
                return "ERROR: empty url"
            if not url.startswith(("http://", "https://")):
                url = "https://" + url
            hard = hard_deny_reason("web_fetch", {"url": url}, pentest_id=self.pentest_id)
            if hard:
                return f"REFUSED: {hard}"
            reason = _escalation_reason("web_fetch", {"url": url}, pentest_id=self.pentest_id)  # scope only
            if reason and (self.session_id not in _AUTO_APPROVE or host_protected_reason(reason)):
                decision = await self._approval("web_fetch", {"url": url}, reason)
                if not decision.get("allow"):
                    return f"DENIED by operator: {decision.get('message') or 'denied'}"
            r, err = await fetch_checked(url, _pentest_doc(None, self.pentest_id), approved_first=bool(reason))
            if err:
                return err
            body = r.text
            if "html" in r.headers.get("content-type", "").lower():
                body = _html_to_text(body)
            self._full_output = body  # provenance gets the whole page, not just the _WEB_CAP the model sees
            return f"GET {url} -> {r.status_code} ({len(body)} chars)\n{body[:_WEB_CAP]}"

        async def _do_shell(cmd: str, timeout: int, *, shell_kind: str) -> str:
            label = "run_powershell" if shell_kind == "powershell" else "run_shell"
            ex0 = _sandbox.executor_for(self.pentest_id)
            # With the Docker sandbox on, ONLY the in-container shell is offered (fail-closed); ignore the host
            # shell choice and run the container's bash.
            if ex0.is_sandbox:
                shell_kind = "bash"
            else:
                # Re-validate at EXECUTION time (not only at schema build): a shell disabled mid-session, or a
                # resumed/forked history that still carries a stale `shell`, is refused here. PowerShell stays
                # allowed via the legacy run_powershell toggle even if `agent_shells` doesn't list it.
                allowed = set(_operator_shell.enabled_shells())
                from .state import SETTINGS as _S
                if _POWERSHELL and _S.get("powershell_tool", True) and _operator_shell.is_available("powershell"):
                    allowed.add("powershell")
                if shell_kind not in allowed:
                    return (f"ERROR: shell '{shell_kind}' is not enabled or not installed on this host "
                            f"(enabled: {', '.join(sorted(allowed)) or 'none'}).")
            # The shared gate: command_policy (routed to the classifier for the shell it will ACTUALLY run in —
            # bash/wsl/git-bash → POSIX, cmd → classify_cmd, powershell → classify_powershell) + legacy
            # patterns + engagement-scope check (claude_adapter).
            hard = hard_deny_reason("Bash", {"command": cmd}, pentest_id=self.pentest_id, cwd=self.cwd,
                                    sandboxed=bool(ex0.is_sandbox))
            if hard:  # never asked, never auto-approved
                return f"REFUSED: {hard}"
            # Full-control sandbox: run_shell executes as root INSIDE the disposable container (ex0 IS the
            # executor that runs it, below) → in-container-only clauses relax (app.full_control); scope,
            # self-guard and host-credential clauses do not.
            in_box = bool(getattr(ex0, "full_control", False))
            _sandbox.set_full_control_session(self.session_id, in_box)
            reason = _escalation_reason("Bash", {"command": cmd}, pentest_id=self.pentest_id, cwd=self.cwd,
                                        shell=_operator_shell.classify_shell_arg(shell_kind), in_container=in_box,
                                        sandboxed=bool(ex0.is_sandbox))
            if reason and (self.session_id not in _AUTO_APPROVE or host_protected_reason(reason)):
                decision = await self._approval(label, {"command": cmd, "shell": shell_kind}, reason)
                if not decision.get("allow"):
                    return f"DENIED by operator: {decision.get('message') or 'denied'}"
            # Run with output going to a TEMP FILE (not a pipe) and wait on the CHILD, not on pipe-EOF.
            # This is what fixes the classic hang: a backgrounded server (`nohup … &`) keeps the parent's
            # stdout pipe open, so the old capture_output `communicate()` blocked for the full timeout even
            # after the foreground command returned. Waiting on the child (bash) + reading a file has no
            # such dependency. A side tailer streams the file to the UI live (the "live terminal").
            sid = self.session_id
            out_path = Path(tempfile.gettempdir()) / f"agentsh-{uuid.uuid4().hex}.log"
            # WHERE it runs: the host (LocalExecutor — the default, unchanged) or this pentest's opt-in Docker
            # sandbox (fails closed: a SandboxError means the command was NOT run anywhere).
            ex = ex0  # the executor the gate judged (a settings change mid-call must not switch it)

            params = _operator_shell.spawn_params(shell_kind)

            def _spawn() -> Any:
                f = open(out_path, "wb")
                try:
                    if ex.is_sandbox:
                        return ex.spawn(cmd, cwd=self.cwd, stdout=f, bash=_BASH)
                    if params["powershell"]:
                        return ex.spawn(cmd, cwd=self.cwd, stdout=f, bash=None, powershell=params["powershell"])
                    # POSIX families start IN the workspace in the form that shell expects (WSL /mnt/c, Git
                    # Bash /c): a `cd '<converted cwd>' &&` prefix makes relative paths resolve and prevents the
                    # mangled `C:Usersname…` dirs (a backslash path eaten by a POSIX shell). cmd uses Popen's own cwd (native C:\ path).
                    run_cmd = _operator_shell.wrap_command(cmd, self.cwd, shell_kind) if params["posix"] else cmd
                    return ex.spawn(run_cmd, cwd=self.cwd, stdout=f, bash=params["bash"])
                finally:
                    f.close()  # parent's handle; the child keeps its own dup

            try:
                proc = await asyncio.to_thread(_spawn)
                if not ex.is_sandbox:
                    # Stop must be TOTAL: remember this child (Windows job / POSIX process group) so a server
                    # it backgrounds (nohup … &, Start-Process, start /b) can still be killed after it exits.
                    _proc_tracker.track(self.session_id, proc, self.pentest_id)
            except _sandbox.SandboxError as exc:
                try:
                    out_path.unlink()
                except OSError:
                    pass
                return f"ERROR: {exc}"
            self._proc = proc
            self._proc_ex = ex
            self._streamed = True  # we publish tool_result chunks ourselves; skip the generic publish
            buf: list[str] = []
            interrupted = timed_out = oversized = False
            loop = asyncio.get_running_loop()
            deadline = loop.time() + timeout
            try:
                rf = None
                try:
                    rf = open(out_path, "r", encoding="utf-8", errors="replace")
                except OSError:
                    rf = None  # Windows may briefly deny a read share; we still drain after exit
                while True:
                    if rf is not None:
                        chunk = rf.read()
                        if chunk:
                            buf.append(chunk)
                            await self.publish({"kind": "tool_result", "session_id": sid,
                                                "call_id": self._call_id,
                                                "output": chunk, "is_error": False})
                    # Check the operator interrupt BEFORE the natural-exit break: stop()/pause() kills the
                    # child directly, so without this the poll()-break would win and the result would read as a
                    # plain exit code instead of "(interrupted by operator)".
                    if self._stop or self._stop_turn:
                        interrupted = True
                        self._kill_tree()
                        break
                    if proc.poll() is not None:
                        break
                    if loop.time() > deadline:
                        timed_out = True
                        self._kill_tree()
                        break
                    try:
                        if out_path.stat().st_size > _SHELL_LOG_CAP:
                            oversized = True  # a runaway producer — kill it before it fills the disk
                            self._kill_tree()
                            break
                    except OSError:
                        pass
                    await asyncio.sleep(0.2)
                if rf is not None:
                    rf.close()
                # drain anything written between the last read and exit/kill (read the file fresh, capped)
                try:
                    with open(out_path, "r", encoding="utf-8", errors="replace") as fh:
                        full = fh.read(_SHELL_LOG_CAP)
                except OSError:
                    full = "".join(buf)
                tail = full[sum(len(c) for c in buf):]
                if tail:
                    await self.publish({"kind": "tool_result", "session_id": sid, "call_id": self._call_id,
                                        "output": tail, "is_error": False})
            finally:
                self._proc = None
                try:
                    out_path.unlink()
                except OSError:
                    pass
            rc = proc.returncode
            # Non-zero exit is an error: the UI flags it red AND the exit code rides on the event.
            await self.publish({"kind": "tool_result", "session_id": sid, "call_id": self._call_id,
                                "output": f"(exit {rc})", "is_error": rc not in (0, None), "exit_code": rc})
            # Model view: ANSI stripped, head AND tail kept around an explicit elision marker (errors/flags sit
            # at the END — the old full[:8000] dropped them), full text spilled to a file the agent can page.
            self._full_output = _to.strip_ansi(full)  # provenance sees everything, not just the clipped view
            model_out = await asyncio.to_thread(
                _to.render_for_model, full, limit=_SHELL_MODEL_CAP, spill_dir=self._spill_dir(),
                name=self._spill_name("shell"), root=self.cwd, head_ratio=0.4)
            if ex.is_sandbox:  # container paths (/workspace/…) → host paths the file tools can open
                model_out = ex.to_host(model_out)
                if getattr(proc, "kill_note", None):
                    model_out = f"{proc.kill_note}\n{model_out}"
            if interrupted:
                return f"(interrupted by operator)\n{model_out}"
            if timed_out:
                return (f"ERROR: command timed out after {timeout}s and was killed. If you were starting "
                        "a server, background it: `nohup <server cmd> >server.log 2>&1 & sleep 2` then curl it, "
                        f"then `kill %1`. For a legitimately slow command pass a larger timeout (max "
                        f"{_SHELL_TIMEOUT_MAX}).\n{model_out}")
            if oversized:
                return (f"ERROR: command produced over {_SHELL_LOG_CAP // 1_000_000} MB of output and was killed. "
                        f"Redirect output to a file and grep it, or filter it (| head, | grep).\n{model_out}")
            return f"(exit {rc})\n{model_out}"

        async def run_shell(a: dict) -> str:
            cmd = str(a.get("command", "")).strip()
            if not cmd:
                return "ERROR: empty command"
            timeout = _as_int(a.get("timeout"), _SHELL_TIMEOUT, lo=1, hi=_SHELL_TIMEOUT_MAX)
            # Pick the shell: the agent's optional `shell` (validated against the enabled list) or the default.
            want = str(a.get("shell", "") or "").strip().lower() or None
            if _sandbox.executor_for(self.pentest_id).is_sandbox:
                shell_kind = "bash"  # only the container shell is offered under the sandbox
            else:
                enabled = _operator_shell.enabled_shells()
                if want and want not in enabled:
                    return (f"ERROR: shell '{want}' is not enabled or not installed "
                            f"(enabled: {', '.join(enabled) or 'none'}).")
                shell_kind = want or (enabled[0] if enabled else _operator_shell.resolve_shell()[1])
            return await _do_shell(cmd, timeout, shell_kind=shell_kind)

        async def run_powershell(a: dict) -> str:
            # Alias of run_shell(shell="powershell"), kept so existing transcripts/tests keep working. Re-check
            # the preconditions AT EXECUTION TIME: the operator may have disabled PowerShell
            # mid-session, and a resumed/forked history can still carry the tool.
            from .state import SETTINGS as _S
            if not _POWERSHELL or not _S.get("powershell_tool", True):
                return "ERROR: the run_powershell tool is disabled (Settings → powershell_tool is off, or no PowerShell on this host)."
            if _sandbox.executor_for(self.pentest_id).is_sandbox:
                return "ERROR: run_powershell is unavailable while this pentest runs in the Docker (Linux) sandbox."
            cmd = str(a.get("command", "")).strip()
            if not cmd:
                return "ERROR: empty command"
            timeout = _as_int(a.get("timeout"), _SHELL_TIMEOUT, lo=1, hi=_SHELL_TIMEOUT_MAX)
            return await _do_shell(cmd, timeout, shell_kind="powershell")

        def _in_outputs(p: Path) -> bool:
            try:
                outputs_root = (Path(self.cwd) / "outputs").resolve()
                rp = p.resolve()
                return rp == outputs_root or outputs_root in rp.parents
            except Exception:
                return True  # never block on a path-resolve error

        def _readonly_refusal(p: Path) -> str:
            return (f"REFUSED: {p} is an existing file OUTSIDE outputs/ — the challenge/source files are "
                    "READ-ONLY, do not modify them. Write your scratch/PoC under outputs/work/ (or a "
                    "finished PoC under outputs/validation/) instead.")

        async def write_file(a: dict) -> str:
            p = self._resolve(str(a.get("path", "")))
            # Defense-in-depth (own-loop runtime ONLY — the Claude runtime's Write/Edit is governed by the
            # scaffold's filesystem-discipline prompt, not this): never let the agent OVERWRITE an existing
            # file outside outputs/. Clobbering the read-only challenge/source is the real harm; creating a
            # NEW scratch file is fine. All deliberate writes belong under outputs/work or outputs/validation.
            if not _in_outputs(p) and p.exists():
                return _readonly_refusal(p)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(str(a.get("content", "")), encoding="utf-8")
            return f"wrote {p}"

        async def edit_file(a: dict) -> str:
            # Same policy as write_file: an edit always modifies an EXISTING file, so outside outputs/ it is
            # exactly the clobber write_file refuses.
            p = self._resolve(str(a.get("path", "")))
            if not _in_outputs(p) and p.exists():
                return _readonly_refusal(p)
            return await asyncio.to_thread(
                _wt.edit_file, self.cwd, str(a.get("path", "")), a.get("old_string"), a.get("new_string"),
                _as_bool(a.get("replace_all"), False))

        _path_desc = "Workspace-relative path (e.g. ./src/app.py). Paths outside the workspace are refused."
        tools.append(_fn("read_file", "Read a text file from the workspace as numbered lines (`  123<TAB>text`). "
                         "Reads up to `limit` lines from line `offset`; the header says 'lines A–B of N' and "
                         "'(more: offset=…)' tells you where to continue. Use offset/limit to page through "
                         "large files and saved tool output (outputs/work/…/tool-output/…).", {
                             "path": {"type": "string", "description": _path_desc},
                             "offset": {"type": "integer", "description": "1-based first line to read (default 1)."},
                             "limit": {"type": "integer", "description": "Max lines to return (default 400, max 2000)."}},
                         ["path"]))
        H["read_file"] = read_file
        tools.append(_fn("list_dir", "List a directory's entries.", {"path": {"type": "string"}}, []))
        H["list_dir"] = list_dir
        tools.append(_fn("grep", "Regex search (Python syntax) over workspace files; returns `path:line: text` "
                         "matches. `path` may be a directory (walked; .git/node_modules/outputs/… skipped, "
                         "binaries skipped) or a single FILE. Says how many matches were not shown when capped.", {
                             "pattern": {"type": "string", "description": "Python regular expression."},
                             "path": {"type": "string", "description": "File or directory to search (default '.'). "
                                      "Pass an outputs/… path explicitly to search inside outputs/."},
                             "glob": {"type": "string", "description": "Only search files matching this glob, "
                                      "e.g. '*.php' or 'src/**/*.{js,ts}'."},
                             "context": {"type": "integer", "description": "Lines of context around each match (0-10, default 0)."},
                             "ignore_case": {"type": "boolean", "description": "Case-insensitive match (default true)."}},
                         ["pattern"]))
        H["grep"] = grep
        tools.append(_fn("glob", "Find workspace FILES by glob pattern and return their relative paths. A pattern "
                         "without '/' matches file names at any depth ('*.conf'); with '/' it matches the whole "
                         "relative path ('src/**/*.py'). Supports *, ?, [..], ** and {a,b}.", {
                             "pattern": {"type": "string", "description": "Glob pattern, relative to the workspace root."},
                             "max_results": {"type": "integer", "description": "Max paths to return (default 200)."}},
                         ["pattern"]))
        H["glob"] = glob_files
        if "WebFetch" not in no:  # the coordinator is denied web (it coordinates; solvers do the testing)
            tools.append(_fn("web_fetch", "Fetch a URL over HTTP(S) and return its text (HTML is reduced to "
                             "readable text). Read-only GET — scope-checked like http_request. For public "
                             "research (advisories, docs, write-ups) prefer fetch_page.", {"url": {"type": "string"}}, ["url"]))
            H["web_fetch"] = web_fetch
        if agent_http.granted(rd):  # roles that already have web_fetch or run_shell
            async def http_request(a: dict) -> str:
                return await agent_http.run(a, session_id=sid, pentest_id=pid, cwd=self.cwd,
                                            approve=lambda reason, inp: self._approval("http_request", inp, reason))
            tools.append(_fn("http_request", agent_http.DESCRIPTION, agent_http.PARAMS, agent_http.REQUIRED))
            H["http_request"] = http_request
        if agent_target.granted(rd):  # validating roles: is the operator-configured target up? (target_manager)
            async def target_status(a: dict) -> str:
                return await agent_target.run(a, pentest_id=pid)
            tools.append(_fn("target_status", agent_target.DESCRIPTION, agent_target.PARAMS, agent_target.REQUIRED))
            H["target_status"] = target_status
        from . import agent_verdicts as _av  # skeptic_verdict / retest_verdict (shared with every runtime)

        async def _verdict_out(out: str, row: dict | None) -> str:
            if row is not None:
                row.setdefault("pentest_id", pid)
                await self.publish({"kind": "finding", "session_id": sid, "finding": row})
            return out
        if _av.skeptic_granted(rd):
            async def skeptic_verdict(a: dict) -> str:
                return await _verdict_out(*_av.run_skeptic(a, pentest_id=pid, session_id=sid))
            tools.append(_fn("skeptic_verdict", _av.SKEPTIC_DESCRIPTION, _av.SKEPTIC_PARAMS, _av.SKEPTIC_REQUIRED))
            H["skeptic_verdict"] = skeptic_verdict
        if _av.retest_granted(rd):
            async def retest_verdict(a: dict) -> str:
                return await _verdict_out(*_av.run_retest(a, pentest_id=pid, session_id=sid,
                                                          exec_output=self._raw_output()))
            tools.append(_fn("retest_verdict", _av.RETEST_DESCRIPTION, _av.RETEST_PARAMS, _av.RETEST_REQUIRED))
            H["retest_verdict"] = retest_verdict
        from . import agent_loot as _al  # record_loot / read_loot — the engagement-wide loot channel (loot.py)
        if _al.record_granted(rd):
            async def record_loot(a: dict) -> str:
                out, row = _al.run_record(a, pentest_id=pid, session_id=sid, source_role=role_key)
                if row is not None:
                    from . import loot as _loot_mod
                    try:
                        await live_agents.broadcast_board(pid, sid, _loot_mod.alert_text(
                            row["kind"], row["title"], row.get("where_found", ""), role_key,
                            board.channel_for(sid)), channel=None)  # engagement-wide: every surface
                    except Exception:
                        log.exception("loot broadcast failed (pentest=%s)", pid)
                return out
            tools.append(_fn("record_loot", _al.RECORD_DESCRIPTION, _al.RECORD_PARAMS, _al.RECORD_REQUIRED))
            H["record_loot"] = record_loot
        if _al.read_granted(rd):
            async def read_loot(a: dict) -> str:
                return _al.run_read(a, pentest_id=pid, session_id=sid)
            tools.append(_fn("read_loot", _al.READ_DESCRIPTION, _al.READ_PARAMS, _al.READ_REQUIRED))
            H["read_loot"] = read_loot
        if _al.use_granted(rd):  # use_loot: record that a loot entry was used (and how) — returns its value
            async def use_loot(a: dict) -> str:
                return _al.run_use(a, pentest_id=pid, session_id=sid)
            tools.append(_fn("use_loot", _al.USE_DESCRIPTION, _al.USE_PARAMS, _al.USE_REQUIRED))
            H["use_loot"] = use_loot
        _agent_extra.register_openai(self, tools, H)  # browser (http_request roles) + propose_lesson (reporter)
        from . import agent_subagent as _agent_subagent  # spawn_subagent helper (every acting role + overseer)
        _agent_subagent.register_openai(self, tools, H)
        from . import agent_setup as _agent_setup  # guided-setup tools (role 'setup' only; no shell/web)
        _agent_setup.register_openai(self, tools, H)
        from . import agent_research as _agent_research  # cve_lookup / web_search / fetch_page (public internet)
        _agent_research.register_openai(self, tools, H)
        if "Bash" not in no:  # static-only roles (researcher) don't get a shell
            _enabled_shells = _operator_shell.enabled_shells()
            _shell_props: dict = {
                "command": {"type": "string", "description": "The shell command line to run."},
                "timeout": {"type": "integer", "description": f"Seconds before the command is killed "
                            f"(default {_SHELL_TIMEOUT}, max {_SHELL_TIMEOUT_MAX})."}}
            # Offer a `shell` picker ONLY when more than one shell is enabled; its enum is exactly the
            # enabled+available shells (first = default). With one shell the parameter is omitted entirely.
            if len(_enabled_shells) > 1:
                _shell_props["shell"] = {"type": "string", "enum": _enabled_shells,
                                         "description": f"Which shell to run in (default {_enabled_shells[0]}). "
                                         "Paths/cwd are converted to that shell's form automatically."}
            _default_shell = _enabled_shells[0] if _enabled_shells else _SHELL_KIND
            tools.append(_fn("run_shell", f"Run a command in the workspace (default shell: {_default_shell}; "
                             "cwd = the pentest workspace). To start a server/long-running "
                             "process, background it (`nohup cmd >log 2>&1 & sleep 2`) then test it, then kill it — "
                             "a foreground server will block until timeout. Sudo/destructive commands are gated for "
                             "operator approval. Long output is shown head+tail with the full text saved to a file "
                             "you can read_file/grep.", _shell_props, ["command"]))
            H["run_shell"] = run_shell
            # SEPARATE PowerShell tool — only on a Windows host, with pwsh/powershell installed, the operator
            # setting left on, and NOT while this pentest runs in the Docker (Linux) sandbox (isolation off → on).
            from .state import SETTINGS as _SETTINGS
            if (_POWERSHELL and _SETTINGS.get("powershell_tool", True)
                    and not _sandbox.executor_for(pid).is_sandbox):
                tools.append(_fn("run_powershell", "Run a Windows PowerShell command in the workspace and return "
                                 "its output (cwd = the pentest workspace). Use this for native Windows work that "
                                 "bash can't do — cmdlets (Get-ChildItem, Select-String), .NET types, CIM/WMI, the "
                                 "registry, service/process control. Runs via `powershell -Command` on the HOST "
                                 "(unavailable when the Docker sandbox is on). Same approval gate as run_shell; "
                                 "long output is head+tail with the full text saved to a file you can read_file/grep.", {
                                     "command": {"type": "string", "description": "The PowerShell command to run."},
                                     "timeout": {"type": "integer", "description": f"Seconds before the command is "
                                                 f"killed (default {_SHELL_TIMEOUT}, max {_SHELL_TIMEOUT_MAX})."}},
                                 ["command"]))
                H["run_powershell"] = run_powershell
        # edit_file rides on the SAME grant as write_file (the role's Write/Edit allowance) — roles.py has no
        # separate entry for it, so availability is derived here rather than granting anything new.
        if "Write" not in no and "Edit" not in no:
            tools.append(_fn("write_file", "Write a file in the workspace (e.g. a PoC script under "
                             "outputs/validation/).", {"path": {"type": "string"}, "content": {"type": "string"}},
                             ["path", "content"]))
            H["write_file"] = write_file
            tools.append(_fn("edit_file", "Replace an exact string in an EXISTING workspace file (under outputs/ — "
                             "source/challenge files are read-only). Fails if old_string is missing or matches more "
                             "than once (unless replace_all). Returns a unified diff.", {
                                 "path": {"type": "string", "description": _path_desc},
                                 "old_string": {"type": "string", "description": "Exact text to replace (copy it from "
                                                "read_file WITHOUT the line-number prefix; whitespace must match)."},
                                 "new_string": {"type": "string", "description": "Replacement text."},
                                 "replace_all": {"type": "boolean", "description": "Replace every occurrence (default false)."}},
                             ["path", "old_string", "new_string"]))
            H["edit_file"] = edit_file

        _board_base = str(Path(self.cwd) / "outputs")

        async def read_board(_a: dict) -> str:
            # channel scopes what this agent sees (its attack surface in pentest; None = whole board in CTF).
            return board.format_board(_board_base, board.channel_for(sid))

        async def write_board(a: dict) -> str:
            """Post a solving INSIGHT to the shared board (a note with a canonical prefix) + auto-alert teammates."""
            text = str(a.get("text", "")).strip()
            if not text:
                return "ERROR: empty text — say what you found / ruled out / got stuck on."
            ch = board.channel_for(sid)  # file the note under (and alert) only this agent's channel/surface
            title = board.note_title(str(a.get("kind", "fact")), text)
            entry = {"session_id": sid, "pentest_id": pid, "source_role": role_key, "kind": "note",
                     "title": title, "body": text, "location": "", "tags": board.channel_tags(ch)}
            row = self._cb_data(entry) or entry
            row.setdefault("pentest_id", pid)
            await self.publish({"kind": "data", "session_id": sid, "entry": row})
            n = 0
            try:
                n = await live_agents.broadcast_board(pid, sid, board.alert_text(role_key, title), channel=ch)
            except Exception:
                log.exception("board broadcast failed (pentest=%s)", pid)
            return f"Posted '{title}'." + (f" Alerted {n} teammate(s)." if n else "")

        if role_key in board.GATED_ROLES:  # board tools for the cooperating roles: solver (CTF) + researcher/validator (pentest, per-surface channel)
            tools.append(_fn("read_board", "Read the team BLACKBOARD — the swarm's shared solving insights "
                             "(operator directives, dead-ends, verified facts/primitives, what teammates are "
                             "on, captured flags). Call before starting a direction, on switching, when stuck.",
                             {}, []))
            H["read_board"] = read_board
            tools.append(_fn("write_board", "Post a SOLVING INSIGHT to the team blackboard so teammates see it "
                             "immediately (auto-alerts them). Post a 'fact' you VERIFIED, a 'dead-end' you ruled "
                             "out (so nobody retries it), a 'primitive' capability you gained, an 'intent' (what "
                             "you're about to work on so others don't overlap), or that you're 'stuck'. Keep it "
                             "to the insight, not a re-description of the challenge.",
                             {"kind": {"type": "string", "enum": board.BOARD_KINDS}, "text": {"type": "string"}},
                             ["kind", "text"]))
            H["write_board"] = write_board

        return tools, H
