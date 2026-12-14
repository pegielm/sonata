"""Role confinement — the ONE pure decision of which native capabilities a role may use, shared by every
runtime adapter so "roles decide capability, structurally" holds on all of them (not just Claude/own-loop).

`Role.no_tools` is written in Claude tool names (Bash / Write / Edit / NotebookEdit / WebFetch / WebSearch).
Each runtime maps the result onto the strongest mechanism its SDK really offers:
  * Claude  -> `disallowed_tools=role.no_tools` (unchanged)
  * own loop -> its own work-tool filter (unchanged, maintained elsewhere)
  * Copilot -> deny `shell` / `write` / `url` permission-request kinds in `on_permission_request`
  * Codex   -> `Sandbox.read_only` for a role that may not shell or write
  * Cursor  -> no verified read-only flag for `cursor-agent -p`, so a confined role is REFUSED (fail closed)

Kept dependency-free (no SDK imports) so it is unit-testable against every role in roles.py.
"""

from __future__ import annotations

from typing import Any

# Claude built-in tool names, grouped by the capability they grant.
SHELL_TOOLS = frozenset({"Bash", "BashOutput", "KillBash", "KillShell"})
WRITE_TOOLS = frozenset({"Write", "Edit", "MultiEdit", "NotebookEdit"})
WEB_TOOLS = frozenset({"WebFetch", "WebSearch"})


def role_confinement(role: Any) -> dict[str, bool]:
    """{"shell", "write", "web"} -> True when the role MAY use that capability. A capability is denied as
    soon as ANY tool of its class is in `role.no_tools` (fail closed: denying `Write` but not `Edit` still
    means "no file writes")."""
    denied = set(getattr(role, "no_tools", None) or [])
    return {
        "shell": not (denied & SHELL_TOOLS),
        "write": not (denied & WRITE_TOOLS),
        "web": not (denied & WEB_TOOLS),
    }


def is_confined(conf: dict[str, bool]) -> bool:
    """True when the role must NOT get an unconfined shell/write environment (shell or write is denied)."""
    return not (conf.get("shell", True) and conf.get("write", True))


def copilot_permission_denial(kind: str, conf: dict[str, bool]) -> str | None:
    """For a Copilot permission request of `kind` (the SDK's PermissionRequest*.kind ClassVar: 'shell',
    'write', 'url', 'read', 'mcp', ...), return a denial message if the role may not do it, else None."""
    k = (kind or "").strip().lower()
    if k == "shell" and not conf.get("shell", True):
        return "this role is static-only: shell commands are structurally denied"
    if k == "write" and not conf.get("write", True):
        return "this role is read-only: file writes are structurally denied (record via the pipeline tools)"
    if k == "url" and not conf.get("web", True):
        return "this role may not fetch URLs"
    return None


# ---- execution-output provenance (flag gate) — shared by the Claude and Copilot adapters ----
# Only REAL execution output counts as provenance for a captured flag: shell output and web fetches. Never
# the agent's own text, notes, board reads, ask_user answers, or our own pipeline tools.
_EXEC_NAME_HINTS = ("bash", "shell", "powershell", "pwsh", "terminal", "exec", "command", "web_fetch",
                    "webfetch", "fetch")
_PIPELINE_TOOLS = frozenset({"ask_user", "record_data", "report_finding", "validate_finding", "spawn_agent",
                             "read_board", "write_board", "set_auto_proceed", "pause_spawning", "launch_agent",
                             "get_state", "answer_agent"})


def is_execution_tool(name: str | None) -> bool:
    """Does a tool of this name produce real EXECUTION output (shell / web fetch)? MCP tools (`mcp__*`) and
    this platform's own pipeline tools never do."""
    n = (name or "").strip()
    if not n or n.startswith("mcp__") or n in _PIPELINE_TOOLS:
        return False
    if n in SHELL_TOOLS or n == "WebFetch":
        return True
    low = n.lower()
    return any(h in low for h in _EXEC_NAME_HINTS)


class ExecOutputBuffer:
    """Bounded per-session tail of real execution output (same bounds as the Codex/Cursor `_raw_full`:
    the last 60 chunks, joined tail capped at 200k chars)."""

    def __init__(self, max_items: int = 60, max_chars: int = 200_000) -> None:
        self._items: list[str] = []
        self._max_items = max_items
        self._max_chars = max_chars

    def add(self, text: Any) -> None:
        s = "" if text is None else str(text)
        if not s.strip():
            return
        self._items.append(s[-self._max_chars:])
        if len(self._items) > self._max_items:
            self._items = self._items[-self._max_items:]

    def text(self) -> str:
        return "\n".join(self._items)[-self._max_chars:]


def tool_response_text(resp: Any) -> str:
    """Flatten a tool response (Claude PostToolUse `tool_response`: a Bash dict {stdout, stderr, ...}, a
    WebFetch dict/str, or content blocks) into text for the provenance buffer."""
    if resp is None:
        return ""
    if isinstance(resp, str):
        return resp
    if isinstance(resp, dict):
        parts = [str(resp[k]) for k in ("stdout", "stderr", "output", "result", "content", "text")
                 if resp.get(k) not in (None, "")]
        return "\n".join(parts) if parts else str(resp)
    if isinstance(resp, (list, tuple)):
        return "\n".join(tool_response_text(x) for x in resp)
    return str(resp)


def gate_flag_entry(body: str, tags: list[str], raw_output: str, flag_format: str) -> dict:
    """The flag provenance gate exactly as the Codex/Cursor `handle_tool` applies it, as a pure function:
    returns {verdict, flag, reason, rejected, body, tags}. `rejected` (a PLACEHOLDER) means do NOT record."""
    from .flag_gate import BAD_FORMAT, CANDIDATE, PLACEHOLDER, VERIFIED, extract_flag, verify_flag

    flag = extract_flag(body, flag_format)
    verdict, reason = verify_flag(flag, raw_output, flag_format=flag_format)
    if verdict == PLACEHOLDER:
        return {"verdict": verdict, "flag": flag, "reason": reason, "rejected": True, "body": body, "tags": tags}
    tag = VERIFIED if verdict == VERIFIED else CANDIDATE
    tags = [t for t in tags if t not in (VERIFIED, CANDIDATE, PLACEHOLDER, BAD_FORMAT)] + [tag]
    if tag == CANDIDATE:
        body += ("\n\n> [provenance gate: CANDIDATE — not auto-verified from real execution "
                 "output; surfaced to the operator to confirm]")
    return {"verdict": verdict, "flag": flag, "reason": reason, "rejected": False, "body": body, "tags": tags}


def pentest_flag_gate_on(pentest_id: str | None) -> bool:
    """The pentest's live `flag_gate` setting (default ON), read the same way orchestration passes it to the
    own-loop / Codex / Cursor adapters (`pentest.get("flag_gate", True)`)."""
    from .state import PENTESTS  # lazy: keep this module import-light

    return bool((PENTESTS.get(pentest_id or "", {}) or {}).get("flag_gate", True))
