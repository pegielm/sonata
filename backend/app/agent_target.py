"""The `target_status` agent tool — one implementation shared by every runtime that exposes it (the own loop,
the Codex/Cursor bridge dispatcher, Claude's in-process tools), in the style of ``agent_http``.

It reports the operator-configured target's lifecycle state (``target_manager``) so a validator checks whether
the target is actually up BEFORE blaming a finding on an unreachable target; ``ensure_running=true`` starts it
(when a start command is configured) and waits until it is healthy / unhealthy / exited.
"""

from __future__ import annotations

import json
from typing import Any

DESCRIPTION = (
    "Check the operator-configured TARGET app: its state (stopped / starting / healthy / unhealthy / exited + "
    "exit code), its health endpoint and the last lines of its log. Pass ensure_running=true to start it (when "
    "the operator configured a start command) and wait until it is healthy. Call this BEFORE concluding that a "
    "finding fails because the target is unreachable or down."
)
PARAMS: dict[str, Any] = {
    "ensure_running": {"type": "boolean", "description": "start the target if it is not running (default false)"},
    "log_lines": {"type": "integer", "description": "how many trailing log lines to include (default 30, max 200)"},
}
REQUIRED: list[str] = []
BRIDGE_EXAMPLE = ('  target_status (is the target app up? optionally start it) → {"tool":"target_status","args":'
                  '{"ensure_running":true}}\n')


def granted(role_def: Any) -> bool:
    """Validating roles: the validator always; the solver / bug-bounty hunter only when they already run
    commands (Bash not denied). See roles.TARGET_STATUS_ROLES."""
    from .roles import TARGET_STATUS_ROLES

    key = getattr(role_def, "key", None)
    if key == "validator":
        return True
    no = set(getattr(role_def, "no_tools", None) or [])
    return key in TARGET_STATUS_ROLES and "Bash" not in no


def _as_bool(v: Any) -> bool:
    return v if isinstance(v, bool) else str(v).strip().lower() in ("1", "true", "yes", "on")


async def run(args: dict, *, pentest_id: str | None) -> str:
    """Execute one `target_status` call → model-facing text (a JSON object, or an explanation)."""
    from . import sandbox, target_manager
    from .state import PENTESTS

    a = args if isinstance(args, dict) else {}
    pentest = PENTESTS.get(pentest_id or "")
    if pentest is None:
        return "ERROR: no pentest context for target_status."
    if not target_manager.is_configured(pentest):
        return ("No target lifecycle is configured for this pentest (no start command or health check). If you "
                "need the target running, start it yourself in the background as your role prompt describes, "
                "or state in your final message that the operator should configure the Target panel.")
    try:
        n = int(a.get("log_lines") or 30)
    except (TypeError, ValueError):
        n = 30
    n = max(0, min(n, 200))
    note = None
    if _as_bool(a.get("ensure_running")):
        try:
            await target_manager.start(pentest_id, wait=True)
        except ValueError as exc:
            note = f"could not start: {exc}"
    st = await target_manager.status(pentest_id, log_lines=n)
    out = {"state": st["state"], "exit_code": st["exit_code"], "managed": st["managed"],
           "health": {"kind": st["health"]["kind"], "endpoint": st["health"]["target"],
                      "last_ok": st["health"]["last_ok"], "last_error": st["health"]["last_error"]},
           "log_tail": st["log"]}
    if note:
        out["note"] = note
    if sandbox.enabled(pentest):
        out["sandbox_hint"] = ("this pentest's Docker execution sandbox is on (own-loop run_shell runs in a "
                               "container) but the managed target runs on the HOST: from a sandboxed shell reach "
                               "it at host.docker.internal:<port> instead of localhost/127.0.0.1.")
    return json.dumps(out, indent=1)
