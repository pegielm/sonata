"""The `spawn_subagent` agent tool — ONE implementation shared by every runtime (Claude in-process,
the own loop, Copilot, the Codex/Cursor bridge), in the style of ``agent_loot`` / ``agent_extra``.

A general-purpose, role-less HELPER for a short, bounded job: analyse a file, test one thing while the parent
continues, summarise output. It inherits the pentest's scope / approval policy / autonomy / sandbox / working
dir and (by default) the parent's runtime+connection, gets the standard tools (shell / http / browser / loot /
data / finding recording) but CANNOT spawn further agents, is counted in admission and max_spawn_depth, and is
stopped by cascade when the parent stops. It is capped by the helper_* pentest limits.

  * wait=false (default): returns immediately with a handle; the helper's result is delivered to the parent as
    a message when it finishes (through the hold gate if the parent is paused).
  * wait=true: returns the helper's final result (bounded by a timeout, after which it returns a handle and the
    result arrives as a message).

Every acting role gets this tool (and the orchestrator). The helper role itself does NOT (no further spawning),
and the setup role does not (configuration only).
"""

from __future__ import annotations

from typing import Any

DESCRIPTION = (
    "Spawn a short-lived HELPER sub-agent to do ONE bounded task while you keep working — analyse a file, test "
    "a single hypothesis, run and summarise a command, etc. The helper inherits this engagement's scope and "
    "approval policy, gets the normal tools, but CANNOT spawn more agents. With wait=false (default) you get a "
    "handle immediately and the helper's result is delivered to you as a message when it finishes; with "
    "wait=true the call returns the helper's result directly (up to a timeout). Keep the task small and specific."
)
PARAMS: dict[str, Any] = {
    "task": {"type": "string", "description": "the ONE concrete task for the helper (be specific and bounded)"},
    "context": {"type": "string", "description": "optional extra context / data the helper needs"},
    "wait": {"type": "boolean", "description": "true = block for the helper's result (bounded); false (default) "
             "= return now, result delivered as a message when it finishes"},
}
REQUIRED = ["task"]
BRIDGE_EXAMPLE = ('  spawn_subagent (offload a short bounded task) → {"tool":"spawn_subagent","args":{"task":'
                  '"grep the repo for hardcoded secrets and summarise","wait":false}}\n')

# Roles that do NOT get spawn_subagent: the helper itself (no further spawning) and the setup agent.
_DENIED_ROLES = frozenset({"helper", "setup"})


def granted(role_def: Any, *, kind: str | None = None) -> bool:
    """Every acting pipeline role + the orchestrator (overseer) gets it; the helper, setup and quick-chat
    sessions do not."""
    if kind == "overseer":
        return True
    if kind in ("setup", "chat"):
        return False
    key = getattr(role_def, "key", None)
    if key is None:
        return False  # a role-less, non-overseer session (e.g. quick chat) does not get it
    return key not in _DENIED_ROLES


async def run(args: dict, *, pentest_id: str | None, parent_session_id: str | None,
              parent_role: str | None = None) -> str:
    """Dispatch to orchestration.spawn_helper; returns model-facing text."""
    from .state import PENTESTS
    from . import orchestration
    a = args if isinstance(args, dict) else {}
    p = PENTESTS.get(pentest_id or "")
    if p is None:
        return "ERROR: no pentest context for spawn_subagent."
    res = await orchestration.spawn_helper(
        p, parent_id=parent_session_id, task=str(a.get("task") or ""),
        context=(str(a.get("context")) if a.get("context") else None),
        wait=bool(a.get("wait")), parent_role=parent_role)
    if res.get("error"):
        return f"ERROR: {res['error']}"
    if "result" in res and not res.get("timed_out"):
        return f"Helper {res.get('handle')} finished:\n{res['result'] or '(no textual result)'}"
    return str(res.get("message") or f"Helper started (handle {res.get('handle')}).")


# ---- own loop (OpenAIAgent) ----
def register_openai(agent: Any, tools: list, H: dict) -> None:
    if not granted(agent.role_def, kind=getattr(agent, "kind", None)):
        return
    from .openai_adapter import _fn
    sid, pid = agent.session_id, agent.pentest_id
    role = getattr(agent.role_def, "key", None)

    async def spawn_subagent(a: dict) -> str:
        return await run(a, pentest_id=pid, parent_session_id=sid, parent_role=role)
    tools.append(_fn("spawn_subagent", DESCRIPTION, PARAMS, REQUIRED))
    H["spawn_subagent"] = spawn_subagent


# ---- Claude (in-process SDK MCP tool on the `hitl` server) ----
def claude_tools(*, session_id: str, pentest_id: str | None, role_def: Any, kind: str | None = None
                 ) -> list[tuple[Any, str]]:
    if not granted(role_def, kind=kind):
        return []
    from claude_agent_sdk import tool

    @tool("spawn_subagent", DESCRIPTION, {"type": "object", "properties": PARAMS, "required": REQUIRED})
    async def spawn_subagent_sdk(args: dict[str, Any]) -> dict[str, Any]:
        res = await run(args, pentest_id=pentest_id, parent_session_id=session_id,
                        parent_role=getattr(role_def, "key", None))
        is_err = res.startswith("ERROR")
        return {"content": [{"type": "text", "text": res}], **({"is_error": True} if is_err else {})}
    return [(spawn_subagent_sdk, "mcp__hitl__spawn_subagent")]


# ---- Codex / Cursor localhost bridge ----
async def bridge_dispatch(agent: Any, tool: str, args: dict) -> dict | None:
    if tool != "spawn_subagent":
        return None
    if not granted(agent.role_def, kind=getattr(agent, "kind", None)):
        return {"ok": False, "result": "spawn_subagent is not available to your role."}
    out = await run(args, pentest_id=agent.pentest_id, parent_session_id=agent.session_id,
                    parent_role=getattr(agent.role_def, "key", None))
    return {"ok": not out.startswith("ERROR"), "result": out}
