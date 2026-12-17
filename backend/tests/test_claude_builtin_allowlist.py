"""P0: the Claude runtime gets an EXPLICIT built-in tool base set (ClaudeAgentOptions.tools → --tools), so the
CLI's other built-ins — ListAgents / SendMessage (reach the operator's other Claude sessions), DesignSync
(external API), the CLI's own PowerShell (not classified by the gate), team / remote / cron / worktree tools, and
anything a future CLI adds — are off by default. The disallowed list stays as a backstop, and the PreToolUse hook
refuses any non-MCP tool outside the base set."""

from __future__ import annotations

import asyncio
import dataclasses

import pytest
from claude_agent_sdk import ClaudeAgentOptions

from app import claude_adapter as ca
from app.roles import ROLES


async def _pub(_e):
    return None


def _opts(role: str, tmp_path):
    return ca.build_options("s", _pub, system_prompt="", model=None, cwd=str(tmp_path), pentest_id=None,
                            role=ROLES[role])


def test_sdk_has_the_tools_option():
    # verified against the installed claude_agent_sdk: `tools` is the base set (--tools), `allowed_tools` only
    # pre-approves (--allowedTools) and does NOT restrict what exists
    names = {f.name for f in dataclasses.fields(ClaudeAgentOptions)}
    assert {"tools", "allowed_tools", "disallowed_tools"} <= names


@pytest.mark.parametrize("role", sorted(ROLES))
def test_every_role_gets_an_explicit_base_set(role, tmp_path):
    o = _opts(role, tmp_path)
    assert isinstance(o.tools, list)
    assert set(o.tools) <= set(ca.CLAUDE_BUILTIN_TOOLS)
    for bad in ("ListAgents", "SendMessage", "DesignSync", "PowerShell", "Agent", "Task", "Skill", "CronCreate",
                "TeamCreate", "RemoteTrigger", "Monitor", "PushNotification", "Workflow", "Artifact"):
        assert bad not in o.tools, (role, bad)
        assert bad in o.disallowed_tools, (role, bad)
    for t in ROLES[role].no_tools or []:
        assert t not in o.tools, (role, t)


def test_companions_follow_their_primary(tmp_path):
    o = _opts("reporter", tmp_path)  # no Bash / Write / Edit
    for t in ("Bash", "Write", "Edit", "MultiEdit", "NotebookEdit", "TaskOutput", "TaskStop"):
        assert t not in o.tools, t
    v = _opts("validator", tmp_path)
    assert {"Bash", "Read", "Write", "Edit", "Glob", "Grep"} <= set(v.tools)


def test_hook_refuses_unknown_builtins(tmp_path):
    o = _opts("validator", tmp_path)
    hook = o.hooks["PreToolUse"][0].hooks[0]
    for name in ("ListAgents", "SendMessage", "DesignSync", "SomeFutureTool", "PowerShell"):
        out = asyncio.run(hook({"tool_name": name, "tool_input": {}}, "t1", None))
        assert out["hookSpecificOutput"]["permissionDecision"] == "deny", name
    out = asyncio.run(hook({"tool_name": "mcp__hitl__record_data", "tool_input": {}}, "t1", None))
    assert out["hookSpecificOutput"]["permissionDecision"] == "allow"
