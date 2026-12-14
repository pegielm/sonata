"""Shared registration for the `browser` (browser_tool) and `propose_lesson` (lessons) agent tools, in the style of
agent_http / agent_target — so each runtime adapter only needs a one-line call site.

Grants (structural, not prompt wording):
  * browser        — roles that already get http_request (agent_http.granted);
  * propose_lesson — the reporter only.
Runtimes: own loop (`register_openai`), Claude (`claude_tools`), Codex / Cursor bridge (`bridge_dispatch`, where a
gated out-of-scope navigation is REFUSED because the bridge cannot pause for the operator), Copilot (registered in
copilot_adapter with the same operator gate as its permission requests).
"""

from __future__ import annotations

from typing import Any

from . import browser_tool

LESSON_DESCRIPTION = (
    "Store a REUSABLE, GENERIC technique note from a VALIDATED finding so future engagements on a similar stack "
    "don't start cold. Write it target-agnostic: the stack/library, the bug class, how to SPOT it and how to "
    "CONFIRM it safely (≤1200 chars). No hostnames, URLs, IPs, emails, credentials or client names — they are "
    "stripped anyway. Only works for a finding whose status is 'validated'."
)
LESSON_PARAMS: dict[str, Any] = {
    "finding_id": {"type": "string", "description": "id of the VALIDATED finding this lesson is drawn from"},
    "title": {"type": "string", "description": "short generic title, e.g. 'Jinja2 SSTI via render_template_string'"},
    "tags": {"type": "string", "description": "comma-separated tech / bug-class tags, e.g. 'flask,jinja2,ssti'"},
    "body": {"type": "string", "description": "the generic technique: where it hides, how to confirm, the fix"},
}
LESSON_REQUIRED = ["finding_id", "title", "tags", "body"]
LESSON_BRIDGE_EXAMPLE = ('  propose_lesson (generic technique from a VALIDATED finding) → {"tool":"propose_lesson","args":'
                         '{"finding_id":"...","title":"...","tags":"flask,jinja2,ssti","body":"..."}}\n')


def browser_granted(role_def: Any) -> bool:
    from . import agent_http

    return agent_http.granted(role_def)


def lesson_granted(role_def: Any) -> bool:
    return getattr(role_def, "key", None) == "reporter"


_BROWSER_RUNTIMES = ("openai", "claude", "codex", "cursor", "copilot")


def prompt_hints(role_def: Any, runtime: str | None) -> str:
    """One sentence per granted extra tool, appended to the system prompt at launch ('' when none apply)."""
    rt = (runtime or "claude").strip() or "claude"
    bridge = rt in ("codex", "cursor")
    out = ""
    if browser_granted(role_def) and rt in _BROWSER_RUNTIMES:
        out += ("\nBROWSER: for DOM XSS, single-page-app flows or login UIs that plain HTTP can't exercise, use the "
                "`browser` tool (goto / click / type / select / content / console / screenshot …; console() shows script errors and "
                "alert()s, which is how you observe a DOM XSS firing) — it is optional and may report that it is "
                "unavailable." + ("\n" + browser_tool.BRIDGE_EXAMPLE if bridge else "\n"))
    if lesson_granted(role_def) and rt in ("openai", "claude", "codex", "cursor"):
        out += ("\nLESSONS: for each VALIDATED finding whose technique would help on a future engagement, call "
                "`propose_lesson` once with a GENERIC, target-agnostic write-up (stack, bug class, how to spot and "
                "confirm it) — never hostnames, URLs, credentials or client names." + (
                    "\n" + LESSON_BRIDGE_EXAMPLE if bridge else "\n"))
    return out


def _failed(out: str) -> bool:
    return out.startswith(("ERROR", "REFUSED", "DENIED", "browser tool unavailable"))


# ---- own loop ----
def register_openai(agent: Any, tools: list, handlers: dict) -> None:
    from .openai_adapter import _fn

    rd, sid, pid = agent.role_def, agent.session_id, agent.pentest_id
    if browser_granted(rd):
        async def browser(a: dict) -> str:
            return await browser_tool.run(a, session_id=sid, pentest_id=pid, cwd=agent.cwd,
                                          approve=lambda reason, inp: agent._approval("browser", inp, reason))
        tools.append(_fn("browser", browser_tool.DESCRIPTION, browser_tool.PARAMS, browser_tool.REQUIRED))
        handlers["browser"] = browser
    if lesson_granted(rd):
        async def propose_lesson(a: dict) -> str:
            from . import lessons

            return lessons.propose_lesson(pid, str(a.get("finding_id", "")), str(a.get("title", "")),
                                          a.get("tags", ""), str(a.get("body", "")))[1]
        tools.append(_fn("propose_lesson", LESSON_DESCRIPTION, LESSON_PARAMS, LESSON_REQUIRED))
        handlers["propose_lesson"] = propose_lesson


# ---- Claude (in-process SDK MCP tools on the `hitl` server) ----
def claude_tools(*, session_id: str, pentest_id: str | None, role_def: Any, cwd: str, publish: Any,
                 exec_out: Any) -> list[tuple[Any, str]]:
    """[(sdk_tool, allowed_name)] for build_options — the caller appends them to its tool list + allow-list."""
    from claude_agent_sdk import tool

    from .permissions import broker

    out: list[tuple[Any, str]] = []

    async def _approve(reason: str, inp: dict) -> dict:
        request_id, fut = broker.create(session_id)
        await publish({"kind": "permission_request", "session_id": session_id, "request_id": request_id,
                       "tool": "browser", "input": inp, "reason": reason})
        await publish({"kind": "status", "session_id": session_id, "state": "waiting_user"})
        decision = await fut
        await publish({"kind": "status", "session_id": session_id, "state": "running"})
        return decision

    if browser_granted(role_def):
        @tool("browser", browser_tool.DESCRIPTION,
              {"type": "object", "properties": browser_tool.PARAMS, "required": browser_tool.REQUIRED})
        async def browser_sdk(args: dict[str, Any]) -> dict[str, Any]:
            res = await browser_tool.run(args, session_id=session_id, pentest_id=pentest_id, cwd=cwd, approve=_approve)
            if not _failed(res) and exec_out is not None:
                exec_out.add(res)  # real target output → flag provenance
            return {"content": [{"type": "text", "text": res}], **({"is_error": True} if _failed(res) else {})}
        out.append((browser_sdk, "mcp__hitl__browser"))
    if lesson_granted(role_def):
        @tool("propose_lesson", LESSON_DESCRIPTION,
              {"type": "object", "properties": LESSON_PARAMS, "required": LESSON_REQUIRED})
        async def lesson_sdk(args: dict[str, Any]) -> dict[str, Any]:
            from . import lessons

            ok, res = lessons.propose_lesson(pentest_id, str(args.get("finding_id", "")), str(args.get("title", "")),
                                             args.get("tags", ""), str(args.get("body", "")))
            return {"content": [{"type": "text", "text": res}], **({} if ok else {"is_error": True})}
        out.append((lesson_sdk, "mcp__hitl__propose_lesson"))
    return out


# ---- Codex / Cursor localhost bridge ----
async def bridge_dispatch(agent: Any, tool: str, args: dict) -> dict | None:
    """Handle `browser` / `propose_lesson` for a bridge runtime; None = not one of ours."""
    rd = agent.role_def
    if tool == "browser":
        if not browser_granted(rd):
            return {"ok": False, "result": "browser is not available to your role."}
        out = await browser_tool.run(args, session_id=agent.session_id, pentest_id=agent.pentest_id, cwd=agent.cwd,
                                     approve=None)
        ok = not _failed(out)
        if ok and isinstance(getattr(agent, "_raw_full", None), list):  # flag provenance, like http_request
            agent._raw_full = (agent._raw_full + [out])[-60:]
        return {"ok": ok, "result": out}
    if tool == "propose_lesson":
        if not lesson_granted(rd):
            return {"ok": False, "result": "propose_lesson is not available to your role."}
        from . import lessons

        ok, res = lessons.propose_lesson(agent.pentest_id, str(args.get("finding_id", "")),
                                         str(args.get("title", "")), args.get("tags", ""), str(args.get("body", "")))
        return {"ok": ok, "result": res}
    return None
