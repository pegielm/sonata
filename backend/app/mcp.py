"""External MCP servers — configure once, attach per-agent.

The operator adds MCP servers (IDA Pro, Burp Suite, …) in Settings → MCP. Each is stored as a small
doc (transport + command/args/env for stdio, or url/headers for sse/http) in the gitignored SQLite
store, mirroring the provider connections in [state.py](state.py)/[db.py](db.py). At launch, an agent
is handed a list of MCP server ids (`mcp_ids`); we translate the selected docs into whatever the chosen
runtime's SDK expects and pass them in natively:

  * claude  → `ClaudeAgentOptions.mcp_servers` (McpStdio/SSE/Http config) + allowed_tools entries
  * copilot → `create_session(mcp_servers=…)` (MCPStdio/HTTP config, tools=["*"])
  * codex   → `thread_start(config={"mcp_servers": …})` (raw config overlay; stdio solid, http best-effort)

Cursor (`.cursor/mcp.json`) and own-loop/DeepSeek (needs a from-scratch MCP-client subsystem) are NOT
wired yet — orchestration surfaces a one-line note if MCP is attached to those.

Access is **per-agent, not per-role** — a server is granted to an individual agent when it's launched
(a checklist), optionally auto-attached via `default_on`. A server's secrets never leave this store.

Provenance note: an MCP tool result is a TOOL result, not the target emitting a flag in real execution
output — the flag gate stays blind to it (see flag_gate.py). Nothing here feeds that path.
"""

from __future__ import annotations

import asyncio
import re
import uuid
from typing import Any

from .db import db
from .state import MCP_SERVERS

_COLLECTION = "mcp_servers"
TRANSPORTS = ("stdio", "sse", "http")


def _leaf_error(exc: BaseException) -> str:
    """anyio wraps connection failures in an ExceptionGroup/TaskGroup — drill to the real leaf cause so the
    operator sees 'FileNotFoundError: ida-pro-mcp' / 'ConnectionRefused', not an opaque 'ExceptionGroup'."""
    seen = 0
    while True:
        sub = getattr(exc, "exceptions", None)  # ExceptionGroup / BaseExceptionGroup
        if sub and seen < 6:
            exc = sub[0]
            seen += 1
            continue
        break
    return f"{type(exc).__name__}: {str(exc)[:200]}".strip()


# ---- persistence (mirrors PROVIDERS / db.py) ----
def load() -> None:
    """Rehydrate configured MCP servers from SQLite on startup (called from main._restore_state)."""
    for d in db.all(_COLLECTION):
        if d.get("id"):
            MCP_SERVERS[d["id"]] = d


def _sanitize_name(name: str, sid: str) -> str:
    """A safe MCP server KEY — used as the `mcp__<name>__tool` prefix, so keep it to [a-z0-9_-]."""
    n = re.sub(r"[^a-zA-Z0-9_-]+", "-", (name or "").strip()).strip("-").lower()
    return n or f"mcp-{sid[:6]}"


def create(body: dict) -> dict:
    """Create/replace an MCP server doc. `id` in the body updates in place (edit); else a new one."""
    sid = str(body.get("id") or uuid.uuid4().hex[:12])
    doc = {
        "id": sid,
        "name": _sanitize_name(str(body.get("name") or ""), sid),
        "transport": (body.get("transport") if body.get("transport") in TRANSPORTS else "stdio"),
        "command": (body.get("command") or "").strip(),
        "args": [a for a in (body.get("args") or []) if str(a).strip()],
        "env": {k: str(v) for k, v in (body.get("env") or {}).items() if str(k).strip()},
        "url": (body.get("url") or "").strip(),
        "headers": {k: str(v) for k, v in (body.get("headers") or {}).items() if str(k).strip()},
        "enabled": bool(body.get("enabled", True)),
        "default_on": bool(body.get("default_on", False)),
        "note": (body.get("note") or "").strip(),
    }
    MCP_SERVERS[sid] = doc
    db.put(_COLLECTION, sid, doc)
    return public(doc)


def delete(sid: str) -> None:
    MCP_SERVERS.pop(sid, None)
    db.delete(_COLLECTION, sid)


def public(d: dict) -> dict:
    """UI-safe view — mark whether secrets are set (env / auth headers) without leaking their values."""
    return {
        "id": d["id"], "name": d["name"], "transport": d.get("transport", "stdio"),
        "command": d.get("command", ""), "args": d.get("args", []),
        "url": d.get("url", ""),
        "env_keys": sorted((d.get("env") or {}).keys()),        # names only, never values
        "header_keys": sorted((d.get("headers") or {}).keys()),  # names only, never values
        "enabled": bool(d.get("enabled", True)),
        "default_on": bool(d.get("default_on", False)),
        "note": d.get("note", ""),
    }


def list_public() -> list[dict]:
    return [public(d) for d in MCP_SERVERS.values()]


# ---- selection ----
def resolve(ids: list[str] | None) -> list[dict]:
    """The ENABLED server docs for the given ids (skip disabled/missing). Order-stable by ids."""
    out: list[dict] = []
    for i in (ids or []):
        d = MCP_SERVERS.get(i)
        if d and d.get("enabled", True):
            out.append(d)
    return out


def default_ids() -> list[str]:
    """Ids of enabled servers marked attach-by-default (used when a launch passes no explicit mcp_ids)."""
    return [d["id"] for d in MCP_SERVERS.values() if d.get("enabled", True) and d.get("default_on")]


# ---- per-runtime translators (one internal model → three native shapes) ----
def to_claude(cfgs: list[dict]) -> tuple[dict[str, Any], list[str]]:
    """claude_agent_sdk: (mcp_servers dict, allowed_tools list). `mcp__<name>` allows all of a server's
    tools; the PreToolUse hook also allows any `mcp__` tool (operator-sanctioned by being attached)."""
    servers: dict[str, Any] = {}
    allowed: list[str] = []
    for c in cfgs:
        name = c["name"]
        t = c.get("transport", "stdio")
        if t == "stdio":
            cfg: dict[str, Any] = {"type": "stdio", "command": c.get("command", "")}
            if c.get("args"):
                cfg["args"] = list(c["args"])
            if c.get("env"):
                cfg["env"] = dict(c["env"])
        else:  # sse | http
            cfg = {"type": t, "url": c.get("url", "")}
            if c.get("headers"):
                cfg["headers"] = dict(c["headers"])
        servers[name] = cfg
        allowed.append(f"mcp__{name}")
    return servers, allowed


def to_copilot(cfgs: list[dict]) -> dict[str, Any]:
    """copilot SDK create_session(mcp_servers=…). tools=["*"] exposes every tool the server offers."""
    servers: dict[str, Any] = {}
    for c in cfgs:
        t = c.get("transport", "stdio")
        if t == "stdio":
            cfg: dict[str, Any] = {"type": "local", "command": c.get("command", ""), "tools": ["*"]}
            if c.get("args"):
                cfg["args"] = list(c["args"])
            if c.get("env"):
                cfg["env"] = dict(c["env"])
        else:  # sse | http
            cfg = {"type": t, "url": c.get("url", ""), "tools": ["*"]}
            if c.get("headers"):
                cfg["headers"] = dict(c["headers"])
        servers[c["name"]] = cfg
    return servers


def to_codex(cfgs: list[dict]) -> dict[str, Any]:
    """openai-codex thread_start(config=…): a raw config overlay mapping to codex's `mcp_servers` table.
    stdio (command/args/env) is fully supported; streamable-HTTP is best-effort (url + optional headers +
    the experimental rmcp client flag) — Claude/Copilot are the solid path for SSE/HTTP servers."""
    servers: dict[str, Any] = {}
    use_rmcp = False
    for c in cfgs:
        t = c.get("transport", "stdio")
        if t == "stdio":
            cfg: dict[str, Any] = {"command": c.get("command", "")}
            if c.get("args"):
                cfg["args"] = list(c["args"])
            if c.get("env"):
                cfg["env"] = dict(c["env"])
        else:  # sse | http — codex streamable-http config
            use_rmcp = True
            cfg = {"url": c.get("url", "")}
            if c.get("headers"):
                cfg["http_headers"] = dict(c["headers"])
        servers[c["name"]] = cfg
    overlay: dict[str, Any] = {"mcp_servers": servers}
    if use_rmcp:
        overlay["experimental_use_rmcp_client"] = True
    return overlay


# ---- test / probe (powers the Settings "test" button) ----
async def probe(cfg: dict) -> dict:
    """Connect to a configured MCP server and list its tools — the operator's 'does IDA/Burp work?' check.
    Returns {ok, tools:[names], detail}. Uses the `mcp` python client (stdio/sse/streamable-http)."""
    try:
        from mcp import ClientSession
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "tools": [], "detail": f"mcp client unavailable: {exc}"}

    t = cfg.get("transport", "stdio")

    async def _list(session: "ClientSession") -> list[str]:
        await session.initialize()
        res = await session.list_tools()
        return [getattr(x, "name", str(x)) for x in (res.tools or [])]

    try:
        if t == "stdio":
            from mcp.client.stdio import StdioServerParameters, stdio_client
            if not cfg.get("command"):
                return {"ok": False, "tools": [], "detail": "stdio server needs a command"}
            params = StdioServerParameters(
                command=cfg["command"], args=list(cfg.get("args") or []),
                env=(dict(cfg.get("env")) or None) if cfg.get("env") else None,
            )
            async with stdio_client(params) as (read, write):
                async with ClientSession(read, write) as session:
                    tools = await asyncio.wait_for(_list(session), timeout=30)
        elif t == "sse":
            from mcp.client.sse import sse_client
            if not cfg.get("url"):
                return {"ok": False, "tools": [], "detail": "sse server needs a url"}
            async with sse_client(cfg["url"], headers=dict(cfg.get("headers") or {})) as (read, write):
                async with ClientSession(read, write) as session:
                    tools = await asyncio.wait_for(_list(session), timeout=30)
        else:  # http (streamable)
            from mcp.client.streamable_http import streamablehttp_client
            if not cfg.get("url"):
                return {"ok": False, "tools": [], "detail": "http server needs a url"}
            async with streamablehttp_client(cfg["url"], headers=dict(cfg.get("headers") or {})) as (read, write, _):
                async with ClientSession(read, write) as session:
                    tools = await asyncio.wait_for(_list(session), timeout=30)
    except asyncio.TimeoutError:
        return {"ok": False, "tools": [], "detail": "timed out connecting / listing tools (is the server running?)"}
    except asyncio.CancelledError:
        raise  # never swallow cancellation
    except BaseException as exc:  # noqa: BLE001 — anyio raises BaseExceptionGroup, not just Exception
        return {"ok": False, "tools": [], "detail": _leaf_error(exc)}
    return {"ok": True, "tools": tools, "detail": f"connected · {len(tools)} tool(s)"}
