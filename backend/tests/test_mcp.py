"""MCP config translators + selection (ADR-046). One internal server doc → three native SDK shapes
(claude / copilot / codex). Pins the translation contract and the secret-hiding `public()` view. Pure
functions over dicts — no network, no `mcp` client, no model calls."""

from __future__ import annotations

from app import mcp


def _stdio(name="ida-pro"):
    return {
        "id": "s1", "name": name, "transport": "stdio",
        "command": "ida-pro-mcp", "args": ["--port", "13337"],
        "env": {"IDA_KEY": "secret"}, "url": "", "headers": {},
        "enabled": True, "default_on": False, "note": "",
    }


def _http(name="burp"):
    return {
        "id": "s2", "name": name, "transport": "http",
        "command": "", "args": [], "env": {},
        "url": "http://127.0.0.1:9876/mcp", "headers": {"Authorization": "Bearer x"},
        "enabled": True, "default_on": True, "note": "",
    }


# ---- to_claude -----------------------------------------------------------------------------------
def test_to_claude_stdio():
    servers, allowed = mcp.to_claude([_stdio()])
    assert servers == {"ida-pro": {"type": "stdio", "command": "ida-pro-mcp",
                                   "args": ["--port", "13337"], "env": {"IDA_KEY": "secret"}}}
    assert allowed == ["mcp__ida-pro"]


def test_to_claude_http():
    servers, allowed = mcp.to_claude([_http()])
    assert servers == {"burp": {"type": "http", "url": "http://127.0.0.1:9876/mcp",
                                "headers": {"Authorization": "Bearer x"}}}
    assert allowed == ["mcp__burp"]


# ---- to_copilot ----------------------------------------------------------------------------------
def test_to_copilot_stdio_uses_local_and_wildcard_tools():
    servers = mcp.to_copilot([_stdio()])
    cfg = servers["ida-pro"]
    assert cfg["type"] == "local" and cfg["command"] == "ida-pro-mcp" and cfg["tools"] == ["*"]


def test_to_copilot_http():
    servers = mcp.to_copilot([_http()])
    cfg = servers["burp"]
    assert cfg["type"] == "http" and cfg["url"].endswith("/mcp") and cfg["tools"] == ["*"]


# ---- to_codex ------------------------------------------------------------------------------------
def test_to_codex_stdio():
    overlay = mcp.to_codex([_stdio()])
    assert overlay["mcp_servers"]["ida-pro"] == {"command": "ida-pro-mcp",
                                                 "args": ["--port", "13337"], "env": {"IDA_KEY": "secret"}}
    assert "experimental_use_rmcp_client" not in overlay  # stdio doesn't need the rmcp flag


def test_to_codex_http_sets_rmcp_flag():
    overlay = mcp.to_codex([_http()])
    assert overlay["mcp_servers"]["burp"] == {"url": "http://127.0.0.1:9876/mcp",
                                              "http_headers": {"Authorization": "Bearer x"}}
    assert overlay["experimental_use_rmcp_client"] is True


# ---- selection: resolve / default_ids ------------------------------------------------------------
def test_resolve_skips_disabled_and_missing_order_stable():
    mcp.MCP_SERVERS.clear()
    mcp.MCP_SERVERS.update({
        "a": {"id": "a", "name": "a", "enabled": True},
        "b": {"id": "b", "name": "b", "enabled": False},   # disabled → skipped
        "c": {"id": "c", "name": "c", "enabled": True},
    })
    try:
        got = [d["id"] for d in mcp.resolve(["c", "b", "a", "missing"])]
        assert got == ["c", "a"]  # order follows the ids passed; disabled/missing dropped
    finally:
        mcp.MCP_SERVERS.clear()


def test_default_ids_only_enabled_and_default_on():
    mcp.MCP_SERVERS.clear()
    mcp.MCP_SERVERS.update({
        "a": {"id": "a", "enabled": True, "default_on": True},
        "b": {"id": "b", "enabled": True, "default_on": False},
        "c": {"id": "c", "enabled": False, "default_on": True},  # default_on but disabled → excluded
    })
    try:
        assert mcp.default_ids() == ["a"]
    finally:
        mcp.MCP_SERVERS.clear()


# ---- public(): never leak secret VALUES ----------------------------------------------------------
def test_public_exposes_key_names_not_secret_values():
    pub = mcp.public(_stdio())
    assert pub["env_keys"] == ["IDA_KEY"]      # name only
    assert "env" not in pub                     # never the values
    assert "IDA_KEY" not in str(pub.get("env_keys")) or "secret" not in str(pub)
    assert "secret" not in str(pub)             # the secret value must never appear


def test_public_http_hides_header_values():
    pub = mcp.public(_http())
    assert pub["header_keys"] == ["Authorization"]
    assert "Bearer x" not in str(pub)


# ---- name sanitising (used as the mcp__<name>__tool prefix) --------------------------------------
def test_sanitize_name_keeps_prefix_safe():
    assert mcp._sanitize_name("IDA Pro!", "abcdef12") == "ida-pro"
    assert mcp._sanitize_name("", "abcdef12").startswith("mcp-")
