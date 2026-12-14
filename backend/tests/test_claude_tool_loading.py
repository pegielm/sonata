"""The Claude runtime must hand agents their pipeline tools up front (no deferred ToolSearch round trip)."""

from __future__ import annotations

from app.claude_adapter import build_options
from app.roles import ROLES


async def _pub(_e):
    return None


def test_pipeline_tools_are_not_deferred_behind_tool_search(tmp_path):
    for key in ("code-analysis", "attack-surface-planner", "vulnerability-researcher", "validator", "reporter"):
        opts = build_options("s", _pub, system_prompt="", model=None, cwd=str(tmp_path), pentest_id=None,
                             role=ROLES[key])
        assert (opts.env or {}).get("ENABLE_TOOL_SEARCH") == "false", key


def test_no_anthropic_gateway_env_by_default(tmp_path, monkeypatch):
    # Default (CLI login): the SDK must NOT get a gateway base URL / key. (Ambient ANTHROPIC_* variables of the
    # machine running the tests would be passed through on purpose — clear them for this check.)
    from app import envguard

    monkeypatch.setattr(envguard, "_STASH", {})
    for k in ("ANTHROPIC_BASE_URL", "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN"):
        monkeypatch.delenv(k, raising=False)
    opts = build_options("s", _pub, system_prompt="", model=None, cwd=str(tmp_path), pentest_id=None,
                         role=ROLES["validator"])
    assert "ANTHROPIC_BASE_URL" not in (opts.env or {})
    assert "ANTHROPIC_API_KEY" not in (opts.env or {})


def test_anthropic_gateway_env_routes_through_custom_gateway(tmp_path):
    # A claude-kind connection carrying base_url + key (a custom gateway) points the SDK at that gateway. The
    # Anthropic SDK/CLI wants the bare origin, so a trailing /v1 is stripped.
    opts = build_options("s", _pub, system_prompt="", model="gateway-model", cwd=str(tmp_path),
                         pentest_id=None, role=ROLES["validator"],
                         anthropic_base_url="https://gateway.example.com/v1", anthropic_api_key="sk-gw-xyz")
    env = opts.env or {}
    assert env.get("ANTHROPIC_BASE_URL") == "https://gateway.example.com"  # /v1 stripped
    assert env.get("ANTHROPIC_API_KEY") == "sk-gw-xyz"


def test_resolve_claude_conn_gateway_vs_cli_login():
    from app import orchestration as orch
    from app.state import PROVIDERS

    orch  # noqa: kept for symmetry
    PROVIDERS["gateway-conn"] = {"id": "gateway-conn", "kind": "claude",
                                "base_url": "https://gateway.example.com", "api_key": "sk-h"}
    PROVIDERS["login-conn"] = {"id": "login-conn", "kind": "claude", "base_url": "", "api_key": ""}
    try:
        gw = orch.resolve_claude_conn("gateway-conn")
        assert gw and gw["base_url"] == "https://gateway.example.com" and gw["api_key"] == "sk-h"
        assert orch.resolve_claude_conn("login-conn") is None       # no base_url → ambient CLI login
        assert orch.resolve_claude_conn(None) is None
    finally:
        PROVIDERS.pop("gateway-conn", None)
        PROVIDERS.pop("login-conn", None)


def test_tool_result_event_shows_text_and_only_json_is_structured():
    """http_request and other text-returning tools must render as TEXT in the UI, not be hidden behind a JSON
    tree. The frontend blanks the text whenever structured_output is present, so the Claude adapter must set it
    ONLY when the content is genuinely JSON."""
    from app.claude_adapter import _tool_result_event

    # text (http_request for_model output) → plain text, NO structured_output / content_type
    http = [{"type": "text", "text": "GET http://t/ -> 200 OK (14006 bytes)\nserver: Apache\nevidence_id: ev-1"}]
    ev = _tool_result_event("s", "call_1", http, False)
    assert ev["output"].startswith("GET http://t/ -> 200 OK")
    assert "structured_output" not in ev and "content_type" not in ev

    # genuine JSON content → keep the structured view
    js = [{"type": "text", "text": '{"status": 200, "headers": {"server": "Apache"}}'}]
    ev2 = _tool_result_event("s", "call_2", js, False)
    assert ev2["content_type"] == "application/json"
    assert ev2["structured_output"] == {"status": 200, "headers": {"server": "Apache"}}

    # an error result still carries its text
    err = [{"type": "text", "text": "ERROR: empty url"}]
    ev3 = _tool_result_event("s", "call_3", err, True)
    assert ev3["is_error"] is True and ev3["output"] == "ERROR: empty url"
    assert "structured_output" not in ev3
