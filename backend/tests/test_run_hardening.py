"""Small fixes from real-run transcripts: the Claude CLI's built-in subagent tool is off, a containerized Claude
worker receives the SDK's env settings, leaked tool-call markup is split back into finding fields, and the
validation trail credits the validator."""

from __future__ import annotations

from app import claude_adapter, sandbox
from app.knowledge import knowledge, repair_leaked_params
from app.roles import role_for


def test_builtin_subagent_tools_are_disallowed_for_every_role():
    for role in ("vulnerability-researcher", "validator", "code-analysis", "reporter"):
        out = claude_adapter._disallowed_tools(role_for(role, "pentest"), None)
        assert "Agent" in out and "Task" in out


def test_claude_worker_forwards_the_sdk_env_into_the_container():
    names = sandbox.cli_env_names("claude", {"ENABLE_TOOL_SEARCH": "false", "ANTHROPIC_BASE_URL": "https://gw",
                                             "CLAUDE_CODE_SUBPROCESS_ENV_SCRUB": "1", "UNRELATED": "x",
                                             "CLAUDE_CODE_GIT_BASH_PATH": "C:\\\\bash.exe"})
    assert {"ENABLE_TOOL_SEARCH", "ANTHROPIC_BASE_URL", "CLAUDE_CODE_SUBPROCESS_ENV_SCRUB"} <= set(names)
    assert "UNRELATED" not in names and "CLAUDE_CODE_GIT_BASH_PATH" not in names


def test_sandboxed_transport_passes_options_env(monkeypatch):
    from types import SimpleNamespace

    from app import claude_sandbox

    t = claude_sandbox.SandboxedCLITransport.__new__(claude_sandbox.SandboxedCLITransport)
    t._options = SimpleNamespace(env={"ENABLE_TOOL_SEARCH": "false", "X_NONE": None,
                                      "CLAUDE_CODE_SUBPROCESS_ENV_SCRUB": "1"})
    env = t._cli_env()
    assert env["ENABLE_TOOL_SEARCH"] == "false" and "X_NONE" not in env
    # needs bubblewrap, which the hardened container cannot run: never forwarded into it
    assert "CLAUDE_CODE_SUBPROCESS_ENV_SCRUB" not in env


def test_leaked_parameter_markup_is_split_back_into_fields():
    raw = {"title": "t", "impact": 'Reads any file.</impact>\n<parameter name="mitigation">Confine the path.'
                                   '</parameter>\n<parameter name="cvss">CVSS:3.1/AV:N',
           "mitigation": "", "cvss": ""}
    out = repair_leaked_params(raw)
    assert out["impact"] == "Reads any file."
    assert out["mitigation"] == "Confine the path."
    assert out["cvss"] == "CVSS:3.1/AV:N"
    # an explicit value is never overwritten; a clean dict is returned as is
    kept = repair_leaked_params({"impact": 'a</impact><parameter name="cvss">x', "cvss": "mine"})
    assert kept["cvss"] == "mine" and kept["impact"] == "a"
    clean = {"impact": "plain"}
    assert repair_leaked_params(clean) is clean


def test_validation_trail_credits_the_validator(tmp_path):
    from app import orchestration

    base = str(tmp_path)
    row = knowledge.write_finding(base, {"title": "sqli", "severity": "high", "detail": "d",
                                         "source_session_id": "researcher-1"})
    _, _, val, _ = orchestration.make_callbacks(base, session_id="validator-9")
    ev = knowledge.write_data(base, kind="evidence", title="proof", body="GET http://t/ -> 200 leaked",
                              location="", tags=[], source_role="validator")
    out = val({"id": row["id"], "status": "validated", "evidence_id": ev["id"], "reproduction": "Setup: x Run: y"})
    assert out["validations"][-1]["by"] == "validator-9"
