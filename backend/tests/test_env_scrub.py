"""P1: CLAUDE_CODE_SUBPROCESS_ENV_SCRUB makes the Claude CLI wrap every Bash call in its sandbox; on Linux that
needs bubblewrap + socat, and without them EVERY shell call failed ("Sandbox is required but failed to initialize:
socat not installed"). The scrub is now set only where it can work, with a preflight warning + install hint."""

from __future__ import annotations

from app import claude_adapter as ca
from app import command_policy as cp
from app import preflight


async def _pub(_e):
    return None


def _which(present):
    return lambda name: f"/usr/bin/{name}" if name in present else None


def test_support_matrix():
    assert ca.subprocess_scrub_support(platform="linux", which=_which({"bwrap", "socat"})) == (True, "")
    ok, why = ca.subprocess_scrub_support(platform="linux", which=_which({"bwrap"}))
    assert not ok and "socat" in why and ca.SCRUB_INSTALL_HINT in why
    ok, why = ca.subprocess_scrub_support(platform="linux", which=_which(set()))
    assert not ok and "bwrap" in why and "socat" in why
    assert ca.subprocess_scrub_support(platform="win32", which=_which(set()))[0]
    assert ca.subprocess_scrub_support(platform="darwin", which=_which(set()))[0]


def test_build_options_sets_the_scrub_only_when_supported(tmp_path, monkeypatch):
    monkeypatch.setattr(ca, "subprocess_scrub_support", lambda **_k: (False, "no socat"))
    o = ca.build_options("s1", _pub, system_prompt="", model=None, cwd=str(tmp_path), pentest_id=None)
    assert "CLAUDE_CODE_SUBPROCESS_ENV_SCRUB" not in o.env
    monkeypatch.setattr(ca, "subprocess_scrub_support", lambda **_k: (True, ""))
    o = ca.build_options("s2", _pub, system_prompt="", model=None, cwd=str(tmp_path), pentest_id=None)
    assert o.env["CLAUDE_CODE_SUBPROCESS_ENV_SCRUB"] == "1"


def test_preflight_warns_with_install_hint():
    out = preflight.check_claude_env_scrub(which=_which({"bwrap"}), platform="linux")
    assert len(out) == 1 and out[0]["level"] == "warn" and out[0]["id"] == "runtimes.claude_env_scrub"
    assert "bubblewrap socat" in out[0]["detail"]
    assert preflight.check_claude_env_scrub(which=_which({"bwrap", "socat"}), platform="linux") == []
    assert preflight.check_claude_env_scrub(which=_which(set()), platform="win32") == []


def test_reading_a_runtime_credential_variable_escalates():
    for cmd in ("echo $ANTHROPIC_API_KEY", "echo ${CLAUDE_CODE_OAUTH_TOKEN}", "curl -H \"x: $OPENAI_API_KEY\" x"):
        v = cp.classify(cmd, shell="bash")
        assert v.escalate and "cred-env-dump" in v.rule_ids, cmd
    assert not cp.classify("echo $HOME $PATH", shell="bash").escalate
