"""C6: backend secrets never reach an agent's environment (envguard + the runtime adapters)."""

from __future__ import annotations

import os

import pytest

from app import envguard, secret_store


@pytest.fixture(autouse=True)
def _clean_stash(monkeypatch):
    monkeypatch.setattr(envguard, "_STASH", {})


def test_quarantine_moves_secrets_out_of_os_environ(monkeypatch):
    monkeypatch.setenv("SONATA_TOKEN", "tok")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-openai")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant")
    monkeypatch.setenv("GITHUB_TOKEN", "ghp")
    monkeypatch.setenv("SOME_SERVICE_SECRET", "s")
    monkeypatch.setenv("PATH_LIKE_SETTING", "keep")
    moved = envguard.quarantine()
    for k in ("SONATA_TOKEN", "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GITHUB_TOKEN", "SOME_SERVICE_SECRET"):
        assert k in moved and k not in os.environ
        assert envguard.getenv(k)
    assert os.environ["PATH_LIKE_SETTING"] == "keep"
    assert envguard.quarantine() == []  # idempotent


def test_runtime_auth_is_per_runtime_and_never_the_api_token(monkeypatch):
    for k, v in {"SONATA_TOKEN": "tok", "OPENAI_API_KEY": "sk-o", "ANTHROPIC_API_KEY": "sk-a",
                 "GH_TOKEN": "gh", "CURSOR_API_KEY": "cur", "AWS_SECRET_ACCESS_KEY": "aws"}.items():
        monkeypatch.setenv(k, v)
    envguard.quarantine()
    assert envguard.runtime_auth("claude") == {"ANTHROPIC_API_KEY": "sk-a"}
    assert envguard.runtime_auth("codex") == {"OPENAI_API_KEY": "sk-o"}
    assert envguard.runtime_auth("copilot") == {"GH_TOKEN": "gh"}
    assert envguard.runtime_auth("cursor") == {"CURSOR_API_KEY": "cur"}
    assert envguard.runtime_auth("unknown") == {}
    for rt in ("claude", "codex", "copilot", "cursor"):
        env = envguard.runtime_env(rt)
        assert "SONATA_TOKEN" not in env and "AWS_SECRET_ACCESS_KEY" not in env
        others = {"claude": "ANTHROPIC_API_KEY", "codex": "OPENAI_API_KEY", "cursor": "CURSOR_API_KEY"}
        assert not any(v in env for r, v in others.items() if r != rt)
    monkeypatch.setenv("CLAUDE_CODE_USE_BEDROCK", "1")
    assert envguard.runtime_auth("claude")["AWS_SECRET_ACCESS_KEY"] == "aws"


def test_env_secret_reference_still_resolves_after_quarantine(monkeypatch):
    monkeypatch.setenv("MY_PROVIDER_KEY", "v1")
    envguard.quarantine()
    assert "MY_PROVIDER_KEY" not in os.environ
    assert secret_store.resolve("env:MY_PROVIDER_KEY") == "v1"


def test_claude_options_env(monkeypatch, tmp_path):
    from app import claude_adapter

    monkeypatch.setenv("SONATA_TOKEN", "tok")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-o")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-a")
    envguard.quarantine()
    # the scrub is set only where the CLI's sandbox can start (bwrap + socat on Linux) — see test_env_scrub.py
    monkeypatch.setattr(claude_adapter, "subprocess_scrub_support", lambda **_k: (True, ""))

    async def pub(_e):
        return None

    opts = claude_adapter.build_options("s-env", pub, system_prompt="x", model=None, cwd=str(tmp_path),
                                        pentest_id=None)
    assert opts.env["ANTHROPIC_API_KEY"] == "sk-a"
    assert opts.env["CLAUDE_CODE_SUBPROCESS_ENV_SCRUB"] == "1"
    assert "SONATA_TOKEN" not in opts.env and "OPENAI_API_KEY" not in opts.env
    # what the SDK actually spawns: os.environ overlaid with options.env
    spawned = {**os.environ, **opts.env}
    assert "SONATA_TOKEN" not in spawned and "OPENAI_API_KEY" not in spawned


def test_sandbox_forwards_only_the_runtime_key(monkeypatch):
    from app import sandbox

    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-a")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-o")
    monkeypatch.setenv("SONATA_TOKEN", "tok")
    envguard.quarantine()
    ex = sandbox.DockerExecutor.__new__(sandbox.DockerExecutor)
    ex.name = "sonata-x"
    monkeypatch.setattr(ex, "_bin", lambda: "docker", raising=False)
    monkeypatch.setattr(ex, "container_cwd", lambda cwd: "/workspace", raising=False)
    monkeypatch.setattr(ex, "to_container", lambda a: a, raising=False)
    argv, _ = ex.cli_exec_argv("claude", ["claude"])
    names = [argv[i + 1] for i, a in enumerate(argv) if a == "-e"]
    assert "ANTHROPIC_API_KEY" in names and "OPENAI_API_KEY" not in names and "SONATA_TOKEN" not in names
