"""Sandboxed Claude workers authenticate with a long-lived token / API key, never the mounted login file
(app/claude_auth.py, sandbox.CliPlan, claude_sandbox.SandboxedCLITransport, preflight). Fake docker only."""

from __future__ import annotations

import json
import logging
import os
import types

import pytest

from app import claude_auth, envguard, preflight, sandbox
from app.state import PENTESTS

TOKEN = "test-not-a-real-token"
CREDS_FILE = "/.claude/.credentials.json"


class FakeRun:
    def __init__(self):
        self.calls: list[list[str]] = []

    def __call__(self, argv, **kw):
        self.calls.append(list(argv))
        sub = argv[1] if len(argv) > 1 else ""
        rc = 1 if sub == "inspect" else 0
        out = "27.0.1" if sub == "version" else ("cid\n" if sub == "run" else "")
        return types.SimpleNamespace(returncode=rc, stdout=out, stderr="" if rc == 0 else "no such container")

    def runs(self) -> list[list[str]]:
        return [c for c in self.calls if c[1] == "run"]


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    monkeypatch.setattr(envguard, "_STASH", {})
    for k in ("CLAUDE_CODE_OAUTH_TOKEN", "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_USE_BEDROCK",
              "CLAUDE_CODE_USE_VERTEX", "SONATA_CLAUDE_TOKEN_FILE", "SONATA_SANDBOX_CREDS_CLAUDE",
              "SONATA_SANDBOX_CREDS"):
        monkeypatch.delenv(k, raising=False)
    from app.state import SETTINGS
    monkeypatch.setitem(SETTINGS, "claude", {})  # no stored token (and no fallback to the DB doc)
    monkeypatch.setattr(sandbox, "_docker_bin", lambda: "docker")
    monkeypatch.setattr(sandbox, "_backend_loopback_only", lambda: False)
    sandbox._reset_probe_cache()
    sandbox._SANDBOXES.clear()
    yield
    sandbox._reset_probe_cache()
    sandbox._SANDBOXES.clear()


@pytest.fixture
def home(tmp_path):
    h = tmp_path / "home"
    (h / ".claude").mkdir(parents=True)
    (h / ".claude" / ".credentials.json").write_text('{"claudeAiOauth": {}}')
    (tmp_path / "ws").mkdir(exist_ok=True)
    return h


def _ex(tmp_path, home, run, **kw):
    return sandbox.DockerExecutor("p1", str(tmp_path / "ws"), run=run, docker="docker", platform="linux",
                                  home=home, environ=kw.pop("environ", {}), runtime="", **kw)


def _transport(tmp_path, home, run, env=None, **kw):
    from claude_agent_sdk import ClaudeAgentOptions

    from app import claude_sandbox
    ex = _ex(tmp_path, home, run, **kw)
    plan = sandbox.CliPlan(ex, "claude", str(tmp_path / "ws"))
    opts = ClaudeAgentOptions(cwd=str(tmp_path / "ws"), system_prompt="hello", env=dict(env or {}))
    return claude_sandbox.SandboxedCLITransport(opts, plan), plan


def _mounts(argv: list[str]) -> list[str]:
    return [argv[i + 1] for i, a in enumerate(argv) if a == "-v"]


def _env_names(argv: list[str]) -> list[str]:
    return [argv[i + 1] for i, a in enumerate(argv) if a == "-e"]


# ---- envguard ----
def test_env_token_is_quarantined_and_only_given_to_claude(monkeypatch):
    monkeypatch.setenv("CLAUDE_CODE_OAUTH_TOKEN", TOKEN)
    assert "CLAUDE_CODE_OAUTH_TOKEN" in envguard.quarantine()
    assert "CLAUDE_CODE_OAUTH_TOKEN" not in os.environ
    assert envguard.runtime_auth("claude")["CLAUDE_CODE_OAUTH_TOKEN"] == TOKEN
    for rt in ("codex", "copilot", "cursor"):
        assert "CLAUDE_CODE_OAUTH_TOKEN" not in envguard.runtime_auth(rt)
    assert "CLAUDE_CODE_OAUTH_TOKEN" not in envguard.scrub({**os.environ, "CLAUDE_CODE_OAUTH_TOKEN": TOKEN})
    assert claude_auth.token() == (TOKEN, "env")


# ---- token sources ----
def test_token_sources_first_match_wins(monkeypatch, tmp_path):
    f = tmp_path / "tok"
    f.write_text("file-token-not-real-123\n")
    if os.name == "posix":
        os.chmod(f, 0o600)
    environ = {"SONATA_CLAUDE_TOKEN_FILE": str(f)}
    assert claude_auth.token(settings={}, environ=environ) == ("file-token-not-real-123", "file")
    s = {"claude": {"oauth_token": "settings-token-not-real"}}
    assert claude_auth.token(settings=s, environ=environ) == ("settings-token-not-real", "settings")
    assert claude_auth.token(settings=s, environ={**environ, "CLAUDE_CODE_OAUTH_TOKEN": TOKEN}) == (TOKEN, "env")
    assert claude_auth.token(settings={}, environ={}) == ("", "")
    # the file is read at use time
    f.write_text("rotated-token-not-real-456")
    assert claude_auth.token(settings={}, environ=environ)[0] == "rotated-token-not-real-456"


@pytest.mark.skipif(os.name != "posix", reason="POSIX permission bits")
def test_token_file_too_open_warns(tmp_path, caplog):
    f = tmp_path / "tok"
    f.write_text(TOKEN)
    os.chmod(f, 0o644)
    environ = {"SONATA_CLAUDE_TOKEN_FILE": str(f)}
    with caplog.at_level(logging.WARNING):
        assert claude_auth.token(settings={}, environ=environ) == (TOKEN, "file")
    assert "chmod 600" in caplog.text and TOKEN not in caplog.text
    assert "readable by other users" in claude_auth.status(settings={}, environ=environ)["claude_token_file_warning"]
    os.chmod(f, 0o600)
    assert claude_auth.file_warning(str(f)) == ""


def test_missing_token_file_is_not_a_token(tmp_path):
    environ = {"SONATA_CLAUDE_TOKEN_FILE": str(tmp_path / "nope")}
    assert claude_auth.token(settings={}, environ=environ) == ("", "")
    assert claude_auth.status(settings={}, environ=environ)["claude_token_file_warning"]


def test_decision_matrix():
    s = {"claude": {"oauth_token": "settings-token-not-real"}}
    # API key / gateway / cloud wins, and the token is then not sent at all
    a = claude_auth.sandbox_auth({"ANTHROPIC_API_KEY": "sk-x", "CLAUDE_CODE_OAUTH_TOKEN": TOKEN}, settings=s, environ={})
    assert a.mode == "api_key" and not a.mount and a.apply({"CLAUDE_CODE_OAUTH_TOKEN": TOKEN}) == {}
    assert claude_auth.sandbox_auth({"CLAUDE_CODE_USE_BEDROCK": "1"}, settings={}, environ={}).mode == "api_key"
    assert claude_auth.sandbox_auth({"CLAUDE_CODE_USE_BEDROCK": "0"}, settings={}, environ={}).mode == "none"
    t = claude_auth.sandbox_auth({}, settings=s, environ={})
    assert t.mode == "token" and t.source == "settings" and not t.mount
    assert t.apply({"X": "1"}) == {"X": "1", "CLAUDE_CODE_OAUTH_TOKEN": "settings-token-not-real"}
    assert "settings-token-not-real" not in repr(t)
    # the escape hatch only applies when there is no token / key
    assert claude_auth.sandbox_auth({}, settings=s, environ={"SONATA_SANDBOX_CREDS_CLAUDE": "mount"}).mode == "token"
    m = claude_auth.sandbox_auth({}, settings={}, environ={"SONATA_SANDBOX_CREDS_CLAUDE": "mount"})
    assert m.mode == "mount" and m.mount and m.refusal is None
    n = claude_auth.sandbox_auth({}, settings={}, environ={})
    assert n.mode == "none" and n.refusal and "claude setup-token" in n.refusal
    assert claude_auth.sandbox_auth({}, settings={}, environ={"SONATA_SANDBOX_CREDS_CLAUDE": "none"}).refusal
    assert claude_auth.sandbox_auth({}, settings={}, environ={"SONATA_SANDBOX_CREDS": "none",
                                                              "SONATA_SANDBOX_CREDS_CLAUDE": "mount"}).refusal


# ---- the sandboxed transport ----
def test_token_worker_gets_no_credential_mount_and_the_token_by_name_only(tmp_path, home, monkeypatch, caplog):
    from app.state import SETTINGS
    monkeypatch.setitem(SETTINGS, "claude", {"oauth_token": TOKEN})  # from the secret store (not the env)
    run = FakeRun()
    with caplog.at_level(logging.DEBUG):
        t, plan = _transport(tmp_path, home, run)
        assert t._auth.mode == "token" and plan.mount_creds is False
        assert t._options.env["CLAUDE_CODE_OAUTH_TOKEN"] == TOKEN  # the docker client's env (SDK: options.env)
        plan.ensure()
        argv = t._build_command()
    run_argv = run.runs()[-1]
    assert not any(CREDS_FILE in m for m in _mounts(run_argv))
    assert _mounts(run_argv) == [f"{os.path.normpath(str(tmp_path / 'ws'))}:/workspace"]
    assert "CLAUDE_CODE_OAUTH_TOKEN" in _env_names(argv)
    everything = json.dumps([run.calls, argv])
    assert TOKEN not in everything and TOKEN not in caplog.text
    # defence in depth: a stale login file in the CLI home is removed before the CLI starts
    wrapper = argv[argv.index("-c") + 1]
    assert f'rm -f "{sandbox.SANDBOX_HOME}{CREDS_FILE}"' in wrapper


def test_api_key_worker_avoids_the_mount_and_does_not_forward_the_token(tmp_path, home, monkeypatch):
    monkeypatch.setenv("CLAUDE_CODE_OAUTH_TOKEN", TOKEN)
    run = FakeRun()
    t, plan = _transport(tmp_path, home, run, env={"ANTHROPIC_API_KEY": "sk-gateway-not-real",
                                                   "ANTHROPIC_BASE_URL": "https://gw.example"})
    assert t._auth.mode == "api_key" and "CLAUDE_CODE_OAUTH_TOKEN" not in t._options.env
    plan.ensure()
    argv = t._build_command()
    assert not any(CREDS_FILE in m for m in _mounts(run.runs()[-1]))
    names = _env_names(argv)
    assert "ANTHROPIC_API_KEY" in names and "CLAUDE_CODE_OAUTH_TOKEN" not in names


def test_no_token_refuses_and_starts_nothing(tmp_path, home):
    run = FakeRun()
    with pytest.raises(sandbox.SandboxError) as ei:
        _transport(tmp_path, home, run)
    assert "claude setup-token" in str(ei.value) and "CLAUDE_CODE_OAUTH_TOKEN" in str(ei.value)
    assert run.runs() == [] and not any(c[1] == "exec" for c in run.calls)
    # the plan-level path (no transport) refuses the same way
    plan = sandbox.CliPlan(_ex(tmp_path, home, run), "claude", str(tmp_path / "ws"))
    with pytest.raises(sandbox.SandboxError):
        plan.ensure()
    assert run.runs() == []


def test_transport_for_refusal_surfaces_through_the_adapter_entry(tmp_path, home):
    from claude_agent_sdk import ClaudeAgentOptions

    from app import claude_sandbox
    ws = tmp_path / "ws"
    PENTESTS["cda"] = {"id": "cda", "working_dir": str(ws), "sandbox": "docker"}
    try:
        with pytest.raises(sandbox.SandboxError):
            claude_sandbox.transport_for(ClaudeAgentOptions(cwd=str(ws)), "cda")
        PENTESTS["cda"]["sandbox"] = "off"  # host runs are unchanged: no token needed
        assert claude_sandbox.transport_for(ClaudeAgentOptions(cwd=str(ws)), "cda") is None
    finally:
        PENTESTS.pop("cda", None)


def test_mount_escape_hatch_restores_the_readonly_login_mount(tmp_path, home, monkeypatch):
    monkeypatch.setenv("SONATA_SANDBOX_CREDS_CLAUDE", "mount")
    run = FakeRun()
    t, plan = _transport(tmp_path, home, run, environ={"SONATA_SANDBOX_CREDS_CLAUDE": "mount"})
    assert t._auth.mode == "mount" and plan.mount_creds is True and plan.pre == ""
    plan.ensure()
    assert any(m.endswith(sandbox.SANDBOX_HOME + CREDS_FILE + ":ro") for m in _mounts(run.runs()[-1]))
    assert sandbox.credential_mounts("claude", home=home, environ={"SONATA_SANDBOX_CREDS_CLAUDE": "mount"})


def test_switching_to_a_token_drops_an_existing_login_mount(tmp_path, home):
    run = FakeRun()
    ex = _ex(tmp_path, home, run)
    ex.ensure_worker("claude")  # an old container with the login mount
    assert any(CREDS_FILE in m for m in _mounts(run.runs()[-1]))
    ex.ensure_worker("claude", mount=False)
    assert len(run.runs()) == 2 and not any(CREDS_FILE in m for m in _mounts(run.runs()[-1]))


def test_full_control_uses_the_env_token_as_root(tmp_path, home, monkeypatch):
    monkeypatch.setenv("CLAUDE_CODE_OAUTH_TOKEN", TOKEN)
    run = FakeRun()
    t, plan = _transport(tmp_path, home, run, full_control=True)
    plan.ensure()
    argv = t._build_command()
    run_argv = run.runs()[-1]
    assert "sonata.full_control=1" in run_argv and not any(CREDS_FILE in m for m in _mounts(run_argv))
    assert argv[argv.index("exec") + 1:argv.index("exec") + 4] == ["-i", "-u", "0:0"]
    assert f"HOME={sandbox.SANDBOX_HOME}" in argv and "CLAUDE_CODE_OAUTH_TOKEN" in _env_names(argv)
    assert f'rm -f "{sandbox.SANDBOX_HOME}{CREDS_FILE}"' in argv[argv.index("-c") + 1]
    assert TOKEN not in json.dumps([run.calls, argv])


def test_host_runs_never_get_a_stored_token(monkeypatch):
    from app.state import SETTINGS
    monkeypatch.setitem(SETTINGS, "claude", {"oauth_token": TOKEN})
    assert "CLAUDE_CODE_OAUTH_TOKEN" not in envguard.runtime_auth("claude")


# ---- preflight / API views ----
def _sbx(tmp_path, **over):
    return {"id": "sbx-claude-auth", "mode": "pentest", "working_dir": str(tmp_path), "sandbox": "docker",
            "sandbox_image": "sonata-worker", "agents": [{"role": "code-analysis", "runtime": "claude"}], **over}


def test_preflight_error_without_token_info_with_it(tmp_path, monkeypatch):
    kw = dict(which=lambda c: None, login=lambda rt: "no-cli", providers=[])
    out = preflight.check_runtimes(_sbx(tmp_path), **kw)
    err = [c for c in out if c["id"] == "runtimes.claude_sandbox_auth"]
    assert err and err[0]["level"] == "error" and "claude setup-token" in err[0]["detail"]
    monkeypatch.setenv("CLAUDE_CODE_OAUTH_TOKEN", TOKEN)
    out = preflight.check_runtimes(_sbx(tmp_path), **kw)
    ok = [c for c in out if c["id"] == "runtimes.claude_sandbox_auth"]
    assert ok and ok[0]["level"] == "info" and not any(c["level"] == "error" for c in out)
    assert TOKEN not in json.dumps(out)
    # host runs: no Claude token check at all
    out = preflight.check_runtimes(_sbx(tmp_path, sandbox="off"), which=lambda c: "/bin/claude",
                                   login=lambda rt: "ok", providers=[])
    assert not any(c["id"] == "runtimes.claude_sandbox_auth" for c in out)


def test_preflight_gateway_seats_need_no_token(tmp_path):
    p = _sbx(tmp_path, agents=[{"role": "code-analysis", "runtime": "claude", "provider_id": "gw"}])
    out = preflight.check_claude_sandbox_auth(p, gateway=lambda pid: {"api_key": "k"} if pid == "gw" else None)
    assert out[0]["level"] == "info"


def test_backends_report_token_presence_only(monkeypatch):
    monkeypatch.setenv("CLAUDE_CODE_OAUTH_TOKEN", TOKEN)
    monkeypatch.setattr(sandbox, "available", lambda *a, **k: False)
    b = sandbox.backends()
    assert b["claude_token_set"] is True and b["claude_token_source"] == "env"
    assert TOKEN not in json.dumps(b)


def test_settings_api_seals_the_token_and_never_returns_it():
    from fastapi.testclient import TestClient

    from app import secret_store
    from app.db import db
    from app.main import app
    with TestClient(app) as c:
        r = c.put("/api/settings", json={"claude": {"oauth_token": TOKEN}})
        assert r.status_code == 200 and TOKEN not in r.text
        assert r.json()["claude"]["oauth_token_set"] is True and r.json()["claude"]["token_source"] == "settings"
        assert TOKEN not in c.get("/api/settings").text
        row = db._conn.execute("SELECT data FROM docs WHERE collection='settings' AND id='singleton'").fetchone()
        raw = json.loads(row[0])["claude"]["oauth_token"]
        if secret_store.active_backend():
            assert secret_store.is_protected(raw) and TOKEN not in row[0]
        assert claude_auth.token()[0] == TOKEN
        # a missing value keeps it; a bad value is refused without being echoed
        assert c.put("/api/settings", json={"claude": {}}).json()["claude"]["oauth_token_set"] is True
        bad = c.put("/api/settings", json={"claude": {"oauth_token": "has a space-not-real-token"}})
        assert bad.status_code == 422 and "has a space" not in bad.text
        # "" removes it
        r = c.put("/api/settings", json={"claude": {"oauth_token": ""}})
        assert r.json()["claude"]["oauth_token_set"] is False and claude_auth.token() == ("", "")


def test_secret_store_seals_the_claude_block():
    from app import secret_store
    doc = {"claude": {"oauth_token": TOKEN}}
    stored = secret_store.seal_doc("settings", "claude-test", doc)
    if secret_store.active_backend():
        assert TOKEN not in json.dumps(stored)
    opened, _ = secret_store.open_doc("settings", "claude-test", json.loads(json.dumps(stored)))
    assert opened["claude"]["oauth_token"] == TOKEN
    secret_store.forget_doc("settings", "claude-test")

