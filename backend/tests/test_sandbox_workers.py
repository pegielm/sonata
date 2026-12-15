"""Sandboxed workers (app/sandbox.py second half, claude_sandbox.py, the adapters' launch paths, sandbox_api,
doctor) — driven entirely by FAKE docker runners: Docker and the agent CLIs are never invoked."""

from __future__ import annotations

import asyncio
import os
import types

import pytest

from app import sandbox
from app.state import PENTESTS


class FakeRun:
    """subprocess.run stand-in answering by docker sub-command."""

    def __init__(self, *, inspect_rc=1, inspect_out="", version_rc=0, image_rc=0):
        self.calls: list[list[str]] = []
        self.inspect_rc, self.inspect_out, self.version_rc, self.image_rc = inspect_rc, inspect_out, version_rc, image_rc

    def __call__(self, argv, **kw):
        self.calls.append(list(argv))
        sub = argv[1] if len(argv) > 1 else ""
        rc, out = 0, ""
        if sub == "version":
            rc, out = self.version_rc, ("27.0.1" if self.version_rc == 0 else "")
        elif sub == "inspect":
            rc, out = self.inspect_rc, self.inspect_out
        elif sub == "image":
            rc = self.image_rc
        elif sub == "run":
            out = "cid\n"
        return types.SimpleNamespace(returncode=rc, stdout=out, stderr="" if rc == 0 else "boom")

    def subs(self) -> list[str]:
        return [c[1] for c in self.calls]


@pytest.fixture(autouse=True)
def _clean():
    sandbox._reset_probe_cache()
    sandbox._SANDBOXES.clear()
    sandbox._WORKERS.clear()
    yield
    sandbox._reset_probe_cache()
    sandbox._SANDBOXES.clear()
    sandbox._WORKERS.clear()


def _ex(tmp_path, run=None, **kw) -> sandbox.DockerExecutor:
    return sandbox.DockerExecutor("p1", str(tmp_path / "ws"), run=run or FakeRun(), docker="docker",
                                  platform="linux", home=kw.pop("home", tmp_path / "home"),
                                  environ=kw.pop("environ", {}), **kw)


def _home(tmp_path):
    h = tmp_path / "home"
    (h / ".claude").mkdir(parents=True)
    (h / ".claude" / ".credentials.json").write_text("{}")
    (h / ".codex").mkdir()
    (h / ".codex" / "auth.json").write_text("{}")
    (tmp_path / "ws").mkdir(exist_ok=True)
    return h


@pytest.fixture
def pentest(tmp_path, monkeypatch):
    # The Linux-engine tool-bridge limit (codex/cursor not containerizable with a loopback-bound backend on a
    # Linux host) is covered in test_isolation_choice; here the adapters' container path is tested on any OS.
    monkeypatch.setattr(sandbox, "_backend_loopback_only", lambda: False)
    ws = tmp_path / "ws"
    ws.mkdir(exist_ok=True)
    PENTESTS["sbw"] = {"id": "sbw", "working_dir": str(ws), "sandbox": "docker"}
    yield PENTESTS["sbw"]
    PENTESTS.pop("sbw", None)


# ---- credential mounts / run argv safety ----
def test_credential_mounts_are_files_only_readonly_and_per_runtime(tmp_path):
    home = _home(tmp_path)
    assert sandbox.credential_mounts("claude", home=home, environ={}) == [
        (str(home / ".claude" / ".credentials.json"), sandbox.SANDBOX_HOME + "/.claude/.credentials.json")]
    assert sandbox.credential_mounts("copilot", home=home, environ={}) == []  # env tokens only
    assert sandbox.credential_mounts("claude", home=home, environ={"SONATA_SANDBOX_CREDS": "none"}) == []
    assert sandbox.credential_mounts("claude", home=home, environ={"SONATA_SANDBOX_CREDS_CLAUDE": "none"}) == []
    # unsafe overrides are ignored: parent escapes, a directory, the home itself, the docker socket
    bad = {"SONATA_SANDBOX_CREDS_CLAUDE": "../x,.claude,.,/,.docker.sock"}
    assert sandbox.credential_mounts("claude", home=home, environ=bad) == []

    ex = _ex(tmp_path, home=home)
    ex._cred_runtimes.add("claude")
    argv = ex.run_argv()
    vols = [argv[i + 1] for i, a in enumerate(argv) if a == "-v"]
    assert vols[0] == f"{os.path.normpath(str(tmp_path / 'ws'))}:/workspace"
    assert vols[1].endswith(":" + sandbox.SANDBOX_HOME + "/.claude/.credentials.json:ro")
    assert len(vols) == 2  # codex's auth.json is NOT mounted: no codex worker registered
    assert not any("docker.sock" in a for a in argv)


@pytest.mark.parametrize("bad", [
    ["-v", "/var/run/docker.sock:/var/run/docker.sock"],
    ["-v", "//./pipe/docker_engine://./pipe/docker_engine"],
    ["-v", "/etc/x:/etc/x"],          # writable non-workspace mount
    ["-v", "/srv/other:/workspace"],  # something else at /workspace
    ["--privileged"],
    ["--pid", "host"],
    ["--mount", "type=bind,src=/,dst=/h"],
])
def test_never_mounts_docker_socket_or_widens(tmp_path, bad):
    ws = str(tmp_path)
    with pytest.raises(sandbox.SandboxError):
        sandbox.assert_safe_run_argv(["docker", "run", "-v", f"{ws}:/workspace", *bad, "img"], ws)


def test_home_dir_itself_is_never_mounted(tmp_path):
    with pytest.raises(sandbox.SandboxError):
        sandbox.assert_safe_run_argv(["docker", "run", "-v", f"{tmp_path}:/home/sonata:ro"], str(tmp_path / "w"),
                                     home=tmp_path)


def test_readonly_root_setting(tmp_path):
    assert "--read-only" not in _ex(tmp_path).run_argv()  # default off
    argv = _ex(tmp_path, readonly_root=True).run_argv()
    assert "--read-only" in argv
    assert [argv[i + 1].split(":")[0] for i, a in enumerate(argv) if a == "--tmpfs"] == ["/tmp", sandbox.SANDBOX_HOME]
    assert argv[argv.index("--init")] == "--init"


def test_new_runtime_credential_mount_recreates_container(tmp_path):
    home = _home(tmp_path)
    run = FakeRun(inspect_rc=1)
    ex = _ex(tmp_path, run=run, home=home)
    ex.ensure()  # own-loop use: no credential mounts
    assert run.subs().count("run") == 1
    first = [c for c in run.calls if c[1] == "run"][0]
    assert not any(a.endswith(":ro") for a in first)
    ex.ensure_worker("copilot")  # no mounts needed → reuse, no recreate
    assert run.subs().count("run") == 1
    run.inspect_rc, run.inspect_out = 0, f"true|{ex.image}|bridge|stale-label\n"
    ex.ensure_worker("claude")  # needs a credential mount → recreated with it
    assert run.subs().count("run") == 2 and "rm" in run.subs()
    last = [c for c in run.calls if c[1] == "run"][-1]
    assert any(a.endswith("/.claude/.credentials.json:ro") for a in last)


# ---- CLI exec argv / env per runtime ----
def test_cli_exec_argv_streams_stdin_records_pgid_and_scopes_env(tmp_path):
    ex = _ex(tmp_path)
    env = {"ANTHROPIC_API_KEY": "sk-ant", "OPENAI_API_KEY": "sk-oai", "CURSOR_API_KEY": "cur",
           "CLAUDE_CODE_ENTRYPOINT": "sdk-py", "CLAUDE_CODE_GIT_BASH_PATH": r"C:\Git\bin\bash.exe",
           "HTTPS_PROXY": "http://p:3128", "SOME_HOST_VAR": "x", "GH_TOKEN": "gh"}
    ws = os.path.normpath(str(tmp_path / "ws"))
    argv, exec_id = ex.cli_exec_argv("claude", ["claude", "--system-prompt", f"work in {ws}"], ws, env)
    assert argv[:6] == ["docker", "exec", "-i", "-w", "/workspace", "-e"]
    assert argv[6] == f"HOME={sandbox.SANDBOX_HOME}"
    names = [argv[i + 1] for i, a in enumerate(argv) if a == "-e"][1:]
    assert set(names) == {"ANTHROPIC_API_KEY", "CLAUDE_CODE_ENTRYPOINT", "HTTPS_PROXY"}
    assert "sk-ant" not in " ".join(argv)  # by name only
    i = argv.index("sonata-p1")
    assert argv[i + 1:i + 5] == ["setsid", "-w", "sh", "-c"] and f"/tmp/.sonata/{exec_id}.pid" in argv[i + 5]
    assert argv[i + 6:] == ["sonata-cli", "claude", "--system-prompt", "work in /workspace"]

    def names_for(rt):
        av = ex.cli_exec_argv(rt, [rt], ws, env)[0]
        return [av[j + 1] for j, a in enumerate(av) if a == "-e"]

    codex = names_for("codex")
    assert "OPENAI_API_KEY" in codex and "ANTHROPIC_API_KEY" not in codex and "CURSOR_API_KEY" not in codex
    cur = names_for("cursor")
    assert "CURSOR_API_KEY" in cur and "OPENAI_API_KEY" not in cur
    cop = names_for("copilot")
    assert "GH_TOKEN" in cop and "ANTHROPIC_API_KEY" not in cop


def test_cli_plan_kill_targets_recorded_process_groups(tmp_path):
    run = FakeRun()
    plan = sandbox.CliPlan(_ex(tmp_path, run=run), "codex", str(tmp_path / "ws"))
    _, a = plan.argv(["codex"])
    _, b = plan.argv(["codex"])
    plan.kill()
    kills = [c for c in run.calls if c[1] == "exec"]
    assert len(kills) == 2 and f"{a}.pid" in kills[0][-1] and f"{b}.pid" in kills[1][-1]
    assert "kill -KILL -" in kills[0][-1] and plan.exec_ids == []


# ---- launch plan / strict mode ----
def test_worker_plan_containerized_note_and_strict_refusal(tmp_path, pentest):
    ws = pentest["working_dir"]
    assert sandbox.worker_plan({"sandbox": "off"}, "claude", ws).enabled is False
    p = sandbox.worker_plan(pentest, "claude", ws)
    assert p.containerized and "INSIDE the Docker container" in p.note and p.refusal is None
    assert sandbox.worker_plan(pentest, "openai", ws).containerized
    pentest["sandbox_network"] = "none"
    p = sandbox.worker_plan(pentest, "codex", ws)
    assert not p.containerized and p.refusal is None and "run on the HOST" in p.note
    pentest["sandbox_strict"] = True
    p = sandbox.worker_plan(pentest, "codex", ws)
    assert p.refusal and "REFUSED (sandbox_strict)" in p.refusal
    with pytest.raises(sandbox.SandboxError, match="sandbox_strict"):
        sandbox.cli_plan_for("sbw", "codex", ws)
    pentest["sandbox_network"] = "bridge"
    p = sandbox.worker_plan(pentest, "cursor", str(tmp_path))  # cwd outside the mount
    assert p.refusal and "outside the mounted pentest workspace" in p.refusal
    assert sandbox.worker_plan(pentest, "claude", ws, environ={"SONATA_SANDBOX_NATIVE_CLAUDE": "off"}).refusal


def test_strict_refusal_at_launch_starts_nothing(tmp_path, pentest, monkeypatch):
    from app import orchestration

    pentest.update(sandbox_network="none", sandbox_strict=True)
    events = []

    async def pub(e):
        events.append(e)

    monkeypatch.setattr(orchestration.bus, "publish", pub)
    monkeypatch.setattr(orchestration, "register_live", lambda a: pytest.fail("must not register an agent"))
    res = asyncio.run(orchestration.launch_agent(pentest, role_key="planner", runtime="cursor"))
    assert "sandbox_strict" in res["error"]
    assert any(e["kind"] == "error" and "sandbox_strict" in e["message"] for e in events)


# ---- adapters: bridge URL + launch argv ----
def test_cursor_bridge_url_and_argv_in_container(tmp_path, pentest, monkeypatch):
    from app import cursor_adapter as ca

    monkeypatch.setattr(sandbox, "_docker_bin", lambda: "docker")
    tools = os.path.join(pentest["working_dir"], "outputs", ".tools")
    agent = ca.CursorAgent("s-cur", lambda e: None, system_prompt="x", model=None, cwd=pentest["working_dir"],
                           pentest_id="sbw", tools_dir=tools, record_data=lambda e: e)
    assert agent._sbx is not None and agent._prefix == ["cursor-agent"]
    agent._write_helper()
    src = open(agent._helper_path, encoding="utf-8").read()
    assert 'URL = "http://host.docker.internal:' in src and "/api/session/s-cur/agent-tool" in src
    argv, _ = agent._sbx.argv(agent._prefix + ["-p", f'python "{agent._helper_path}"'])
    assert argv[-2:] == ["-p", 'python "/workspace/outputs/.tools/s-cur/run.py"']
    pentest["sandbox_network"] = "host"
    agent2 = ca.CursorAgent("s-cur2", lambda e: None, system_prompt="x", model=None, cwd=pentest["working_dir"],
                            pentest_id="sbw", tools_dir=tools, record_data=lambda e: e)
    agent2._write_helper()
    assert 'URL = "http://127.0.0.1:' in open(agent2._helper_path, encoding="utf-8").read()


def test_codex_launch_args_override(tmp_path, pentest, monkeypatch):
    pytest.importorskip("openai_codex")
    from app import codex_adapter as cx

    monkeypatch.setattr(sandbox, "_docker_bin", lambda: "docker")
    monkeypatch.setattr(sandbox.DockerExecutor, "ensure_worker", lambda self, rt: None)
    agent = cx.CodexAgent("s-cdx", lambda e: None, system_prompt="x", model=None, cwd=pentest["working_dir"],
                          pentest_id="sbw", tools_dir=os.path.join(pentest["working_dir"], ".t"))
    cfg = asyncio.run(agent._codex_config())
    args = list(cfg.launch_args_override)
    assert args[:3] == ["docker", "exec", "-i"] and args[-4:] == ["codex", "app-server", "--listen", "stdio://"]
    assert agent._sbx.container_cwd() == "/workspace"
    assert agent._cpath(f"see {pentest['working_dir']}") == "see /workspace"


def test_claude_transport_wraps_sdk_command(tmp_path, pentest, monkeypatch):
    from claude_agent_sdk import ClaudeAgentOptions

    from app import claude_sandbox

    monkeypatch.setattr(sandbox, "_docker_bin", lambda: "docker")
    monkeypatch.setenv("CLAUDE_CODE_OAUTH_TOKEN", "test-not-a-real-token")  # sandboxed Claude needs a token / key
    opts = ClaudeAgentOptions(cwd=pentest["working_dir"], system_prompt="hello")
    t = claude_sandbox.transport_for(opts, "sbw")
    assert isinstance(t, claude_sandbox.SandboxedCLITransport)
    cmd = t._build_command()
    i = cmd.index("sonata-cli")
    assert cmd[:3] == ["docker", "exec", "-i"] and cmd[i + 1] == "claude" and "--output-format" in cmd[i + 2:]
    assert claude_sandbox.transport_for(opts, None) is None  # no pentest → SDK default transport
    PENTESTS["sbw"]["sandbox"] = "off"
    assert claude_sandbox.transport_for(opts, "sbw") is None
    ws = pentest["working_dir"]
    host = ws.replace("\\", "/") if os.name == "nt" else ws
    m = claude_sandbox.map_strings({"a": ["/workspace/x"], "b": 1}, t._plan.to_host)
    assert m == {"a": [f"{host}/x"], "b": 1}


def test_adapter_fails_closed_when_docker_missing(tmp_path, pentest, monkeypatch):
    from app import cursor_adapter as ca

    monkeypatch.setattr(sandbox, "_docker_bin", lambda: None)
    events = []

    async def pub(e):
        events.append(e)

    spawned = []

    async def fake_exec(*a, **k):
        spawned.append(a)
        raise AssertionError("nothing may be spawned")

    monkeypatch.setattr(ca.asyncio, "create_subprocess_exec", fake_exec)
    agent = ca.CursorAgent("s-cur3", pub, system_prompt="x", model=None, cwd=pentest["working_dir"],
                           pentest_id="sbw")
    asyncio.run(agent._run_turn("hi"))
    assert spawned == [] and any(e["kind"] == "error" and "REFUSED" in e["message"] for e in events)


# ---- own-loop containment ----
def test_own_loop_guard(tmp_path, pentest):
    ws = pentest["working_dir"]
    g = sandbox.own_loop_guard
    assert g(None, ws, "read_file", {"path": "/etc/passwd"}) is None  # no pentest → untouched
    out = g("sbw", ws, "write_file", {"path": str(tmp_path / "outside.txt")})
    assert out and "outside the workspace" in out and "[sandbox]" in out
    assert g("sbw", ws, "list_dir", {"path": "../"}) is not None
    args = {"path": "/workspace/outputs/a.txt"}
    assert g("sbw", ws, "read_file", args) is None
    assert args["path"] == os.path.join(ws, "outputs", "a.txt")  # container path → host path of the mount
    assert g("sbw", ws, "grep", {"path": "."}) is None
    assert g("sbw", ws, "browser", {}) == sandbox.BROWSER_REFUSAL
    assert g("sbw", ws, "web_fetch", {"url": "http://x"}) is None  # bridge: sent from the host process
    pentest["sandbox_network"] = "none"
    assert "sandbox_network='none'" in g("sbw", ws, "web_fetch", {"url": "http://x"})
    assert "Nothing was sent" in g("sbw", ws, "http_request", {"url": "http://x"})
    pentest["sandbox"] = "off"
    assert g("sbw", ws, "write_file", {"path": str(tmp_path / "outside.txt")}) is None  # unchanged when off


def test_http_request_and_browser_refused_on_every_runtime(tmp_path, pentest):
    from app import agent_http, browser_tool

    pentest["sandbox_network"] = "none"
    out = asyncio.run(agent_http.run({"url": "http://t/"}, session_id="s", pentest_id="sbw",
                                     cwd=pentest["working_dir"], approve=None))
    assert out.startswith("REFUSED") and "Nothing was sent" in out
    out = asyncio.run(browser_tool.run({"action": "goto", "url": "http://t/"}, session_id="s", pentest_id="sbw",
                                       cwd=pentest["working_dir"], approve=None))
    assert out == sandbox.BROWSER_REFUSAL


# ---- API + doctor ----
def test_sandbox_api_status_and_stop(tmp_path, pentest, monkeypatch):
    from fastapi.testclient import TestClient

    from app import live_agents
    from app.main import app

    monkeypatch.setattr(sandbox, "available", lambda *a, **k: False)
    monkeypatch.setattr(sandbox, "unavailable_reason", lambda: "the `docker` CLI is not on PATH")
    sandbox.record_worker("sbw", "w1", sandbox.WorkerPlan("claude", True, True, note="in container"))
    sandbox.record_worker("sbw", "gone", sandbox.WorkerPlan("cursor", True, False, note="host"))
    live_agents._REGISTRY["w1"] = types.SimpleNamespace(pentest_id="sbw")
    try:
        with TestClient(app) as c:
            r = c.get("/api/pentests/sbw/sandbox").json()
            assert r["mode"] == "docker" and r["strict"] is False and r["available"] is False
            assert "docker" in r["reason"]
            assert r["container"] == {"name": "sonata-sbw", "state": "absent", "image": sandbox.DEFAULT_IMAGE,
                                      "network": "bridge", "started_at": None}
            assert r["workers"] == [{"session_id": "w1", "runtime": "claude", "containerized": True,
                                     "note": "in container"}]
            assert c.post("/api/pentests/sbw/sandbox/stop").status_code == 409  # an agent is running
            assert c.post("/api/pentests/sbw/sandbox/stop?force=true").json()["stopped"] is False
            assert c.get("/api/pentests/nope/sandbox").status_code == 404
    finally:
        live_agents._REGISTRY.pop("w1", None)


def test_container_status_parsing(tmp_path):
    run = FakeRun(inspect_rc=0, inspect_out="running|sonata-worker|bridge|2026-11-30T10:00:00Z\n")
    assert _ex(tmp_path, run=run).status() == {"name": "sonata-p1", "state": "running", "image": "sonata-worker",
                                              "network": "bridge", "started_at": "2026-11-30T10:00:00Z",
                                              "full_control": False}
    run.inspect_out = "exited|img|none|x"
    assert _ex(tmp_path, run=run).status()["state"] == "exited"
    run.inspect_rc = 1
    assert _ex(tmp_path, run=run).status()["state"] == "absent"


def test_doctor_sandbox_check():
    from app import doctor

    assert doctor.check_sandbox(which=lambda n: None).status == doctor.WARN
    c = doctor.check_sandbox(which=lambda n: "docker", run=FakeRun(image_rc=1), image="sonata-worker")
    assert c.status == doctor.WARN and "not present" in c.detail and "--target worker" in c.hint
    c = doctor.check_sandbox(which=lambda n: "docker", run=FakeRun(version_rc=1))
    assert c.status == doctor.WARN and "not reachable" in c.detail
    c = doctor.check_sandbox(which=lambda n: "docker", run=FakeRun(), image="sonata-worker")
    assert c.status == doctor.OK and "sonata-worker" in c.detail
