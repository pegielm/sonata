"""Execution sandbox (app/sandbox.py) — driven entirely by FAKE subprocess runners (Docker is NOT needed and is
never invoked): command construction, env scrubbing, lazy create/reuse, the timeout/kill path, fail-closed
refusal when Docker is unavailable, path translation, cleanup, and that sandbox=off stays on the host."""

from __future__ import annotations

import asyncio
import os
import subprocess
import types

import pytest

from app import sandbox
from app.state import PENTESTS


class FakeRun:
    """subprocess.run stand-in: records argv/env; answers by the docker sub-command."""

    def __init__(self, *, inspect_rc=1, inspect_out="", run_rc=0, kill_rc=0, restart_rc=0, version_rc=0,
                 kill_raises=None):
        self.calls: list[dict] = []
        self.inspect_rc, self.inspect_out = inspect_rc, inspect_out
        self.run_rc, self.kill_rc, self.restart_rc, self.version_rc = run_rc, kill_rc, restart_rc, version_rc
        self.kill_raises = kill_raises

    def __call__(self, argv, **kw):
        self.calls.append({"argv": list(argv), **kw})
        sub = argv[1] if len(argv) > 1 else ""
        rc, out = 0, ""
        if sub == "version":
            rc, out = self.version_rc, ("27.0.1" if self.version_rc == 0 else "")
        elif sub == "inspect":
            rc, out = self.inspect_rc, self.inspect_out
        elif sub == "run":
            rc, out = self.run_rc, "abc123\n"
        elif sub == "exec":
            if self.kill_raises:
                raise self.kill_raises
            rc = self.kill_rc
        elif sub == "restart":
            rc = self.restart_rc
        return types.SimpleNamespace(returncode=rc, stdout=out, stderr="" if rc == 0 else "boom")

    def subs(self) -> list[str]:
        return [c["argv"][1] for c in self.calls]


class FakePopen:
    def __init__(self, argv, **kw):
        self.argv, self.kw = list(argv) if not isinstance(argv, str) else argv, kw
        self.pid = 4242
        self.returncode = None
        self.killed = False

    def poll(self):
        return self.returncode

    def wait(self, timeout=None):
        return self.returncode

    def kill(self):
        self.killed = True
        self.returncode = -9


class PopenRec:
    def __init__(self):
        self.made: list[FakePopen] = []

    def __call__(self, argv, **kw):
        p = FakePopen(argv, **kw)
        self.made.append(p)
        return p


@pytest.fixture(autouse=True)
def _clean():
    sandbox._reset_probe_cache()
    sandbox._SANDBOXES.clear()
    yield
    sandbox._reset_probe_cache()
    sandbox._SANDBOXES.clear()


def _ex(tmp_path, run=None, popen=None, **kw) -> sandbox.DockerExecutor:
    return sandbox.DockerExecutor("p1", str(tmp_path), run=run or FakeRun(), popen=popen or PopenRec(),
                                  docker="docker", platform=kw.pop("platform", "linux"), **kw)


def test_run_argv_is_hardened(tmp_path):
    ex = _ex(tmp_path, image="my/img", network="bridge")
    argv = ex.run_argv()
    assert argv[:7] == ["docker", "run", "-d", "--name", "sonata-p1", "--init", "--label"]
    assert "--privileged" not in argv
    i = argv.index("--cap-drop")
    assert argv[i + 1] == "ALL"
    caps = [argv[j + 1] for j, a in enumerate(argv) if a == "--cap-add"]
    assert caps == list(sandbox.SANDBOX_CAP_ADD) and "NET_RAW" in caps
    assert "no-new-privileges" in argv
    assert "--memory" in argv and "--pids-limit" in argv
    assert argv[argv.index("--network") + 1] == "bridge"
    assert "host.docker.internal:host-gateway" in argv
    assert f"{os.path.normpath(str(tmp_path))}:/workspace" in argv
    assert argv[-3:] == ["my/img", "sleep", "infinity"]


def test_image_defaults_and_env_override(tmp_path, monkeypatch):
    monkeypatch.delenv("SONATA_SANDBOX_IMAGE", raising=False)
    assert _ex(tmp_path).image == sandbox.DEFAULT_IMAGE == "kalilinux/kali-rolling"
    monkeypatch.setenv("SONATA_SANDBOX_IMAGE", "sonata-sandbox")
    assert _ex(tmp_path).image == "sonata-sandbox"
    assert _ex(tmp_path, image="per/pentest").image == "per/pentest"  # per-pentest wins


def test_network_none_has_no_host_gateway(tmp_path):
    argv = _ex(tmp_path, network="none").run_argv()
    assert argv[argv.index("--network") + 1] == "none"
    assert "host.docker.internal:host-gateway" not in argv


def test_host_network_refused_off_linux(tmp_path):
    ex = _ex(tmp_path, network="host", platform="win32")
    with pytest.raises(sandbox.SandboxError, match="Linux"):
        ex.ensure()
    _ex(tmp_path, network="host", platform="linux").ensure()  # fine on Linux


def test_lazy_create_then_reuse(tmp_path):
    run = FakeRun(inspect_rc=1)  # no such container yet
    ex = _ex(tmp_path, run=run)
    assert run.calls == []  # nothing happens until the first command
    ex.ensure()
    assert run.subs() == ["version", "inspect", "run"]
    ex.ensure()
    ex.exec_argv("id", str(tmp_path))
    assert run.subs().count("run") == 1  # created once, reused


def test_reuses_an_already_running_container(tmp_path):
    run = FakeRun(inspect_rc=0)
    ex = _ex(tmp_path, run=run)
    # running, same image/network AND the same sonata.config label (hash of mounts/settings) → reused
    run.inspect_out = f"true|{sandbox.DEFAULT_IMAGE}|bridge|{ex.config_label()}\n"
    ex.ensure()
    assert "run" not in run.subs() and "rm" not in run.subs()


def test_stale_container_is_replaced(tmp_path):
    run = FakeRun(inspect_rc=0, inspect_out="true|other/image|bridge\n")
    _ex(tmp_path, run=run).ensure()
    assert run.subs() == ["version", "inspect", "rm", "run"]


def test_docker_run_failure_refuses(tmp_path):
    ex = _ex(tmp_path, run=FakeRun(run_rc=125))
    with pytest.raises(sandbox.SandboxError, match="NOT run"):
        ex.ensure()


def test_unavailable_refuses_and_never_spawns(tmp_path):
    run, popen = FakeRun(version_rc=1), PopenRec()
    ex = _ex(tmp_path, run=run, popen=popen)
    with pytest.raises(sandbox.SandboxError) as ei:
        ex.spawn("id", cwd=str(tmp_path), stdout=None)
    msg = str(ei.value)
    assert "REFUSED" in msg and "NOT run" in msg and "never falls back to the host" in msg
    assert popen.made == []  # nothing ran — not in a container, not on the host


def test_probe_is_cached(tmp_path):
    run = FakeRun()
    assert sandbox.available(run, docker="docker") is True
    assert sandbox.available(run, docker="docker") is True
    assert run.subs() == ["version"]
    sandbox._reset_probe_cache()
    bad = FakeRun(version_rc=1)
    assert sandbox.available(bad, docker="docker") is False
    assert sandbox.available(bad, docker="docker") is False  # failure cached too (retried after a while)
    assert bad.subs() == ["version"]


def test_exec_argv_and_env_scrubbing(tmp_path, monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "sk-secret")
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy:3128")
    monkeypatch.setenv("SOME_HOST_VAR", "x")
    ex = _ex(tmp_path)
    (tmp_path / "sub").mkdir()
    argv, env, exec_id = ex.exec_argv(f"cat {tmp_path / 'sub' / 'a.txt'}", str(tmp_path / "sub"),
                                      {"PYTHONUNBUFFERED": "1", "MY_TOKEN": "t0p"})
    assert argv[:4] == ["docker", "exec", "-w", "/workspace/sub"]
    forwarded = [argv[i + 1] for i, a in enumerate(argv) if a == "-e"]
    assert "HTTPS_PROXY" in forwarded and "PYTHONUNBUFFERED" in forwarded
    assert "MY_TOKEN" not in forwarded and "OPENAI_API_KEY" not in forwarded and "SOME_HOST_VAR" not in forwarded
    assert all("=" not in f for f in forwarded)  # by NAME only — values never land in argv
    assert "sk-secret" not in " ".join(argv) and "OPENAI_API_KEY" not in env and "MY_TOKEN" not in env
    i = argv.index("sonata-p1")
    assert argv[i + 1:i + 5] == ["setsid", "-w", "bash", "-c"]
    assert f"/tmp/.sonata/{exec_id}.pid" in argv[i + 5]
    assert argv[-1] == "cat /workspace/sub/a.txt"  # host path translated into the container


def test_path_translation_roundtrip(tmp_path):
    ex = _ex(tmp_path)
    ws = os.path.normpath(str(tmp_path))
    assert ex.to_container(f"ls {ws}") == "ls /workspace"
    assert ex.to_container(f"python {ws}{os.sep}outputs{os.sep}poc.py") == "python /workspace/outputs/poc.py"
    assert ex.to_container("echo hi") == "echo hi"
    out = ex.to_host("wrote /workspace/outputs/x.txt\n/workspace2 /other/workspace")
    host = ws.replace("\\", "/") if os.name == "nt" else ws
    assert out.startswith(f"wrote {host}/outputs/x.txt")
    assert "/workspace2" in out and "/other/workspace" in out  # not a mount path — left alone
    assert ex.container_cwd(None) == "/workspace"
    assert ex.container_cwd(os.path.dirname(ws)) == "/workspace"  # outside the mount → mount root


def test_spawn_returns_killable_handle_and_kill_targets_process_group(tmp_path):
    run, popen = FakeRun(), PopenRec()
    ex = _ex(tmp_path, run=run, popen=popen)
    with open(tmp_path / "out.log", "wb") as f:
        proc = ex.spawn("sleep 100", cwd=str(tmp_path), stdout=f)
    assert isinstance(proc, sandbox.DockerProc) and proc.poll() is None
    assert popen.made[0].argv[1] == "exec"
    ex.kill(proc)  # e.g. the run_shell timeout path
    kill = [c for c in run.calls if c["argv"][1] == "exec"][-1]["argv"]
    assert kill[:3] == ["docker", "exec", "sonata-p1"] and f"{proc.exec_id}.pid" in kill[-1]
    assert "kill -KILL -" in kill[-1] and "kill -9 --" not in kill[-1]  # dash rejects `kill -9 -- -pgid`
    assert popen.made[0].killed  # the local docker exec client too
    assert proc.kill_note is None and "restart" not in run.subs()


def test_kill_failure_falls_back_to_restart_and_says_so(tmp_path):
    run = FakeRun(kill_raises=subprocess.TimeoutExpired("docker", 10))
    ex = _ex(tmp_path, run=run)
    proc = ex.spawn("yes", cwd=str(tmp_path), stdout=None)
    ex.kill(proc)
    assert "restart" in run.subs()
    assert proc.kill_note and "RESTARTED" in proc.kill_note


def test_registry_off_is_local_and_docker_is_cached(tmp_path, monkeypatch):
    PENTESTS["sbx1"] = {"id": "sbx1", "working_dir": str(tmp_path)}
    try:
        assert sandbox.executor_for("sbx1") is sandbox.LOCAL
        PENTESTS["sbx1"]["sandbox"] = "docker"
        a = sandbox.executor_for("sbx1")
        assert isinstance(a, sandbox.DockerExecutor) and sandbox.executor_for("sbx1") is a
        PENTESTS["sbx1"]["sandbox_image"] = "other/img"
        b = sandbox.executor_for("sbx1")
        assert b is not a and b.image == "other/img"
    finally:
        PENTESTS.pop("sbx1", None)


def test_cleanup_removes_only_used_containers(tmp_path):
    run = FakeRun()
    ex = _ex(tmp_path, run=run)
    sandbox._SANDBOXES["p1"] = ex
    assert asyncio.run(sandbox.remove("never-used")) is False
    assert asyncio.run(sandbox.remove("p1")) is True
    assert run.calls[-1]["argv"] == ["docker", "rm", "-f", "sonata-p1"]
    assert "p1" not in sandbox._SANDBOXES
    sandbox._SANDBOXES["p1"] = ex
    asyncio.run(sandbox.shutdown())
    assert sandbox._SANDBOXES == {}


def test_local_executor_matches_old_spawn(tmp_path, monkeypatch):
    """sandbox=off: same argv/kwargs as the pre-sandbox run_shell (bash -lc, scrubbed env, own group)."""
    monkeypatch.setenv("ANTHROPIC_API_KEY", "x")
    popen = PopenRec()
    loc = sandbox.LocalExecutor(popen=popen)
    loc.spawn("echo hi", cwd=str(tmp_path), stdout=None, bash="/bin/bash")
    loc.spawn("echo hi", cwd=str(tmp_path), stdout=None, bash=None)
    a, b = popen.made
    assert a.argv == ["/bin/bash", "-lc", "echo hi"] and b.argv == "echo hi" and b.kw["shell"] is True
    assert a.kw["stderr"] is subprocess.STDOUT and a.kw["stdin"] is subprocess.DEVNULL
    assert "ANTHROPIC_API_KEY" not in a.kw["env"]
    assert ("start_new_session" in a.kw) if os.name == "posix" else ("creationflags" in a.kw)


def test_local_executor_powershell_argv(tmp_path):
    """run_powershell routes through LocalExecutor with powershell=<exe>: `-NoProfile -NonInteractive -Command`,
    no bash wrapper, no shell=True."""
    popen = PopenRec()
    loc = sandbox.LocalExecutor(popen=popen)
    loc.spawn("Get-ChildItem", cwd=str(tmp_path), stdout=None, bash=None, powershell=r"C:\pwsh.exe")
    (p,) = popen.made
    assert p.argv == [r"C:\pwsh.exe", "-NoProfile", "-NonInteractive", "-Command", "Get-ChildItem"]
    assert "shell" not in p.kw


def test_docker_executor_refuses_powershell(tmp_path):
    """The Linux sandbox has no PowerShell — asking for it fails closed (isolation disables the tool)."""
    ex = sandbox.DockerExecutor("p-ps", str(tmp_path))
    with pytest.raises(sandbox.SandboxError):
        ex.spawn("Get-ChildItem", cwd=str(tmp_path), stdout=None, powershell=r"C:\pwsh.exe")


def test_run_shell_refuses_when_sandbox_unavailable(tmp_path, monkeypatch):
    """End to end through the own-loop run_shell: sandbox on + Docker unavailable → an ERROR result, and
    nothing runs on the host."""
    from app import openai_adapter as oa
    from app.roles import get_role

    PENTESTS["sbx2"] = {"id": "sbx2", "working_dir": str(tmp_path), "sandbox": "docker"}
    monkeypatch.setattr(sandbox, "_docker_bin", lambda: None)  # no docker CLI
    spawned = []
    monkeypatch.setattr(sandbox.LOCAL, "spawn", lambda *a, **k: spawned.append(a) or None)

    async def pub(_e):
        return None

    try:
        agent = oa.OpenAIAgent("s-sbx", pub, system_prompt="x", model="m", base_url="http://x", api_key="k",
                               cwd=str(tmp_path), pentest_id="sbx2", role=get_role("validator"), kind="agent")
        out = asyncio.run(agent._handlers["run_shell"]({"command": "echo hi"}))
    finally:
        PENTESTS.pop("sbx2", None)
    assert out.startswith("ERROR: REFUSED") and "Docker" in out
    assert spawned == []
