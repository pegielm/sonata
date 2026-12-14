"""Isolation choice at pentest start (Host / Docker): the backends endpoint the UI greys options out from, the
Docker CLI of the OS sonata runs on (Podman via SONATA_CONTAINER_CLI), the Linux-engine tool-bridge limit,
self_guard on a wildcard-bound backend, and the setup agent's consent for giving a network-less sandbox
network again. No Docker is needed (fake runners)."""

from __future__ import annotations

import asyncio
import socket
import types

import pytest
from fastapi.testclient import TestClient

from app import agent_setup, auth, sandbox, self_guard
from app.db import db
from app.state import PENTESTS


@pytest.fixture(autouse=True)
def _clean():
    sandbox._reset_probe_cache()
    yield
    sandbox._reset_probe_cache()


def _run(rc=0, out="27.0.1"):
    calls = []

    def run(argv, **kw):
        calls.append(list(argv))
        return types.SimpleNamespace(returncode=rc, stdout=out if rc == 0 else "", stderr="" if rc == 0 else "down")
    run.calls = calls
    return run


def test_backends_lists_host_and_docker_with_reason(monkeypatch):
    monkeypatch.setattr(sandbox, "_docker_bin", lambda: None)
    out = sandbox.backends(refresh=True)
    assert out["host_os"] == sandbox.host_os()
    ids = [b["id"] for b in out["backends"]]
    assert ids == ["off", "docker"]  # exactly two isolation choices
    host, docker = out["backends"]
    assert host["available"] is True and host["label"] == "Host"
    assert docker["available"] is False and "not on PATH" in docker["reason"]


def test_backends_docker_available(monkeypatch):
    monkeypatch.setattr(sandbox, "_docker_bin", lambda: "docker")
    run = _run()
    monkeypatch.setattr(sandbox.subprocess, "run", run)
    out = sandbox.backends(refresh=True)
    assert out["backends"][1] == {"id": "docker", "label": "Docker", "available": True, "reason": ""}
    assert run.calls and run.calls[0][:2] == ["docker", "version"]


def test_windows_reason_says_which_docker_is_used(monkeypatch):
    monkeypatch.setattr(sandbox.os, "name", "nt")
    reason = sandbox._missing_cli_detail()
    assert "Windows host" in reason and "Docker of the OS it runs on" in reason and "WSL" in reason


def test_backends_endpoint(monkeypatch):
    from app.main import app

    monkeypatch.setattr(sandbox, "_docker_bin", lambda: None)
    with TestClient(app) as c:
        r = c.get("/api/sandbox/backends?refresh=true")
    assert r.status_code == 200
    body = r.json()
    assert {b["id"] for b in body["backends"]} == {"off", "docker"} and "host_os" in body


def test_container_cli_override_podman(monkeypatch, tmp_path):
    monkeypatch.setenv("SONATA_CONTAINER_CLI", "podman")
    seen = []
    monkeypatch.setattr(sandbox.shutil, "which", lambda name: seen.append(name) or f"/usr/bin/{name}")
    assert sandbox.container_cli() == "podman" and sandbox._docker_bin() == "/usr/bin/podman"
    ex = sandbox.DockerExecutor("p1", str(tmp_path), run=_run(), popen=lambda *a, **k: None, platform="linux")
    assert ex.run_argv()[0] == "/usr/bin/podman"
    monkeypatch.delenv("SONATA_CONTAINER_CLI")
    assert sandbox.container_cli() == "docker"


def test_missing_podman_reason_names_it(monkeypatch):
    monkeypatch.setenv("SONATA_CONTAINER_CLI", "podman")
    monkeypatch.setattr(sandbox.shutil, "which", lambda name: None)
    assert sandbox.available(refresh=True) is False
    assert "`podman`" in sandbox.unavailable_reason()


@pytest.mark.parametrize("runtime,network,platform,loopback,expect", [
    ("codex", "bridge", "linux", True, True),
    ("cursor", "bridge", "linux", True, True),
    ("claude", "bridge", "linux", True, False),    # stdio MCP: no bridge needed
    ("copilot", "bridge", "linux", True, False),
    ("codex", "host", "linux", True, False),       # host network: 127.0.0.1 is the host
    ("codex", "bridge", "win32", True, False),     # Docker Desktop forwards host.docker.internal
    ("codex", "bridge", "linux", False, False),    # backend bound wider: the gateway reaches it
])
def test_linux_engine_bridge_limit(monkeypatch, tmp_path, runtime, network, platform, loopback, expect):
    monkeypatch.setattr(sandbox.sys, "platform", platform)
    monkeypatch.setattr(sandbox, "_backend_loopback_only", lambda: loopback)
    p = {"id": "iso-1", "sandbox": "docker", "sandbox_network": network, "working_dir": str(tmp_path)}
    why = sandbox._not_containerizable(p, runtime, str(tmp_path), environ={})
    assert bool(why) is expect, why
    if expect:
        assert "tool bridge" in why
        plan = sandbox.worker_plan({**p, "sandbox_strict": True}, runtime, str(tmp_path), environ={})
        assert plan.refusal and "REFUSED" in plan.refusal


def _local_v4() -> str | None:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("192.0.2.1", 9))  # no packet is sent (UDP connect only picks a route)
            ip = s.getsockname()[0]
    except OSError:
        return None
    return None if ip.startswith("127.") or ip == "0.0.0.0" else ip


def test_self_guard_wildcard_bind_covers_every_local_address(monkeypatch):
    ip = _local_v4()
    if ip is None:
        pytest.skip("no non-loopback IPv4 address on this machine")
    port = next(iter(self_guard.backend_ports()))
    assert self_guard.is_local_address(ip) and not self_guard.is_local_address("192.0.2.77")
    monkeypatch.setattr(auth._S, "host", "127.0.0.1")
    assert self_guard.self_reason(ip, port) is None  # loopback-bound: that address does not reach the backend
    monkeypatch.setattr(auth._S, "host", "0.0.0.0")
    assert self_guard.self_reason(ip, port)  # wildcard-bound: it does (e.g. the docker0 gateway)
    assert self_guard.self_reason("192.0.2.77", port) is None  # not this machine
    assert self_guard.self_reason(ip, port + 1 if port + 1 not in self_guard.backend_ports() else 1) is None
    assert self_guard.self_reason("host.docker.internal", port)


def _mk(pid, **over):
    p = {"id": pid, "name": "draft", "mode": "pentest", "status": "draft", "agents": [], **over}
    PENTESTS[pid] = p
    db.put("pentests", pid, p)
    return p


def _update(pid, patch, answer):
    asked: list[str] = []

    async def ask(q):
        asked.append(q)
        return answer

    async def pub(_e):
        return None
    out = asyncio.run(agent_setup.run("update_setup", {"patch": patch}, pentest_id=pid, session_id="s",
                                      publish=pub, ask=ask))
    return out, asked


def test_setup_agent_needs_consent_to_lower_isolation():
    p = _mk("iso-consent-pytest", sandbox="docker", sandbox_network="none")
    for patch in ({"sandbox": "off"}, {"sandbox_network": "bridge"}, {"sandbox_network": "host"}):
        out, asked = _update(p["id"], patch, "no")
        assert out.startswith("ERROR") and asked, patch
    assert PENTESTS[p["id"]]["sandbox"] == "docker" and PENTESTS[p["id"]]["sandbox_network"] == "none"
    q = _mk("iso-raise-pytest", sandbox="off")
    out, asked = _update(q["id"], {"sandbox": "docker", "sandbox_network": "none"}, "no")
    assert '"ok": true' in out and not asked  # raising isolation never asks
    assert PENTESTS[q["id"]]["sandbox"] == "docker"
