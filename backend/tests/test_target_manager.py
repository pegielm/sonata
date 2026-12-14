"""Target lifecycle manager (app/target_manager.py) + its API (app/target_api.py), with a tiny REAL subprocess
(`python -m http.server` on an ephemeral port): start → healthy → stop, exit detection, idempotent start, log
capture, the agent tool, and the endpoints via FastAPI's TestClient."""

from __future__ import annotations

import asyncio
import json
import socket
import sys
import time

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app import agent_target, target_api, target_manager as tm
from app.roles import get_role, role_for
from app.state import PENTESTS

PY = sys.executable.replace("\\", "/")  # forward slashes work in Git Bash, bash and Windows alike


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


@pytest.fixture
def pentest(tmp_path):
    pid = "tgt" + str(int(time.time() * 1000) % 10_000_000)
    p = {"id": pid, "name": "t", "working_dir": str(tmp_path)}
    PENTESTS[pid] = p
    yield p
    t = tm._TARGETS.get(pid)
    if t is not None and t.alive():
        from app.sandbox import kill_process_tree

        kill_process_tree(t.proc)
    tm._TARGETS.pop(pid, None)
    PENTESTS.pop(pid, None)


def _server(p: dict) -> int:
    port = _free_port()
    p.update(target_start_cmd=f'"{PY}" -m http.server {port} --bind 127.0.0.1',
             target_health_url=f"http://127.0.0.1:{port}/", target_ready_timeout=30)
    return port


def test_unconfigured_status(pentest):
    st = asyncio.run(tm.status(pentest["id"]))
    assert st["configured"] is False and st["managed"] is False and st["state"] == "stopped"
    assert st["health"]["kind"] == "none" and st["log"] == []
    with pytest.raises(ValueError):
        asyncio.run(tm.start(pentest["id"]))


def test_start_healthy_idempotent_log_stop(pentest):
    _server(pentest)
    pid = pentest["id"]

    async def go():
        st = await tm.start(pid, wait=True)
        assert st["state"] == "healthy", st
        first_pid = st["pid"]
        assert first_pid
        again = await tm.start(pid, wait=True)  # idempotent: same process, not a second server
        assert again["pid"] == first_pid and again["state"] == "healthy"
        ok, _ = await tm.probe(tm.config_of(pentest))  # generates a request line in the server's log
        assert ok
        await asyncio.sleep(0.5)
        log = (await tm.status(pid))["log"]
        assert any("starting target" in ln for ln in log)
        assert any("GET /" in ln for ln in log), log
        stopped = await tm.stop(pid)
        assert stopped["state"] == "stopped" and stopped["pid"] is None
        ok, _ = await tm.probe(tm.config_of(pentest))
        assert not ok  # really gone (process tree killed)

    asyncio.run(go())
    assert (tm.log_path_for(pentest)).is_file()


def test_exit_detection(pentest):
    pentest.update(target_start_cmd=f'"{PY}" -c "print(\'bye-now\'); raise SystemExit(3)"',
                   target_health_tcp=f"127.0.0.1:{_free_port()}", target_ready_timeout=20)
    pid = pentest["id"]

    async def go():
        await tm.start(pid, wait=True)
        for _ in range(100):
            st = await tm.status(pid)
            if st["state"] == "exited":
                break
            await asyncio.sleep(0.1)
        return st

    st = asyncio.run(go())
    assert st["state"] == "exited" and st["exit_code"] == 3
    assert any("bye-now" in ln for ln in st["log"])


def test_unhealthy_when_never_ready(pentest):
    pentest.update(target_start_cmd=f'"{PY}" -c "import time; time.sleep(30)"',
                   target_health_tcp=f"127.0.0.1:{_free_port()}", target_ready_timeout=1)
    pid = pentest["id"]

    async def go():
        st = await tm.start(pid, wait=True)
        await tm.stop(pid)
        return st

    st = asyncio.run(go())
    assert st["state"] == "unhealthy" and st["health"]["last_ok"] is False


def test_agent_tool_ensure_running(pentest):
    _server(pentest)
    pid = pentest["id"]

    async def go():
        out = json.loads(await agent_target.run({"ensure_running": True, "log_lines": 5}, pentest_id=pid))
        await tm.forget(pid)  # the reset/delete hook stops it
        return out

    out = asyncio.run(go())
    assert out["state"] == "healthy" and out["health"]["endpoint"].startswith("http://127.0.0.1:")
    assert "sandbox_hint" not in out
    assert pid not in tm._TARGETS


def test_agent_tool_unconfigured_and_grants(pentest):
    txt = asyncio.run(agent_target.run({}, pentest_id=pentest["id"]))
    assert txt.startswith("No target lifecycle is configured")
    assert agent_target.granted(get_role("validator"))
    assert not agent_target.granted(get_role("reporter"))
    assert not agent_target.granted(get_role("vulnerability-researcher"))  # static-only (no Bash) in pentest mode
    assert agent_target.granted(role_for("vulnerability-researcher", "bugbounty"))  # the black-box hunter
    assert agent_target.granted(get_role("solver"))


def test_api_endpoints(pentest):
    app = FastAPI()
    app.include_router(target_api.router)
    _server(pentest)
    pid = pentest["id"]
    with TestClient(app) as c:
        assert c.get("/api/pentests/nope/target").status_code == 404
        r = c.get(f"/api/pentests/{pid}/target")
        assert r.status_code == 200
        body = r.json()
        assert body["state"] == "stopped" and body["managed"] is True
        assert set(body) >= {"pentest_id", "configured", "managed", "state", "exit_code", "pid", "health",
                             "config", "log", "log_path", "started_at", "healthy_at"}
        r = c.post(f"/api/pentests/{pid}/target/start?wait=true")
        assert r.status_code == 200 and r.json()["state"] == "healthy"
        r = c.post(f"/api/pentests/{pid}/target/restart?wait=true")
        assert r.status_code == 200 and r.json()["state"] == "healthy"
        r = c.post(f"/api/pentests/{pid}/target/stop")
        assert r.status_code == 200 and r.json()["state"] == "stopped"
        pentest["target_start_cmd"] = None
        assert c.post(f"/api/pentests/{pid}/target/start").status_code == 400


def test_main_app_mounts_target_routes():
    from app.main import app

    paths = set(app.openapi()["paths"])  # (included routers are not flattened into app.routes any more)
    assert "/api/pentests/{pid}/target" in paths and "/api/pentests/{pid}/target/start" in paths
