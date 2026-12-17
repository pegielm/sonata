"""Docker sandbox visibility + lifecycle on its own APIRouter — one ``include_router`` line in main.py.

  GET  /api/pentests/{pid}/sandbox
       {mode, strict, available, reason,
        container: {name, state: "absent"|"running"|"exited", image, network, started_at},
        workers: [{session_id, runtime, containerized, note}]}      (live workers only)
  GET  /api/sandbox/backends[?refresh=true]
       {host_os, container_cli, backends: [{id: "off"|"docker", label, available, reason}]}
  POST /api/pentests/{pid}/sandbox/stop[?force=true]
       stop + remove the container; 409 while agents of this pentest are running unless force=true
       (a forced stop leaves containerized workers without their container — their next command fails closed).
  POST /api/pentests/{pid}/sandbox/snapshot
       operator action: `docker commit` the running container (tools the agents installed in full-control mode
       included) to the image `sonata-worker-<pid>`, usable as another pentest's sandbox_image. 409 when the
       container is not running.
"""

from __future__ import annotations

import asyncio

from fastapi import APIRouter, HTTPException

from . import sandbox
from .state import PENTESTS

router = APIRouter()


def _require(pid: str) -> dict:
    p = PENTESTS.get(pid)
    if p is None:
        raise HTTPException(status_code=404, detail="pentest not found")
    return p


def _live_sessions(pid: str) -> set[str]:
    from . import live_agents  # lazy

    return {sid for sid, a in list(live_agents._REGISTRY.items()) if getattr(a, "pentest_id", None) == pid}


def status_sync(pentest: dict, pid: str) -> dict:
    ok = sandbox.available()
    ex = sandbox.status_executor(pentest, pid)
    container = ex.status() if ok else {"name": ex.name, "state": "absent", "image": ex.image,
                                         "network": ex.network, "started_at": None}
    return {
        "mode": sandbox.mode_of(pentest),
        "strict": sandbox.strict(pentest),
        "full_control": sandbox.full_control(pentest),
        "available": bool(ok),
        "reason": "" if ok else sandbox.unavailable_reason(),
        "container": container,
        "workers": sandbox.workers_for(pid, _live_sessions(pid)),
    }


@router.get("/api/sandbox/backends")
async def sandbox_backends(refresh: bool = False) -> dict:
    return await asyncio.to_thread(sandbox.backends, refresh=refresh)


@router.get("/api/pentests/{pid}/sandbox")
async def sandbox_status(pid: str) -> dict:
    p = _require(pid)
    return await asyncio.to_thread(status_sync, p, pid)


@router.post("/api/pentests/{pid}/sandbox/stop")
async def sandbox_stop(pid: str, force: bool = False) -> dict:
    p = _require(pid)
    running = _live_sessions(pid)
    if running and not force:
        raise HTTPException(status_code=409, detail=(
            f"{len(running)} agent(s) of this pentest are running — stop them first, or pass ?force=true "
            "(containerized workers then lose their container; their next command fails closed)."))
    if not sandbox.available():
        return {"stopped": False, "reason": sandbox.unavailable_reason()}
    ok = await asyncio.to_thread(sandbox.stop_sync, p, pid)
    return {"stopped": bool(ok), "reason": "" if ok else "docker rm -f failed (or no such container)"}


@router.post("/api/pentests/{pid}/sandbox/snapshot")
async def sandbox_snapshot(pid: str) -> dict:
    p = _require(pid)
    if not sandbox.enabled(p):
        raise HTTPException(status_code=409, detail="this pentest does not use the Docker sandbox")
    if not sandbox.available():
        raise HTTPException(status_code=409, detail=sandbox.unavailable_reason())
    ex = sandbox.status_executor(p, pid)
    st = await asyncio.to_thread(ex.status)
    if st.get("state") != "running":
        raise HTTPException(status_code=409, detail=f"the sandbox container {ex.name} is not running")
    try:
        image = await asyncio.to_thread(ex.snapshot)
    except sandbox.SandboxError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    return {"image": image, "container": ex.name}
