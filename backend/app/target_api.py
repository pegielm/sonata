"""Target lifecycle endpoints (``target_manager``) on their own APIRouter — one ``include_router`` line in main.py.

  GET  /api/pentests/{pid}/target                 status + config + last 100 log lines
  POST /api/pentests/{pid}/target/start[?wait=1]  start (idempotent); wait=1 blocks until healthy/unhealthy/exited
  POST /api/pentests/{pid}/target/stop            stop (target_stop_cmd, then kill the process tree)
  POST /api/pentests/{pid}/target/restart[?wait=1]

Also hosts :func:`cleanup_pentest` — the pentest reset/delete hook for BOTH opt-in runtimes (the managed target
and the Docker execution sandbox).
"""

from __future__ import annotations

from fastapi import APIRouter, HTTPException

from . import sandbox, target_manager
from .state import PENTESTS

router = APIRouter()


def _require(pid: str) -> None:
    if pid not in PENTESTS:
        raise HTTPException(status_code=404, detail="pentest not found")


@router.get("/api/pentests/{pid}/target")
async def target_status(pid: str, lines: int = 100) -> dict:
    _require(pid)
    return await target_manager.status(pid, log_lines=max(0, min(int(lines), 1000)))


@router.post("/api/pentests/{pid}/target/start")
async def target_start(pid: str, wait: bool = False) -> dict:
    _require(pid)
    try:
        return await target_manager.start(pid, wait=wait)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/api/pentests/{pid}/target/stop")
async def target_stop(pid: str) -> dict:
    _require(pid)
    return await target_manager.stop(pid)


@router.post("/api/pentests/{pid}/target/restart")
async def target_restart(pid: str, wait: bool = False) -> dict:
    _require(pid)
    try:
        return await target_manager.restart(pid, wait=wait)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


async def cleanup_pentest(pid: str) -> None:
    """Pentest reset/delete: stop its managed target and remove its sandbox container (each a no-op when the
    feature was never used for this pentest)."""
    try:
        await target_manager.forget(pid)
    finally:
        await sandbox.remove(pid)
