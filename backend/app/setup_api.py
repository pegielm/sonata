"""Engagement lifecycle: DRAFT → active, and the guided-setup session launcher.

Routes (mounted before the UI mount in main.py):
  * ``POST /api/pentests/{pid}/activate`` — run preflight (live-verify when launching), refuse on errors
    unless ``force``, flip the draft to active, and optionally launch the first stage.
  * ``POST /api/pentests/setup`` — create a DRAFT (or attach to an existing one) and start a setup session.

:func:`activate_core` is the shared activation path used by both the HTTP route and the setup agent's
``finish_setup`` tool.
"""

from __future__ import annotations

import shutil
import uuid
from typing import Awaitable, Callable

from fastapi import APIRouter, HTTPException

from . import preflight
from .db import db
from .orchestration import launch_setup
from .schemas import ActivateBody, SetupStartBody
from .state import PENTESTS

router = APIRouter()


def _mode_first_stage(mode: str) -> str:
    stages = preflight._PIPELINES.get((mode or "pentest").strip().lower(), preflight._PIPELINES["pentest"])
    return stages[0] if stages else ""


async def _launch_first_stage(pentest: dict) -> list[dict]:
    """Launch the mode's first-stage seat(s) exactly as the UI's Launch does — each roster seat with that
    role, or one default seat when none is configured. Returns [{id, name, role}, …]."""
    from .orchestration import launch_agent
    mode = (pentest.get("mode") or "pentest").strip().lower()
    first = _mode_first_stage(mode)
    agents = [a for a in (pentest.get("agents") or []) if isinstance(a, dict)]
    seats = [a for a in agents if a.get("role") == first] or [{"role": first, "runtime": "claude"}]
    launched: list[dict] = []
    for seat in seats:
        info = await launch_agent(
            pentest, role_key=first, name=seat.get("name"), model=seat.get("model"),
            runtime=(seat.get("runtime") or "claude"), provider_id=seat.get("provider_id"),
            reasoning_effort=seat.get("reasoning_effort"))
        if info.get("error"):
            continue
        launched.append({"id": info["id"], "name": info["name"], "role": info.get("role", first)})
    return launched


async def activate_core(pentest: dict, *, force: bool = False, launch: bool = False, verify: bool = False,
                        publish: Callable[[dict], Awaitable[None]] | None = None) -> dict:
    """Run preflight (live-verify when `verify`), refuse on errors unless `force`, flip to active and persist,
    and launch the first stage when `launch`. Returns {ok, pentest, checks, summary, launched}."""
    if verify:
        checks = await preflight.run(pentest, verify=True)
    else:
        checks = preflight.run_static(pentest)
    summary = preflight.summary(checks)
    errors = [c for c in checks if c.get("level") == "error"]
    if errors and not force:
        return {"ok": False, "pentest": _public(pentest), "checks": checks, "summary": summary, "launched": []}
    pentest["status"] = "active"
    db.put("pentests", pentest["id"], pentest)
    launched = await _launch_first_stage(pentest) if launch else []
    return {"ok": True, "pentest": _public(pentest), "checks": checks, "summary": summary, "launched": launched}


@router.post("/api/pentests/{pid}/activate")
async def activate_pentest(pid: str, body: ActivateBody) -> dict:
    from .state import bus
    pentest = PENTESTS.get(pid)
    if pentest is None:
        raise HTTPException(status_code=404, detail="pentest not found")
    verify = body.verify if body.verify is not None else bool(body.launch)  # default verify when launching
    if body.confirm_authorization:
        import time
        pentest["authorization_confirmed_at"] = time.time()
        db.put("pentests", pid, pentest)
    elif (pentest.get("status") == "draft" and not pentest.get("authorization_confirmed_at")
          and not body.force):
        raise HTTPException(status_code=409, detail={
            "detail": "Authorization not confirmed", "needs_authorization": True,
            "authorization_prompt": preflight.authorization_prompt(pentest),
            "checks": preflight.run_static(pentest)})
    result = await activate_core(pentest, force=body.force, launch=body.launch, verify=verify,
                                 publish=bus.publish)
    if not result["ok"]:
        raise HTTPException(status_code=409, detail={
            "detail": "Preflight found blocking errors. Resolve them or activate with force=true.",
            "checks": result["checks"], "summary": result["summary"]})
    return {"pentest": _public(result["pentest"]), "checks": result["checks"], "summary": result["summary"],
            "launched": result["launched"]}


# ==================================================================================================
# Guided setup: create/attach a draft and start a setup session.
# ==================================================================================================
_CHEAP_HINTS = ("haiku", "mini", "flash", "lite", "small")


def _cheap_model(models: list[str]) -> str:
    for m in models:
        if any(h in m.lower() for h in _CHEAP_HINTS):
            return m
    return models[0] if models else ""


def _runtime_available(rt: str) -> bool:
    from . import doctor
    cli = {"claude": "claude", "copilot": "copilot", "codex": "codex", "cursor": "cursor-agent"}.get(rt, rt)
    state = doctor.runtime_login(rt)
    return state == "ok" or (state in ("unknown", "not-logged-in") and bool(shutil.which(cli)))


def _openai_providers() -> list[dict]:
    from .orchestration import _OPENAI_KINDS
    from .state import PROVIDERS
    return [p for p in PROVIDERS.values()
            if p.get("kind") in _OPENAI_KINDS and (p.get("api_key") or p.get("kind") == "ollama")]


def choose_setup_runtime(runtime: str | None, model: str | None,
                         provider_id: str | None) -> tuple[str, str | None, str | None] | None:
    """Resolve the setup session's (runtime, model, provider_id). An explicit choice is trusted; otherwise
    pick the FIRST AVAILABLE runtime — claude, then an OpenAI own-loop connection, then copilot/codex/cursor —
    with a cheap default model. Returns None when nothing is available."""
    if runtime:
        rt = runtime.strip()
        if rt.startswith("openai:"):
            return ("openai", model, rt.split(":", 1)[1])
        return (rt, model, provider_id)
    if _runtime_available("claude"):
        return ("claude", model, None)
    providers = _openai_providers()
    if providers:
        p = providers[0]
        models = [m.strip() for m in (p.get("models") or "").split(",") if m.strip()]
        return ("openai", model or _cheap_model(models) or None, p["id"])
    for rt in ("copilot", "codex", "cursor"):
        if _runtime_available(rt):
            return (rt, model, None)
    return None


@router.post("/api/pentests/setup")
async def start_setup(body: SetupStartBody) -> dict:
    chosen = choose_setup_runtime(body.runtime, body.model, body.provider_id)
    if chosen is None:
        # No runtime available → 409 WITHOUT a pentest (the UI then creates the draft itself and retries).
        raise HTTPException(status_code=409, detail=(
            "No agent runtime is available for the setup assistant. Log in to a CLI runtime (claude / copilot "
            "/ codex / cursor) or add an OpenAI-compatible connection, then try again."))
    rt, model, provider_id = chosen
    if body.pentest_id:  # attach a setup session to an EXISTING draft (resume / 'Start setup agent')
        pentest = PENTESTS.get(body.pentest_id)
        if pentest is None:
            raise HTTPException(status_code=404, detail="pentest not found")
    else:  # create a fresh DRAFT
        from .schemas import PentestBody
        pid = uuid.uuid4().hex[:12]
        base = PentestBody(name=body.name or "New engagement", mode=body.mode or "pentest").model_dump()
        pentest = {"id": pid, **base, "agents": [], "status": "draft"}
        PENTESTS[pid] = pentest
        db.put("pentests", pid, pentest)
    session = await launch_setup(pentest, runtime=rt, model=model, provider_id=provider_id,
                                 seed_text=body.seed_text)
    if session.get("error"):
        raise HTTPException(status_code=409, detail=session["error"])
    return {"pentest": _public(pentest), "session": {"id": session["id"], "name": session.get("name"), "kind": "setup"}}


def _public(pentest: dict | None) -> dict | None:
    """target_env values are write-only (main.public_pentest)."""
    if not isinstance(pentest, dict):
        return pentest
    env = pentest.get("target_env")
    return {**pentest, "target_env": {k: "********" for k in env}} if isinstance(env, dict) and env else pentest
