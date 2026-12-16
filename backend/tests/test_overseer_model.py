"""P1: `engage --orchestrator --model X` started the overseer on the CLI's default model (build_roster has no
overseer seat and the fallback was claude + model None). The overseer now follows the roster's runtime/model, an
explicit overseer seat, or --orchestrator-model."""

from __future__ import annotations

from app import headless, orchestrator, preflight


def _cfg(*extra):
    return headless.config_from_args(headless.build_arg_parser().parse_args(
        ["--name", "x", "--orchestrator", "--model", "haiku", *extra]))


def test_overseer_follows_the_roster_model():
    cfg = _cfg()
    p = {"agents": headless.build_roster(cfg), "orchestrator_mode": True}
    assert orchestrator.overseer_seat(p) == {"runtime": "claude", "model": "haiku", "provider_id": None}


def test_orchestrator_model_flag_wins():
    cfg = _cfg("--orchestrator-model", "opus")
    assert cfg.orchestrator_model == "opus"
    p = {"agents": headless.build_roster(cfg), "orchestrator_mode": True, "orchestrator_model": cfg.orchestrator_model}
    assert orchestrator.overseer_seat(p)["model"] == "opus"


def test_explicit_seat_and_unsupported_runtime_fallback():
    seats = [{"role": "validator", "runtime": "codex", "model": "gpt-x"},
             {"role": "overseer", "runtime": "openai", "model": "deepseek-chat", "provider_id": "ds"}]
    assert orchestrator.overseer_seat({"agents": seats}) == {"runtime": "openai", "model": "deepseek-chat",
                                                             "provider_id": "ds"}
    # a roster only on runtimes without the decision tools: the claude default (as before)
    assert orchestrator.overseer_seat({"agents": seats[:1]}) == {"runtime": "claude", "model": None,
                                                                 "provider_id": None}
    assert orchestrator.overseer_seat({}) == {"runtime": "claude", "model": None, "provider_id": None}


def test_launch_uses_the_seat(monkeypatch):
    import asyncio

    from app import orchestration
    from app.state import PENTESTS

    seen = {}

    async def fake_launch_assistant(body):
        seen.update(model=body.model, runtime=body.runtime)
        return {}

    monkeypatch.setattr(orchestration, "launch_assistant", fake_launch_assistant)
    pid = "ovm-test"
    PENTESTS[pid] = {"id": pid, "orchestrator_mode": True,
                     "agents": [{"role": "code-analysis", "runtime": "claude", "model": "haiku"}]}
    try:
        asyncio.run(orchestration._ensure_orchestrator(PENTESTS[pid]))
    finally:
        PENTESTS.pop(pid, None)
    assert seen == {"model": "haiku", "runtime": "claude"}


def test_preflight_reads_the_same_seat():
    assert preflight._orchestrator_seat_runtime({"agents": [{"role": "x", "runtime": "openai", "model": "m"}],
                                                 "orchestrator_mode": True}) == "openai"
