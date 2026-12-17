"""P2: orchestrator decision notices went to sessions that never asked for the spawn (validation coverage and
the watchdog stored the finding's author / the parent as `requested_by`). Only the PROPOSER is told now."""

from __future__ import annotations

import asyncio

from app import orchestration


class _Agent:
    def __init__(self):
        self.sent: list[str] = []

    async def send(self, text):
        self.sent.append(text)


def _run(monkeypatch, prop):
    agents = {"author": _Agent(), "asker": _Agent()}
    monkeypatch.setattr(orchestration, "live_get", lambda sid: agents.get(sid))
    monkeypatch.setattr(orchestration, "_is_stopped", lambda sid: False)
    asyncio.run(orchestration._inform_requester({}, prop, "approved"))
    return agents


def test_only_the_proposer_is_told(monkeypatch):
    a = _run(monkeypatch, {"requested_by": "author", "proposer": "asker", "reason": "agent spawn request"})
    assert a["asker"].sent and not a["author"].sent


def test_platform_proposals_notify_nobody(monkeypatch):
    for reason in ("validation coverage: reported finding(s) not yet handed to a validator", "watchdog auto-launch"):
        a = _run(monkeypatch, {"requested_by": "author", "proposer": "", "reason": reason})
        assert not a["author"].sent and not a["asker"].sent


def test_legacy_proposals_without_proposer(monkeypatch):
    a = _run(monkeypatch, {"requested_by": "author", "reason": "agent spawn request"})
    assert a["author"].sent  # an agent's own request (stored before `proposer` existed)
    a = _run(monkeypatch, {"requested_by": "author", "reason": "watchdog auto-launch"})
    assert not a["author"].sent


def test_create_proposal_records_the_proposer():
    from app import orchestrator as _orch

    p = _orch.create_proposal("prop-notice-test", role="validator", requested_by="author", proposer="")
    assert p["proposer"] == "" and p["requested_by"] == "author"


def test_overseer_prompt_points_at_its_own_tools():
    from app import prompts

    assert "SendMessage" in prompts.ORCHESTRATOR_PROMPT and "answer_agent" in prompts.ORCHESTRATOR_PROMPT
