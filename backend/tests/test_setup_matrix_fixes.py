"""P2 (setup agent, matrix b8): don't change seat models unasked; propose scope from given targets; a patch mixing
gated and safe fields applies the safe ones and asks only about the gated ones; an operator message while a
question is pending answers it instead of being queued as a new turn."""

from __future__ import annotations

import asyncio
import json

from fastapi.testclient import TestClient

from app import agent_setup
from app.db import db
from app.state import PENTESTS

SEATS = [{"role": "code-analysis", "runtime": "claude", "model": "haiku"},
         {"role": "validator", "runtime": "claude", "model": "haiku"}]


def _mk(pid, **over):
    p = {"id": pid, "name": "draft", "mode": "pentest", "status": "draft",
         "agents": [dict(a) for a in SEATS], **over}
    PENTESTS[pid] = p
    db.put("pentests", pid, p)
    return p


def _ask(answers, seen):
    q = list(answers)

    async def ask(question):
        seen.append(question)
        return q.pop(0) if q else ""
    return ask


async def _pub(_e):
    return None


def _update(pid, patch, answers=()):
    seen: list[str] = []
    out = asyncio.run(agent_setup.run("update_setup", {"patch": patch, "reason": "t"}, pentest_id=pid,
                                      session_id="s", publish=_pub, ask=_ask(answers, seen)))
    return out, seen


def test_mixed_patch_applies_safe_fields_and_asks_only_for_gated():
    p = _mk("setup-mix-1")
    out, seen = _update("setup-mix-1", {"scope": "app.test:443", "auto_approve_risky": True,
                                        "auto_approve_out_of_scope": True}, answers=["no"])
    assert len(seen) == 1 and "auto_approve_risky" in seen[0] and "scope" not in seen[0].split("LOWER")[0]
    res = json.loads(out)
    assert res["ok"] and "scope" in res["applied"]
    assert set(res["not_applied"]) == {"auto_approve_risky", "auto_approve_out_of_scope"}
    assert p["scope"] == "app.test:443" and not p.get("auto_approve_risky")
    # yes → everything applied
    out, _ = _update("setup-mix-1", {"name": "x", "auto_approve_risky": True}, answers=["yes"])
    assert json.loads(out)["ok"] and p["auto_approve_risky"] is True


def test_only_gated_fields_declined_returns_the_refusal():
    _mk("setup-mix-2")
    out, _ = _update("setup-mix-2", {"auto_approve_risky": True}, answers=["no"])
    assert out.startswith("ERROR: the operator did not approve")


def test_changing_existing_seat_models_needs_consent(monkeypatch):
    monkeypatch.setattr(agent_setup, "_models_for", lambda rt, prov=None: ["haiku", "opus"])
    p = _mk("setup-seat-1")
    out, seen = _update("setup-seat-1", {"set_all_seats": {"model": "opus"}}, answers=["no"])
    assert seen and "validator.model: haiku -> opus" in seen[0]
    assert all(a["model"] == "haiku" for a in p["agents"])  # unchanged
    assert "did not approve" in out
    out, seen = _update("setup-seat-1", {"set_all_seats": {"model": "opus"}}, answers=["yes"])
    assert json.loads(out)["ok"] and all(a["model"] == "opus" for a in p["agents"])
    # adding a NEW seat is not a change of an existing one
    out, seen = _update("setup-seat-1", {"set_seat": {"role": "reporter", "runtime": "claude", "model": "opus"}})
    assert not seen and json.loads(out)["ok"]


def test_suggested_scope_from_targets():
    p = _mk("setup-scope-1", target_address="http://172.17.0.1:5101",
            targets=["http://172.17.0.1:5101", "http://172.17.0.1:5102"], scope="")
    sug = agent_setup.suggested_scope(p)
    assert sug.startswith("In scope: 172.17.0.1:5101, 172.17.0.1:5102.")
    out = json.loads(asyncio.run(agent_setup.run("get_setup", {}, pentest_id="setup-scope-1", session_id="s",
                                                 publish=_pub, ask=None)))
    assert out["suggested_scope"] == sug
    p["scope"] = "something"
    out = json.loads(asyncio.run(agent_setup.run("get_setup", {}, pentest_id="setup-scope-1", session_id="s",
                                                 publish=_pub, ask=None)))
    assert "suggested_scope" not in out


def test_setup_prompt_rules():
    from app import prompts

    sp = prompts.SETUP_SYSTEM_PROMPT
    assert "NEVER change the runtime or model of a seat that already exists" in sp
    assert "suggested_scope" in sp and "not_applied" in sp


def test_operator_message_answers_a_pending_question():
    import httpx

    from app import auth
    from app.live_agents import register
    from app.main import app
    from app.permissions import broker
    from app.state import bus

    class _Agent:
        session_id = "setup-msg-1"
        kind = "agent"
        pentest_id = None
        role = "setup"

        def __init__(self):
            self.sent = []

        async def send(self, text):
            self.sent.append(text)

        async def stop(self):
            pass

    agent = _Agent()
    register(agent)

    async def scenario():
        hdr = {"Authorization": f"Bearer {auth.current_token()}"}
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver",
                                     headers=hdr) as c:
            rid, fut = broker.create("setup-msg-1")
            await bus.publish({"kind": "ask_user", "session_id": "setup-msg-1", "request_id": rid,
                               "question": "Apply exactly this? (yes/no)"})
            r = await c.post("/api/sessions/setup-msg-1/message", json={"text": "yes"})
            assert r.json() == {"ok": True, "answered": rid}
            assert fut.done() and fut.result()["answer"] == "yes"
            assert agent.sent == []  # not queued as a new turn
            r = await c.post("/api/sessions/setup-msg-1/message", json={"text": "next thing"})
            assert r.json() == {"ok": True} and agent.sent == ["next thing"]

    asyncio.run(scenario())
