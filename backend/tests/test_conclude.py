"""Conclude fallback: the pure decision and the once-only guard, driven with a fake session (no model calls)."""

from __future__ import annotations

import asyncio

import pytest

from app import conclude
from app.roles import ROLES


# ---- pure decision ---------------------------------------------------------------------------------
BASE = {"kind": "agent", "can_record": True, "abnormal": "error", "recorded_in_turn": False, "activity": 3,
        "concluded": False, "in_conclude": False, "stopped": False}


def test_should_conclude_happy_path():
    assert conclude.should_conclude(BASE) is True


@pytest.mark.parametrize("patch", [
    {"abnormal": None},              # a normal turn end
    {"recorded_in_turn": True},      # it already banked something
    {"concluded": True},             # once per session
    {"in_conclude": True},           # never for the conclude turn itself
    {"stopped": True},               # explicit operator stop / close
    {"kind": "chat"},                # pipeline agents only
    {"can_record": False},           # no recording tool → nothing it could bank
    {"activity": 0},                 # nothing happened → nothing learned
])
def test_should_not_conclude(patch):
    assert conclude.should_conclude({**BASE, **patch}) is False


def test_disabled_by_setting():
    assert conclude.should_conclude(BASE, enabled=False) is False


def test_abnormal_reason_classifier():
    assert conclude.abnormal_reason({"kind": "error", "message": "x"}) == "error"
    assert conclude.abnormal_reason({"kind": "note", "message": "Turn cap reached (30 turns) — …"}) == "turn-cap"
    assert conclude.abnormal_reason({"kind": "note", "message": "step limit reached (50 tool rounds)"}) == "step-cap"
    assert conclude.abnormal_reason({"kind": "note", "message": "session resumed"}) is None


def test_prompt_names_only_granted_tools():
    assert "record_data / report_finding" in conclude.CONCLUDE_PROMPT and "≤200 words" in conclude.CONCLUDE_PROMPT
    assert "report_finding" not in conclude.conclude_prompt(True, False)


# ---- once-only guard with a fake session -----------------------------------------------------------
class FakeAgent:
    """Publishes like an adapter (status/error/tool events through self.publish); send() starts a turn."""

    kind = "agent"

    def __init__(self, sid: str):
        self.session_id = sid
        self.events: list[dict] = []
        self.sent: list[str] = []
        self._stop = False
        self.interrupted = 0

        async def sink(ev):
            self.events.append(ev)

        self.publish = sink

    async def send(self, text: str):
        self.sent.append(text)

    async def interrupt(self):
        self.interrupted += 1

    async def turn(self, *events):
        await self.publish({"kind": "status", "session_id": self.session_id, "state": "running"})
        for e in events:
            await self.publish({"session_id": self.session_id, **e})
        if not self._stop:
            await self.publish({"kind": "status", "session_id": self.session_id, "state": "idle"})


TOOL = {"kind": "tool_call", "name": "read_file", "input": {}}
ERR = {"kind": "error", "message": "provider 500"}


def _notes(a):
    return [e for e in a.events if e.get("kind") == "note" and "conclude fallback" in e.get("message", "")]


def test_conclude_runs_once_and_never_for_its_own_turn():
    async def go():
        a = FakeAgent("conc-1")
        conclude.attach(a, ROLES["validator"], enabled=lambda: True, timeout=5)
        await a.turn(TOOL, ERR)                  # abnormal, nothing recorded → conclude
        await asyncio.sleep(0)
        assert len(a.sent) == 1 and len(_notes(a)) == 1
        await a.turn(TOOL, ERR)                  # the conclude turn itself errors → NOT concluded again
        await asyncio.sleep(0)
        await a.turn(TOOL, ERR)                  # a later abnormal turn → still only once per session
        await asyncio.sleep(0)
        assert len(a.sent) == 1 and len(_notes(a)) == 1
        conclude.forget(a.session_id)
    asyncio.run(go())


def test_no_conclude_when_the_turn_recorded_or_was_stopped():
    async def go():
        a = FakeAgent("conc-2")
        rec_f, rec_d, val = conclude.track_callbacks(a.session_id, lambda f: {"id": "x"}, lambda e: {"id": "y"},
                                                     lambda p: None)
        conclude.attach(a, ROLES["validator"], enabled=lambda: True, timeout=5)
        await a.publish({"kind": "status", "session_id": a.session_id, "state": "running"})
        rec_d({"kind": "note"})                  # recorded through the file-store callback
        await a.publish({"session_id": a.session_id, **TOOL})
        await a.publish({"session_id": a.session_id, **ERR})
        await a.publish({"kind": "status", "session_id": a.session_id, "state": "idle"})
        await asyncio.sleep(0)
        assert a.sent == []
        a._stop = True                           # operator stop: adapters publish no idle, and _stop is set
        await a.turn(TOOL, ERR)
        await a.publish({"kind": "status", "session_id": a.session_id, "state": "done"})
        await asyncio.sleep(0)
        assert a.sent == []
        conclude.forget(a.session_id)
    asyncio.run(go())


def test_conclude_turn_is_capped():
    async def go():
        a = FakeAgent("conc-3")
        conclude.attach(a, ROLES["validator"], enabled=lambda: True, timeout=0.05)
        await a.turn(TOOL, {"kind": "note", "message": "Turn cap reached — the agent stopped"})
        await asyncio.sleep(0.2)                 # the conclude turn never ends → interrupted at the cap
        assert len(a.sent) == 1 and a.interrupted == 1
        assert any("cap" in e.get("message", "") for e in a.events if e.get("kind") == "note")
        conclude.forget(a.session_id)
    asyncio.run(go())


def test_setting_switch_and_roles_without_recording_tools():
    async def go():
        off = FakeAgent("conc-4")
        conclude.attach(off, ROLES["validator"], enabled=lambda: False, timeout=5)
        await off.turn(TOOL, ERR)
        sk = FakeAgent("conc-5")
        conclude.attach(sk, ROLES["skeptic"], enabled=lambda: True, timeout=5)  # holds no record_data/report_finding
        await sk.turn(TOOL, ERR)
        await asyncio.sleep(0)
        assert off.sent == [] and sk.sent == []
        conclude.forget("conc-4")
        conclude.forget("conc-5")
    asyncio.run(go())


def test_settings_default_on():
    from app.state import SETTINGS
    from app.schemas import SettingsBody

    assert SETTINGS.get("conclude_fallback", True) is True
    assert SettingsBody(conclude_fallback=False).conclude_fallback is False
