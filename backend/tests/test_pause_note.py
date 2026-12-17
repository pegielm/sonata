"""Pausing an agent says so in its transcript (it used to go quiet and look broken)."""

import asyncio

from app import live_agents, main


class _Fake:
    def __init__(self, sid):
        self.session_id = sid
        self.interrupted = False

    async def interrupt(self):
        self.interrupted = True


def _capture(monkeypatch):
    seen = []

    async def pub(ev):
        seen.append(ev)

    monkeypatch.setattr(main.bus, "publish", pub)
    return seen


def test_interrupt_publishes_a_paused_note(monkeypatch):
    seen = _capture(monkeypatch)
    a = _Fake("pause-note-1")
    monkeypatch.setattr(main, "get_live", lambda sid: a if sid == a.session_id else None)
    assert asyncio.run(main.session_interrupt(a.session_id)) == {"ok": True}
    assert a.interrupted
    notes = [e for e in seen if e.get("kind") == "note" and e.get("session_id") == a.session_id]
    assert notes and "paused by you" in notes[0]["message"] and "Send a message" in notes[0]["message"]


def test_pause_all_publishes_a_paused_note_per_agent(monkeypatch):
    seen = _capture(monkeypatch)
    a, b = _Fake("pause-note-2"), _Fake("pause-note-3")
    monkeypatch.setattr(live_agents, "_REGISTRY", {a.session_id: a, b.session_id: b})
    monkeypatch.setattr(live_agents, "set_paused", lambda sid, on: None)
    assert asyncio.run(live_agents.pause_all()) == 2
    noted = {e["session_id"] for e in seen if e.get("kind") == "note" and "paused by you" in e.get("message", "")}
    assert noted == {a.session_id, b.session_id}
