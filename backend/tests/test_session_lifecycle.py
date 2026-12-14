from __future__ import annotations

import asyncio

from app.schemas import SessionIdsBody


class FakeAgent:
    def __init__(self):
        self.interrupted = 0
        self.messages: list[str] = []

    async def interrupt(self):
        self.interrupted += 1

    async def send(self, text: str):
        self.messages.append(text)


def test_pause_selected_affects_only_named_live_sessions(monkeypatch):
    from app import main

    agents = {"one": FakeAgent(), "two": FakeAgent()}
    events: list[dict] = []
    monkeypatch.setattr(main, "get_live", lambda sid: agents.get(sid))

    async def publish(event):
        events.append(event)

    monkeypatch.setattr(main.bus, "publish", publish)
    result = asyncio.run(main.pause_selected_sessions(SessionIdsBody(session_ids=["one", "missing"])))

    assert agents["one"].interrupted == 1
    assert agents["two"].interrupted == 0
    assert result["results"]["one"]["ok"] is True
    assert result["results"]["missing"]["ok"] is False
    assert events == [{"kind": "status", "session_id": "one", "state": "paused"}]


def test_stopped_session_cannot_be_resumed(monkeypatch):
    from app import main, resume_store

    sid = "stopped-test"
    resume_store.save(sid, token="native", closed=True)
    monkeypatch.setattr(main, "get_live", lambda _sid: None)
    try:
        result = asyncio.run(main.resume_selected_sessions(SessionIdsBody(session_ids=[sid])))
        assert result["results"][sid] == {"ok": False,
                                           "reason": "session was explicitly stopped — use revive to bring it back"}
    finally:
        resume_store.delete(sid)


def test_resume_selected_only_nudges_selected_live_session(monkeypatch):
    from app import main

    selected = FakeAgent()
    other = FakeAgent()
    agents = {"selected": selected, "other": other}
    monkeypatch.setattr(main, "get_live", lambda sid: agents.get(sid))

    result = asyncio.run(main.resume_selected_sessions(SessionIdsBody(session_ids=["selected"])))

    assert result["results"]["selected"]["ok"] is True
    assert len(selected.messages) == 1
    assert "Resume the paused run" in selected.messages[0]
    assert other.messages == []
