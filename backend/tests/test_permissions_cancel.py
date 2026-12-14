"""Stopping a session resolves its pending HITL requests (deny / "no answer") instead of hanging forever.
No wall-clock auto-deny exists — an unanswered request of a LIVE session stays pending."""

from __future__ import annotations

import asyncio

from app.permissions import STOPPED_DECISION, PermissionBroker, cancel_pending_on_stop


def test_cancel_session_resolves_only_that_session():
    async def go():
        b = PermissionBroker()
        r1, f1 = b.create("s1")
        r2, f2 = b.create("s1")
        r3, f3 = b.create("s2")
        r4, f4 = b.create()  # untagged (legacy caller) — never touched by cancel_session
        assert b.cancel_session("s1") == 2
        assert f1.done() and f2.done() and not f3.done() and not f4.done()
        d = await f1
        assert d["allow"] is False and d["answer"] == STOPPED_DECISION["answer"]
        assert b.resolve(r1, {"allow": True}) is False  # already resolved
        assert b.resolve(r3, {"allow": True}) is True  # the other session's request still works normally
        assert b.cancel_session("s1") == 0  # idempotent
        assert b.pending_for("s2") == []
        return await f3

    assert asyncio.run(go()) == {"allow": True}


def test_pending_request_has_no_timeout():
    async def go():
        b = PermissionBroker()
        _rid, fut = b.create("live")
        await asyncio.sleep(0.05)
        return fut.done()

    assert asyncio.run(go()) is False


def test_stop_wrapper_cancels_pending_then_stops():
    from app import permissions

    calls: list[str] = []

    class FakeAgent:
        session_id = "wrap-1"

        async def stop(self):
            calls.append("stopped")

    async def go():
        a = cancel_pending_on_stop(FakeAgent())
        cancel_pending_on_stop(a)  # idempotent: not double-wrapped
        _rid, fut = permissions.broker.create("wrap-1")
        await a.stop()
        return await fut

    d = asyncio.run(go())
    assert d["allow"] is False and "session stopped" in d["message"]
    assert calls == ["stopped"]
