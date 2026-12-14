"""The HITL permission broker: an agent creates a pending request and awaits a Future; the API resolves it.
Uses asyncio.run so no pytest-asyncio plugin is needed."""

from __future__ import annotations

import asyncio

from app.permissions import PermissionBroker


def test_create_then_resolve_delivers_decision():
    async def go():
        b = PermissionBroker()
        rid, fut = b.create()
        assert isinstance(rid, str) and not fut.done()
        assert b.resolve(rid, {"allow": True}) is True
        return await fut

    assert asyncio.run(go()) == {"allow": True}


def test_resolve_unknown_id_returns_false():
    async def go():
        return PermissionBroker().resolve("nope", {"allow": True})

    assert asyncio.run(go()) is False


def test_resolve_twice_is_false_the_second_time():
    async def go():
        b = PermissionBroker()
        rid, _ = b.create()
        first = b.resolve(rid, {"allow": True})
        second = b.resolve(rid, {"allow": False})   # already popped
        return first, second

    assert asyncio.run(go()) == (True, False)
