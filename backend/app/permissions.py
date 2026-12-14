"""Human-in-the-loop permission broker.

A spawned agent's PreToolUse hook (or `ask_user` tool) creates a pending request and
**awaits a Future**; the UI resolves it via an API call. Single event loop (uvicorn),
so Futures created in an agent task are resolved from the request handler on the same loop.

There is deliberately NO wall-clock timeout: during an active run the human gate must never silently
approve OR silently expire. Instead, a request is tagged with its session id, and when that session is
stopped/closed `cancel_session` resolves its pending requests with a DENY / "no answer" decision, so the
agent's awaiting hook/tool unblocks instead of hanging forever on a dead session.
"""

from __future__ import annotations

import asyncio
import uuid
from typing import Any, Callable

# What a stopped session's pending requests resolve to: a permission request reads `allow`/`message`, an
# ask_user reads `answer` — one decision covers both.
STOPPED_DECISION: dict[str, Any] = {
    "allow": False,
    "message": "session stopped — request cancelled",
    "answer": "(no answer — session stopped)",
}


class PermissionBroker:
    def __init__(self) -> None:
        self._pending: dict[str, asyncio.Future] = {}
        self._owner: dict[str, str] = {}  # request_id -> session_id (only for tagged requests)
        # Policy hooks run synchronously when a request is CREATED, before the adapter surfaces it (publishes the
        # permission_request / ask_user event). autonomy.py registers one: it makes sure the autonomy policy is
        # listening, so an assisted/autonomous pentest's request is decided by policy before a human must act.
        self.on_create: list[Callable[[str, str | None], None]] = []

    def create(self, session_id: str | None = None) -> tuple[str, asyncio.Future]:
        request_id = uuid.uuid4().hex[:12]
        fut: asyncio.Future = asyncio.get_running_loop().create_future()
        self._pending[request_id] = fut
        if session_id:
            self._owner[request_id] = session_id
        for hook in list(self.on_create):
            try:
                hook(request_id, session_id)
            except Exception:  # a policy hook must never break the human gate
                pass
        return request_id, fut

    def is_pending(self, request_id: str) -> bool:
        fut = self._pending.get(request_id)
        return fut is not None and not fut.done()

    def resolve(self, request_id: str, decision: dict[str, Any]) -> bool:
        fut = self._pending.pop(request_id, None)
        self._owner.pop(request_id, None)
        if fut and not fut.done():
            fut.set_result(decision)
            return True
        return False

    def pending_for(self, session_id: str) -> list[str]:
        return [rid for rid, sid in self._owner.items() if sid == session_id and rid in self._pending]

    def cancel_session(self, session_id: str, decision: dict[str, Any] | None = None) -> int:
        """Resolve every pending request of `session_id` with a deny/no-answer decision (default
        STOPPED_DECISION). Returns how many were resolved. Idempotent."""
        n = 0
        for rid in self.pending_for(session_id):
            if self.resolve(rid, dict(decision or STOPPED_DECISION)):
                n += 1
        return n


broker = PermissionBroker()


def cancel_pending_on_stop(agent: Any) -> Any:
    """Wrap `agent.stop()` so stopping/closing a session first resolves its pending HITL requests (deny /
    "no answer"). Every stop path (per-session stop, stop-all, pentest reset) ends in `agent.stop()`, so
    wrapping it once at registration covers all of them, for every runtime. Idempotent per agent."""
    orig = getattr(agent, "stop", None)
    if orig is None or getattr(orig, "_cancels_pending", False):
        return agent
    sid = getattr(agent, "session_id", None)

    async def stop(*a: Any, **k: Any) -> Any:
        from . import live_agents  # lazy: live_agents imports the adapters
        if sid:
            live_agents.mark_stopped(sid)  # no timer/feed may re-drive a stopped session
            broker.cancel_session(sid)
        try:
            return await orig(*a, **k)
        finally:
            if sid:
                await live_agents.kill_tracked(sid)  # incl. backgrounded servers it left running

    stop._cancels_pending = True  # type: ignore[attr-defined]
    try:
        agent.stop = stop
    except Exception:  # an object that refuses attribute assignment keeps its original stop
        pass
    return agent
