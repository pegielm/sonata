"""P1: a pending http_request / raw_http_request / browser permission must be REGISTERED like a shell one — listed
by GET /api/sessions/live (`pending`), carrying the contract fields, and gone once resolved. The in-process tools
published an unregistered permission_request, so the request was invisible after a UI reload."""

from __future__ import annotations

import asyncio

from app import autonomy, claude_adapter, live_agents
from app.permissions import broker


def test_http_request_permission_is_registered_until_resolved(monkeypatch):
    monkeypatch.setattr(autonomy, "predecide_permission", lambda *a, **k: None)  # the policy hands it to a human
    events: list[dict] = []

    async def publish(ev):
        events.append(ev)

    approve = claude_adapter.permission_approver(publish, "sess-http", "pent-http", "http_request")

    async def scenario():
        task = asyncio.create_task(approve("a state-changing HTTP request (POST)",
                                           {"method": "POST", "url": "http://t/x"}))
        for _ in range(50):
            await asyncio.sleep(0)
            if live_agents.pending_requests_for("sess-http"):
                break
        pend = live_agents.pending_requests_for("sess-http")
        assert len(pend) == 1
        rec = pend[0]
        assert rec["tool"] == "http_request" and rec["pentest_id"] == "pent-http"
        assert rec["id"] == rec["request_id"] and rec["created_at"] and rec["rule_id"] == "http-write"
        req = next(e for e in events if e["kind"] == "permission_request")
        assert req["pentest_id"] == "pent-http" and req["id"] == rec["id"]
        broker.resolve(rec["id"], {"allow": True, "message": None})
        return await task

    decision = asyncio.run(scenario())
    assert decision["allow"] is True
    assert live_agents.pending_requests_for("sess-http") == []
    kinds = [e["kind"] for e in events]
    assert "permission_resolved" in kinds and kinds.count("status") == 2


def test_auto_approved_request_is_never_listed(monkeypatch):
    monkeypatch.setattr(autonomy, "predecide_permission", lambda *a, **k: {"rule": "in-scope"})
    events: list[dict] = []

    async def publish(ev):
        events.append(ev)

    approve = claude_adapter.permission_approver(publish, "sess-auto", "pent-auto", "raw_http_request")
    d = asyncio.run(approve("x", {"raw": "GET / HTTP/1.1"}))
    assert d["allow"] is True
    assert live_agents.pending_requests_for("sess-auto") == []
    assert [e["kind"] for e in events] == ["auto_approved"]


def test_every_in_process_gate_uses_the_shared_path():
    import inspect

    from app import agent_extra

    src = inspect.getsource(claude_adapter.build_options) + inspect.getsource(agent_extra.claude_tools)
    assert '"kind": "permission_request"' not in inspect.getsource(agent_extra.claude_tools)
    assert "permission_approver(publish, session_id, pentest_id, \"http_request\")" in src
    assert "permission_approver(publish, session_id, pentest_id, \"raw_http_request\")" in src
    assert "request_permission(" in inspect.getsource(agent_extra.claude_tools)
