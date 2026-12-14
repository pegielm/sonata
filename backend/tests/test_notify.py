"""Tests for app.notify - the operator webhook. Deliveries go to an httpx MockTransport; no real network."""

from __future__ import annotations

import asyncio
import json

import httpx
import pytest
from fastapi.testclient import TestClient

from app import notify

URL = "https://hooks.example.test/services/T000/B000/secret-token"


class Hook:
    def __init__(self, status: int = 200) -> None:
        self.bodies: list[dict] = []
        self.urls: list[str] = []
        self.status = status

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.urls.append(str(request.url))
        self.bodies.append(json.loads(request.content))
        return httpx.Response(self.status)


@pytest.fixture
def hook(monkeypatch):
    h = Hook()
    monkeypatch.setattr(notify, "_transport", httpx.MockTransport(h))
    notify.reset()
    yield h
    notify.reset()


def cfg(**over) -> dict:
    return notify.config({"notify": {"enabled": True, "url": URL, "delay_s": 0, **over}})


def run(coro):
    return asyncio.run(coro)


# ---- configuration ----
def test_config_defaults_are_off_and_sane():
    c = notify.config({})
    assert c["enabled"] is False and c["url"] == "" and c["format"] == "json" and c["min_severity"] == "high"
    assert set(c["events"]) == set(notify.EVENTS)
    bad = notify.config({"notify": {"format": "x", "min_severity": "x", "events": ["finding", "nope"], "delay_s": "x"}})
    assert bad["format"] == "json" and bad["min_severity"] == "high" and bad["events"] == ["finding"]
    assert bad["delay_s"] == notify.DEFAULTS["delay_s"]


def test_merge_update_keeps_clears_and_validates_the_url():
    cur = {"url": URL, "enabled": True}
    assert notify.merge_update(cur, {"format": "slack"})["url"] == URL  # absent url keeps it
    assert notify.merge_update(cur, {"url": None})["url"] == URL
    assert notify.merge_update(cur, {"url": ""})["url"] == ""
    for bad in ("ftp://x.test/", "not a url", "https://user:pw@x.test/"):
        with pytest.raises(ValueError):
            notify.merge_update(cur, {"url": bad})
    with pytest.raises(ValueError):
        notify.merge_update(cur, {"events": ["finding", "everything"]})
    with pytest.raises(ValueError):
        notify.merge_update(cur, {"format": "teams"})


def test_public_view_never_contains_the_url():
    view = notify.public_view({"notify": {"url": URL}})
    assert "url" not in view and view["url_set"] is True
    assert view["url_hint"] == "https://hooks.example.test/…"
    assert "secret-token" not in json.dumps(view)


# ---- messages ----
def test_messages_and_formats():
    m = notify.build_message("finding", "Acme web", title="SQLi in login", severity="high", finding_id="f1")
    assert m["title"] == "New finding [high]: SQLi in login" and m["text"].startswith("[sonata · Acme web]")
    assert notify.payload("slack", m) == {"text": m["text"]}
    assert notify.payload("discord", m) == {"content": m["text"]}
    assert notify.payload("json", m)["finding_id"] == "f1" and notify.payload("json", m)["source"] == "sonata"
    a = notify.build_message("approval", "P", agent="validator-1", tool="Bash", detail="destructive command")
    assert "validator-1" in a["title"] and "Bash" in a["title"] and "destructive command" in a["text"]


# ---- delivery ----
def test_send_posts_once_per_key_and_respects_enabled(hook):
    msg = notify.build_message("finding", "P", title="t", severity="high")
    assert run(notify.send(msg, cfg(), key="k1"))["ok"] is True
    assert run(notify.send(msg, cfg(), key="k1"))["error"] == "already sent"
    assert run(notify.send(msg, cfg(enabled=False), key="k2"))["error"] == "notifications are off"
    assert run(notify.send(msg, cfg(enabled=False), force=True))["ok"] is True  # the test button
    assert len(hook.bodies) == 2 and hook.urls[0] == URL


def test_send_is_rate_limited(hook, monkeypatch):
    monkeypatch.setattr(notify, "RATE_PER_MIN", 3)
    msg = notify.build_message("finding", "P", title="t", severity="high")
    results = [run(notify.send(msg, cfg(), key=f"k{i}")) for i in range(5)]
    assert [r["ok"] for r in results] == [True, True, True, False, False]
    assert len(hook.bodies) == 3


def test_send_failure_is_a_result_not_an_exception(monkeypatch):
    def boom(_request):
        raise httpx.ConnectError("down")

    monkeypatch.setattr(notify, "_transport", httpx.MockTransport(boom))
    notify.reset()
    r = run(notify.send(notify.build_message("test", ""), cfg(), force=True))
    assert r == {"ok": False, "error": "ConnectError"}
    assert run(notify.send(notify.build_message("test", ""), notify.config({}), force=True))["ok"] is False


# ---- bus tap ----
def _with_settings(monkeypatch, **over):
    from app import state

    monkeypatch.setitem(state.SETTINGS, "notify", {"enabled": True, "url": URL, "delay_s": 0, **over})


async def _drain():
    for _ in range(5):
        await asyncio.sleep(0)
    if notify._inflight:
        await asyncio.gather(*list(notify._inflight), return_exceptions=True)


def test_findings_above_the_threshold_notify_once(hook, monkeypatch):
    _with_settings(monkeypatch, min_severity="high")

    async def go():
        await notify.on_event({"kind": "finding", "session_id": "s", "finding": {"id": "f1", "title": "Banner",
                                                                                "severity": "low"}})
        await notify.on_event({"kind": "finding", "session_id": "s", "finding": {"id": "f2", "title": "RCE",
                                                                                "severity": "critical"}})
        await notify.on_event({"kind": "finding", "session_id": "s", "finding": {"id": "f2", "title": "RCE",
                                                                                "severity": "critical"}})
        await notify.on_event({"kind": "finding", "session_id": "s", "finding": {
            "id": "f2", "title": "RCE", "severity": "critical", "status": "validated"}})
        await _drain()

    run(go())
    assert [b["event"] for b in hook.bodies] == ["finding", "validated"]
    assert hook.bodies[0]["title"] == "New finding [critical]: RCE"


def test_event_filter_and_disabled(hook, monkeypatch):
    _with_settings(monkeypatch, events=["approval"])

    async def go():
        await notify.on_event({"kind": "finding", "session_id": "s", "finding": {"id": "f", "severity": "critical"}})
        await _drain()

    run(go())
    _with_settings(monkeypatch, enabled=False)
    run(go())
    assert hook.bodies == []


def test_approval_notifies_only_while_still_pending(hook, monkeypatch):
    from app.permissions import broker

    _with_settings(monkeypatch, delay_s=0)

    async def go():
        rid_waiting, _ = broker.create("s1")
        rid_decided, _ = broker.create("s1")
        broker.resolve(rid_decided, {"allow": True})  # e.g. decided by the autonomy policy
        await notify.on_event({"kind": "permission_request", "session_id": "s1", "request_id": rid_waiting,
                               "tool": "Bash", "reason": "destructive command", "input": {"command": "secret"}})
        await notify.on_event({"kind": "permission_request", "session_id": "s1", "request_id": rid_decided,
                               "tool": "Bash", "reason": "x", "input": {}})
        await notify.on_event({"kind": "ask_user", "session_id": "s1", "request_id": rid_waiting,
                               "question": "what is the admin password?"})
        await _drain()
        broker.resolve(rid_waiting, {"allow": False})

    run(go())
    events = [b["event"] for b in hook.bodies]
    assert events == ["approval"]  # the decided request and the duplicate request id never notify
    assert "secret" not in json.dumps(hook.bodies)  # tool inputs never leave the machine


def test_question_text_stays_local(hook, monkeypatch):
    from app.permissions import broker

    _with_settings(monkeypatch, delay_s=0)

    async def go():
        rid, _ = broker.create("s2")
        await notify.on_event({"kind": "ask_user", "session_id": "s2", "request_id": rid,
                               "question": "the password is hunter2?"})
        await _drain()
        broker.resolve(rid, {"answer": "x"})

    run(go())
    assert [b["event"] for b in hook.bodies] == ["question"]
    assert "hunter2" not in json.dumps(hook.bodies)


# ---- API + storage ----
def test_settings_api_hides_the_url_and_validates(hook):
    from app.main import app

    with TestClient(app) as c:
        try:
            r = c.put("/api/settings", json={"notify": {"enabled": True, "url": URL, "format": "slack"}})
            assert r.status_code == 200
            body = r.json()["notify"]
            assert body["url_set"] is True and body["format"] == "slack" and "secret-token" not in r.text
            assert "secret-token" not in c.get("/api/settings").text
            assert c.put("/api/settings", json={"notify": {"url": "ftp://x"}}).status_code == 422
            # a save that does not touch the url keeps it
            c.put("/api/settings", json={"notify": {"min_severity": "medium"}})
            r = c.post("/api/settings/notify/test")
            assert r.json()["ok"] is True and hook.urls[-1] == URL and "Test notification" in hook.bodies[-1]["text"]
        finally:
            c.put("/api/settings", json={"notify": {"enabled": False, "url": ""}})


def test_url_is_sealed_at_rest():
    from app import secret_store

    doc = {"tier_count": 2, "notify": {"enabled": True, "url": URL}}
    stored = secret_store.seal_doc("settings", "singleton-test", doc)
    assert doc["notify"]["url"] == URL  # in-memory copy untouched
    if secret_store.active_backend():
        assert stored["notify"]["url"] != URL and secret_store.reveal(stored["notify"]["url"]) == URL
    opened, _ = secret_store.open_doc("settings", "singleton-test", json.loads(json.dumps(stored)))
    assert opened["notify"]["url"] == URL
    secret_store.forget_doc("settings", "singleton-test")
    assert secret_store.seal_doc("settings", "x", {"tier_count": 2}) == {"tier_count": 2}
