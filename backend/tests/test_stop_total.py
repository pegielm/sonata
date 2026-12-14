"""Stop is total: backgrounded children die, the spawned subtree is stopped, nothing re-feeds a stopped
session. Plus the announce endpoint, the thinking/effort request parameters and the lazy /models pull."""

from __future__ import annotations

import asyncio
import re
import sys
import time

import pytest

from app import live_agents, proc_tracker
from app import openai_adapter as oa
from app.openai_adapter import OpenAIAgent


class Fake:
    def __init__(self, sid, pentest_id="pt-stop", role="solver"):
        self.session_id, self.kind, self.pentest_id, self.role = sid, "agent", pentest_id, role
        self.sent: list[str] = []
        self.interrupts = 0
        self.stopped = False

    async def send(self, text):
        self.sent.append(text)

    async def interrupt(self):
        self.interrupts += 1

    async def stop(self):
        self.stopped = True


def _own_loop(tmp_path, sid):
    async def publish(_ev):
        return None
    return OpenAIAgent(sid, publish, system_prompt="SYS", model="deepseek-flash", base_url="http://fake.local",
                       api_key="k", cwd=str(tmp_path), pentest_id=None, role=None)


def test_backgrounded_child_survives_pause_and_dies_on_stop(tmp_path):
    """A server the session backgrounded (its launching shell long gone) stays up on pause and is dead
    shortly after stop."""
    a = _own_loop(tmp_path, "bg-kill")
    if "run_shell" not in a._handlers:
        pytest.skip("run_shell not granted to the default role in this build")
    launcher = tmp_path / "launch.py"
    launcher.write_text(
        "import subprocess, sys\n"
        "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(120)'],\n"
        "                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n"
        "print('CHILD', p.pid)\n", encoding="utf-8")
    oa._AUTO_APPROVE.add(a.session_id)
    py = sys.executable.replace("\\", "/")

    async def scenario():
        live_agents.register(a)
        out = await a._handlers["run_shell"]({"command": f'"{py}" "{launcher.as_posix()}"', "timeout": 60})
        m = re.search(r"CHILD (\d+)", out)
        assert m, out
        child = int(m.group(1))
        assert proc_tracker._pid_alive(child)
        await a.pause()                                   # pause leaves declared background servers alone
        await asyncio.sleep(0.3)
        assert proc_tracker._pid_alive(child), "pause killed a backgrounded server"
        assert proc_tracker.alive(a.session_id) >= 1
        await live_agents.stop_agent(a.session_id)        # stop kills everything the session launched
        t0 = time.time()
        while proc_tracker._pid_alive(child) and time.time() - t0 < 8:
            await asyncio.sleep(0.2)
        assert not proc_tracker._pid_alive(child), "backgrounded child survived stop"

    try:
        asyncio.run(scenario())
    finally:
        oa._AUTO_APPROVE.discard(a.session_id)
        proc_tracker.kill_all(a.session_id)
        live_agents._REGISTRY.pop(a.session_id, None)
        live_agents.cleanup_session(a.session_id)


def _tree(monkeypatch):
    from app import main
    from app.state import AGENT_META
    agents = {s: Fake(s) for s in ("root", "kid", "grandkid", "other")}
    metas = {"root": None, "kid": "root", "grandkid": "kid", "other": None}
    for s, parent in metas.items():
        AGENT_META[s] = {"session_id": s, "pentest_id": "pt-stop", "parent_id": parent}
        live_agents._REGISTRY[s] = agents[s]
        live_agents._STOPPED.discard(s)
    return main, agents


def _untree():
    from app.state import AGENT_META
    for s in ("root", "kid", "grandkid", "other"):
        AGENT_META.pop(s, None)
        live_agents._REGISTRY.pop(s, None)
        live_agents._STOPPED.discard(s)


def test_stop_cascades_to_the_spawned_subtree(monkeypatch):
    main, agents = _tree(monkeypatch)
    try:
        res = asyncio.run(main.session_stop("root"))
        assert res["ok"] and res["stopped"] == ["root", "kid", "grandkid"]
        assert agents["kid"].stopped and agents["grandkid"].stopped and not agents["other"].stopped
    finally:
        _untree()


def test_stop_selected_without_cascade_stops_only_the_named(monkeypatch):
    from app.schemas import StopSelectedBody
    main, agents = _tree(monkeypatch)
    try:
        res = asyncio.run(main.stop_selected_sessions(StopSelectedBody(session_ids=["root"], cascade=False)))
        assert res["stopped"] == ["root"]
        assert agents["root"].stopped and not agents["kid"].stopped and not agents["grandkid"].stopped
    finally:
        _untree()


def test_nothing_refeeds_a_stopped_session():
    """Timers armed before the stop (budget wrap-up / deliver / interrupt, board pings) must not send to or
    interrupt a session after it was stopped — even while it is still in the registry."""
    from app import budget
    a = Fake("stopped-s")
    live_agents._REGISTRY[a.session_id] = a

    async def scenario():
        await live_agents.stop_agent(a.session_id)
        assert live_agents.is_stopped(a.session_id)
        await budget.apply([("send", a.session_id, "wrap up"), ("deliver", a.session_id, "wrap up"),
                            ("interrupt", a.session_id, "budget exhausted")])
        n = await live_agents.broadcast_board("pt-stop", "someone", "ping", channel=None)
        return n

    try:
        n = asyncio.run(scenario())
        assert a.sent == [] and a.interrupts == 0 and n == 0
    finally:
        live_agents._REGISTRY.pop(a.session_id, None)
        live_agents._STOPPED.discard(a.session_id)


def test_conclude_fallback_does_not_fire_after_stop():
    from app import conclude

    events: list[dict] = []
    a = Fake("conc-s")

    async def publish(ev):
        events.append(ev)
    a.publish = publish
    st = conclude.attach(a, None, enabled=lambda: True)

    async def scenario():
        await a.publish({"kind": "status", "session_id": a.session_id, "state": "running"})
        await a.publish({"kind": "tool_call", "session_id": a.session_id})
        st.abnormal = "error"
        live_agents.mark_stopped(a.session_id)
        await a.publish({"kind": "status", "session_id": a.session_id, "state": "idle"})
        await asyncio.sleep(0.05)

    try:
        asyncio.run(scenario())
        assert a.sent == []
        assert not any(e.get("kind") == "note" for e in events)
    finally:
        live_agents._STOPPED.discard(a.session_id)
        conclude.forget(a.session_id)


def test_reasoning_request_parameters(tmp_path):
    """DeepSeek: thinking travels as extra_body.thinking and overrides effort; others get effort only."""
    a = _own_loop(tmp_path, "rk")
    assert a._reasoning_kwargs() == {}
    a.reasoning_effort = "high"
    assert a._reasoning_kwargs() == {"reasoning_effort": "high"}
    a.thinking = False
    assert a._reasoning_kwargs() == {"extra_body": {"thinking": {"type": "disabled"}}}
    a.thinking, a.reasoning_effort = True, "none"
    assert a._reasoning_kwargs() == {"extra_body": {"thinking": {"type": "enabled"}}}
    a.reasoning_effort = "max"
    assert a._reasoning_kwargs() == {"extra_body": {"thinking": {"type": "enabled"}}, "reasoning_effort": "max"}
    a._is_deepseek = False  # a plain OpenAI-compatible provider: no `thinking` field, no DeepSeek-only "max"
    assert a._reasoning_kwargs() == {"reasoning_effort": "high"}
    a.reasoning_effort = None
    assert a._reasoning_kwargs() == {}


@pytest.fixture(scope="module")
def client():
    from fastapi.testclient import TestClient
    from app.main import app
    with TestClient(app) as c:
        yield c


def test_reasoning_endpoints_absent_field_unchanged_null_clears(client, tmp_path):
    a = _own_loop(tmp_path, "reason-s")
    a.reasoning_effort = "low"
    live_agents._REGISTRY[a.session_id] = a
    try:
        r = client.post(f"/api/sessions/{a.session_id}/reasoning", json={"thinking": True}).json()
        assert r["applied"] and r["thinking"] is True and r["reasoning_effort"] == "low"  # effort untouched
        r = client.post(f"/api/sessions/{a.session_id}/reasoning", json={"reasoning_effort": None}).json()
        assert r["reasoning_effort"] is None and r["thinking"] is True                    # thinking untouched
        r = client.post(f"/api/sessions/{a.session_id}/reasoning", json={"thinking": None}).json()
        assert r["thinking"] is None and a.thinking is None
        assert client.post(f"/api/sessions/{a.session_id}/reasoning",
                           json={"reasoning_effort": "bogus"}).status_code == 422
    finally:
        live_agents._REGISTRY.pop(a.session_id, None)
    pid = client.post("/api/providers", json={"name": "pt-reason", "kind": "deepseek",
                                              "models": "deepseek-flash"}).json()["id"]
    try:
        r = client.post(f"/api/providers/{pid}/reasoning", json={"reasoning_effort": "max", "thinking": False}).json()
        assert r["ok"] and r["reasoning_effort"] == "max" and r["thinking"] is False
        r = client.post(f"/api/providers/{pid}/reasoning", json={"thinking": None}).json()
        assert r["thinking"] is None and r["reasoning_effort"] == "max"
        from app.orchestration import resolve_openai_conn
        assert resolve_openai_conn(pid, None)["thinking"] is None
    finally:
        client.delete(f"/api/providers/{pid}")


def test_announce_targeted_and_to_all(client):
    pid = client.post("/api/pentests", json={"name": "pt-announce", "mode": "pentest"}).json()["id"]
    live, paused = Fake("ann-live", pid), Fake("ann-paused", pid)
    for a in (live, paused):
        live_agents._REGISTRY[a.session_id] = a
    live_agents.set_paused(paused.session_id, True)
    try:
        r = client.post(f"/api/pentests/{pid}/announce",
                        json={"text": "new target", "session_ids": ["ann-live", "ann-paused", "ghost"]}).json()
        assert r == {"ok": True, "pinned": False,
                     "results": {"ann-live": "delivered", "ann-paused": "held", "ghost": "not_live"}}
        assert "new target" in live.sent[0] and "new target" in paused.sent[0]
        r = client.post(f"/api/pentests/{pid}/announce", json={"text": "everyone: rotate creds"}).json()
        assert r["pinned"] is True and r["results"] == {"ann-live": "delivered", "ann-paused": "held"}
        notes = client.get(f"/api/pentests/{pid}/data").json()
        assert any(str(n.get("title", "")).startswith("OPERATOR DIRECTIVE: everyone") for n in notes)
        assert client.post(f"/api/pentests/{pid}/announce", json={"text": "  "}).status_code == 422
    finally:
        for a in (live, paused):
            live_agents._REGISTRY.pop(a.session_id, None)
            live_agents.cleanup_session(a.session_id)
        client.delete(f"/api/pentests/{pid}")


def test_models_metadata_parse_and_lazy_pull(monkeypatch, tmp_path):
    from app import provider_models as pm
    from app.state import PROVIDERS

    payload = {"data": [{"id": "deepseek-flash", "context_window": 1048576, "max_output_tokens": 393216,
                         "effort": {"supported_levels": ["low", "high", "max"], "default_level": "high"}},
                        {"id": "tiny"}]}
    rows = pm.parse_models(payload)
    assert rows[0]["effort"] == {"supported_levels": ["low", "high", "max"], "default_level": "high"}

    calls = {"n": 0, "fail": True}

    async def fake_probe(_base, _key):
        calls["n"] += 1
        if calls["fail"]:
            raise RuntimeError("down")
        return rows

    monkeypatch.setattr(pm, "probe", fake_probe)
    monkeypatch.setenv("SONATA_LAZY_MODELS", "1")
    monkeypatch.setattr(pm.log, "warning", lambda *a, **k: None)
    PROVIDERS["lazy-p"] = {"id": "lazy-p", "kind": "deepseek", "base_url": "http://fake.local", "api_key": "k",
                           "models": "deepseek-flash"}
    a = _own_loop(tmp_path, "lazy-s")
    pm._FAILED.pop("lazy-p", None)

    async def scenario():
        t = pm.schedule_lazy_pull("lazy-p", "deepseek-flash", a)
        assert t is not None
        await t
        assert a._ctx_window is None and calls["n"] == 1
        assert pm.schedule_lazy_pull("lazy-p", "deepseek-flash", a) is None      # failure cached: no retry
        pm.clear_failure("lazy-p")                                               # (Test button / 1 h later)
        calls["fail"] = False
        await pm.schedule_lazy_pull("lazy-p", "deepseek-flash", a)
        assert a._ctx_window == 1048576 and a._ctx_max() == 1048576              # applied to the running agent
        assert PROVIDERS["lazy-p"]["model_meta"]["deepseek-flash"]["max_output_tokens"] == 393216
        assert pm.schedule_lazy_pull("lazy-p", "deepseek-flash", a) is None      # known now
        PROVIDERS["lazy-p"]["context_window"] = 5000
        assert pm.schedule_lazy_pull("lazy-p", "other-model", a) is None         # manual override: never pulled

    try:
        asyncio.run(scenario())
    finally:
        PROVIDERS.pop("lazy-p", None)
        from app.db import db
        db.delete("providers", "lazy-p")
