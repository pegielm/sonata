"""Pause/stop semantics across runtimes.

The own-loop's internal gate is covered in test_openai_loop.py. These tests cover the RUNTIME-AGNOSTIC pieces:
the shared hold gate the Claude/Copilot/Codex/Cursor run loops use (live_agents.wait_while_paused), that a
paused session isn't re-fed by a re-driver, durable persistence across a restart, and the per-session
resume/revive lock. They use lightweight fakes — no SDKs, no network.
"""

from __future__ import annotations

import asyncio

import pytest

from app import live_agents


class FakeLiveAgent:
    """A minimal agent that drives EXACTLY the shared-gate loop the Claude/Copilot/Codex/Cursor adapters use:
    read inbox → hold at the pause gate → 'run' (record) the message. So this exercises the one mechanism
    behind all four non-own-loop runtimes without needing their SDKs."""

    def __init__(self, session_id="fake"):
        self.session_id = session_id
        self.kind = "agent"
        self.pentest_id = "p1"
        self.role = "reporter"
        self.inbox: asyncio.Queue = asyncio.Queue()
        self.ran: list[str] = []
        self._stop = False
        self._task = None

    async def start(self):
        self._task = asyncio.create_task(self._run())

    async def send(self, text):
        await self.inbox.put(text)

    async def interrupt(self):
        pass

    async def pause(self):
        live_agents.set_paused(self.session_id, True)
        await self.interrupt()

    async def resume(self):
        live_agents.set_paused(self.session_id, False)

    async def stop(self):
        self._stop = True
        live_agents.release_paused(self.session_id)
        await self.inbox.put(None)

    async def _run(self):
        try:
            while not self._stop:
                text = await self.inbox.get()
                if text is None or self._stop:
                    break
                await live_agents.wait_while_paused(self.session_id, lambda: self._stop)
                if self._stop:
                    break
                self.ran.append(text)
        finally:
            live_agents._REGISTRY.pop(self.session_id, None)
            live_agents.cleanup_session(self.session_id)


def test_shared_gate_holds_feeds_until_resume_in_order():
    """A LiveAgent-style fake: anything sent while paused is HELD and then runs, in order, exactly once on
    resume — and a paused session is never re-fed mid-freeze (reporter/coordinator/overseer feeds included)."""
    async def scenario():
        a = FakeLiveAgent("fake-held")
        live_agents.register(a)
        await a.start()
        await a.send("t1")
        for _ in range(200):
            if a.ran == ["t1"]:
                break
            await asyncio.sleep(0.01)
        assert a.ran == ["t1"]

        await a.pause()
        # a re-driver (reporter feed / coordinator feed / overseer ask-forward) sends to the frozen session
        await a.send("feed-1")
        await a.send("feed-2")
        await asyncio.sleep(0.05)
        assert a.ran == ["t1"], "a paused session was re-fed (ran a held message)"

        await a.resume()
        for _ in range(300):
            if a.ran == ["t1", "feed-1", "feed-2"]:
                break
            await asyncio.sleep(0.01)
        assert a.ran == ["t1", "feed-1", "feed-2"], "held feeds not delivered once, in order, on resume"

        await a.stop()
        await asyncio.wait_for(a._task, timeout=2)
        assert not live_agents.is_paused(a.session_id)
        assert a.session_id not in live_agents._RESUME_EVTS

    asyncio.run(scenario())


def test_stop_while_paused_fake_completes_promptly():
    """Stopping a paused session must release the gate at once — the loop reaches its finally, no hang."""
    async def scenario():
        a = FakeLiveAgent("fake-stop")
        live_agents.register(a)
        await a.start()
        await a.pause()
        await a.send("held")
        await asyncio.sleep(0.05)
        assert a.ran == []
        await a.stop()
        await asyncio.wait_for(a._task, timeout=2)  # must finish promptly
        assert a.ran == []

    asyncio.run(scenario())


def test_broadcast_board_skips_paused_teammate():
    """A board ping must not wake a frozen teammate (keeps the operator's pause real)."""
    async def scenario():
        a = FakeLiveAgent("fake-board")
        a.role = "solver"
        live_agents.register(a)
        await a.start()
        live_agents.set_paused(a.session_id, True)
        import app.board as board
        if a.role not in board.GATED_ROLES:
            pytest.skip("solver not board-gated in this build")
        n = await live_agents.broadcast_board("p1", "someone-else", "ping", channel=None)
        assert n == 0
        assert a.inbox.qsize() == 0  # nothing queued onto the paused teammate
        await a.stop()
        await asyncio.wait_for(a._task, timeout=2)

    asyncio.run(scenario())


def test_pause_survives_simulated_restart():
    """a durably-paused session stays frozen across a restart — resume_store.resumable() (which the
    auto_resume_on_restart pass iterates) excludes it, so it is not auto-restarted."""
    from app import resume_store
    sid = "restart-paused"
    try:
        resume_store.save(sid, token="native", pentest_id="p1", kind="agent", runtime="claude")
        assert any(h["session_id"] == sid for h in resume_store.resumable())  # resumable before freeze
        live_agents.set_paused(sid, True)  # persists paused=True on the handle
        assert resume_store.is_paused_persisted(sid) is True
        # Simulate restart: in-memory freeze set is empty, but the persisted flag keeps it out of resumable().
        live_agents.cleanup_session(sid)
        assert all(h["session_id"] != sid for h in resume_store.resumable())
        # Reviving it explicitly clears the flag.
        live_agents.set_paused(sid, False)
        assert resume_store.is_paused_persisted(sid) is False
        assert any(h["session_id"] == sid for h in resume_store.resumable())
    finally:
        resume_store.delete(sid)
        live_agents.cleanup_session(sid)


def test_concurrent_revive_spawns_one_agent(monkeypatch):
    """two concurrent revive calls for one session reconstruct the agent ONCE (the per-session lock
    serialises the check-then-spawn), instead of spawning two agents for one id."""
    from app import main
    from app import orchestration

    state = {"count": 0, "agent": None}

    class _FA:
        def __init__(self):
            self.messages = []

        async def send(self, text):
            self.messages.append(text)

    async def fake_resume(sid):
        await asyncio.sleep(0.05)  # widen the race window
        state["count"] += 1
        state["agent"] = _FA()
        return {"id": sid}

    monkeypatch.setattr(main, "get_live", lambda sid: state["agent"])
    monkeypatch.setattr(orchestration, "resume_session", fake_resume)
    main._RESUME_LOCKS.pop("race-sid", None)

    async def scenario():
        return await asyncio.gather(main._resume_one("race-sid", revive=True),
                                    main._resume_one("race-sid", revive=True))

    results = asyncio.run(scenario())
    assert state["count"] == 1, "resume_session ran more than once — duplicate agent spawned"
    assert all(r["ok"] for r in results)


def test_stop_kills_long_running_shell_child_quickly(tmp_path):
    """stop() must hard-kill the in-flight run_shell child at once (not wait for the tool timeout).
    Cross-platform: a 30 s python sleep child that must die within a couple of seconds of stop()."""
    import sys
    import time
    from app import openai_adapter as oa
    from app.openai_adapter import OpenAIAgent

    events = []

    async def publish(ev):
        events.append(ev)

    a = OpenAIAgent("shell-kill", publish, system_prompt="SYS", model="deepseek-chat",
                    base_url="http://fake.local", api_key="k", cwd=str(tmp_path), pentest_id=None, role=None)
    if "run_shell" not in a._handlers:
        pytest.skip("run_shell not granted to the default role in this build")
    oa._AUTO_APPROVE.add(a.session_id)  # skip the HITL gate for a benign command

    async def scenario():
        cmd = f'{sys.executable} -c "import time; time.sleep(30)"'
        task = asyncio.ensure_future(a._handlers["run_shell"]({"command": cmd, "timeout": 60}))
        for _ in range(200):  # wait until the child is actually spawned
            if a._proc is not None:
                break
            await asyncio.sleep(0.01)
        assert a._proc is not None
        proc = a._proc
        t0 = time.time()
        await a.stop()
        out = await asyncio.wait_for(task, timeout=5)  # must return well before the 60 s timeout
        assert time.time() - t0 < 5
        assert proc.poll() is not None, "the shell child was not killed"
        assert "interrupted by operator" in out

    try:
        asyncio.run(scenario())
    finally:
        oa._AUTO_APPROVE.discard("shell-kill")


def test_resume_all_clears_spawn_paused(monkeypatch):
    """resume-all lifts a whole pentest's freeze — clears spawn_paused (and reports it)."""
    from app import main
    from app.state import PENTESTS

    PENTESTS["pp"] = {"id": "pp", "spawn_paused": True}
    try:
        res = asyncio.run(main.resume_all_sessions("pp"))
        assert res["spawn_paused"] is False
        assert PENTESTS["pp"]["spawn_paused"] is False
    finally:
        PENTESTS.pop("pp", None)
