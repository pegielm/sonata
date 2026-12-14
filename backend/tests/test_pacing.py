"""Tests for app.pacing - the per-pentest target noise profile. Time is simulated; no real network."""

from __future__ import annotations

import asyncio

import httpx
import pytest

from app import pacing
from app.roles import role_for


class FakeTime:
    def __init__(self) -> None:
        self.now = 1000.0
        self.slept: list[float] = []

    def clock(self) -> float:
        return self.now

    async def sleep(self, s: float) -> None:
        self.slept.append(s)
        self.now += s


@pytest.fixture
def fake_time(monkeypatch):
    ft = FakeTime()
    monkeypatch.setattr(pacing, "_clock", ft.clock)
    monkeypatch.setattr(pacing, "_sleep", ft.sleep)
    monkeypatch.setattr(pacing, "_random", lambda: 0.0)  # no jitter unless a test sets it
    pacing.reset()
    yield ft
    pacing.reset()


def run(coro):
    return asyncio.run(coro)


def test_profile_for_defaults_to_off():
    assert pacing.profile_for(None) is None
    assert pacing.profile_for({}) is None
    assert pacing.profile_for({"noise_profile": "off"}) is None
    assert pacing.profile_for({"noise_profile": "bogus"}) is None
    assert pacing.profile_for({"noise_profile": "Quiet"}).name == "quiet"


def test_host_key_normalises_urls_and_host_port():
    assert pacing.host_key("https://Example.test/a?b=1") == "example.test:443"
    assert pacing.host_key("http://example.test:8080/") == "example.test:8080"
    assert pacing.host_key("example.test:8080") == "example.test:8080"
    assert pacing.host_key("") == ""


def test_off_is_a_no_op(fake_time):
    async def go():
        for _ in range(5):
            async with pacing.paced({"id": "p", "noise_profile": "off"}, "http://t.test/") as p:
                p.observe(429, "30")
            assert p.note == ""

    run(go())
    assert fake_time.slept == []


def test_quiet_spaces_requests_per_host(fake_time):
    pt = {"id": "p1", "noise_profile": "quiet"}  # 1 rps

    async def go():
        for _ in range(3):
            async with pacing.paced(pt, "http://a.test/x"):
                pass
        async with pacing.paced(pt, "http://b.test/x"):  # a different host is not held back
            pass

    run(go())
    assert fake_time.slept == [pytest.approx(1.0), pytest.approx(1.0)]


def test_jitter_only_adds_delay(fake_time, monkeypatch):
    monkeypatch.setattr(pacing, "_random", lambda: 1.0)
    pt = {"id": "p2", "noise_profile": "balanced"}  # 0.25 s interval, jitter 0.3

    async def go():
        for _ in range(2):
            async with pacing.paced(pt, "http://a.test/"):
                pass

    run(go())
    assert fake_time.slept == [pytest.approx(0.25 * 1.3)]


def test_throttle_opens_a_backoff_window_and_says_so(fake_time):
    pt = {"id": "p3", "noise_profile": "balanced"}

    async def go():
        async with pacing.paced(pt, "http://a.test/") as p:
            p.observe(429, None)
        assert "429" in p.note and "4s" in p.note and "not a vulnerability" in p.note
        async with pacing.paced(pt, "http://a.test/") as p2:
            p2.observe(503, None)  # second consecutive throttle doubles the back-off
        assert "8s" in p2.note
        async with pacing.paced(pt, "http://a.test/") as p3:
            p3.observe(200, None)  # success resets the streak
        async with pacing.paced(pt, "http://a.test/") as p4:
            p4.observe(429, None)
        assert "4s" in p4.note

    run(go())
    assert fake_time.slept[0] == pytest.approx(4.0)
    assert fake_time.slept[1] == pytest.approx(8.0)


def test_retry_after_is_honoured_up_to_the_ceiling(fake_time):
    pt = {"id": "p4", "noise_profile": "aggressive"}  # ceiling 30 s

    async def go():
        async with pacing.paced(pt, "http://a.test/") as p:
            p.observe(429, "12")
        assert "12s" in p.note
        async with pacing.paced(pt, "http://a.test/") as p:
            p.observe(429, "9999")
        assert "30s" in p.note

    run(go())


def test_retry_after_parses_http_dates():
    assert pacing.retry_after_seconds("Wed, 21 Oct 2015 07:28:00 GMT", now_wall=1445412470.0) == pytest.approx(10)
    assert pacing.retry_after_seconds("soon") is None
    assert pacing.retry_after_seconds(None) is None


def test_in_flight_cap_serialises_quiet_profile(fake_time):
    pt = {"id": "p5", "noise_profile": "quiet"}
    active = {"now": 0, "max": 0}

    async def one():
        async with pacing.paced(pt, "http://a.test/"):
            active["now"] += 1
            active["max"] = max(active["max"], active["now"])
            await asyncio.sleep(0)
            active["now"] -= 1

    async def go():
        await asyncio.gather(*(one() for _ in range(3)))

    run(go())
    assert active["max"] == 1


def test_prompt_block_only_for_shell_roles():
    assert pacing.prompt_block({"noise_profile": "off"}, role_for("validator")) == ""
    block = pacing.prompt_block({"noise_profile": "quiet"}, role_for("validator"))
    assert "TARGET NOISE PROFILE: quiet" in block and "--max-rate 1" in block and "-T2" in block
    # a role without a shell gets nothing (its HTTP tools are paced anyway)
    no_shell = type("R", (), {"no_tools": ["Bash"]})()
    assert pacing.prompt_block({"noise_profile": "quiet"}, no_shell) == ""


def test_http_request_tool_is_paced_and_reports_throttling(tmp_path, monkeypatch, fake_time):
    from app import agent_http

    pentest = {"id": "pp", "target_address": "http://t.test", "scope": "t.test", "noise_profile": "balanced"}
    monkeypatch.setattr(agent_http, "_pentest_doc", lambda _a, _b: pentest)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(429, headers={"Retry-After": "5"}, text="slow down")

    async def go():
        out = await agent_http.run({"url": "http://t.test/a"}, session_id="s", pentest_id="pp", cwd=str(tmp_path),
                                   approve=None, transport=httpx.MockTransport(handler))
        assert "429" in out and "PACING" in out and "5s" in out
        await agent_http.run({"url": "http://t.test/b"}, session_id="s", pentest_id="pp", cwd=str(tmp_path),
                             approve=None, transport=httpx.MockTransport(handler))

    run(go())
    assert fake_time.slept and fake_time.slept[0] == pytest.approx(5.0)
