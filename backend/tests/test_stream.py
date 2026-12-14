"""WebSocket frame batching: the pure coalesce/drain helpers, the bounded non-blocking bus, and the
array-per-frame wire format."""

from __future__ import annotations

import asyncio
import copy
import json

import pytest
from fastapi.testclient import TestClient

from app import stream
from app.state import EventBus
from app.stream import coalesce_events, drain_nowait, encode_frame


def _t(seq, text, sid="s1", kind="assistant_text", **extra):
    return {"kind": kind, "session_id": sid, "text": text, "delta": True, "seq": seq, "ts": float(seq), **extra}


def test_adjacent_deltas_merge_keeping_last_seq_and_ts():
    out = coalesce_events([_t(1, "I"), _t(2, " now"), _t(3, " have")])
    assert out == [{"kind": "assistant_text", "session_id": "s1", "text": "I now have",
                    "delta": True, "seq": 3, "ts": 3.0}]


def test_inputs_are_not_mutated():
    evs = [_t(1, "a"), _t(2, "b"), _t(3, "c")]
    before = copy.deepcopy(evs)
    coalesce_events(evs)
    assert evs == before  # the same dicts sit in every other subscriber's queue


def test_non_adjacent_runs_stay_separate_and_ordered():
    tool = {"kind": "tool_call", "session_id": "s1", "name": "Read", "seq": 3, "ts": 3.0}
    out = coalesce_events([_t(1, "a"), _t(2, "b"), tool, _t(4, "c"), _t(5, "d")])
    assert [(e["kind"], e.get("text"), e["seq"]) for e in out] == [
        ("assistant_text", "ab", 2), ("tool_call", None, 3), ("assistant_text", "cd", 5)]
    assert out[1] is tool  # untouched events pass through as-is


def test_different_session_or_kind_not_merged():
    evs = [_t(1, "a", sid="s1"), _t(2, "b", sid="s2"), _t(3, "c", sid="s1"),
           _t(4, "t", kind="thinking"), _t(5, "u", kind="thinking"), _t(6, "d")]
    out = coalesce_events(evs)
    assert [(e["kind"], e["session_id"], e["text"], e["seq"]) for e in out] == [
        ("assistant_text", "s1", "a", 1), ("assistant_text", "s2", "b", 2), ("assistant_text", "s1", "c", 3),
        ("thinking", "s1", "tu", 5), ("assistant_text", "s1", "d", 6)]


def test_other_kinds_and_differing_fields_never_merge():
    a = {"kind": "status", "session_id": "s1", "state": "running", "seq": 1}
    b = {"kind": "status", "session_id": "s1", "state": "running", "seq": 2}
    assert coalesce_events([a, b]) == [a, b]
    # same kind+session but an extra distinguishing field → left alone
    x, y = _t(1, "a"), _t(2, "b", pentest_id="p1")
    assert coalesce_events([x, y]) == [x, y]
    assert coalesce_events([]) == []


def test_text_concatenation_is_lossless_for_the_fold():
    evs = [_t(i, f"tok{i} ", sid=f"s{i % 2}" if i % 5 == 0 else "s0") for i in range(1, 200)]
    def fold(es):
        acc: dict[str, str] = {}
        for e in es:
            acc[e["session_id"]] = acc.get(e["session_id"], "") + e["text"]
        return acc
    out = coalesce_events(evs)
    assert fold(out) == fold(evs)
    seqs = [e["seq"] for e in out]
    assert seqs == sorted(seqs) and len(set(seqs)) == len(seqs) and seqs[-1] == 199
    assert len(out) < len(evs)


def test_drain_nowait_takes_queued_up_to_cap():
    async def go():
        q: asyncio.Queue = asyncio.Queue()
        for i in range(2, 11):
            q.put_nowait({"seq": i})
        first = {"seq": 1}
        batch = drain_nowait(q, first, cap=4)
        assert [e["seq"] for e in batch] == [1, 2, 3, 4]
        assert [e["seq"] for e in drain_nowait(q, q.get_nowait())] == [5, 6, 7, 8, 9, 10]
        assert drain_nowait(q, {"seq": 99}) == [{"seq": 99}]
    asyncio.run(go())


def test_encode_frame_is_always_a_compact_array():
    frame = encode_frame([{"kind": "status", "session_id": "s", "seq": 1}])
    assert frame == '[{"kind":"status","session_id":"s","seq":1}]'
    assert json.loads(encode_frame([_t(1, "a"), _t(2, "b")])) == [
        {"kind": "assistant_text", "session_id": "s1", "text": "ab", "delta": True, "seq": 2, "ts": 2.0}]


# ---- bus ----

def test_publish_fans_out_with_monotonic_seq():
    async def go():
        bus = EventBus()
        a, b = bus.subscribe(), bus.subscribe()
        for i in range(3):
            await bus.publish({"kind": "status", "state": str(i)})
        got = [a.get_nowait()["seq"] for _ in range(3)]
        assert got == [1, 2, 3] and b.qsize() == 3 and not a.lagged
    asyncio.run(go())


def test_slow_subscriber_is_marked_lagged_not_blocking_and_not_silently_dropped():
    async def go():
        bus = EventBus()
        slow, fast = bus.subscribe(maxsize=3), bus.subscribe()
        # publish must return even though `slow` never reads (it must not block on a full queue).
        for i in range(10):
            await asyncio.wait_for(bus.publish({"kind": "status", "state": str(i)}), timeout=1)
        assert slow.lagged is True
        assert slow not in bus._subscribers  # no longer fed
        assert [slow.get_nowait()["seq"] for _ in range(slow.qsize())] == [1, 2, 3]  # prefix intact, no gaps
        assert fast.lagged is False and fast.qsize() == 10  # other subscribers unaffected
        bus.unsubscribe(slow)  # idempotent after the bus already dropped it
    asyncio.run(go())


def test_default_subscriber_queue_is_bounded():
    bus = EventBus()
    assert bus.subscribe().maxsize == 20000


# ---- wire ----

@pytest.fixture(scope="module")
def client():
    from app.main import app

    with TestClient(app) as c:
        yield c


def test_ws_sends_array_frames_with_merged_deltas(client):
    from app.main import bus

    async def burst():
        # no awaits between publishes that yield to the socket task → they land in one drain
        for tok in ("Hel", "lo", " world"):
            await bus.publish({"kind": "assistant_text", "session_id": "ws-test", "text": tok, "delta": True})
        await bus.publish({"kind": "status", "session_id": "ws-test", "state": "paused"})

    with client.websocket_connect("/ws") as ws:
        client.portal.call(burst)
        got: list[dict] = []
        while not any(e.get("kind") == "status" and e.get("session_id") == "ws-test" for e in got):
            frame = json.loads(ws.receive_text())
            assert isinstance(frame, list)
            got.extend(frame)
    mine = [e for e in got if e.get("session_id") == "ws-test"]
    assert "".join(e["text"] for e in mine if e["kind"] == "assistant_text") == "Hello world"
    seqs = [e["seq"] for e in mine]
    assert seqs == sorted(seqs)
    assert mine[-1]["kind"] == "status"
    assert len(mine) < 4  # the three deltas did not each get their own event


def test_ws_closes_a_lagged_subscriber(client, monkeypatch):
    from starlette.websockets import WebSocketDisconnect

    from app import state
    from app.main import bus

    real = bus.subscribe
    monkeypatch.setattr(bus, "subscribe", lambda maxsize=state.SUBSCRIBER_QUEUE_MAX: real(maxsize=2))

    async def flood():
        for i in range(50):
            await bus.publish({"kind": "status", "session_id": "lag-test", "state": str(i)})

    with client.websocket_connect("/ws") as ws:
        client.portal.call(flood)
        with pytest.raises(WebSocketDisconnect) as exc:
            for _ in range(100):
                ws.receive_text()
        assert exc.value.code == 1013
    assert stream.MAX_BATCH == 256
