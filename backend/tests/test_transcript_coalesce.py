"""Streamed-delta coalescing in the durable transcript.

Streaming emits many tiny `assistant_text` deltas (a few characters each). Written one-per-record they
bloat the transcript file and slow replay, so these tests pin the invariant: one message on disk,
byte-identical text, and ordering against non-streamed events preserved.
"""

from __future__ import annotations

import asyncio

import pytest

from app import transcripts as T


@pytest.fixture(autouse=True)
def _isolate(tmp_path):
    """Point the writer at a temp pentest and reset its module-level state between tests."""
    T._PID_BASE.clear(); T._SID_PID.clear(); T._PENDING.clear()
    T._PID_BASE["p1"] = str(tmp_path)
    T._SID_PID["s1"] = "p1"
    T._SID_PID["s2"] = "p1"
    yield str(tmp_path)
    T._PENDING.clear()


def _ev(kind, seq, text=None, sid="s1"):
    e = {"kind": kind, "session_id": sid, "pentest_id": "p1", "seq": seq}
    if text is not None:
        e["text"] = text
    return e


def _write(events):
    """Push events through the real absorb/write path (no event loop needed)."""
    records: list = []
    for e in events:
        T._absorb("p1", e, records)
    records.extend(T._take_pending())
    T._write_batch(records)


def test_token_deltas_collapse_to_one_record(_isolate):
    _write([_ev("assistant_text", i, t) for i, t in enumerate(["I", " now", " have", " a", " plan"], 1)])
    rows = T.read_for(_isolate)
    assert len(rows) == 1, rows
    assert rows[0]["text"] == "I now have a plan"


def test_coalesced_record_keeps_the_latest_seq(_isolate):
    _write([_ev("assistant_text", i, "x") for i in (5, 6, 7)])
    assert T.read_for(_isolate)[0]["seq"] == 7


def test_non_streamed_event_flushes_first_preserving_order(_isolate):
    _write([
        _ev("assistant_text", 1, "before"),
        _ev("tool_call", 2),
        _ev("assistant_text", 3, "after"),
    ])
    rows = T.read_for(_isolate)
    assert [r["kind"] for r in rows] == ["assistant_text", "tool_call", "assistant_text"]
    assert rows[0]["text"] == "before" and rows[2]["text"] == "after"


def test_two_sessions_do_not_bleed_into_each_other(_isolate):
    _write([
        _ev("assistant_text", 1, "aaa", sid="s1"),
        _ev("assistant_text", 2, "bbb", sid="s2"),
        _ev("assistant_text", 3, "AAA", sid="s1"),
    ])
    rows = T.read_for(_isolate)
    by = {r["session_id"]: r["text"] for r in rows}
    assert by["s1"] == "aaaAAA" and by["bbb" if False else "s2"] == "bbb"


def test_a_very_long_stream_is_split_not_unbounded(_isolate):
    chunk = "y" * 500
    _write([_ev("assistant_text", i, chunk) for i in range(1, 41)])  # 20k chars
    rows = T.read_for(_isolate)
    assert len(rows) > 1, "should split past _MAX_COALESCED"
    assert "".join(r["text"] for r in rows) == chunk * 40, "no text lost when splitting"


def test_thinking_is_still_never_persisted(_isolate):
    T.append(_ev("thinking", 1, "secret reasoning"))
    assert T.read_for(_isolate) == []


def test_restore_seq_scans_for_the_max_not_the_last_line(_isolate):
    # coalescing can legitimately write a lower-seq record after a higher-seq one
    _write([_ev("tool_call", 99), _ev("assistant_text", 5, "late")])
    assert T.restore_seq([_isolate]) == 99


def test_flush_forces_out_an_in_progress_message():
    async def go(tmp):
        T._PID_BASE.clear(); T._SID_PID.clear(); T._PENDING.clear()
        T._PID_BASE["p1"] = tmp; T._SID_PID["s1"] = "p1"
        T._absorb("p1", _ev("assistant_text", 1, "half-written"), [])
        assert T.read_for(tmp) == []      # still buffered, nothing on disk
        await T.flush()
        assert T.read_for(tmp)[0]["text"] == "half-written"

    import tempfile
    asyncio.run(go(tempfile.mkdtemp()))
