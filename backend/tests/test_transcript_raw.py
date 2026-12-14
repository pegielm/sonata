"""`transcripts.read_raw_json_array` — the transcript as pre-serialized JSON, equal to `read_for`."""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from app import transcripts


def _events(n=50):
    return [{"kind": "assistant_text", "session_id": f"s{i % 3}", "text": f"héllo \"q\" \n {i}", "seq": i,
             "ts": 1.5 + i, "nested": {"a": [1, 2, {"b": None}]}} for i in range(1, n + 1)]


def _write(tmp_path, lines: list[str], tail: str = "\n"):
    (tmp_path / transcripts.TRANSCRIPT_FILE).write_text("\n".join(lines) + tail, encoding="utf-8")
    return str(tmp_path)


def test_round_trip_equals_read_for(tmp_path):
    base = _write(tmp_path, [json.dumps(e) for e in _events()])
    raw = transcripts.read_raw_json_array(base)
    assert isinstance(raw, bytes)
    assert json.loads(raw) == transcripts.read_for(base) == _events()


def test_blank_lines_and_crlf_are_skipped(tmp_path):
    evs = _events(4)
    (tmp_path / transcripts.TRANSCRIPT_FILE).write_bytes(
        b"\r\n".join([json.dumps(evs[0]).encode(), b"", json.dumps(evs[1]).encode(), b"   ",
                      json.dumps(evs[2]).encode(), json.dumps(evs[3]).encode()]) + b"\r\n\r\n")
    assert json.loads(transcripts.read_raw_json_array(str(tmp_path))) == evs


def test_torn_last_line_is_skipped(tmp_path):
    evs = _events(5)
    good = [json.dumps(e) for e in evs]
    for torn in ('{"kind":"assistant_text","text":"cut of',      # no closing brace
                 '{"kind":"x","data":{"a":1}',                   # torn, yet ends in "}"
                 '{"kind":"x","data":{"a":1}}garbage}'):
        base = _write(tmp_path, good + [torn], tail="")
        assert json.loads(transcripts.read_raw_json_array(base)) == transcripts.read_for(base) == evs


def test_torn_line_mid_file_is_skipped(tmp_path):
    """After a hard crash the next process appends straight onto the torn tail, so the damage is mid-file."""
    evs = _events(6)
    lines = [json.dumps(e) for e in evs]
    merged = lines[2][:25] + lines[3]  # torn record + the next one on the same line: starts "{", ends "}"
    base = _write(tmp_path, lines[:2] + [merged] + lines[4:])
    assert json.loads(transcripts.read_raw_json_array(base)) == transcripts.read_for(base) == evs[:2] + evs[4:]


def test_missing_and_empty_file(tmp_path):
    assert transcripts.read_raw_json_array(str(tmp_path)) == b"[]"
    assert transcripts.read_raw_json_array(str(tmp_path / "nope")) == b"[]"
    (tmp_path / transcripts.TRANSCRIPT_FILE).write_text("", encoding="utf-8")
    assert transcripts.read_raw_json_array(str(tmp_path)) == b"[]"


@pytest.fixture(scope="module")
def client():
    from app.main import app

    with TestClient(app) as c:
        yield c


def test_endpoint_serves_the_raw_array(client):
    from pathlib import Path

    from app.main import _base_for

    assert client.get("/api/pentests/does-not-exist/transcript").json() == []
    pid = client.post("/api/pentests", json={"name": "pytest-transcript-raw", "mode": "pentest"}).json()["id"]
    try:
        r = client.get(f"/api/pentests/{pid}/transcript")
        assert r.status_code == 200 and r.json() == []
        assert r.headers["content-type"].startswith("application/json")
        base = _base_for(pid)
        evs = _events(20)
        Path(base).mkdir(parents=True, exist_ok=True)
        (Path(base) / transcripts.TRANSCRIPT_FILE).write_text(
            "\n".join(json.dumps(e) for e in evs) + '\n{"torn', encoding="utf-8")
        assert client.get(f"/api/pentests/{pid}/transcript").json() == evs
        # a paging param switches to the bounded envelope; `?limit=n` with no since/before gives the
        # initial payload (all sessions' lifecycle/meta + last n content per session), NOT the raw array.
        env = client.get(f"/api/pentests/{pid}/transcript?limit=2").json()
        assert isinstance(env, dict) and set(env) >= {"events", "first_seq", "last_seq", "has_more", "sessions"}
        assert env["has_more"] is True  # 20 events, 3 sessions, limit 2 per session → more remain
        # `?full=true` still returns the whole array.
        assert client.get(f"/api/pentests/{pid}/transcript?full=true").json() == evs
    finally:
        client.delete(f"/api/pentests/{pid}")
