"""GZipMiddleware: large JSON is compressed on request, small bodies and the websocket are untouched."""

from __future__ import annotations

import gzip
import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import transcripts


@pytest.fixture(scope="module")
def client():
    from app.main import app

    with TestClient(app) as c:
        yield c


@pytest.fixture()
def big_pentest(client):
    from app.main import _base_for

    pid = client.post("/api/pentests", json={"name": "pytest-gzip", "mode": "pentest"}).json()["id"]
    evs = [{"kind": "assistant_text", "session_id": "s", "text": "the same words again " * 5, "seq": i}
           for i in range(1, 400)]
    base = Path(_base_for(pid))
    base.mkdir(parents=True, exist_ok=True)
    (base / transcripts.TRANSCRIPT_FILE).write_text("\n".join(json.dumps(e) for e in evs) + "\n", encoding="utf-8")
    try:
        yield pid, evs
    finally:
        client.delete(f"/api/pentests/{pid}")


def test_large_json_is_gzipped_when_accepted(client, big_pentest):
    pid, evs = big_pentest
    url = f"/api/pentests/{pid}/transcript"
    with client.stream("GET", url, headers={"Accept-Encoding": "gzip"}) as r:
        assert r.headers.get("content-encoding") == "gzip"
        assert "accept-encoding" in r.headers.get("vary", "").lower()
        wire = b"".join(r.iter_raw())
    plain = gzip.decompress(wire)
    assert json.loads(plain) == evs
    assert len(wire) * 5 < len(plain)  # repetitive JSON compresses hard
    assert client.get(url, headers={"Accept-Encoding": "gzip"}).json() == evs  # transparently decoded


def test_not_gzipped_without_accept_encoding(client, big_pentest):
    pid, evs = big_pentest
    r = client.get(f"/api/pentests/{pid}/transcript", headers={"Accept-Encoding": "identity"})
    assert "content-encoding" not in r.headers
    assert r.json() == evs


def test_small_response_is_left_alone(client):
    r = client.get("/api/health", headers={"Accept-Encoding": "gzip"})
    assert r.status_code == 200 and "content-encoding" not in r.headers


def test_websocket_still_works_through_the_middleware(client):
    from app.main import bus

    async def pub():
        await bus.publish({"kind": "status", "session_id": "gzip-ws", "state": "paused"})

    with client.websocket_connect("/ws") as ws:
        client.portal.call(pub)
        seen: list[dict] = []
        while not any(e.get("session_id") == "gzip-ws" for e in seen):
            seen.extend(json.loads(ws.receive_text()))
