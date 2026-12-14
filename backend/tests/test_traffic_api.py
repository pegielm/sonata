"""Tests for app.traffic_api - the recorded-evidence browser and operator replay. No real network."""

from __future__ import annotations

import asyncio
import json
import os

import httpx
import pytest
from fastapi.testclient import TestClient

from app import http_tool, traffic_api
from app.scope import parse_scope


class Recorder:
    def __init__(self, status: int = 200, body: str = "hello") -> None:
        self.seen: list[httpx.Request] = []
        self.status, self.body = status, body

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.seen.append(request)
        return httpx.Response(self.status, headers={"Content-Type": "text/plain"}, text=self.body)


@pytest.fixture
def client():
    from app.main import app

    with TestClient(app) as c:
        yield c


@pytest.fixture
def pentest(client, tmp_path):
    pid = client.post("/api/pentests", json={"name": "traffic-pytest", "working_dir": str(tmp_path),
                                             "target_address": "http://app.test"}).json()["id"]
    yield pid, os.path.join(str(tmp_path), "outputs", "evidence")
    client.delete(f"/api/pentests/{pid}")


def record(ev_dir: str, method: str, url: str, *, headers=None, body=None, status=200, text="hello") -> str:
    rec = Recorder(status, text)
    res = asyncio.run(http_tool.http_request(method=method, url=url, headers=headers, body=body,
                                             scope=parse_scope("http://app.test", None), evidence_dir=ev_dir,
                                             transport=httpx.MockTransport(rec)))
    assert res.evidence_id
    return res.evidence_id


def test_list_is_empty_without_evidence(client, pentest):
    pid, _ = pentest
    assert client.get(f"/api/pentests/{pid}/traffic").json() == {"items": [], "total": 0}
    assert client.get("/api/pentests/nope/traffic").status_code == 404


def test_list_and_detail_show_exchange_and_linked_findings(client, pentest):
    pid, ev_dir = pentest
    eid = record(ev_dir, "GET", "http://app.test/login", headers={"Authorization": "Bearer abcdefgh"})
    from app.knowledge import knowledge

    base = os.path.dirname(ev_dir)
    f = knowledge.write_finding(base, {"title": "Info leak", "severity": "low", "evidence_id": eid})
    knowledge.write_finding(base, {"title": "Unrelated", "severity": "low"})
    items = client.get(f"/api/pentests/{pid}/traffic").json()["items"]
    assert len(items) == 1
    row = items[0]
    assert row["id"] == eid and row["method"] == "GET" and row["status"] == 200
    assert row["url"] == "http://app.test/login" and row["replayable"] is True
    assert row["findings"] == [f["id"]]
    det = client.get(f"/api/pentests/{pid}/traffic/{eid}").json()
    assert det["intact"] is True and "hello" in det["response"]
    assert det["request"].startswith("GET /login HTTP/1.1")
    assert "abcdefgh" not in det["request"]  # stored redacted


def test_detail_rejects_bad_ids(client, pentest):
    pid, _ = pentest
    assert client.get(f"/api/pentests/{pid}/traffic/ev-nope").status_code == 404
    assert client.get(f"/api/pentests/{pid}/traffic/..%2F..%2Fsecret").status_code == 404


def test_replay_resends_and_records_new_evidence(client, pentest, monkeypatch):
    pid, ev_dir = pentest
    eid = record(ev_dir, "GET", "http://app.test/a?x=1", headers={"X-Test": "1", "Cookie": "sid=secretvalue"})
    rec = Recorder(200, "hello")
    monkeypatch.setattr(traffic_api, "_transport", httpx.MockTransport(rec))
    r = client.post(f"/api/pentests/{pid}/traffic/{eid}/replay", json={}).json()
    assert len(rec.seen) == 1
    sent = rec.seen[0]
    assert str(sent.url) == "http://app.test/a?x=1" and sent.headers.get("x-test") == "1"
    assert "cookie" not in sent.headers  # redacted on disk → not re-sent
    assert [h.lower() for h in r["dropped_headers"]] == ["cookie"]
    assert r["comparison"] == {"status_same": True, "body_same": True, "size_delta": 0}
    new_id = r["replay"]["id"]
    assert new_id and new_id != eid and r["replay"]["replay_of"] == eid
    meta = json.loads(open(os.path.join(ev_dir, f"{new_id}.json"), encoding="utf-8").read())
    assert meta["replay_of"] == eid and meta["replayed_by"] == "operator"
    assert client.get(f"/api/pentests/{pid}/traffic").json()["total"] == 2


def test_replay_header_override_and_changed_response(client, pentest, monkeypatch):
    pid, ev_dir = pentest
    eid = record(ev_dir, "GET", "http://app.test/me", headers={"Authorization": "Bearer old-token"})
    rec = Recorder(401, "denied!")
    monkeypatch.setattr(traffic_api, "_transport", httpx.MockTransport(rec))
    r = client.post(f"/api/pentests/{pid}/traffic/{eid}/replay",
                    json={"headers": {"Authorization": "Bearer fresh"}}).json()
    assert rec.seen[0].headers["authorization"] == "Bearer fresh"
    assert r["dropped_headers"] == []
    assert r["comparison"]["status_same"] is False and r["comparison"]["body_same"] is False


def test_state_changing_replay_needs_confirmation(client, pentest, monkeypatch):
    pid, ev_dir = pentest
    eid = record(ev_dir, "POST", "http://app.test/api/items", body='{"a":1}',
                 headers={"Content-Type": "application/json"})
    rec = Recorder(201, "created")
    monkeypatch.setattr(traffic_api, "_transport", httpx.MockTransport(rec))
    r = client.post(f"/api/pentests/{pid}/traffic/{eid}/replay", json={})
    assert r.status_code == 409 and rec.seen == []
    r = client.post(f"/api/pentests/{pid}/traffic/{eid}/replay", json={"confirm": True}).json()
    assert rec.seen[0].method == "POST" and rec.seen[0].content == b'{"a":1}'
    assert r["replay"]["status"] == 201


def test_replay_stays_inside_scope(client, pentest, monkeypatch):
    pid, ev_dir = pentest
    # evidence recorded while the scope still covered other.test (e.g. an approved out-of-scope request)
    rec0 = Recorder()
    res = asyncio.run(http_tool.http_request(method="GET", url="http://other.test/", scope=None,
                                             evidence_dir=ev_dir, transport=httpx.MockTransport(rec0)))
    rec = Recorder()
    monkeypatch.setattr(traffic_api, "_transport", httpx.MockTransport(rec))
    r = client.post(f"/api/pentests/{pid}/traffic/{res.evidence_id}/replay", json={}).json()
    assert r["refused"] is True and rec.seen == []


def test_parse_request_file_round_trip():
    headers, body = traffic_api.parse_request_file(b"POST /x HTTP/1.1\nHost: a\nX-A: b: c\n\nline1\n\nline2")
    assert headers == [("Host", "a"), ("X-A", "b: c")] and body == b"line1\n\nline2"


def test_tampered_evidence_cannot_point_at_other_files(client, pentest, tmp_path):
    """C8: request_file / response_file in the (agent-writable) evidence JSON are not trusted as paths."""
    pid, ev_dir = pentest
    eid = record(ev_dir, "GET", "http://app.test/x")
    secret = tmp_path / "outside-secret.txt"
    secret.write_text("TOP-SECRET-HOST-FILE", encoding="utf-8")
    meta_p = os.path.join(ev_dir, f"{eid}.json")
    meta = json.load(open(meta_p, encoding="utf-8"))
    meta["request_file"] = str(secret)
    meta["response_file"] = "../../outside-secret.txt"
    json.dump(meta, open(meta_p, "w", encoding="utf-8"))
    r = client.get(f"/api/pentests/{pid}/traffic/{eid}")
    assert r.status_code == 200 and "TOP-SECRET-HOST-FILE" not in r.text
    r = client.post(f"/api/pentests/{pid}/traffic/{eid}/replay", json={})
    assert r.status_code == 409 and "TOP-SECRET" not in r.text
