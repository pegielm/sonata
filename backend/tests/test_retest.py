"""Retest mode: the 'fixed' provenance gate, the shared retest_verdict tool (history, status untouched) and the
POST /api/pentests/{pid}/retest route (launch is stubbed — no model calls)."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app import finding_gate as fg
from app.agent_verdicts import run_retest
from app.knowledge import knowledge as K


# ---- gate ------------------------------------------------------------------------------------------
def test_retest_targets_from_target_and_url_location():
    t = fg.retest_targets({"location": "GET /api/login?x=1"}, "http://10.0.0.5:8080")
    assert "10.0.0.5:8080" in t and "10.0.0.5" in t and "/api/login" in t
    assert fg.retest_targets({"location": "src/a.py:10"}, None) == []


def test_fixed_requires_a_real_rerun():
    v, why = fg.gate_retest("fixed", targets=["10.0.0.5"])
    assert v == "inconclusive" and "not accepted" in why
    ev = "GET http://10.0.0.5/api/login → 403 Forbidden (filter now rejects the payload)"
    assert fg.gate_retest("fixed", evidence_text=ev, targets=["10.0.0.5"]) == ("fixed", "")
    # evidence that never touched the target does not count
    v, why = fg.gate_retest("fixed", evidence_text="ran locally against a mock, got 403 back", targets=["10.0.0.5"])
    assert v == "inconclusive" and "does not reference" in why
    # the session's real execution output is accepted when it contains the target
    assert fg.gate_retest("fixed", exec_output="curl http://10.0.0.5/x -> 404", targets=["10.0.0.5"]) == ("fixed", "")
    # a broken http evidence record is never enough
    v, _ = fg.gate_retest("fixed", evidence_text=ev, evidence_error="tampered", targets=["10.0.0.5"])
    assert v == "inconclusive"


def test_other_verdicts_pass_through():
    assert fg.gate_retest("still-vulnerable") == ("still-vulnerable", "")
    assert fg.gate_retest("Inconclusive") == ("inconclusive", "")
    assert fg.gate_retest("whatever")[0] == "inconclusive"


# ---- shared tool -----------------------------------------------------------------------------------
def test_run_retest_appends_history_and_never_touches_status(tmp_path):
    base = str(tmp_path)
    f = K.write_finding(base, {"title": "IDOR on invoices", "severity": "high", "location": "/api/invoices/1"})
    K.update_finding(base, f["id"], {"status": "validated"})
    ev = K.write_data(base, kind="evidence", title="retest invoices",
                      body="GET /api/invoices/1 as user B → 403 Forbidden now (was 200 with A's invoice)")
    out, row = run_retest({"finding_id": f["id"], "verdict": "fixed", "notes": "403 now",
                           "evidence_id": ev["id"]}, pentest_id=None, session_id="s1", base=base)
    assert row["retest_verdict"] == "fixed" and row["status"] == "validated"
    assert row["retest_at"] and len(row["retest_history"]) == 1
    out, row = run_retest({"finding_id": f["id"], "verdict": "fixed", "notes": "trust me"},
                          pentest_id=None, base=base)
    assert row["retest_verdict"] == "inconclusive" and row["status"] == "validated"
    assert [h["verdict"] for h in row["retest_history"]] == ["fixed", "inconclusive"]
    assert row["retest_history"][1]["requested"] == "fixed" and row["retest_history"][1]["gate_reason"]
    assert "not accepted" in out
    # history survives a re-report of the same finding
    again = K.write_finding(base, {"title": f["title"], "severity": "high"})
    assert len(again["retest_history"]) == 2


def test_select_findings_defaults_to_validated():
    from app.retest_api import select_findings

    fs = [{"id": "finding-a", "title": "A", "status": "validated"}, {"id": "finding-b", "title": "B", "status": "open"}]
    todo, skipped = select_findings(fs, None)
    assert [f["id"] for f in todo] == ["finding-a"] and skipped == []
    todo, skipped = select_findings(fs, ["b", "finding-a", "finding-a", "zzz"])
    assert [f["id"] for f in todo] == ["finding-b", "finding-a"]
    assert skipped == [{"finding_id": "zzz", "reason": "not found"}]


# ---- route -----------------------------------------------------------------------------------------
@pytest.fixture
def client():
    from app.main import app

    with TestClient(app) as c:
        yield c


def test_retest_route_launches_one_retester_per_validated_finding(client, tmp_path, monkeypatch):
    from app import orchestration

    calls: list[dict] = []

    async def fake_launch(pentest, **kw):
        calls.append(kw)
        return {"id": f"sid{len(calls)}", "name": kw.get("name"), "role": kw.get("role_key")}

    monkeypatch.setattr(orchestration, "launch_agent", fake_launch)
    assert client.post("/api/pentests/nope/retest", json={}).status_code == 404
    pid = client.post("/api/pentests", json={"name": "retest-pytest", "working_dir": str(tmp_path)}).json()["id"]
    try:
        a = client.post(f"/api/pentests/{pid}/findings", json={"title": "SQLi", "severity": "high"}).json()
        client.post(f"/api/pentests/{pid}/findings", json={"title": "Banner", "severity": "low"})
        client.put(f"/api/pentests/{pid}/findings/{a['id']}", json={"status": "validated"})
        r = client.post(f"/api/pentests/{pid}/retest", json={}).json()
        assert [x["finding_id"] for x in r["launched"]] == [a["id"]]
        assert calls[0]["role_key"] == "retester" and calls[0]["refs"] == a["id"]
        assert f"retest_verdict('{a['id']}'" in calls[0]["context"]
        r = client.post(f"/api/pentests/{pid}/retest").json()  # no body → same default
        assert len(r["launched"]) == 1
    finally:
        client.delete(f"/api/pentests/{pid}")
