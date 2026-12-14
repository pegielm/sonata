"""The integrity check (`audit.integrity`) and its route GET /api/pentests/{pid}/integrity."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import audit as A
from app.knowledge import knowledge as K


def _codes(rows):
    return {r["code"] for r in rows}


@pytest.fixture
def base(tmp_path):
    return str(tmp_path / "outputs")     # base is <workspace>/outputs


def _poc(base: str, name: str = "poc.py") -> str:
    d = Path(base) / "validation"
    d.mkdir(parents=True, exist_ok=True)
    (d / name).write_text("print('pwned')\n", encoding="utf-8")
    return f"outputs/validation/{name}"


def test_empty_store_is_clean(base):
    assert A.integrity(base) == []


def test_rows_use_the_audit_row_shape(base):
    K.write_finding(base, {"title": "Claim", "severity": "high", "status": "validated"})
    rows = A.integrity(base)
    assert rows and all(set(r) == {"level", "code", "item", "detail"} for r in rows)
    assert all(r["level"] in (A.ERROR, A.WARN, A.INFO) for r in rows)
    assert A.format_report(rows)                      # the shared formatter accepts them


def test_validated_with_neither_evidence_nor_poc_is_an_error(base):
    f = K.write_finding(base, {"title": "Bare claim", "severity": "high", "status": "validated"})
    rows = A.integrity(base)
    assert [r["item"] for r in rows if r["code"] == "validated-without-proof"] == [f["id"]]
    assert A.worst_level(rows) == A.ERROR


def test_validated_with_evidence_or_a_real_poc_is_fine(base):
    K.write_finding(base, {"title": "Has evidence", "severity": "high", "status": "validated",
                           "evidence_id": "evidence-x"})
    K.write_finding(base, {"title": "Has poc", "severity": "high", "status": "validated",
                           "poc_path": _poc(base)})
    assert "validated-without-proof" not in _codes(A.integrity(base))
    assert "poc-file-missing" not in _codes(A.integrity(base))


def test_missing_poc_file_is_an_error(base):
    K.write_finding(base, {"title": "Ghost poc", "severity": "low", "status": "refuted",
                           "poc_path": "outputs/validation/nope.py"})
    assert "poc-file-missing" in _codes(A.integrity(base))


def test_duplicate_of_pointing_nowhere_is_an_error(base):
    K.write_finding(base, {"title": "Orphan dup", "severity": "low", "status": "refuted",
                           "duplicate_of": "finding-does-not-exist"})
    assert "duplicate-of-missing" in _codes(A.integrity(base))


def test_needs_info_without_a_reason_warns_and_a_reason_silences_it(base):
    f = K.write_finding(base, {"title": "Vague lead", "severity": "low", "status": "needs-info"})
    rows = [r for r in A.integrity(base) if r["code"] == "needs-info-without-reason"]
    assert len(rows) == 1 and rows[0]["level"] == A.WARN
    K.update_finding(base, f["id"], {"needs_info_reason": "not-in-env"})
    assert "needs-info-without-reason" not in _codes(A.integrity(base))


def test_unlinked_fingerprint_twins_warn_and_linked_ones_do_not(base):
    a = K.write_finding(base, {"title": "SQLi one", "severity": "high", "status": "refuted",
                               "cwe": "CWE-89", "location": "src/db.py:1", "sink": "execute"})
    b = K.write_finding(base, {"title": "SQLi two", "severity": "high", "status": "refuted",
                               "cwe": "cwe-89", "location": "src/db.py:50", "sink": "EXECUTE"})
    assert b["duplicate_of"] == a["id"]
    assert "duplicate-fingerprint-unlinked" not in _codes(A.integrity(base))    # auto-linked at write
    K.update_finding(base, b["id"], {"duplicate_of": ""})                       # operator un-links it
    rows = [r for r in A.integrity(base) if r["code"] == "duplicate-fingerprint-unlinked"]
    assert len(rows) == 1 and a["id"] in rows[0]["item"] and b["id"] in rows[0]["item"]


def test_audit_includes_the_new_integrity_rows_without_double_reporting(base):
    K.write_finding(base, {"title": "Vague lead", "severity": "low", "status": "needs-info",
                           "poc_path": "outputs/validation/nope.py", "duplicate_of": "finding-gone"})
    rows = A.audit(base)
    assert {"needs-info-without-reason", "duplicate-of-missing", "poc-file-missing"} <= _codes(rows)
    assert sum(1 for r in rows if r["code"] == "poc-file-missing") == 1


# ---- the route ------------------------------------------------------------------------------------
@pytest.fixture(scope="module")
def client():
    from app.main import app

    with TestClient(app) as c:
        yield c


def test_integrity_route(client, tmp_path):
    assert client.get("/api/pentests/no-such-pentest/integrity").status_code == 404
    r = client.post("/api/pentests", json={"name": "pytest-integrity", "working_dir": str(tmp_path)})
    assert r.status_code == 200
    pid = r.json()["id"]
    try:
        assert client.get(f"/api/pentests/{pid}/integrity").json() == []
        f = client.post(f"/api/pentests/{pid}/findings", json={
            "title": "Hand-entered claim", "severity": "high", "status": "validated",
            "root_cause_key": "auth:login:sqli", "needs_info_reason": "nonsense"}).json()
        assert f["root_cause_key"] == "auth:login:sqli" and f["needs_info_reason"] == "other"
        rows = client.get(f"/api/pentests/{pid}/integrity").json()
        assert isinstance(rows, list)
        assert {"level": "error", "code": "validated-without-proof", "item": f["id"]}.items() <= rows[0].items()
        full = client.get(f"/api/pentests/{pid}/integrity", params={"full": "true"}).json()
        assert "validated-without-evidence" in _codes(full)       # the wider audit
    finally:
        client.delete(f"/api/pentests/{pid}")


def test_integrity_route_is_documented_and_survives_the_ui_mount(client):
    assert "/api/pentests/{pid}/integrity" in client.get("/openapi.json").json()["paths"]
