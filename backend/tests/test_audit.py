"""The batch audit — contradictions the write-time `finding_gate` structurally cannot see.

Covers duplicate findings that a reporter de-duplicated in prose (so its own count was wrong), leads
that ended the run never triaged, planned surfaces that went silent, and captured evidence wired to no
finding.
"""

from __future__ import annotations

import pytest

from app import audit as A
from app.knowledge import knowledge as K


def _codes(rows):
    return {r["code"] for r in rows}


@pytest.fixture
def base(tmp_path):
    return str(tmp_path)


# ---- the gate's blind spots ----------------------------------------------------------------------
def test_validated_without_evidence_is_an_error(base):
    K.write_finding(base, {"title": "Hand edited claim", "severity": "high", "status": "validated"})
    rows = A.audit(base)
    assert "validated-without-evidence" in _codes(rows)
    assert A.worst_level(rows) == A.ERROR


def test_missing_poc_file_is_an_error(base):
    K.write_finding(base, {"title": "Points at nothing", "severity": "high", "status": "needs-info",
                           "poc_path": "outputs/validation/does_not_exist.py"})
    assert "poc-file-missing" in _codes(A.audit(base))


def test_dangling_evidence_id_is_an_error(base):
    K.write_finding(base, {"title": "Ghost evidence", "severity": "high", "status": "validated",
                           "evidence_id": "evidence-not-on-disk"})
    assert "evidence-row-missing" in _codes(A.audit(base))


# ---- relationships between rows (cross-record contradictions) ------------------------------------------
def test_duplicate_findings_are_flagged(base):
    """Two findings for one bug, same file, one validated and one left open."""
    K.write_finding(base, {"title": "2FA gate is bypassed by API-key authentication",
                           "severity": "medium", "status": "open",
                           "location": "backend/app/__init__.py:848-866"})
    K.write_finding(base, {"title": "2FA gate only inspects JWT claims; API-key authentication bypasses 2FA",
                           "severity": "medium", "status": "validated",
                           "location": "backend/app/__init__.py:850-863"})
    assert "possible-duplicate" in _codes(A.audit(base))


def test_findings_left_open_are_flagged_as_never_triaged(base):
    K.write_finding(base, {"title": "A lead nobody resolved", "severity": "low", "status": "open"})
    rows = [r for r in A.audit(base) if r["code"] == "never-triaged"]
    assert len(rows) == 1


def test_orphan_evidence_is_reported(base):
    K.write_data(base, kind="evidence", title="captured live chain", body="HTTP 200 …")
    K.write_finding(base, {"title": "Unrelated", "severity": "low", "status": "needs-info"})
    assert "orphan-evidence" in _codes(A.audit(base))


def test_planned_surface_with_no_finding_is_flagged_silent(base):
    K.write_data(base, kind="test_plan", title="TP-19 XSS html sinks and CSP", body="plan")
    K.write_finding(base, {"title": "Backup hook command execution", "severity": "critical",
                           "status": "validated", "evidence_id": "e", "location": "backend/x.py"})
    assert "surface-silent" in _codes(A.audit(base))


# ---- a healthy store stays quiet ------------------------------------------------------------------
def test_clean_store_produces_no_errors(base):
    ev = K.write_data(base, kind="evidence", title="proof of rce",
                      body="HTTP 200 against 127.0.0.1 -> PWNED")
    K.write_finding(base, {"title": "Backup hook command execution", "severity": "critical",
                           "status": "validated", "evidence_id": ev["id"],
                           "provenance": "confirmed", "location": "backend/app/x.py:10"})
    rows = A.audit(base)
    assert A.worst_level(rows) != A.ERROR, rows


def test_empty_store_is_clean(base):
    assert A.audit(base) == []
