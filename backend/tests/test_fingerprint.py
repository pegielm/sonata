"""Deterministic finding fingerprints (dedup) + the optional structured finding fields.

Pins: normalization (line numbers stripped, case/whitespace-insensitive, CWE spelling), the non-blocking
`duplicate_of` link at write time, the reasoned needs-info coercion, and that finding files written
BEFORE these fields existed still load.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from app import finding_gate as G
from app import fingerprint as F
from app import orchestration
from app.knowledge import knowledge as K
from app.schemas import FindingPatch


@pytest.fixture
def base(tmp_path):
    return str(tmp_path / "outputs")


# ---- normalization ----------------------------------------------------------------------------
@pytest.mark.parametrize("raw", ["CWE-89", "cwe-89", " Cwe 89 ", "89", "CWE-89: SQL Injection", "cwe_089"])
def test_cwe_spellings_normalize_to_one_form(raw):
    assert F.normalize_cwe(raw) == "cwe-89"


@pytest.mark.parametrize("raw", ["", None, "unknown", "N/A", "sql injection"])
def test_unknown_cwe_is_blank(raw):
    assert F.normalize_cwe(raw) == ""


@pytest.mark.parametrize("loc,want", [
    ("src/app.py:120", "src/app.py"),
    ("src/app.py:120-140", "src/app.py"),
    ("./SRC\\App.py:7", "src/app.py"),
    ("src/app.py:10, src/other.py:3", "src/app.py"),
    ("src/app.py (login handler)", "src/app.py"),
    ("src/app.py#L12", "src/app.py"),
    ("src/app.py", "src/app.py"),
    ("", ""),
])
def test_file_of_strips_line_numbers(loc, want):
    assert F.file_of(loc) == want


def test_fingerprint_is_16_hex_and_deterministic():
    fp = F.fingerprint("CWE-89", "", "src/db.py:10", "db.py:42 cursor.execute")
    assert len(fp) == 16 and int(fp, 16) >= 0
    assert fp == F.fingerprint("CWE-89", "", "src/db.py:10", "db.py:42 cursor.execute")


def test_fingerprint_ignores_line_numbers_case_and_whitespace():
    a = F.fingerprint("CWE-89", "", "src/db.py:10", "cursor.execute(query)")
    b = F.fingerprint("cwe-89", "", "SRC/db.py:250-260", "  Cursor.Execute(query)  ")
    c = F.fingerprint(" 89 ", "", "./src\\db.py", "cursor.execute(query)")
    assert a == b == c


def test_fingerprint_separates_different_bugs():
    a = F.fingerprint("CWE-89", "", "src/db.py:10", "cursor.execute")
    assert a != F.fingerprint("CWE-79", "", "src/db.py:10", "cursor.execute")   # bug class
    assert a != F.fingerprint("CWE-89", "", "src/other.py:10", "cursor.execute")  # file
    assert a != F.fingerprint("CWE-89", "", "src/db.py:10", "os.system")        # sink


def test_bug_class_falls_back_to_root_cause_key():
    assert F.bug_class("unknown", "Auth : login_query : SQLi") == "sqli"
    assert F.bug_class("CWE-89", "auth:login_query:sqli") == "cwe-89"   # a CWE wins
    assert F.bug_class("", "just-one-segment") == ""
    a = F.fingerprint("", "auth:login_query:sqli", "src/db.py:1", "")
    assert a and a == F.fingerprint("unknown", "AUTH:other_fn:SQLI", "src/db.py:99", "")


def test_no_fingerprint_without_enough_structure():
    assert F.fingerprint("", "", "src/db.py:1", "x") == ""       # no bug class
    assert F.fingerprint("CWE-89", "", "", "") == ""             # neither file nor sink
    assert F.fingerprint() == ""


def test_root_cause_key_normalization():
    assert F.normalize_root_cause_key("  Auth : Login_Query :  SQLi ") == "auth:login_query:sqli"
    assert F.normalize_root_cause_key("unknown") == ""


# ---- collision detection (pure) ---------------------------------------------------------------
def test_duplicate_of_by_fingerprint_and_by_key():
    existing = [
        {"id": "finding-a", "cwe": "CWE-89", "location": "src/db.py:10", "sink": "cursor.execute"},
        {"id": "finding-b", "root_cause_key": "upload:save:path-traversal"},
    ]
    new = {"id": "finding-c", "cwe": "cwe-89", "location": "src/db.py:77", "sink": "Cursor.Execute"}
    assert F.analyze_duplicates(new, existing)["duplicate_of"] == "finding-a"
    assert F.analyze_duplicates({"id": "finding-d", "root_cause_key": "Upload:Save:Path-Traversal"}, existing)["duplicate_of"] == "finding-b"
    assert F.analyze_duplicates({"id": "finding-e", "cwe": "CWE-22", "location": "x.py"}, existing)["duplicate_of"] in (None, "")
    assert F.analyze_duplicates({"id": "finding-f", "title": "no structure"}, existing)["duplicate_of"] in (None, "")


def test_duplicate_of_never_matches_itself_and_prefers_the_original():
    existing = [
        {"id": "finding-dup", "root_cause_key": "a:b:c", "duplicate_of": "finding-orig"},
        {"id": "finding-orig", "root_cause_key": "a:b:c"},
    ]
    assert F.analyze_duplicates({"id": "finding-orig", "root_cause_key": "a:b:c"}, existing[1:])["duplicate_of"] in (None, "")
    assert F.analyze_duplicates({"id": "finding-new", "root_cause_key": "a:b:c"}, existing)["duplicate_of"] == "finding-orig"


# ---- write-time behaviour in the store --------------------------------------------------------
def test_write_finding_stores_fields_and_fingerprint(base):
    row = K.write_finding(base, {
        "title": "SQLi in login", "severity": "high", "cwe": "CWE-89", "location": "src/db.py:10",
        "sink": "src/db.py:42 cursor.execute", "root_cause_key": "auth:login_query:sqli",
        "threat_actor": "unauthenticated remote user", "boundary": "internet -> database",
    })
    assert row["fingerprint"] == F.fingerprint("CWE-89", "", "src/db.py", "src/db.py:42 cursor.execute")
    assert row["duplicate_of"] == ""
    assert row["threat_actor"] == "unauthenticated remote user" and row["boundary"] == "internet -> database"
    again = K.list_findings(base)[0]
    assert again["fingerprint"] == row["fingerprint"] and again["root_cause_key"] == "auth:login_query:sqli"


def test_colliding_finding_is_linked_not_blocked(base):
    first = K.write_finding(base, {"title": "SQLi in login", "severity": "high", "cwe": "CWE-89",
                                   "location": "src/db.py:10", "sink": "cursor.execute"})
    second = K.write_finding(base, {"title": "Login query is injectable", "severity": "high",
                                    "cwe": "cwe-89", "location": "SRC/db.py:12-19", "sink": "Cursor.execute"})
    assert second["id"] != first["id"]
    assert second["fingerprint"] == first["fingerprint"]
    assert second["duplicate_of"] == first["id"]
    assert len(K.list_findings(base)) == 2                      # written, not rejected
    assert "duplicate" in G.duplicate_note(second).lower() and G.duplicate_note(first) == ""


def test_same_root_cause_key_links_even_without_a_fingerprint(base):
    first = K.write_finding(base, {"title": "A", "severity": "low", "root_cause_key": "upload:save:traversal"})
    second = K.write_finding(base, {"title": "B", "severity": "low", "root_cause_key": " Upload:Save:Traversal "})
    assert second["duplicate_of"] == first["id"]


def test_rewriting_the_same_finding_is_not_its_own_duplicate(base):
    f = {"title": "SQLi in login", "severity": "high", "cwe": "CWE-89", "location": "src/db.py:10"}
    K.write_finding(base, f)
    assert K.write_finding(base, f)["duplicate_of"] == ""


def test_unstructured_findings_never_collide(base):
    K.write_finding(base, {"title": "One", "severity": "low"})
    two = K.write_finding(base, {"title": "Two", "severity": "low"})
    assert two["fingerprint"] == "" and two["duplicate_of"] == ""


def test_update_finding_recomputes_the_fingerprint(base):
    row = K.write_finding(base, {"title": "X", "severity": "low", "cwe": "CWE-89", "location": "a.py:1"})
    upd = K.update_finding(base, row["id"], {"location": "b.py:9", "threat_actor": "insider"})
    assert upd["fingerprint"] == F.fingerprint("CWE-89", "", "b.py", "") != row["fingerprint"]
    assert upd["threat_actor"] == "insider"


# ---- backward compatibility -------------------------------------------------------------------
_OLD_FILE = """---
id: finding-legacy-sqli
title: Legacy SQLi
severity: high
location: src/db.py:10
cvss: ''
cwe: CWE-89
status: needs-info
---

an old finding written before the structured fields existed
"""


def test_old_files_without_the_fields_still_load(base):
    d = Path(base) / "findings"
    d.mkdir(parents=True)
    (d / "finding-legacy-sqli.md").write_text(_OLD_FILE, encoding="utf-8")
    [row] = K.list_findings(base)
    assert row["id"] == "finding-legacy-sqli" and row["status"] == "needs-info"
    for k in ("root_cause_key", "sink", "threat_actor", "boundary", "fingerprint", "duplicate_of",
              "needs_info_reason", "next_step"):
        assert row[k] == "", k
    # ...and it still takes part in dedup (fingerprinted on the fly) and survives an update.
    new = K.write_finding(base, {"title": "Fresh SQLi", "severity": "high", "cwe": "89",
                                 "location": "src/db.py:300"})
    assert new["duplicate_of"] == "finding-legacy-sqli"
    upd = K.update_finding(base, "finding-legacy-sqli", {"status": "open"})
    assert upd["fingerprint"] == new["fingerprint"]


# ---- reasoned needs-info ----------------------------------------------------------------------
@pytest.mark.parametrize("raw,want", [
    ("needs-setup", "needs-setup"), ("NOT_IN_ENV", "not-in-env"), (" blocked source ", "blocked-source"),
    ("out-of-scope", "out-of-scope"), ("because reasons", "other"), ("", ""), (None, ""),
])
def test_needs_info_reason_coercion(raw, want):
    assert G.coerce_needs_info_reason(raw) == want


def test_extra_field_helpers_are_optional_friendly():
    assert G.extra_finding_fields({}) == {k: "" for k in G.FINDING_EXTRA_FIELDS}
    assert G.extra_validation_fields({}) == {
        "needs_info_reason": None, "next_step": None, "citation": None, "source_proof": False}
    assert G.extra_validation_fields({"needs_info_reason": "bogus", "next_step": " run it ",
                                      "citation": " app/x.py:7 ", "source_proof": "true"}) == {
        "needs_info_reason": "other", "next_step": "run it", "citation": "app/x.py:7", "source_proof": True}
    assert set(G.FINDING_EXTRA_SCHEMA) == set(G.FINDING_EXTRA_FIELDS)
    assert G.VALIDATION_EXTRA_SCHEMA["needs_info_reason"]["enum"] == list(G.NEEDS_INFO_REASONS)
    # source-backed validation opt-in parses bool or truthy strings
    assert G.wants_source_proof({"source_proof": True}) is True
    assert G.wants_source_proof({"source_proof": "true"}) is True
    assert G.wants_source_proof({}) is False


def test_validation_callback_stores_and_clears_the_reason(base):
    _rec, rec_data, val, _ck = orchestration.make_callbacks(base, None)
    f = K.write_finding(base, {"title": "Lead", "severity": "low"})
    row = val({"id": f["id"], "status": "needs-info", "needs_info_reason": "Needs_Setup",
               "next_step": "get a test account"})
    assert (row["status"], row["needs_info_reason"], row["next_step"]) == (
        "needs-info", "needs-setup", "get a test account")
    row = val({"id": f["id"], "status": "needs-info", "needs_info_reason": "weird"})
    assert row["needs_info_reason"] == "other"
    ev = rec_data({"kind": "evidence", "title": "proof", "body": "HTTP/1.1 200 OK ... leaked row dump ..."})
    row = val({"id": f["id"], "status": "validated", "evidence_id": ev["id"]})
    assert row["status"] == "validated" and row["needs_info_reason"] == ""   # stale reason cleared


def test_finding_patch_accepts_the_new_optional_fields(base):
    body = FindingPatch(title="Manual", severity="low", needs_info_reason="nonsense", status="needs-info",
                        root_cause_key="a:b:c", sink="x.py:1", threat_actor="t", boundary="b", next_step="n")
    row = K.write_finding(base, body.model_dump(exclude_none=True))
    assert row["needs_info_reason"] == "other" and row["root_cause_key"] == "a:b:c" and row["next_step"] == "n"
    assert FindingPatch().model_dump(exclude_none=True) == {}     # everything stays optional


# ---- web (black-box) findings: endpoint, not free-text sink -------------------------------------------------
def test_web_findings_on_the_same_endpoint_share_a_fingerprint():
    from app.fingerprint import endpoint_of, fingerprint

    # differently shaped locations filed by two hunters for the same bugs
    a = fingerprint("CWE-78", "ping:check_output:cmd_injection", "http://127.0.0.1:5000/ping (query parameter: host)",
                    "subprocess.check_output")
    b = fingerprint("CWE-78", "ping:subprocess:command-injection", "http://127.0.0.1:5000/ping - host parameter",
                    "shell")
    assert a and a == b
    c = fingerprint("CWE-89", "", "GET http://127.0.0.1:5000/login?username=<payload> (parameter: username)", "")
    d = fingerprint("cwe-89", "", "http://127.0.0.1:5000/login (query parameter: username)", "query")
    assert c and c == d
    # a different bug class or endpoint stays distinct
    assert fingerprint("CWE-22", "", "http://127.0.0.1:5000/ping", "") != a
    assert fingerprint("CWE-78", "", "http://127.0.0.1:5000/calc", "") != a
    assert endpoint_of("POST /api/v1/users/ - body") == "/api/v1/users"
    assert endpoint_of("app.py:41") == "" and endpoint_of("config.py (accessible via /read endpoint)") == ""
