"""Finding near-duplicate detection, loot read/use accounting, report hygiene and the PoC-path gate."""

from __future__ import annotations

import json

from app import agent_loot, export as X, finding_gate as fg, fingerprint as fp, loot

# ---- 2: finding dedup ---------------------------------------------------------------------------------
A = {"id": "finding-sqli-login", "cwe": "CWE-89", "location": "app/auth.py:42",
     "sink": "cursor.execute with f-string in login()", "title": "SQLi in login"}
B = {"id": "finding-login-query-injectable", "cwe": "89", "location": "app/auth.py:40-48",
     "sink": "SQL query built via f-string passed to cursor.execute in login()", "title": "Login query is injectable"}
C = {"id": "finding-sqli-search", "cwe": "CWE-89", "location": "app/auth.py:90",
     "sink": "cursor.execute with f-string in search()", "title": "SQLi in search"}
D = {"id": "finding-orm-extra", "cwe": "CWE-89", "location": "app/auth.py:120", "sink": "Django ORM extra() where clause",
     "title": "ORM extra injection"}


def test_same_bug_different_sink_wording_is_a_duplicate():
    assert fp.fingerprint_of(A) != fp.fingerprint_of(B)  # the primary key misses it …
    r = fp.analyze_duplicates(B, [A])
    assert r == {"duplicate_of": "finding-sqli-login", "similar": [], "reason": "near-match"}


def test_distinct_bugs_in_the_same_file_are_not_merged():
    assert fp.analyze_duplicates(C, [A])["duplicate_of"] == ""  # same sink wording, different function
    r = fp.analyze_duplicates(D, [A, C])
    assert r["duplicate_of"] == "" and set(r["similar"]) == {"finding-sqli-login", "finding-sqli-search"}
    assert fp.analyze_duplicates({**D, "cwe": "CWE-79"}, [A])["similar"] == []  # other bug class


def test_explicit_duplicate_of_is_parsed():
    e = {"id": "finding-x", "title": "Login SQLi (duplicate of finding-sqli-login)", "cwe": "CWE-79"}
    assert fp.analyze_duplicates(e, [A, C])["duplicate_of"] == "finding-sqli-login"
    assert fp.analyze_duplicates({"id": "finding-y", "title": "t"}, [A], body="Duplicate of: finding-sqli-search")[
        "duplicate_of"] == ""  # not an existing id → ignored
    assert fp.explicit_duplicate_of({"title": "duplicate of the above"}, ["finding-a"]) == ""
    assert fp.sink_similarity(A["sink"], B["sink"]) >= fp.SINK_SIMILARITY_THRESHOLD > fp.sink_similarity(A["sink"],
                                                                                                         D["sink"])


def test_primary_fingerprint_still_wins():
    twin = {**A, "id": "finding-twin", "location": "app/auth.py:43"}
    assert fp.analyze_duplicates(twin, [A])["reason"] == "fingerprint"


# ---- 3: loot read / use ---------------------------------------------------------------------------------
def _seed(b):
    r1 = loot.record(b, kind="credential", title="admin pw", value="Sup3rS3cret!", username="admin",
                     works_on="app-B 10.0.0.9:8080 login")
    r2 = loot.record(b, kind="flag", title="user flag", value="FLAG{abcdef0123}", where_found="app-A")
    return r1, r2


def test_read_loot_index_filters_and_values(tmp_path):
    b = str(tmp_path)
    r1, r2 = _seed(b)
    idx = agent_loot.run_read({}, pentest_id=None, session_id="s1", base=b)
    assert r1["id"] in idx and r2["id"] in idx and "Sup3rS3cret!" not in idx and "FLAG{abcdef0123}" not in idx
    assert "user=admin" in idx
    assert all(not r["used_by"] for r in loot.list_loot(b))  # listing is not using
    only = agent_loot.run_read({"target": "10.0.0.9:8080"}, pentest_id=None, session_id="s1", base=b)
    assert r1["id"] in only and r2["id"] not in only
    assert r2["id"] in agent_loot.run_read({"kind": "flag"}, pentest_id=None, session_id="s1", base=b)
    assert r1["id"] in agent_loot.run_read({"query": "admin"}, pentest_id=None, session_id="s1", base=b)
    vals = agent_loot.run_read({"ids": [r1["id"], "loot-nope"]}, pentest_id=None, session_id="s1", base=b)
    assert "Sup3rS3cret!" in vals and "FLAG{" not in vals and "loot-nope" in vals
    by_id = {r["id"]: r for r in loot.list_loot(b)}
    assert by_id[r1["id"]]["used_by"] == ["s1"] and by_id[r2["id"]]["used_by"] == []


def test_repeat_read_with_nothing_new_is_one_line(tmp_path):
    b = str(tmp_path)
    r1, _ = _seed(b)
    agent_loot.run_read({}, pentest_id=None, session_id="s1", base=b)
    again = agent_loot.run_read({}, pentest_id=None, session_id="s1", base=b)
    assert again.startswith("No new loot since") and "\n" not in again
    r3 = loot.record(b, kind="secret", title="api token", value="tok_ABCDEFGH1234")
    new = agent_loot.run_read({}, pentest_id=None, session_id="s1", base=b)
    assert r3["id"] in new and r1["id"] not in new and "new since your last read" in new
    assert r1["id"] in agent_loot.run_read({"all": True}, pentest_id=None, session_id="s1", base=b)
    # another session has its own read state
    assert r1["id"] in agent_loot.run_read({}, pentest_id=None, session_id="s2", base=b)


def test_use_loot_records_how(tmp_path):
    b = str(tmp_path)
    r1, _ = _seed(b)
    out = agent_loot.run_use({"id": r1["id"], "how": "app-B /admin login — worked"}, pentest_id=None,
                             session_id="s9", base=b)
    assert "Sup3rS3cret!" in out
    row = loot.get(b, r1["id"])
    assert row["used_by"] == ["s9"] and row["uses"][0]["how"] == "app-B /admin login — worked"
    assert agent_loot.run_use({"id": r1["id"]}, pentest_id=None, base=b).startswith("ERROR")
    assert agent_loot.run_use({"id": "loot-x", "how": "y"}, pentest_id=None, base=b).startswith("ERROR")
    assert {"id", "how"} == set(agent_loot.USE_PARAMS) and agent_loot.USE_REQUIRED == ["id", "how"]
    assert {"kind", "target", "query", "since", "all", "ids"} <= set(agent_loot.READ_PARAMS)


def test_inflated_legacy_used_by_is_migrated(tmp_path):
    rows = [{"id": "loot-old", "kind": "secret", "title": "t", "value": "v" * 12, "created_at": "2025-01-01",
             "updated_at": "2025-01-01", "used_by": [f"s{i}" for i in range(26)]}]
    (tmp_path / "loot.json").write_text(json.dumps(rows), encoding="utf-8")
    row = loot.get(str(tmp_path), "loot-old")
    assert row["used_by"] == [] and row["uses"] == [] and len(row["listed_by_legacy"]) == 26


def test_short_values_are_not_revealed_by_redaction():
    assert loot.redact("pw1") == "p…[3 chars]" and loot.redact("VAL4") == "V…[4 chars]"
    assert loot.redact("ab") == "…[2 chars]"
    assert loot.redact("VALUE-0123456") == "VALU…[13 chars]"


# ---- 4: report hygiene + masking -------------------------------------------------------------------------
LOOT = [{"id": "loot-c1", "kind": "credential", "title": "admin pw", "value": "Sup3rS3cret!"},
        {"id": "loot-f1", "kind": "flag", "title": "flag", "value": "FLAG{abcdef0123}"},
        {"id": "loot-h1", "kind": "host-fact", "title": "internal", "value": "127.0.0.1:8003"},
        {"id": "loot-s1", "kind": "credential", "title": "short", "value": "admin"}]


def test_report_issues(tmp_path):
    out = tmp_path / "outputs"
    (out / "validation").mkdir(parents=True)
    (out / "validation" / "poc_ok.py").write_text("print(1)", encoding="utf-8")
    findings = [
        {"id": "finding-a", "title": "SQL injection in login", "status": "validated", "evidence_id": "ev-1",
         "poc_path": "outputs/validation/poc_ok.py", "detail": "Logged in with Sup3rS3cret! as admin"},
        {"id": "finding-b", "title": "Stored XSS in comments", "status": "validated"},
        {"id": "finding-c", "title": "IDOR on invoices", "status": "validated", "evidence_id": "ev-2",
         "poc_path": "outputs/validation/missing.py"},
        {"id": "finding-d", "title": "Open redirect", "status": "open", "detail": "FLAG{abcdef0123}"},
    ]
    reports = [{"title": "Executive summary", "body": "Overall weak."},
               {"title": "Authentication", "body": "See finding-a. Flag FLAG{abcdef0123} captured."},
               {"title": "Misc observations", "body": "Banner disclosure everywhere."}]
    issues = X.report_issues_for(findings, reports, LOOT, base=str(out))
    kinds = [(i["kind"], i.get("loot_id") or i.get("finding_id") or i.get("section")) for i in issues]
    assert ("loot_value", "loot-c1") in kinds and ("loot_value", "loot-f1") in kinds
    assert not any(k == ("loot_value", "loot-h1") or k == ("loot_value", "loot-s1") for k in kinds)
    assert ("missing_evidence", "finding-b") in kinds and ("missing_evidence", "finding-c") in kinds
    assert ("missing_evidence", "finding-a") not in kinds
    assert ("unlinked_finding", "Misc observations") in kinds
    assert ("unlinked_finding", "Executive summary") not in kinds and ("unlinked_finding", "Authentication") not in kinds
    assert ("unlinked_finding", "finding-b") in kinds and ("unlinked_finding", "finding-a") not in kinds
    assert all("Sup3rS3cret!" not in i["detail"] and "FLAG{abcdef0123}" not in i["detail"] for i in issues)


def test_exports_mask_raw_loot_values_by_default():
    findings = [{"id": "finding-a", "title": "Auth bypass", "status": "validated", "evidence_id": "ev",
                 "detail": "password Sup3rS3cret! works; flag FLAG{abcdef0123}; user admin", "severity": "high"}]
    reports = [{"title": "Auth", "body": "used Sup3rS3cret!"}]
    pentest = {"id": "p", "name": "t", "target_address": "10.0.0.1"}
    for fmt in X.FORMATS:
        body = X.render(fmt, pentest, findings, reports, loot=LOOT, generated_at="2026-01-01T00:00:00Z")
        assert "Sup3rS3cret!" not in body and "FLAG{abcdef0123}" not in body, fmt
        if fmt != "sarif":
            assert "loot:loot-c1 masked" in body, fmt
    raw = X.render("markdown", pentest, findings, reports, loot=LOOT, mask_secrets=False)
    assert "Sup3rS3cret!" in raw
    assert "admin" in X.mask_findings([{"detail": "user admin, pw Sup3rS3cret!x"}], LOOT)[0]["detail"]  # short values / substrings untouched
    assert findings[0]["detail"].startswith("password Sup3rS3cret!")  # inputs not modified


def test_report_check_endpoint(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    from app import export_api
    from app.main import app

    monkeypatch.setattr(X, "report_issues", lambda p: [{"kind": "loot_value", "loot_id": "loot-c1",
                                                         "section": "report: Auth", "detail": "d"}])
    monkeypatch.setitem(export_api.PENTESTS, "pchk", {"id": "pchk", "name": "x"})
    c = TestClient(app)
    r = c.get("/api/pentests/pchk/report/check").json()
    assert r == {"ok": False, "counts": {"loot_value": 1, "missing_evidence": 0, "unlinked_finding": 0},
                 "issues": [{"kind": "loot_value", "loot_id": "loot-c1", "section": "report: Auth", "detail": "d"}]}
    assert c.get("/api/pentests/nope/report/check").status_code == 404


# ---- 5: a validated finding citing a missing PoC file -----------------------------------------------------
EV = "GET http://10.0.0.5/admin -> 200 OK, admin panel rendered with the flag"


def test_gate_rejects_missing_poc_file(tmp_path):
    out = tmp_path / "outputs"
    (out / "validation").mkdir(parents=True)
    (out / "validation" / "poc.py").write_text("x", encoding="utf-8")
    ok = fg.gate_validation("validated", evidence_text=EV, target_address="10.0.0.5",
                            poc_path="outputs/validation/poc.py", outputs_dir=str(out))
    assert ok[0] == "validated"
    assert fg.gate_validation("validated", evidence_text=EV, target_address="10.0.0.5",
                              poc_path="validation/poc.py", outputs_dir=str(out))[0] == "validated"
    st, prov, why = fg.gate_validation("validated", evidence_text=EV, target_address="10.0.0.5",
                                       poc_path="outputs/validation/nope.py", outputs_dir=str(out))
    assert (st, prov) == ("needs-info", "missing") and "outputs/validation/nope.py" in why and "does not exist" in why
    # no PoC path, or no outputs dir to check against → unchanged behaviour; non-validated verdicts untouched
    assert fg.gate_validation("validated", evidence_text=EV, target_address="10.0.0.5", outputs_dir=str(out))[0] == \
        "validated"
    assert fg.gate_validation("validated", evidence_text=EV, target_address="10.0.0.5", poc_path="x.py")[0] == \
        "validated"
    assert fg.gate_validation("refuted", poc_path="nope.py", outputs_dir=str(out))[0] == "refuted"
