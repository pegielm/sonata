"""Report-time merge of the SAME vulnerability filed under different titles (knowledge.write_finding +
fingerprint.merge_target), using the findings of a real run (sample target)."""

from __future__ import annotations

import asyncio

from app import finding_gate, fingerprint
from app.knowledge import knowledge

JWT_A = {"title": "/whoami trusts unverified JWT claims as identity (signature verification disabled)",
         "severity": "medium", "cwe": "CWE-347", "location": "app.py:29-34 (jwt.decode at app.py:33)",
         "sink": "app.py:33 jwt.decode with verify_signature=False", "root_cause_key": "app:whoami:jwt-signature-bypass",
         "detail": "claims are decoded without verifying the signature", "source_role": "vulnerability-researcher"}
JWT_B = {"title": "/whoami accepts forged unsigned/wrong-key JWTs and echoes arbitrary claims",
         "severity": "high", "cwe": "CWE-347", "location": "app.py:29-34 (jwt.decode at app.py:33)",
         "root_cause_key": "whoami:jwt_decode:signature-unverified",
         "detail": "a token signed with alg none is accepted", "source_role": "validator"}
SQLI = {"title": "SQL injection in /login username parameter (app.py:25)", "severity": "critical", "cwe": "CWE-89",
        "location": "app.py:25 (source app.py:21-26)", "sink": "app.py:25 cur.execute with %-formatted username",
        "detail": "username concatenated into the query"}
NOAUTH = {"title": "/login authenticates nothing: no password check", "severity": "high", "cwe": "CWE-287",
          "location": "app.py:19-26", "sink": "app.py:26 jsonify with no credential check",
          "detail": "no password is checked"}


def test_same_class_same_location_is_merged(tmp_path):
    base = str(tmp_path)
    a = knowledge.write_finding(base, JWT_A)
    knowledge.update_finding(base, a["id"], {"status": "validated", "evidence_id": "ev-1", "provenance": "ok"})
    b = knowledge.write_finding(base, JWT_B)
    rows = knowledge.list_findings(base)
    assert len(rows) == 1 and b["merged_into"] == a["id"] and b["merge_reason"] == "location"
    row = rows[0]
    assert row["severity"] == "high"                       # the highest severity wins
    assert row["status"] == "validated" and row["evidence_id"] == "ev-1"   # validation state kept
    assert JWT_B["title"] in row["aliases"] and row["merged_reports"][0]["title"] == JWT_B["title"]
    assert "alg none" in row["detail"] and "without verifying" in row["detail"]
    note = finding_gate.duplicate_note(b)
    assert "MERGED" in note and a["id"] in note and "do NOT spawn a separate validator" in note
    # the alias title still resolves to the merged finding (validate_finding / spawn refs by title)
    assert knowledge.get_finding(base, JWT_B["title"])["id"] == a["id"]
    assert knowledge.resolve_refs(base, [JWT_B["title"]]) == [a["id"]]
    # reporting it again under the alias merges again, never creates a second file
    knowledge.write_finding(base, {**JWT_B, "location": ""})
    assert len(knowledge.list_findings(base)) == 1


def test_distinct_vulnerabilities_on_one_endpoint_stay_separate(tmp_path):
    base = str(tmp_path)
    knowledge.write_finding(base, SQLI)
    r = knowledge.write_finding(base, NOAUTH)
    assert not r.get("merged_into") and len(knowledge.list_findings(base)) == 2


def test_different_sink_lines_in_one_file_stay_separate():
    a = {"cwe": "CWE-78", "location": "app.py:10-60", "sink": "app.py:20 os.system"}
    b = {"cwe": "CWE-78", "location": "app.py:10-60", "sink": "app.py:41 subprocess shell=True"}
    assert fingerprint.same_vulnerability(a, b) == ""
    assert fingerprint.same_vulnerability({**a, "location": "GET /ping", "sink": ""},
                                          {**b, "location": "http://t:5000/ping?host=x", "sink": ""}) == "endpoint"
    assert fingerprint.same_vulnerability({"cwe": "", "location": "app.py:1"}, {"cwe": "", "location": "app.py:1"}) == ""


def test_refuted_findings_are_not_merge_targets(tmp_path):
    base = str(tmp_path)
    a = knowledge.write_finding(base, JWT_A)
    knowledge.update_finding(base, a["id"], {"status": "refuted"})
    b = knowledge.write_finding(base, JWT_B)
    assert not b.get("merged_into") and len(knowledge.list_findings(base)) == 2


def test_rereport_under_the_same_title_keeps_the_validation(tmp_path):
    base = str(tmp_path)
    a = knowledge.write_finding(base, SQLI)
    knowledge.update_finding(base, a["id"], {"status": "validated", "evidence_id": "ev-9", "provenance": "ok",
                                             "validation_entry": {"by": "v", "verdict": "validated"}})
    r = knowledge.write_finding(base, {"title": SQLI["title"], "severity": "critical", "detail": "again"})
    assert r["status"] == "validated" and r["evidence_id"] == "ev-9" and r["validations"]
    assert r["location"] == SQLI["location"] and r["cwe"] == "CWE-89"     # empty fields keep their value


def test_no_validator_is_spawned_for_an_already_validated_merged_finding(tmp_path):
    import uuid

    from app import orchestration
    from app.state import PENTESTS

    pid = uuid.uuid4().hex[:12]
    p = {"id": pid, "name": "t", "working_dir": str(tmp_path), "mode": "pentest", "agents": []}
    PENTESTS[pid] = p
    from app.state import _outputs_dir
    base = _outputs_dir(p)
    a = knowledge.write_finding(base, JWT_A)
    knowledge.update_finding(base, a["id"], {"status": "validated", "evidence_id": "ev-1", "provenance": "ok"})
    knowledge.write_finding(base, JWT_B)                    # merged
    spawn = orchestration.make_spawn_callback(p, "r1", 1, ["validator"], None)
    try:
        res = asyncio.run(spawn({"role": "validator", "name": "validator: whoami", "refs": JWT_B["title"],
                                 "context": "prove it"}))
    finally:
        PENTESTS.pop(pid, None)
    assert isinstance(res, dict) and "already VALIDATED" in (res.get("error") or "")
