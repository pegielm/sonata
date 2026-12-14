"""Per-target coverage: host:port normalisation, IP aliasing, researcher counting, refuted findings."""

from __future__ import annotations

from app import coverage, finding_gate
from app.knowledge import knowledge

SCOPE = ("library.example.local:8001\nvault.example.local:8002\npdf.example.local:8003\n"
         "webmin.example.local:10000\n10.0.0.9:8001,8002,8003,10000")
PENTEST = {"target_address": "http://library.example.local:8001", "scope": SCOPE}


def test_targets_normalised_and_ip_lists_expanded():
    t = finding_gate.engagement_targets(PENTEST)
    assert t[0] == "http://library.example.local:8001"
    assert "library.example.local:8001" not in t  # duplicate of the URL form
    assert {"10.0.0.9:8001", "10.0.0.9:8002", "10.0.0.9:8003", "10.0.0.9:10000"} <= set(t)
    assert finding_gate.target_key("HTTP://Foo.Bar/x") == ("foo.bar", 80, False)
    assert finding_gate.target_key("https://foo.bar") == ("foo.bar", 443, False)
    assert finding_gate.target_key("foo.bar:81") == ("foo.bar", 81, True)


def _seed(base):
    knowledge.write_data(base, kind="surface", title="login form", location="library.example.local:8001/")
    knowledge.write_data(base, kind="surface", title="vault login", location="http://10.0.0.9:8002/index.php")
    knowledge.write_data(base, kind="surface", title="pdf form", location="pdf.example.local:8003/")
    f1 = knowledge.write_finding(base, {"title": "sqli", "severity": "high", "location": "http://library.example.local:8001/ws"})
    knowledge.update_finding(base, f1["id"], {"status": "validated"})
    f2 = knowledge.write_finding(base, {"title": "reset", "severity": "low", "location": "http://webmin.example.local:10000/x"})
    knowledge.update_finding(base, f2["id"], {"status": "refuted"})
    f3 = knowledge.write_finding(base, {"title": "ssrf", "severity": "high", "location": "http://10.0.0.9:8003/"})
    knowledge.update_finding(base, f3["id"], {"status": "validated"})


def test_per_target_dedup_alias_researchers_refuted(tmp_path):
    base = str(tmp_path)
    _seed(base)
    metas = [{"role": "vulnerability-researcher", "name": "pdf-ssrf-researcher", "handover": "vulnerability researcher"},
             {"role": "vulnerability-researcher", "name": "r2", "handover": "own library.example.local:8001"},
             {"role": "validator", "name": "validator-library", "handover": "library.example.local:8001"}]
    rows = coverage.per_target(base, finding_gate.engagement_targets(PENTEST), metas)
    assert [r["target"] for r in rows] == ["http://library.example.local:8001", "vault.example.local:8002",
                                           "pdf.example.local:8003", "webmin.example.local:10000"]
    by = {r["key"]: r for r in rows}
    lib, vault, pdf, web = (by["library.example.local:8001"], by["vault.example.local:8002"],
                            by["pdf.example.local:8003"], by["webmin.example.local:10000"])
    assert lib["findings"] == 1 and lib["validated"] == 1 and lib["researchers"] == 1 and lib["status"] == "findings"
    assert vault["surfaces"] == 1 and vault["status"] == "tested-no-findings"  # IP alias counted
    assert pdf["findings"] == 1 and pdf["researchers"] == 1 and "10.0.0.9:8003" in pdf["aliases"]
    assert web["findings"] == 0 and web["refuted"] == 1 and web["status"] == "tested-no-findings"


def test_only_ips_are_listed_and_researcher_via_refs(tmp_path):
    base = str(tmp_path)
    tp = knowledge.write_data(base, kind="test_plan", title="plan", location="10.0.0.9:8002/login")
    rows = coverage.per_target(base, ["10.0.0.9:8002", "10.0.0.9:8003"],
                               [{"role": "vulnerability-researcher", "name": "x", "handover": "h", "handover_refs": [tp["id"]]}])
    assert [r["target"] for r in rows] == ["10.0.0.9:8002", "10.0.0.9:8003"]
    assert rows[0]["researchers"] == 1 and rows[0]["status"] == "tested-no-findings" and rows[1]["status"] == "untested"
