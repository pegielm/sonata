"""Loot credential identity (value + username) and finding_gate's source_proof citation verification."""

from __future__ import annotations

import json

from app import agent_loot, finding_gate as fg, loot


# ------------------------------------------------------------------------------------------------ loot
def test_shared_password_two_accounts_stay_two_rows(tmp_path):
    b = str(tmp_path)
    a = loot.record(b, kind="credential", title="alice password", value="Winter2024!", username="alice",
                    notes="alice")
    c = loot.record(b, kind="credential", title="bob password", value="Winter2024!", username="bob", notes="bob")
    rows = loot.list_loot(b, "credential", reveal=True)
    assert len(rows) == 2 and a["id"] != c["id"]
    by_user = {r["username"]: r for r in rows}
    assert by_user["alice"]["title"] == "alice password" and by_user["alice"]["notes"] == "alice"  # not clobbered


def test_shared_password_without_username_field_uses_the_title(tmp_path):
    b = str(tmp_path)
    loot.record(b, kind="credential", title="alice password", value="Winter2024!")
    loot.record(b, kind="credential", title="bob password", value="Winter2024!")
    assert len(loot.list_loot(b, "credential")) == 2
    loot.record(b, kind="credential", title="Alice's password (reused)", value="Winter2024!", works_on="vpn")
    rows = loot.list_loot(b, "credential", reveal=True)
    assert len(rows) == 2 and any(r["works_on"] == "vpn" and "Alice" in r["title"] for r in rows)


def test_same_account_recorded_again_dedups(tmp_path):
    b = str(tmp_path)
    r1 = loot.record(b, kind="credential", title="admin pw", value="S3cret", username="Admin")
    r2 = loot.record(b, kind="credential", title="admin password for portal", value="S3cret", username=" admin ",
                     works_on="portal")
    assert r1["id"] == r2["id"] and len(loot.list_loot(b)) == 1 and r2["works_on"] == "portal"


def test_flags_and_secrets_still_key_on_value_only(tmp_path):
    b = str(tmp_path)
    loot.record(b, kind="flag", title="user flag", value="FLAG{x}")
    loot.record(b, kind="flag", title="the flag again", value="FLAG{x}", username="ignored")
    loot.record(b, kind="secret", title="jwt key", value="k1")
    loot.record(b, kind="secret", title="signing key", value="k1")
    assert len(loot.list_loot(b, "flag")) == 1 and len(loot.list_loot(b, "secret")) == 1


def test_legacy_rows_dedup_against_new_records(tmp_path):
    """Rows written before this change (value-only or title-based ids, no `username`) are matched, not
    duplicated — and a different account with the same password is still kept apart."""
    b = str(tmp_path)
    legacy = [
        {"id": "loot-legacy0001", "kind": "credential", "title": "alice login", "value": "Winter2024!",
         "where_found": "app A", "works_on": "", "notes": "", "created_at": "2025-01-01T00:00:00+00:00",
         "updated_at": "2025-01-01T00:00:00+00:00", "used_by": []},
        {"id": "loot-legacy0002", "kind": "flag", "title": "root flag v1", "value": "FLAG{root}",
         "created_at": "2025-01-01T00:00:00+00:00", "used_by": []},
        {"id": "loot-legacy0003", "kind": "credential", "title": "db creds", "value": "user:pw",
         "created_at": "2025-01-01T00:00:00+00:00", "used_by": []},
    ]
    (tmp_path / "loot.json").write_text(json.dumps(legacy), encoding="utf-8")
    r = loot.record(b, kind="credential", title="alice pw", value="Winter2024!", username="alice", works_on="B")
    assert r["id"] == "loot-legacy0001" and r["username"] == "alice" and r["works_on"] == "B"
    loot.record(b, kind="flag", title="root flag (validator)", value="FLAG{root}")
    loot.record(b, kind="credential", title="database login", value="user:pw")
    loot.record(b, kind="credential", title="bob pw", value="Winter2024!", username="bob")
    rows = loot.list_loot(b, reveal=True)
    assert len(rows) == 4  # alice, bob, flag, db creds
    assert sum(1 for x in rows if x["value"] == "Winter2024!") == 2


def test_record_loot_tool_carries_username(tmp_path):
    assert "username" in agent_loot.RECORD_PARAMS and "username" not in agent_loot.RECORD_REQUIRED
    b = str(tmp_path)
    _, row = agent_loot.run_record({"kind": "credential", "title": "svc account", "value": "pw1",
                                    "username": "svc_web"}, pentest_id=None, base=b)
    assert row and row["username"] == "svc_web"
    out = agent_loot.run_read({}, pentest_id=None, base=b)
    assert "user=svc_web" in out and "pw1" not in out  # index: username shown, value masked
    out = agent_loot.run_read({"ids": [row["id"]]}, pentest_id=None, base=b)
    assert "(user svc_web) = pw1" in out
    _, row2 = agent_loot.run_record({"kind": "credential", "title": "x", "value": "pw2"}, pentest_id=None, base=b)
    assert row2 and "username" not in row2  # backwards compatible: absent field stays absent


# ------------------------------------------------------------------------------------------------ source_proof
def _src(tmp_path):
    src = tmp_path / "src"
    (src / "backend" / "app").mkdir(parents=True)
    (src / "backend" / "app" / "db.py").write_text("\n".join(f"line {i}" for i in range(1, 101)) + "\n",
                                                   encoding="utf-8")
    (tmp_path / "secret.py").write_text("x = 1\n" * 50, encoding="utf-8")
    return str(src)


def _gate(citation, src, **kw):
    return fg.gate_validation("validated", evidence_text="", source_proof=True, citation=citation,
                              source_dir=src, **kw)


def test_source_proof_resolving_citation_validates(tmp_path):
    src = _src(tmp_path)
    assert _gate("backend/app/db.py:88", src)[:2] == (fg.VALIDATED, fg.PROV_SOURCE)
    assert _gate("app/db.py:10-14", src)[:2] == (fg.VALIDATED, fg.PROV_SOURCE)   # suffix of a file in the tree
    assert _gate("backend\\app\\db.py:1", src)[0] == fg.VALIDATED


def test_source_proof_rejects_missing_lines_files_and_traversal(tmp_path):
    src = _src(tmp_path)
    for cit, why in [("backend/app/db.py:101", "line out of range"), ("backend/app/db.py:0", "line out of range"),
                     ("backend/app/nope.py:3", "no such file"), ("../secret.py:3", "outside"),
                     ("backend/../../secret.py:3", "outside"), (str(tmp_path / "secret.py") + ":3", "outside"),
                     ("backend/app/db.py:5, app/missing.py:2", "no such file")]:
        status, prov, reason = _gate(cit, src)
        assert (status, prov) == (fg.NEEDS_INFO, fg.PROV_MISSING), cit
        assert why in reason, (cit, reason)


def test_source_proof_not_used_when_a_supplied_evidence_id_failed(tmp_path):
    src = _src(tmp_path)
    # an http evidence record that failed verification
    st, prov, _ = _gate("backend/app/db.py:5", src, evidence_error="evidence record missing")
    assert (st, prov) == (fg.NEEDS_INFO, fg.PROV_MISSING)
    # a record_data evidence id that resolved to nothing / a stub
    st, prov, reason = _gate("backend/app/db.py:5", src, evidence_id="data-123")
    assert (st, prov) == (fg.NEEDS_INFO, fg.PROV_MISSING) and "data-123" in reason
    # runtime evidence still wins over the source path
    st, prov, _ = fg.gate_validation("validated", evidence_text="HTTP/1.1 200 OK ... 10.0.0.5 leaked token=abc",
                                     target_address="http://10.0.0.5", evidence_id="data-9", source_proof=True,
                                     citation="backend/app/db.py:5", source_dir=src)
    assert (st, prov) == (fg.VALIDATED, fg.PROV_CONFIRMED)


def test_legacy_call_without_source_dir_is_unchanged():
    st, prov, _ = fg.gate_validation("validated", source_proof=True, citation="app/db.py:88", source_available=True)
    assert (st, prov) == (fg.VALIDATED, fg.PROV_SOURCE)


def test_verify_citations_reports_each_location(tmp_path):
    src = _src(tmp_path)
    ok, bad = fg.verify_citations("backend/app/db.py:3 and app/db.py:7-9", src)
    assert ok == ["backend/app/db.py:3", "backend/app/db.py:7-9"] and bad == []
    ok, bad = fg.verify_citations("db.py:3", str(tmp_path / "missing-dir"))
    assert not ok and bad
