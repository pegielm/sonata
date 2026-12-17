"""Pure-function coverage for pipeline resilience: end-reason classification + backoff and the
dead-pipeline detector, credential/loot question handling, the approval allow-list, usage burn-rate /
cache-hit-ratio, the structured handover + finding shape, and the loot->needs-info re-queue matcher.
All table-tested; no server, no network."""
from __future__ import annotations

import pytest

from app import autonomy as au
from app import budget
from app.autonomy import Action
from app.knowledge import knowledge


# --------------------------------------------------------------------------- end reasons + backoff
@pytest.mark.parametrize("er, text, expect", [
    ("rate_limit", "", "rate_limit"),
    ("", "HTTP 429 Too Many Requests", "rate_limit"),
    ("", "Error: overloaded_error, please retry", "overloaded"),
    ("", "Connection reset by peer", "network"),
    ("", "step limit reached", "turn_cap"),
    ("", "token budget exhausted", "budget"),
    ("", "KeyError: 'x'", "model_error"),
    ("", "", ""),
    ("completed", "", "completed"),
])
def test_classify_end_reason(er, text, expect):
    assert au.classify_end_reason(er, text) == expect


def test_is_transient_only_for_rate_overload_network():
    assert au.is_transient("rate_limit") and au.is_transient("overloaded") and au.is_transient("network")
    assert not au.is_transient("turn_cap") and not au.is_transient("budget") and not au.is_transient("completed")


def test_retry_after_and_backoff_growth_and_floor():
    assert au.retry_after_from_text("rate limited; retry-after: 42") == 42.0
    assert au.retry_after_from_text("no hint here") is None
    # monotonic steps, capped, no jitter for a deterministic assertion
    steps = [au.backoff_delay(i, jitter=False) for i in range(7)]
    assert steps[:5] == [30.0, 60.0, 120.0, 300.0, 600.0]
    assert steps[5] == 600.0 and steps[6] == 600.0          # capped at the last step
    assert au.backoff_delay(0, retry_after=200.0, jitter=False) == 201.0   # the provider's wait, +1 s
    assert au.backoff_delay(3, retry_after=5.0, jitter=False) == 6.0       # never the 300 s step


def _psnap(**kw):
    base = {"watchdog": True, "spawn_paused": False, "can_spawn": True, "pentest_id": "p",
            "roles": {"vulnerability-researcher": {"seen": 1, "active": 0}}}
    base.update(kw)
    return base


def test_detect_pipeline_idle_fires_only_when_stalled_long_enough():
    now = 1000.0
    snap = _psnap()
    # not yet past the window → no action
    assert au.detect_pipeline_idle(snap, now, idle_since=now - 10, pending_human=False) is None
    # past the window, incomplete, not paused, not waiting on a human → pipeline_idle
    a = au.detect_pipeline_idle(snap, now, idle_since=now - 120, pending_human=False)
    assert isinstance(a, Action) and a.kind == "pipeline_idle" and a.pentest_id == "p"
    # a running agent, a paused spawner, a pending human, or a settled reporter all suppress it
    assert au.detect_pipeline_idle(_psnap(roles={"validator": {"seen": 1, "active": 1}}), now,
                                   idle_since=now - 999, pending_human=False) is None
    assert au.detect_pipeline_idle(_psnap(spawn_paused=True), now, idle_since=now - 999,
                                   pending_human=False) is None
    assert au.detect_pipeline_idle(snap, now, idle_since=now - 999, pending_human=True) is None
    settled = _psnap(roles={"vulnerability-researcher": {"seen": 1, "active": 0},
                            "reporter": {"seen": 1, "active": 0}})
    assert au.detect_pipeline_idle(settled, now, idle_since=now - 999, pending_human=False) is None


# --------------------------------------------------------------------------- question handling
@pytest.mark.parametrize("q, cred", [
    ("I need the password for the admin panel", True),
    ("Can you give me an API key for staging?", True),
    ("Spawn a validator for the finding about weak credentials?", False),   # mentions, does not REQUEST
    ("The SQL Server vault is down", False),
])
def test_is_credential_request(q, cred):
    assert au.is_credential_request(q) is cred


@pytest.mark.parametrize("q, cat", [
    ("The database server is down and unreachable", "environment"),
    ("Should I DROP TABLE users?", "destructive"),
    ("Is api.partner.com in scope?", "scope"),
    ("I need the admin password", "credential"),
    ("Which endpoint should I test first?", "decision"),
    ("Here is a status update.", "other"),
])
def test_classify_question(q, cat):
    assert au.classify_question(q) == cat


def _loot(**kw):
    row = {"id": "loot-1", "kind": "credential", "title": "admin login", "works_on": "", "where_found": "",
           "username": "", "notes": ""}
    row.update(kw)
    return row


def test_match_loot_rows_token_target_and_credential_fallback():
    rows = [_loot(id="l1", works_on="webmin"), _loot(id="l2", kind="note", title="scan log")]
    # a named target token matches that row only
    assert [r["id"] for r in au.match_loot_rows(rows, "what is the webmin password?")] == ["l1"]
    # a credential request with no distinguishing token: single-target → every row; multi-target → credential-kind
    assert {r["id"] for r in au.match_loot_rows(rows, "I need the login password", single_target=True)} == {"l1", "l2"}
    assert [r["id"] for r in au.match_loot_rows(rows, "I need the login password", single_target=False)] == ["l1"]
    # a non-credential question with no token match → nothing (goes to the operator)
    assert au.match_loot_rows(rows, "should I proceed to the next host?") == []


def test_loot_answer_uses_read_loot_ids_and_hides_values():
    ans = au._loot_answer([_loot(id="l9", title="admin login", value="hunter2-SECRET")])
    assert "read_loot(ids=['l9'])" in ans and "use_loot" in ans
    assert "hunter2-SECRET" not in ans            # the id + how-to-fetch only, never the secret value


# --------------------------------------------------------------------------- approval allow-list
def test_allowlisted_approval_requires_all_ids_covered_and_none_never():
    import app.command_policy as cp
    rid = next(iter(sorted(getattr(cp, "ALL_RULE_IDS", []) or [])), None)
    # with nothing allow-listed → never ok
    ok, ids = au.allowlisted_approval("some reason", [])
    assert ok is False
    # a reason with no rule id can never be auto-allowed
    assert au.allowlisted_approval("", ["anything"])[0] is False
    # NEVER_ALLOWLIST ids can never clear, even if listed
    for never in cp.NEVER_ALLOWLIST:
        assert au.allowlisted_approval(f"[{never}]", [never])[0] is False


# --------------------------------------------------------------------------- usage math
def test_burn_rate_and_cache_hit_ratio():
    now = 10_000.0
    assert budget.burn_rate_from_samples([], now) is None                    # nothing yet
    assert budget.burn_rate_from_samples([(now - 60, 1.0)], now) is None      # one point only
    # $2 over 2 minutes → $1/min
    assert budget.burn_rate_from_samples([(now - 120, 1.0), (now - 0, 3.0)], now) == 1.0
    # samples older than the window are dropped
    assert budget.burn_rate_from_samples([(now - 9999, 1.0), (now - 30, 5.0)], now) is None
    assert budget.cache_hit_ratio(0, 0) is None
    assert budget.cache_hit_ratio(50, 200) == 0.25
    assert budget.cache_hit_ratio(500, 200) == 1.0          # clamped


# --------------------------------------------------------------------------- items 5 / 7 / UI: findings
def test_handover_context_and_finding_shape(tmp_path):
    base = str(tmp_path)
    rec = knowledge.write_finding(base, {
        "title": "SQLi in login", "severity": "high", "location": "app/login.py:42",
        "cwe": "CWE-89", "detail": "f-string SQL in cursor.execute", "reproduction": "POST id=1' --",
        "target": "http://10.0.0.5:8001", "sink": "cursor.execute"})
    fid = rec["id"]
    # the shape exposes the UI fields
    assert set(rec) >= {"similar", "validations", "held_by", "target", "duplicate_of"}
    assert rec["target"] == "http://10.0.0.5:8001" and rec["validations"] == []
    # a validation verdict is appended to the trail and held_by is carried
    upd = knowledge.update_finding(base, fid, {"status": "validated", "provenance": "confirmed",
                                               "evidence_id": "ev-1", "held_by": "sid-7"})
    assert upd["held_by"] == "sid-7"
    v = upd["validations"]
    assert len(v) == 1 and v[0]["verdict"] == "validated" and v[0]["evidence"] == "ev-1" and v[0]["at"]
    # the structured handover cites the finding without a re-read
    h = knowledge.handover_context(base, [fid])
    assert fid in h and "SQLi in login" in h and "app/login.py:42" in h and "already tried" in h


# --------------------------------------------------------------------------- shell prompt
def test_shell_section_is_data_driven(monkeypatch):
    from app import prompts, operator_shell
    monkeypatch.setattr(operator_shell, "prompt_shell_facts", lambda cwd=None: {
        "default": "wsl",
        "shells": [
            {"kind": "wsl", "available": True, "python": "python3",
             "workspace_path_example": "/mnt/c/ws", "note": "CRLF on /mnt/c"},
            {"kind": "cmd", "available": True, "python": "python",
             "workspace_path_example": "C:\\ws", "note": "native Windows paths"},
        ]})
    s = prompts._shell_section("C:\\ws")
    assert "wsl" in s and "cmd" in s and "DEFAULT" in s                # every enabled shell + which is default
    assert "python3" in s and "/mnt/c/ws" in s and "C:\\ws" in s       # per-shell python + path form
    assert "apt" in s.lower() and "Linux tooling" in s                 # when-to-pick + WSL has apt


def test_shell_section_safe_fallback_without_shells(monkeypatch):
    from app import prompts, operator_shell
    monkeypatch.setattr(operator_shell, "prompt_shell_facts", lambda cwd=None: {"default": "", "shells": []})
    assert "HOST/SHELL" in prompts._shell_section("/ws")               # never raises; still produces a hint


# --------------------------------------------------------------------------- allow-rule API shape
def test_allow_rule_api_returns_ok_shape_and_rejects_never_list():
    from fastapi.testclient import TestClient
    import app.command_policy as cp
    from app.main import app

    with TestClient(app) as c:
        pid = c.post("/api/pentests", json={"name": "allow-rule"}).json()["id"]
        try:
            r = c.post(f"/api/pentests/{pid}/autonomy/allow-rule", json={"rule_id": "net.http.get", "allow": True})
            assert r.status_code == 200 and r.json() == {"ok": True, "allowed_rule_ids": ["net.http.get"]}
            # removing it
            r = c.post(f"/api/pentests/{pid}/autonomy/allow-rule", json={"rule_id": "net.http.get", "allow": False})
            assert r.json() == {"ok": True, "allowed_rule_ids": []}
            # a NEVER_ALLOWLIST rule is refused with {ok: false, reason}
            never = next(iter(cp.NEVER_ALLOWLIST), None)
            if never:
                r = c.post(f"/api/pentests/{pid}/autonomy/allow-rule", json={"rule_id": never, "allow": True})
                body = r.json()
                assert body["ok"] is False and "reason" in body
        finally:
            c.delete(f"/api/pentests/{pid}")


def test_second_similar_finding_links_duplicate_and_similar(tmp_path):
    base = str(tmp_path)
    a = knowledge.write_finding(base, {"title": "SQLi in login", "severity": "high",
                                       "location": "app/login.py:10", "cwe": "CWE-89",
                                       "root_cause_key": "sqli:login", "sink": "cursor.execute(f-string)"})
    # the same bug class at the same file:line is the SAME vulnerability → merged at report time (one finding)
    m = knowledge.write_finding(base, {"title": "SQL injection on login", "severity": "high",
                                       "location": "app/login.py:10", "cwe": "CWE-89",
                                       "root_cause_key": "sqli:login", "sink": "f-string into cursor.execute"})
    assert m["merged_into"] == a["id"] and len(knowledge.list_findings(base)) == 1
    # without a line to compare, a shared root_cause_key / fingerprint still only LINKS the duplicate
    b = knowledge.write_finding(base, {"title": "SQL injection on login (2)", "severity": "high",
                                       "location": "app/login.py", "cwe": "CWE-89",
                                       "root_cause_key": "sqli:login", "sink": "f-string into cursor.execute"})
    assert b["duplicate_of"] == a["id"]           # shared root_cause_key / fingerprint → duplicate link
