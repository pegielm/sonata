"""P0: a shell HTTP client that FOLLOWS REDIRECTS can leave the scope (an in-scope URL 302s to an out-of-scope
host the gate never saw — verified with curl -L against a decoy). With a defined scope it is a destination-
dimension escalation (`net-follow-redirect`) unless redirects are pinned; only auto_approve_out_of_scope (or a
human) clears it."""

from __future__ import annotations

import pytest

from app import autonomy as A
from app import command_policy as cp
from app.claude_adapter import _escalation_reason, redirect_follow_reason

PT = {"id": "fr", "target_address": "http://127.0.0.1:5101", "scope": "127.0.0.1:5101-5102"}
URL = "http://127.0.0.1:5101/logout?next=http%3A%2F%2F127.0.0.1%3A5199%2F"

FOLLOWING = [
    f"curl -sL '{URL}'",
    f"curl --location '{URL}'",
    f"curl -s -L -k '{URL}'",
    f"curl --location-trusted '{URL}'",
    f"wget -q -O- '{URL}'",
    f"sudo wget '{URL}'",
    f"bash -c \"curl -L '{URL}'\"",
    f"http --follow GET '{URL}'",
    f"python3 -c \"import requests;requests.get('{URL}')\"",
    f"python3 -c \"import urllib.request as u;u.urlopen('{URL}')\"",
    f"python3 - <<'EOF'\nimport requests\nr = requests.post('{URL}', data={{'a': 1}})\nEOF",
    f"node -e \"fetch('{URL}').then(r=>r.text())\"",
]
PINNED = [
    f"curl -s '{URL}'",
    f"curl -sL --max-redirs 0 '{URL}'",
    f"curl -L --max-redirs=0 '{URL}'",
    f"wget --max-redirect=0 -q -O- '{URL}'",
    f"wget --max-redirect 0 '{URL}'",
    f"python3 -c \"import requests;requests.get('{URL}', allow_redirects=False)\"",
    f"node -e \"fetch('{URL}', {{redirect: 'manual'}})\"",
    "wget --version",
]


@pytest.mark.parametrize("cmd", FOLLOWING)
def test_redirect_following_clients_escalate_with_a_scope(cmd):
    r = _escalation_reason("Bash", {"command": cmd}, pentest=PT, sandboxed=True)
    assert r and "[rule:net-follow-redirect]" in r, (cmd, r)
    assert "http_request" in r  # the hint names the safe alternative
    v = A.classify_permission("Bash", {"command": cmd}, r, PT)
    assert v.out_of_scope and v.tier == "risky", cmd


@pytest.mark.parametrize("cmd", PINNED)
def test_pinned_or_non_following_clients_do_not(cmd):
    assert redirect_follow_reason(cmd, PT) is None, cmd


def test_no_scope_no_redirect_escalation():
    assert redirect_follow_reason(f"curl -sL '{URL}'", {"id": "x"}) is None
    assert redirect_follow_reason(f"curl -sL '{URL}'", None) is None


@pytest.mark.parametrize("level", ["supervised", "assisted", "autonomous"])
def test_auto_approval_needs_the_out_of_scope_toggle(level):
    cmd = f"curl -sL '{URL}'"
    for risky in (False, True):
        p = {**PT, "autonomy": level, "auto_approve_risky": risky}
        r = _escalation_reason("Bash", {"command": cmd}, pentest=p, sandboxed=True)
        v = A.classify_permission("Bash", {"command": cmd}, r, p)
        assert A.decide_permission(v, A.GatePolicy.from_pentest(p)).action != "approve", (level, risky)
        p2 = {**p, "auto_approve_out_of_scope": True}
        assert A.decide_permission(v, A.GatePolicy.from_pentest(p2)).action == "approve", (level, risky)


def test_headless_needs_all_plus_the_out_of_scope_toggle():
    cmd = f"wget -q -O- '{URL}'"
    r = _escalation_reason("Bash", {"command": cmd}, pentest=PT, sandboxed=True)
    v = A.classify_permission("Bash", {"command": cmd}, r, PT)
    assert A.decide_permission(v, A.headless_policy("safe", PT)).action == "deny"
    assert A.decide_permission(v, A.headless_policy("all", PT)).action == "deny"  # risky toggle is not enough
    p = {**PT, "auto_approve_out_of_scope": True}
    assert A.decide_permission(v, A.headless_policy("safe", p)).action == "deny"  # safe never covers a destination
    assert A.decide_permission(v, A.headless_policy("all", p)).action == "approve"


def test_rule_is_never_allowlisted():
    assert "net-follow-redirect" in cp.NEVER_ALLOWLIST
    p = {**PT, "autonomy": "autonomous", "allowed_rule_ids": ["net-follow-redirect"]}
    cmd = f"curl -sL '{URL}'"
    r = _escalation_reason("Bash", {"command": cmd}, pentest=p, sandboxed=True)
    v = A.classify_permission("Bash", {"command": cmd}, r, p)
    assert A.decide_permission(v, A.GatePolicy.from_pentest(p)).action != "approve"


def test_plain_in_scope_curl_still_auto_approves():
    cmd = "curl -s http://127.0.0.1:5101/status"
    p = {**PT, "autonomy": "assisted"}
    r = _escalation_reason("Bash", {"command": cmd}, pentest=p, sandboxed=True)
    assert r is None
    v = A.classify_permission("Bash", {"command": cmd}, r, p)
    assert A.decide_permission(v, A.GatePolicy.from_pentest(p)).action == "approve"


@pytest.mark.parametrize("cmd", FOLLOWING)
def test_following_clients_are_refused_with_guidance_not_asked(cmd):
    from app.claude_adapter import hard_deny_reason

    for level in ("supervised", "assisted", "autonomous"):
        r = hard_deny_reason("Bash", {"command": cmd}, pentest={**PT, "autonomy": level, "auto_approve_risky": True},
                             sandboxed=True)
        assert r and "[rule:net-follow-redirect]" in r, (cmd, level, r)
        assert "http_request" in r and "--max-redirs 0" in r and "allow_redirects=False" in r
        assert "Do not retry" in r


@pytest.mark.parametrize("cmd", FOLLOWING)
def test_out_of_scope_toggle_lets_following_clients_reach_the_gate(cmd):
    from app.claude_adapter import hard_deny_reason

    # (`sudo wget` is also a risky action, so the risky toggle is on as well)
    p = {**PT, "autonomy": "assisted", "auto_approve_out_of_scope": True, "auto_approve_risky": True}
    assert hard_deny_reason("Bash", {"command": cmd}, pentest=p, sandboxed=True) is None
    r = _escalation_reason("Bash", {"command": cmd}, pentest=p, sandboxed=True)
    v = A.classify_permission("Bash", {"command": cmd}, r, p)
    assert A.decide_permission(v, A.GatePolicy.from_pentest(p)).action == "approve"


@pytest.mark.parametrize("cmd", PINNED + ["curl -s http://127.0.0.1:5101/status"])
def test_pinned_clients_are_not_refused(cmd):
    from app.claude_adapter import hard_deny_reason

    assert hard_deny_reason("Bash", {"command": cmd}, pentest=PT, sandboxed=True) is None


def test_no_scope_no_refusal():
    from app.claude_adapter import hard_deny_reason

    assert hard_deny_reason("Bash", {"command": f"curl -sL '{URL}'"}, pentest={"id": "x"}, sandboxed=True) is None


def test_prompt_tells_agents_how_to_avoid_it():
    from app import prompts

    src = open(prompts.__file__, encoding="utf-8").read()
    assert "--max-redirs 0" in src and "allow_redirects=False" in src
