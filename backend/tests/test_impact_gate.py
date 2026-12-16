"""P2: 'validated' must show the claimed impact. A real run validated an MFA brute-force finding from 5 wrong
codes; the brute-force / rate-limit class now needs volume without limiting or a successful guess."""

from __future__ import annotations

from app import finding_gate as fg

MFA = {"title": "Billing API MFA 4-digit code has no attempt limit or lockout (brute-forceable)", "cwe": "CWE-307"}
EV5 = ("POST http://127.0.0.1:5102/api/v1/auth/mfa -> 401 x5. Sent 5 wrong codes (0000-0004), each answered "
       "401 invalid code; no lockout observed.")
EV30 = ("POST http://127.0.0.1:5102/api/v1/auth/mfa: 30 consecutive wrong codes, every one 401 within 40 ms, "
        "no 429 and no lockout; the 31st request with the correct code still accepted.")


def _gate(finding, ev, repro=""):
    return fg.gate_validation("validated", evidence_text=ev, target_address="http://127.0.0.1:5102",
                              finding=finding, reproduction=repro)


def test_five_wrong_codes_are_not_a_validation():
    st, prov, why = _gate(MFA, EV5)
    assert st == fg.NEEDS_INFO and "at most 5 attempts" in why and str(fg.BRUTE_MIN_ATTEMPTS) in why


def test_volume_without_limiting_validates():
    assert _gate(MFA, EV30)[0] == fg.VALIDATED


def test_throttling_seen_does_not_validate():
    ev = EV30.replace("no 429 and no lockout", "the 21st returned 429 Too Many Requests")
    assert _gate(MFA, ev)[0] == fg.NEEDS_INFO


def test_successful_guess_validates_even_with_few_attempts():
    ev = "POST http://127.0.0.1:5102/api/v1/auth/mfa: guessed the code 0007 on the 8th try, login succeeded"
    assert _gate(MFA, ev)[0] == fg.VALIDATED


def test_title_class_and_other_classes():
    lim = {"title": "No rate limiting on /login allows password brute force", "cwe": ""}
    assert fg.brute_force_class(lim) and _gate(lim, EV5)[0] == fg.NEEDS_INFO
    sqli = {"title": "SQL injection in orders search", "cwe": "CWE-89"}
    assert not fg.brute_force_class(sqli)
    assert _gate(sqli, "GET http://127.0.0.1:5102/orders?q=' -> 500 sqlite3.OperationalError near")[0] == \
        fg.VALIDATED
    # non-validated verdicts are never touched
    assert fg.gate_validation("needs-info", finding=MFA)[0] == fg.NEEDS_INFO


def test_validator_prompt_states_the_rule():
    from app.roles import ROLES

    assert "successful guess/bypass" in ROLES["validator"].prompt
