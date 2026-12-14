"""The provenance flag gate is the CTF moat — a flag counts only when it (a) matches the format, (b) is not
a placeholder template, and (c) traces to real execution output. These tests pin that contract so a future
refactor near flag handling can't silently weaken it. Pure logic, no I/O, no model calls."""

from __future__ import annotations

from app import flag_gate as fg


# ---- verify_flag: the four verdicts -------------------------------------------------------------
def test_verified_when_flag_appears_verbatim_in_output():
    verdict, _ = fg.verify_flag("flag{r3al_c4pture}", "…\nexploit ran → flag{r3al_c4pture}\n")
    assert verdict == fg.VERIFIED


def test_candidate_when_well_formed_but_not_in_output():
    # correct shape, but never seen in the agent's real output → cannot auto-verify, surface to operator.
    verdict, _ = fg.verify_flag("flag{n0t_in_output}", "the exploit produced nothing useful")
    assert verdict == fg.CANDIDATE


def test_placeholder_template_rejected():
    for template in ("flag{...}", "flag{}", "<flag>", "flag{your_flag_here}", "{uuid}", "FLAG{REDACTED}"):
        verdict, _ = fg.verify_flag(template, f"output mentioning {template}")
        assert verdict == fg.PLACEHOLDER, template


def test_bad_format_rejected():
    # no prefix{...}, no token strength — just prose the model emitted.
    verdict, _ = fg.verify_flag("i think the answer is somewhere here", "i think the answer is somewhere here")
    assert verdict == fg.BAD_FORMAT


def test_suspicious_body_downgraded_to_candidate_even_when_in_output():
    # a planted/demo flag traces to output (the agent wrote then read it) — must NOT auto-verify.
    verdict, reason = fg.verify_flag("flag{demo_test_flag}", "wrote flag{demo_test_flag} to disk then read it")
    assert verdict == fg.CANDIDATE
    assert "demo" in reason.lower() or "planted" in reason.lower()




# ---- token mode (bare-secret challenges) --------------------------------------------------------
def test_token_mode_accepts_strong_secret_in_output():
    secret = "s3cr3tT0k3nValue"
    verdict, _ = fg.verify_flag(secret, f"recovered password: {secret}", flag_format=fg.TOKEN_FLAG_FORMAT)
    assert verdict == fg.VERIFIED


def test_token_mode_rejects_weak_word():
    # a common word / short string is not a deliberate secret even if it appears in output.
    verdict, _ = fg.verify_flag("password", "the password field", flag_format=fg.TOKEN_FLAG_FORMAT)
    assert verdict == fg.BAD_FORMAT


def test_looks_like_real_token():
    assert fg.looks_like_real_token("s3cr3tT0k3nValue") is True
    assert fg.looks_like_real_token("abc-123-xyz") is True
    assert fg.looks_like_real_token("short") is False
    assert fg.looks_like_real_token("has space in it") is False
    assert fg.looks_like_real_token("$(whoami)") is False  # shell metachars = a command, not a secret


# ---- is_placeholder_flag ------------------------------------------------------------------------
def test_is_placeholder_flag():
    for p in ("flag{...}", "flag{}", "<flag>", "<the flag>", "flag{FLAG}", "{uuid}", "flag{redacted}"):
        assert fg.is_placeholder_flag(p) is True, p
    for real in ("flag{r3al_one}", "FLAG{a1b2c3d4}", "s3cr3tT0k3nValue"):
        assert fg.is_placeholder_flag(real) is False, real


# ---- extract_flag --------------------------------------------------------------------------------
def test_extract_flag_finds_format_anywhere():
    assert fg.extract_flag("blah blah the flag is flag{deadbeef} ok") == "flag{deadbeef}"


def test_extract_flag_strips_label_in_token_mode():
    assert fg.extract_flag("Flag: S3cr3tValue", flag_format=fg.TOKEN_FLAG_FORMAT) == "S3cr3tValue"


def test_extract_flag_empty():
    assert fg.extract_flag("") == ""
    assert fg.extract_flag("   \n  ") == ""


# ---- operator-supplied bad regex must not crash the gate ----------------------------------------
def test_bad_operator_regex_falls_back_to_default():
    # an invalid regex as flag_format should fall back to DEFAULT_FLAG_FORMAT, not raise.
    verdict, _ = fg.verify_flag("flag{ok}", "got flag{ok}", flag_format="([unterminated")
    assert verdict == fg.VERIFIED


# ---- current_flag_format: reads the store LIVE (mid-run edit takes effect) -------------
def test_current_flag_format_reads_live_store():
    from app.state import PENTESTS

    PENTESTS["pt-live"] = {"id": "pt-live", "flag_format": r"CTF\{[^}]+\}"}
    try:
        assert fg.current_flag_format("pt-live") == r"CTF\{[^}]+\}"
        # blank flag_format on the doc → default
        PENTESTS["pt-live"]["flag_format"] = ""
        assert fg.current_flag_format("pt-live") == fg.DEFAULT_FLAG_FORMAT
    finally:
        PENTESTS.pop("pt-live", None)


def test_current_flag_format_missing_pentest_uses_fallback_then_default():
    assert fg.current_flag_format("nope", fallback=r"X\{.+\}") == r"X\{.+\}"
    assert fg.current_flag_format("nope") == fg.DEFAULT_FLAG_FORMAT
