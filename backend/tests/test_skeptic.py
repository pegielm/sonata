"""Skeptic stage: the hard verdict rules (finding_gate), the routing decision (skeptic.route / spawn_guard),
the shared skeptic_verdict tool, and the mode/flag wiring of role_for. No model calls."""

from __future__ import annotations

import pytest

from app import finding_gate as fg
from app import skeptic
from app.agent_verdicts import run_skeptic
from app.knowledge import knowledge as K
from app.roles import ROLES, role_for


# ---- gate rules ------------------------------------------------------------------------------------
@pytest.mark.parametrize("sev", ["high", "critical", "HIGH"])
def test_skeptic_can_never_refute_high_or_critical(sev):
    v, why = fg.gate_skeptic("refuted", severity=sev, reason="sanitized", citation="src/a.py:10")
    assert v == "doubtful" and "cannot refute" in why


def test_refuted_without_citation_is_doubtful():
    for cit in ("", "the middleware", "localhost:8080"):
        v, why = fg.gate_skeptic("refuted", severity="medium", reason="blocked", citation=cit)
        assert v == "doubtful" and "citation" in why, cit


@pytest.mark.parametrize("cit", ["src/auth/mw.py:42", "app\\views.py:10-14", "Login.java:88:5",
                                 "see a.py:1, b.py:2"])
def test_refuted_with_citation_on_medium_stands(cit):
    assert fg.gate_skeptic("refuted", severity="medium", reason="escaped", citation=cit) == ("refuted", "")


def test_reason_is_required_and_unknown_verdict_is_doubtful():
    v, why = fg.gate_skeptic("survives", severity="low", reason="  ")
    assert v == "" and "reason" in why
    assert fg.gate_skeptic("Survives", severity="low", reason="x") == ("survives", "")
    assert fg.gate_skeptic("maybe", severity="low", reason="x")[0] == "doubtful"


# ---- routing ---------------------------------------------------------------------------------------
def test_route_skips_refuted_and_carries_doubt():
    fs = [{"id": "a", "skeptic_verdict": "refuted"}, {"id": "b", "skeptic_verdict": "doubtful",
          "skeptic_reason": "csrf token checked?"}, {"id": "c", "skeptic_verdict": "survives"}, {"id": "d"}]
    r = skeptic.route(fs)
    assert r["skip"] == ["a"] and r["validate"] == ["b", "c", "d"]
    assert r["doubtful"] == {"b": "csrf token checked?"}


def test_enabled_defaults_by_mode():
    # Unset → OFF in every mode now: the validator runs a refutation step first, so the separate skeptic
    # stage is opt-in (explicit true).
    assert skeptic.enabled({"mode": "pentest"}) is False
    assert skeptic.enabled({}) is False
    assert skeptic.enabled({"mode": "bugbounty"}) is False
    assert skeptic.enabled({"mode": "ctf"}) is False
    assert skeptic.enabled({"mode": "pentest", "skeptic": False}) is False
    assert skeptic.enabled({"mode": "pentest", "skeptic": True}) is True
    assert skeptic.enabled({"mode": "bugbounty", "skeptic": True}) is True
    assert skeptic.enabled({"mode": "ctf", "skeptic": True}) is False  # CTF has no validators


def _seed(base):
    a = K.write_finding(base, {"title": "Stored XSS in comments", "severity": "medium", "location": "web/c.py:3"})
    b = K.write_finding(base, {"title": "SQLi in login", "severity": "high", "location": "auth/login.py:9"})
    return a, b


def test_spawn_guard_blocks_validator_for_refuted_and_annotates_doubtful(tmp_path):
    base = str(tmp_path)
    a, b = _seed(base)
    run_skeptic({"finding_id": a["id"], "verdict": "refuted", "reason": "escaped by template",
                 "citation": "web/templates/base.html:12"}, pentest_id=None, base=base)
    run_skeptic({"finding_id": b["id"], "verdict": "refuted", "reason": "parametrized?",
                 "citation": "auth/db.py:4"}, pentest_id=None, base=base)  # high → doubtful
    assert K.get_finding(base, a["id"])["status"] == "refuted"
    fb = K.get_finding(base, b["id"])
    assert fb["skeptic_verdict"] == "doubtful" and fb["status"] == "open"

    blocked = skeptic.spawn_guard(base, "validator", {"refs": a["title"], "context": "go"}, {})
    assert "REFUTED" in blocked["error"]
    ok = skeptic.spawn_guard(base, "validator", {"refs": b["title"], "context": "prove it"}, {})
    assert "SKEPTIC NOTE (doubtful)" in ok["args"]["context"] and "prove it" in ok["args"]["context"]
    # unrelated / unresolvable refs never block
    assert skeptic.spawn_guard(base, "validator", {"refs": "nothing like it"}, {}) == {}


def test_one_skeptic_per_batch():
    counts: dict = {}
    assert skeptic.spawn_guard("", "skeptic", {}, counts) == {}
    assert "ONE skeptic" in skeptic.spawn_guard("", "skeptic", {}, counts)["error"]


# ---- the shared tool -------------------------------------------------------------------------------
def test_run_skeptic_records_fields_and_never_overturns_a_validated_finding(tmp_path):
    base = str(tmp_path)
    a, _ = _seed(base)
    K.update_finding(base, a["id"], {"status": "validated"})
    out, row = run_skeptic({"finding_id": a["id"], "verdict": "refuted", "reason": "r",
                            "citation": "web/c.py:1"}, pentest_id=None, base=base)
    assert row["skeptic_verdict"] == "refuted" and row["status"] == "validated"
    assert row["skeptic_citation"] == "web/c.py:1"
    out, row = run_skeptic({"finding_id": "nope", "verdict": "survives", "reason": "r"}, pentest_id=None, base=base)
    assert row is None and out.startswith("ERROR")
    out, row = run_skeptic({"finding_id": a["id"], "verdict": "survives", "reason": ""}, pentest_id=None, base=base)
    assert row is None and "reason" in out


def test_skeptic_fields_survive_a_re_report(tmp_path):
    base = str(tmp_path)
    a, _ = _seed(base)
    run_skeptic({"finding_id": a["id"], "verdict": "survives", "reason": "no escaping"}, pentest_id=None, base=base)
    again = K.write_finding(base, {"title": a["title"], "severity": "medium"})
    assert again["skeptic_verdict"] == "survives" and again["skeptic_reason"] == "no escaping"


# ---- role wiring -----------------------------------------------------------------------------------
def test_role_for_skeptic_flag_rewires_the_researcher_only():
    plain = role_for("vulnerability-researcher", "pentest")
    assert plain.spawns == ["validator"]
    sk = role_for("vulnerability-researcher", "pentest", skeptic=True)
    assert sk.spawns == ["skeptic"] and sk is not ROLES["vulnerability-researcher"]
    assert "ONE validator PER FINDING" not in sk.prompt and "skeptic" in sk.prompt
    assert ROLES["vulnerability-researcher"].spawns == ["validator"]  # singleton untouched
    bb = role_for("vulnerability-researcher", "bugbounty", skeptic=True)
    assert bb.spawns == ["skeptic"] and "Bash" not in bb.no_tools
    assert role_for("vulnerability-researcher", "ctf", skeptic=True).spawns == ["solver"]
    assert role_for("validator", "pentest", skeptic=True) is ROLES["validator"]


def test_verdict_tools_are_registered_per_role_on_each_runtime(tmp_path):
    from app.claude_adapter import build_options
    from app.openai_adapter import OpenAIAgent

    def own(role):
        return OpenAIAgent("s", lambda _e: None, system_prompt="", model="m", base_url="u", api_key="k",
                           cwd=str(tmp_path), pentest_id=None, role=role)._handlers

    sk, rt, va = own(ROLES["skeptic"]), own(ROLES["retester"]), own(ROLES["validator"])
    assert "skeptic_verdict" in sk and "run_shell" not in sk and "write_file" not in sk and "web_fetch" not in sk
    assert "read_file" in sk and "grep" in sk and "glob" in sk
    assert "retest_verdict" in rt and "target_status" in rt and "http_request" in rt and "run_shell" in rt
    assert "skeptic_verdict" not in va and "retest_verdict" not in va

    async def pub(_e):
        return None

    for role, tool in ((ROLES["skeptic"], "skeptic_verdict"), (ROLES["retester"], "retest_verdict")):
        opts = build_options("s", pub, system_prompt="", model=None, cwd=str(tmp_path), pentest_id=None, role=role)
        assert f"mcp__hitl__{tool}" in opts.allowed_tools
    opts = build_options("s", pub, system_prompt="", model=None, cwd=str(tmp_path), pentest_id=None,
                         role=ROLES["skeptic"])
    assert {"Bash", "Write", "WebFetch"} <= set(opts.disallowed_tools)


def test_skeptic_role_is_source_only_and_light():
    from app import confinement as conf

    r = ROLES["skeptic"]
    c = conf.role_confinement(r)
    assert c == {"shell": False, "write": False, "web": False}
    assert r.tools == ["skeptic_verdict"] and r.spawns == ["validator"] and r.tier == "light"
