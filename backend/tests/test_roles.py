"""Roles decide capability STRUCTURALLY (tool grants key off the role, not the prompt). These tests pin the
load-bearing invariants: an analysis agent can't report findings, a source researcher has no shell, and the
per-mode tweaks (CTF / bug-bounty) never mutate the shared ROLES singletons."""

from __future__ import annotations

from app import roles
from app.roles import (
    ROLES, TOOL_RECORD_DATA, TOOL_REPORT_FINDING, get_role, role_for,
)


# ---- structural capability invariants ------------------------------------------------------------
def test_code_analysis_cannot_report_findings():
    r = ROLES["code-analysis"]
    assert TOOL_REPORT_FINDING not in r.tools     # mapping-only, structurally
    assert TOOL_RECORD_DATA in r.tools


def test_vulnerability_researcher_is_static_only():
    r = ROLES["vulnerability-researcher"]
    assert TOOL_REPORT_FINDING in r.tools
    assert "Bash" in r.no_tools and "Write" in r.no_tools   # no live exploitation — the validator owns that


def test_solver_can_record_and_report():
    r = ROLES["solver"]
    assert TOOL_RECORD_DATA in r.tools and TOOL_REPORT_FINDING in r.tools


def test_pipeline_chain_prevents_loops():
    # a planner may only spawn researchers, never another planner (encodes the chain, blocks recursion).
    assert ROLES["attack-surface-planner"].spawns == ["vulnerability-researcher"]
    assert "attack-surface-planner" not in ROLES["attack-surface-planner"].spawns


def test_get_role_unknown_falls_back_to_generic():
    assert get_role("does-not-exist") is roles._GENERIC
    assert get_role(None) is roles._GENERIC


# ---- role_for: per-mode tweaks return COPIES, never mutate the singletons ------------------------
def test_ctf_code_analysis_is_read_only_and_hands_to_coordinator():
    r = role_for("code-analysis", mode="ctf")
    assert r.spawns == ["ctf-coordinator"]
    for denied in ("Bash", "Write", "WebFetch", "WebSearch"):
        assert denied in r.no_tools
    # the shared singleton is untouched (base pentest spawns: planner + recon pivot for no-source)
    assert ROLES["code-analysis"].spawns == ["attack-surface-planner", "recon-explorer"]
    assert ROLES["code-analysis"].no_tools == []


def test_ctf_device_overview_keeps_tools_but_hands_to_coordinator():
    r = role_for("device-overview", mode="ctf")
    assert r.spawns == ["ctf-coordinator"]
    assert "Bash" not in r.no_tools   # firmware extraction / live checks stay legitimate for this role


def test_bugbounty_researcher_gets_shell_and_new_prompt():
    r = role_for("vulnerability-researcher", mode="bugbounty")
    assert r.no_tools == []                    # actually granted Bash/Write for active hunting
    assert "BUG-BOUNTY HUNTER" in r.prompt
    # the shared singleton is untouched (still static-only)
    assert "Bash" in ROLES["vulnerability-researcher"].no_tools


def test_role_for_default_mode_returns_singleton():
    assert role_for("validator", mode="pentest") is ROLES["validator"]
