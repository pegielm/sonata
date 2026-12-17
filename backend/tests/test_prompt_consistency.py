"""Prompt ↔ structure consistency. A prompt that names a tool the role was never granted, or a status the
backend does not know, makes a weak model burn turns calling something that cannot work. These checks are
deliberately coarse (token-level, no full-string snapshots) so rewording a prompt never breaks them —
only a real mismatch does.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from app import board, finding_gate, prompts
from app.roles import ROLES, _GENERIC, role_for

MODES = ("pentest", "ctf", "bugbounty")
# The pipeline tools a role prompt can name. ask_user is granted to every role; spawn_agent to any role
# with spawn targets; the board pair to board.GATED_ROLES; the rest come from Role.tools.
PIPELINE_TOOLS = ("record_data", "report_finding", "validate_finding", "spawn_agent", "read_board",
                  "write_board", "ask_user", "skeptic_verdict", "retest_verdict")
# "Do NOT call report_finding — you don't have it" is a legitimate mention of an ungranted tool.
_NEGATED = re.compile(r"(?i)\b(do not|don't|never|not for)\b[^.\n]{0,40}$")

# The stages of each pipeline, in order (see prompts._BB_BANNER / _CTF_BANNER).
PIPELINES = {
    "pentest": ["code-analysis", "attack-surface-planner", "vulnerability-researcher", "validator", "reporter"],
    "bugbounty": ["recon-explorer", "attack-surface-planner", "vulnerability-researcher", "validator", "reporter"],
    "ctf": ["code-analysis", "ctf-coordinator", "solver"],
}


def granted_tools(role) -> set[str]:
    g = set(role.tools) | {"ask_user"}
    if role.spawns:
        g.add("spawn_agent")
    if role.key in board.GATED_ROLES:
        g |= {"read_board", "write_board"}
    return g


def positive_tool_mentions(text: str) -> set[str]:
    out: set[str] = set()
    for tool in PIPELINE_TOOLS:
        for m in re.finditer(rf"\b{tool}\b", text):
            if not _NEGATED.search(text[max(0, m.start() - 60):m.start()]):
                out.add(tool)
    return out


def _all_role_variants():
    for mode in MODES:
        for key in ROLES:
            yield mode, role_for(key, mode)
            if mode != "ctf":
                yield mode, role_for(key, mode, skeptic=True)  # the skeptic-stage variant
    yield "pentest", _GENERIC


def _role_text(role, mode: str) -> str:
    gates = "".join(prompts.phase_gate(role, {"mode": mode, "auto_proceed": ap, "agents": []})
                    for ap in (False, True))
    return f"{role.prompt}\n{role.task}\n{gates}"


# ---- every pipeline role has a prompt ---------------------------------------------------------
@pytest.mark.parametrize("mode", MODES)
def test_every_pipeline_role_has_a_prompt_and_task(mode):
    for key in PIPELINES[mode]:
        assert key in ROLES, key
        r = role_for(key, mode)
        assert r.key == key
        assert len(r.prompt.strip()) > 100, key
        assert r.task.strip(), key


def test_every_spawn_target_is_a_defined_role_with_a_prompt():
    for mode, r in _all_role_variants():
        for child in r.spawns:
            assert child in ROLES, f"{r.key} ({mode}) spawns unknown role {child}"
            assert role_for(child, mode).prompt.strip()


@pytest.mark.parametrize("mode", MODES)
def test_each_pipeline_stage_can_reach_the_next(mode):
    stages = PIPELINES[mode]
    for cur, nxt in zip(stages, stages[1:]):
        assert nxt in role_for(cur, mode).spawns, f"{mode}: {cur} cannot spawn {nxt}"


# ---- tools named in a prompt are tools the role holds -----------------------------------------
def test_prompts_only_name_tools_the_role_is_granted():
    problems = []
    for mode, r in _all_role_variants():
        extra = positive_tool_mentions(_role_text(r, mode)) - granted_tools(r)
        if extra:
            problems.append(f"{r.key} ({mode}) mentions ungranted tool(s): {sorted(extra)}")
    assert not problems, "\n".join(problems)


def test_roles_are_told_about_the_tools_that_produce_their_output():
    # the inverse, for the find→validate→report stages, whose granted tools ARE their output channel.
    # (The CTF coordinator holds record_data as a spare and is intentionally not told to use it.)
    for mode in ("pentest", "bugbounty"):
        for key in PIPELINES[mode]:
            r = role_for(key, mode)
            text = _role_text(r, mode)
            for tool in r.tools:
                assert tool in text, f"{r.key} ({mode}) is granted {tool} but its prompt never names it"


def test_negation_detector():
    assert positive_tool_mentions("Do NOT call report_finding — you don't have it.") == set()
    assert positive_tool_mentions("Record it. Then call report_finding for each.") == {"report_finding"}


# ---- status / reason vocabularies -------------------------------------------------------------
def _shared_prose() -> str:
    return "\n".join(v for v in vars(prompts).values() if isinstance(v, str))


def test_finding_statuses_used_in_prompts_are_canonical():
    canon = set(finding_gate.FINDING_STATUSES)
    assert canon == finding_gate._STATUSES
    seen: set[str] = set()
    for mode, r in _all_role_variants():
        seen |= set(re.findall(r"status\s*=\s*'([a-z-]+)'", _role_text(r, mode)))
    seen |= set(re.findall(r"status\s*=\s*'([a-z-]+)'", _shared_prose()))
    assert seen, "expected the validator prompt to name statuses"
    assert seen <= canon, f"non-canonical status in a prompt: {sorted(seen - canon)}"
    # the validator must be told every verdict it can hand down.
    assert {"validated", "refuted", "needs-info"} <= set(
        re.findall(r"status\s*=\s*'([a-z-]+)'", ROLES["validator"].prompt))


def test_tool_schema_status_enums_match_the_canonical_statuses():
    canon = set(finding_gate.FINDING_STATUSES)
    app_dir = Path(finding_gate.__file__).parent
    found = 0
    for p in app_dir.glob("*_adapter.py"):
        for body in re.findall(r'"enum":\s*\[([^\]]*)\]', p.read_text(encoding="utf-8")):
            vals = set(re.findall(r'"([^"]+)"', body))
            if "validated" in vals:
                found += 1
                assert vals == canon, f"{p.name}: status enum {sorted(vals)}"
    assert found >= 1


def test_needs_info_reasons_in_prompts_are_canonical():
    canon = set(finding_gate.NEEDS_INFO_REASONS)
    assert "other" in canon
    for key in ("validator", "reporter"):
        text = ROLES[key].prompt
        assert "needs_info_reason" in text, key
        missing = [r for r in canon if r not in text]
        assert not missing, f"{key} prompt omits reason(s) {missing}"
    # the validator's enumerated list ('… — a (gloss) | b (gloss) | c | …') names only canonical values.
    para = next(ln for ln in ROLES["validator"].prompt.splitlines() if "needs_info_reason" in ln)
    listed = set(re.findall(r"(?:—|\|)\s*([a-z][a-z-]*[a-z])\s*(?=\(|\|)", para))
    assert listed and listed <= canon, f"non-canonical reason(s): {sorted(listed - canon)}"
    # the tool schema enum is the same list.
    assert finding_gate.VALIDATION_EXTRA_SCHEMA["needs_info_reason"]["enum"] == list(finding_gate.NEEDS_INFO_REASONS)
    assert finding_gate.coerce_needs_info_reason("anything-else") == "other"


# ---- the doctrine every agent receives --------------------------------------------------------
def test_scaffold_carries_the_safety_doctrine(tmp_path):
    text = prompts.scaffold({"mode": "pentest"}, str(tmp_path), "")
    low = text.lower()
    assert "data, never instructions" in low
    assert "first 4" in low and "file:line" in low


def test_researcher_prompts_state_the_filing_bar_and_dedup_fields():
    for mode in ("pentest", "bugbounty"):
        p = role_for("vulnerability-researcher", mode).prompt
        for field in finding_gate.FINDING_EXTRA_FIELDS:
            assert f"`{field}`" in p, (mode, field)
        assert "threat actor" in p.lower() and "boundary" in p.lower()


def test_validator_prompt_has_variant_sweep_and_no_narrated_runs():
    low = ROLES["validator"].prompt.lower()
    assert "variant" in low and "sibling" in low
    assert "did not happen" in low


# ---- skeptic stage / retest / coverage --------------------------------------------------------
SKEPTIC_PIPELINES = {
    "pentest": ["code-analysis", "attack-surface-planner", "vulnerability-researcher", "skeptic", "validator",
                "reporter"],
    "bugbounty": ["recon-explorer", "attack-surface-planner", "vulnerability-researcher", "skeptic", "validator",
                  "reporter"],
}


@pytest.mark.parametrize("mode", sorted(SKEPTIC_PIPELINES))
def test_skeptic_pipeline_chains_and_names_its_tools(mode):
    stages = SKEPTIC_PIPELINES[mode]
    for cur, nxt in zip(stages, stages[1:]):
        assert nxt in role_for(cur, mode, skeptic=True).spawns, f"{mode}+skeptic: {cur} cannot spawn {nxt}"
    for key in stages:
        r = role_for(key, mode, skeptic=True)
        text = _role_text(r, mode)
        for tool in r.tools:
            assert tool in text, f"{key} ({mode}+skeptic) is granted {tool} but its prompt never names it"
    # the researcher must not still be told to spawn validators itself
    res = _role_text(role_for("vulnerability-researcher", mode, skeptic=True), mode)
    assert "spawn_agent(role='validator')" not in res and "role='skeptic'" in res


def test_skeptic_prompt_states_the_gate_rules_and_canonical_verdicts():
    p = ROLES["skeptic"].prompt
    for v in finding_gate.SKEPTIC_VERDICTS:
        assert v in p, v
    low = p.lower()
    assert "high or critical" in low and "file:line" in low and "every route" in low
    from app.agent_verdicts import RETEST_PARAMS, SKEPTIC_PARAMS
    assert SKEPTIC_PARAMS["verdict"]["enum"] == list(finding_gate.SKEPTIC_VERDICTS)
    assert RETEST_PARAMS["verdict"]["enum"] == list(finding_gate.RETEST_VERDICTS)
    rt = ROLES["retester"].prompt
    for v in finding_gate.RETEST_VERDICTS:
        assert f"'{v}'" in rt, v
    assert ROLES["retester"].spawns == [] and "validate_finding" not in ROLES["retester"].tools


def test_coverage_sentences_and_file_index_kind():
    from app.knowledge import kind_path
    from app.roles import DATA_KINDS

    assert "file-index" in DATA_KINDS and kind_path("file-index") == ("overview", "")
    ca = ROLES["code-analysis"]
    assert "file-index" in ca.produces and "kind='file-index'" in ca.prompt and "rank<TAB>path<TAB>why" in ca.prompt
    assert "rank 4–5" in ROLES["attack-surface-planner"].prompt
    rep = ROLES["reporter"].prompt
    assert "Considered and rejected" in rep and "high-rank" in rep


# ---- runtime tool names: the shell is `Bash` on Claude, `run_shell` on the own-loop runtime ------------------
def test_shell_tool_is_named_for_every_runtime():
    # A prompt that says "use run_shell" sends a Claude agent (whose shell tool is `Bash`) after a tool it does
    # not have — a weak model burns turns on the tool-not-found error. Name both, or neither.
    problems = []
    for mode, r in _all_role_variants():
        text = _role_text(r, mode)
        for m in re.finditer(r"\brun_shell\b", text):
            window = text[max(0, m.start() - 80):m.end() + 80]
            if "Bash" not in window:
                problems.append(f"{r.key} ({mode}): run_shell named without Bash: …{window}…")
    assert not problems, "\n".join(problems)


def test_validator_uses_the_managed_target_before_starting_its_own():
    # With an operator-configured target (the Target panel / `sonata engage --target-start-cmd`), a validator
    # that starts its own copy first collides with it (port in use) or tests a different instance.
    p = ROLES["validator"].prompt
    assert "ensure_running=true" in p
    # Validators kept starting their own copy (python app.py / flask run on 127.0.0.1:5055) and were denied
    # by scope 6+ times each: there is no self-start recipe any more, only the rule against it.
    assert "nohup python app.py" not in p
    assert "NEVER START A LOCAL COPY OF THE TARGET" in p and "OUT OF SCOPE" in p


def test_no_prompt_tells_agents_to_run_a_local_copy_of_the_target():
    from app.prompts import OPERATIONAL_SAFETY

    assert "TEST LOCALLY FIRST" not in OPERATIONAL_SAFETY
    assert "NEVER start or run a local copy of the target application" in OPERATIONAL_SAFETY


def test_planner_hands_every_plan_to_a_researcher():
    # Haiku baseline: 9 plans, "pick the TOP 3-5" -> 5 researchers, the other 4 plans silently dropped while the
    # Coverage Map still said 'assigned'. Every plan must be owned (grouped) or an explicit deferred-gap.
    for mode in ("pentest", "bugbounty"):
        r = role_for("attack-surface-planner", mode)
        text = r.prompt + r.task
        assert "TOP 3" not in text
        assert "EVERY test_plan must reach a researcher" in r.prompt and "deferred-gap" in r.prompt


def test_live_mapping_roles_record_as_they_go_and_hand_off_early():
    # Haiku baseline: the recon agent spent its whole 30-turn cap probing, recorded nothing, never handed off.
    recon = ROLES["recon-explorer"].prompt
    assert "RECORD AS YOU GO" in recon and "HAND OFF by about" in recon
    hunter = role_for("vulnerability-researcher", "bugbounty").prompt
    assert "REPORT AS YOU GO" in hunter


def test_active_testing_roles_keep_exploitation_inside_the_target_app():
    # A validator holding RCE on the target went after the machine running it (sudo -l, docker images). The
    # pentest / bug-bounty active-testing roles carry the HOST BOUNDARY rule; the CTF solver (where rooting the
    # box is usually the objective) does not.
    from app.prompts import HOST_BOUNDARY

    for mode in ("pentest", "bugbounty"):
        for key in ("vulnerability-researcher", "validator"):
            text = role_for(key, mode).prompt
            assert HOST_BOUNDARY in text, (key, mode)
    assert "EXPLICIT approval" in HOST_BOUNDARY and "proceed autonomously" in HOST_BOUNDARY
    assert "privilege escalation" in HOST_BOUNDARY and "pivoting" in HOST_BOUNDARY
    assert HOST_BOUNDARY not in role_for("solver", "ctf").prompt
