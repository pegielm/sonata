"""Role confinement parity + flag-provenance helpers + Copilot schema enums + Claude
max_turns note. Pure helpers only — the native SDK runtimes are never started here."""

from __future__ import annotations

import asyncio

import pytest

from app import confinement as conf
from app.roles import ROLES, role_for

# The expected capability map for EVERY role (pentest mode), keyed by role key: (shell, write, web).
EXPECTED = {
    "device-overview": (True, True, True),
    "recon-explorer": (True, True, True),
    "code-analysis": (True, True, True),
    "attack-surface-planner": (True, True, True),
    "vulnerability-researcher": (False, False, True),
    "skeptic": (False, False, False),  # source-only: read / grep / glob
    "validator": (True, True, True),
    "retester": (True, True, True),    # re-runs the recorded reproduction (validator in retest mode)
    "reporter": (False, False, True),
    "ctf-coordinator": (False, False, False),
    "solver": (True, True, True),
    "setup": (False, False, False),  # guided setup: configuration only — no shell / write / web
    "helper": (True, True, True),    # general-purpose subagent: standard acting tools
}


def _tuple(c: dict) -> tuple[bool, bool, bool]:
    return (c["shell"], c["write"], c["web"])


def test_expected_map_covers_every_role():
    assert set(EXPECTED) == set(ROLES), "add the new role to EXPECTED (decide its confinement explicitly)"


@pytest.mark.parametrize("key", sorted(ROLES))
def test_role_confinement_every_role(key):
    c = conf.role_confinement(ROLES[key])
    assert _tuple(c) == EXPECTED[key]
    assert conf.is_confined(c) == (not (EXPECTED[key][0] and EXPECTED[key][1]))


def test_mode_variants():
    # CTF: code-analysis becomes read-only (no shell/write/web)
    assert _tuple(conf.role_confinement(role_for("code-analysis", "ctf"))) == (False, False, False)
    # bug bounty: the researcher becomes an active hunter (gets shell + write back)
    bb = conf.role_confinement(role_for("vulnerability-researcher", "bugbounty"))
    assert _tuple(bb) == (True, True, True) and not conf.is_confined(bb)
    # an unknown / chat role (generic security agent) is unconfined
    assert not conf.is_confined(conf.role_confinement(role_for(None)))


def test_partial_denial_fails_closed():
    class R:
        no_tools = ["Edit"]  # denying ANY write-class tool denies writes

    c = conf.role_confinement(R())
    assert c["write"] is False and c["shell"] is True and conf.is_confined(c)


def test_copilot_permission_denial_kinds():
    ro = conf.role_confinement(ROLES["ctf-coordinator"])
    assert conf.copilot_permission_denial("shell", ro)
    assert conf.copilot_permission_denial("write", ro)
    assert conf.copilot_permission_denial("url", ro)
    assert conf.copilot_permission_denial("read", ro) is None
    assert conf.copilot_permission_denial("mcp", ro) is None
    free = conf.role_confinement(ROLES["solver"])
    for k in ("shell", "write", "url", "read"):
        assert conf.copilot_permission_denial(k, free) is None
    # researcher: no shell/write but web is allowed
    rs = conf.role_confinement(ROLES["vulnerability-researcher"])
    assert conf.copilot_permission_denial("url", rs) is None and conf.copilot_permission_denial("shell", rs)


def test_codex_sandbox_and_cursor_refusal_follow_confinement():
    from app.codex_adapter import codex_sandbox_for
    from app.cursor_adapter import cursor_confinement_refusal

    for key, (sh, wr, _web) in EXPECTED.items():
        confined = not (sh and wr)
        assert codex_sandbox_for(ROLES[key]) == ("read_only" if confined else "full_access"), key
        assert (cursor_confinement_refusal(ROLES[key]) is not None) == confined, key


def test_codex_sandbox_preset_names_exist_in_sdk():
    openai_codex = pytest.importorskip("openai_codex")
    assert openai_codex.Sandbox.read_only.value == "read-only"
    assert openai_codex.Sandbox.full_access.value == "full-access"


def test_cursor_refuses_confined_role_with_error_event(monkeypatch, tmp_path):
    from app import cursor_adapter

    monkeypatch.setattr(cursor_adapter, "_prefix_cache", ["cursor-agent-stub"])
    events: list[dict] = []

    async def pub(e):
        events.append(e)

    async def go():
        a = cursor_adapter.CursorAgent("sid-conf-1", pub, system_prompt="x", model=None, cwd=str(tmp_path),
                                       pentest_id=None, role=ROLES["reporter"], tools_dir=str(tmp_path),
                                       record_data=lambda e: e)
        await a.start("go")
        await a._task
        return a

    a = asyncio.run(go())
    assert a._helper_path is None  # no bridge helper for a refused agent
    errs = [e for e in events if e["kind"] == "error"]
    assert errs and "Refusing to launch 'reporter' on the Cursor runtime" in errs[0]["message"]
    # done/status carries end_reason/end_detail; a refused launch still "completes" its (empty) run.
    assert events[-1] == {"kind": "status", "session_id": "sid-conf-1", "state": "done",
                          "end_reason": "completed", "end_detail": ""}
    assert not any(e.get("state") == "running" for e in events)


# ---- execution provenance ----
@pytest.mark.parametrize("name,expected", [
    ("Bash", True), ("BashOutput", True), ("WebFetch", True), ("bash", True), ("powershell", True),
    ("web_fetch", True), ("WebSearch", False), ("Read", False), ("Write", False), ("view", False),
    ("mcp__hitl__record_data", False), ("mcp__burp__send", False), ("record_data", False),
    ("read_board", False), ("ask_user", False), ("", False), (None, False),
])
def test_is_execution_tool(name, expected):
    assert conf.is_execution_tool(name) is expected


def test_exec_buffer_bounded():
    b = conf.ExecOutputBuffer(max_items=3, max_chars=50)
    for i in range(10):
        b.add(f"chunk{i}")
    b.add("   ")  # blank ignored
    assert b.text() == "chunk7\nchunk8\nchunk9"
    b.add("x" * 500)
    assert len(b.text()) == 50


def test_tool_response_text_bash_dict():
    assert conf.tool_response_text({"stdout": "flag{abc123xyz}", "stderr": "warn", "interrupted": False}) \
        == "flag{abc123xyz}\nwarn"
    assert conf.tool_response_text("plain") == "plain"
    assert conf.tool_response_text(None) == ""


def test_gate_flag_entry_matches_codex_semantics():
    from app.flag_gate import CANDIDATE, DEFAULT_FLAG_FORMAT, PLACEHOLDER, VERIFIED

    g = conf.gate_flag_entry("flag{r3al_0ne_42}", ["x"], "out: flag{r3al_0ne_42}\n", DEFAULT_FLAG_FORMAT)
    assert g["verdict"] == VERIFIED and not g["rejected"] and g["tags"] == ["x", VERIFIED]
    g = conf.gate_flag_entry("Flag: flag{n0t_in_0utput_7}", [CANDIDATE], "nothing", DEFAULT_FLAG_FORMAT)
    assert g["verdict"] == CANDIDATE and g["tags"] == [CANDIDATE] and "provenance gate: CANDIDATE" in g["body"]
    g = conf.gate_flag_entry("flag{...}", [], "flag{...}", DEFAULT_FLAG_FORMAT)
    assert g["verdict"] == PLACEHOLDER and g["rejected"]


def test_agent_text_is_not_provenance():
    """Only what was added to the buffer counts — the agent's own claim in the body never self-verifies."""
    from app.flag_gate import CANDIDATE, DEFAULT_FLAG_FORMAT

    b = conf.ExecOutputBuffer()
    g = conf.gate_flag_entry("flag{s3lf_claimed_99}", [], b.text(), DEFAULT_FLAG_FORMAT)
    assert g["verdict"] == CANDIDATE


# ---- Copilot schemas use the canonical enums ----
def test_copilot_schemas_use_canonical_enums():
    pydantic = pytest.importorskip("pydantic")
    ca = pytest.importorskip("app.copilot_adapter")
    from app.board import BOARD_KINDS
    from app.claude_adapter import _SEVERITIES
    from app.finding_gate import FINDING_STATUSES
    from app.roles import DATA_KINDS

    def enum_of(model, field):
        return model.model_json_schema()["properties"][field]["enum"]

    assert enum_of(ca._ReportFinding, "severity") == list(_SEVERITIES)
    assert enum_of(ca._RecordData, "kind") == list(DATA_KINDS)
    assert enum_of(ca._ValidateFinding, "status") == list(FINDING_STATUSES)
    assert enum_of(ca._WriteBoard, "kind") == list(BOARD_KINDS)
    with pytest.raises(pydantic.ValidationError):
        ca._ReportFinding(title="t", severity="catastrophic", detail="d")


# ---- Claude max_turns ----
def test_max_turns_note():
    from app.claude_adapter import max_turns_note

    class M:
        def __init__(self, subtype, terminal_reason=None, num_turns=30):
            self.subtype, self.terminal_reason, self.num_turns = subtype, terminal_reason, num_turns

    assert "Turn cap reached (30 turns)" in max_turns_note(M("error_max_turns"))
    assert "resumable" in max_turns_note(M("success", "max_turns"))
    assert max_turns_note(M("success", "completed")) is None


def test_id_note():
    from app.claude_adapter import _id_note

    assert _id_note({"id": "abc"}) == ", id abc"
    assert _id_note({}) == "" and _id_note(None) == ""
