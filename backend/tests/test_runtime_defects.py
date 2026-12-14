"""Unit tests for runtime behaviour (adapters / live_agents / transcripts / stream / tool_output /
resume_store / operator_shell). Fast, deterministic, no model calls and no running server — the adapter
approval paths are driven directly with fake `self` objects and a faked autonomy decision.
"""

from __future__ import annotations

import asyncio
import types
import uuid

import pytest

from app import (
    live_agents,
    operator_shell as osh,
    resume_store,
    stream,
    tool_output as to,
    transcripts,
)
from app.permissions import broker


# --------------------------------------------------------------------------- operator_shell
def test_to_shell_path_per_kind():
    assert osh.to_shell_path(r"C:\Users\x\repo", "wsl") == "/mnt/c/Users/x/repo"
    assert osh.to_shell_path(r"C:\Users\x\repo", "git-bash") == "/c/Users/x/repo"
    assert osh.to_shell_path("C:/Users/x/repo", "cmd") == r"C:\Users\x\repo"
    assert osh.to_shell_path(r"C:\Users\x\repo", "bash") == r"C:\Users\x\repo"  # POSIX host path unchanged
    assert osh.to_shell_path("", "wsl") == ""  # empty is a no-op


def test_wrap_command_prepends_cd_for_posix_only():
    assert osh.wrap_command("ls", r"C:\w", "git-bash") == "cd '/c/w' && ls"
    assert osh.wrap_command("ls", r"C:\w", "wsl") == "cd '/mnt/c/w' && ls"
    assert osh.wrap_command("dir", r"C:\w", "cmd") == "dir"  # cmd uses Popen cwd
    assert osh.wrap_command("ls", "", "git-bash") == "ls"  # no cwd → no-op


def test_wsl_kill_argv_targets_the_process_group():
    argv = osh.wsl_kill_argv(4321)
    assert argv[1:] == ["-e", "kill", "-TERM", "-4321"]  # negative pid = the whole group
    assert argv[0].lower().endswith("wsl") or argv[0].lower().endswith("wsl.exe")
    assert osh.wsl_kill_argv(99, "KILL")[1:] == ["-e", "kill", "-KILL", "-99"]


def test_wsl_argv_launcher_forms():
    # wsl.exe: proper `--cd <cwd> -e bash -lc` form; the token line records the Linux pid/group.
    argv = osh.wsl_argv(r"C:\WINDOWS\system32\wsl.exe", "nmap -sV t", r"C:\w", token="tok1")
    assert argv[:1] + argv[-4:-1] == [r"C:\WINDOWS\system32\wsl.exe", "-e", "bash", "-lc"]
    assert "--cd" in argv and argv[argv.index("--cd") + 1] == r"C:\w"
    assert argv[-1] == "echo $$ > /tmp/.sonata-pg-tok1; nmap -sV t"
    # System32 bash.exe shim: no --cd, a `cd '/mnt/c/...' &&` prefix instead.
    shim = osh.wsl_argv(r"C:\Windows\System32\bash.exe", "ls", r"C:\w")
    assert shim[:2] == [r"C:\Windows\System32\bash.exe", "-lc"]
    assert shim[-1] == "cd '/mnt/c/w' && ls"


def test_wsl_env_forwards_proxies_via_wslenv():
    env = {"WSLENV": "FOO/u", "HTTPS_PROXY": "http://p:8080", "SECRET": "x"}
    out = osh.wsl_env(env)
    names = out["WSLENV"].split(":")
    assert "FOO/u" in names and "HTTPS_PROXY" in names  # preset kept, proxy added
    assert "SECRET" not in out["WSLENV"]  # non-proxy vars are NOT forwarded


def test_wsl_kill_token_reads_pidfile_and_kills(monkeypatch):
    calls = []

    class _R:
        def __init__(self, out=""):
            self.stdout = out

    def fake_run(argv, **kw):
        calls.append(argv)
        if argv[1:3] == ["-e", "cat"]:
            return _R("5567\n")
        return _R("")

    assert osh.wsl_kill_token("tok1", run=fake_run) is True
    assert any(a[1:4] == ["-e", "kill", "-KILL"] and a[-1] == "-5567" for a in calls)


def test_classify_shell_arg_families():
    assert osh.classify_shell_arg("cmd") == "cmd"
    assert osh.classify_shell_arg("powershell") == "powershell"
    for k in ("wsl", "git-bash", "bash"):
        assert osh.classify_shell_arg(k) == "bash"


def test_enabled_shells_legacy_migration_and_unknown_dropped(monkeypatch):
    from app.state import SETTINGS

    # Legacy single `agent_shell` string migrates when `agent_shells` is absent.
    monkeypatch.setitem(SETTINGS, "agent_shells", None)
    monkeypatch.setitem(SETTINGS, "agent_shell", "git-bash")
    monkeypatch.setattr(osh, "is_available", lambda k: True)
    assert osh._raw_configured_shells() == ["git-bash"]

    # Unknown values are dropped by enabled_shells (the API 422s them separately).
    monkeypatch.setitem(SETTINGS, "agent_shells", ["git-bash", "bogus", "cmd"])
    assert osh.enabled_shells() == ["git-bash", "cmd"]


def test_auto_enables_every_installed_shell_default_first(monkeypatch):
    from app.state import SETTINGS

    monkeypatch.setitem(SETTINGS, "agent_shells", ["auto"])
    monkeypatch.setitem(SETTINGS, "powershell_tool", True)
    monkeypatch.setattr(osh, "resolve_shell", lambda: ("C:/Git/bin/bash.exe", "git-bash"))
    monkeypatch.setattr(osh, "is_available", lambda k: k != "bash")
    assert osh.enabled_shells() == ["git-bash", "wsl", "cmd", "powershell"]
    # The legacy PowerShell switch still keeps PowerShell out of Auto.
    monkeypatch.setitem(SETTINGS, "powershell_tool", False)
    assert osh.enabled_shells() == ["git-bash", "wsl", "cmd"]


def test_python_probe_runs_inside_each_shell(monkeypatch):
    paths = {"wsl": r"C:\WINDOWS\system32\wsl.EXE", "git-bash": r"C:\Git\bin\bash.exe", "bash": "/usr/bin/bash"}
    monkeypatch.setattr(osh, "_path_for_kind", lambda k: paths.get(k))
    assert osh._python_probe_argv("wsl")[:3] == [paths["wsl"], "-e", "sh"]
    assert osh._python_probe_argv("git-bash")[:2] == [paths["git-bash"], "-lc"]
    assert osh._python_probe_argv("cmd") is None
    # WSL is probed through ITS OWN launcher, never the default shell.
    seen = []

    class _R:
        stdout = "python3\n"

    def fake_run(argv, **_kw):
        seen.append(argv[0])
        return _R()

    monkeypatch.setattr(osh.subprocess, "run", fake_run)
    monkeypatch.setattr(osh, "_PYEXE_CACHE", {})
    assert osh.python_exe("wsl") == "python3"
    assert seen == [paths["wsl"]]


def test_shells_report_shape(monkeypatch):
    from app.state import SETTINGS

    monkeypatch.setitem(SETTINGS, "agent_shells", ["git-bash"])
    monkeypatch.setattr(osh, "is_available", lambda k: True)
    rep = osh.shells_report(cwd=r"C:\w")
    assert set(rep) == {"configured", "default", "shells", "available"}
    first = rep["shells"][0]
    assert set(first) >= {"kind", "available", "path", "python", "workspace_path_example", "note"}
    # `available` lists every selectable kind (so the UI can grey out the uninstalled ones).
    assert {s["kind"] for s in rep["available"]} == set(osh.AGENT_SHELL_KINDS)


# --------------------------------------------------------------------------- stream usage coalescing
def test_throttle_usage_keeps_only_the_newest_per_interval():
    now = 1000.0
    last: dict[str, float] = {}
    evs = [
        {"kind": "usage", "session_id": "a", "total": 1},
        {"kind": "assistant_text", "session_id": "a", "text": "hi"},
        {"kind": "usage", "session_id": "a", "total": 2},  # supersedes the first in-batch
        {"kind": "usage", "session_id": "b", "total": 9},
    ]
    out = stream.throttle_usage(evs, last, now)
    usages = [e for e in out if e["kind"] == "usage"]
    assert {e["session_id"]: e["total"] for e in usages} == {"a": 2, "b": 9}
    assert any(e["kind"] == "assistant_text" for e in out)  # non-usage passes through
    # A second batch within the interval drops the usage entirely (cumulative → nothing lost).
    out2 = stream.throttle_usage([{"kind": "usage", "session_id": "a", "total": 3}], last, now + 0.1)
    assert out2 == []
    # After the interval it is kept again.
    out3 = stream.throttle_usage([{"kind": "usage", "session_id": "a", "total": 4}], last, now + 2.0)
    assert out3 and out3[0]["total"] == 4


# --------------------------------------------------------------------------- transcripts
def _write(base, events):
    transcripts._PID_BASE[base] = base  # the pid key maps to its own transcript dir
    transcripts._write_batch([(base, e) for e in events])
    transcripts.drop_index(base)  # force the paging index to rebuild from the file just written


def test_absorb_coalesces_usage_to_latest(tmp_path):
    base = str(tmp_path)
    transcripts._take_pending()  # clear any residue from other tests
    transcripts._PID_BASE[base] = base  # the pid key maps to its transcript dir
    records: list = []
    # Three usages then a non-text event; _absorb holds the latest usage and flushes it with the next event.
    for e in [
        {"kind": "usage", "session_id": "s", "seq": 1, "total": 1},
        {"kind": "usage", "session_id": "s", "seq": 2, "total": 2},
        {"kind": "usage", "session_id": "s", "seq": 3, "total": 3},
        {"kind": "status", "session_id": "s", "seq": 4, "state": "running"},
    ]:
        transcripts._absorb(base, e, records)
    records += transcripts._take_pending()
    transcripts._write_batch(records)
    rows = transcripts.read_for(base)
    usages = [r for r in rows if r.get("kind") == "usage"]
    # Only the newest usage is persisted (the intermediate ones are absorbed).
    assert len(usages) == 1 and usages[0]["total"] == 3


def test_write_batch_persists_in_seq_order(tmp_path):
    base = str(tmp_path)
    _write(base, [
        {"kind": "assistant_text", "session_id": "s", "seq": 3, "text": "c"},
        {"kind": "assistant_text", "session_id": "s", "seq": 1, "text": "a"},
        {"kind": "assistant_text", "session_id": "s", "seq": 2, "text": "b"},
    ])
    seqs = [r["seq"] for r in transcripts.read_for(base)]
    assert seqs == sorted(seqs)


def test_paged_since_and_initial(tmp_path):
    base = str(tmp_path)
    transcripts.drop_index(base)
    evs = [{"kind": "assistant_text", "session_id": "s", "seq": i, "text": f"t{i}"} for i in range(1, 6)]
    evs.append({"kind": "status", "session_id": "s", "seq": 6, "state": "done"})
    _write(base, evs)
    page = transcripts.paged(base, since=3)
    assert [e["seq"] for e in page["events"]] == [4, 5, 6]
    assert page["last_seq"] == 6
    initial = transcripts.paged(base)
    assert initial["events"] and initial["sessions"].get("s")


# --------------------------------------------------------------------------- tool_output redaction
def test_redact_text_masks_loot_and_auth_headers(tmp_path):
    from app import loot

    base = str(tmp_path)
    row = loot.record(base, kind="credential", title="admin", value="S3cr3tPassw0rd", username="admin")
    to.drop_redactor(base)  # clear the mtime cache so the new loot file is picked up
    text = "login with S3cr3tPassw0rd\nAuthorization: Bearer abc.def.ghi\nnormal line"
    out = to.redact_text(text, base)
    assert "S3cr3tPassw0rd" not in out
    assert f"‹loot:{row['id']}›" in out
    assert "abc.def.ghi" not in out and "‹redacted›" in out
    assert "normal line" in out  # untouched


def test_redact_event_only_touches_redact_kinds(tmp_path):
    from app import loot

    base = str(tmp_path)
    loot.record(base, kind="secret", title="tok", value="TOPSECRETVALUE")
    to.drop_redactor(base)
    tr = to.redact_event({"kind": "tool_result", "output": "got TOPSECRETVALUE"}, base)
    assert "TOPSECRETVALUE" not in tr["output"]
    # A non-redact kind (e.g. the model's own assistant_text) is returned unchanged.
    at = {"kind": "assistant_text", "text": "TOPSECRETVALUE stays"}
    assert to.redact_event(at, base) is at


def test_full_output_store_roundtrip():
    ref = f"sid-{uuid.uuid4().hex}:call1"
    to.store_full_output(ref, "x" * 50)
    assert to.get_full_output(ref) == "x" * 50
    assert to.drop_full_outputs(ref.split(":")[0]) >= 1
    assert to.get_full_output(ref) is None


# --------------------------------------------------------------------------- live_agents end_reason
def test_classify_error_maps_statuses():
    class _E(Exception):
        def __init__(self, msg, status=None):
            super().__init__(msg)
            self.status_code = status

    assert live_agents.classify_error(_E("x", 429))[0] == "rate_limit"
    assert live_agents.classify_error(_E("x", 529))[0] == "overloaded"
    assert live_agents.classify_error(_E("boom", 503))[0] == "model_error"
    assert live_agents.classify_error(_E("overloaded_error"))[0] == "overloaded"
    assert live_agents.classify_error(ConnectionError("dropped"))[0] == "error"


def test_end_fields_clamps_unknown_reason():
    assert live_agents.end_fields("sid-x", "completed")["end_reason"] == "completed"
    assert live_agents.end_fields("sid-x", "not-a-reason")["end_reason"] == "error"
    # The turn-level reasons the adapters attach to an idle status are all valid (not clamped to error).
    for r in ("turn_cap", "budget", "paused", "rate_limit", "overloaded"):
        assert live_agents.end_fields("sid-x", r)["end_reason"] == r


def test_own_loop_turn_idle_carries_the_reason(monkeypatch):
    # The own-loop step-cap exit sets _turn_end_reason='turn_cap'; the loop attaches it to the idle status.
    from app import openai_adapter

    events: list[dict] = []

    async def publish(e):
        events.append(e)

    fake = types.SimpleNamespace(session_id="turn1", pentest_id=None, publish=publish,
                                 _turn_end_reason="turn_cap", _turn_end_detail="12 tool rounds in one turn")
    tef = live_agents.end_fields(fake.session_id, fake._turn_end_reason, fake._turn_end_detail)
    _run(publish({"kind": "status", "session_id": fake.session_id, "state": "idle", **tef}))
    idle = events[-1]
    assert idle["state"] == "idle" and idle["end_reason"] == "turn_cap"
    assert "12 tool rounds" in idle["end_detail"]


def test_permission_request_fields_contract():
    f = live_agents.permission_request_fields("req1", "Bash", {"command": "sudo x"}, "sudo requires approval",
                                              "git-bash")
    assert f["id"] == "req1" and f["request_id"] == "req1"
    assert f["tool"] == "Bash" and f["shell"] == "git-bash"
    assert "created_at" in f and "rule" in f and "rule_id" in f


# --------------------------------------------------------------------------- autonomy pre-decision
def _fake_autonomy(monkeypatch, approve: bool):
    from app import autonomy
    from app.state import PENTESTS

    pid = f"pent-{uuid.uuid4().hex[:8]}"
    PENTESTS[pid] = {"id": pid}
    monkeypatch.setattr(autonomy.GatePolicy, "from_pentest", staticmethod(lambda p: "policy"))
    monkeypatch.setattr(autonomy, "classify_permission",
                        lambda *a, **k: types.SimpleNamespace(category="write", false_positive_guard=False,
                                                              out_of_scope=False))
    monkeypatch.setattr(autonomy, "decide_permission",
                        lambda v, policy: types.SimpleNamespace(
                            action="approve" if approve else "escalate", reason="auto", risky=True, toggles=()))
    return pid, PENTESTS


def test_auto_decide_permission_consults_policy(monkeypatch):
    live_agents._AUTO_APPROVE_NOTE_AT.clear()
    pid, PENTESTS = _fake_autonomy(monkeypatch, approve=True)
    try:
        d = live_agents.auto_decide_permission("sid1", pid, "http_request", {"method": "POST"}, "write")
        assert d is not None and d["allow"] is True
        # When the policy does NOT approve, the helper returns None (request must reach the human).
        _fake_autonomy(monkeypatch, approve=False)
        d2 = live_agents.auto_decide_permission("sid1", PENTESTS and pid, "http_request", {"method": "POST"}, "write")
        assert d2 is None
    finally:
        PENTESTS.pop(pid, None)


def _run(coro):
    return asyncio.run(coro)


def test_own_loop_approval_auto_approves_without_permission_request(monkeypatch):
    from app import openai_adapter

    live_agents._AUTO_APPROVE_NOTE_AT.clear()
    events: list[dict] = []

    async def publish(e):
        events.append(e)

    fake = types.SimpleNamespace(session_id="own1", pentest_id="p1", publish=publish)
    monkeypatch.setattr(live_agents, "auto_decide_permission", lambda *a, **k: {"allow": True, "rule": "write"})

    decision = _run(openai_adapter.OpenAIAgent._approval(fake, "run_shell", {"command": "curl x", "shell": "git-bash"},
                                                         "state-changing request"))
    assert decision.get("allow") is True
    kinds = [e["kind"] for e in events]
    assert "auto_approved" in kinds
    assert "permission_request" not in kinds and not any(e.get("state") == "waiting_user" for e in events)


def test_own_loop_approval_surfaces_when_policy_declines(monkeypatch):
    from app import openai_adapter

    events: list[dict] = []

    async def publish(e):
        events.append(e)

    fake = types.SimpleNamespace(session_id="own2", pentest_id="p1", publish=publish)
    monkeypatch.setattr(live_agents, "auto_decide_permission", lambda *a, **k: None)  # must reach the human

    async def drive():
        task = asyncio.ensure_future(
            openai_adapter.OpenAIAgent._approval(fake, "run_shell", {"command": "sudo x"}, "sudo"))
        await asyncio.sleep(0.01)
        # The adapter published a permission_request with the contract fields; resolve it as the operator.
        req = next(e for e in events if e["kind"] == "permission_request")
        assert req["request_id"] and "created_at" in req
        broker.resolve(req["request_id"], {"allow": False, "message": "no"})
        return await task

    decision = _run(drive())
    assert decision.get("allow") is False
    kinds = [e["kind"] for e in events]
    assert "permission_request" in kinds and "permission_resolved" in kinds
    assert any(e.get("state") == "waiting_user" for e in events)


def test_copilot_permission_consults_policy_before_asking(monkeypatch):
    from app import copilot_adapter

    live_agents._AUTO_APPROVE_NOTE_AT.clear()
    events: list[dict] = []
    monkeypatch.setattr(copilot_adapter, "_escalation_reason", lambda *a, **k: "state-changing request")
    monkeypatch.setattr(copilot_adapter._conf, "copilot_permission_denial", lambda kind, confine: "")
    monkeypatch.setattr(live_agents, "auto_decide_permission", lambda *a, **k: {"allow": True, "rule": "write"})

    fake = types.SimpleNamespace(session_id="cop1", pentest_id="p1", _confine=None,
                                 _q=lambda e: events.append(e))
    request = types.SimpleNamespace(kind="shell", full_command_text="curl -XPOST http://t/x", url="")
    result = _run(copilot_adapter.CopilotAgent._on_permission(fake, request))
    assert type(result).__name__ == "PermissionDecisionApproveOnce"
    kinds = [e["kind"] for e in events]
    assert "auto_approved" in kinds and "permission_request" not in kinds


# --------------------------------------------------------------------------- resume_store
def test_resume_store_splits_history_and_prunes():
    sid = f"res-{uuid.uuid4().hex[:8]}"
    pid = f"pent-{uuid.uuid4().hex[:8]}"
    resume_store.save(sid, pentest_id=pid, name="worker", role="validator", kind="agent",
                      runtime="openai", messages=[{"role": "user", "content": "hi"}])
    meta = resume_store.save(sid, token=None)  # partial update keeps prior fields
    assert meta["msg_count"] == 1 and meta["pentest_id"] == pid
    full = resume_store.get(sid)
    assert full["messages"] == [{"role": "user", "content": "hi"}]
    # resumable() reads light metadata only and still lists this session.
    assert any(r["session_id"] == sid for r in resume_store.resumable())
    assert resume_store.prune_pentest(pid) >= 1
    assert resume_store.get(sid) is None


def test_schemas_agent_shells_validation():
    from pydantic import ValidationError

    from app.schemas import SettingsBody

    assert SettingsBody(agent_shells=["auto", "git-bash", "auto"]).agent_shells == ["auto", "git-bash"]
    with pytest.raises(ValidationError):
        SettingsBody(agent_shells=["git-bash", "bogus"])


def test_doctor_check_shells_from_report():
    from app import doctor

    rep = {"configured": ["git-bash"], "default": "git-bash",
           "shells": [{"kind": "git-bash", "available": True, "path": "/bin/bash", "python": "python",
                       "workspace_path_example": "/c/w"}],
           "available": []}
    checks = doctor.check_shells(rep)
    assert checks[0].name == "shells" and checks[0].status == doctor.OK and "git-bash" in checks[0].detail
    assert any(c.name == "shell:git-bash" for c in checks)
    empty = doctor.check_shells({"shells": [], "default": "none"})
    assert empty[0].status == doctor.FAIL


def test_module_purge_pentest(monkeypatch):
    from app import autonomy, budget, orchestrator
    from app.state import PENTESTS

    pid = f"pent-{uuid.uuid4().hex[:8]}"
    PENTESTS[pid] = {"id": pid}
    try:
        budget.REG.pentests[pid] = {"x": 1}
        budget.REG.sessions["s1"] = {"pid": pid, "sid": "s1"}
        budget.purge_pentest(pid)
        assert pid not in budget.REG.pentests and "s1" not in budget.REG.sessions

        autonomy.bump(pid, "auto_approved")
        autonomy._PENDING["r1"] = {"pentest_id": pid}
        autonomy.purge_pentest(pid)
        assert pid not in autonomy._DOCS and "r1" not in autonomy._PENDING

        orchestrator._DOCS[pid] = {"queue": []}
        orchestrator._BUSY[pid] = True
        orchestrator.purge_pentest(pid)
        assert pid not in orchestrator._DOCS and pid not in orchestrator._BUSY
    finally:
        PENTESTS.pop(pid, None)


def test_autonomy_predecide_is_the_single_source(monkeypatch):
    # live_agents.auto_decide_permission must DELEGATE to autonomy.predecide_permission (no local copy).
    from app import autonomy

    seen = {}

    def fake_predecide(session_id, pentest_id, tool, inp, reason):
        seen.update(session_id=session_id, tool=tool)
        return {"allow": True, "rule": "write"}

    monkeypatch.setattr(autonomy, "predecide_permission", fake_predecide)
    out = live_agents.auto_decide_permission("sidZ", "pZ", "http_request", {}, "write")
    assert out == {"allow": True, "rule": "write"} and seen == {"session_id": "sidZ", "tool": "http_request"}


def test_resume_mark_closed_drops_from_resumable():
    sid = f"res-{uuid.uuid4().hex[:8]}"
    pid = f"pent-{uuid.uuid4().hex[:8]}"
    resume_store.save(sid, pentest_id=pid, runtime="openai", messages=[{"role": "user", "content": "x"}])
    resume_store.mark_closed(sid)
    assert not any(r["session_id"] == sid for r in resume_store.resumable())
    resume_store.delete(sid)
