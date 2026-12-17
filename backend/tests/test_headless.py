"""Offline tests for `sonata engage` (app.headless).

Everything runs with a FAKE runtime injected via `headless.set_launch_override`, so the full flow — gate
policy, quiescence detection, output files, exit codes — is exercised with zero model calls. The fake
agents publish the same bus events (spawned / status / finding / flag_gate / permission_request) and write to
the same knowledge store that real agents do, so headless follows the real code path end to end.
"""

from __future__ import annotations

import asyncio
import json
import uuid

import pytest

from app import autonomy as au
from app import headless
from app.headless import EngageConfig


# --------------------------------------------------------------------------------------------------
# A fake agent runtime: a chain of roles that each publish events, optionally emit a gate, record a
# finding / flag / report, then spawn the next role and go idle.
# --------------------------------------------------------------------------------------------------
class _FakeAgent:
    def __init__(self, sid, role, pentest, launcher):
        self.session_id = sid
        self.role = role
        self.kind = "agent"
        self.pentest_id = pentest["id"]
        self._pentest = pentest
        self._L = launcher
        self._stopped = False

    async def stop(self):
        self._stopped = True

    async def interrupt(self):
        pass

    async def run(self):
        from app.knowledge import knowledge
        from app.permissions import broker
        from app.state import _outputs_dir, bus

        base = _outputs_dir(self._pentest)
        L = self._L
        await bus.publish({"kind": "status", "session_id": self.session_id, "state": "running"})

        # optional human gate for this role
        if self.role == L.gate_role:
            rid, fut = broker.create(self.session_id)
            await bus.publish({"kind": "permission_request", "session_id": self.session_id,
                               "request_id": rid, "tool": "Bash",
                               "input": {"command": L.gate_cmd}, "reason": L.gate_reason})
            decision = await fut
            L.gate_decisions.append((self.role, bool(decision.get("allow"))))

        # record a finding
        if self.role == L.finding_role:
            row = knowledge.write_finding(base, {
                "title": f"issue from {self.role}", "severity": L.finding_severity,
                "detail": "d", "cwe": "CWE-89", "location": "app.py", "status": "validated",
                "source_role": self.role})
            await bus.publish({"kind": "finding", "session_id": self.session_id, "finding": row})

        # CTF solver captures a flag
        if self.role == "solver":
            knowledge.write_data(base, kind="flag", title="Flag", body="FLAG{captured}\nvia solve.py",
                                 location="", tags=[], source_role="solver")
            await bus.publish({"kind": "flag_gate", "session_id": self.session_id,
                               "verdict": "verified", "flag": "FLAG{captured}"})

        # reporter writes the report rows
        if self.role == "reporter":
            knowledge.write_data(base, kind="report", title="Executive Summary",
                                 body="One finding validated.", location="", tags=[], source_role="reporter")

        # usage event (token meter)
        await bus.publish({"kind": "usage", "session_id": self.session_id,
                           "in_tokens": 100, "out_tokens": 20, "context_tokens": 120})

        # spawn the next stage in the chain
        nxt = L.chain.get(self.role)
        if nxt:
            await L(self._pentest, role_key=nxt, name=nxt, parent_id=self.session_id)

        # go idle (alive but not working) → contributes to quiescence
        await bus.publish({"kind": "status", "session_id": self.session_id, "state": "idle"})


class _FakeLauncher:
    def __init__(self, chain, *, finding_role=None, finding_severity="high",
                 gate_role=None, gate_cmd="echo hi", gate_reason="", first_error=None):
        self.chain = chain
        self.finding_role = finding_role
        self.finding_severity = finding_severity
        self.gate_role = gate_role
        self.gate_cmd = gate_cmd
        self.gate_reason = gate_reason
        self.first_error = first_error
        self.gate_decisions: list[tuple[str, bool]] = []
        self._first = True

    async def __call__(self, pentest, *, role_key=None, name=None, model=None,
                       runtime="claude", provider_id=None, depth=0, parent_id=None, **kw):
        from app.live_agents import register
        from app.state import bus

        if self._first and self.first_error is not None:
            self._first = False
            return {"error": self.first_error}
        self._first = False
        sid = uuid.uuid4().hex[:10]
        agent = _FakeAgent(sid, role_key, pentest, self)
        register(agent)
        await bus.publish({"kind": "spawned", "session_id": sid, "pentest_id": pentest["id"], "parent_id": parent_id,
                           "role": role_key, "name": name or role_key, "session_kind": "agent"})
        asyncio.create_task(agent.run())
        return {"id": sid, "name": name or role_key, "role": role_key}


_PENTEST_CHAIN = {
    "code-analysis": "vulnerability-researcher",
    "vulnerability-researcher": "validator",
    "validator": "reporter",
    "reporter": None,
}
_CTF_CHAIN = {"code-analysis": "ctf-coordinator", "ctf-coordinator": "solver", "solver": None}


@pytest.fixture(autouse=True)
def _restore_override():
    yield
    headless.set_launch_override(None)


def _run(cfg):
    return asyncio.run(headless.run_engagement(cfg))


# --------------------------------------------------------------------------------------------------
# Tests.
# --------------------------------------------------------------------------------------------------
def test_full_pentest_chain_writes_outputs(tmp_path):
    launcher = _FakeLauncher(_PENTEST_CHAIN, finding_role="vulnerability-researcher", finding_severity="high")
    headless.set_launch_override(launcher)
    cfg = EngageConfig(name="t", mode="pentest", working_dir=str(tmp_path),
                       out=str(tmp_path / "out"), quiescence_seconds=0.3, approve="never")
    res = _run(cfg)

    assert res.reason == "completed"
    assert res.agents_run == 4  # the fake chain: code-analysis -> researcher -> validator -> reporter
    assert len(res.findings) == 1 and res.findings[0]["severity"] == "high"
    # output files
    out = tmp_path / "out"
    assert (out / "report.md").is_file() and "Executive Summary" in (out / "report.md").read_text(encoding="utf-8")
    findings = json.loads((out / "findings.json").read_text(encoding="utf-8"))
    assert len(findings) == 1
    summary = json.loads((out / "summary.json").read_text(encoding="utf-8"))
    assert summary["findings"]["total"] == 1 and summary["agents_run"] == 4
    assert summary["tokens"]["total"] == 4 * 120  # 4 agents * (100+20)
    assert (out / "transcript.jsonl").is_file()


def test_exit_code_fail_on_severity(tmp_path):
    launcher = _FakeLauncher(_PENTEST_CHAIN, finding_role="vulnerability-researcher", finding_severity="high")
    headless.set_launch_override(launcher)
    # fail-on high → a high finding → exit 2
    res = _run(EngageConfig(name="t", working_dir=str(tmp_path), out=str(tmp_path / "o1"),
                            quiescence_seconds=0.3, fail_on="high"))
    assert res.exit_code == 2
    # fail-on critical → the high finding is below threshold → exit 0
    launcher2 = _FakeLauncher(_PENTEST_CHAIN, finding_role="vulnerability-researcher", finding_severity="high")
    headless.set_launch_override(launcher2)
    res2 = _run(EngageConfig(name="t", working_dir=str(tmp_path), out=str(tmp_path / "o2"),
                             quiescence_seconds=0.3, fail_on="critical"))
    assert res2.exit_code == 0


def test_gate_policy_never_denies(tmp_path):
    launcher = _FakeLauncher(_PENTEST_CHAIN, gate_role="code-analysis",
                             gate_cmd="rm -rf /tmp/x", gate_reason="recursive delete")
    headless.set_launch_override(launcher)
    _run(EngageConfig(name="t", working_dir=str(tmp_path), out=str(tmp_path / "out"),
                      quiescence_seconds=0.3, approve="never"))
    assert launcher.gate_decisions == [("code-analysis", False)]


def test_gate_policy_all_approves(tmp_path):
    launcher = _FakeLauncher(_PENTEST_CHAIN, gate_role="code-analysis",
                             gate_cmd="rm -rf /tmp/x", gate_reason="recursive delete")
    headless.set_launch_override(launcher)
    _run(EngageConfig(name="t", working_dir=str(tmp_path), out=str(tmp_path / "out"),
                      quiescence_seconds=0.3, approve="all"))
    assert launcher.gate_decisions == [("code-analysis", True)]


def test_gate_policy_safe_denies_destructive_allows_scan(tmp_path):
    # destructive → denied
    l1 = _FakeLauncher(_PENTEST_CHAIN, gate_role="code-analysis",
                       gate_cmd="rm -rf /tmp/x", gate_reason="recursive delete")
    headless.set_launch_override(l1)
    _run(EngageConfig(name="t", working_dir=str(tmp_path), out=str(tmp_path / "o1"),
                      quiescence_seconds=0.3, approve="safe"))
    assert l1.gate_decisions == [("code-analysis", False)]

    # an active scan (not destructive/privilege) → approved under safe
    l2 = _FakeLauncher(_PENTEST_CHAIN, gate_role="code-analysis",
                       gate_cmd="nmap -sV target", gate_reason="an active scan / fuzz / brute-force tool")
    headless.set_launch_override(l2)
    _run(EngageConfig(name="t", working_dir=str(tmp_path), out=str(tmp_path / "o2"),
                      quiescence_seconds=0.3, approve="safe"))
    assert l2.gate_decisions == [("code-analysis", True)]


def _safe_allows(ev: dict, pentest: dict | None = None) -> bool:
    """The `safe` gate decision _resolve_gate makes for ONE permission_request (the shared assisted policy)."""
    v = au.classify_permission(ev.get("tool") or "", ev.get("input") or {}, ev.get("reason"), pentest)
    return au.decide_permission(v, au.headless_policy("safe", pentest)).action == "approve"


def test_safe_allows_unit():
    deny = {"tool": "Bash", "input": {"command": "rm -rf /tmp/x"}, "reason": "recursive delete"}
    assert _safe_allows(deny) is False
    priv = {"tool": "Bash", "input": {"command": "sudo apt install x"}, "reason": "elevated"}
    assert _safe_allows(priv) is False
    scope = {"tool": "WebFetch", "input": {"url": "http://x"}, "reason": "host is outside the engagement scope"}
    assert _safe_allows(scope) is False
    scan = {"tool": "Bash", "input": {"command": "nmap -sV t"}, "reason": "an active scan"}
    assert _safe_allows(scan) is True
    # `safe` uses the server's shared ASSISTED policy (autonomy.py): a non-idempotent HTTP method is never
    # auto-approved.
    post = {"tool": "http_request", "input": {"method": "POST"}, "reason": "a state-changing HTTP request (POST)"}
    assert _safe_allows(post) is False
    get = {"tool": "http_request", "input": {"method": "GET", "url": "http://t/x"}, "reason": "scan"}
    assert _safe_allows(get) is True


def test_ctf_flag_captured(tmp_path):
    launcher = _FakeLauncher(_CTF_CHAIN)
    headless.set_launch_override(launcher)
    res = _run(EngageConfig(name="ctf", mode="ctf", working_dir=str(tmp_path),
                            out=str(tmp_path / "out"), quiescence_seconds=0.3,
                            flag_format=r"FLAG\{.*\}"))
    assert res.reason == "completed"
    assert "FLAG{captured}" in res.flags
    summary = json.loads((tmp_path / "out" / "summary.json").read_text(encoding="utf-8"))
    assert "FLAG{captured}" in summary["flags"]


def test_first_launch_error_exits_4(tmp_path):
    launcher = _FakeLauncher(_PENTEST_CHAIN, first_error="no usable connection")
    headless.set_launch_override(launcher)
    res = _run(EngageConfig(name="t", working_dir=str(tmp_path), out=str(tmp_path / "out"),
                            quiescence_seconds=0.3))
    assert res.reason == "error" and res.exit_code == 4
    # outputs still written
    assert (tmp_path / "out" / "summary.json").is_file()


def test_timeout_exits_3(tmp_path):
    # a chain whose agents never go idle → never quiescent → timeout fires
    class _StuckLauncher(_FakeLauncher):
        async def __call__(self, pentest, *, role_key=None, name=None, **kw):
            from app.live_agents import register
            from app.state import bus

            sid = uuid.uuid4().hex[:10]

            class _Stuck:
                session_id = sid
                kind = "agent"
                pentest_id = pentest["id"]
                role = role_key

                async def stop(self):
                    pass

                async def interrupt(self):
                    pass

            register(_Stuck())
            await bus.publish({"kind": "spawned", "session_id": sid, "pentest_id": pentest["id"],
                               "role": role_key, "name": role_key, "session_kind": "agent"})
            await bus.publish({"kind": "status", "session_id": sid, "state": "running"})
            return {"id": sid, "name": role_key, "role": role_key}

    headless.set_launch_override(_StuckLauncher({}))
    res = _run(EngageConfig(name="t", working_dir=str(tmp_path), out=str(tmp_path / "out"),
                            quiescence_seconds=5.0, timeout_minutes=0.02))  # ~1.2s
    assert res.reason == "timeout" and res.exit_code == 3


# --------------------------------------------------------------------------------------------------
# Roster building.
# --------------------------------------------------------------------------------------------------
def test_build_roster_defaults():
    pen = headless.build_roster(EngageConfig(name="x", mode="pentest", runtime="copilot", model="m"))
    assert [s["role"] for s in pen] == headless._DEFAULT_ROSTERS["pentest"]
    assert all(s["runtime"] == "copilot" and s["model"] == "m" for s in pen)
    ctf = headless.build_roster(EngageConfig(name="x", mode="ctf"))
    assert ctf[0]["role"] == "code-analysis" and "solver" in [s["role"] for s in ctf]


def test_build_roster_preset_used_verbatim():
    presets = [{"name": "mine", "agents": [{"role": "solver", "runtime": "openai"}]}]
    seats = headless.build_roster(EngageConfig(name="x", preset="mine"), presets)
    assert seats == presets[0]["agents"]


def test_build_roster_preset_missing_raises():
    with pytest.raises(ValueError):
        headless.build_roster(EngageConfig(name="x", preset="nope"), [])


# --------------------------------------------------------------------------------------------------
# A run in which every agent errors before spending a token is an ERROR, not "completed, 0 findings".
# --------------------------------------------------------------------------------------------------
def test_all_agents_failed_without_tokens_is_error(tmp_path):
    class _AuthFail(_FakeLauncher):
        async def __call__(self, pentest, *, role_key=None, name=None, **kw):
            from app.live_agents import register
            from app.state import bus

            sid = uuid.uuid4().hex[:10]

            class _Dead:
                session_id = sid
                kind = "agent"
                pentest_id = pentest["id"]
                role = role_key

                async def stop(self):
                    pass

                async def interrupt(self):
                    pass

            register(_Dead())
            await bus.publish({"kind": "spawned", "session_id": sid, "pentest_id": pentest["id"],
                               "role": role_key, "name": role_key, "session_kind": "agent"})
            await bus.publish({"kind": "error", "session_id": sid, "message": "model error: authentication_failed"})
            await bus.publish({"kind": "status", "session_id": sid, "state": "done"})
            return {"id": sid, "name": role_key, "role": role_key}

    headless.set_launch_override(_AuthFail({}))
    res = _run(EngageConfig(name="t", working_dir=str(tmp_path), out=str(tmp_path / "out"),
                            quiescence_seconds=0.3))
    assert res.reason == "error" and res.exit_code == 4
    assert json.loads((tmp_path / "out" / "summary.json").read_text(encoding="utf-8"))["exit_reason"] == "error"


def test_budget_and_target_flags_reach_the_pentest(tmp_path, monkeypatch):
    from app import target_manager
    from app.state import PENTESTS

    args = headless.build_arg_parser().parse_args([
        "--name", "t", "--dir", str(tmp_path), "--token-budget", "1500000", "--agent-token-budget", "400000",
        "--target-start-cmd", "python app.py", "--target-health-url", "http://127.0.0.1:9/",
        "--target-cwd", str(tmp_path), "--out", str(tmp_path / "out"), "--quiescence", "0.3"])
    cfg = headless.config_from_args(args)
    assert (cfg.token_budget, cfg.agent_token_budget) == (1500000, 400000)

    calls: list[str] = []

    async def _start(pid, wait=False):
        calls.append("start")
        assert PENTESTS[pid]["token_budget"] == 1500000 and PENTESTS[pid]["agent_token_budget"] == 400000
        assert PENTESTS[pid]["target_cwd"] == str(tmp_path)
        return {"state": "healthy", "health": {"target": "http://127.0.0.1:9/"}}

    async def _stop(pid):
        calls.append("stop")
        return {}

    monkeypatch.setattr(target_manager, "start", _start)
    monkeypatch.setattr(target_manager, "stop", _stop)
    launcher = _FakeLauncher(_PENTEST_CHAIN)
    orig = launcher.__call__

    async def _first(pentest, **kw):  # the target is started BEFORE the first stage launches
        calls.append("launch")
        return await orig(pentest, **kw)

    headless.set_launch_override(_first)
    res = _run(cfg)
    assert res.reason == "completed"
    assert calls[0] == "start" and calls[1] == "launch" and calls[-1] == "stop"


def test_idle_after_a_long_turn_does_not_end_the_run_before_a_follow_up_turn(tmp_path):
    # A long turn (no events for longer than the quiet window), then idle, then — within the window — the
    # conclude fallback resumes the agent and it records something. The run must wait for that turn.
    class _Concluding(_FakeLauncher):
        async def __call__(self, pentest, *, role_key=None, name=None, **kw):
            from app.knowledge import knowledge
            from app.live_agents import register
            from app.state import _outputs_dir, bus

            sid = uuid.uuid4().hex[:10]

            class _A:
                session_id = sid
                kind = "agent"
                pentest_id = pentest["id"]
                role = role_key

                async def stop(self):
                    pass

                async def interrupt(self):
                    pass

            async def _run():
                await bus.publish({"kind": "status", "session_id": sid, "state": "running"})
                await asyncio.sleep(0.8)  # long turn, longer than the 0.4 s quiet window
                await bus.publish({"kind": "note", "session_id": sid, "message": "Turn cap reached (31 turns)"})
                await bus.publish({"kind": "status", "session_id": sid, "state": "idle"})
                await asyncio.sleep(0.15)  # the conclude turn starts shortly after
                await bus.publish({"kind": "status", "session_id": sid, "state": "running"})
                row = knowledge.write_finding(_outputs_dir(pentest), {
                    "title": "banked", "severity": "low", "detail": "d", "source_role": role_key})
                await bus.publish({"kind": "finding", "session_id": sid, "finding": row})
                await bus.publish({"kind": "status", "session_id": sid, "state": "idle"})

            register(_A())
            await bus.publish({"kind": "spawned", "session_id": sid, "pentest_id": pentest["id"],
                               "role": role_key, "name": role_key, "session_kind": "agent"})
            asyncio.create_task(_run())
            return {"id": sid, "name": role_key, "role": role_key}

    headless.set_launch_override(_Concluding({}))
    res = _run(EngageConfig(name="t", working_dir=str(tmp_path), out=str(tmp_path / "out"),
                            quiescence_seconds=0.4))
    assert res.reason == "completed"
    assert [f["title"] for f in res.findings] == ["banked"]


def test_finished_stages_are_released_so_the_agent_cap_does_not_deadlock(tmp_path, monkeypatch):
    # a stage that handed off and went idle is stopped (its live slot freed); the reporter never is.
    launcher = _FakeLauncher(_PENTEST_CHAIN, finding_role="vulnerability-researcher")
    released: list[str] = []

    async def _fake_release(sid):
        released.append(sid)

    monkeypatch.setattr(headless, "_release", _fake_release)
    headless.set_launch_override(launcher)
    res = _run(EngageConfig(name="t", working_dir=str(tmp_path), out=str(tmp_path / "out"), quiescence_seconds=0.5))
    roles = {a["session_id"]: a["role"] for a in res.summary["agents"]}
    assert sorted(roles[s] for s in released) == ["code-analysis", "validator", "vulnerability-researcher"]
    # opt-out keeps everything alive
    released.clear()
    headless.set_launch_override(_FakeLauncher(_PENTEST_CHAIN))
    _run(EngageConfig(name="t", working_dir=str(tmp_path), out=str(tmp_path / "o2"), quiescence_seconds=0.5,
                      release_finished=False))
    assert released == []


def test_releasable_rules():
    assert headless._releasable({"role": "validator", "handed_off": True}, "idle")
    assert not headless._releasable({"role": "validator"}, "idle")                       # never handed off
    assert not headless._releasable({"role": "reporter", "handed_off": True}, "idle")    # fed later work
    assert not headless._releasable({"role": "validator", "handed_off": True}, "running")
    assert not headless._releasable({"role": "validator", "handed_off": True, "released": True}, "idle")


def test_engage_sandbox_flags_parse():
    args = headless.build_arg_parser().parse_args([
        "--name", "x", "--sandbox", "docker", "--sandbox-image", "sonata-worker",
        "--sandbox-network", "none", "--sandbox-strict"])
    cfg = headless.config_from_args(args)
    assert (cfg.sandbox, cfg.sandbox_image, cfg.sandbox_network, cfg.sandbox_strict) == (
        "docker", "sonata-worker", "none", True)
    default = headless.config_from_args(headless.build_arg_parser().parse_args(["--name", "y"]))
    assert (default.sandbox, default.sandbox_network, default.sandbox_strict) == ("off", "bridge", False)


# --------------------------------------------------------------------------------------------------
# Cleanup, logs and summary.
# --------------------------------------------------------------------------------------------------
def test_sandbox_container_is_removed_at_the_end_and_on_error(tmp_path, monkeypatch):
    from app import sandbox

    removed: list[str] = []
    monkeypatch.setattr(sandbox, "stop_sync", lambda pentest, pid: removed.append(pid) or True)
    headless.set_launch_override(_FakeLauncher(_PENTEST_CHAIN))
    res = _run(EngageConfig(name="t", working_dir=str(tmp_path), out=str(tmp_path / "o1"),
                            quiescence_seconds=0.3, sandbox="docker"))
    assert res.reason == "completed" and removed == [res.pentest_id]
    # an early error (the first stage fails to launch) removes it too
    removed.clear()
    headless.set_launch_override(_FakeLauncher(_PENTEST_CHAIN, first_error="boom"))
    res2 = _run(EngageConfig(name="t", working_dir=str(tmp_path), out=str(tmp_path / "o2"),
                             quiescence_seconds=0.3, sandbox="docker"))
    assert res2.reason == "error" and removed == [res2.pentest_id]
    # --keep-running keeps it; a run without the sandbox never calls docker
    removed.clear()
    headless.set_launch_override(_FakeLauncher(_PENTEST_CHAIN))
    _run(EngageConfig(name="t", working_dir=str(tmp_path), out=str(tmp_path / "o3"), quiescence_seconds=0.3,
                      sandbox="docker", keep_running=True))
    headless.set_launch_override(_FakeLauncher(_PENTEST_CHAIN))
    _run(EngageConfig(name="t", working_dir=str(tmp_path), out=str(tmp_path / "o4"), quiescence_seconds=0.3))
    assert removed == []


def test_headless_prints_no_sign_in_url(tmp_path, monkeypatch, capsys):
    from app import auth

    monkeypatch.setattr(auth._S, "configured", False)
    monkeypatch.setattr(auth._S, "notice_printed", False)
    headless.set_launch_override(_FakeLauncher(_PENTEST_CHAIN))
    _run(EngageConfig(name="t", working_dir=str(tmp_path), out=str(tmp_path / "out"), quiescence_seconds=0.3))
    captured = capsys.readouterr()
    assert "Sign in" not in captured.out + captured.err and "token=" not in captured.out + captured.err
    assert auth.current_token()  # the process still has a token (in-process bridges use it)


def test_gate_log_keeps_the_rule_readable():
    rule = ("contacts host(s) outside the engagement scope: 127.0.0.1:5000 (127.0.0.1 is in scope only on "
            "port(s) 5001)")
    assert headless._clip(rule, 240) == rule                        # full rule, not "127.0.0.1:500"
    short = headless._clip(rule, 60)
    assert short.endswith(" ...") and "127.0.0.1:500 " not in short + " "
    assert all(tok in rule.split() for tok in short[:-4].split())   # cut at a word boundary


def test_summary_separates_cached_tokens_from_what_the_budget_meters(tmp_path):
    headless.set_launch_override(_FakeLauncher(_PENTEST_CHAIN))
    res = _run(EngageConfig(name="t", working_dir=str(tmp_path), out=str(tmp_path / "out"),
                            quiescence_seconds=0.3, token_budget=3_000_000))
    tok = res.summary["tokens"]
    assert {"cache_read", "cache_write", "fresh_in", "budget_equivalent"} <= set(tok)
    assert res.summary["budget"]["token_budget"] == 3_000_000


def test_orchestrator_mode_taps_the_bus(tmp_path, monkeypatch):
    from app import orchestration

    seen: list[str] = []

    async def tap(ev):
        seen.append(ev.get("kind"))

    monkeypatch.setattr(orchestration, "orchestrator_on_event", tap)
    headless.set_launch_override(_FakeLauncher(_PENTEST_CHAIN))
    _run(EngageConfig(name="t", working_dir=str(tmp_path), out=str(tmp_path / "out"), quiescence_seconds=0.3,
                      orchestrator_mode=True))
    assert "status" in seen and "spawned" in seen


def test_engage_loads_saved_connections(monkeypatch):
    """`--provider <id>` names a connection saved in the database; engage must load them (it never did)."""
    from app import headless
    from app.db import db
    from app.state import PROVIDERS

    monkeypatch.setattr(db, "all", lambda table: [{"id": "conn1", "kind": "openai-compatible", "api_key": "k",
                                                   "base_url": "https://x/v1"}] if table == "providers" else [])
    PROVIDERS.pop("conn1", None)
    try:
        headless._load_providers()
        assert PROVIDERS["conn1"]["base_url"] == "https://x/v1"
    finally:
        PROVIDERS.pop("conn1", None)
