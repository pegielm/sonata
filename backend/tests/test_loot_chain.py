"""Multi-app harness behaviour: engagement-wide loot store/tools/API, multi-target gate and
coverage, lineage on re-launch, single reporter, turn-cap auto-continue, filing bar. Neutral placeholder data."""

from __future__ import annotations

import asyncio
import uuid

import pytest

from app import agent_loot, autonomy, conclude, coverage, finding_gate, live_agents, loot
from app.knowledge import knowledge
from app.state import AGENT_META, PENTESTS, _outputs_dir


@pytest.fixture
def pentest(tmp_path):
    pid = "lt-" + uuid.uuid4().hex[:8]
    p = {"id": pid, "name": "lt", "agents": [], "working_dir": str(tmp_path), "mode": "bugbounty",
         "target_address": "http://10.0.0.5:8001", "scope": "http://10.0.0.5:8002/ app-c.lab.local:8003"}
    PENTESTS[pid] = p
    yield p
    PENTESTS.pop(pid, None)
    for sid in [s for s, m in AGENT_META.items() if m.get("pentest_id") == pid]:
        AGENT_META.pop(sid, None)
    for sid in [s for s, a in list(live_agents._REGISTRY.items()) if getattr(a, "pentest_id", None) == pid]:
        live_agents._REGISTRY.pop(sid, None)


# ---------------------------------------------------------------- loot store
def test_store_dedup_redact_reveal_delete(tmp_path):
    b = str(tmp_path)
    r = loot.record(b, kind="credential", title="item one", value="VALUE-0123456", where_found="surface A")
    r2 = loot.record(b, kind="credential", title="item one", value="VALUE-0123456", works_on="surface B")
    assert r2["id"] == r["id"] and len(loot.list_loot(b)) == 1
    row = loot.list_loot(b)[0]
    assert row["value"] == "VALU…[13 chars]" and row["works_on"] == "surface B" and row["used_by"] == []
    assert loot.list_loot(b, reveal=True)[0]["value"] == "VALUE-0123456"
    assert loot.delete(b, r["id"]) and not loot.delete(b, r["id"]) and loot.list_loot(b) == []


def test_kinds_digest_hint(tmp_path):
    b = str(tmp_path)
    assert loot.digest(b) == ""
    loot.record(b, kind="password", title="item two", value="VAL2", works_on="surface B")
    loot.record(b, kind="internal", title="item three", value="VAL3")
    assert {r["kind"] for r in loot.list_loot(b)} == {"credential", "host-fact"}
    d = loot.digest(b)
    assert "item two" in d and "surface B" in d and "VAL2" not in d
    for i in range(60):
        loot.record(b, kind="secret", title=f"placeholder entry number {i:03d}", value=f"v{i}")
    assert len(loot.digest(b)) < loot.DIGEST_CAP + 100 and "more (read_loot)" in loot.digest(b)


def test_tool_grants_record_read_used_by(pentest):
    from app.roles import role_for

    assert agent_loot.record_granted(role_for("vulnerability-researcher", "bugbounty"))
    assert agent_loot.record_granted(role_for("validator")) and agent_loot.read_granted(role_for("reporter"))
    assert not agent_loot.record_granted(role_for("reporter"))
    assert not agent_loot.read_granted(role_for("attack-surface-planner"))
    out, row = agent_loot.run_record({"kind": "credential", "title": "item four", "value": "VAL4"},
                                     pentest_id=pentest["id"], session_id="s1", source_role="validator")
    assert row is not None and row["id"] in out
    assert agent_loot.run_record({"kind": "secret", "title": "empty"}, pentest_id=pentest["id"])[1] is None
    index = agent_loot.run_read({}, pentest_id=pentest["id"], session_id="s2")
    assert row["id"] in index and "VAL4" not in index  # the index masks values …
    assert loot.list_loot(_outputs_dir(pentest))[0]["used_by"] == []  # … and listing is not using
    assert "VAL4" in agent_loot.run_read({"ids": [row["id"]]}, pentest_id=pentest["id"], session_id="s2")
    assert loot.list_loot(_outputs_dir(pentest))[0]["used_by"] == ["s2"]


def test_api_contract(pentest):
    from fastapi.testclient import TestClient
    from app.main import app

    loot.record(_outputs_dir(pentest), kind="secret", title="item five", value="ABCDEFGHIJKL")
    c = TestClient(app)
    rows = c.get(f"/api/pentests/{pentest['id']}/loot").json()
    assert rows[0]["value"] == "ABCD…[12 chars]"
    assert {"id", "kind", "title", "value", "where_found", "works_on", "notes", "source_session_id",
            "source_role", "created_at", "used_by"} <= set(rows[0])
    assert c.get(f"/api/pentests/{pentest['id']}/loot?reveal=true").json()[0]["value"] == "ABCDEFGHIJKL"
    assert c.delete(f"/api/pentests/{pentest['id']}/loot/{rows[0]['id']}").json() == {"deleted": True}
    assert c.get("/api/pentests/missing/loot").status_code == 404


def test_broadcast_reaches_other_surfaces(pentest):
    from app import board

    pid = pentest["id"]

    class _A:
        kind = "agent"

        def __init__(self, sid, role):
            self.session_id, self.role, self.pentest_id, self.sent = sid, role, pid, []

        async def send(self, t):
            self.sent.append(t)

    a, b, pl = _A("ta1", "vulnerability-researcher"), _A("tb1", "validator"), _A("tp1", "attack-surface-planner")
    for x in (a, b, pl):
        live_agents._REGISTRY[x.session_id] = x
    board.bind_channel("ta1", "ta1")
    board.bind_channel("tb1", "tb1")
    n = asyncio.run(live_agents.broadcast_board(pid, "ta1", loot.alert_text("credential", "t", "A", "r", "ta1"),
                                                channel=None))
    assert n == 1 and "read_loot" in b.sent[0] and not pl.sent


def test_credentials_question_answered_from_loot(pentest):
    from app.permissions import broker

    sid = "q-" + uuid.uuid4().hex[:6]
    AGENT_META[sid] = {"session_id": sid, "pentest_id": pentest["id"]}

    async def go():
        rid, _ = broker.create(sid)
        d = await autonomy.handle_gate({"kind": "ask_user", "request_id": rid, "session_id": sid,
                                        "question": "Please provide the login credentials"})
        broker.resolve(rid, {"answer": "-"})
        loot.record(_outputs_dir(pentest), kind="credential", title="item six", value="VAL6")
        rid2, fut2 = broker.create(sid)
        d2 = await autonomy.handle_gate({"kind": "ask_user", "request_id": rid2, "session_id": sid,
                                         "question": "I need the password for this login page"})
        return d, d2, fut2.done()

    d, d2, done = asyncio.run(go())
    assert d.action == "human"
    assert d2.action == "answer" and d2.by == "loot" and "item six" in d2.answer and done


# ---------------------------------------------------------------- launch path (fake runtimes)
class _FakeAgent:
    def __init__(self, session_id, publish, *a, pentest_id=None, role=None, kind="agent", **kw):
        self.session_id, self.publish, self.kind = session_id, publish, kind
        self.pentest_id = pentest_id
        self.role = getattr(role, "key", role)
        self.started = None

    async def start(self, initial=None):
        self.started = initial

    async def send(self, t):
        pass

    async def interrupt(self):
        pass

    async def stop(self):
        pass


def _patch(monkeypatch, events):
    from app import orchestration as orch

    async def pub(e):
        events.append(e)

    monkeypatch.setattr(orch.bus, "publish", pub)
    monkeypatch.setattr(orch, "build_options", lambda *a, **k: k)
    for name in ("LiveAgent", "OpenAIAgent", "CopilotAgent", "CursorAgent", "CodexAgent"):
        monkeypatch.setattr(orch, name, _FakeAgent)
    monkeypatch.setattr(orch, "resolve_openai_conn",
                        lambda *a, **k: {"provider_id": "p", "base_url": "u", "api_key": "k", "model": "m"})

    async def _no_after(*a, **k):
        return None
    monkeypatch.setattr(orch._autonomy, "after_launch", _no_after)
    return orch


@pytest.mark.parametrize("runtime", ["claude", "openai", "copilot", "cursor", "codex"])
def test_spawn_path_records_parent_per_runtime(pentest, monkeypatch, runtime):
    events: list[dict] = []
    orch = _patch(monkeypatch, events)
    cb = orch.make_spawn_callback(pentest, "parent-1", 0, ["vulnerability-researcher"], None, runtime)
    res = asyncio.run(cb({"role": "vulnerability-researcher", "context": "surface X"}))
    sp = [e for e in events if e.get("kind") == "spawned" and e["session_id"] == res["id"]]
    assert sp and sp[-1]["parent_id"] == "parent-1" and AGENT_META[res["id"]]["parent_id"] == "parent-1"


def test_dedup_guard_blocks_same_scope_allows_different(pentest, monkeypatch):
    orch = _patch(monkeypatch, [])
    pid = pentest["id"]
    # a LIVE validator already working finding F1
    live = _FakeAgent("live-v1", None, pentest_id=pid, role="validator")
    live_agents._REGISTRY["live-v1"] = live
    AGENT_META["live-v1"] = {"session_id": "live-v1", "pentest_id": pid, "role": "validator",
                             "scope_key": orch._scope_key("F1", None, None)}
    cb = orch.make_spawn_callback(pentest, "parent-1", 0, ["validator"], None, "claude")
    # same scope → refused, nothing launched
    dup = asyncio.run(cb({"role": "validator", "refs": "F1"}))
    assert dup and dup.get("error") and "duplicate" in dup["error"].lower()
    # different scope → allowed
    ok = asyncio.run(cb({"role": "validator", "refs": "F2"}))
    assert ok and ok.get("id") and not ok.get("error")
    live_agents._REGISTRY.pop("live-v1", None)
    # a FINISHED sibling (no longer live) does not block a re-spawn on its scope
    AGENT_META["live-v1"] = {"session_id": "live-v1", "pentest_id": pid, "role": "validator",
                             "scope_key": orch._scope_key("F3", None, None)}
    ok3 = asyncio.run(cb({"role": "validator", "refs": "F3"}))
    assert ok3 and ok3.get("id") and not ok3.get("error")


def test_relaunch_keeps_lineage(pentest, monkeypatch):
    events: list[dict] = []
    orch = _patch(monkeypatch, events)
    first = asyncio.run(orch.launch_agent(pentest, role_key="validator", parent_id="res-1", context="item X",
                                          refs=None))
    sid = first["id"]
    asyncio.run(orch.launch_agent(pentest, role_key="validator", session_id=sid, resume=True))
    sp = [e for e in events if e.get("kind") == "spawned" and e["session_id"] == sid]
    assert len(sp) == 2 and sp[-1]["parent_id"] == "res-1" and sp[-1]["handover"] == "item X"


def test_launch_injects_loot_digest_for_hunting_roles_only(pentest, monkeypatch):
    seen = {}

    class _Cap(_FakeAgent):
        async def start(self, initial=None):
            seen[self.role] = initial or ""

    orch = _patch(monkeypatch, [])
    monkeypatch.setattr(orch, "LiveAgent", _Cap)
    loot.record(_outputs_dir(pentest), kind="credential", title="item seven", value="VAL7")
    asyncio.run(orch.launch_agent(pentest, role_key="vulnerability-researcher"))
    asyncio.run(orch.launch_agent(pentest, role_key="attack-surface-planner"))
    assert "item seven" in seen["vulnerability-researcher"] and "VAL7" not in seen["vulnerability-researcher"]
    assert "item seven" not in seen["attack-surface-planner"]


def test_second_reporter_resumes_and_feeds_prior(pentest, monkeypatch):
    orch = _patch(monkeypatch, [])
    pid = pentest["id"]
    AGENT_META["rep-old"] = {"session_id": "rep-old", "pentest_id": pid, "role": "reporter"}
    fed = []

    class _Rep(_FakeAgent):
        async def send(self, t):
            fed.append(t)

    async def fake_resume(sid):
        live_agents._REGISTRY[sid] = _Rep(sid, None, pentest_id=pid, role="reporter")
        return {"id": sid}

    monkeypatch.setattr(orch, "resume_session", fake_resume)
    cb = orch.make_spawn_callback(pentest, "val-2", 0, ["reporter"], None)
    res = asyncio.run(cb({"role": "reporter", "context": "another finding"}))
    assert res["id"] == "rep-old" and res.get("queued") and fed
    live_agents._REGISTRY.pop("rep-old", None)


# ---------------------------------------------------------------- multi-target gate + coverage
def test_targets_derivation_and_gate(pentest):
    t = finding_gate.engagement_targets(pentest)
    assert t == ["http://10.0.0.5:8001", "10.0.0.5:8002", "app-c.lab.local:8003"]
    assert finding_gate.engagement_targets({"target_address": "a", "targets": ["a", "b.x:1"]}) == ["a", "b.x:1"]
    assert finding_gate.engagement_targets({"target_address": "h", "scope": "limit:5 note h2.x"}) == ["h"]
    ev = "GET http://app-c.lab.local:8003/page\nHTTP/1.1 200 OK\nexpected marker text present"
    _, prov, _ = finding_gate.gate_validation("validated", evidence_text=ev, target_address=pentest["target_address"])
    assert prov == finding_gate.PROV_UNCONFIRMED
    hosts = finding_gate.engagement_target_hosts(t, "http://app-c.lab.local:8003/page")
    assert finding_gate.gate_validation("validated", evidence_text=ev, target_hosts_override=hosts)[1] == \
        finding_gate.PROV_CONFIRMED
    assert finding_gate.engagement_target_hosts([], "POST /x") == []


def test_val_callback_uses_all_targets(pentest):
    from app import orchestration as orch

    base = _outputs_dir(pentest)
    f = knowledge.write_finding(base, {"title": "issue on app c", "severity": "low",
                                       "location": "http://app-c.lab.local:8003/page"})
    ev = knowledge.write_data(base, kind="evidence", title="ev c",
                              body="GET http://app-c.lab.local:8003/page -> 200 with expected marker")
    _, _, val, _ = orch.make_callbacks(base, pentest["target_address"], finding_gate.engagement_targets(pentest))
    row = val({"id": f["id"], "status": "validated", "evidence_id": ev["id"]})
    assert row["status"] == "validated" and row["provenance"] == finding_gate.PROV_CONFIRMED


def test_per_target_coverage_and_endpoint(pentest):
    from fastapi.testclient import TestClient
    from app.main import app

    base = _outputs_dir(pentest)
    knowledge.write_data(base, kind="surface", title="app c form", location="app-c.lab.local:8003/form")
    f = knowledge.write_finding(base, {"title": "issue on app a", "severity": "low",
                                       "location": "http://10.0.0.5:8001/q"})
    knowledge.update_finding(base, f["id"], {"status": "validated"})
    rows = {r["target"]: r for r in coverage.per_target(base, finding_gate.engagement_targets(pentest),
                                                         [{"role": "vulnerability-researcher",
                                                           "handover": "own 10.0.0.5:8002"}])}
    assert rows["http://10.0.0.5:8001"]["status"] == "findings" and rows["http://10.0.0.5:8001"]["validated"] == 1
    assert rows["10.0.0.5:8002"]["status"] == "tested-no-findings"
    assert rows["app-c.lab.local:8003"]["surfaces"] == 1
    out = TestClient(app).get(f"/api/pentests/{pentest['id']}/coverage").json()
    assert len(out["targets"]) == 3


def test_scaffold_lists_all_targets(pentest):
    from app import prompts

    assert "covers 3 applications" in prompts.scaffold(pentest, pentest["working_dir"], "")
    assert "applications:" not in prompts.scaffold({"target_address": "x"}, pentest["working_dir"], "")


def test_headless_targets_helper():
    from app import headless

    assert headless._targets_arg(["a", "", "b"]) == ("a", ["a", "b"])
    assert headless._targets_arg("a") == ("a", ["a"]) and headless._targets_arg(None) == (None, [])


# ---------------------------------------------------------------- filing bar
@pytest.mark.parametrize("title,detail,sev,impact,repro,rejected", [
    ("Form testing inconclusive (no exploitable vulnerabilities)", "", "info", "", "", True),
    ("Connection reset / potential DoS", "server closed the connection", "medium", "i", "r", True),
    ("Issue in handler", "detail", "high", "", "", True),
    ("Issue in handler", "detail", "high", "impact", "Setup: a\nRun: b", False),
    ("Cookie flag missing", "detail", "low", "", "", False),
])
def test_reject_finding(title, detail, sev, impact, repro, rejected):
    msg = finding_gate.reject_finding(title, detail, sev, impact=impact, reproduction=repro)
    assert bool(msg) is rejected
    if rejected and "inconclusive" in title:
        assert "record_data(kind='note')" in msg


# ---------------------------------------------------------------- turn cap
def test_role_max_turns():
    from app.claude_adapter import role_max_turns
    from app.roles import role_for

    # Uncapped by default (SDK max_turns=None) for every role — budgets + the phase gate are the brakes.
    assert role_max_turns(role_for("validator")) is None
    assert role_max_turns(role_for("reporter")) is None
    # A per-pentest override still sets an explicit cap for any role.
    assert role_max_turns(role_for("reporter"), {"max_turns": 80}) == 80


def _run_cap(continue_on_cap: bool, caps: int) -> list[str]:
    from app.roles import role_for

    sent: list[str] = []

    class _Ag:
        session_id, kind = "cap-" + uuid.uuid4().hex[:6], "agent"

        async def publish(self, ev):
            pass

        async def send(self, t):
            sent.append(t)

        async def interrupt(self):
            pass

    ag = _Ag()
    conclude.attach(ag, role_for("validator"), enabled=lambda: True, timeout=0.05, continue_on_cap=continue_on_cap)

    async def go():
        for _ in range(caps):
            await ag.publish({"kind": "status", "state": "running"})
            await ag.publish({"kind": "tool_call"})
            await ag.publish({"kind": "note", "message": "Turn cap reached (60 turns)"})
            await ag.publish({"kind": "status", "state": "idle"})
            await asyncio.sleep(0.01)
        await asyncio.sleep(0.1)
    asyncio.run(go())
    conclude.forget(ag.session_id)
    return sent


def test_turn_cap_continue_once_then_conclude():
    assert _run_cap(False, 1) == [conclude.conclude_prompt(True, True)]
    s = _run_cap(True, 2)
    assert s[0] == conclude.CONTINUE_PROMPT and s[1].startswith("Stop exploring")


# ---------------------------------------------------------------- chaining pass
def _psnap(**kw):
    base = {"pentest_id": "p", "watchdog": True, "mode": "bugbounty", "auto_launched": 0, "cap": 6,
            "can_spawn": True, "roles": {"vulnerability-researcher": {"seen": 2, "active": 0, "last": "r2"},
                                         "validator": {"seen": 1, "active": 0, "last": "v1"}},
            "reporter_auto_done": False, "gap_fill_on": False, "gap_fill_done": False, "gaps": [],
            "chain_on": True, "chain_done": False, "has_loot": True}
    base.update(kw)
    return base


def test_decide_pentest_chains_once_before_reporter():
    a = autonomy.decide_pentest(_psnap(), 0)
    assert a.kind == "chain" and a.session_id == "r2"
    assert autonomy.decide_pentest(_psnap(chain_done=True), 0).kind == "launch_reporter"
    assert autonomy.decide_pentest(_psnap(has_loot=False), 0).kind == "launch_reporter"
    assert autonomy.decide_pentest(_psnap(chain_on=False), 0).kind == "launch_reporter"
    assert autonomy.decide_pentest(_psnap(auto_launched=6), 0) is None


def test_execute_chain_launches_exploiting_validator_once(pentest):
    calls = []

    async def launcher(p, **kw):
        calls.append(kw)
        return {"id": "new"}

    autonomy.set_launcher(launcher)
    try:
        asyncio.run(autonomy.execute(autonomy.Action("chain", "r2", pentest["id"], reason="t"), pentest))
    finally:
        autonomy.set_launcher(None)
    # the chain pass is an EXPLOITING validator (has shell) that read_loot's and re-validates blocked findings
    assert calls[0]["role"] == "validator" and "read_loot" in calls[0]["context"]
    assert "needs-info" in calls[0]["context"] and "validate_finding" in calls[0]["context"]
    assert autonomy._doc(pentest["id"])["chain_done"] is True


def test_loot_value_identity_kinds_dedup_across_titles(tmp_path):
    """A flag / secret / credential recorded again with a DIFFERENT title is ONE row (the value is the
    identity) so several validators recording the same captured flag under their own wording collapse. A
    host-fact, whose value is often generic, still keys on title so distinct facts stay separate."""
    base = str(tmp_path)
    for title in ("Flag 1 via forged cookie", "admin-secret.txt flag", "GET /admin flag"):
        loot.record(base, kind="flag", title=title, value="9da5d0e6b76fed15d64d4634df978722",
                    where_found="/admin")
    flags = loot.list_loot(base, kind="flag", reveal=True)
    assert len(flags) == 1  # three recordings, one row
    assert flags[0]["value"] == "9da5d0e6b76fed15d64d4634df978722"

    # credentials with the same value also collapse; a different value stays separate
    loot.record(base, kind="credential", title="db creds", value="user:pw")
    loot.record(base, kind="credential", title="database login", value="user:pw")
    loot.record(base, kind="credential", title="other", value="user:other")
    assert len(loot.list_loot(base, kind="credential")) == 2

    # host-facts with distinct titles remain distinct even with an empty value
    loot.record(base, kind="host-fact", title="apache on 80", value="")
    loot.record(base, kind="host-fact", title="iis on 443", value="")
    assert len(loot.list_loot(base, kind="host-fact")) == 2
