"""The guided-setup agent: the setup tools (agent_setup), the generated field table, the live verification
layer (preflight_verify) classification/caching/freshness, the autonomy exemption, and the POST
/api/pentests/setup launcher."""

from __future__ import annotations

import asyncio

import pytest
from fastapi.testclient import TestClient

from app import agent_setup, preflight, preflight_verify
from app.db import db
from app.state import PENTESTS


def _mk_draft(pid="setup-pytest", **over):
    p = {"id": pid, "name": "draft", "mode": "pentest", "status": "draft", "agents": [], **over}
    PENTESTS[pid] = p
    db.put("pentests", pid, p)
    return p


async def _answers(seq):
    """An `ask` coroutine that returns queued answers (then '')."""
    q = list(seq)

    async def ask(_question):
        return q.pop(0) if q else ""
    return ask


def _run(coro):
    return asyncio.run(coro)


async def _noop_pub(_ev):
    return None


# ---------------- field table ----------------
def test_field_table_lists_schema_fields_with_descriptions():
    from app import prompts
    from app.schemas import PentestBody
    table = prompts.pentest_field_table()
    assert "status" not in table  # lifecycle field is excluded
    for f in ("scope", "autonomy", "sandbox", "working_dir", "token_budget"):
        assert f"  {f} — " in table, f
    # every non-skipped field appears
    for f in PentestBody.model_fields:
        if f != "status":
            assert f"  {f}" in table
    assert "THE CONFIGURABLE FIELDS" in prompts.SETUP_SYSTEM_PROMPT


# ---------------- get_setup ----------------
def test_get_setup_reports_pipeline_and_redacts_env():
    import json
    _mk_draft(target_env={"SECRET": "hunter2"})
    out = _run(agent_setup.run("get_setup", {}, pentest_id="setup-pytest", session_id="s",
                               publish=_noop_pub, ask=(lambda q: _noop_pub(q))))
    data = json.loads(out)
    assert data["pipeline"][0] == "code-analysis"
    assert data["draft"]["target_env"] == {"SECRET": "***"}
    assert "preflight" in data


# ---------------- update_setup ----------------
def test_update_setup_rejects_unknown_field_and_status():
    _mk_draft()
    bad = _run(agent_setup.run("update_setup", {"patch": {"nope": 1}}, pentest_id="setup-pytest",
                               session_id="s", publish=_noop_pub, ask=None))
    assert "unknown field" in bad.lower()
    st = _run(agent_setup.run("update_setup", {"patch": {"status": "active"}}, pentest_id="setup-pytest",
                              session_id="s", publish=_noop_pub, ask=None))
    assert "not settable" in st.lower()


def test_update_setup_rejects_bad_enum_but_accepts_good():
    _mk_draft()
    bad = _run(agent_setup.run("update_setup", {"patch": {"autonomy": "banana"}},
                               pentest_id="setup-pytest", session_id="s", publish=_noop_pub, ask=None))
    assert bad.startswith("ERROR")
    events = []

    async def pub(ev):
        events.append(ev)
    ok = _run(agent_setup.run("update_setup", {"patch": {"scope": "example.com"}, "reason": "op named it"},
                              pentest_id="setup-pytest", session_id="s", publish=pub, ask=None))
    assert '"ok": true' in ok.lower()
    assert PENTESTS["setup-pytest"]["scope"] == "example.com"
    assert events and events[0]["kind"] == "setup_update" and events[0]["patch"]["scope"] == "example.com"


def test_update_setup_roster_ops_publish_agents():
    _mk_draft()
    db.put("presets", "ps1", {"id": "ps1", "name": "crypto", "agents": [{"role": "code-analysis"}]})
    events = []

    async def pub(ev):
        events.append(ev)
    _run(agent_setup.run("update_setup", {"patch": {"load_preset": "crypto"}}, pentest_id="setup-pytest",
                         session_id="s", publish=pub, ask=None))
    assert PENTESTS["setup-pytest"]["agents"] == [{"role": "code-analysis"}]
    assert events[-1]["patch"]["agents"] == [{"role": "code-analysis"}]
    _run(agent_setup.run("update_setup",
                         {"patch": {"set_seat": {"role": "reporter", "runtime": "copilot"}}},
                         pentest_id="setup-pytest", session_id="s", publish=pub, ask=None))
    roles = {a["role"]: a for a in PENTESTS["setup-pytest"]["agents"]}
    assert roles["reporter"]["runtime"] == "copilot"


def test_update_setup_refused_on_active():
    _mk_draft(status="active")
    out = _run(agent_setup.run("update_setup", {"patch": {"scope": "x"}}, pentest_id="setup-pytest",
                               session_id="s", publish=_noop_pub, ask=None))
    assert "draft" in out.lower()


# ---------------- run_preflight probe consent ----------------
def test_run_preflight_probe_requires_consent(monkeypatch):
    _mk_draft(target_address="http://127.0.0.1:1", mode="bugbounty")
    called = {"probe": False}

    async def fake_probe(pentest, **kw):
        called["probe"] = True
        return []

    monkeypatch.setattr(preflight, "probe_targets", fake_probe)
    ask = _run(_answers(["no"]))
    _run(agent_setup.run("run_preflight", {"probe": True}, pentest_id="setup-pytest", session_id="s",
                         publish=_noop_pub, ask=ask))
    assert called["probe"] is False  # declined → not probed
    ask2 = _run(_answers(["yes"]))
    _run(agent_setup.run("run_preflight", {"probe": True}, pentest_id="setup-pytest", session_id="s",
                         publish=_noop_pub, ask=ask2))
    assert called["probe"] is True


# ---------------- apply_fix ----------------
def test_apply_fix_loads_default_roster():
    _mk_draft(agents=[])
    out = _run(agent_setup.run("apply_fix", {"check_id": "pipeline.roster_empty"},
                               pentest_id="setup-pytest", session_id="s", publish=_noop_pub, ask=None))
    assert '"ok": true' in out.lower()
    assert PENTESTS["setup-pytest"]["agents"]


# ---------------- test_runtime ----------------
def test_test_runtime_classifies_failure(monkeypatch):
    async def fake(runtime, provider_id, model):
        return {"ok": False, "detail": "401 unauthorized: invalid api key"}

    monkeypatch.setattr(preflight_verify, "_default_runtime_test", fake)
    out = _run(agent_setup.run("test_runtime", {"runtime": "openai"}, pentest_id=None, session_id="s",
                               publish=_noop_pub, ask=None))
    assert '"ok": false' in out.lower() and "key-rejected" in out


# ---------------- finish_setup gates ----------------
def test_finish_setup_blocks_on_errors():
    _mk_draft(mode="bugbounty")  # no target → error
    out = _run(agent_setup.run("finish_setup", {"summary": "s", "start": False},
                               pentest_id="setup-pytest", session_id="s", publish=_noop_pub,
                               ask=(lambda q: _noop_pub(q))))
    assert '"ok": false' in out.lower() and "errors" in out.lower()


def test_finish_setup_confirms_and_activates(monkeypatch):
    preflight_verify.reset_cache()
    # a clean, errorless draft
    _mk_draft(mode="pentest", working_dir=None, target_address="http://t",
              agents=[{"role": r, "runtime": "claude"} for r in preflight._PIPELINES["pentest"]])
    # make preflight pass with a hermetic env
    monkeypatch.setattr(preflight.PreflightEnv, "real",
                        classmethod(lambda cls: preflight.PreflightEnv(
                            which=lambda c: "/x", login=lambda rt: "ok", providers=lambda: [],
                            known_models=lambda rt: [], docker_available=lambda: False)))
    # mark verification fresh so the freshness gate passes
    monkeypatch.setattr(preflight_verify, "verified_recently", lambda **k: True)
    activated = {}

    async def fake_activate(pentest, **kw):
        activated.update(kw)
        pentest["status"] = "active"
        return {"ok": True, "pentest": pentest, "checks": [], "summary": {}, "launched": []}

    from app import setup_api
    monkeypatch.setattr(setup_api, "activate_core", fake_activate)
    # decline first, then confirm
    ask_no = _run(_answers(["no"]))
    out = _run(agent_setup.run("finish_setup", {"summary": "ready", "start": True},
                               pentest_id="setup-pytest", session_id="s", publish=_noop_pub, ask=ask_no))
    assert '"ok": false' in out.lower() and not activated
    ask_yes = _run(_answers(["yes", "yes"]))  # authorization, then the final confirmation
    out2 = _run(agent_setup.run("finish_setup", {"summary": "ready", "start": True},
                                pentest_id="setup-pytest", session_id="s", publish=_noop_pub, ask=ask_yes))
    assert '"activated": true' in out2.lower() and activated.get("launch") is True


def test_finish_setup_unverified_gate(monkeypatch):
    preflight_verify.reset_cache()
    _mk_draft(mode="pentest", target_address="http://t",
              agents=[{"role": r, "runtime": "claude"} for r in preflight._PIPELINES["pentest"]])
    monkeypatch.setattr(preflight.PreflightEnv, "real",
                        classmethod(lambda cls: preflight.PreflightEnv(
                            which=lambda c: "/x", login=lambda rt: "ok", providers=lambda: [],
                            known_models=lambda rt: [], docker_available=lambda: False)))
    # verification NOT fresh → the gate asks (after the authorization question); declined → no activation
    ask = _run(_answers(["yes", "no"]))
    out = _run(agent_setup.run("finish_setup", {"summary": "s", "start": False},
                               pentest_id="setup-pytest", session_id="s", publish=_noop_pub, ask=ask))
    assert "verification" in out.lower() and '"ok": false' in out.lower()


# ======================= preflight_verify =======================
def test_verify_classification_table():
    assert preflight_verify.classify_failure("not logged in", "claude")[0] == "not-logged-in"
    assert preflight_verify.classify_failure("401 invalid api key", "openai")[0] == "key-rejected"
    assert preflight_verify.classify_failure("model gpt-x not found", "openai")[0] == "model-not-found"
    assert preflight_verify.classify_failure("429 rate limit", "openai")[0] == "rate-limited"
    assert preflight_verify.classify_failure("connection refused", "claude")[0] == "network"
    assert preflight_verify.classify_failure("timed out", "codex")[0] == "timeout"
    # login fix text is runtime-specific
    assert "claude login" in preflight_verify.classify_failure("not logged in", "claude")[1]


def test_verify_runtime_roundtrip_and_cache():
    preflight_verify.reset_cache()
    calls = {"n": 0}

    async def rt_test(runtime, provider_id, model):
        calls["n"] += 1
        return {"ok": True, "detail": "pong"}

    pentest = {"id": "v1", "agents": [{"role": "code-analysis", "runtime": "claude", "model": "haiku"},
                                      {"role": "reporter", "runtime": "claude", "model": "haiku"}]}
    checks = asyncio.run(preflight_verify.verify(pentest, runtime_test=rt_test,
                                                 bridge_test=lambda p: _ok(), mcp_probe=lambda c: _ok()))
    ids = [c["id"] for c in checks]
    assert "verify.runtime:claude:haiku" in ids
    assert all(c["level"] == "ok" for c in checks if c["id"].startswith("verify.runtime"))
    assert calls["n"] == 1  # two identical seats collapse to one distinct (runtime,provider,model)
    # cached on a second run
    asyncio.run(preflight_verify.verify(pentest, runtime_test=rt_test, bridge_test=lambda p: _ok(),
                                        mcp_probe=lambda c: _ok()))
    assert calls["n"] == 1
    verified, at = preflight_verify.verified_state()
    assert verified is True and isinstance(at, float)


async def _ok():
    return {"ok": True, "detail": "ok"}


def test_verify_marks_runtime_failure_actionable():
    preflight_verify.reset_cache()

    async def rt_test(runtime, provider_id, model):
        return {"ok": False, "detail": "not logged in"}

    pentest = {"id": "v2", "agents": [{"role": "code-analysis", "runtime": "claude"}]}
    checks = asyncio.run(preflight_verify.verify(pentest, runtime_test=rt_test, bridge_test=lambda p: _ok(),
                                                 mcp_probe=lambda c: _ok()))
    rt = next(c for c in checks if c["id"].startswith("verify.runtime"))
    assert rt["level"] == "error" and "claude login" in rt["detail"]
    assert preflight_verify.verified_recently() is False


# ======================= autonomy exemption =======================
def test_autonomy_does_not_auto_answer_setup_sessions():
    from app import autonomy
    from app.state import AGENT_META
    _mk_draft(pid="auto-pt", autonomy="autonomous", standing_instructions="do it", scope="x.com")
    AGENT_META["setup-sess"] = {"session_id": "setup-sess", "pentest_id": "auto-pt", "session_kind": "setup"}
    ev = {"kind": "ask_user", "session_id": "setup-sess", "request_id": "r1", "question": "Activate?"}
    assert asyncio.run(autonomy.handle_gate(ev)) is None


# ======================= POST /api/pentests/setup =======================
@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(preflight.PreflightEnv, "real",
                        classmethod(lambda cls: preflight.PreflightEnv(
                            which=lambda c: "/x", login=lambda rt: "ok", providers=lambda: [],
                            known_models=lambda rt: [], docker_available=lambda: False)))
    from app.main import app
    with TestClient(app) as c:
        yield c


def test_setup_endpoint_creates_draft_and_session(client, monkeypatch):
    from app import setup_api

    async def fake_launch_setup(pentest, **kw):
        return {"id": "setupsid", "name": pentest.get("name"), "kind": "setup"}

    monkeypatch.setattr(setup_api, "launch_setup", fake_launch_setup)
    monkeypatch.setattr(setup_api, "choose_setup_runtime", lambda *a: ("claude", None, None))
    r = client.post("/api/pentests/setup", json={"mode": "bugbounty", "name": "GuidedOne"})
    assert r.status_code == 200
    body = r.json()
    assert body["pentest"]["status"] == "draft" and body["session"]["kind"] == "setup"
    assert body["session"]["id"] == "setupsid"


def test_setup_endpoint_409_without_pentest_when_no_runtime(client, monkeypatch):
    from app import setup_api
    monkeypatch.setattr(setup_api, "choose_setup_runtime", lambda *a: None)
    before = len(PENTESTS)
    r = client.post("/api/pentests/setup", json={"mode": "pentest"})
    assert r.status_code == 409 and "pentest" not in r.json()
    assert len(PENTESTS) == before  # no draft created


def test_verify_says_when_a_row_is_cached_and_when_no_target_was_checked():
    # The setup agent reports verify rows verbatim: a cached pass must say it is cached, and a pentest with no
    # managed target gets an explicit "not checked" row (it once called an unconfigured target "healthy").
    preflight_verify.reset_cache()

    async def rt_test(runtime, provider_id, model):
        return {"ok": True, "detail": "pong"}

    pentest = {"id": "v2", "agents": [{"role": "reporter", "runtime": "claude", "model": "haiku"}]}
    run = lambda: asyncio.run(preflight_verify.verify(pentest, runtime_test=rt_test, bridge_test=lambda p: _ok(),
                                                      mcp_probe=lambda c: _ok()))
    first = {c["id"]: c for c in run()}
    assert "cached" not in first["verify.runtime:claude:haiku"]["detail"]
    second = {c["id"]: c for c in run()}
    assert "cached result" in second["verify.runtime:claude:haiku"]["detail"]
    tgt = second["verify.target"]
    assert tgt["level"] == "info" and "none was checked" in tgt["detail"]
    assert preflight_verify.verified_state()[0] is True  # an info row does not block "verified"
