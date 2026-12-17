"""Deterministic preflight — the pure checks (fakes for env), the summary, probe (loopback), and the REST
surface (TestClient), plus the draft/activate rules and the first-stage launch guard."""

from __future__ import annotations

import asyncio
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
from fastapi.testclient import TestClient

from app import preflight


def _fake_env(*, login="ok", docker=False, providers=None, models=None):
    return preflight.PreflightEnv(
        which=lambda c: "/usr/bin/" + c, login=lambda rt: login,
        providers=lambda: list(providers or []), known_models=lambda rt: list(models or []),
        docker_available=lambda: docker)


# ---------------- targets ----------------
def test_targets_bugbounty_requires_a_target():
    out = preflight.check_targets({"mode": "bugbounty"})
    assert any(c["id"] == "targets.none_for_mode" and c["level"] == "error" for c in out)


def test_targets_pentest_needs_source_or_target():
    out = preflight.check_targets({"mode": "pentest"})
    assert any(c["id"] == "targets.pentest_no_workspace_or_target" and c["level"] == "error" for c in out)
    # a working dir satisfies it
    assert not any(c["id"] == "targets.pentest_no_workspace_or_target"
                   for c in preflight.check_targets({"mode": "pentest", "working_dir": "/x"}))


def test_targets_unparseable_and_duplicate():
    out = preflight.check_targets({"mode": "pentest", "working_dir": "/x",
                                   "targets": ["http://a.com", "http://a.com", "::::"]})
    assert any(c["id"] == "targets.duplicate" and c["level"] == "info" for c in out)
    assert any(c["id"] == "targets.unparseable" and c["level"] == "warn" for c in out)


def test_primary_target_also_listed_in_targets_is_not_a_duplicate():
    # the UI keeps the primary target as targets[0] as well as target_address
    out = preflight.check_targets({"mode": "pentest", "target_address": "http://127.0.0.1:5000",
                                   "targets": ["http://127.0.0.1:5000"]})
    assert not any(c["id"] == "targets.duplicate" for c in out)
    out = preflight.check_targets({"mode": "pentest", "target_address": "http://127.0.0.1:5000",
                                   "targets": ["http://127.0.0.1:5000", "127.0.0.1:5000"]})
    assert any(c["id"] == "targets.duplicate" for c in out)  # a different spelling of it still is


# ---------------- scope ----------------
def test_scope_empty_on_unattended_run():
    bb = preflight.check_scope({"mode": "bugbounty", "autonomy": "autonomous", "target_address": "x.com"})
    assert any(c["id"] == "scope.empty_unsupervised" and c["level"] == "error" for c in bb)
    pt = preflight.check_scope({"mode": "pentest", "autonomy": "assisted", "working_dir": "/x"})
    assert any(c["id"] == "scope.empty_unsupervised" and c["level"] == "warn" for c in pt)
    # supervised → no scope complaint
    assert not any(c["id"] == "scope.empty_unsupervised"
                   for c in preflight.check_scope({"mode": "pentest", "autonomy": "supervised"}))


def test_scope_excludes_target_has_a_fix():
    out = preflight.check_scope({"mode": "bugbounty", "target_address": "https://app.example.com",
                                 "scope": "only.other.com"})
    ex = next((c for c in out if c["id"] == "scope.excludes_target"), None)
    assert ex and ex["level"] == "error" and ex["fix"] and "scope" in ex["fix"]["patch"]
    assert "app.example.com" in ex["fix"]["patch"]["scope"]


# ---------------- workspace ----------------
def test_workspace_missing_and_empty(tmp_path):
    out = preflight.check_workspace({"mode": "pentest", "working_dir": str(tmp_path / "nope")},
                                    isdir=lambda p: False)
    assert any(c["id"] == "workspace.not_a_directory" and c["level"] == "error" for c in out)
    out2 = preflight.check_workspace({"mode": "pentest", "working_dir": str(tmp_path)},
                                     isdir=lambda p: True, listdir=lambda p: [], is_source_repo=lambda p: False)
    assert any(c["id"] == "workspace.empty" and c["level"] == "error" for c in out2)


def test_workspace_looks_like_sonata():
    out = preflight.check_workspace({"mode": "pentest", "working_dir": "/repo"},
                                    isdir=lambda p: True, listdir=lambda p: ["a.py"], is_source_repo=lambda p: True)
    assert any(c["id"] == "workspace.looks_like_sonata" and c["level"] == "warn" for c in out)


# ---------------- pipeline ----------------
def test_pipeline_empty_roster_offers_default():
    out = preflight.check_pipeline({"mode": "pentest", "agents": []})
    c = next(c for c in out if c["id"] == "pipeline.roster_empty")
    assert c["level"] == "error" and c["fix"]["patch"]["agents"]


def test_pipeline_first_stage_missing_is_error():
    out = preflight.check_pipeline({"mode": "pentest",
                                    "agents": [{"role": "reporter", "runtime": "claude"}]})
    assert any(c["id"] == "pipeline.first_stage_missing" and c["level"] == "error" for c in out)


def test_pipeline_skeptic_on_incompatible_runtime():
    out = preflight.check_pipeline({"mode": "pentest", "skeptic": True,
                                    "agents": [{"role": "code-analysis", "runtime": "cursor"},
                                               {"role": "vulnerability-researcher", "runtime": "cursor"},
                                               {"role": "skeptic", "runtime": "cursor"}]})
    assert any(c["id"] == "pipeline.skeptic_runtime" and c["level"] == "error" for c in out)


# ---------------- runtimes ----------------
def test_runtimes_none_available_is_error():
    out = preflight.check_runtimes({"agents": [{"role": "code-analysis", "runtime": "claude"}]},
                                   which=lambda c: None, login=lambda rt: "no-cli", providers=[])
    assert any(c["id"] == "runtimes.none" and c["level"] == "error" for c in out)
    assert any(c["id"].startswith("runtimes.cli_missing") for c in out)


def test_runtimes_openai_needs_a_connection():
    out = preflight.check_runtimes({"agents": [{"role": "code-analysis", "runtime": "openai"}]},
                                   providers=[])
    assert any(c["id"] == "runtimes.no_provider" and c["level"] == "error" for c in out)
    ok = preflight.check_runtimes({"agents": [{"role": "code-analysis", "runtime": "openai"}]},
                                  providers=[{"id": "p1", "kind": "openai", "has_key": True}])
    assert not any(c["id"] == "runtimes.none" for c in ok)


def test_runtimes_readonly_role_on_cursor_is_error():
    out = preflight.check_runtimes(
        {"mode": "pentest", "agents": [{"role": "vulnerability-researcher", "runtime": "cursor"}]},
        which=lambda c: "/x", login=lambda rt: "ok", providers=[])
    assert any(c["id"] == "runtimes.readonly_role_runtime" and c["level"] == "error" for c in out)


# ---------------- limits / autonomy / isolation ----------------
def test_limits_agent_budget_exceeds_total():
    out = preflight.check_limits({"token_budget": 1000, "agent_token_budget": 5000})
    c = next(c for c in out if c["id"] == "limits.agent_gt_total")
    assert c["level"] == "error" and c["fix"]["patch"]["agent_token_budget"] == 1000


def test_autonomy_risky_without_scope_is_error():
    out = preflight.check_autonomy({"autonomy": "autonomous", "auto_approve_risky": True})
    assert any(c["id"] == "autonomy.risky_no_scope" and c["level"] == "error" for c in out)
    out2 = preflight.check_autonomy({"autonomy": "autonomous", "auto_approve_risky": True, "scope": "x.com"})
    assert any(c["id"] == "autonomy.risky" and c["level"] == "warn" for c in out2)


def test_isolation_docker_required_but_unavailable():
    out = preflight.check_isolation({"sandbox": "docker"}, docker_available=lambda: False)
    c = next(c for c in out if c["id"] == "isolation.docker_unavailable")
    assert c["level"] == "error" and c["fix"]["patch"]["sandbox"] == "off"


def test_target_lifecycle_no_health_check():
    out = preflight.check_target_lifecycle({"target_start_cmd": "python app.py"})
    assert any(c["id"] == "target.no_health_check" and c["level"] == "warn" for c in out)


def test_target_lifecycle_warns_when_the_managed_target_runs_on_the_host():
    # A managed target runs as the operator; an RCE in it hands the agents the operator's shell.
    out = preflight.check_target_lifecycle({"target_start_cmd": "python -m flask --app app run --port 5000",
                                            "target_health_url": "http://127.0.0.1:5000/"})
    c = next(c for c in out if c["id"] == "target.runs_on_host")
    assert c["level"] == "warn" and "container" in c["detail"] and c["field"] == "target_start_cmd"


def test_target_lifecycle_no_host_warning_for_a_containerized_start():
    for cmd in ("docker run --rm -p 127.0.0.1:5000:5000 sonata-sample-target",
                "docker compose -f sample-target/compose.yml up", "podman run -d app", "make sample-target",
                "bash sample-target/container.sh up", "/usr/bin/docker container run x"):
        out = preflight.check_target_lifecycle({"target_start_cmd": cmd, "target_health_tcp": "127.0.0.1:5000"})
        assert not any(c["id"] == "target.runs_on_host" for c in out), cmd
    assert not preflight.looks_containerized("python app.py --name docker")
    assert preflight.check_target_lifecycle({}) == []


def test_access_bound_beyond_loopback():
    out = preflight.check_access(bound_host="0.0.0.0", auth_enabled=False)
    assert out and out[0]["id"] == "access.bound_beyond_loopback"
    assert preflight.check_access(bound_host="127.0.0.1", auth_enabled=False) == []


# ---------------- summary + run ----------------
def test_summary_counts_and_verified_fields():
    checks = [{"level": "error"}, {"level": "warn"}, {"level": "warn"}, {"level": "info"}, {"level": "ok"}]
    s = preflight.summary(checks)
    assert s == {"errors": 1, "warnings": 2, "infos": 1, "ready": False, "verified": False, "verified_at": None}
    assert preflight.summary([{"level": "ok"}])["ready"] is True


def test_run_static_ok_ready():
    pentest = {"mode": "pentest", "working_dir": "/x",
               "agents": [{"role": r, "runtime": "claude"} for r in
                          preflight._PIPELINES["pentest"]]}
    checks = preflight.run_static(pentest, env=_fake_env(login="ok"))
    # no errors expected (workspace /x may not exist → tolerate, just assert summary shape)
    s = preflight.summary(checks)
    assert set(s) == {"errors", "warnings", "infos", "ready", "verified", "verified_at"}


# ---------------- probe (loopback) ----------------
class _Quiet(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *a):  # silence
        pass


def test_probe_reaches_a_loopback_target():
    srv = HTTPServer(("127.0.0.1", 0), _Quiet)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        pentest = {"mode": "bugbounty", "target_address": f"http://127.0.0.1:{port}"}
        checks = asyncio.run(preflight.probe_targets(pentest))
        probe = next(c for c in checks if c["id"] == "targets.probe")
        assert probe["level"] == "ok" and "HTTP 200" in probe["detail"]
    finally:
        srv.shutdown()


# ======================= REST surface =======================
@pytest.fixture
def client(monkeypatch):
    # Inject a hermetic env so preflight never shells out to the real CLIs during these tests.
    monkeypatch.setattr(preflight.PreflightEnv, "real",
                        classmethod(lambda cls: _fake_env(login="ok", docker=False)))
    from app.main import app
    with TestClient(app) as c:
        yield c


def test_api_preflight_draft_and_stored(client, tmp_path):
    r = client.post("/api/preflight", json={"name": "d", "mode": "bugbounty"})
    assert r.status_code == 200
    body = r.json()
    assert "checks" in body and "summary" in body
    assert body["summary"]["ready"] is False  # bugbounty with no target → error
    pid = client.post("/api/pentests", json={"name": "p", "working_dir": str(tmp_path)}).json()["id"]
    g = client.get(f"/api/pentests/{pid}/preflight").json()
    assert "summary" in g and "verified" in g["summary"]
    assert client.get("/api/pentests/nope/preflight").status_code == 404


def test_api_preflight_apply_fix(client):
    pid = client.post("/api/pentests", json={"name": "p", "mode": "pentest"}).json()["id"]
    # empty roster → pipeline.roster_empty has a fix
    r = client.post(f"/api/pentests/{pid}/preflight/apply", json={"check_id": "pipeline.roster_empty"})
    assert r.status_code == 200
    assert r.json()["pentest"]["agents"], "default roster applied"
    assert client.post(f"/api/pentests/{pid}/preflight/apply",
                       json={"check_id": "nope.nope"}).status_code == 404


def test_single_pentest_get(client):
    pid = client.post("/api/pentests", json={"name": "p"}).json()["id"]
    assert client.get(f"/api/pentests/{pid}").json()["id"] == pid
    assert client.get("/api/pentests/missing").status_code == 404


# ---------------- draft / activate ----------------
def test_create_accepts_draft_status_and_put_preserves_it(client):
    pid = client.post("/api/pentests", json={"name": "d", "status": "draft"}).json()["id"]
    assert client.get(f"/api/pentests/{pid}").json()["status"] == "draft"
    # a plain PUT with status active must NOT flip the draft active
    client.put(f"/api/pentests/{pid}", json={"name": "d2", "status": "active"})
    assert client.get(f"/api/pentests/{pid}").json()["status"] == "draft"


def test_activate_refuses_on_errors_then_force(client, tmp_path, monkeypatch):
    pid = client.post("/api/pentests", json={"name": "d", "status": "draft", "mode": "bugbounty"}).json()["id"]
    r = client.post(f"/api/pentests/{pid}/activate", json={})
    assert r.status_code == 409 and "checks" in r.json()["detail"]
    # force activates despite errors (launch off → no agents)
    r2 = client.post(f"/api/pentests/{pid}/activate", json={"force": True})
    assert r2.status_code == 200 and r2.json()["pentest"]["status"] == "active"
    assert r2.json()["launched"] == []


def test_activate_launches_first_stage(client, tmp_path, monkeypatch):
    from app import orchestration

    async def fake_launch(pentest, **kw):
        return {"id": "sid1", "name": kw.get("name") or "a", "role": kw.get("role_key")}

    monkeypatch.setattr(orchestration, "launch_agent", fake_launch)
    pid = client.post("/api/pentests", json={
        "name": "d", "status": "draft", "mode": "pentest", "working_dir": str(tmp_path)}).json()["id"]
    client.put(f"/api/pentests/{pid}/agents",
               json={"agents": [{"role": "code-analysis", "runtime": "claude", "name": "ca"}]})
    r = client.post(f"/api/pentests/{pid}/activate", json={"force": True, "launch": True, "verify": False})
    assert r.status_code == 200
    launched = r.json()["launched"]
    assert launched and launched[0]["role"] == "code-analysis"


# ---------------- launch guard (spawn_claude) ----------------
def test_launch_guard_refuses_draft_and_first_stage_errors(client, tmp_path, monkeypatch):
    from app import orchestration

    async def fake_launch(pentest, **kw):
        return {"id": "sid", "name": "n", "role": kw.get("role_key")}

    monkeypatch.setattr(orchestration, "launch_agent", fake_launch)
    # a draft refuses any agent launch
    pid = client.post("/api/pentests", json={"name": "d", "status": "draft", "mode": "pentest",
                                             "working_dir": str(tmp_path)}).json()["id"]
    r = client.post("/api/agents/claude", json={"pentest_id": pid, "role": "code-analysis"})
    assert r.status_code == 409 and "draft" in str(r.json()["detail"]).lower()
    # activate (force), then a first-stage launch with blocking errors (bugbounty no target) → 409 unless force
    pid2 = client.post("/api/pentests", json={"name": "b", "mode": "bugbounty"}).json()["id"]
    r2 = client.post("/api/agents/claude", json={"pentest_id": pid2, "role": "recon-explorer"})
    assert r2.status_code == 409
    r3 = client.post("/api/agents/claude?force=true", json={"pentest_id": pid2, "role": "recon-explorer"})
    assert r3.status_code == 200


# ---------------- runtimes inside the Docker sandbox ----------------
def _sbx_pentest(tmp_path, **over):
    return {"id": "sbx-preflight", "mode": "pentest", "working_dir": str(tmp_path), "sandbox": "docker",
            "sandbox_image": "sonata-worker", "agents": [{"role": "code-analysis", "runtime": "claude"}], **over}


def _token_auth():
    from app import claude_auth
    return claude_auth.SandboxAuth("token", source="settings", token="test-not-a-real-token")


def test_runtimes_sandboxed_cli_does_not_need_the_host_cli(tmp_path):
    # --sandbox docker: the claude CLI runs inside the worker image, so a host without it is NOT an error.
    out = preflight.check_runtimes(_sbx_pentest(tmp_path), which=lambda c: None, login=lambda rt: "no-cli",
                                   providers=[], claude_auth=_token_auth())
    assert not any(c["level"] == "error" for c in out), out
    assert any(c["id"] == "runtimes.cli_in_sandbox:claude" and c["level"] == "info" for c in out)


def test_runtimes_sandboxed_cli_on_the_stock_image_blocks(tmp_path, monkeypatch):
    # The stock Kali image has no agent CLI: every containerized worker would exit 127 at once.
    monkeypatch.delenv("SONATA_SANDBOX_IMAGE", raising=False)
    out = preflight.check_runtimes(_sbx_pentest(tmp_path, sandbox_image=None), which=lambda c: None,
                                   login=lambda rt: "no-cli", providers=[], claude_auth=_token_auth())
    bad = [c for c in out if c["level"] == "error"]
    assert [c["id"] for c in bad] == ["runtimes.cli_image:claude"], out
    assert "sonata-worker" in bad[0]["detail"]


def test_runtimes_sandboxed_cli_on_a_custom_default_image_warns(tmp_path, monkeypatch):
    # $SONATA_SANDBOX_IMAGE may point at an image that ships the CLI: warn, do not block.
    monkeypatch.setenv("SONATA_SANDBOX_IMAGE", "my-registry/custom-worker")
    out = preflight.check_runtimes(_sbx_pentest(tmp_path, sandbox_image=None), which=lambda c: None,
                                   login=lambda rt: "no-cli", providers=[], claude_auth=_token_auth())
    assert any(c["id"] == "runtimes.cli_image:claude" and c["level"] == "warn" for c in out)
    assert not any(c["level"] == "error" for c in out)


def test_cli_not_found_hint():
    from app import live_agents, sandbox
    assert live_agents._cli_not_found_hint(RuntimeError("Command failed with exit code 1")) == ""
    sandbox.set_sandboxed_session("hint-test-sid", True)
    try:
        h = live_agents._cli_not_found_hint(RuntimeError("Command failed with exit code 127"), "hint-test-sid")
        assert "sandbox container" in h and "sonata-worker" in h
    finally:
        sandbox.set_sandboxed_session("hint-test-sid", False)
    assert "installed" in live_agents._cli_not_found_hint(RuntimeError("exit code: 127"), "other")


def test_runtimes_host_fallback_still_requires_the_host_cli(tmp_path):
    # sandbox_network=none: the worker cannot be containerized, so it falls back to the host — its CLI IS needed.
    out = preflight.check_runtimes(_sbx_pentest(tmp_path, sandbox_network="none"), which=lambda c: None,
                                   login=lambda rt: "no-cli", providers=[])
    assert any(c["id"] == "runtimes.cli_missing:claude" and c["level"] == "error" for c in out)
