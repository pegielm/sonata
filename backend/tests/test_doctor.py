"""Unit tests for `sonata doctor` — each probe is driven with fakes (no real environment dependence)."""

from __future__ import annotations

from app import doctor
from app.doctor import FAIL, OK, WARN


def test_python_version_gate():
    assert doctor.check_python((3, 11, 0)).status == OK
    assert doctor.check_python((3, 13, 1)).status == OK
    bad = doctor.check_python((3, 10, 9))
    assert bad.status == FAIL and "3.11" in bad.hint


def test_node_missing_is_warn_present_is_ok():
    assert doctor.check_node(which=lambda _n: None).status == WARN
    c = doctor.check_node(which=lambda n: "/usr/bin/node" if n == "node" else None,
                          run=lambda _cmd: "v18.20.0")
    assert c.status == OK and "v18.20.0" in c.detail


def test_backend_deps(monkeypatch):
    # all importable
    assert doctor.check_backend_deps(import_fn=lambda _m: object()).status == OK

    def miss_core(mod):
        if mod == "fastapi":
            raise ImportError(mod)
        return object()
    c = doctor.check_backend_deps(import_fn=miss_core)
    assert c.status == FAIL and "fastapi" in c.detail

    def miss_opt(mod):
        if mod == "claude_agent_sdk":
            raise ImportError(mod)
        return object()
    assert doctor.check_backend_deps(import_fn=miss_opt).status == WARN


def test_frontend(tmp_path):
    assert doctor.check_frontend(None).status == WARN
    # built
    dist = tmp_path / "frontend" / "dist"
    dist.mkdir(parents=True)
    (dist / "index.html").write_text("x", encoding="utf-8")
    assert doctor.check_frontend(tmp_path).status == OK
    # deps only (new repo without dist)
    repo2 = tmp_path / "repo2"
    (repo2 / "frontend" / "node_modules").mkdir(parents=True)
    assert doctor.check_frontend(repo2).status == WARN


def test_data_writable(tmp_path):
    ok = doctor.check_data_writable(tmp_path / "data" / "app.db", tmp_path / "root")
    assert ok.status == OK
    # a file standing in for the db's parent dir makes mkdir impossible -> FAIL
    afile = tmp_path / "afile"
    afile.write_text("x", encoding="utf-8")
    bad = doctor.check_data_writable(afile / "app.db", tmp_path / "root2")
    assert bad.status == FAIL


def test_port_check():
    assert doctor.check_port("127.0.0.1", 8000, probe=lambda _h, _p: True).status == OK
    assert doctor.check_port("127.0.0.1", 8000, probe=lambda _h, _p: False).status == WARN


def test_port_check_real_roundtrip():
    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        # held by us → not free
        assert doctor.check_port("127.0.0.1", port).status == WARN
    # released → free
    assert doctor.check_port("127.0.0.1", port).status == OK


def test_runtimes():
    only_claude = doctor.check_runtimes(which=lambda n: "/x/claude" if n == "claude" else None)
    by_name = {c.name: c for c in only_claude}
    assert by_name["runtime:claude"].status == OK
    assert by_name["runtime:copilot"].status == WARN
    assert "runtime:any" not in by_name  # at least one found, so no global warning

    none_found = doctor.check_runtimes(which=lambda _n: None)
    names = {c.name: c for c in none_found}
    assert names["runtime:any"].status == WARN
    assert all(c.status == WARN for c in none_found)


def test_docker():
    assert doctor.check_docker(which=lambda _n: None).status == WARN
    assert doctor.check_docker(which=lambda n: "/usr/bin/docker").status == OK


def test_providers():
    assert doctor.check_providers([]).status == WARN
    c = doctor.check_providers([{"api_key": "x"}, {}])
    assert c.status == OK and "2 connection" in c.detail and "1 with" in c.detail


def test_formatting_and_worst_status():
    checks = [doctor.Check("a", OK, "fine"), doctor.Check("b", WARN, "meh", "do x")]
    assert doctor.worst_status(checks) == WARN
    assert doctor.worst_status([doctor.Check("a", OK)]) == OK
    assert doctor.worst_status([doctor.Check("a", FAIL)]) == FAIL
    text = doctor.format_text(checks)
    assert "do x" in text and "summary:" in text
    import json
    parsed = json.loads(doctor.format_json(checks))
    assert parsed["status"] == WARN and len(parsed["checks"]) == 2


def test_run_checks_offline_smoke():
    # Real probes, but offline: never raises, always returns a list with a python check.
    checks = doctor.run_checks(host="127.0.0.1", port=0, online=False)
    assert any(c.name == "python" for c in checks)
    assert all(c.status in (OK, WARN, FAIL) for c in checks)
