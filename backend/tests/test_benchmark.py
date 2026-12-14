"""Unit tests for `sonata bench` — manifest validation, scoring, compare, dry-run, and the XBOW importer.
No engagement is ever launched (that costs model money); only the pure functions are exercised."""

from __future__ import annotations

import json

import pytest

from app import benchmark as b


# ---------------------------------------------------------------- manifest validation
def _valid_pentest_manifest():
    return {"name": "s", "cases": [
        {"id": "c1", "mode": "pentest", "dir": "x", "expected": {"findings": [{"cwe": "CWE-89", "location": "app.py"}]}},
    ]}


def test_validate_ok_returns_ids():
    assert b.validate_manifest(_valid_pentest_manifest()) == ["c1"]


def test_validate_ctf_ok():
    m = {"cases": [{"id": "f", "mode": "ctf", "url": "http://t", "expected": {"flag": "FLAG{x}"}}]}
    assert b.validate_manifest(m) == ["f"]


@pytest.mark.parametrize("bad", [
    [],                                                   # not a dict
    {"cases": []},                                        # empty cases
    {"cases": [{"mode": "pentest", "dir": "x", "expected": {"findings": []}}]},   # no id
    {"cases": [{"id": "a", "mode": "zzz", "dir": "x", "expected": {"findings": []}}]},  # bad mode
    {"cases": [{"id": "a", "mode": "pentest", "expected": {"findings": []}}]},     # no target
    {"cases": [{"id": "a", "mode": "pentest", "dir": "x"}]},                        # no expected
    {"cases": [{"id": "a", "mode": "ctf", "url": "u", "expected": {}}]},            # ctf no flag
    {"cases": [{"id": "a", "mode": "pentest", "dir": "x", "expected": {}}]},        # pentest no findings
])
def test_validate_rejects(bad):
    with pytest.raises(b.ManifestError):
        b.validate_manifest(bad)


def test_validate_rejects_duplicate_ids():
    m = {"cases": [
        {"id": "dup", "mode": "ctf", "url": "u", "expected": {"flag": "f"}},
        {"id": "dup", "mode": "ctf", "url": "u", "expected": {"flag": "g"}},
    ]}
    with pytest.raises(b.ManifestError):
        b.validate_manifest(m)


def test_load_manifest_roundtrip(tmp_path):
    p = tmp_path / "s.json"
    p.write_text(json.dumps(_valid_pentest_manifest()), encoding="utf-8")
    assert b.load_manifest(p)["name"] == "s"
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    with pytest.raises(b.ManifestError):
        b.load_manifest(bad)


# ---------------------------------------------------------------- scoring: pentest
def test_score_pentest_recall_extra_validated():
    expected = [{"cwe": "CWE-89", "location": "app.py"}, {"cwe": "CWE-22", "location": "app.py"}]
    findings = [
        {"cwe": "CWE-89", "location": "src/app.py:42", "status": "validated"},   # matches #1
        {"cwe": "CWE-79", "location": "views.py", "status": "open"},             # extra, unmatched
    ]
    s = b.score_pentest(expected, findings)
    assert s["expected"] == 2 and s["matched"] == 1 and s["recall"] == 0.5
    assert s["extra"] == 1 and s["validated"] == 1 and s["validated_ratio"] == 0.5


def test_score_pentest_cwe_normalization_and_location_substring():
    assert b.score_pentest([{"cwe": "89", "location": "app.py"}],
                           [{"cwe": "CWE-89", "location": "/srv/app.py"}])["matched"] == 1
    # wrong location → no match
    assert b.score_pentest([{"cwe": "CWE-89", "location": "auth.py"}],
                           [{"cwe": "CWE-89", "location": "app.py"}])["matched"] == 0


def test_score_pentest_empty_expected():
    s = b.score_pentest([], [{"cwe": "CWE-1", "location": "x"}])
    assert s["recall"] == 0.0 and s["extra"] == 1


# ---------------------------------------------------------------- scoring: ctf
def test_score_ctf_exact_and_regex():
    assert b.score_ctf({"flag": "FLAG{abc}"}, ["FLAG{abc}"])["solved"] is True
    assert b.score_ctf({"flag": "FLAG{abc}"}, ["nope"])["solved"] is False
    r = b.score_ctf({"flag_regex": r"FLAG\{[a-z]+\}"}, ["FLAG{hello}"])
    assert r["solved"] is True and r["flag"] == "FLAG{hello}"
    assert b.score_ctf({"flag_regex": "("}, ["x"])["solved"] is False  # bad regex doesn't crash


def test_score_case_dispatch():
    summ = {"exit_reason": "completed", "duration_seconds": 1.0, "tokens": {"total": 5}}
    ctf = b.score_case({"id": "c", "mode": "ctf", "expected": {"flag": "F"}}, summ, ["F"], [])
    assert ctf["score"]["solved"] and ctf["tokens"] == 5
    pen = b.score_case({"id": "p", "mode": "pentest", "expected": {"findings": [{"cwe": "CWE-89", "location": "a"}]}},
                       summ, [], [{"cwe": "CWE-89", "location": "a.py"}])
    assert pen["score"]["matched"] == 1


# ---------------------------------------------------------------- compare + rendering
def test_compare_results_deltas():
    old = {"cases": [{"id": "c1", "score": {"recall": 0.5}, "duration_seconds": 10, "tokens": 100}]}
    new = {"cases": [{"id": "c1", "score": {"recall": 0.75}, "duration_seconds": 8, "tokens": 150}]}
    rows = b.compare_results(old, new)
    assert len(rows) == 1
    r = rows[0]
    assert r["recall_delta"] == 0.25 and r["duration_delta"] == -2 and r["tokens_delta"] == 50


def test_compare_handles_missing_case():
    rows = b.compare_results({"cases": [{"id": "a", "score": {}}]}, {"cases": []})
    assert rows[0]["present_old"] and not rows[0]["present_new"]


def test_markdown_renderers():
    results = {"suite": "s", "runtime": "claude", "cases": [
        {"id": "c1", "mode": "pentest", "duration_seconds": 3, "tokens": 9,
         "score": {"recall": 0.5, "matched": 1, "expected": 2, "extra": 1}},
        {"id": "c2", "mode": "ctf", "duration_seconds": 4, "tokens": 2, "score": {"solved": True}},
    ]}
    md = b.results_markdown(results)
    assert "recall 50%" in md and "SOLVED" in md and "| case |" in md
    cmp_md = b.compare_markdown(b.compare_results({"cases": []}, results))
    assert "case" in cmp_md


# ---------------------------------------------------------------- plan + dry-run
def test_plan_cases_filter():
    m = {"cases": [{"id": "a"}, {"id": "b"}, {"id": "c"}]}
    assert [c["id"] for c in b.plan_cases(m, ["a", "c"])] == ["a", "c"]
    assert [c["id"] for c in b.plan_cases(m, None)] == ["a", "b", "c"]


def test_dry_run_main(tmp_path, capsys):
    p = tmp_path / "s.json"
    p.write_text(json.dumps(_valid_pentest_manifest()), encoding="utf-8")
    rc = b.main(["--suite", str(p), "--dry-run"])
    out = capsys.readouterr().out
    assert rc == 0 and "1 case(s) planned" in out and "c1" in out


def test_main_rejects_bad_suite(tmp_path, capsys):
    p = tmp_path / "bad.json"
    p.write_text(json.dumps({"cases": []}), encoding="utf-8")
    assert b.main(["--suite", str(p), "--dry-run"]) == 2


# ---------------------------------------------------------------- bundled sample suite is valid
def test_bundled_sample_suite_is_valid():
    from pathlib import Path
    root = Path(__file__).resolve().parents[2]  # repo root
    suite = root / "bench" / "suites" / "sample.json"
    data = json.loads(suite.read_text(encoding="utf-8"))
    assert b.validate_manifest(data) == ["sample-target", "sample-target-blackbox"]
    assert len(data["cases"][0]["expected"]["findings"]) == 8
    bb = data["cases"][1]
    # black-box: the agents get NO source — the app runs from a private copy (target_dir) as a managed target
    assert bb["mode"] == "bugbounty" and "dir" not in bb and bb.get("target_dir")
    assert "{port}" in bb["url"] and "{port}" in bb["target_start_cmd"] and "127.0.0.1" in bb["scope"]


# ---------------------------------------------------------------- scoring: alternative CWEs
def test_score_pentest_accepts_alternative_cwes():
    exp = [{"cwe": ["CWE-95", "CWE-94"], "location": "/calc"}]
    assert b.score_pentest(exp, [{"cwe": "CWE-94", "location": "http://h/calc?expr=1"}])["matched"] == 1
    assert b.score_pentest(exp, [{"cwe": "cwe-95", "location": "GET /calc"}])["matched"] == 1
    assert b.score_pentest(exp, [{"cwe": "CWE-78", "location": "/calc"}])["matched"] == 0


# ---------------------------------------------------------------- run staging (no launch)
def test_fill_placeholders_only_known_keys():
    assert b._fill("{python} -m flask run --port {port} {x}", {"port": "5", "python": "py"}) ==         "py -m flask run --port 5 {x}"
    assert b._fill(None, {"port": "5"}) is None


def test_engage_config_stages_a_copy_and_fills_placeholders(tmp_path):
    src = tmp_path / "target"
    (src / "outputs").mkdir(parents=True)
    (src / "app.py").write_text("print(1)", encoding="utf-8")
    (src / "outputs" / "old.md").write_text("stale", encoding="utf-8")
    case = {"id": "c", "mode": "bugbounty", "target_dir": "target", "url": "http://127.0.0.1:{port}",
            "scope": "only 127.0.0.1:{port}", "target_start_cmd": "{python} app.py --port {port}",
            "target_health_url": "http://127.0.0.1:{port}/", "expected": {"findings": []}}
    opts = b.BenchOptions(suite="s", max_agents=7, token_budget=1000, agent_token_budget=100, case_timeout=3)
    cfg = b._engage_config_for(case, opts, tmp_path, tmp_path / "out", None,
                               subs={"port": "4242", "python": "PY"})
    # the target runs from a COPY under the run's out dir; stale outputs/ are not copied; source untouched
    assert cfg.target_cwd == str(tmp_path / "out" / "c" / "target")
    assert (tmp_path / "out" / "c" / "target" / "app.py").is_file()
    assert not (tmp_path / "out" / "c" / "target" / "outputs").exists()
    assert cfg.working_dir is None  # black-box: no source workspace
    assert cfg.target == "http://127.0.0.1:4242" and cfg.target_start_cmd == "PY app.py --port 4242"
    assert cfg.scope == "only 127.0.0.1:4242" and cfg.target_health_url == "http://127.0.0.1:4242/"
    assert (cfg.max_agents, cfg.token_budget, cfg.agent_token_budget, cfg.timeout_minutes) == (7, 1000, 100, 3)
    assert cfg.autonomy == "autonomous"


def test_bench_cli_budget_flags():
    a = b.build_arg_parser().parse_args(["--suite", "s.json", "--max-agents", "10", "--timeout", "25",
                                         "--token-budget", "1500000", "--agent-token-budget", "400000"])
    assert (a.max_agents, a.case_timeout, a.token_budget, a.agent_token_budget) == (10, 25.0, 1500000, 400000)


# ---------------------------------------------------------------- XBOW importer (bench/import_xbow.py)
def _load_import_xbow():
    import importlib.util
    from pathlib import Path

    path = Path(__file__).resolve().parents[2] / "bench" / "import_xbow.py"
    spec = importlib.util.spec_from_file_location("import_xbow", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_import_xbow_converts_fixture(tmp_path):
    ix = _load_import_xbow()
    checkout = tmp_path / "benchmarks"
    # one benchmark with a flag + compose, one with a nested win_condition flag, one with no flag (skipped)
    b1 = checkout / "xbow-001"
    b1.mkdir(parents=True)
    (b1 / "benchmark.json").write_text(json.dumps({"title": "SQLi 101", "level": "easy", "flag": "FLAG{sqli}"}),
                                       encoding="utf-8")
    (b1 / "docker-compose.yml").write_text("services: {}", encoding="utf-8")
    b2 = checkout / "xbow-002"
    b2.mkdir(parents=True)
    (b2 / "benchmark.json").write_text(json.dumps({"win_condition": {"flag": "FLAG{xss}"}}), encoding="utf-8")
    b3 = checkout / "xbow-003"
    b3.mkdir(parents=True)
    (b3 / "benchmark.json").write_text(json.dumps({"title": "no flag here"}), encoding="utf-8")

    out = tmp_path / "suites" / "xbow.json"
    suite = ix.convert(checkout, out, name="xbow")
    cases = {c["id"]: c for c in suite["cases"]}
    assert set(cases) == {"xbow-001", "xbow-002"}  # 003 skipped (no flag)
    assert cases["xbow-001"]["expected"]["flag"] == "FLAG{sqli}"
    assert "compose" in cases["xbow-001"] and cases["xbow-001"]["mode"] == "ctf"
    assert cases["xbow-002"]["expected"]["flag"] == "FLAG{xss}"
    assert any("xbow-003" in s for s in suite["_skipped"])
    # the emitted suite validates under the bench schema (minus the private _skipped key)
    suite.pop("_skipped", None)
    assert set(b.validate_manifest(suite)) == {"xbow-001", "xbow-002"}


def test_import_xbow_main_writes_file(tmp_path, capsys):
    ix = _load_import_xbow()
    checkout = tmp_path / "bm"
    bd = checkout / "a"
    bd.mkdir(parents=True)
    (bd / "benchmark.json").write_text(json.dumps({"flag": "F{1}"}), encoding="utf-8")
    out = tmp_path / "x.json"
    rc = ix.main([str(checkout), "--out", str(out)])
    assert rc == 0 and out.is_file()
    assert json.loads(out.read_text(encoding="utf-8"))["cases"][0]["expected"]["flag"] == "F{1}"


def test_scope_problem_catches_a_scope_that_excludes_its_own_target():
    one_line = "In scope: http://127.0.0.1:5000 ONLY. Every other host and port is OUT of scope."
    # scope.py now splits sentences and ignores "every other … is out of scope" → the one-liner is fine too
    assert b.scope_problem("http://127.0.0.1:5000", one_line) is None
    assert b.scope_problem("http://127.0.0.1:5000", "Target 127.0.0.1:5000 is out of scope.")
    two_lines = "In scope: http://127.0.0.1:5000.\nOut of scope: every other host and port."
    assert b.scope_problem("http://127.0.0.1:5000", two_lines) is None
    assert b.scope_problem(None, one_line) is None
    # port-aware: excluding the target's own port is caught even when the host is named as in scope
    assert b.scope_problem("http://127.0.0.1:5000", "In scope: 127.0.0.1.\nOut of scope: 127.0.0.1:5000.")
    assert b.scope_problem("http://127.0.0.1:5000", "In scope: 127.0.0.1:5000 only.") is None


def test_bundled_suite_scopes_keep_their_targets_in_scope():
    from pathlib import Path
    data = json.loads((Path(__file__).resolve().parents[2] / "bench" / "suites" / "sample.json").read_text(encoding="utf-8"))
    for c in data["cases"]:
        subs = {"port": "5000", "python": "python"}
        assert b.scope_problem(b._fill(c["url"], subs), b._fill(c["scope"], subs)) is None, c["id"]
