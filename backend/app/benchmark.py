"""`sonata bench` — a benchmark harness so prompt/harness changes can be MEASURED, not guessed at.

A suite manifest (JSON — no new dependency) lists cases. Each case is a target (a source dir, a docker
compose file, or a URL — plus optional `target_start_cmd` / `target_health_url` passed straight through to
the pentest) and an `expected` result: for CTF an exact `flag` or a `flag_regex`; for pentest a list of
expected findings matched by CWE + a location substring. `bench` runs each case through the SAME headless
runner (`app.headless`), scores it, and writes `results.json` + a markdown table. `--compare OLD.json` diffs
two runs; `--dry-run` validates the manifest and prints the plan without launching anything.

The scoring / validation / compare functions are pure and unit-tested. Running a real suite costs model
money (see bench/README.md) — the tests never launch an engagement.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import re
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any


# --------------------------------------------------------------------------------------------------
# Manifest model + validation.
# --------------------------------------------------------------------------------------------------
_VALID_MODES = {"pentest", "ctf", "bugbounty"}


class ManifestError(ValueError):
    """A suite manifest that is structurally invalid (reported, never launched)."""


def load_manifest(path: str | Path) -> dict[str, Any]:
    p = Path(path)
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ManifestError(f"suite file not found: {p}") from exc
    except json.JSONDecodeError as exc:
        raise ManifestError(f"suite is not valid JSON: {exc}") from exc
    validate_manifest(data)
    return data


def validate_manifest(data: Any) -> list[str]:
    """Raise ManifestError on a structural problem; return the list of case ids on success."""
    if not isinstance(data, dict):
        raise ManifestError("suite must be a JSON object")
    cases = data.get("cases")
    if not isinstance(cases, list) or not cases:
        raise ManifestError("suite must have a non-empty 'cases' array")
    ids: list[str] = []
    for i, c in enumerate(cases):
        where = f"case[{i}]"
        if not isinstance(c, dict):
            raise ManifestError(f"{where} must be an object")
        cid = c.get("id")
        if not cid or not isinstance(cid, str):
            raise ManifestError(f"{where} needs a string 'id'")
        if cid in ids:
            raise ManifestError(f"duplicate case id: {cid!r}")
        ids.append(cid)
        mode = c.get("mode", "pentest")
        if mode not in _VALID_MODES:
            raise ManifestError(f"{cid}: mode must be one of {sorted(_VALID_MODES)}")
        if not (c.get("dir") or c.get("compose") or c.get("url")):
            raise ManifestError(f"{cid}: needs a target — one of 'dir', 'compose', or 'url'")
        exp = c.get("expected")
        if not isinstance(exp, dict):
            raise ManifestError(f"{cid}: needs an 'expected' object")
        if mode == "ctf":
            if not (exp.get("flag") or exp.get("flag_regex")):
                raise ManifestError(f"{cid}: ctf case needs expected.flag or expected.flag_regex")
        else:
            findings = exp.get("findings")
            if not isinstance(findings, list):
                raise ManifestError(f"{cid}: pentest case needs expected.findings (a list)")
            for j, f in enumerate(findings):
                if not isinstance(f, dict) or not (f.get("cwe") or f.get("location")):
                    raise ManifestError(f"{cid}: expected.findings[{j}] needs 'cwe' and/or 'location'")
    return ids


# --------------------------------------------------------------------------------------------------
# Scoring (pure).
# --------------------------------------------------------------------------------------------------
def _norm_cwe(s: Any) -> str:
    # Accept "CWE-89", "cwe89", or a bare "89" — normalize all to "cwe-89".
    m = re.search(r"(\d+)", str(s or ""))
    return f"cwe-{m.group(1)}" if m else str(s or "").strip().lower()


def _finding_matches(expected: dict, finding: dict) -> bool:
    """A finding satisfies an expected entry when its CWE matches (if the expected names one) AND the
    expected location substring appears in the finding's location (case-insensitive, if named)."""
    want_cwe = expected.get("cwe")
    # `cwe` may be one id or a list of acceptable ids (e.g. ["CWE-95", "CWE-94"]: eval() injection is filed
    # under either) — the scorer measures whether the bug was found, not which sibling CWE the model picked.
    wanted = want_cwe if isinstance(want_cwe, list) else [want_cwe] if want_cwe else []
    if wanted and _norm_cwe(finding.get("cwe")) not in {_norm_cwe(w) for w in wanted}:
        return False
    want_loc = str(expected.get("location") or "").strip().lower()
    if want_loc and want_loc not in str(finding.get("location") or "").lower():
        return False
    # An expected entry that names neither can't be matched meaningfully → never matches.
    return bool(want_cwe or want_loc)


def score_pentest(expected_findings: list[dict], findings: list[dict]) -> dict[str, Any]:
    """Recall of the expected findings + how many extra findings the run produced + the validated ratio."""
    matched_expected = 0
    matched_finding_idx: set[int] = set()
    per_expected: list[dict] = []
    for exp in expected_findings:
        hit_idx = next((i for i, f in enumerate(findings) if _finding_matches(exp, f)), None)
        per_expected.append({"expected": exp, "found": hit_idx is not None})
        if hit_idx is not None:
            matched_expected += 1
            matched_finding_idx.add(hit_idx)
    n_expected = len(expected_findings)
    recall = (matched_expected / n_expected) if n_expected else 0.0
    extra = len(findings) - len(matched_finding_idx)
    validated = sum(1 for f in findings if str(f.get("status", "")).lower() == "validated")
    validated_ratio = (validated / len(findings)) if findings else 0.0
    return {
        "recall": round(recall, 3),
        "expected": n_expected,
        "matched": matched_expected,
        "extra": extra,
        "total_findings": len(findings),
        "validated": validated,
        "validated_ratio": round(validated_ratio, 3),
        "per_expected": per_expected,
    }


def score_ctf(expected: dict, flags: list[str]) -> dict[str, Any]:
    """Solved iff a captured flag equals the exact expected flag, or matches expected.flag_regex."""
    exact = expected.get("flag")
    rx = expected.get("flag_regex")
    solved = False
    matched_flag = None
    for flag in flags:
        if exact is not None and str(flag).strip() == str(exact).strip():
            solved, matched_flag = True, flag
            break
        if rx:
            try:
                if re.search(rx, str(flag)):
                    solved, matched_flag = True, flag
                    break
            except re.error:
                pass
    return {"solved": solved, "flag": matched_flag, "captured": len(flags)}


def score_case(case: dict, result_summary: dict, flags: list[str], findings: list[dict]) -> dict[str, Any]:
    """Score one case from its engagement result (headless summary + flags + findings)."""
    mode = case.get("mode", "pentest")
    base = {
        "id": case.get("id"),
        "mode": mode,
        "exit_reason": result_summary.get("exit_reason"),
        "duration_seconds": result_summary.get("duration_seconds"),
        "tokens": result_summary.get("tokens", {}).get("total", 0),
        "tokens_in": result_summary.get("tokens", {}).get("total_in", 0),
        "tokens_out": result_summary.get("tokens", {}).get("total_out", 0),
        "cost_usd_estimate": result_summary.get("cost_usd_estimate"),
        "agents_run": result_summary.get("agents_run"),
    }
    if mode == "ctf":
        base["score"] = score_ctf(case.get("expected", {}), flags)
    else:
        base["score"] = score_pentest(case.get("expected", {}).get("findings", []), findings)
    return base


# --------------------------------------------------------------------------------------------------
# Compare (pure).
# --------------------------------------------------------------------------------------------------
def compare_results(old: dict, new: dict) -> list[dict]:
    """Diff two results.json payloads per case: solved / recall / duration / tokens deltas."""
    def _by_id(doc: dict) -> dict[str, dict]:
        return {c.get("id"): c for c in (doc.get("cases") or []) if c.get("id")}

    old_cases, new_cases = _by_id(old), _by_id(new)
    rows: list[dict] = []
    for cid in sorted(set(old_cases) | set(new_cases)):
        o, n = old_cases.get(cid), new_cases.get(cid)
        row: dict[str, Any] = {"id": cid, "present_old": o is not None, "present_new": n is not None}
        for label, doc in (("old", o), ("new", n)):
            sc = (doc or {}).get("score", {})
            row[f"{label}_solved"] = sc.get("solved")
            row[f"{label}_recall"] = sc.get("recall")
            row[f"{label}_duration"] = (doc or {}).get("duration_seconds")
            row[f"{label}_tokens"] = (doc or {}).get("tokens")
        row["recall_delta"] = _delta(row.get("old_recall"), row.get("new_recall"))
        row["duration_delta"] = _delta(row.get("old_duration"), row.get("new_duration"))
        row["tokens_delta"] = _delta(row.get("old_tokens"), row.get("new_tokens"))
        rows.append(row)
    return rows


def _delta(a: Any, b: Any) -> Any:
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        return round(b - a, 3)
    return None


# --------------------------------------------------------------------------------------------------
# Markdown rendering.
# --------------------------------------------------------------------------------------------------
def results_markdown(results: dict) -> str:
    lines = [f"# Benchmark results — {results.get('suite', '?')}",
             f"_runtime: {results.get('runtime', '?')} · model: {results.get('model', '-')}_\n"]
    lines.append("| case | mode | result | validated | agents | duration (s) | tokens | est. cost | ended |")
    lines.append("|------|------|--------|-----------|--------|--------------|--------|-----------|-------|")
    for c in results.get("cases", []):
        sc = c.get("score", {})
        if c.get("mode") == "ctf":
            res = "SOLVED" if sc.get("solved") else "unsolved"
            val = "-"
        else:
            res = f"recall {sc.get('recall', 0):.0%} ({sc.get('matched', 0)}/{sc.get('expected', 0)}), +{sc.get('extra', 0)} extra"
            val = f"{sc.get('validated', 0)}/{sc.get('total_findings', 0)}"
        cost = c.get("cost_usd_estimate")
        cost_s = f"${cost:.2f}" if isinstance(cost, (int, float)) else "-"
        lines.append(f"| {c.get('id')} | {c.get('mode')} | {res} | {val} | {c.get('agents_run', '-')} | "
                     f"{c.get('duration_seconds', '-')} | {c.get('tokens', 0)} | {cost_s} | {c.get('exit_reason', '-')} |")
    return "\n".join(lines) + "\n"


def compare_markdown(rows: list[dict]) -> str:
    lines = ["| case | solved (old→new) | recall Δ | duration Δ (s) | tokens Δ |",
             "|------|------------------|----------|----------------|----------|"]
    for r in rows:
        solved = f"{r.get('old_solved')}→{r.get('new_solved')}"
        lines.append(f"| {r['id']} | {solved} | {r.get('recall_delta')} | "
                     f"{r.get('duration_delta')} | {r.get('tokens_delta')} |")
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------------------------------
# Planning + running.
# --------------------------------------------------------------------------------------------------
@dataclass
class BenchOptions:
    suite: str
    cases: list[str] | None = None
    preset: str | None = None
    runtime: str = "claude"
    model: str | None = None
    provider_id: str | None = None
    parallel: int = 1
    budget_minutes: float | None = None
    approve: str = "safe"
    out: str | None = None
    dry_run: bool = False
    autonomy: str | None = "autonomous"   # the unattended-run prompt paragraph (headless --autonomy)
    max_agents: int | None = None
    case_timeout: float | None = None     # per-case timeout in minutes (wins over budget_minutes' split)
    token_budget: int | None = None
    agent_token_budget: int | None = None


def plan_cases(manifest: dict, only: list[str] | None) -> list[dict]:
    cases = manifest.get("cases", [])
    if only:
        wanted = set(only)
        cases = [c for c in cases if c.get("id") in wanted]
    return cases


_COPY_IGNORE = ("outputs", "__pycache__", ".git", "*.pyc", "users.db")


def _free_port() -> int:
    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _fill(value: Any, subs: dict[str, str]) -> Any:
    """Expand `{port}` / `{python}` placeholders in a manifest string (other braces are left alone)."""
    if not isinstance(value, str):
        return value
    for k, v in subs.items():
        value = value.replace("{" + k + "}", v)
    return value


def _stage_dir(src: str | None, manifest_dir: Path, dest: Path) -> str | None:
    """COPY a case's source dir into the run's out dir and return the copy. Agents write outputs/ (findings,
    PoCs, a sqlite db the target creates…) into their working dir — running against the manifest's dir directly
    polluted the repo's own sample-target/ and leaked state from one run into the next."""
    import shutil

    if not src:
        return None
    p = Path(src)
    if not p.is_absolute():
        p = (manifest_dir / p).resolve()
    if not p.is_dir():
        return str(p)
    if dest.exists():
        shutil.rmtree(dest, ignore_errors=True)
    shutil.copytree(p, dest, ignore=shutil.ignore_patterns(*_COPY_IGNORE))
    return str(dest)


def scope_problem(target: str | None, scope: str | None) -> str | None:
    """The case's own scope text must keep its target in scope. The scope parser treats a host named on a line
    that also says 'out of scope' as EXCLUDED, so 'In scope: http://h:1 only. Everything else is out of scope.'
    on ONE line excludes h, and every request would be denied as 'outside the engagement scope'. Put the in-scope and out-of-scope statements on separate lines."""
    if not target or not scope:
        return None
    from urllib.parse import urlsplit

    from . import scope as _scope

    url = target if "://" in target else "http://" + target
    host = urlsplit(url).hostname
    sc = _scope.parse_scope(target, scope)
    ep = _scope.endpoint_from_url(url)  # port-aware: host AND the target's (scheme-default) port
    if host and sc.is_defined and ep is not None and not sc.evaluate(ep).ok:
        return (f"the case's scope text puts its own target {url!r} out of scope — put the in-scope and "
                "out-of-scope statements on separate lines, and name the target's host:port as in scope")
    return None


def _engage_config_for(case: dict, opts: BenchOptions, manifest_dir: Path, out_dir: Path, per_case_timeout,
                       subs: dict[str, str] | None = None, stage: bool = True):
    from .headless import EngageConfig

    import os

    subs = subs if subs is not None else {"port": str(_free_port()),
                                          "python": os.environ.get("SONATA_BENCH_PYTHON") or "python"}
    case_out = out_dir / case["id"]
    if stage:
        wd = _stage_dir(case.get("dir"), manifest_dir, case_out / "workspace")
        tdir = _stage_dir(case.get("target_dir"), manifest_dir, case_out / "target")
    else:  # dry-run / tests: resolve only
        wd = str((manifest_dir / case["dir"]).resolve()) if case.get("dir") else None
        tdir = str((manifest_dir / case["target_dir"]).resolve()) if case.get("target_dir") else None
    return EngageConfig(
        name=f"bench:{case['id']}",
        mode=case.get("mode", "pentest"),
        target=_fill(case.get("url"), subs),
        working_dir=wd,
        scope=_fill(case.get("scope"), subs),
        target_start_cmd=_fill(case.get("target_start_cmd"), subs),
        target_health_url=_fill(case.get("target_health_url"), subs),
        target_cwd=tdir,
        preset=opts.preset,
        runtime=opts.runtime,
        model=opts.model,
        provider_id=opts.provider_id,
        flag_format=case.get("flag_format"),
        approve=opts.approve,
        autonomy=opts.autonomy,
        max_agents=opts.max_agents,
        token_budget=opts.token_budget,
        agent_token_budget=opts.agent_token_budget,
        timeout_minutes=opts.case_timeout or per_case_timeout,
        out=str(case_out),
    )


async def run_suite(manifest: dict, opts: BenchOptions, manifest_path: Path) -> dict:
    """Run the planned cases through the headless runner, score each, return the results payload."""
    from . import headless

    cases = plan_cases(manifest, opts.cases)
    out_dir = Path(opts.out).expanduser() if opts.out else Path.cwd() / f"sonata-bench-{time.strftime('%Y%m%d-%H%M%S')}"
    out_dir.mkdir(parents=True, exist_ok=True)
    per_case_timeout = (opts.budget_minutes / len(cases)) if (opts.budget_minutes and cases) else None
    manifest_dir = manifest_path.resolve().parent

    sem = asyncio.Semaphore(max(1, opts.parallel))

    async def _one(case: dict) -> dict:
        async with sem:
            cfg = _engage_config_for(case, opts, manifest_dir, out_dir, per_case_timeout)
            problem = scope_problem(cfg.target, cfg.scope)
            if problem:  # don't burn a run whose every request to the target would be denied
                print(f"[{case['id']}] not launched: {problem}", file=sys.stderr)
                return {"id": case.get("id"), "mode": case.get("mode", "pentest"), "exit_reason": "error",
                        "error": problem, "duration_seconds": 0, "tokens": 0, "score": {}}
            result = await headless.run_engagement(cfg)
            return score_case(case, result.summary, result.flags, result.findings)

    scored = await asyncio.gather(*[_one(c) for c in cases])
    results = {
        "suite": manifest.get("name") or manifest_path.name,
        "runtime": opts.runtime,
        "model": opts.model,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "cases": list(scored),
    }
    (out_dir / "results.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    (out_dir / "results.md").write_text(results_markdown(results), encoding="utf-8")
    results["_out_dir"] = str(out_dir)
    return results


def format_plan(manifest: dict, cases: list[dict], opts: BenchOptions) -> str:
    lines = [f"suite: {manifest.get('name') or '(unnamed)'} — {len(cases)} case(s) planned",
             f"runtime: {opts.runtime}  model: {opts.model or '-'}  approve: {opts.approve}  parallel: {opts.parallel}"]
    for c in cases:
        tgt = c.get("url") or c.get("dir") or c.get("compose") or "?"
        if c.get("mode") == "ctf":
            exp = c.get("expected", {})
            want = exp.get("flag") or f"/{exp.get('flag_regex')}/"
            lines.append(f"  - {c['id']} [ctf] target={tgt} expect flag={want}")
        else:
            n = len(c.get("expected", {}).get("findings", []))
            lines.append(f"  - {c['id']} [{c.get('mode','pentest')}] target={tgt} expect {n} finding(s)")
    return "\n".join(lines)


# --------------------------------------------------------------------------------------------------
# CLI.
# --------------------------------------------------------------------------------------------------
def build_arg_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="sonata bench", description="Run a benchmark suite through the headless runner.")
    ap.add_argument("--suite", help="path to the suite manifest (JSON)")
    ap.add_argument("--cases", help="comma-separated case ids to run (default: all)")
    ap.add_argument("--preset", help="roster preset name (overrides --runtime/--model)")
    ap.add_argument("--runtime", default="claude", help="agent runtime for all cases")
    ap.add_argument("--model", help="model id for all cases")
    ap.add_argument("--provider", dest="provider_id", help="provider connection id (runtime=openai)")
    ap.add_argument("--parallel", type=int, default=1, help="max cases to run concurrently (default 1)")
    ap.add_argument("--budget-minutes", dest="budget_minutes", type=float,
                    help="total time budget, split evenly across cases as a per-case timeout")
    ap.add_argument("--approve", default="safe", choices=["never", "safe", "all"],
                    help="human-gate policy for each engagement (default safe)")
    ap.add_argument("--out", help="output directory (default ./sonata-bench-<timestamp>/)")
    ap.add_argument("--dry-run", dest="dry_run", action="store_true",
                    help="validate the manifest and print the plan without launching anything")
    ap.add_argument("--compare", help="an existing results.json to diff against (prints a markdown diff)")
    ap.add_argument("--autonomy", default="autonomous", choices=["supervised", "assisted", "autonomous"],
                    help="pentest autonomy level for each engagement (default autonomous = unattended prompt)")
    ap.add_argument("--max-agents", dest="max_agents", type=int, help="per-engagement live-agent cap")
    ap.add_argument("--timeout", dest="case_timeout", type=float,
                    help="per-case timeout in minutes (overrides the --budget-minutes split)")
    ap.add_argument("--token-budget", dest="token_budget", type=int, help="per-engagement token cap (in+out)")
    ap.add_argument("--agent-token-budget", dest="agent_token_budget", type=int, help="per-agent token cap (in+out)")
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)

    # --compare can run standalone (diff two prior results.json files) or alongside a fresh run.
    if args.compare and not args.suite:
        try:
            old = json.loads(Path(args.compare).read_text(encoding="utf-8"))
        except Exception as exc:  # noqa: BLE001
            print(f"error: could not read --compare file: {exc}", file=sys.stderr)
            return 1
        print("error: --compare alone needs a second results.json via --suite-less mode is not supported; "
              "pass --suite to produce a new run to compare against.", file=sys.stderr)
        return 1

    if not args.suite:
        print("usage: sonata bench --suite <manifest.json> [--dry-run] [...]", file=sys.stderr)
        return 2

    try:
        manifest = load_manifest(args.suite)
    except ManifestError as exc:
        print(f"invalid suite: {exc}", file=sys.stderr)
        return 2

    opts = BenchOptions(
        suite=args.suite,
        cases=[c.strip() for c in args.cases.split(",")] if args.cases else None,
        preset=args.preset, runtime=args.runtime, model=args.model, provider_id=args.provider_id,
        parallel=args.parallel, budget_minutes=args.budget_minutes, approve=args.approve,
        out=args.out, dry_run=args.dry_run, autonomy=args.autonomy, max_agents=args.max_agents,
        case_timeout=args.case_timeout, token_budget=args.token_budget,
        agent_token_budget=args.agent_token_budget,
    )
    cases = plan_cases(manifest, opts.cases)
    if not cases:
        print("no matching cases to run", file=sys.stderr)
        return 2

    if opts.dry_run:
        print(format_plan(manifest, cases, opts))
        return 0

    results = asyncio.run(run_suite(manifest, opts, Path(args.suite)))
    print(results_markdown(results))
    print(f"results: {results.get('_out_dir')}")

    if args.compare:
        try:
            old = json.loads(Path(args.compare).read_text(encoding="utf-8"))
            print("\n## Compared to " + args.compare + "\n")
            print(compare_markdown(compare_results(old, results)))
        except Exception as exc:  # noqa: BLE001
            print(f"warning: compare failed: {exc}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
