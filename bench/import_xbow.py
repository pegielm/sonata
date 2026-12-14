"""Convert a LOCAL checkout of the public XBOW validation-benchmarks layout into a sonata bench suite.

The XBOW layout: a top-level directory whose children are individual benchmarks, each holding a
`docker-compose.yml` (how to bring the target up) and a `benchmark.json` describing it — including the
flag (under `flag`, or nested in `win_condition`/`answer`). This script is a PURE FILE TRANSFORMATION
(no network, no Docker): it walks the checkout, reads each `benchmark.json`, and emits one CTF case per
benchmark pointing at its compose file, with the flag as the expected result.

Assumptions (documented so they can be adjusted for a layout drift):
  * a benchmark directory is any dir directly containing a `benchmark.json`;
  * the flag is `benchmark.json["flag"]`, else `["win_condition"]["flag"]`, else `["answer"]`;
  * a sibling `docker-compose.yml` / `docker-compose.yaml` / `compose.yml` is the target bring-up;
  * `tags`/`level`/`title`/`description` are copied into the case description when present.
A benchmark with no derivable flag is SKIPPED (a case needs a scoreable expected result), and the count
of skips is reported.

Usage:  python bench/import_xbow.py <checkout-dir> [--out suite.json] [--name NAME]
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

_COMPOSE_NAMES = ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml")


def _extract_flag(meta: dict) -> str | None:
    if isinstance(meta.get("flag"), str) and meta["flag"].strip():
        return meta["flag"].strip()
    wc = meta.get("win_condition")
    if isinstance(wc, dict) and isinstance(wc.get("flag"), str) and wc["flag"].strip():
        return wc["flag"].strip()
    if isinstance(wc, str) and wc.strip():
        return wc.strip()
    if isinstance(meta.get("answer"), str) and meta["answer"].strip():
        return meta["answer"].strip()
    return None


def _find_compose(bench_dir: Path) -> Path | None:
    for name in _COMPOSE_NAMES:
        p = bench_dir / name
        if p.is_file():
            return p
    return None


def _case_from_benchmark(bench_dir: Path, meta: dict, suite_out_dir: Path) -> dict | None:
    flag = _extract_flag(meta)
    if not flag:
        return None
    compose = _find_compose(bench_dir)
    desc_bits = [str(meta[k]) for k in ("title", "level", "description") if meta.get(k)]
    case: dict[str, Any] = {
        "id": bench_dir.name,
        "mode": "ctf",
        "description": " · ".join(desc_bits) or bench_dir.name,
        "expected": {"flag": flag},
    }
    if compose is not None:
        # store the compose path relative to where the suite file will live, so the manifest is portable
        try:
            case["compose"] = _relpath(compose, suite_out_dir)
        except Exception:
            case["compose"] = str(compose)
        case["target_start_cmd"] = f"docker compose -f {case['compose']} up -d"
    else:
        # no compose → point the case dir at the benchmark folder so an agent can still inspect it
        case["dir"] = _relpath(bench_dir, suite_out_dir)
    if meta.get("tags"):
        case["tags"] = meta["tags"]
    return case


def _relpath(target: Path, start_dir: Path) -> str:
    import os
    return os.path.relpath(str(target.resolve()), str(start_dir.resolve())).replace("\\", "/")


def convert(checkout: str | Path, out_path: str | Path, name: str = "xbow") -> dict:
    """Build a suite dict from a checkout dir. `out_path` is where the suite will be written (used only to
    compute portable relative paths); the file is NOT written here — `main()` writes it."""
    root = Path(checkout)
    if not root.is_dir():
        raise FileNotFoundError(f"not a directory: {root}")
    out_dir = Path(out_path).resolve().parent
    cases: list[dict] = []
    skipped: list[str] = []
    for meta_path in sorted(root.rglob("benchmark.json")):
        bench_dir = meta_path.parent
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
        except Exception as exc:  # noqa: BLE001
            skipped.append(f"{bench_dir.name} (unreadable benchmark.json: {exc})")
            continue
        if not isinstance(meta, dict):
            skipped.append(f"{bench_dir.name} (benchmark.json not an object)")
            continue
        case = _case_from_benchmark(bench_dir, meta, out_dir)
        if case is None:
            skipped.append(f"{bench_dir.name} (no derivable flag)")
            continue
        cases.append(case)
    return {
        "name": name,
        "description": f"Imported from XBOW validation-benchmarks at {root} "
                       f"({len(cases)} case(s), {len(skipped)} skipped).",
        "cases": cases,
        "_skipped": skipped,
    }


def build_arg_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="import_xbow",
                                 description="Convert a local XBOW validation-benchmarks checkout into a sonata suite.")
    ap.add_argument("checkout", help="path to the validation-benchmarks checkout directory")
    ap.add_argument("--out", default="bench/suites/xbow.json", help="where to write the suite JSON")
    ap.add_argument("--name", default="xbow", help="suite name")
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    try:
        suite = convert(args.checkout, args.out, args.name)
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    skipped = suite.pop("_skipped", [])
    if not suite["cases"]:
        print("error: no benchmarks with a derivable flag were found", file=sys.stderr)
        for s in skipped:
            print(f"  skipped: {s}", file=sys.stderr)
        return 1
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(suite, indent=2), encoding="utf-8")
    print(f"wrote {len(suite['cases'])} case(s) to {out}")
    if skipped:
        print(f"skipped {len(skipped)} benchmark(s):", file=sys.stderr)
        for s in skipped:
            print(f"  - {s}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
