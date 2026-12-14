"""`sonata doctor` — fast, offline-by-default environment diagnosis.

Answers one question before you waste a run: *is this machine actually set up to drive the orchestrator?*
Python/Node, the backend deps, whether the UI is built, a writable data dir + DB, a free port, each
runtime's CLI, Docker (informational), and the count of configured provider connections (never the keys).

Design for testability: every probe is a small pure function that takes its inputs injected (a `which`
callable, a version tuple, a providers list, …) and returns a `Check`. `run_checks()` wires the real probes
together; the unit tests wire fakes. No network unless `--online` is passed (that reuses the app's own
provider-test logic). Output: aligned OK/WARN/FAIL lines each with a one-line fix hint, or `--json`; exit
code 1 when anything FAILs.
"""

from __future__ import annotations

import argparse
import json
import shutil
import socket
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable

OK = "OK"
WARN = "WARN"
FAIL = "FAIL"

# The CLI each runtime needs on PATH. Values are the candidate executable names (first found wins). These
# mirror what the adapters launch (cursor_adapter uses `cursor-agent`/`agent`; copilot the `copilot` CLI;
# codex the `codex` CLI; claude the `claude` CLI via the SDK).
_RUNTIME_CLIS: dict[str, tuple[str, ...]] = {
    "claude": ("claude",),
    "copilot": ("copilot",),
    "codex": ("codex",),
    "cursor": ("cursor-agent", "agent"),
}

# Core backend imports that MUST be present to serve / run an engagement.
_CORE_DEPS = ("fastapi", "uvicorn", "httpx", "pydantic")
# Nice-to-have (a runtime's SDK). Missing => WARN, not FAIL: another runtime may still work.
_OPTIONAL_DEPS = ("claude_agent_sdk",)


@dataclass
class Check:
    name: str
    status: str  # OK | WARN | FAIL
    detail: str = ""
    hint: str = ""  # one-line fix suggestion, shown on non-OK

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


# --------------------------------------------------------------------------------------------------
# Individual probes — each takes its inputs injected so a test can drive it with fakes.
# --------------------------------------------------------------------------------------------------

def check_python(version_info: tuple[int, ...] | None = None) -> Check:
    vi = tuple(version_info or sys.version_info[:3])
    ver = ".".join(str(x) for x in vi[:3])
    if vi[:2] >= (3, 11):
        return Check("python", OK, f"Python {ver}")
    return Check("python", FAIL, f"Python {ver}",
                 "sonata needs Python >= 3.11 - install a newer interpreter and recreate the venv")


def check_node(which: Callable[[str], str | None] = shutil.which,
               run: Callable[[list[str]], str | None] | None = None) -> Check:
    path = which("node")
    if not path:
        return Check("node", WARN, "node not on PATH",
                     "install Node 18+ only if you want the dev frontend (`sonata --frontend`); the API runs without it")
    ver = run([path, "--version"]) if run else _try_version([path, "--version"])
    return Check("node", OK, f"node {ver or '?'} ({path})")


def check_backend_deps(import_fn: Callable[[str], Any] | None = None) -> Check:
    import importlib

    import_fn = import_fn or importlib.import_module
    missing_core: list[str] = []
    missing_opt: list[str] = []
    for mod in _CORE_DEPS:
        try:
            import_fn(mod)
        except Exception:
            missing_core.append(mod)
    for mod in _OPTIONAL_DEPS:
        try:
            import_fn(mod)
        except Exception:
            missing_opt.append(mod)
    if missing_core:
        return Check("backend-deps", FAIL, "missing: " + ", ".join(missing_core),
                     "run `pip install -e .` in backend/ (or `pip install -r backend/requirements.txt`)")
    if missing_opt:
        return Check("backend-deps", WARN, "optional missing: " + ", ".join(missing_opt),
                     "install the SDK for the runtime you plan to use (e.g. `pip install claude-agent-sdk`)")
    return Check("backend-deps", OK, "core deps importable")


def check_frontend(repo: Path | None) -> Check:
    if repo is None:
        return Check("frontend", WARN, "not a source checkout",
                     "the built UI only ships from a source checkout; the API still serves headless")
    dist = repo / "frontend" / "dist" / "index.html"
    if dist.is_file():
        return Check("frontend", OK, f"built UI present ({dist.parent})")
    node_modules = repo / "frontend" / "node_modules"
    if node_modules.is_dir():
        return Check("frontend", WARN, "deps installed but not built",
                     "run `npm run build` in frontend/ to serve the UI from the backend, or use `sonata --frontend`")
    return Check("frontend", WARN, "frontend not installed",
                 "run `npm install && npm run build` in frontend/ (optional - headless runs need no UI)")


def check_data_writable(db_path: Path, data_root: Path) -> Check:
    problems: list[str] = []
    for label, d in (("db dir", db_path.parent), ("data dir", data_root)):
        if not _dir_writable(d):
            problems.append(f"{label} not writable ({d})")
    if problems:
        return Check("data-dir", FAIL, "; ".join(problems),
                     "check filesystem permissions, or set $SONATA_DATA_DIR / $PENTEST_DB to a writable path")
    return Check("data-dir", OK, f"writable (db={db_path}, data={data_root})")


def check_port(host: str, port: int,
               probe: Callable[[str, int], bool] | None = None) -> Check:
    free = (probe or _port_free)(host, port)
    if free:
        return Check("port", OK, f"{host}:{port} is free")
    return Check("port", WARN, f"{host}:{port} is in use",
                 f"another process holds the port - stop it or run with `--port <N>`")


def check_runtimes(which: Callable[[str], str | None] = shutil.which) -> list[Check]:
    out: list[Check] = []
    any_found = False
    for runtime, candidates in _RUNTIME_CLIS.items():
        found = next((which(c) for c in candidates if which(c)), None)
        if found:
            any_found = True
            out.append(Check(f"runtime:{runtime}", OK, found))
        else:
            out.append(Check(f"runtime:{runtime}", WARN, "CLI not on PATH",
                             f"install/login the {runtime} CLI ({'/'.join(candidates)}) to use the '{runtime}' runtime"))
    if not any_found:
        out.append(Check("runtime:any", WARN, "no runtime CLI found",
                         "at least one of claude/copilot/codex/cursor must be installed, OR configure an "
                         "OpenAI-compatible connection (runtime=openai)"))
    return out


def check_shells(report: dict[str, Any] | None = None) -> list[Check]:
    """The agent run_shell shells (operator_shell.shells_report): the enabled list + default, then one line
    per enabled shell with its exe/python/path-form. A `report` can be injected for tests."""
    if report is None:
        try:
            from . import operator_shell as _osh
            report = _osh.shells_report()
        except Exception as exc:  # noqa: BLE001
            return [Check("shells", WARN, f"could not resolve shells: {type(exc).__name__}: {exc}")]
    enabled = report.get("shells") or []
    default = report.get("default") or "none"
    out: list[Check] = []
    if not enabled:
        out.append(Check("shells", FAIL, "no usable shell for agent run_shell",
                         "install Git Bash or WSL, or set Settings → agent_shells to an installed shell"))
        return out
    names = ", ".join(s.get("kind", "?") for s in enabled)
    out.append(Check("shells", OK, f"enabled: {names}; default: {default}"))
    for s in enabled:
        detail = f"{s.get('path') or '?'} · python={s.get('python') or '?'} · path-form={s.get('workspace_path_example') or '?'}"
        out.append(Check(f"shell:{s.get('kind')}", OK if s.get("available") else WARN, detail,
                         "" if s.get("available") else "configured but not installed on this host"))
    return out


# Cached, timeout-bounded login probe per CLI runtime (used by preflight.check_runtimes). Each probe runs a
# cheap auth/whoami-style subcommand with a short timeout; the result is cached so repeated preflights are
# instant. States: "ok" | "not-logged-in" | "no-cli" | "unknown" (probe inconclusive — treated as present).
_LOGIN_CACHE: dict[str, tuple[float, str]] = {}
_LOGIN_TTL = 600.0
# The whoami/status-style subcommand per runtime (first that succeeds wins). Kept conservative: a non-zero
# exit or auth-ish stderr => "not-logged-in"; a clean exit => "ok"; a launch failure => "unknown".
_LOGIN_PROBE: dict[str, list[list[str]]] = {
    "claude": [["claude", "auth", "status"]],
    "copilot": [["copilot", "--version"]],
    "codex": [["codex", "login", "status"]],
    "cursor": [["cursor-agent", "status"]],
}
_NOT_LOGGED_IN_HINTS = ("not logged in", "not authenticated", "please log in", "please login", "no credentials",
                        "logged out", "login required", "run `claude login`", "unauthorized", "not signed in")


def runtime_login(runtime: str, *, which: Callable[[str], str | None] = shutil.which,
                  run: Callable[..., Any] | None = None, now: float | None = None,
                  use_cache: bool = True) -> str:
    """Cached login state for a CLI runtime: 'ok' | 'not-logged-in' | 'no-cli' | 'unknown'. Timeout-bounded
    (5 s) and cached for 10 minutes (a failed/unknown probe is re-tried after the TTL)."""
    import time as _t

    rt = (runtime or "").strip().lower()
    cands = _RUNTIME_CLIS.get(rt)
    if not cands:
        return "unknown"
    t = now if now is not None else _t.time()
    if use_cache:
        hit = _LOGIN_CACHE.get(rt)
        if hit and (t - hit[0]) < _LOGIN_TTL:
            return hit[1]
    found = next((which(c) for c in cands if which(c)), None)
    if not found:
        state = "no-cli"
        _LOGIN_CACHE[rt] = (t, state)
        return state
    state = "unknown"
    probes = _LOGIN_PROBE.get(rt) or []
    runner = run or _run_login_probe
    for cmd in probes:
        try:
            rc, text = runner(cmd)
        except Exception:
            continue
        low = (text or "").lower()
        if any(h in low for h in _NOT_LOGGED_IN_HINTS):
            state = "not-logged-in"
            break
        if rc == 0:
            state = "ok"
            break
        state = "unknown"
    _LOGIN_CACHE[rt] = (t, state)
    return state


def _run_login_probe(cmd: list[str]) -> tuple[int, str]:
    import subprocess

    out = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
    return out.returncode, (out.stdout or "") + "\n" + (out.stderr or "")


def check_docker(which: Callable[[str], str | None] = shutil.which) -> Check:
    path = which("docker")
    if path:
        return Check("docker", OK, f"docker on PATH ({path})")
    return Check("docker", WARN, "docker not on PATH",
                 "Docker is only needed for the optional sandbox / dockerized bench targets")


SANDBOX_BUILD_HINT = ("build the sandbox images: `make worker-image` (or `docker build --target worker -t "
                      "sonata-worker docker/sandbox`; tools only: `--target tools -t sonata-sandbox`), then set "
                      "the pentest's sandbox_image or $SONATA_SANDBOX_IMAGE")


def check_sandbox(which: Callable[[str], str | None] = shutil.which,
                  run: Callable[..., Any] | None = None, image: str | None = None) -> Check:
    """Docker execution sandbox: daemon reachable + the sandbox image present (short timeouts, informational)."""
    import os
    import subprocess

    img = image or os.environ.get("SONATA_SANDBOX_IMAGE", "").strip() or "kalilinux/kali-rolling"
    docker = which("docker")
    if not docker:
        return Check("sandbox", WARN, "docker not on PATH - the opt-in sandbox (sandbox=docker) would refuse",
                     "install Docker only if you want sandboxed workers; " + SANDBOX_BUILD_HINT)
    runner = run or subprocess.run
    try:
        v = runner([docker, "version", "--format", "{{.Server.Version}}"], capture_output=True, text=True, timeout=5)
        if v.returncode != 0 or not (v.stdout or "").strip():
            return Check("sandbox", WARN, "docker daemon not reachable", "start Docker (Docker Desktop / dockerd)")
        i = runner([docker, "image", "inspect", img], capture_output=True, text=True, timeout=5)
    except Exception as exc:  # noqa: BLE001
        return Check("sandbox", WARN, f"docker probe failed: {type(exc).__name__}", "check `docker version`")
    if i.returncode != 0:
        return Check("sandbox", WARN, f"sandbox image '{img}' not present locally", SANDBOX_BUILD_HINT)
    return Check("sandbox", OK, f"docker {v.stdout.strip()}; image '{img}' present")


def check_providers(providers: list[dict]) -> Check:
    """Count configured provider connections. NEVER prints a key — only how many, and how many carry one."""
    n = len(providers)
    with_key = sum(1 for p in providers if p.get("api_key"))
    if n == 0:
        return Check("providers", WARN, "no provider connections configured",
                     "add an OpenAI-compatible connection in Settings to use runtime=openai (CLI runtimes don't need one)")
    return Check("providers", OK, f"{n} connection(s), {with_key} with a stored key")


# --------------------------------------------------------------------------------------------------
# Helpers.
# --------------------------------------------------------------------------------------------------

def _try_version(cmd: list[str]) -> str | None:
    import subprocess

    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
        return (out.stdout or out.stderr).strip() or None
    except Exception:
        return None


def _dir_writable(d: Path) -> bool:
    try:
        d.mkdir(parents=True, exist_ok=True)
        probe = d / ".sonata-doctor-write-test"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink(missing_ok=True)
        return True
    except Exception:
        return False


def _port_free(host: str, port: int) -> bool:
    fam = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(fam, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind((host, port))
            return True
        except OSError:
            return False


# --------------------------------------------------------------------------------------------------
# Online provider tests (reuses the app's own test_provider route logic).
# --------------------------------------------------------------------------------------------------

async def _online_provider_checks() -> list[Check]:
    import asyncio  # noqa: F401 — imported lazily so the offline path needs no event loop

    from .state import PROVIDERS
    from .main import test_provider

    out: list[Check] = []
    for pid, p in list(PROVIDERS.items()):
        label = p.get("name") or p.get("kind") or pid
        try:
            res = await test_provider(pid)
        except Exception as exc:  # noqa: BLE001
            out.append(Check(f"provider:{label}", FAIL, f"{type(exc).__name__}: {exc}",
                             "check the connection's base_url / key / login"))
            continue
        if res.get("ok"):
            out.append(Check(f"provider:{label}", OK, res.get("detail", "connection OK")))
        else:
            out.append(Check(f"provider:{label}", FAIL, res.get("detail", "connection failed"),
                             "fix the connection in Settings (base_url, key, or CLI login)"))
    if not out:
        out.append(Check("provider:online", WARN, "no connections to test",
                         "add a provider connection first"))
    return out


# --------------------------------------------------------------------------------------------------
# Runner + formatting.
# --------------------------------------------------------------------------------------------------

def run_checks(*, host: str = "127.0.0.1", port: int = 8000, online: bool = False,
               which: Callable[[str], str | None] = shutil.which) -> list[Check]:
    """Assemble all offline checks (and, when online, the provider tests). Real probes by default."""
    checks: list[Check] = []
    checks.append(check_python())
    checks.append(check_backend_deps())

    repo = _find_repo()
    checks.append(check_node(which=which))
    checks.append(check_frontend(repo))

    db_path, data_root = _data_paths()
    checks.append(check_data_writable(db_path, data_root))
    checks.append(check_port(host, port))
    checks.extend(check_runtimes(which=which))
    checks.extend(check_shells())
    checks.append(check_docker(which=which))
    checks.append(check_sandbox(which=which))
    checks.append(check_providers(_load_providers()))

    if online:
        import asyncio

        checks.extend(asyncio.run(_online_provider_checks()))
    return checks


def _find_repo() -> Path | None:
    try:
        from .cli import find_repo
        return find_repo()
    except Exception:
        return None


def _data_paths() -> tuple[Path, Path]:
    from .db import default_db_path
    from .state import DATA_ROOT

    return default_db_path(), Path(DATA_ROOT)


def _load_providers() -> list[dict]:
    """Load provider connections from the doc store WITHOUT importing the full app (keys are never shown)."""
    try:
        from .db import db
        return db.all("providers")
    except Exception:
        return []


def worst_status(checks: list[Check]) -> str:
    if any(c.status == FAIL for c in checks):
        return FAIL
    if any(c.status == WARN for c in checks):
        return WARN
    return OK


def format_text(checks: list[Check]) -> str:
    width = max((len(c.name) for c in checks), default=4)
    lines: list[str] = []
    for c in checks:
        line = f"[{c.status:<4}] {c.name:<{width}}  {c.detail}"
        lines.append(line.rstrip())
        if c.status != OK and c.hint:
            lines.append(f"{'':<7} {'':<{width}}  -> {c.hint}")
    worst = worst_status(checks)
    lines.append("")
    verdict = {OK: "all checks passed", WARN: "usable, with warnings", FAIL: "not ready - fix the FAILs above"}[worst]
    lines.append(f"summary: {verdict}")
    return "\n".join(lines)


def format_json(checks: list[Check]) -> str:
    return json.dumps({
        "status": worst_status(checks),
        "checks": [c.as_dict() for c in checks],
    }, indent=2)


def build_arg_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="sonata doctor",
                                 description="Diagnose the sonata environment (fast, offline by default).")
    ap.add_argument("--online", action="store_true",
                    help="also test each configured provider connection (makes network calls)")
    ap.add_argument("--json", dest="as_json", action="store_true", help="machine-readable JSON output")
    ap.add_argument("--host", default="127.0.0.1", help="host for the port-free check (default 127.0.0.1)")
    ap.add_argument("--port", type=int, default=8000, help="port for the port-free check (default 8000)")
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    checks = run_checks(host=args.host, port=args.port, online=args.online)
    print(format_json(checks) if args.as_json else format_text(checks))
    return 1 if worst_status(checks) == FAIL else 0


if __name__ == "__main__":
    raise SystemExit(main())
