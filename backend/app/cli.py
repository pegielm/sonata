"""Console entry point for sonata — registered as the `sonata` command by pyproject.toml.

    sonata                 # run the backend (http://127.0.0.1:8000)  — the DEFAULT command
    sonata serve           # explicit alias for running the backend (same as `sonata` / `sonata run`)
    sonata --frontend      # also start the Vite frontend dev server (http://localhost:5173)
    sonata --frontend --open   # ...and open the UI in your browser (a one-time sign-in link)
    sonata test            # run the backend unit-test suite (pytest) and exit
    sonata audit --outputs <dir>   # mechanical contradiction report over a pentest's outputs/
    sonata doctor          # diagnose the environment (fast, offline; --online tests providers)
    sonata engage --name N # run a HEADLESS engagement (no UI, CI-friendly) — see app/headless.py
    sonata bench --suite F # run a benchmark suite through the headless runner — see app/benchmark.py

`run` already means "run the backend" (the default command), so the headless command is `engage` (not
`run`); `serve` is an explicit alias for the server. `sonata test …` forwards everything after `test` to
pytest; the other subcommands parse their own flags in their modules.

Runs uvicorn WITHOUT --reload on purpose: the long-lived agent/WebSocket loops block uvicorn's graceful
hot-reload, so restart manually after backend changes.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import webbrowser
from pathlib import Path

def find_repo() -> Path | None:
    """The source checkout this package was installed from — or None when it isn't one.

    `parents[2]` is only the repo root for an EDITABLE/source install (`<repo>/backend/app/cli.py`).
    Installed normally, this file lives in site-packages and `parents[2]` is a random directory, so the
    old unconditional constant silently produced wrong paths for `--frontend` and `test`. Probe for a
    marker that only the real checkout has, and let callers fail with a clear message instead."""
    here = Path(__file__).resolve()
    for cand in list(here.parents)[1:4]:  # backend/, <repo>/, and one above (editable-install layouts)
        if (cand / "frontend" / "package.json").is_file() and (cand / "backend" / "app").is_dir():
            return cand
    return None


def _need_repo(what: str) -> Path:
    """Repo root or a clean exit — used by the commands that genuinely need the source tree."""
    repo = find_repo()
    if repo is None:
        sys.exit(
            f"`sonata {what}` needs a source checkout, but sonata is running as an installed package "
            f"(no frontend/ + backend/ next to it).\n"
            f"Clone the repo and use an editable install:  git clone <repo> && cd <repo>/backend && "
            f"pip install -e \".[dev]\"\n"
            f"(The plain `sonata` command works fine from this install - it serves the API, and the UI too "
            f"if frontend/dist was built.)"
        )
    return repo


def _run_tests(extra: list[str]) -> int:
    """`sonata test` → run pytest from backend/ (where pyproject holds the pytest config). Any extra args
    after `test` pass straight through, e.g. `sonata test -k flag_gate -v`. Needs the dev extras:
    `pip install -e ".[dev]"` (install.sh/install.bat already do) AND a source checkout (tests aren't
    shipped in the wheel)."""
    backend = _need_repo("test") / "backend"
    try:
        import pytest  # noqa: F401 — presence check only
    except ImportError:
        print("pytest is not installed - run  pip install -e \".[dev]\"  in backend/.", file=sys.stderr)
        return 1
    return subprocess.call([sys.executable, "-m", "pytest", *extra], cwd=str(backend))


def _run_audit(outputs: str | None, *, strict: bool = False) -> int:
    """`sonata audit --outputs <dir>` → mechanical contradiction report over a pentest's knowledge store.
    Exits non-zero on errors (or on warnings too with --strict) so it can gate a pipeline handoff."""
    from . import audit as audit_mod

    if not outputs:
        print("usage: sonata audit --outputs <path to a pentest outputs/ dir>", file=sys.stderr)
        return 2
    base = Path(outputs).expanduser().resolve()
    if not base.is_dir():
        print(f"not a directory: {base}", file=sys.stderr)
        return 2
    rows = audit_mod.audit(str(base))
    print(audit_mod.format_report(rows))
    worst = audit_mod.worst_level(rows)
    if worst == audit_mod.ERROR:
        return 1
    if strict and worst == audit_mod.WARN:
        return 1
    return 0


def _safe_stdio() -> None:
    """Never let a console code page kill the process. On Windows a piped/legacy console defaults to a
    locale encoding (cp1250, cp1252, …) that can't encode the arrows/ellipses we print, so the very first
    status line raised UnicodeEncodeError and the backend never started. Degrade to `?` instead."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")  # type: ignore[union-attr]
        except Exception:
            pass


# Subcommands that OWN their argument parsing (handled in their own modules). The backend server is the
# default (no subcommand, or `run` / `serve`), so `run` is NOT the headless command — `engage` is.
_SERVER_ALIASES = {"run", "serve"}


def _run_audit_cmd(rest: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="sonata audit",
                                 description="Mechanical contradiction report over a pentest's outputs/.")
    ap.add_argument("--outputs", help="path to a pentest's outputs/ directory")
    ap.add_argument("--strict", action="store_true", help="exit non-zero on warnings too (default: only errors)")
    args = ap.parse_args(rest)
    return _run_audit(args.outputs, strict=args.strict)


def _run_server(rest: list[str]) -> None:
    ap = argparse.ArgumentParser(prog="sonata", description="Run the sonata pentest orchestration backend.")
    ap.add_argument("--host", default="127.0.0.1", help="backend bind host (default 127.0.0.1)")
    ap.add_argument("--port", type=int, default=8000, help="backend port (default 8000)")
    ap.add_argument("--frontend", action="store_true", help="also start the Vite frontend dev server")
    ap.add_argument("--open", dest="open_ui", action="store_true", help="open the UI in your browser")
    args = ap.parse_args(rest)

    try:
        import uvicorn
    except ImportError:
        sys.exit("uvicorn is not installed - run `pip install -e .` in backend/ (or install requirements.txt).")

    # API auth (app.auth): decide this process's token BEFORE anything else is spawned — configure() also
    # removes SONATA_TOKEN from os.environ, so neither the Vite child nor any agent ever inherits it.
    from . import auth, envguard

    envguard.quarantine()  # move every credential-looking variable out of os.environ (agents inherit it)
    auth.configure(args.host, args.port)  # port: so the printed sign-in URL is the real one

    frontend_proc: subprocess.Popen | None = None
    if args.frontend:
        fe_dir = _need_repo("--frontend") / "frontend"
        if not (fe_dir / "node_modules").is_dir():
            print("[sonata] frontend deps missing - running `npm install` first...", flush=True)
            subprocess.run("npm install", cwd=fe_dir, shell=True, check=False)
        print("[sonata] starting frontend (Vite) -> http://localhost:5173", flush=True)
        # Tell Vite where the API lives, so `--port` doesn't leave the dev proxy pointing at :8000.
        from .openai_adapter import scrub_env  # lazy: heavy import only when --frontend is used

        fe_env = {**scrub_env(), "SONATA_BACKEND_PORT": str(args.port)}
        frontend_proc = subprocess.Popen("npm run dev", cwd=fe_dir, shell=True, env=fe_env)

    if args.open_ui:
        # A ONE-TIME sign-in link (sets the session cookie, then redirects to the UI). Through Vite in dev:
        # the dev server proxies /auth to the backend, so the cookie lands on the dev origin.
        browse_host = "127.0.0.1" if args.host in ("0.0.0.0", "::", "") else args.host
        if ":" in browse_host and not browse_host.startswith("["):
            browse_host = f"[{browse_host}]"
        base = "http://localhost:5173" if args.frontend else f"http://{browse_host}:{args.port}"
        _open_when_ready(auth.bootstrap_url(base), "localhost" if args.frontend else browse_host.strip("[]"),
                         5173 if args.frontend else args.port)

    # The Codex/Cursor adapters call back into this process over HTTP (agent-tool bridge) and default to
    # :8000 — on a non-default `--port` every bridged tool call would otherwise hit the wrong port.
    os.environ.setdefault("PENTEST_BRIDGE_PORT", str(args.port))
    print(f"[sonata] starting backend -> http://{args.host}:{args.port}", flush=True)
    try:
        # Import string form keeps startup identical to the documented `uvicorn app.main:app` launch.
        uvicorn.run("app.main:app", host=args.host, port=args.port)
    finally:
        if frontend_proc is not None:
            frontend_proc.terminate()


def _open_when_ready(url: str, host: str, port: int, timeout: float = 30.0) -> None:
    """Open `url` in the browser once host:port accepts connections (the server starts after this call)."""
    import socket
    import threading
    import time

    def _wait_and_open() -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                with socket.create_connection((host, port), timeout=1):
                    break
            except OSError:
                time.sleep(0.3)
        webbrowser.open(url)

    threading.Thread(target=_wait_and_open, name="sonata-open", daemon=True).start()


def main() -> None:
    _safe_stdio()
    argv = sys.argv[1:]
    # The subcommand is the first bare (non-flag) token; everything else belongs to the server default.
    sub = argv[0] if argv and not argv[0].startswith("-") else None
    rest = argv[1:] if sub else argv

    if sub == "test":
        raise SystemExit(_run_tests(rest))  # forwards -k/-v/paths straight to pytest
    if sub == "audit":
        raise SystemExit(_run_audit_cmd(rest))
    if sub == "doctor":
        from . import doctor
        raise SystemExit(doctor.main(rest))
    if sub == "engage":
        from . import headless
        raise SystemExit(headless.main(rest))
    if sub == "preflight":
        from . import headless
        raise SystemExit(headless.preflight_main(rest))
    if sub == "bench":
        from . import benchmark
        raise SystemExit(benchmark.main(rest))
    if sub is not None and sub not in _SERVER_ALIASES:
        sys.exit(f"unknown command: {sub!r}. Try: sonata [serve|test|audit|doctor|engage|preflight|bench] --help")
    _run_server(rest)


if __name__ == "__main__":
    main()
