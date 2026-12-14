"""Confine the agent runtimes' NATIVE file tools (Claude Code Read/Write/Edit/MultiEdit/NotebookEdit/Glob/Grep,
Copilot read/write permission requests) the way the own-loop file tools already are (workspace_tools.confine).

Verdicts for a resolved path (symlinks and ``..`` resolved first, like ``confine``):

  * **deny** (never asked, never auto-approved) — a write into sonata's own source tree, its data directory
    (database, secret key), the agent CLIs' credential homes (``~/.claude``, ``~/.codex``, ``~/.copilot``),
    ``~/.ssh``, shell start-up files, PowerShell profiles or an OS autostart folder; a READ of the data
    directory, the secret key, ``~/.ssh`` or a CLI credential home.
  * **ask** (operator approval; autonomy policy may decide) — any other path outside the pentest
    workspace (writes), or outside the workspace + allowed read roots (reads: the pentest's white-box
    ``working_dir``, its outputs dir and the system temp dir).
  * allowed — everything inside the workspace.

App-owned workspaces live under the data root (state.DATA_ROOT, legacy <repo>/.pentests), which is carved
out of the protected trees.
"""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

# tool name → the input key holding its path
WRITE_TOOLS = {"Write": "file_path", "Edit": "file_path", "MultiEdit": "file_path", "NotebookEdit": "notebook_path"}
READ_TOOLS = {"Read": "file_path", "Glob": "path", "Grep": "path", "LS": "path", "NotebookRead": "notebook_path"}

_RC_FILES = (".bashrc", ".bash_profile", ".bash_login", ".profile", ".zshrc", ".zprofile", ".zshenv",
             ".zlogin", ".kshrc", ".cshrc", ".tcshrc", ".config/fish/config.fish")


def _resolve(path: str | os.PathLike, cwd: str | os.PathLike | None) -> Path:
    p = Path(os.path.expandvars(str(path))).expanduser()
    if not p.is_absolute():
        p = Path(cwd or os.getcwd()) / p
    try:
        return p.resolve()
    except (OSError, RuntimeError):
        return Path(os.path.abspath(p))


def _under(p: Path, root: Path) -> bool:
    try:
        r = root.resolve()
    except (OSError, RuntimeError):
        r = root
    return p == r or r in p.parents


def _home() -> Path:
    return Path.home()


def _source_root() -> Path:
    """The sonata checkout (or, installed, the package directory)."""
    here = Path(__file__).resolve()
    try:
        from .cli import find_repo

        repo = find_repo()
    except Exception:  # noqa: BLE001
        repo = None
    return repo if repo is not None else here.parent


def _data_paths() -> list[Path]:
    """The data directory — or, when the database sits in a broad shared directory (home, temp, a drive
    root), just the database and key files in it."""
    from . import db

    dbp = Path(db.default_db_path()).resolve()
    d = dbp.parent
    broad = {_home().resolve(), Path(tempfile.gettempdir()).resolve(), Path(d.anchor)}
    if d in broad:
        return [dbp, Path(str(dbp) + "-wal"), Path(str(dbp) + "-shm"), d / "secret.key"]
    return [d]


def _workspace_roots() -> list[Path]:
    from . import state

    return [Path(state.DATA_ROOT), Path(state.LEGACY_DATA_ROOT)]


def _startup_dirs() -> list[Path]:
    out = [_home() / ".config" / "autostart", _home() / "Library" / "LaunchAgents"]
    for var in ("APPDATA", "PROGRAMDATA"):
        base = os.environ.get(var)
        if base:
            out.append(Path(base) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup")
            out.append(Path(base) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "StartUp")
    return out


def secret_read_roots() -> list[Path]:
    """Never readable by an agent's file tools."""
    h = _home()
    out = [*_data_paths(), h / ".ssh", h / ".claude", h / ".codex", h / ".copilot", h / ".sonata" / "secret.key",
           h / ".aws", h / ".config" / "gh"]
    try:
        from . import secret_store

        out.append(secret_store._key_file())
    except Exception:  # noqa: BLE001
        pass
    return out


def protected_write_roots() -> list[Path]:
    """Never writable by an agent's file tools (the workspace roots are carved out)."""
    h = _home()
    out = [_source_root(), *secret_read_roots(), h / ".sonata",
           h / "Documents" / "WindowsPowerShell", h / "Documents" / "PowerShell", h / ".config" / "powershell",
           *_startup_dirs(), *[h / f for f in _RC_FILES], h / ".gitconfig"]
    return out


def _carved_out(p: Path) -> bool:
    return any(_under(p, r) for r in _workspace_roots())


def verdict(tool_name: str, tool_input: dict | None, *, cwd: str | None,
            pentest: dict | None = None) -> tuple[str, str] | None:
    """("deny" | "ask", reason) for a native file-tool call, or None when it may proceed."""
    if not isinstance(tool_input, dict):
        return None
    if tool_name in WRITE_TOOLS:
        raw, write = tool_input.get(WRITE_TOOLS[tool_name]), True
    elif tool_name in READ_TOOLS:
        raw, write = tool_input.get(READ_TOOLS[tool_name]), False
    else:
        return None
    raw = str(raw or "").strip() or "."
    return path_verdict(raw, write=write, cwd=cwd, pentest=pentest)


def path_verdict(raw: str, *, write: bool, cwd: str | None,
                 pentest: dict | None = None) -> tuple[str, str] | None:
    p = _resolve(raw, cwd)
    what = "write to" if write else "read"
    if any(_under(p, r) for r in secret_read_roots()) and not _carved_out(p):
        return "deny", f"agents may not {what} {p} (sonata data / credential store)"
    if write and any(_under(p, r) for r in protected_write_roots()) and not _carved_out(p):
        return "deny", f"agents may not write to {p} (sonata source, credential, start-up or profile location)"
    allowed: list[Path] = []
    if cwd:
        allowed.append(Path(cwd))
    if pentest:
        from . import state

        try:
            allowed.append(Path(state._data_dir(pentest)))
        except Exception:  # noqa: BLE001
            pass
        wd = str(pentest.get("working_dir") or "").strip()
        if wd and not write:
            allowed.append(Path(wd))
    allowed.append(Path(tempfile.gettempdir()))
    if any(_under(p, r) for r in allowed):
        return None
    return "ask", f"a file {what} outside the pentest workspace: {p}"
