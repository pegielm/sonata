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


# Operator credential stores under the home directory (cloud / registry / git / package / browser profiles).
_HOME_SECRETS = (".ssh", ".claude", ".codex", ".copilot", ".sonata/secret.key", ".aws", ".config/gh", ".config/sonata",
                 ".docker/config.json", ".kube", ".azure", ".config/gcloud", ".netrc", "_netrc", ".git-credentials",
                 ".npmrc", ".pypirc", ".gnupg", ".password-store", ".vault-token", ".mozilla",
                 ".config/google-chrome", ".config/chromium", ".config/BraveSoftware", ".config/microsoft-edge",
                 "AppData/Local/Google/Chrome/User Data", "AppData/Local/Microsoft/Edge/User Data",
                 "AppData/Roaming/Mozilla/Firefox", "AppData/Local/BraveSoftware", "AppData/Roaming/Microsoft/Credentials",
                 "AppData/Roaming/Microsoft/Protect", "Library/Keychains", "Library/Cookies",
                 "Library/Application Support/Google/Chrome", "Library/Application Support/Firefox")


def _token_file() -> Path | None:
    """The Claude token file named by SONATA_CLAUDE_TOKEN_FILE (if set)."""
    try:
        from . import envguard

        raw = (envguard.getenv("SONATA_CLAUDE_TOKEN_FILE") or "").strip()
    except Exception:  # noqa: BLE001
        raw = os.environ.get("SONATA_CLAUDE_TOKEN_FILE", "").strip()
    return Path(raw).expanduser() if raw else None


def secret_read_roots() -> list[Path]:
    """Never readable by an agent's file tools (or its shell, see shell_verdicts)."""
    h = _home()
    out = [*_data_paths(), *[h / rel for rel in _HOME_SECRETS]]
    tf = _token_file()
    if tf is not None:
        out.append(tf)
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


def protected_verdict(raw: str, *, write: bool, cwd: str | None) -> tuple[str, str] | None:
    """("deny", reason) when the path is a protected root (read: secret roots; write: + protected write roots)."""
    p = _resolve(raw, cwd)
    what = "write to" if write else "read"
    if any(_under(p, r) for r in secret_read_roots()) and not _carved_out(p):
        return "deny", f"agents may not {what} {p} (sonata data / credential store)"
    if write and any(_under(p, r) for r in protected_write_roots()) and not _carved_out(p):
        return "deny", f"agents may not write to {p} (sonata source, credential, start-up or profile location)"
    return None


def path_verdict(raw: str, *, write: bool, cwd: str | None,
                 pentest: dict | None = None) -> tuple[str, str] | None:
    p = _resolve(raw, cwd)
    what = "write to" if write else "read"
    pv = protected_verdict(raw, write=write, cwd=cwd)
    if pv:
        return pv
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


# ---- shell commands: the same path logic for the obvious file operands of a shell command -------------------
# (command_policy.file_operands). Reads of a few harmless system files / tool data and the temp dirs stay quiet.
SHELL_RULE_ID = "fs-outside-workspace"
_SHELL_READ_OK = ("/usr/", "/opt/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/lib32/", "/snap/", "/nix/store/",
                  "/etc/ssl/certs/", "/etc/pki/tls/certs/", "/proc/cpuinfo", "/proc/meminfo", "/proc/version",
                  "/proc/loadavg", "/proc/uptime", "/proc/net/", "/sys/class/net/")
_SHELL_READ_FILES = frozenset({"/etc/hosts", "/etc/resolv.conf", "/etc/os-release", "/usr/lib/os-release",
                               "/etc/lsb-release", "/etc/issue", "/etc/debian_version", "/etc/redhat-release",
                               "/etc/alpine-release", "/etc/protocols", "/etc/services", "/etc/nsswitch.conf",
                               "/etc/timezone", "/etc/localtime", "/etc/mime.types", "/etc/shells", "/etc/hostname"})
_SHELL_ANY_OK = ("/tmp/", "/var/tmp/", "/dev/shm/", "/dev/fd/", "/dev/tcp/", "/dev/udp/")  # /dev/tcp: a socket
_SHELL_DEV_OK = frozenset({"/dev/null", "/dev/zero", "/dev/urandom", "/dev/random", "/dev/stdin", "/dev/stdout",
                           "/dev/stderr", "/dev/tty", "/tmp", "/var/tmp", "/dev/shm"})


def _posix_literal(raw: str) -> str:
    """The operand as a POSIX path string (Git Bash `/c/…` and WSL `/mnt/c/…` on a Windows host → `C:/…`)."""
    t = raw.strip().strip("'\"").replace("\\", "/")
    if os.name == "nt":
        import re

        m = re.match(r"^(?:/mnt)?/([a-zA-Z])(/.*|$)", t)
        if m and not t.startswith(("/usr", "/bin", "/etc", "/tmp", "/opt", "/dev", "/lib", "/var", "/proc", "/sys",
                                    "/snap", "/nix", "/home", "/root", "/srv", "/run", "/mnt/wsl")):
            return f"{m.group(1).upper()}:{m.group(2) or '/'}"
    return t


def shell_verdicts(command: str, *, cwd: str | None, pentest: dict | None = None) -> list[tuple[str, str]]:
    """[("deny" | "ask", reason)] for the file operands of a shell command (host runs only — a sonata sandbox
    container has its own filesystem). deny: a protected root (sonata data / secret key / credential stores, and
    for writes the protected write roots) — exactly what the native file tools refuse. ask: any other path
    outside the workspace (cwd, the pentest's data dir, its white-box working_dir for reads, the temp dirs),
    except harmless system reads (/usr, /opt, /etc/hosts, …)."""
    from . import command_policy as cp

    try:
        ops = cp.file_operands(command)
    except Exception:  # noqa: BLE001
        return []
    out: list[tuple[str, str]] = []
    seen: set[tuple[str, bool]] = set()
    for raw, write in ops:
        if (raw, write) in seen:
            continue
        seen.add((raw, write))
        lit = _posix_literal(raw)
        if "*" in lit or "?" in lit:
            lit = lit.split("*", 1)[0].split("?", 1)[0] or "/"
        # protected roots FIRST: a token file or data dir can live under /tmp or /opt too
        v = protected_verdict(lit, write=write, cwd=cwd)
        if v is None:
            if lit in _SHELL_DEV_OK or lit.startswith(_SHELL_ANY_OK):
                continue
            if not write and (lit in _SHELL_READ_FILES or lit.startswith(_SHELL_READ_OK)):
                continue
            v = path_verdict(lit, write=write, cwd=cwd, pentest=pentest)
        if v is None:
            continue
        what = "write to" if write else "read"
        if v[0] == "deny":
            out.append(("deny", f"the shell command would {what} {raw} - {v[1]}"))
        else:
            out.append(("ask", f"a shell command would {what} a file outside the pentest workspace ({raw}) "
                               f"[rule:{SHELL_RULE_ID}]"))
    return out
