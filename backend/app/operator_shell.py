"""Operator command-runner — the interactive half of the live terminal.

The operator types a shell command in a window's terminal pane; we run it IN THAT AGENT'S WORKSPACE, STREAM its
stdout/stderr into the same event bus (so it shows in the window's terminal feed + persists in the transcript,
tagged tool name 'operator'), and expose a STOP that kills the process TREE mid-run. Localhost-only, on the operator's own machine — the SAME trust boundary
as the agents that already run arbitrary shell here, so no extra gate.

NOT a PTY: this streams a normal child process, so `ls`, `python x.py`, `nmap`, `cat` work; live curses apps
(`top`, `htop`, `vim`) that need a real terminal do not (they'd never draw/exit) — that's a separate feature.
"""

from __future__ import annotations

import asyncio
import logging
import os
import re
import shutil
import subprocess
import uuid
from typing import Any, Awaitable, Callable

log = logging.getLogger("operator_shell")
Publish = Callable[[dict], Awaitable[None]]

# One operator process per window (session id) at a time — the pane's input is disabled while it runs.
_PROCS: dict[str, asyncio.subprocess.Process] = {}
# Operator commands running in the pentest's opt-in Docker sandbox: session id → (DockerExecutor, exec id).
_SANDBOXED: dict[str, tuple[Any, str]] = {}


# ---- shared shell resolver ---------------------------------------------------------------
# ONE place that decides which shell runs an agent's or the operator's `run_shell` command, AND how a
# Windows path looks inside it. WSL is a FIRST-CLASS, SUPPORTED choice (Linux tooling lives there). Path
# damage (`/mnt/c` spelled by hand, mangled `C:Usersname…` / `""` dirs) comes from the prompt naming one
# shell while the agent actually runs another, so we FIX THE MISMATCH, not the shell: we report the real kind
# to the prompt and we convert cwd/paths into the form each kind expects, rather than forcing one shell.
#
# Kinds a caller / the settings API / `sonata doctor` can report:
SHELL_KINDS = ("git-bash", "bash", "wsl", "cmd", "none")
# How the operator picks a shell (SETTINGS["agent_shell"], default "auto"); SONATA_SHELL (an explicit
# executable path) overrides even this.
SHELL_CHOICES = ("auto", "wsl", "git-bash", "bash", "cmd")

_PYEXE_CACHE: dict[str, str] = {}  # kind → "python3" | "python" (probed once per kind)


def _exe_name(path: str | None) -> str:
    """Lower-cased file name of a path with EITHER separator. os.path.basename only splits on the host's
    separator, so on Linux it would return a whole `C:\\WINDOWS\\system32\\wsl.exe` unchanged."""
    return re.split(r"[\\/]", path or "")[-1].lower()


def _git_bash() -> str | None:
    """Locate a REAL Git-for-Windows bash (POSIX shell that uses Windows paths + Windows `python`)."""
    for base in (os.environ.get("ProgramFiles"), os.environ.get("ProgramFiles(x86)"),
                 os.path.join(os.environ.get("LOCALAPPDATA", ""), "Programs")):
        if not base:
            continue
        for sub in ("Git\\bin\\bash.exe", "Git\\usr\\bin\\bash.exe"):
            p = os.path.join(base, sub)
            if os.path.isfile(p):
                return p
    git = shutil.which("git")  # …\Git\cmd\git.exe → …\Git\bin\bash.exe
    if git:
        cand = os.path.join(os.path.dirname(os.path.dirname(git)), "bin", "bash.exe")
        if os.path.isfile(cand):
            return cand
    return None


def _wsl_bash() -> str | None:
    """The WSL bash launcher if WSL is present. `wsl.exe` is preferred (so we can `wsl --cd`); the legacy
    System32\\bash.exe launcher is accepted as a fallback."""
    wsl = shutil.which("wsl")
    if wsl:
        return wsl
    sys32 = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "bash.exe")
    return sys32 if os.path.isfile(sys32) else None


def is_wsl_launcher(path: str | None) -> bool:
    """True for a WSL launcher: the System32 bash.exe shim, the WindowsApps `wsl`/`bash` alias, or wsl.exe."""
    low = (path or "").lower().replace("/", "\\")
    if not low:
        return False
    base = _exe_name(low)
    if base in ("wsl.exe", "wslhost.exe"):
        return True
    if "\\system32\\bash.exe" in low:
        return True
    if "\\windowsapps\\" in low and base in ("bash.exe", "wsl.exe"):
        return True
    return False


def _classify(exe: str) -> str:
    """The SHELL_KINDS label for a resolved executable path. A WSL launcher → 'wsl'."""
    low = (exe or "").lower().replace("/", "\\")
    base = _exe_name(low)
    if is_wsl_launcher(exe):
        return "wsl"
    if base in ("cmd.exe", "cmd"):
        return "cmd"
    if base in ("pwsh.exe", "pwsh", "powershell.exe", "powershell"):
        return "cmd"  # PowerShell is not a POSIX shell; grouped with the non-bash family for path handling
    if os.name == "nt" and ("\\git\\" in low or base in ("bash.exe", "bash", "sh.exe", "sh")):
        return "git-bash"
    return "bash"


def _settings_choice() -> str:
    """The operator's `agent_shell` choice from SETTINGS (default 'auto'). Lazy import avoids import-order
    coupling (state imports this module's package peers, not this module)."""
    try:
        from .state import SETTINGS
        v = str(SETTINGS.get("agent_shell", "auto") or "auto").strip().lower()
        return v if v in SHELL_CHOICES else "auto"
    except Exception:
        return "auto"


def _resolve_kind(kind: str) -> tuple[str | None, str]:
    """Resolve a concrete kind (wsl|git-bash|bash|cmd) to (path, kind), or (None, 'none') if unavailable."""
    if kind == "wsl":
        w = _wsl_bash()
        return (w, "wsl") if w else (None, "none")
    if kind == "git-bash":
        gb = _git_bash()
        return (gb, "git-bash") if gb else (None, "none")
    if kind == "cmd":
        return (shutil.which("cmd") or os.environ.get("ComSpec") or "cmd", "cmd")
    # bash
    b = shutil.which("bash")
    if b and not is_wsl_launcher(b):
        return (b, "bash")
    if os.name != "nt" and os.path.exists("/bin/sh"):
        return ("/bin/sh", "bash")
    return (None, "none")


def resolve_shell() -> tuple[str | None, str]:
    """The ONE resolver every run_shell site uses. Returns (executable path or None, kind ∈ SHELL_KINDS).

    Precedence: `SONATA_SHELL` (explicit path, classified) > `SETTINGS['agent_shell']` (wsl|git-bash|bash|cmd)
    > 'auto'. 'auto' on Windows → Git Bash → a non-WSL `bash` on PATH → WSL → cmd; POSIX → bash → /bin/sh.
    This is only the DEFAULT shell: with `agent_shells` = ['auto'] every other installed shell (WSL included)
    is enabled too and agents pick per command; the operator can make WSL the default in Settings."""
    override = (os.environ.get("SONATA_SHELL") or "").strip()
    if override:
        return override, _classify(override)
    choice = _settings_choice()
    if choice != "auto":
        path, kind = _resolve_kind(choice)
        if path is not None:
            return path, kind
        # requested kind unavailable → fall through to auto rather than failing hard
    if os.name == "nt":
        # Git Bash FIRST: it is the Windows-path-capable POSIX shell (Windows `python`, `C:` paths), so the
        # target launcher and agent shell both work. WSL is NOT rejected — it is used when it is the only
        # POSIX shell on the host, and the operator can pin it via `agent_shells`. (A bare PATH `bash` that is
        # the WSL System32 launcher must not shadow Git Bash — that was the `/mnt/c` + exit-127 breakage.)
        gb = _git_bash()
        if gb:
            return gb, "git-bash"
        cand = shutil.which("bash")
        if cand and not is_wsl_launcher(cand):
            return cand, _classify(cand)
        w = _wsl_bash()
        if w:
            return w, "wsl"
        if cand:  # only a WSL launcher is available — honour it rather than dropping to cmd
            return cand, "wsl"
        return (shutil.which("cmd") or os.environ.get("ComSpec") or "cmd"), "cmd"
    bash = shutil.which("bash")
    if bash:
        return bash, "bash"
    if os.path.exists("/bin/sh"):
        return "/bin/sh", "bash"
    return None, "none"


def shell_exe() -> str | None:
    """The resolved shell executable (or None if none is usable). See `resolve_shell`."""
    return resolve_shell()[0]


def shell_kind() -> str:
    """The resolved shell kind (git-bash | bash | wsl | cmd | none) — for prompts, the settings/runtimes API
    and `sonata doctor` to report the REAL shell agents run under."""
    return resolve_shell()[1]


# ---- multiple enabled shells ----------------------------------------
# The operator may enable SEVERAL shells at once (SETTINGS["agent_shells"], ordered, first = default) and the
# agent picks one per command. Selectable kinds (a superset of the bash-family SHELL_KINDS — PowerShell is a
# first-class choice here, routed to its own classifier/executor):
AGENT_SHELL_KINDS = ("wsl", "git-bash", "bash", "cmd", "powershell")


def _path_for_kind(kind: str) -> str | None:
    """The executable for a concrete shell kind, or None if it is not installed on this host."""
    if kind == "wsl":
        return _wsl_bash()
    if kind == "git-bash":
        return _git_bash()
    if kind == "bash":
        b = shutil.which("bash")
        if b and not is_wsl_launcher(b):
            return b
        return "/bin/sh" if (os.name != "nt" and os.path.exists("/bin/sh")) else None
    if kind == "cmd":
        return shutil.which("cmd") or os.environ.get("ComSpec") or ("cmd" if os.name == "nt" else None)
    if kind == "powershell":
        return shutil.which("pwsh") or (shutil.which("powershell") if os.name == "nt" else None)
    return None


def is_available(kind: str) -> bool:
    """Whether shell `kind` is installed on this host."""
    return _path_for_kind(kind) is not None


def classify_shell_arg(kind: str) -> str:
    """Map a shell kind to command_policy.classify(shell=…): the POSIX family → 'bash'."""
    if kind == "cmd":
        return "cmd"
    if kind == "powershell":
        return "powershell"
    return "bash"


def spawn_params(kind: str) -> dict:
    """How sandbox.Executor.spawn should run a command in `kind`: {bash, powershell, posix}. POSIX kinds get a
    `cd` cwd prefix (posix=True); cmd/powershell use Popen's own cwd. For WSL the bash path is the System32
    launcher that accepts `-lc`."""
    if kind in ("git-bash", "bash"):
        return {"bash": _path_for_kind(kind), "powershell": None, "posix": True}
    if kind == "wsl":
        return {"bash": executor_bash()[0], "powershell": None, "posix": True}
    if kind == "powershell":
        return {"bash": None, "powershell": _path_for_kind("powershell"), "posix": False}
    return {"bash": None, "powershell": None, "posix": False}  # cmd → shell=True


def _raw_configured_shells() -> list[str]:
    """The operator's configured list, migrating legacy settings: new `agent_shells` wins; else a single
    legacy `agent_shell` string; else the default ['auto']."""
    try:
        from .state import SETTINGS
    except Exception:
        return ["auto"]
    raw = SETTINGS.get("agent_shells")
    if isinstance(raw, list) and raw:
        return [str(x).strip().lower() for x in raw if str(x).strip()]
    legacy = str(SETTINGS.get("agent_shell", "") or "").strip().lower()
    if legacy:
        return [legacy]
    return ["auto"]


def _powershell_tool_on() -> bool:
    try:
        from .state import SETTINGS
        return bool(SETTINGS.get("powershell_tool", True))
    except Exception:
        return True


def enabled_shells() -> list[str]:
    """Ordered, de-duplicated concrete shell kinds the operator enabled AND that are installed (first =
    default). 'auto' means EVERY installed shell (the UI labels it "use every shell that is available"): the
    resolve_shell() pick first as the default, then the rest in AGENT_SHELL_KINDS order — so WSL stays
    available for Linux tooling next to Git Bash. PowerShell joins only when the legacy `powershell_tool`
    switch is on. Unknown values are dropped here (the API validates and 422s them)."""
    out: list[str] = []
    configured = _raw_configured_shells()
    for entry in configured:
        if entry == "auto":
            _exe, kind = resolve_shell()
            if kind != "none" and kind not in out:
                out.append(kind)
            for k in AGENT_SHELL_KINDS:
                if k in out or not is_available(k):
                    continue
                # On Windows a PATH `bash` next to Git Bash is Git's own bash.exe again — not a second shell.
                if k == "bash" and os.name == "nt" and "git-bash" in out:
                    continue
                if k == "powershell" and not _powershell_tool_on():
                    continue
                out.append(k)
        elif entry in AGENT_SHELL_KINDS and entry not in out:
            out.append(entry)
    avail = [k for k in out if is_available(k)]
    if not avail:  # nothing configured is installed → fall back to the auto bash-family pick
        _exe, kind = resolve_shell()
        if kind != "none":
            avail = [kind]
    return avail


def default_shell() -> str:
    sh = enabled_shells()
    return sh[0] if sh else resolve_shell()[1]


def shell_info(kind: str, cwd: str | None = None) -> dict:
    """Per-shell facts for the settings/runtimes API and the prompt: kind, availability, path, python command,
    and how the workspace path looks inside it."""
    path = _path_for_kind(kind)
    sample = cwd or (os.environ.get("SystemDrive", "C:") + "\\workspace" if os.name == "nt" else "/workspace")
    note = ""
    if kind == "wsl":
        note = "Windows paths appear as /mnt/c/…; files on /mnt/c may have CRLF line endings"
    elif kind == "git-bash":
        note = "Windows paths appear as /c/…; files under /c may have CRLF line endings"
    elif kind in ("cmd", "powershell"):
        note = "native Windows paths (C:\\…)"
    return {
        "kind": kind,
        "available": path is not None,
        "path": path,
        "python": python_exe(kind) if kind in ("wsl", "git-bash", "bash") else "python",
        "workspace_path_example": to_shell_path(sample, kind),
        "note": note,
    }


def shells_report(cwd: str | None = None) -> dict:
    """What the settings/runtimes API and the prompt accessor expose: the enabled shells with per-shell facts,
    which is the default, and the raw configured choice."""
    enabled = enabled_shells()
    return {
        "configured": _raw_configured_shells(),
        "default": enabled[0] if enabled else resolve_shell()[1],
        "shells": [shell_info(k, cwd) for k in enabled],
        # Every selectable kind with availability, so the UI can offer the ones that are installed.
        "available": [shell_info(k, cwd) for k in AGENT_SHELL_KINDS],
    }


def prompt_shell_facts(cwd: str | None = None) -> dict:
    """Accessor the prompts owner renders: the enabled shells (kind, workspace path form, python command,
    notes) and which is default. Report field names: {default, shells:[{kind, python, workspace_path_example,
    note, available, path}]}."""
    return {"default": default_shell(),
            "shells": [shell_info(k, cwd) for k in enabled_shells()]}


def executor_bash() -> tuple[str | None, str]:
    """(path usable as `[path, '-lc', cmd]`, kind) for the agent run_shell executor — sandbox.LocalExecutor
    builds `[bash, '-lc', cmd]`, so for WSL we return the System32 bash.exe launcher (which accepts `-lc`),
    NOT wsl.exe. git-bash/bash return their own path; cmd/none return (None, kind) so the executor falls back
    to the platform default shell."""
    exe, kind = resolve_shell()
    if kind == "wsl":
        sys32 = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "bash.exe")
        if os.path.isfile(sys32):
            return sys32, "wsl"
        return exe, "wsl"  # only wsl.exe present → sandbox.LocalExecutor needs the reported `-e bash -lc` form
    if kind in ("git-bash", "bash"):
        return exe, kind
    return None, kind


def to_shell_path(path: str | None, kind: str) -> str:
    """Convert a Windows path into the form `kind` expects, so neither agents nor the platform have to spell
    `/mnt/c` by hand (and no `C:Usersname…` mangling happens): WSL → /mnt/c/…, Git Bash → /c/…, cmd → the
    native C:\\… path, bash (POSIX) → unchanged. A path that is already POSIX, empty, or UNC is returned as-is."""
    p = (path or "")
    if not p or kind in ("bash", "none"):
        return p
    m = re.match(r"^([A-Za-z]):[\\/](.*)$", p)
    if kind == "cmd":
        return p.replace("/", "\\") if m else p
    if m is None:  # not a drive-letter path (already POSIX, relative, or UNC) — leave it
        return p.replace("\\", "/")
    drive, rest = m.group(1).lower(), m.group(2).replace("\\", "/")
    if kind == "wsl":
        return f"/mnt/{drive}/{rest}"
    if kind == "git-bash":
        return f"/{drive}/{rest}"
    return p


def wrap_command(command: str, cwd: str | None, kind: str) -> str:
    """The command string to hand the shell so it STARTS in the right working directory. For the POSIX
    families (wsl / git-bash / bash) we prepend `cd '<converted cwd>' && ` — this is what makes the agent's
    relative paths resolve and prevents the mangled-dir failures, independent of how Popen's own cwd is
    interpreted by a launcher. cmd is left to Popen's cwd. An empty cwd is a no-op."""
    if not cwd or kind in ("cmd", "none"):
        return command
    shell_cwd = to_shell_path(cwd, kind)
    quoted = "'" + shell_cwd.replace("'", "'\\''") + "'"
    return f"cd {quoted} && {command}"


def python_exe(kind: str) -> str:
    """The python interpreter name that exists in `kind` (probed once, cached). WSL commonly has `python3`
    only (no bare `python`); Git Bash/cmd use Windows `python`. Lets the prompt tell the agent the right name
    instead of the 21 'python: command not found' failures."""
    if kind in _PYEXE_CACHE:
        return _PYEXE_CACHE[kind]
    result = "python3" if kind in ("wsl", "bash") else "python"
    argv = _python_probe_argv(kind)
    if argv:
        try:
            probe = subprocess.run(argv, capture_output=True, text=True, timeout=20)
            out = (probe.stdout or "").strip().splitlines()
            if out and out[-1] in ("python", "python3"):
                result = out[-1]
        except Exception:  # noqa: BLE001 — a probe failure keeps the sensible default
            pass
    _PYEXE_CACHE[kind] = result
    return result


# Prefer the name that RUNS; python3 first, because on Linux a bare `python` may be absent or Python 2. Each
# candidate is executed, not just looked up: on Windows `python3` can be the Microsoft Store stub, which exists
# on PATH but exits non-zero instead of running Python.
_PY_PROBE = ('python3 -c "" >/dev/null 2>&1 && echo python3 || '
             '{ python -c "" >/dev/null 2>&1 && echo python; }')


def _python_probe_argv(kind: str) -> list[str] | None:
    """argv that runs the python probe INSIDE shell `kind` (not the default shell — probing WSL through Git
    Bash reported Windows `python` for WSL, which is what produced 'python: command not found' in WSL runs)."""
    if kind not in ("wsl", "git-bash", "bash"):
        return None
    exe = _path_for_kind(kind)
    if not exe:
        return None
    if kind == "wsl":
        base = _exe_name(exe)
        if base.startswith("wsl"):  # wsl.exe needs `-e` to run a program in the default distro
            return [exe, "-e", "sh", "-c", _PY_PROBE]
        return [exe, "-c", _PY_PROBE]  # System32 bash.exe shim
    return [exe, "-lc", _PY_PROBE]


def wsl_kill_argv(linux_pid: int | str, sig: str = "TERM") -> list[str]:
    """`wsl.exe` argv that kills a Linux process group started inside WSL — the companion to a Windows
    taskkill on the launcher, since a WSL process is NOT a Windows child of the launcher. Negative PID = the
    whole process group (we start commands with their own session). Used by proc_tracker on stop for WSL."""
    wsl = shutil.which("wsl") or "wsl"
    return [wsl, "-e", "kill", f"-{sig}", f"-{linux_pid}"]


# Variables forwarded from the (scrubbed) Windows environment into WSL through WSLENV. Proxy settings only:
# provider keys are already scrubbed and must never be forwarded.
_WSL_FORWARD = ("HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "no_proxy",
                "all_proxy")


def wsl_env(env: dict[str, str] | None, extra: tuple[str, ...] = ()) -> dict[str, str]:
    """A copy of `env` whose WSLENV forwards the proxy variables (and `extra` names) that are actually set,
    keeping whatever WSLENV already listed."""
    out = dict(env if env is not None else os.environ)
    names = [n for n in (out.get("WSLENV") or "").split(":") if n]
    have = {n.split("/")[0] for n in names}
    for n in (*_WSL_FORWARD, *extra):
        if n in out and n not in have:
            names.append(n)
            have.add(n)
    if names:
        out["WSLENV"] = ":".join(names)
    return out


def wsl_pidfile(token: str) -> str:
    return f"/tmp/.sonata-pg-{re.sub(r'[^A-Za-z0-9]', '', token)}"


def wsl_argv(launcher: str, command: str, cwd: str | None, token: str | None = None) -> list[str]:
    """argv that runs `command` in WSL bash, starting in `cwd`. wsl.exe → `wsl --cd <cwd> -e bash -lc …`; the
    legacy System32 bash.exe shim → `bash.exe -lc …` with a `cd '/mnt/c/…' &&` prefix. With `token`, the
    shell first records its own pid (= its process group under wsl.exe) so stop can kill the Linux side."""
    inner = command
    if token:
        inner = f"echo $$ > {wsl_pidfile(token)}; {inner}"
    if _exe_name(launcher).startswith("wsl"):
        head = [launcher] + (["--cd", cwd] if cwd else [])
        return head + ["-e", "bash", "-lc", inner]
    if cwd and not command.lstrip().startswith("cd '"):
        inner = wrap_command(inner, cwd, "wsl")
    return [launcher, "-lc", inner]


def wsl_kill_token(token: str, run: Any = None) -> bool:
    """Kill the Linux process group a `wsl_argv(..., token=…)` command recorded. Blocking, best-effort."""
    run = run or subprocess.run
    wsl = shutil.which("wsl") or "wsl"
    pf = wsl_pidfile(token)
    try:
        r = run([wsl, "-e", "cat", pf], capture_output=True, text=True, timeout=10)
        pid = (r.stdout or "").strip()
        if not pid.isdigit():
            return False
        run(wsl_kill_argv(pid, "KILL"), capture_output=True, timeout=10)
        run([wsl, "-e", "rm", "-f", pf], capture_output=True, timeout=10)
        return True
    except Exception:  # noqa: BLE001
        return False


def shell_argv(command: str, cwd: str | None = None) -> list[str]:
    """argv that runs `command` in the resolved shell, starting in `cwd`, in the form that shell expects.
    (`_shell_argv` kept as the historical name used by target_manager.)"""
    exe, kind = resolve_shell()
    wrapped = wrap_command(command, cwd, kind)
    if kind == "wsl" and exe and _exe_name(exe) == "wsl.exe":
        # `wsl.exe` launcher: run bash -lc inside the distro (the cd prefix sets the cwd reliably).
        return [exe, "-e", "bash", "-lc", wrapped]
    if kind in ("git-bash", "bash", "wsl") and exe:
        return [exe, "-lc", wrapped]
    if os.name == "nt":
        pwsh = shutil.which("pwsh") or shutil.which("powershell")
        if pwsh:
            return [pwsh, "-NoProfile", "-NonInteractive", "-Command", command]
        return [exe or "cmd", "/c", command]
    return ["/bin/sh", "-lc", wrapped]


def _shell_argv(command: str) -> list[str]:
    """Back-compat wrapper (target_manager imports this name). No cwd prefix — callers set Popen cwd."""
    return shell_argv(command, None)


async def _kill_tree(proc: asyncio.subprocess.Process) -> None:
    try:
        if os.name == "nt":
            killer = await asyncio.create_subprocess_exec(
                "taskkill", "/PID", str(proc.pid), "/T", "/F",
                stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL,
            )
            await killer.wait()
        else:
            proc.terminate()
    except Exception:
        pass
    try:
        proc.kill()
    except Exception:
        pass


def is_running(sid: str) -> bool:
    p = _PROCS.get(sid)
    return p is not None and p.returncode is None


async def stop(sid: str) -> bool:
    """Kill the operator command running in this window (process tree). Returns True if one was running."""
    p = _PROCS.get(sid)
    if p is None or p.returncode is not None:
        return False
    sx = _SANDBOXED.get(sid)
    if sx is not None:  # sandboxed: kill the process group INSIDE the container (the local client alone won't)
        ex, exec_id = sx
        note = await asyncio.to_thread(ex.kill_exec, exec_id)
        if note:
            log.warning("operator stop (session=%s): %s", sid, note)
    await _kill_tree(p)
    return True


def open_terminal(cwd: str | None, custom: str | None = None) -> tuple[bool, str]:
    """Open a REAL interactive terminal in the agent's workspace on the operator's machine — for `top`/`vim`/
    interactive sessions the streaming runner can't do. If `custom` is set (Settings → terminal command), use
    it: `{dir}` is substituted with the workspace path (or appended if absent), e.g. `kitty --directory {dir}`
    or `gnome-terminal --working-directory={dir}` or `wt -d {dir}`. Otherwise auto-detect (Windows Terminal /
    cmd / gnome-terminal / …). The backend is localhost on the operator's box, so this is safe."""
    cwd = cwd or os.getcwd()
    custom = (custom or "").strip()
    if custom:
        try:
            import shlex
            line = custom.replace("{dir}", cwd) if "{dir}" in custom else f'{custom} "{cwd}"'
            # POSIX-style split on *nix; on Windows keep it simple (shell handles quoting) via shell=True.
            if os.name == "nt":
                subprocess.Popen(line, shell=True, close_fds=True)
            else:
                subprocess.Popen(shlex.split(line), cwd=cwd)
            return True, f"opened terminal: {custom.split()[0]}"
        except Exception as exc:  # noqa: BLE001
            return False, f"custom terminal '{custom}' failed: {type(exc).__name__}: {exc}"
    try:
        if os.name == "nt":
            wt = shutil.which("wt")
            if wt:
                subprocess.Popen([wt, "-d", cwd], close_fds=True)
                return True, "opened Windows Terminal in the workspace"
            # fallback: a new cmd window parked at the workspace (start needs the shell)
            subprocess.Popen(f'start "workspace" cmd /k cd /d "{cwd}"', shell=True, close_fds=True)
            return True, "opened a cmd window in the workspace"
        for term, args in (("wt", ["-d", cwd]), ("gnome-terminal", [f"--working-directory={cwd}"]),
                           ("konsole", ["--workdir", cwd]), ("x-terminal-emulator", []), ("xterm", [])):
            if shutil.which(term):
                subprocess.Popen([term, *args], cwd=cwd)
                return True, f"opened {term}"
        return False, "no terminal emulator found on PATH"
    except Exception as exc:  # noqa: BLE001
        return False, f"could not open a terminal: {type(exc).__name__}: {exc}"


async def run(sid: str, command: str, cwd: str | None, pentest_id: Any, publish: Publish) -> None:
    """Spawn the command, stream its output as tool_call/tool_result events (name 'operator'), and emit a final
    'op_exec_done' marker so the UI re-enables the input. Tracked in _PROCS so stop() can kill it mid-run."""
    command = (command or "").strip()
    if not command:
        return
    if is_running(sid):
        await publish({"kind": "tool_result", "session_id": sid, "call_id": "op", "is_error": True,
                       "output": "[a command is already running in this terminal — stop it first]"})
        return
    call_id = "op-" + uuid.uuid4().hex[:8]
    await publish({"kind": "tool_call", "session_id": sid, "call_id": call_id, "name": "operator",
                   "input": {"command": command}, "pentest_id": pentest_id})
    # PYTHONUNBUFFERED so a `python …` command's prints STREAM here line-by-line instead of block-buffering to
    # the pipe and only flushing at exit (nothing for a long time, then everything at once).
    env = dict(os.environ)
    env["PYTHONUNBUFFERED"] = "1"
    from . import sandbox as _sandbox  # lazy: sandbox → openai_adapter is a heavy import

    ex = _sandbox.executor_for(pentest_id)
    try:
        if ex.is_sandbox:  # the pentest's opt-in Docker sandbox — fails closed (SandboxError = not run)
            argv, env, exec_id = await asyncio.to_thread(ex.exec_argv, command, cwd, {"PYTHONUNBUFFERED": "1"})
            proc = await asyncio.create_subprocess_exec(
                *argv, env=env, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
            )
            _SANDBOXED[sid] = (ex, exec_id)
        else:
            proc = await asyncio.create_subprocess_exec(
                *shell_argv(command, cwd), cwd=cwd or None, env=env,
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
            )
    except _sandbox.SandboxError as exc:
        await publish({"kind": "tool_result", "session_id": sid, "call_id": call_id, "is_error": True,
                       "output": f"[{exc}]"})
        await publish({"kind": "op_exec_done", "session_id": sid, "call_id": call_id})
        return
    except Exception as exc:  # noqa: BLE001
        await publish({"kind": "tool_result", "session_id": sid, "call_id": call_id, "is_error": True,
                       "output": f"[failed to start: {type(exc).__name__}: {exc}]"})
        await publish({"kind": "op_exec_done", "session_id": sid, "call_id": call_id})
        return
    _PROCS[sid] = proc
    try:
        assert proc.stdout is not None
        while True:
            chunk = await proc.stdout.read(4096)
            if not chunk:
                break
            text = chunk.decode("utf-8", "replace")
            await publish({"kind": "tool_result", "session_id": sid, "call_id": call_id, "is_error": False,
                           "output": ex.to_host(text) if ex.is_sandbox else text})
        rc = await proc.wait()
        await publish({"kind": "tool_result", "session_id": sid, "call_id": call_id,
                       "is_error": rc not in (0, None), "exit_code": rc, "output": f"[exit {rc}]"})
    except Exception:  # noqa: BLE001
        log.exception("operator command stream failed (session=%s)", sid)
    finally:
        _PROCS.pop(sid, None)
        _SANDBOXED.pop(sid, None)
        await publish({"kind": "op_exec_done", "session_id": sid, "call_id": call_id})
