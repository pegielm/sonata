"""Per-session tracking of the HOST processes a session launches, so STOP can be total.

The problem: a tool call such as ``nohup python server.py &`` (or PowerShell ``Start-Process`` / ``start /b``)
leaves a process that outlives the command that started it. Once the shell that launched it has exited, a
"kill the process tree of the tool call" no longer finds it, so the server would keep running after the
operator hits stop.

The mechanism, per platform:

* Windows: one Job Object per session. Every process we spawn (or the runtime's CLI process) is assigned to
  the session's job; children inherit job membership even after their parent exits, and nothing here allows
  breakaway. Stop = ``TerminateJobObject`` — everything the session ever launched dies at once. If a job
  cannot be created/assigned (very old Windows, access denied) the PID is remembered and killed with
  ``taskkill /T /F`` instead (which misses orphans).
* POSIX: our own spawns run in their own session/process group (``start_new_session=True``), so the group id
  is recorded and stop = ``killpg(SIGKILL)`` for every recorded group — that reaches ``nohup cmd &`` children
  whose shell is gone. A process that calls ``setsid`` itself (a real daemon) escapes its group and is NOT
  reachable; a runtime CLI that shares the backend's own process group is tracked by PID and killed with its
  current descendants instead (never ``killpg`` on our own group).

Entries survive the session's natural end on purpose: a finished agent may have left a server behind, and
stop-all / pentest stop must still be able to kill it (``kill_pentest``).
"""

from __future__ import annotations

import logging
import os
import signal
import subprocess
import threading
from typing import Any

log = logging.getLogger("proc_tracker")

_LOCK = threading.Lock()


class _Entry:
    __slots__ = ("pentest_id", "job", "pgids", "pids", "wsl")

    def __init__(self, pentest_id: str | None) -> None:
        self.pentest_id = pentest_id
        self.job: Any = None          # Windows job handle (int) or None
        self.pgids: set[int] = set()  # POSIX process groups we own
        self.pids: set[int] = set()   # fallback: bare pids (no job / shared group)
        self.wsl: set[str] = set()    # WSL pid-file tokens: Linux process groups (not Windows children)


_S: dict[str, _Entry] = {}


# ---------------------------------------------------------------------------------------------------------
# Windows Job Objects (ctypes; no extra dependency)
# ---------------------------------------------------------------------------------------------------------
_k32: Any = None
if os.name == "nt":
    try:
        import ctypes
        from ctypes import wintypes

        _k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        _k32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
        _k32.CreateJobObjectW.restype = wintypes.HANDLE
        _k32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
        _k32.AssignProcessToJobObject.restype = wintypes.BOOL
        _k32.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
        _k32.TerminateJobObject.restype = wintypes.BOOL
        _k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        _k32.OpenProcess.restype = wintypes.HANDLE
        _k32.CloseHandle.argtypes = [wintypes.HANDLE]
        _k32.CloseHandle.restype = wintypes.BOOL
        _k32.QueryInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p,
                                                   wintypes.DWORD, ctypes.c_void_p]
        _k32.QueryInformationJobObject.restype = wintypes.BOOL

        class _BasicAccounting(ctypes.Structure):
            _fields_ = [("TotalUserTime", ctypes.c_int64), ("TotalKernelTime", ctypes.c_int64),
                        ("ThisPeriodTotalUserTime", ctypes.c_int64), ("ThisPeriodTotalKernelTime", ctypes.c_int64),
                        ("TotalPageFaultCount", wintypes.DWORD), ("TotalProcesses", wintypes.DWORD),
                        ("ActiveProcesses", wintypes.DWORD), ("TotalTerminatedProcesses", wintypes.DWORD)]
    except Exception:  # noqa: BLE001 — no job support: the pid fallback is used
        _k32 = None

_PROCESS_TERMINATE, _PROCESS_SET_QUOTA = 0x0001, 0x0100


def _win_assign(entry: _Entry, pid: int) -> bool:
    if _k32 is None:
        return False
    try:
        if entry.job is None:
            entry.job = _k32.CreateJobObjectW(None, None) or None
        if entry.job is None:
            return False
        h = _k32.OpenProcess(_PROCESS_TERMINATE | _PROCESS_SET_QUOTA, False, int(pid))
        if not h:
            return False
        try:
            return bool(_k32.AssignProcessToJobObject(entry.job, h))
        finally:
            _k32.CloseHandle(h)
    except Exception:  # noqa: BLE001
        return False


def _win_active(job: Any) -> int:
    try:
        info = _BasicAccounting()
        if _k32.QueryInformationJobObject(job, 1, ctypes.byref(info), ctypes.sizeof(info), None):
            return int(info.ActiveProcesses)
    except Exception:  # noqa: BLE001
        pass
    return 0


# ---------------------------------------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------------------------------------
def _pid_alive(pid: int) -> bool:
    if os.name == "nt":
        try:
            r = subprocess.run(["tasklist", "/FI", f"PID eq {pid}", "/NH"], capture_output=True, text=True, timeout=10)
            return str(pid) in (r.stdout or "")
        except Exception:  # noqa: BLE001
            return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except Exception:  # noqa: BLE001 — EPERM etc.: it exists
        return True


def _posix_descendants(pid: int) -> list[int]:
    try:
        r = subprocess.run(["ps", "-eo", "pid=,ppid="], capture_output=True, text=True, timeout=10)
    except Exception:  # noqa: BLE001
        return []
    kids: dict[int, list[int]] = {}
    for line in (r.stdout or "").splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit():
            kids.setdefault(int(parts[1]), []).append(int(parts[0]))
    out, todo = [], [pid]
    while todo:
        for c in kids.get(todo.pop(), []):
            out.append(c)
            todo.append(c)
    return out


def find_pid(obj: Any, depth: int = 4) -> int | None:
    """Best-effort: the OS pid of the CLI subprocess an SDK client object owns (Claude: client._transport.
    _process; Copilot: client._process; Codex: …_proc). Walks a few well-known private attributes; returns
    None when nothing with an integer ``pid`` is found (then that runtime is simply not tracked)."""
    seen: set[int] = set()
    todo = [(obj, 0)]
    while todo:
        o, d = todo.pop(0)
        if o is None or id(o) in seen:
            continue
        seen.add(id(o))
        pid = getattr(o, "pid", None)
        if isinstance(pid, int) and pid > 0 and pid != os.getpid():
            return pid
        if d >= depth:
            continue
        for name in ("_process", "_proc", "_transport", "_client", "_sync", "_codex", "process", "_host"):
            try:
                todo.append((getattr(o, name, None), d + 1))
            except Exception:  # noqa: BLE001
                pass
    return None


# ---------------------------------------------------------------------------------------------------------
# public API
# ---------------------------------------------------------------------------------------------------------
def track(session_id: str | None, proc: Any, pentest_id: str | None = None) -> None:
    """Record a process (a Popen-like object or a bare pid) the session launched. Never raises."""
    if not session_id or proc is None:
        return
    pid = proc if isinstance(proc, int) else getattr(proc, "pid", None)
    if not isinstance(pid, int) or pid <= 0 or pid == os.getpid():
        return
    try:
        with _LOCK:
            e = _S.get(session_id)
            if e is None:
                e = _S[session_id] = _Entry(pentest_id)
            elif pentest_id and not e.pentest_id:
                e.pentest_id = pentest_id
            token = getattr(proc, "sonata_wsl_token", None)
            if isinstance(token, str) and token:
                e.wsl.add(token)
            if os.name == "nt":
                if not _win_assign(e, pid):
                    e.pids.add(pid)
            else:
                try:
                    pg = os.getpgid(pid)
                except Exception:  # noqa: BLE001
                    pg = None
                if pg is not None and pg != os.getpgrp():
                    e.pgids.add(pg)
                else:
                    e.pids.add(pid)  # shares OUR group: never killpg it
    except Exception:  # noqa: BLE001
        log.exception("process tracking failed (session=%s)", session_id)


def alive(session_id: str) -> int:
    """How many tracked processes (Windows: processes in the job; POSIX: live groups + pids) still run."""
    with _LOCK:
        e = _S.get(session_id)
        if e is None:
            return 0
        job, pgids, pids = e.job, set(e.pgids), set(e.pids)
    n = _win_active(job) if job is not None else 0
    for pg in pgids:
        try:
            os.killpg(pg, 0)
            n += 1
        except Exception:  # noqa: BLE001
            pass
    n += sum(1 for p in pids if _pid_alive(p))
    return n


def kill_all(session_id: str) -> int:
    """Kill EVERYTHING the session launched (foreground and backgrounded). Returns how many were alive.
    Blocking (taskkill / ps fallbacks) — call via asyncio.to_thread from async code. Idempotent."""
    n = alive(session_id)
    with _LOCK:
        e = _S.pop(session_id, None)
    if e is None:
        return 0
    if e.job is not None:
        try:
            _k32.TerminateJobObject(e.job, 1)
        except Exception:  # noqa: BLE001
            pass
        try:
            _k32.CloseHandle(e.job)
        except Exception:  # noqa: BLE001
            pass
    for token in e.wsl:  # WSL: kill the Linux process group (operator_shell.wsl_kill_argv) — the job
        try:             # object above only reaches the Windows-side launcher
            from . import operator_shell as _osh
            _osh.wsl_kill_token(token)
        except Exception:  # noqa: BLE001
            pass
    for pg in e.pgids:
        try:
            os.killpg(pg, signal.SIGKILL)
        except Exception:  # noqa: BLE001
            pass
    for pid in e.pids:
        try:
            if os.name == "nt":
                subprocess.run(["taskkill", "/F", "/T", "/PID", str(pid)], capture_output=True, timeout=10)
            else:
                for c in _posix_descendants(pid):
                    try:
                        os.kill(c, signal.SIGKILL)
                    except Exception:  # noqa: BLE001
                        pass
                os.kill(pid, signal.SIGKILL)
        except Exception:  # noqa: BLE001
            pass
    return n


def sessions_of(pentest_id: str | None) -> list[str]:
    with _LOCK:
        return [sid for sid, e in _S.items() if e.pentest_id == pentest_id]


def kill_pentest(pentest_id: str | None) -> int:
    """Kill the tracked processes of every session of a pentest — including sessions that already ended."""
    return sum(kill_all(sid) for sid in sessions_of(pentest_id))


def kill_everything() -> int:
    with _LOCK:
        sids = list(_S)
    return sum(kill_all(sid) for sid in sids)
