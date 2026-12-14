"""Target lifecycle manager — ONE managed target process per pentest.

Validators need a live endpoint; starting the target ad hoc from an agent shell (`nohup python app.py &`) makes
validation flaky. When the operator configures it on the pentest, this module owns the target:

* ``target_start_cmd``   shell command that runs the target in the FOREGROUND (``python app.py``,
                         ``docker compose up``, …). No start command = nothing is managed (a configured health
                         check is still probed, so an externally-run target reports healthy/unhealthy).
* ``target_stop_cmd``    optional (e.g. ``docker compose down``); otherwise the process tree is killed.
* ``target_cwd``         defaults to the pentest's working dir.
* ``target_health_url``  HTTP(S) URL — any response 200–499 counts as up; or
* ``target_health_tcp``  ``host:port`` — a TCP connect counts as up. Neither = "alive for 1 s" counts as up.
* ``target_ready_timeout`` seconds to wait for health after start (default 60).
* ``target_env``         extra env vars for the target (on top of the host env, provider keys scrubbed).

States: ``stopped | starting | healthy | unhealthy | exited`` (+ ``exit_code``). Output is captured to
``<outputs>/work/target.log`` (rotated to ``target.log.1`` at LOG_CAP bytes). A ``note`` event goes to the
pentest's live sessions when the target becomes healthy / unhealthy / exits.

The target ALWAYS runs on the HOST — also when the pentest's Docker execution sandbox is on. From inside the
sandbox container reach it at ``host.docker.internal:<port>`` (bound on 0.0.0.0, not only 127.0.0.1).
"""

from __future__ import annotations

import asyncio
import collections
import logging
import os
import subprocess
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit

import httpx

log = logging.getLogger("target_manager")

DEFAULT_READY_TIMEOUT = 60.0
MAX_READY_TIMEOUT = 600.0
LOG_CAP = 5_000_000  # bytes per target.log before rotation to target.log.1
MONITOR_INTERVAL = 10.0  # s between health probes once the target is up
_TAIL_KEEP = 500
_STOP_CMD_TIMEOUT = 60
_STOP_GRACE = 10.0
# "healthy" requires OUR process to be alive at the successful health check AND still alive this long after it —
# a start command that dies during startup (e.g. its port is taken) must never be reported healthy because some
# OTHER service answered the health endpoint.
HEALTHY_SETTLE = 1.0

STOPPED, STARTING, HEALTHY, UNHEALTHY, EXITED = "stopped", "starting", "healthy", "unhealthy", "exited"


# ---------------------------------------------------------------------------------------------------------
# config
# ---------------------------------------------------------------------------------------------------------

def config_of(pentest: dict | None) -> dict:
    """The normalised target config of a pentest dict (missing keys → defaults)."""
    p = pentest or {}
    try:
        rt = float(p.get("target_ready_timeout") or DEFAULT_READY_TIMEOUT)
    except (TypeError, ValueError):
        rt = DEFAULT_READY_TIMEOUT
    env = p.get("target_env") or {}
    if not isinstance(env, dict):
        env = {}
    return {
        "start_cmd": (p.get("target_start_cmd") or "").strip() or None,
        "stop_cmd": (p.get("target_stop_cmd") or "").strip() or None,
        "cwd": (p.get("target_cwd") or "").strip() or None,
        "health_url": (p.get("target_health_url") or "").strip() or None,
        "health_tcp": (p.get("target_health_tcp") or "").strip() or None,
        "ready_timeout": max(1.0, min(rt, MAX_READY_TIMEOUT)),
        "env": {str(k): str(v) for k, v in env.items() if str(k).strip()},
    }


def is_configured(pentest: dict | None) -> bool:
    c = config_of(pentest)
    return bool(c["start_cmd"] or c["health_url"] or c["health_tcp"])


def _health_desc(c: dict) -> dict:
    if c["health_url"]:
        return {"kind": "http", "target": c["health_url"]}
    if c["health_tcp"]:
        return {"kind": "tcp", "target": c["health_tcp"]}
    return {"kind": "none", "target": None}


def _parse_hostport(s: str) -> tuple[str, int]:
    s = s.strip()
    if "://" in s:
        u = urlsplit(s)
        return u.hostname or "127.0.0.1", int(u.port or (443 if u.scheme == "https" else 80))
    if s.startswith("["):  # [::1]:8080
        host, _, port = s[1:].partition("]:")
        return host, int(port)
    host, _, port = s.rpartition(":")
    return (host or "127.0.0.1"), int(port)


async def probe(c: dict) -> tuple[bool, str | None]:
    """One health probe → (up, error). HTTP: any status 200–499 is up. TCP: a completed connect is up."""
    try:
        if c["health_url"]:
            async with httpx.AsyncClient(timeout=3.0, verify=False, follow_redirects=False) as cl:
                r = await cl.get(c["health_url"])
            if 200 <= r.status_code < 500:
                return True, None
            return False, f"HTTP {r.status_code}"
        if c["health_tcp"]:
            host, port = _parse_hostport(c["health_tcp"])
            _r, w = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=3.0)
            w.close()
            try:
                await w.wait_closed()
            except Exception:  # noqa: BLE001
                pass
            return True, None
    except Exception as exc:  # noqa: BLE001
        return False, f"{type(exc).__name__}: {exc}"[:300]
    return True, None


def _probe_blocking(c: dict) -> tuple[bool, str | None]:
    """A synchronous TCP-level pre-start check: is anything already listening on the health endpoint?"""
    import socket
    try:
        if c["health_url"]:
            u = urlsplit(c["health_url"])
            host, port = u.hostname or "127.0.0.1", u.port or (443 if u.scheme == "https" else 80)
        else:
            host, port = _parse_hostport(c["health_tcp"])
        with socket.create_connection((host, port), timeout=1.0):
            return True, None
    except Exception as exc:  # noqa: BLE001
        return False, f"{type(exc).__name__}: {exc}"[:200]


# ---------------------------------------------------------------------------------------------------------
# one managed target
# ---------------------------------------------------------------------------------------------------------

class _Target:
    def __init__(self, pid: str) -> None:
        self.pid = pid
        self.proc: subprocess.Popen | None = None
        self.state = STOPPED
        self.exit_code: int | None = None
        self.started_at: float | None = None
        self.healthy_at: float | None = None
        self.last_ok: bool | None = None
        self.last_error: str | None = None
        self.checked_at: float | None = None
        self.cfg: dict | None = None
        self.log_path: Path | None = None
        self.lines: collections.deque[str] = collections.deque(maxlen=_TAIL_KEEP)
        self.stopping = False
        self.monitor: asyncio.Task | None = None
        self.loop: asyncio.AbstractEventLoop | None = None
        self.ready = threading.Event()  # set once the ready-wait finished (healthy/unhealthy/exited)
        self.lock = threading.Lock()

    def alive(self) -> bool:
        return self.proc is not None and self.proc.poll() is None


_TARGETS: dict[str, _Target] = {}
_REG = threading.Lock()


def _get(pid: str) -> _Target:
    with _REG:
        t = _TARGETS.get(pid)
        if t is None:
            t = _TARGETS[pid] = _Target(pid)
        return t


def _pentest(pid: str) -> dict | None:
    from .state import PENTESTS  # lazy

    return PENTESTS.get(pid)


def log_path_for(pentest: dict, *, create: bool = True) -> Path:
    from .state import _outputs_dir  # lazy

    d = Path(_outputs_dir(pentest)) / "work"
    if create:
        d.mkdir(parents=True, exist_ok=True)
    return d / "target.log"


def _tail_file(path: Path | None, n: int) -> list[str]:
    if path is None or not path.is_file():
        return []
    try:
        with open(path, "rb") as fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            fh.seek(max(0, size - 256 * 1024))
            data = fh.read().decode("utf-8", "replace")
    except OSError:
        return []
    lines = data.splitlines()
    return lines[-n:] if n > 0 else []


async def _notify(pid: str, message: str) -> None:
    """A `note` event to every live session of the pentest (the operator + agents see the target change)."""
    try:
        from .live_agents import get as _get_live  # lazy: live_agents imports the adapters
        from .state import AGENT_META, bus

        for sid, m in list(AGENT_META.items()):
            if m.get("pentest_id") == pid and _get_live(sid) is not None:
                await bus.publish({"kind": "note", "session_id": sid, "message": f"[target] {message}"})
    except Exception:  # noqa: BLE001
        log.exception("target note publish failed (pentest=%s)", pid)


def _notify_threadsafe(t: _Target, message: str) -> None:
    loop = t.loop
    if loop is None or loop.is_closed():
        return
    try:
        loop.call_soon_threadsafe(lambda: asyncio.ensure_future(_notify(t.pid, message)))
    except RuntimeError:  # loop shut down
        pass


def _pump(t: _Target, proc: subprocess.Popen, path: Path) -> None:
    """Reader thread: child stdout → target.log (rotated at LOG_CAP) + the in-memory tail."""
    fh = None
    try:
        fh = open(path, "ab")
        written = fh.tell()
        assert proc.stdout is not None
        for raw in iter(proc.stdout.readline, b""):
            if written + len(raw) > LOG_CAP:
                fh.close()
                try:
                    os.replace(path, str(path) + ".1")
                except OSError:
                    pass
                fh = open(path, "wb")
                written = 0
            fh.write(raw)
            fh.flush()
            written += len(raw)
            t.lines.append(raw.decode("utf-8", "replace").rstrip("\r\n"))
    except Exception:  # noqa: BLE001
        log.exception("target log pump failed (pentest=%s)", t.pid)
    finally:
        if fh is not None:
            try:
                fh.close()
            except OSError:
                pass


def _waiter(t: _Target, proc: subprocess.Popen) -> None:
    """Exit watcher thread: marks the target exited(code) the moment the start command's process ends."""
    rc = proc.wait()
    with t.lock:
        if t.proc is not proc:
            return
        intentional = t.stopping
        t.exit_code = rc
        t.state = STOPPED if intentional else EXITED
    t.ready.set()
    if not intentional:
        _notify_threadsafe(t, f"the target process EXITED with code {rc} — see outputs/work/target.log "
                              "(restart it from the Target panel or with target_status(ensure_running=true)).")


def _spawn(c: dict, cwd: str, path: Path) -> subprocess.Popen:
    from .openai_adapter import scrub_env  # lazy
    from .operator_shell import _shell_argv

    env = scrub_env()
    env["PYTHONUNBUFFERED"] = "1"
    env.update(c["env"])
    kw: dict = dict(cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if os.name == "posix":
        kw["start_new_session"] = True  # own process group → killable as a tree
    else:
        kw["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
    with open(path, "ab") as fh:
        fh.write(f"\n===== [sonata] starting target at {time.strftime('%Y-%m-%d %H:%M:%S')}: "
                 f"{c['start_cmd']} (cwd {cwd}) =====\n".encode())
    return subprocess.Popen(_shell_argv(c["start_cmd"]), **kw)


async def _monitor(t: _Target, c: dict) -> None:
    """Wait for health with backoff (→ healthy / unhealthy on timeout / exited), then keep probing every
    MONITOR_INTERVAL s while the process lives, publishing a note on each healthy↔unhealthy transition."""
    try:
        deadline = time.monotonic() + c["ready_timeout"]
        delay = 0.25
        has_check = bool(c["health_url"] or c["health_tcp"])
        while True:
            if not t.alive() or t.stopping:
                return
            if has_check:
                ok, err = await probe(c)
            else:
                ok, err = (time.time() - (t.started_at or 0)) >= 1.0, None
            t.last_ok, t.last_error, t.checked_at = ok, err, time.time()
            if ok:
                if has_check:  # the endpoint answered — but is it OURS? our process must survive the settle window
                    await asyncio.sleep(HEALTHY_SETTLE)
                if not t.alive() or t.stopping:
                    return  # exited during startup: _waiter already marked it exited(code)
                with t.lock:
                    if t.state == STARTING and t.alive():
                        t.state, t.healthy_at = HEALTHY, time.time()
                t.ready.set()
                await _notify(t.pid, f"the target is HEALTHY ({_health_desc(c)['target'] or 'process alive'}).")
                break
            if time.monotonic() > deadline:
                with t.lock:
                    if t.state == STARTING and t.alive():
                        t.state = UNHEALTHY
                t.ready.set()
                await _notify(t.pid, f"the target did NOT become healthy within {int(c['ready_timeout'])}s "
                                     f"({err or 'no response'}) — it is still running; see outputs/work/target.log.")
                break
            await asyncio.sleep(delay)
            delay = min(delay * 2, 2.0)
        if not has_check:
            return
        while True:
            await asyncio.sleep(MONITOR_INTERVAL)
            if not t.alive() or t.stopping:
                return
            ok, err = await probe(c)
            t.last_ok, t.last_error, t.checked_at = ok, err, time.time()
            with t.lock:
                prev = t.state
                if prev not in (HEALTHY, UNHEALTHY) or not t.alive():
                    return
                t.state = HEALTHY if ok else UNHEALTHY
                if ok and prev != HEALTHY:
                    t.healthy_at = time.time()
            if ok and prev == UNHEALTHY:
                await _notify(t.pid, "the target is HEALTHY again.")
            elif not ok and prev == HEALTHY:
                await _notify(t.pid, f"the target became UNHEALTHY ({err}).")
    except asyncio.CancelledError:
        pass
    except Exception:  # noqa: BLE001
        log.exception("target monitor failed (pentest=%s)", t.pid)
    finally:
        # Only the CURRENT monitor may release the ready-wait: a superseded one (cancelled by a restart) used
        # to set it after the new start had cleared it, so start(wait=True) returned while still 'starting'.
        if t.monitor is None or t.monitor is asyncio.current_task():
            t.ready.set()


# ---------------------------------------------------------------------------------------------------------
# public API
# ---------------------------------------------------------------------------------------------------------

async def status(pid: str, *, log_lines: int = 100, probe_external: bool = True) -> dict:
    """The JSON status served by GET /api/pentests/{pid}/target and the target_status agent tool."""
    real = _pentest(pid)
    pentest = real or {"id": pid}
    c = config_of(pentest)
    t = _TARGETS.get(pid)
    managed = bool(c["start_cmd"])
    state, exit_code = STOPPED, None
    last_ok = last_error = checked_at = None
    if t is not None:
        state, exit_code = t.state, t.exit_code
        last_ok, last_error, checked_at = t.last_ok, t.last_error, t.checked_at
    if (t is None or not t.alive()) and state in (STOPPED, EXITED) and not managed and probe_external \
            and (c["health_url"] or c["health_tcp"]):
        # not managed here: report the externally-run target's health from a live probe
        last_ok, last_error = await probe(c)
        checked_at = time.time()
        state = HEALTHY if last_ok else UNHEALTHY
    try:
        lp = log_path_for(real, create=False) if real is not None else None
    except OSError:
        lp = None
    lines = _tail_file(lp, log_lines)
    return {
        "pentest_id": pid,
        "configured": is_configured(pentest),
        "managed": managed,
        "state": state,
        "exit_code": exit_code,
        "pid": (t.proc.pid if t is not None and t.alive() and t.proc is not None else None),
        "started_at": t.started_at if t is not None else None,
        "healthy_at": t.healthy_at if t is not None else None,
        "health": {**_health_desc(c), "last_ok": last_ok, "last_error": last_error, "checked_at": checked_at},
        "config": {"start_cmd": c["start_cmd"], "stop_cmd": c["stop_cmd"], "cwd": c["cwd"],
                   "health_url": c["health_url"], "health_tcp": c["health_tcp"],
                   "ready_timeout": c["ready_timeout"], "env_keys": sorted(c["env"])},
        "log_path": str(lp) if lp is not None else None,
        "log": lines,
    }


async def start(pid: str, *, wait: bool = False) -> dict:
    """Start the pentest's target (idempotent: a running target is left alone). With ``wait`` the call returns
    once it is healthy / unhealthy (ready timeout) / exited. Raises ValueError when nothing is configured."""
    pentest = _pentest(pid)
    if pentest is None:
        raise LookupError("pentest not found")
    c = config_of(pentest)
    if not c["start_cmd"]:
        raise ValueError("no target_start_cmd is configured for this pentest")
    t = _get(pid)
    with t.lock:
        running = t.alive()
        if not running:
            from .state import _data_dir  # lazy

            cwd = c["cwd"] or _data_dir(pentest)
            if not Path(cwd).is_dir():
                raise ValueError(f"target_cwd does not exist: {cwd}")
            if c["health_url"] or c["health_tcp"]:
                pre_ok, _pre_err = _probe_blocking(c)
                if pre_ok:  # something that is NOT ours already answers the health endpoint
                    ep = _health_desc(c)["target"]
                    t.state, t.exit_code = EXITED, None
                    t.last_ok, t.checked_at = False, time.time()
                    t.last_error = (f"port already in use by another process: {ep} answered BEFORE the target "
                                    "was started, so it is not this target. Stop that process or change the "
                                    "target's port / health endpoint.")
                    t.ready.set()
                    raise ValueError(t.last_error)
            path = log_path_for(pentest)
            t.lines.clear()
            t.ready.clear()
            t.stopping = False
            t.cfg, t.log_path = c, path
            t.state, t.exit_code, t.healthy_at = STARTING, None, None
            t.last_ok = t.last_error = t.checked_at = None
            t.started_at = time.time()
            try:
                proc = _spawn(c, cwd, path)
            except OSError as exc:
                t.state, t.exit_code = EXITED, None
                t.last_error = f"failed to start: {type(exc).__name__}: {exc}"
                t.ready.set()
                raise ValueError(t.last_error) from exc
            t.proc = proc
            t.loop = asyncio.get_running_loop()
            threading.Thread(target=_pump, args=(t, proc, path), daemon=True, name=f"target-log-{pid}").start()
            threading.Thread(target=_waiter, args=(t, proc), daemon=True, name=f"target-wait-{pid}").start()
    if not running:
        if t.monitor is not None and not t.monitor.done():
            t.monitor.cancel()
        t.monitor = asyncio.create_task(_monitor(t, c))
    if wait:
        await _wait_ready(t, c["ready_timeout"] + 5)
    return await status(pid)


async def _wait_ready(t: _Target, timeout: float) -> None:
    deadline = time.monotonic() + timeout
    while not t.ready.is_set() and time.monotonic() < deadline:
        await asyncio.sleep(0.1)


async def stop(pid: str) -> dict:
    """Stop the target: run target_stop_cmd if configured, then kill whatever is left of the process tree."""
    t = _TARGETS.get(pid)
    if t is None:
        return await status(pid)
    pentest = _pentest(pid) or {"id": pid}
    c = t.cfg or config_of(pentest)
    with t.lock:
        t.stopping = True
        proc = t.proc
    if t.monitor is not None and not t.monitor.done():
        t.monitor.cancel()
    if c.get("stop_cmd"):
        try:
            from .state import _data_dir  # lazy

            await asyncio.to_thread(_run_stop_cmd, c, c.get("cwd") or _data_dir(pentest), t.log_path)
        except Exception:  # noqa: BLE001
            log.exception("target stop command failed (pentest=%s)", pid)
    if proc is not None and proc.poll() is None:
        if c.get("stop_cmd"):  # give a graceful stop_cmd a moment to bring the start command down
            end = time.monotonic() + _STOP_GRACE
            while proc.poll() is None and time.monotonic() < end:
                await asyncio.sleep(0.2)
        if proc.poll() is None:
            from .sandbox import kill_process_tree  # the shared cross-platform tree kill (run_shell's)

            await asyncio.to_thread(kill_process_tree, proc)
        try:
            await asyncio.to_thread(proc.wait, 10)
        except subprocess.TimeoutExpired:
            pass
    with t.lock:
        t.state = STOPPED
        t.exit_code = proc.returncode if proc is not None else None
    t.ready.set()
    return await status(pid)


def _run_stop_cmd(c: dict, cwd: str, path: Path | None) -> None:
    from .openai_adapter import scrub_env  # lazy
    from .operator_shell import _shell_argv

    env = scrub_env()
    env.update(c.get("env") or {})
    r = subprocess.run(_shell_argv(c["stop_cmd"]), cwd=cwd if Path(cwd).is_dir() else None, env=env,
                       stdin=subprocess.DEVNULL, capture_output=True, timeout=_STOP_CMD_TIMEOUT)
    if path is not None:
        try:
            with open(path, "ab") as fh:
                fh.write(f"\n===== [sonata] stop command: {c['stop_cmd']} → exit {r.returncode} =====\n".encode())
                fh.write((r.stdout or b"") + (r.stderr or b""))
        except OSError:
            pass


async def restart(pid: str, *, wait: bool = False) -> dict:
    await stop(pid)
    return await start(pid, wait=wait)


async def tail(pid: str, n: int = 100) -> list[str]:
    pentest = _pentest(pid)
    if pentest is None:
        return []
    return _tail_file(log_path_for(pentest, create=False), n)


async def forget(pid: str) -> None:
    """Pentest reset/delete hook: stop its target (if any) and drop the record."""
    if pid in _TARGETS:
        try:
            await stop(pid)
        finally:
            with _REG:
                _TARGETS.pop(pid, None)


async def shutdown() -> None:
    """App shutdown hook: stop every managed target."""
    for pid in list(_TARGETS):
        try:
            t = _TARGETS.get(pid)
            if t is not None and t.alive():
                await stop(pid)
        except Exception:  # noqa: BLE001
            log.exception("target stop on shutdown failed (pentest=%s)", pid)
