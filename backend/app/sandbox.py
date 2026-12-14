"""Execution sandbox (opt-in): WHERE an agent's / the operator's shell command actually runs.

Two executors behind one small interface:

* :class:`LocalExecutor` — today's behaviour, extracted verbatim from ``openai_adapter.run_shell``: the command
  runs on the HOST in the workspace, in its own process group (so it is killable as a tree), with the backend's
  provider credentials scrubbed from its environment (:func:`openai_adapter.scrub_env`).
* :class:`DockerExecutor` — the command runs inside ONE long-lived container per pentest
  (``docker run -d --name sonata-<pid> --init -v <workspace>:/workspace -w /workspace <image> sleep infinity``,
  then ``docker exec`` per command). Created lazily on the first command, reused while it runs, removed on
  pentest reset/delete and on app shutdown.

Per-pentest settings (``schemas.PentestBody``): ``sandbox`` = "off" (default → LocalExecutor, byte-for-byte the
old path) | "docker"; ``sandbox_image`` (default ``$SONATA_SANDBOX_IMAGE`` or ``kalilinux/kali-rolling``; see
``docker/sandbox/Dockerfile`` for a curated image); ``sandbox_network`` = "bridge" (default) | "none" | "host"
(Linux only).

FAIL CLOSED: if a pentest asks for the docker sandbox but Docker is unavailable (CLI missing, daemon down) the
command is REFUSED with an actionable error — it is never silently run on the host.

Hardening of the container: no ``--privileged``; ``--cap-drop ALL`` + the small :data:`SANDBOX_CAP_ADD` list;
``--security-opt no-new-privileges``; memory + pids limits; no host env (only the scrubbed proxy variables in
:data:`FORWARD_ENV` are forwarded, by NAME so values never appear in ``docker`` argv).

Kill semantics: killing the local ``docker exec`` client does NOT kill the process inside the container, so
every exec'd command runs as its own process group (``setsid``) whose id is written to
``/tmp/.sonata/<exec_id>.pid``; a kill sends SIGKILL to that whole group via a second ``docker exec``. Only if
that fails is the container itself restarted (last resort — it loses background processes) and the tool result
says so.

Note for the target lifecycle manager (``target_manager``): a target started from a start command still runs
on the HOST even when the sandbox is on — reach it from the container at ``host.docker.internal:<port>``
(added via ``--add-host host.docker.internal:host-gateway`` on the bridge network).

SANDBOXED WORKERS (the second half of this module): with the sandbox on, a native-runtime worker's agent CLI
(claude / copilot / codex / cursor-agent) runs INSIDE the same per-pentest container, through
``docker exec -i … setsid -w sh -c '<record pgid>; exec "$@"' sonata-cli <cli> <args…>`` — stdin/stdout stay
the SDK's JSON stream, the exit code is the CLI's, and teardown SIGKILLs the recorded process group in the
container (killing the local ``docker exec`` client alone would leave it running). How each runtime is pointed
at that argv is verified per SDK (see :data:`CLI_SPECS`).
The own-loop runtime is contained by :func:`own_loop_guard` (file tools confined to the mounted workspace,
network tools refused when the container has no network, the browser refused).
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import os
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

log = logging.getLogger("sandbox")

SANDBOX_MODES = ("off", "docker")
NETWORK_MODES = ("bridge", "none", "host")
DEFAULT_IMAGE = "kalilinux/kali-rolling"
CONTAINER_WORKSPACE = "/workspace"
CONTAINER_PREFIX = "sonata-"
# Capabilities re-added after `--cap-drop ALL` — deliberately tiny:
#   NET_RAW          raw/packet sockets: nmap SYN/OS scans, ping, traceroute, arping
#   NET_BIND_SERVICE bind ports < 1024 (a listener / callback server for a PoC)
SANDBOX_CAP_ADD: tuple[str, ...] = ("NET_RAW", "NET_BIND_SERVICE")
SANDBOX_MEMORY = os.environ.get("SONATA_SANDBOX_MEMORY", "4g")
SANDBOX_PIDS = os.environ.get("SONATA_SANDBOX_PIDS", "1024")
# Host env vars forwarded into a sandboxed command (by name; after scrub_env, so a credential-looking name is
# never forwarded). Everything else in the host env is meaningless (or harmful, e.g. a Windows PATH) in Linux.
FORWARD_ENV: tuple[str, ...] = ("HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy",
                                "PYTHONUNBUFFERED", "TERM", "LANG", "LC_ALL")
# ---- container hardening / resource settings (every `docker run` of a pentest sandbox) ----
# --init                       ALWAYS: a tiny PID-1 reaps zombies and forwards signals (agent CLIs fork shells).
# --cap-drop ALL + SANDBOX_CAP_ADD, --security-opt no-new-privileges, --memory SANDBOX_MEMORY,
# --pids-limit SANDBOX_PIDS    see the constants above.
# Read-only root filesystem: OFF by default (unverified that every agent CLI tolerates it). When on (pentest
# `sandbox_readonly_root: true`, or SONATA_SANDBOX_READONLY_ROOT=1) the container gets `--read-only` plus the
# writable tmpfs mounts below (/tmp and the CLI home, where the CLIs keep sessions/caches).
SANDBOX_READONLY_ROOT_DEFAULT = os.environ.get("SONATA_SANDBOX_READONLY_ROOT", "").strip().lower() in ("1", "true", "yes")
# The home directory the agent CLIs use INSIDE the container (credential files are mounted under it, and every
# CLI exec gets HOME=<this>). Matches the `sonata` user of docker/sandbox/Dockerfile's `worker` target.
SANDBOX_HOME = os.environ.get("SONATA_SANDBOX_HOME", "/home/sonata").rstrip("/") or "/home/sonata"
SANDBOX_TMPFS: tuple[str, ...] = ("/tmp:rw,exec,nosuid,size=1g,mode=1777",
                                  f"{SANDBOX_HOME}:rw,exec,nosuid,size=1g,mode=1777")
# Mount sources/targets that are NEVER allowed (docker socket / named pipe = root on the host). Checked on the
# final `docker run` argv by assert_safe_run_argv — there is no code path that adds them, this is the backstop.
FORBIDDEN_MOUNT_MARKERS: tuple[str, ...] = ("docker.sock", "docker_engine", "containerd.sock", "podman.sock")
_FORBIDDEN_MOUNT_SOURCES = ("/", "/var", "/run", "/var/run", "/etc", "/proc", "/sys", "/dev")
_PROBE_TIMEOUT = 5.0
_PROBE_RETRY_AFTER = 30.0  # a failed probe is re-tried after this long (the operator may start Docker)
_KILL_TIMEOUT = 10
_RESTART_TIMEOUT = 60

Runner = Callable[..., Any]  # subprocess.run-compatible
Spawner = Callable[..., Any]  # subprocess.Popen-compatible


class SandboxError(RuntimeError):
    """The sandbox cannot run this command (Docker unavailable, bad config, container start failed). The
    message is model/operator-facing and says what to do; the command was NOT run anywhere."""


def _scrub_env(env: dict[str, str] | None = None) -> dict[str, str]:
    from .openai_adapter import scrub_env  # lazy: openai_adapter imports this module

    return scrub_env(env)


# ---------------------------------------------------------------------------------------------------------
# host process-tree kill (shared: run_shell, the target lifecycle manager)
# ---------------------------------------------------------------------------------------------------------

def kill_process_tree(proc: Any) -> None:
    """Kill a child AND its whole process group/tree (so a backgrounded server started by the command dies
    too). Cross-platform: process-group signal on POSIX, taskkill /T on Windows. Best-effort."""
    token = getattr(proc, "sonata_wsl_token", None)
    if isinstance(token, str) and token:  # WSL: the Linux side is not a Windows child of the launcher
        from . import operator_shell as _osh
        _osh.wsl_kill_token(token)
    try:
        if os.name == "posix":
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        else:
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                           capture_output=True, timeout=10)
    except Exception:  # noqa: BLE001 — best-effort; fall back to a direct kill
        try:
            proc.kill()
        except Exception:  # noqa: BLE001
            pass


class Executor:
    """Where a shell command runs. ``spawn`` returns a Popen-like handle (``pid``/``poll()``/``returncode``/
    ``kill()``) whose output goes to ``stdout`` (a file object); ``kill`` kills it and everything it started."""

    is_sandbox = False
    label = "host"

    def spawn(self, cmd: str, *, cwd: str, stdout: Any, bash: str | None,
              powershell: str | None = None) -> Any:
        raise NotImplementedError

    def kill(self, proc: Any) -> None:
        raise NotImplementedError

    def to_container(self, text: str) -> str:
        return text

    def to_host(self, text: str) -> str:
        return text


class LocalExecutor(Executor):
    """Today's behaviour: run on the host (extracted unchanged from openai_adapter.run_shell)."""

    def __init__(self, popen: Spawner | None = None) -> None:
        self._popen = popen or subprocess.Popen

    def spawn(self, cmd: str, *, cwd: str, stdout: Any, bash: str | None,
              powershell: str | None = None) -> Any:
        # scrubbed env: the backend's provider keys must not be readable via `env` in the agent shell
        kw: dict = dict(cwd=cwd, stdout=stdout, stderr=subprocess.STDOUT,
                        stdin=subprocess.DEVNULL, env=_scrub_env())
        if os.name == "posix":
            kw["start_new_session"] = True  # own process group → killable as a tree
        else:
            kw["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
        if powershell:  # Windows PowerShell / pwsh: -Command runs the string, no profile, non-interactive
            return self._popen([powershell, "-NoProfile", "-NonInteractive", "-Command", cmd], **kw)
        if bash:  # POSIX shell: bash-isms + `cmd &` backgrounding work
            from . import operator_shell as _osh
            if os.name == "nt" and _osh.is_wsl_launcher(bash):
                # WSL: proper launcher form + cwd, proxy vars forwarded via WSLENV, and the Linux process
                # group recorded under a token so stop can kill it (it is not a Windows child of wsl.exe).
                token = uuid.uuid4().hex
                kw["env"] = _osh.wsl_env(kw["env"])
                proc = self._popen(_osh.wsl_argv(bash, cmd, cwd, token), **kw)
                try:
                    proc.sonata_wsl_token = token
                except Exception:  # noqa: BLE001
                    pass
                return proc
            return self._popen([bash, "-lc", cmd], **kw)
        return self._popen(cmd, shell=True, **kw)

    def kill(self, proc: Any) -> None:
        kill_process_tree(proc)


LOCAL = LocalExecutor()


# ---------------------------------------------------------------------------------------------------------
# Docker
# ---------------------------------------------------------------------------------------------------------

_AVAIL: dict[str, Any] = {"ok": None, "at": 0.0, "detail": ""}
_AVAIL_LOCK = threading.Lock()


def container_cli() -> str:
    """The container CLI sonata drives: `docker` (default) or `$SONATA_CONTAINER_CLI` (e.g. `podman`, whose CLI
    accepts the same run/exec/inspect/rm flags). Always the CLI of the OS sonata itself runs on: a Windows
    backend uses Docker for Windows, a Linux backend (also one started inside WSL) uses that Linux's engine —
    sonata never bridges to another OS's daemon."""
    return (os.environ.get("SONATA_CONTAINER_CLI") or "").strip() or "docker"


def host_os() -> str:
    """'windows' | 'linux' | 'macos' | the raw platform — what the UI shows next to the isolation choice."""
    if os.name == "nt":
        return "windows"
    if sys.platform.startswith("linux"):
        return "linux"
    return "macos" if sys.platform == "darwin" else sys.platform


def _docker_bin() -> str | None:
    return shutil.which(container_cli())


def _missing_cli_detail() -> str:
    cli = container_cli()
    if os.name == "nt":
        return (f"the `{cli}` CLI is not on PATH of this Windows host — sonata uses the Docker of the OS it runs "
                "on (install Docker Desktop), or start sonata inside WSL/Linux to use the Docker engine there")
    return f"the `{cli}` CLI is not on PATH"


def available(run: Runner | None = None, *, docker: str | None = None, refresh: bool = False) -> bool:
    """True when the docker CLI exists AND its daemon answers (`docker version`). Probed ONCE and cached (a
    failed probe is retried after _PROBE_RETRY_AFTER s, so starting Docker Desktop later is picked up)."""
    with _AVAIL_LOCK:
        ok, at = _AVAIL["ok"], _AVAIL["at"]
        if not refresh and ok is True:
            return True
        if not refresh and ok is False and time.monotonic() - at < _PROBE_RETRY_AFTER:
            return False
        docker = docker or _docker_bin()
        if docker is None:
            _AVAIL.update(ok=False, at=time.monotonic(), detail=_missing_cli_detail())
            return False
        try:
            r = (run or subprocess.run)([docker, "version", "--format", "{{.Server.Version}}"],
                                        capture_output=True, text=True, timeout=_PROBE_TIMEOUT,
                                        env=_scrub_env())
            good = r.returncode == 0 and bool((r.stdout or "").strip())
            detail = "" if good else ((r.stderr or r.stdout or "").strip()[:300] or "docker daemon not reachable")
        except (OSError, subprocess.TimeoutExpired) as exc:
            good, detail = False, f"`docker version` failed: {type(exc).__name__}: {exc}"
        _AVAIL.update(ok=good, at=time.monotonic(), detail=detail)
        return good


def unavailable_reason() -> str:
    return str(_AVAIL.get("detail") or "Docker is not available")


def _reset_probe_cache() -> None:  # tests
    _AVAIL.update(ok=None, at=0.0, detail="")


def container_name(pid: str) -> str:
    safe = re.sub(r"[^a-zA-Z0-9_.-]", "-", str(pid or "unscoped"))
    return CONTAINER_PREFIX + safe


def _norm(p: str) -> str:
    return os.path.normpath(os.path.abspath(p))


class DockerProc:
    """Popen-like handle for one `docker exec` (the local client process) + its in-container exec id."""

    def __init__(self, popen: Any, exec_id: str) -> None:
        self._p = popen
        self.exec_id = exec_id
        self.kill_note: str | None = None  # set when the kill had to restart the container

    @property
    def pid(self) -> int:
        return self._p.pid

    @property
    def returncode(self) -> int | None:
        return self._p.returncode

    def poll(self) -> int | None:
        return self._p.poll()

    def wait(self, timeout: float | None = None) -> int:
        return self._p.wait(timeout=timeout)

    def kill(self) -> None:
        self._p.kill()


class DockerExecutor(Executor):
    """One long-lived container per pentest; commands run via `docker exec`. ``run``/``popen`` are injectable
    (tests use fakes — no Docker needed)."""

    is_sandbox = True

    def __init__(self, pentest_id: str, workspace: str, *, image: str | None = None, network: str | None = None,
                 run: Runner | None = None, popen: Spawner | None = None, docker: str | None = None,
                 platform: str | None = None, readonly_root: bool | None = None,
                 home: str | os.PathLike | None = None, environ: dict[str, str] | None = None) -> None:
        self.pentest_id = str(pentest_id)
        self.workspace = _norm(workspace)
        self.image = (image or "").strip() or os.environ.get("SONATA_SANDBOX_IMAGE", "").strip() or DEFAULT_IMAGE
        self.network = (network or "bridge").strip().lower() or "bridge"
        self.name = container_name(self.pentest_id)
        self.label = f"docker container {self.name}"
        self._run = run or subprocess.run
        self._popen = popen or subprocess.Popen
        self._docker = docker
        self._platform = platform or sys.platform
        self.readonly_root = SANDBOX_READONLY_ROOT_DEFAULT if readonly_root is None else bool(readonly_root)
        self._home = Path(home) if home is not None else None  # host home (credential sources); injectable
        self._environ = environ  # env for the credential-mount overrides (tests); None = os.environ
        self._cred_runtimes: set[str] = set()  # native runtimes whose credential files this container mounts
        self._ready = False
        self._lock = threading.Lock()

    # ---- config / availability ----
    def config_key(self) -> tuple:
        return (self.workspace, self.image, self.network, self.readonly_root)

    def host_home(self) -> Path:
        return self._home if self._home is not None else Path.home()

    def credential_mounts(self) -> list[tuple[str, str]]:
        """(host file, container path) READ-ONLY credential mounts for the runtimes registered so far."""
        out: list[tuple[str, str]] = []
        for rt in sorted(self._cred_runtimes):
            out += credential_mounts(rt, home=self.host_home(), environ=self._environ)
        return list(dict.fromkeys(out))

    def config_label(self) -> str:
        """Short hash of everything `docker run` bakes into the container (a running container whose label
        differs is replaced, e.g. when a new runtime's credential mount is needed)."""
        raw = "|".join([self.workspace, self.image, self.network, str(self.readonly_root),
                        *[f"{h}>{c}" for h, c in self.credential_mounts()]])
        return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()[:16]

    def _bin(self) -> str:
        d = self._docker or _docker_bin()
        if not d:
            raise SandboxError(self._unavailable_msg(_missing_cli_detail()))
        return d

    def _unavailable_msg(self, why: str) -> str:
        return (f"REFUSED: this pentest has the Docker execution sandbox ON, but Docker is unavailable ({why}). "
                "The command was NOT run (the sandbox fails closed — it never falls back to the host). Fix: "
                "install/start Docker (Docker Desktop on Windows/macOS, the docker engine on Linux) so "
                "`docker version` works for the user running sonata, OR turn the pentest's sandbox setting "
                "to 'off' to run commands on the host.")

    def _check(self) -> None:
        if self.network not in NETWORK_MODES:
            raise SandboxError(f"REFUSED: invalid sandbox_network '{self.network}' (use one of "
                               f"{', '.join(NETWORK_MODES)}). The command was NOT run.")
        if self.network == "host" and not self._platform.startswith("linux"):
            raise SandboxError("REFUSED: sandbox_network='host' is only supported on a Linux host (Docker "
                               "Desktop's 'host' network is the VM, not your machine). Use 'bridge' and reach "
                               "host services at host.docker.internal. The command was NOT run.")
        if not available(self._run, docker=self._docker):
            raise SandboxError(self._unavailable_msg(unavailable_reason()))

    # ---- container lifecycle ----
    def run_argv(self) -> list[str]:
        """The `docker run` argv that creates this pentest's sandbox container."""
        argv = [self._bin(), "run", "-d", "--name", self.name, "--init",
                "--label", f"sonata.pentest={self.pentest_id}",
                "--cap-drop", "ALL"]
        for cap in SANDBOX_CAP_ADD:
            argv += ["--cap-add", cap]
        argv += ["--security-opt", "no-new-privileges",
                 "--memory", str(SANDBOX_MEMORY), "--pids-limit", str(SANDBOX_PIDS),
                 "--network", self.network]
        if self.network == "bridge":
            argv += ["--add-host", "host.docker.internal:host-gateway"]
        argv += ["--label", f"sonata.config={self.config_label()}"]
        if self.readonly_root:
            argv.append("--read-only")
            for t in SANDBOX_TMPFS:
                argv += ["--tmpfs", t]
        # The workspace is the ONLY writable bind mount; credential files are read-only (assert_safe_run_argv).
        argv += ["-v", f"{self.workspace}:{CONTAINER_WORKSPACE}"]
        for host, cont in self.credential_mounts():
            argv += ["-v", f"{host}:{cont}:ro"]
        argv += ["-w", CONTAINER_WORKSPACE, self.image, "sleep", "infinity"]
        assert_safe_run_argv(argv, self.workspace, home=self.host_home())
        return argv

    def _docker_run(self, args: list[str], timeout: float = 120) -> Any:
        return self._run([self._bin(), *args], capture_output=True, text=True, timeout=timeout, env=_scrub_env())

    def ensure(self) -> None:
        """Create the container lazily (or reuse it when it is already running with the same image/network).
        Raises SandboxError on failure. Thread-safe."""
        with self._lock:
            if self._ready:
                return
            self._check()
            try:
                r = self._docker_run(["inspect", "-f", "{{.State.Running}}|{{.Config.Image}}|"
                                      "{{.HostConfig.NetworkMode}}|{{index .Config.Labels \"sonata.config\"}}",
                                      self.name], timeout=30)
                if r.returncode == 0:
                    running, image, net, cfg = ((r.stdout or "").strip().split("|") + ["", "", "", ""])[:4]
                    if (running == "true" and image == self.image and net == self.network
                            and cfg == self.config_label()):
                        self._ready = True
                        return
                    # stale (stopped, or created with another image/network): replace it
                    self._docker_run(["rm", "-f", self.name], timeout=60)
                c = self._run(self.run_argv(), capture_output=True, text=True, timeout=600, env=_scrub_env())
            except subprocess.TimeoutExpired as exc:
                raise SandboxError(f"REFUSED: creating the sandbox container timed out ({exc.timeout}s — first "
                                   f"use pulls the image '{self.image}'; pull it yourself with `docker pull "
                                   f"{self.image}` and retry). The command was NOT run.") from exc
            except OSError as exc:
                raise SandboxError(self._unavailable_msg(f"{type(exc).__name__}: {exc}")) from exc
            if c.returncode != 0:
                err = (c.stderr or c.stdout or "").strip()[:600]
                raise SandboxError(f"REFUSED: could not start the sandbox container {self.name} from image "
                                   f"'{self.image}': {err or 'docker run failed'}. The command was NOT run.")
            self._ready = True
            log.info("sandbox container %s started (image=%s network=%s)", self.name, self.image, self.network)

    def remove(self) -> bool:
        """Stop + remove the container (idempotent). True if docker accepted the removal."""
        with self._lock:
            self._ready = False
            try:
                r = self._docker_run(["rm", "-f", self.name], timeout=60)
                return r.returncode == 0
            except (OSError, subprocess.TimeoutExpired, SandboxError):
                return False

    # ---- path translation ----
    def container_cwd(self, cwd: str | None) -> str:
        if not cwd:
            return CONTAINER_WORKSPACE
        c = _norm(cwd)
        ws = self.workspace
        same = (c.lower() == ws.lower()) if os.name == "nt" else (c == ws)
        if same:
            return CONTAINER_WORKSPACE
        rel = None
        try:
            rel = os.path.relpath(c, ws)
        except ValueError:  # different drive on Windows
            rel = None
        if rel is None or rel.startswith(".."):
            return CONTAINER_WORKSPACE
        return CONTAINER_WORKSPACE + "/" + rel.replace("\\", "/")

    def _host_variants(self) -> list[str]:
        ws = self.workspace
        out = {ws, ws.replace("\\", "/")}
        return sorted(out, key=len, reverse=True)

    def to_container(self, text: str) -> str:
        """Rewrite host workspace paths in a command to their /workspace equivalent (backslashes after the
        prefix become '/')."""
        if not text:
            return text
        for host in self._host_variants():
            flags = re.IGNORECASE if os.name == "nt" or re.match(r"^[A-Za-z]:", host) else 0
            pat = re.compile(re.escape(host) + r"(?P<rest>[\\/][^\s'\"`;|&<>]*)?", flags)
            text = pat.sub(lambda m: CONTAINER_WORKSPACE + (m.group("rest") or "").replace("\\", "/"), text)
        return text

    def to_host(self, text: str) -> str:
        """Rewrite /workspace paths in command output back to the host workspace path (so a path the agent
        sees is one its file tools can open)."""
        if not text or CONTAINER_WORKSPACE not in text:
            return text
        ws = self.workspace.replace("\\", "/") if os.name == "nt" else self.workspace
        return re.sub(r"(?<![\w./-])" + re.escape(CONTAINER_WORKSPACE) + r"(?![\w-])", lambda _m: ws, text)

    # ---- exec ----
    def exec_argv(self, cmd: str, cwd: str | None = None,
                  extra_env: dict[str, str] | None = None) -> tuple[list[str], dict[str, str], str]:
        """(argv, client_env, exec_id) for one `docker exec` of `cmd`. Ensures the container first. The command
        runs as its own process group (setsid) and records its pgid so :meth:`kill_exec` can kill the tree."""
        self.ensure()
        exec_id = uuid.uuid4().hex[:12]
        # The client env is the scrubbed host env (+ extra_env, scrubbed too — a *_TOKEN never gets through);
        # only FORWARD_ENV + extra_env NAMES are passed into the container.
        env = _scrub_env({**_scrub_env(), **(extra_env or {})})
        names = list(dict.fromkeys(k for k in (*FORWARD_ENV, *(extra_env or {})) if k in env))
        argv = [self._bin(), "exec", "-w", self.container_cwd(cwd)]
        for k in names:
            argv += ["-e", k]  # by NAME: the value comes from the client env, never from argv
        wrapper = ('mkdir -p /tmp/.sonata && echo $$ > /tmp/.sonata/' + exec_id + '.pid && exec bash -lc "$1"')
        argv += [self.name, "setsid", "-w", "bash", "-c", wrapper, "sonata-exec", self.to_container(cmd)]
        return argv, env, exec_id

    def spawn(self, cmd: str, *, cwd: str, stdout: Any, bash: str | None = None,
              powershell: str | None = None) -> DockerProc:
        if powershell:  # the sandbox image is Linux — PowerShell is a host-only tool (disabled in isolation)
            raise SandboxError("PowerShell is not available inside the Linux execution sandbox")
        argv, env, exec_id = self.exec_argv(cmd, cwd)
        kw: dict = dict(stdout=stdout, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, env=env)
        if os.name == "posix":
            kw["start_new_session"] = True
        else:
            kw["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
        try:
            p = self._popen(argv, **kw)
        except OSError as exc:
            raise SandboxError(self._unavailable_msg(f"{type(exc).__name__}: {exc}")) from exc
        return DockerProc(p, exec_id)

    def kill_exec(self, exec_id: str) -> str | None:
        """SIGKILL the exec'd command's process group inside the container. On failure, restart the container
        (last resort). Returns a note for the tool result when the restart fallback was used.

        `kill -KILL -<pgid>`, not `kill -9 -- -<pgid>`: dash (`sh` on Debian / Ubuntu / Kali images) rejects the
        `--`, so that form silently killed nothing and the liveness check then passed for the same reason."""
        script = (f'f=/tmp/.sonata/{exec_id}.pid; [ -f "$f" ] || exit 0; p=$(cat "$f"); '
                  'kill -KILL -"$p" 2>/dev/null; sleep 0.2; '
                  'if kill -0 -"$p" 2>/dev/null; then exit 1; fi; rm -f "$f"; exit 0')
        try:
            r = self._docker_run(["exec", self.name, "sh", "-c", script], timeout=_KILL_TIMEOUT)
            if r.returncode == 0:
                return None
            why = (r.stderr or r.stdout or "").strip()[:200] or f"exit {r.returncode}"
        except (OSError, subprocess.TimeoutExpired, SandboxError) as exc:
            why = f"{type(exc).__name__}: {exc}"
        try:
            rr = self._docker_run(["restart", "-t", "2", self.name], timeout=_RESTART_TIMEOUT)
            if rr.returncode == 0:
                return (f"[sandbox] the command's process group could not be killed inside {self.name} ({why}); "
                        "the sandbox container was RESTARTED as a last resort — any background processes you "
                        "started in it are gone (files in /workspace are kept).")
            rwhy = (rr.stderr or rr.stdout or "").strip()[:200]
        except (OSError, subprocess.TimeoutExpired, SandboxError) as exc:
            rwhy = f"{type(exc).__name__}: {exc}"
        with self._lock:
            self._ready = False  # re-inspect (and recreate if needed) on the next command
        return (f"[sandbox] the command could not be killed inside {self.name} ({why}) and restarting the "
                f"container failed too ({rwhy}); it may still be running — check `docker ps`.")

    def kill(self, proc: Any) -> None:
        exec_id = getattr(proc, "exec_id", None)
        note = self.kill_exec(exec_id) if exec_id else None
        if note and isinstance(proc, DockerProc):
            proc.kill_note = note
        try:
            proc.kill()  # the local `docker exec` client
        except Exception:  # noqa: BLE001
            pass

    # ---- native agent CLIs inside the container (sandboxed workers) ----
    def ensure_worker(self, runtime: str) -> None:
        """Ensure the container exists WITH `runtime`'s read-only credential mounts. Mounts are fixed at `docker
        run` time, so the first worker of a runtime that needs a new mount REPLACES a running container (its
        background processes are lost; /workspace is kept) — logged. Raises SandboxError (fail closed)."""
        with self._lock:
            if runtime not in self._cred_runtimes:
                before = self.config_label()
                self._cred_runtimes.add(runtime)
                if self._ready and self.config_label() != before:
                    log.warning("sandbox %s: recreating the container to add %s credential mounts", self.name, runtime)
                    self._ready = False
        self.ensure()

    def cli_exec_argv(self, runtime: str, cli_argv: list[str], cwd: str | None = None,
                      env: dict[str, str] | None = None, exec_id: str | None = None) -> tuple[list[str], str]:
        """(docker argv, exec_id) that runs an agent CLI inside the container: `-i` keeps stdin open (the SDKs
        speak JSON over stdio), the CLI runs as its own process group whose id is recorded for kill_exec, and
        its exit code is docker exec's. Env crosses by NAME only: FORWARD_ENV + this runtime's credential /
        SDK-control variables (:func:`cli_env_names`); every other host variable stays outside. Host
        workspace paths in the CLI's arguments are rewritten to /workspace. Does NOT ensure the container."""
        exec_id = exec_id or uuid.uuid4().hex[:12]
        argv = [self._bin(), "exec", "-i", "-w", self.container_cwd(cwd), "-e", f"HOME={SANDBOX_HOME}"]
        if env is None:  # the docker client gets os.environ (quarantined) + this runtime's own key(s)
            from . import envguard

            env = {**os.environ, **envguard.runtime_auth(runtime)}
        for k in cli_env_names(runtime, env):
            argv += ["-e", k]
        wrapper = ('mkdir -p /tmp/.sonata && echo $$ > /tmp/.sonata/' + exec_id + '.pid && exec "$@"')
        argv += [self.name, "setsid", "-w", "sh", "-c", wrapper, "sonata-cli",
                 *[self.to_container(str(a)) for a in cli_argv]]
        return argv, exec_id

    def status(self) -> dict:
        """Container state for the API: {name, state: absent|running|exited, image, network, started_at}."""
        out = {"name": self.name, "state": "absent", "image": self.image, "network": self.network, "started_at": None}
        try:
            r = self._docker_run(["inspect", "-f", "{{.State.Status}}|{{.Config.Image}}|{{.HostConfig.NetworkMode}}|"
                                  "{{.State.StartedAt}}", self.name], timeout=_PROBE_TIMEOUT)
        except (OSError, subprocess.TimeoutExpired, SandboxError):
            return out
        if r.returncode != 0:
            return out
        st, image, net, started = ((r.stdout or "").strip().split("|") + ["", "", "", ""])[:4]
        out.update(state="running" if st == "running" else "exited", image=image or self.image,
                   network=net or self.network, started_at=started or None)
        return out


# ---------------------------------------------------------------------------------------------------------
# mount safety + per-runtime CLI specs (credentials, env)
# ---------------------------------------------------------------------------------------------------------

_DST_RE = re.compile(r":(/[^:]*)(?::(ro|rw))?$")


def assert_safe_run_argv(argv: list[str], workspace: str, *, home: str | os.PathLike | None = None) -> None:
    """Backstop on the final `docker run` argv: never the docker socket / named pipe, never --privileged or a
    host namespace, never a bind of a system dir or the whole home dir, and the workspace is the ONLY writable
    bind mount (everything else must be `:ro`). Raises SandboxError."""
    ws = _norm(workspace)
    home_n = _norm(str(home)) if home else None
    for i, a in enumerate(argv):
        low = str(a).lower()
        if any(m in low for m in FORBIDDEN_MOUNT_MARKERS):
            raise SandboxError(f"REFUSED: the sandbox never mounts the container runtime socket ({a!r}).")
        if low in ("--privileged",) or low.startswith(("--pid=host", "--ipc=host", "--userns=host", "--uts=host")):
            raise SandboxError(f"REFUSED: forbidden docker run flag {a!r}.")
        if a in ("--pid", "--ipc", "--userns", "--uts") and i + 1 < len(argv) and argv[i + 1] == "host":
            raise SandboxError(f"REFUSED: forbidden docker run flag {a} host.")
        if a == "--mount":
            raise SandboxError("REFUSED: the sandbox builds -v mounts only (no --mount).")
        if a in ("-v", "--volume") and i + 1 < len(argv):
            spec = str(argv[i + 1])
            m = _DST_RE.search(spec)
            if not m:
                raise SandboxError(f"REFUSED: unparseable mount {spec!r}.")
            src, dst, mode = spec[:m.start()], m.group(1), m.group(2)
            src_n = _norm(src) if src else ""
            if src.replace("\\", "/").rstrip("/") in _FORBIDDEN_MOUNT_SOURCES or (home_n and src_n == home_n):
                raise SandboxError(f"REFUSED: the sandbox never mounts {src!r} (system dir / whole home dir).")
            if dst == CONTAINER_WORKSPACE:
                same = (src_n.lower() == ws.lower()) if os.name == "nt" else (src_n == ws)
                if not same:
                    raise SandboxError(f"REFUSED: only the pentest workspace may be mounted at {CONTAINER_WORKSPACE}.")
            elif mode != "ro":
                raise SandboxError(f"REFUSED: mount {spec!r} must be read-only (the workspace is the only "
                                   "writable bind mount).")


@dataclass(frozen=True)
class CliSpec:
    """How one native runtime's agent CLI runs inside the container.

    cmd          the executable name INSIDE the container (installed by docker/sandbox/Dockerfile `worker`).
    cred_files   auth files relative to the HOST home, bind-mounted READ-ONLY at the same relative path under
                 SANDBOX_HOME — only files that exist on the host; never a directory, never the home itself.
    env          API-key / token variables forwarded (by name) into THIS runtime's exec only.
    env_prefixes SDK-managed control variables (forwarded by name, same runtime only).
    """

    cmd: str
    cred_files: tuple[str, ...] = ()
    env: tuple[str, ...] = ()
    env_prefixes: tuple[str, ...] = ()


# Defaults — each mount is overridable per runtime: SONATA_SANDBOX_CREDS_<RUNTIME>=<rel>[,<rel>…] or "none";
# SONATA_SANDBOX_CREDS=none disables every credential mount (then authenticate via the env variables only).
CLI_SPECS: dict[str, CliSpec] = {
    # ~/.claude/.credentials.json (and ~/.claude.json, config+state the CLI rewrites → NOT mounted by default):
    # verified in claude_agent_sdk/_internal/session_resume.py::_copy_auth_files. ANTHROPIC_API_KEY: same file.
    # ENABLE_TOOL_SEARCH / ANTHROPIC_BASE_URL: set by build_options (tools loaded up front; an Anthropic-compatible
    # gateway). Not forwarding them made a containerized worker defer its tools and ignore a gateway.
    "claude": CliSpec("claude", (".claude/.credentials.json",),
                      ("ANTHROPIC_API_KEY", "ANTHROPIC_BASE_URL", "ENABLE_TOOL_SEARCH"),
                      ("CLAUDE_CODE_", "CLAUDE_AGENT_SDK_")),
    # ~/.codex is the codex home (openai_codex/client.py::default_codex_home). The `auth.json` file name inside
    # it is UNVERIFIED here (not in the SDK sources) — override with SONATA_SANDBOX_CREDS_CODEX if it differs.
    "codex": CliSpec("codex", (".codex/auth.json",), ("OPENAI_API_KEY",), ("CODEX_",)),
    # Copilot: COPILOT_GITHUB_TOKEN / GH_TOKEN / GITHUB_TOKEN are the documented env tokens (copilot/client.py,
    # CopilotClient.__init__ docstring). ~/.copilot holds session state + login, but which file carries the
    # login is not verifiable here (it may be the OS keychain) → no default file mount; use a token env var.
    "copilot": CliSpec("copilot", (), ("COPILOT_GITHUB_TOKEN", "GH_TOKEN", "GITHUB_TOKEN"), ("COPILOT_",)),
    # Cursor: CURSOR_API_KEY is what cursor_adapter sets for headless auth. Its on-disk login is not
    # verifiable here → no default file mount.
    "cursor": CliSpec("cursor-agent", (), ("CURSOR_API_KEY",), ()),
}
# Host-path variables that are meaningless (or misleading) inside the Linux container — never forwarded.
_ENV_DENY = frozenset({"CODEX_HOME", "COPILOT_HOME", "COPILOT_CLI_PATH", "CLAUDE_CONFIG_DIR",
                       "CLAUDE_CODE_GIT_BASH_PATH"})
_WIN_PATH_RE = re.compile(r"^[A-Za-z]:[\\/]")


def credential_mounts(runtime: str, *, home: str | os.PathLike | None = None,
                      environ: dict[str, str] | None = None) -> list[tuple[str, str]]:
    """(host path, container path) read-only credential mounts for `runtime` (existing host FILES only)."""
    spec = CLI_SPECS.get(runtime)
    if spec is None:
        return []
    env = os.environ if environ is None else environ
    if str(env.get("SONATA_SANDBOX_CREDS", "")).strip().lower() == "none":
        return []
    override = env.get(f"SONATA_SANDBOX_CREDS_{runtime.upper()}")
    rels: tuple[str, ...] = spec.cred_files
    if override is not None:
        rels = () if override.strip().lower() in ("", "none") else tuple(x.strip() for x in override.split(","))
    h = Path(home) if home is not None else Path.home()
    out: list[tuple[str, str]] = []
    for rel in rels:
        r = rel.replace("\\", "/").strip().lstrip("/")
        parts = [p for p in r.split("/") if p]
        if not parts or any(p in (".", "..") for p in parts) or any(m in r.lower() for m in FORBIDDEN_MOUNT_MARKERS):
            log.warning("sandbox: ignoring unsafe credential mount %r for %s", rel, runtime)
            continue
        src = h.joinpath(*parts)
        if src.is_file():  # files only — a directory (or the home itself) is never mounted
            out.append((str(src), SANDBOX_HOME + "/" + "/".join(parts)))
    return out


def cli_env_names(runtime: str, env: dict[str, str] | Any) -> list[str]:
    """Env variable NAMES forwarded into `runtime`'s CLI exec (values come from the docker client env)."""
    spec = CLI_SPECS.get(runtime) or CliSpec("")
    names: list[str] = [k for k in FORWARD_ENV if k in env]
    names += [k for k in spec.env if env.get(k)]
    names += sorted(k for k in env if spec.env_prefixes and k.startswith(spec.env_prefixes))
    return [k for k in dict.fromkeys(names)
            if k not in _ENV_DENY and not _WIN_PATH_RE.match(str(env.get(k, "")))]


# ---------------------------------------------------------------------------------------------------------
# registry (one executor per pentest)
# ---------------------------------------------------------------------------------------------------------

_SANDBOXES: dict[str, DockerExecutor] = {}
_REG_LOCK = threading.Lock()


def mode_of(pentest: dict | None) -> str:
    m = str((pentest or {}).get("sandbox") or "off").strip().lower()
    return m if m in SANDBOX_MODES else "off"


def enabled(pentest: dict | None) -> bool:
    return mode_of(pentest) == "docker"


def executor_for_pentest(pentest: dict | None, *, factory: Callable[..., DockerExecutor] | None = None) -> Executor:
    """LOCAL unless this pentest opted into the docker sandbox. The DockerExecutor is cached per pentest and
    replaced when its image/network/workspace setting changes."""
    if not enabled(pentest):
        return LOCAL
    from .state import _data_dir  # lazy

    pid = str(pentest.get("id") or "unscoped")
    ro = pentest.get("sandbox_readonly_root")
    kw = {} if ro is None else {"readonly_root": bool(ro)}
    ex = (factory or DockerExecutor)(pid, _data_dir(pentest), image=pentest.get("sandbox_image"),
                                     network=pentest.get("sandbox_network"), **kw)
    with _REG_LOCK:
        cur = _SANDBOXES.get(pid)
        if cur is not None and cur.config_key() == ex.config_key():
            return cur
        _SANDBOXES[pid] = ex
        return ex


def executor_for(pentest_id: str | None) -> Executor:
    if not pentest_id:
        return LOCAL
    from .state import PENTESTS  # lazy

    return executor_for_pentest(PENTESTS.get(pentest_id))


def remove_sync(pentest_id: str) -> bool:
    """Remove this pentest's sandbox container, if one was ever used in this process. No docker call (and no
    effect) for a pentest that never ran sandboxed."""
    with _REG_LOCK:
        ex = _SANDBOXES.pop(str(pentest_id), None)
    return ex.remove() if ex is not None else False


async def remove(pentest_id: str) -> bool:
    """Pentest reset/delete hook: stop + remove its sandbox container."""
    with _REG_LOCK:
        known = str(pentest_id) in _SANDBOXES
    if not known:
        return False
    return await asyncio.to_thread(remove_sync, pentest_id)


async def shutdown() -> None:
    """App shutdown hook: remove every sandbox container this process created/used."""
    with _REG_LOCK:
        pids = list(_SANDBOXES)
    for pid in pids:
        try:
            await asyncio.to_thread(remove_sync, pid)
        except Exception:  # noqa: BLE001
            log.exception("sandbox cleanup failed (pentest=%s)", pid)


# ---------------------------------------------------------------------------------------------------------
# sandboxed workers: the per-launch plan, the CLI wrapper, worker visibility
# ---------------------------------------------------------------------------------------------------------

def strict(pentest: dict | None) -> bool:
    return bool((pentest or {}).get("sandbox_strict"))


def network_of(pentest: dict | None) -> str:
    return str((pentest or {}).get("sandbox_network") or "bridge").strip().lower() or "bridge"


def bridge_host(network: str) -> str:
    """Host name a containerized helper uses to reach the sonata API (the Codex/Cursor tool bridge)."""
    return "127.0.0.1" if network == "host" else "host.docker.internal"


# Runtimes whose platform tools go through sonata's HTTP tool bridge (a helper script POSTs to the backend).
BRIDGE_RUNTIMES = ("codex", "cursor")


def _backend_loopback_only() -> bool:
    try:
        from . import auth

        return bool(auth.is_loopback_host(auth._S.host))
    except Exception:  # noqa: BLE001
        return True


def _inside(path: str | None, root: str) -> bool:
    if not path:
        return True
    try:
        p, r = Path(path).resolve(), Path(root).resolve()
    except (OSError, RuntimeError):
        return False
    return p == r or r in p.parents


def _not_containerizable(pentest: dict, runtime: str, cwd: str | None,
                         environ: dict[str, str] | None = None) -> str | None:
    """Why this native-runtime worker cannot run inside the container (None = it can)."""
    env = os.environ if environ is None else environ
    if runtime not in CLI_SPECS:
        return f"the '{runtime}' runtime has no in-container launch path"
    for var in ("SONATA_SANDBOX_NATIVE", f"SONATA_SANDBOX_NATIVE_{runtime.upper()}"):
        if str(env.get(var, "")).strip().lower() in ("0", "off", "false", "no"):
            return f"in-container launch is disabled by {var}"
    if network_of(pentest) == "none":
        return ("sandbox_network='none' leaves the agent CLI no route to its model provider or to sonata's "
                "tool bridge")
    from .state import _data_dir  # lazy

    if cwd and not _inside(cwd, _data_dir(pentest)):
        return "its working directory is outside the mounted pentest workspace"
    if (runtime in BRIDGE_RUNTIMES and network_of(pentest) == "bridge" and sys.platform.startswith("linux")
            and _backend_loopback_only()):
        # A Linux Docker engine maps host.docker.internal to the docker0 gateway, which does NOT reach a backend
        # bound to 127.0.0.1 (Docker Desktop forwards it; the Linux engine does not). Said up front instead of a
        # worker whose every platform tool call fails.
        return ("its tool bridge cannot reach sonata from the container: on a Linux Docker engine "
                "host.docker.internal does not reach a backend bound to 127.0.0.1 (use sandbox_network='host', "
                "or the claude / copilot runtimes, which need no bridge)")
    return None


@dataclass
class WorkerPlan:
    """Where a worker's effects happen. `note` is operator-facing ('' = nothing to say); `refusal` is set when
    the pentest is `sandbox_strict` and this worker cannot be containerized (fail closed: do not launch)."""

    runtime: str
    enabled: bool
    containerized: bool
    note: str = ""
    refusal: str | None = None


def worker_plan(pentest: dict | None, runtime: str | None, cwd: str | None = None, *,
                environ: dict[str, str] | None = None) -> WorkerPlan:
    rt = (runtime or "claude").strip().lower() or "claude"
    if not enabled(pentest):
        return WorkerPlan(rt, False, False)
    assert pentest is not None
    name = container_name(str(pentest.get("id") or "unscoped"))
    if rt == "openai":  # own loop: run_shell in the container, file tools confined to the mount (own_loop_guard)
        return WorkerPlan(rt, True, True)
    why = _not_containerizable(pentest, rt, cwd, environ)
    if why is None:
        return WorkerPlan(rt, True, True, note=(
            f"Execution sandbox ON: this {rt} worker's agent CLI runs INSIDE the Docker container {name} — its "
            "shell and file tools act on /workspace (= the pentest workspace)."))
    if strict(pentest):
        return WorkerPlan(rt, True, False, note=why, refusal=(
            f"REFUSED (sandbox_strict): this pentest requires every worker to run inside its Docker sandbox, but "
            f"the '{rt}' worker cannot be containerized: {why}. Nothing was started. Use another runtime, fix "
            "the cause, or turn sandbox_strict off to allow host fallback."))
    return WorkerPlan(rt, True, False, note=(
        f"Execution sandbox is ON for this pentest, but this '{rt}' worker cannot be containerized ({why}): its "
        "own shell/file tools run on the HOST, not in the Docker container. Set sandbox_strict to refuse such "
        "workers instead."))


@dataclass
class CliPlan:
    """A containerized native worker: builds the in-container CLI argv and tears it down."""

    executor: DockerExecutor
    runtime: str
    cwd: str
    exec_ids: list[str] = field(default_factory=list)

    @property
    def network(self) -> str:
        return self.executor.network

    @property
    def bridge_host(self) -> str:
        return bridge_host(self.executor.network)

    def docker(self) -> str:
        return self.executor._bin()

    def ensure(self) -> None:
        self.executor.ensure_worker(self.runtime)

    def argv(self, cli_argv: list[str], env: dict[str, str] | None = None) -> tuple[list[str], str]:
        argv, exec_id = self.executor.cli_exec_argv(self.runtime, cli_argv, self.cwd, env)
        self.exec_ids.append(exec_id)
        return argv, exec_id

    def kill(self, exec_id: str | None = None) -> None:
        """SIGKILL the in-container process group(s) of this worker (one exec id, or all of them)."""
        ids = [exec_id] if exec_id else list(self.exec_ids)
        for i in ids:
            try:
                self.executor.kill_exec(i)
            except Exception:  # noqa: BLE001 — best-effort teardown
                log.exception("sandbox: kill of %s exec %s failed", self.runtime, i)
            if i in self.exec_ids:
                self.exec_ids.remove(i)

    def container_cwd(self, path: str | None = None) -> str:
        return self.executor.container_cwd(path or self.cwd)

    def to_container(self, text: str) -> str:
        return self.executor.to_container(text)

    def to_host(self, text: str) -> str:
        return self.executor.to_host(text)


def cli_plan_for(pentest_id: str | None, runtime: str, cwd: str | None) -> CliPlan | None:
    """The adapters' entry point: a CliPlan when this worker runs in the pentest's container, None when it runs
    on the host (sandbox off, or not containerizable and not strict). Raises SandboxError when the pentest is
    `sandbox_strict` and the worker cannot be containerized — fail closed on every launch path."""
    if not pentest_id:
        return None
    from .state import PENTESTS  # lazy

    pentest = PENTESTS.get(pentest_id)
    plan = worker_plan(pentest, runtime, cwd)
    if plan.refusal:
        raise SandboxError(plan.refusal)
    if not plan.containerized or runtime == "openai":
        return None
    ex = executor_for_pentest(pentest)
    if not isinstance(ex, DockerExecutor):
        return None
    return CliPlan(ex, runtime, cwd or ex.workspace)


# ---- worker visibility (GET /api/pentests/{pid}/sandbox) ----
_WORKERS: dict[str, dict[str, dict]] = {}


def record_worker(pentest_id: str | None, session_id: str, plan: WorkerPlan) -> None:
    if not pentest_id or not plan.enabled:
        return
    _WORKERS.setdefault(str(pentest_id), {})[session_id] = {
        "session_id": session_id, "runtime": plan.runtime, "containerized": bool(plan.containerized),
        "note": plan.note}


def workers_for(pentest_id: str, live: set[str] | None = None) -> list[dict]:
    rows = list((_WORKERS.get(str(pentest_id)) or {}).values())
    return [dict(r) for r in rows if live is None or r["session_id"] in live]


def any_active() -> bool:
    """True when some pentest has the docker sandbox on (auth.py: allow the tool bridge from the container)."""
    with _REG_LOCK:
        if _SANDBOXES:
            return True
    try:
        from .state import PENTESTS  # lazy
    except Exception:  # noqa: BLE001
        return False
    return any(enabled(p) for p in list(PENTESTS.values()))


def status_executor(pentest: dict | None, pentest_id: str) -> DockerExecutor:
    """The registered executor, else a throwaway one (status/stop only use the name + docker)."""
    with _REG_LOCK:
        ex = _SANDBOXES.get(str(pentest_id))
    if ex is not None:
        return ex
    if enabled(pentest):
        e = executor_for_pentest(pentest)
        if isinstance(e, DockerExecutor):
            return e
    p = pentest or {}
    return DockerExecutor(pentest_id, os.getcwd(), image=p.get("sandbox_image"), network=p.get("sandbox_network"))


def backends(*, refresh: bool = False) -> dict:
    """GET /api/sandbox/backends: the isolation choices with availability (the UI greys out an unavailable one
    and shows the reason) and the backend's OS (on Windows the UI offers the agent-shell choice, WSL included,
    next to Host)."""
    ok = available(refresh=refresh)
    return {"host_os": host_os(), "container_cli": container_cli(), "backends": [
        {"id": "off", "label": "Host", "available": True, "reason": ""},
        {"id": "docker", "label": "Docker", "available": bool(ok), "reason": "" if ok else unavailable_reason()},
    ]}


def stop_sync(pentest: dict | None, pentest_id: str) -> bool:
    """Stop + remove the pentest's container (registered or not). True if docker accepted it."""
    with _REG_LOCK:
        known = str(pentest_id) in _SANDBOXES
    if known:
        return remove_sync(pentest_id)
    return status_executor(pentest, pentest_id).remove()


# ---------------------------------------------------------------------------------------------------------
# own-loop containment
# ---------------------------------------------------------------------------------------------------------

# Own-loop work tools whose path argument is checked (None = no path argument; confined via the cwd).
OWN_LOOP_FILE_TOOLS: dict[str, str | None] = {"read_file": "path", "grep": "path", "edit_file": "path",
                                              "write_file": "path", "list_dir": "path", "glob": None}
OWN_LOOP_NET_TOOLS = ("web_fetch", "web_search", "http_request", "cve_lookup", "fetch_page")
BROWSER_REFUSAL = ("REFUSED: the browser tool is not available in sandbox mode yet — the headless browser would "
                   "run in the sonata backend on the HOST, outside this pentest's Docker container. Use "
                   "http_request, or curl / a python script via run_shell (which runs inside the container).")


def network_refusal(pentest: dict | None, tool: str) -> str | None:
    """`http_request` / `web_fetch` / `web_search` are sent by the sonata backend process (host egress, with
    evidence recorded). That is refused when the pentest's container has NO network (sandbox_network='none'):
    the operator asked for no egress, so nothing is sent from the host on the agent's behalf either."""
    if not enabled(pentest) or network_of(pentest) != "none":
        return None
    return (f"REFUSED: {tool} is unavailable — this pentest's Docker sandbox runs with sandbox_network='none' (no "
            "network), and sonata does not send requests from the host on a sandboxed agent's behalf. Nothing "
            "was sent.")


def host_path_for(raw: str, root: str) -> str:
    """A container path the agent saw (/workspace/...) → the host path of the SAME mounted file."""
    s = str(raw or "").strip()
    if s == CONTAINER_WORKSPACE or s.startswith(CONTAINER_WORKSPACE + "/"):
        rest = s[len(CONTAINER_WORKSPACE):].lstrip("/")
        return str(Path(root).joinpath(*rest.split("/"))) if rest else str(root)
    return raw


def own_loop_guard(pentest_id: str | None, cwd: str, tool: str, args: dict) -> str | None:
    """Sandbox-mode check for one own-loop tool call (None = proceed). File tools keep operating on the HOST
    path of the bind-mounted workspace (the same files the container sees at /workspace — no behaviour
    change), so anything resolving OUTSIDE that mount is refused here; /workspace/... paths are translated to
    the host path in place. Network tools: see network_refusal. The browser: BROWSER_REFUSAL."""
    if not pentest_id:
        return None
    from .state import PENTESTS, _data_dir  # lazy

    p = PENTESTS.get(pentest_id)
    if not enabled(p):
        return None
    if tool == "browser":
        return BROWSER_REFUSAL
    if tool in OWN_LOOP_NET_TOOLS:
        return network_refusal(p, tool)
    if tool not in OWN_LOOP_FILE_TOOLS:
        return None
    from . import workspace_tools as _wt  # lazy

    root = _data_dir(p)
    key = OWN_LOOP_FILE_TOOLS[tool]
    raw = "."
    if key is not None and isinstance(args, dict):
        raw = str(args.get(key) or ".")
        host = host_path_for(raw, root)
        if host != raw:
            args[key] = raw = host
    cand = raw if Path(raw).is_absolute() else str(Path(cwd) / raw)
    try:
        _wt.confine(root, cand)
    except _wt.WorkspaceError as exc:
        return (f"{exc} [sandbox] In sandbox mode only the pentest workspace (mounted at {CONTAINER_WORKSPACE} "
                "in the container) is reachable; nothing outside it was touched.")
    return None
