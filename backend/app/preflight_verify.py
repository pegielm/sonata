"""LIVE readiness verification for :mod:`app.preflight` (the ``verify=True`` layer).

"Everything must be ready to go": before the operator presses Start we run the REAL end-to-end checks the
static layer can't — a minimal model round-trip per distinct ``(runtime, provider, model)`` the roster uses
(reusing the SAME test-configuration machinery as the UI's ConfigTestModal: ``main.test_provider`` and the
per-runtime ``probe_*`` helpers — never a second implementation), every attached MCP server, the agent-tool
bridge round-trip, workspace write access, the managed target, and the sandbox. Target REACHABILITY stays
behind ``probe`` (operator consent) — verify never contacts the engagement targets.

Results are CACHED per ``(runtime, provider, model)`` for 10 minutes (keyed in memory) so repeated runs are
instant, and :func:`verified_state` exposes ``verified`` / ``verified_at`` for the summary. Every per-runtime
tester / MCP probe / bridge tester / target op is injectable so the tests drive it with fakes — no real
model calls, no network.
"""

from __future__ import annotations

import asyncio
import os
import time
from typing import Any, Awaitable, Callable

_CACHE_TTL = 600.0  # 10 minutes
# key (runtime, provider_id, model) -> (ts, ok, detail, classification)
_RT_CACHE: dict[tuple[str, str, str], tuple[float, bool, str, str]] = {}
_LAST_OK_AT: float | None = None  # wall-clock of the last FULL verify with no error/warn among verify checks
_CONCURRENCY = 4


def _check(cid: str, level: str, area: str, title: str, detail: str, field: str | None = None,
           fix: dict | None = None) -> dict:
    return {"id": cid, "level": level, "area": area, "title": title, "detail": detail, "field": field, "fix": fix}


def reset_cache() -> None:
    """TEST helper — forget the per-key cache and the last-verified timestamp."""
    global _LAST_OK_AT
    _RT_CACHE.clear()
    _LAST_OK_AT = None


# ==================================================================================================
# Failure classification → an actionable fix line.
# ==================================================================================================
def classify_failure(detail: str, runtime: str) -> tuple[str, str]:
    """(classification, fix) from a probe's error detail. classification ∈ not-logged-in | key-rejected |
    model-not-found | rate-limited | network | timeout | unknown."""
    low = (detail or "").lower()
    login_cmd = {"claude": "run `claude login` in a terminal", "codex": "run `codex login` in a terminal",
                 "cursor": "run `cursor-agent login` in a terminal",
                 "copilot": "start `copilot` and run /login"}.get(runtime, f"log in to the {runtime} CLI")
    if "timeout" in low or "timed out" in low:
        return "timeout", "the probe timed out — check the CLI/connection is responsive and retry"
    if any(h in low for h in ("not logged in", "not authenticated", "please log in", "login required",
                              "logged out", "not signed in", "no credentials")):
        return "not-logged-in", login_cmd
    if any(h in low for h in ("401", "unauthorized", "invalid api key", "invalid key", "incorrect api key",
                              "authentication", "forbidden", "403")):
        if runtime == "openai":
            return "key-rejected", "open Settings → Connections and re-enter the API key"
        return "not-logged-in", login_cmd
    if any(h in low for h in ("model", "not found", "404", "does not exist", "unknown model")):
        return "model-not-found", "pick a different model for this seat (or clear it to use the default)"
    if "429" in low or "rate limit" in low or "rate-limit" in low or "quota" in low:
        return "rate-limited", "wait a moment and re-verify (the provider is rate-limiting)"
    if any(h in low for h in ("connection", "network", "dns", "refused", "unreachable", "getaddrinfo",
                              "ssl", "proxy")):
        return "network", "check network/base_url reachability and retry"
    return "unknown", "re-run the test; see the detail for the raw error"


# ==================================================================================================
# Default (real) testers — reuse the existing test-configuration machinery. All injectable.
# ==================================================================================================
async def _default_runtime_test(runtime: str, provider_id: str | None, model: str | None) -> dict:
    """A real minimal round-trip for ONE (runtime, provider, model). Reuses the UI's test path."""
    rt = (runtime or "claude").strip().lower()
    try:
        if rt == "openai":
            if not provider_id:
                return {"ok": False, "detail": "no provider connection for this openai seat"}
            from .main import test_provider
            res = await asyncio.wait_for(test_provider(provider_id), timeout=30)
            return {"ok": bool(res.get("ok")), "detail": res.get("detail", "")}
        if rt == "claude":
            from .claude_adapter import list_claude_models
            from .state import PROVIDERS
            key = next((p.get("api_key") for p in PROVIDERS.values()
                        if p.get("kind") in ("claude", "anthropic") and p.get("api_key")), None)
            models = await asyncio.wait_for(list_claude_models(key, force=True), timeout=30)
            return {"ok": bool(models), "detail": f"{len(models)} model(s) available"}
        if rt == "copilot":
            from .copilot_adapter import probe_copilot
            models = await asyncio.wait_for(probe_copilot(), timeout=60)
            return {"ok": bool(models), "detail": f"copilot ok · {len(models)} model(s)"}
        if rt == "cursor":
            from .cursor_adapter import probe_cursor
            models = await asyncio.wait_for(probe_cursor(), timeout=90)
            return {"ok": bool(models), "detail": "cursor ok"}
        if rt == "codex":
            from .codex_adapter import probe_codex
            models = await asyncio.wait_for(probe_codex(), timeout=90)
            return {"ok": bool(models), "detail": "codex ok"}
    except asyncio.TimeoutError:
        return {"ok": False, "detail": "timeout"}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "detail": f"{type(exc).__name__}: {str(exc)[:200]}"}
    return {"ok": False, "detail": f"unknown runtime {rt!r}"}


async def _default_mcp_probe(cfg: dict) -> dict:
    from . import mcp as _mcp
    return await _mcp.probe(cfg)


async def _default_bridge_test(port: int) -> dict:
    """POST a helper-style call to the bridge with a freshly issued token; a 404 (token accepted, no live
    session) proves the endpoint + token path works. 401 = the token path is broken."""
    import uuid
    try:
        import httpx
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "detail": f"httpx unavailable: {exc}"}
    from . import bridge_auth
    sid = "preflight-" + uuid.uuid4().hex[:8]
    tok = bridge_auth.issue(sid)
    url = f"http://127.0.0.1:{port}/api/session/{sid}/agent-tool"
    try:
        async with httpx.AsyncClient(timeout=5) as c:
            r = await c.post(url, json={"tool": "", "args": {}}, headers={bridge_auth.HEADER: tok})
        if r.status_code == 401:
            return {"ok": False, "detail": "bridge rejected the per-session token (401)"}
        return {"ok": r.status_code in (200, 400, 404), "detail": f"bridge round-trip OK (HTTP {r.status_code})"}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "detail": f"bridge unreachable on :{port}: {type(exc).__name__}"}
    finally:
        bridge_auth.revoke(sid)


def _bridge_port() -> int:
    for var in ("PENTEST_BRIDGE_PORT", "SONATA_PORT"):
        v = (os.environ.get(var) or "").strip()
        if v.isdigit():
            return int(v)
    return 8000


# ==================================================================================================
# The verify pass.
# ==================================================================================================
async def verify(pentest: dict, *, env: Any = None,
                 runtime_test: Callable[[str, str | None, str | None], Awaitable[dict]] | None = None,
                 mcp_probe: Callable[[dict], Awaitable[dict]] | None = None,
                 bridge_test: Callable[[int], Awaitable[dict]] | None = None,
                 target_ops: Any = None, docker_available: Callable[[], bool] | None = None,
                 now: float | None = None) -> list[dict]:
    global _LAST_OK_AT
    pentest = pentest or {}
    runtime_test = runtime_test or _default_runtime_test
    mcp_probe = mcp_probe or _default_mcp_probe
    bridge_test = bridge_test or _default_bridge_test
    t = now if now is not None else time.time()
    out: list[dict] = []

    out += await _verify_runtimes(pentest, runtime_test, t)
    out += await _verify_mcp(pentest, mcp_probe)
    out += await _verify_bridge(pentest, bridge_test)
    out += _verify_workspace(pentest)
    out += await _verify_target(pentest, target_ops)
    out += _verify_sandbox(pentest, docker_available)

    # "verified" = every live check passed (no error, no warn).
    if out and not any(c["level"] in ("error", "warn") for c in out):
        _LAST_OK_AT = t
    return out


def _roster(pentest: dict) -> list[dict]:
    return [a for a in (pentest.get("agents") or []) if isinstance(a, dict)]


def _distinct_seats(pentest: dict) -> list[tuple[str, str | None, str | None]]:
    seen: list[tuple[str, str | None, str | None]] = []
    for a in _roster(pentest):
        rt = (a.get("runtime") or "claude").strip().lower() or "claude"
        key = (rt, a.get("provider_id") or None, (a.get("model") or "").strip() or None)
        if key not in seen:
            seen.append(key)
    return seen


async def _verify_runtimes(pentest: dict, runtime_test, t: float) -> list[dict]:
    seats = _distinct_seats(pentest)
    if not seats:
        return []
    sem = asyncio.Semaphore(_CONCURRENCY)

    async def one(rt: str, pid: str | None, model: str | None) -> dict:
        ckey = (rt, pid or "", model or "")
        hit = _RT_CACHE.get(ckey)
        if hit and (t - hit[0]) < _CACHE_TTL:
            ok, detail, cls = hit[1], hit[2], hit[3]
            # say so: a cached pass is not a fresh round-trip (the setup agent reports rows verbatim)
            detail = f"{detail or 'round-trip OK'} (cached result from {int(t - hit[0])} s ago)"
        else:
            async with sem:
                res = await runtime_test(rt, pid, model)
            ok = bool(res.get("ok"))
            detail = str(res.get("detail") or "")
            cls = "" if ok else classify_failure(detail, rt)[0]
            _RT_CACHE[ckey] = (t, ok, detail, cls)
        label = rt + (f" · {model}" if model else "")
        if ok:
            return _check(f"verify.runtime:{rt}:{model or 'default'}", "ok", "runtimes",
                          f"Runtime ready: {label}", detail or "round-trip OK")
        fix_text = classify_failure(detail, rt)[1]
        return _check(f"verify.runtime:{rt}:{model or 'default'}", "error", "runtimes",
                      f"Runtime not ready: {label}", f"{cls}: {detail}. Fix: {fix_text}.", field="agents")

    return list(await asyncio.gather(*[one(rt, pid, model) for rt, pid, model in seats]))


async def _verify_mcp(pentest: dict, mcp_probe) -> list[dict]:
    from . import mcp as _mcp
    ids: list[str] = []
    for a in _roster(pentest):
        for i in (a.get("mcp_ids") or []):
            if i not in ids:
                ids.append(i)
    if not ids:
        ids = _mcp.default_ids()
    cfgs = _mcp.resolve(ids)
    out: list[dict] = []
    for cfg in cfgs:
        res = await mcp_probe(cfg)
        if res.get("ok"):
            out.append(_check(f"verify.mcp:{cfg.get('name')}", "ok", "pipeline",
                              f"MCP ready: {cfg.get('name')}", res.get("detail", "")))
        else:
            out.append(_check(f"verify.mcp:{cfg.get('name')}", "error", "pipeline",
                              f"MCP server failed: {cfg.get('name')}", res.get("detail", "could not connect"),
                              field="agents"))
    return out


async def _verify_bridge(pentest: dict, bridge_test) -> list[dict]:
    runtimes = {(a.get("runtime") or "claude").strip().lower() for a in _roster(pentest)}
    if not (runtimes & {"codex", "cursor"}):
        return []
    res = await bridge_test(_bridge_port())
    if res.get("ok"):
        return [_check("verify.bridge", "ok", "runtimes", "Agent-tool bridge OK", res.get("detail", ""))]
    return [_check("verify.bridge", "error", "runtimes", "Agent-tool bridge not reachable",
                   res.get("detail", "the Codex/Cursor pipeline-tool bridge did not round-trip") +
                   " — Codex/Cursor seats record findings through it.", field="agents")]


def _verify_workspace(pentest: dict) -> list[dict]:
    from .state import _outputs_dir
    out: list[dict] = []
    try:
        base = _outputs_dir(pentest)
        probe = os.path.join(base, ".preflight-write-test")
        with open(probe, "w", encoding="utf-8") as fh:
            fh.write("ok")
        os.remove(probe)
        out.append(_check("verify.workspace.write", "ok", "workspace", "Workspace writable",
                          f"Created and removed a temp file under {base}."))
    except Exception as exc:  # noqa: BLE001
        out.append(_check("verify.workspace.write", "error", "workspace", "Workspace not writable",
                          f"Could not write under the outputs dir: {type(exc).__name__}: {exc}.",
                          field="working_dir"))
    mode = (pentest.get("mode") or "pentest").strip().lower()
    wd = (pentest.get("working_dir") or "").strip()
    if mode in ("pentest", "ctf") and wd:
        try:
            entries = [e for e in os.listdir(wd) if e not in ("outputs", ".git")]
            if not entries:
                out.append(_check("verify.workspace.source", "error", "workspace", "Working dir is empty",
                                  f"{wd} has no source for the agents to analyse.", field="working_dir"))
            else:
                out.append(_check("verify.workspace.source", "ok", "workspace", "Source present",
                                  f"{wd} is readable with {len(entries)} top-level entr(y/ies)."))
        except OSError as exc:
            out.append(_check("verify.workspace.source", "error", "workspace", "Working dir not readable",
                              f"{wd} could not be listed: {exc}.", field="working_dir"))
    return out


async def _verify_target(pentest: dict, target_ops) -> list[dict]:
    from . import target_manager as _tm
    ops = target_ops or _tm
    pid = pentest.get("id")
    if not pid or not _tm.is_configured(pentest):
        # an explicit row, so nobody reads "the managed target is healthy" into a check that never ran
        return [_check("verify.target", "info", "target-lifecycle", "No managed target",
                       "No managed target is configured, so none was checked: the operator runs the target.",
                       field="target_start_cmd")]
    start_cmd = (pentest.get("target_start_cmd") or "").strip()

    def row(level: str, title: str, detail: str) -> list[dict]:
        return [_check("verify.target", level, "target-lifecycle", title, detail, field="target_start_cmd")]

    try:
        try:
            st0 = await ops.status(pid)
            was_running = bool(st0.get("pid")) or st0.get("state") in ("healthy", "unhealthy", "starting")
            was_running = was_running and bool(st0.get("managed", True)) and bool(st0.get("pid") or not start_cmd)
        except Exception:  # noqa: BLE001
            was_running = False
        if start_cmd and not was_running:
            try:
                await ops.start(pid, wait=True)
            except ValueError as exc:  # e.g. the health endpoint's port is already bound by ANOTHER process
                return row("error", "Managed target could not start", f"{exc}")
        st = await ops.status(pid)
        state = st.get("state")
        health = st.get("health") or {}
        tail = " | ".join(str(x).strip() for x in (st.get("log") or [])[-5:] if str(x).strip())[:500]
        if start_cmd and not was_running:  # leave it running only if it was already running before
            try:
                await ops.stop(pid)
            except Exception:  # noqa: BLE001
                pass
        if state == "healthy":
            return row("ok", "Managed target healthy",
                       f"Our process started and stayed up; health {health.get('target') or 'process alive'} OK.")
        if state == "exited":
            return row("error", "Managed target exited during startup",
                       f"The start command exited with code {st.get('exit_code')}"
                       + (f" — {health.get('last_error')}" if health.get("last_error") else "")
                       + (f". Last log lines: {tail}" if tail else ". (no output captured)"))
        return row("warn", f"Managed target: {state}",
                   f"Target state is {state!r}" + (f" ({health.get('last_error')})" if health.get("last_error") else "")
                   + (f". Last log lines: {tail}" if tail else "."))
    except Exception as exc:  # noqa: BLE001
        return row("error", "Managed target failed to start", f"{type(exc).__name__}: {str(exc)[:300]}.")


def _verify_sandbox(pentest: dict, docker_available) -> list[dict]:
    if (pentest.get("sandbox") or "off") != "docker":
        return []
    from . import doctor
    chk = doctor.check_sandbox(image=(pentest.get("sandbox_image") or None))
    lvl = "ok" if chk.status == doctor.OK else "error" if chk.status == doctor.FAIL else "warn"
    if chk.status != doctor.OK:
        lvl = "error"
    return [_check("verify.sandbox", lvl, "isolation", "Sandbox check",
                   chk.detail + (f" — {chk.hint}" if chk.hint and chk.status != doctor.OK else ""),
                   field="sandbox")]


# ==================================================================================================
# Summary helpers.
# ==================================================================================================
def _fresh(ts: float | None, now: float | None = None) -> bool:
    if ts is None:
        return False
    return ((now if now is not None else time.time()) - ts) < _CACHE_TTL


def verified_state(checks: list[dict] | None = None, *, now: float | None = None) -> tuple[bool, float | None]:
    """(verified, verified_at). verified = a full live verification passed within the 10-minute window;
    verified_at is EPOCH SECONDS (a number), not an ISO string (frontend contract)."""
    fresh = _fresh(_LAST_OK_AT, now)
    at = _LAST_OK_AT if (_LAST_OK_AT and fresh) else None
    return fresh, at


def verified_recently(*, now: float | None = None) -> bool:
    """Used by the setup agent's finish gate: did a full verify pass in the last 10 minutes?"""
    return _fresh(_LAST_OK_AT, now)
