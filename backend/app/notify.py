"""Operator notifications - a webhook for the moments an unattended run needs a human.

Long assisted / autonomous engagements run while the operator is away. This module watches the event bus and
POSTs a short message to ONE operator-configured webhook when:

* ``finding``  - a finding at or above the configured severity is recorded,
* ``validated`` - such a finding is marked validated,
* ``approval`` - an approval request is still waiting for the operator after ``delay_s`` seconds
  (requests the autonomy policy decides on its own never notify),
* ``question`` - an agent question is still waiting for the operator after ``delay_s`` seconds.

Configuration lives in the global settings under ``notify`` ({enabled, url, format, min_severity, events,
delay_s}); the URL is a secret (sealed at rest by secret_store, never returned by the API). Formats: ``json``
(a small generic document), ``slack`` ({"text": ...}, also accepted by Mattermost / Rocket.Chat) and
``discord`` ({"content": ...}).

What leaves the machine is deliberately small: the pentest name, the event, a finding's title / severity /
id, or the agent name and the tool / reason of an approval. Never tool inputs, request bodies or loot values.
Sending never raises and never blocks the bus: failures are logged, deliveries are rate-limited and each
event is sent at most once.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections import deque
from typing import Any
from urllib.parse import urlsplit

log = logging.getLogger(__name__)

EVENTS = ("finding", "validated", "approval", "question")
FORMATS = ("json", "slack", "discord")
SEVERITIES = ("info", "low", "medium", "high", "critical")
DEFAULTS: dict[str, Any] = {"enabled": False, "url": "", "format": "json", "min_severity": "high",
                            "events": ["finding", "validated", "approval", "question"], "delay_s": 30.0}
RATE_PER_MIN = 20
_TIMEOUT_S = 10.0

# Test seams: an httpx transport (None = real network) and the delay sleeper.
_transport: Any = None
_sleep = asyncio.sleep

_task: asyncio.Task | None = None
_queue: Any = None
_inflight: set[asyncio.Task] = set()  # deliveries / delayed checks (kept referenced until they finish)
_sent_keys: set[str] = set()
_sent_times: deque[float] = deque()
_dropped = 0


# ---- configuration ----
def config(settings: dict | None = None) -> dict:
    """The effective notify config (defaults filled in, values validated)."""
    if settings is None:
        from .state import SETTINGS as settings  # noqa: N811
    raw = (settings or {}).get("notify") or {}
    cfg = {**DEFAULTS, **{k: v for k, v in raw.items() if k in DEFAULTS}}
    cfg["enabled"] = bool(cfg["enabled"])
    cfg["url"] = str(cfg["url"] or "").strip()
    cfg["format"] = cfg["format"] if cfg["format"] in FORMATS else "json"
    cfg["min_severity"] = cfg["min_severity"] if cfg["min_severity"] in SEVERITIES else "high"
    cfg["events"] = [e for e in (cfg["events"] or []) if e in EVENTS]
    try:
        cfg["delay_s"] = max(0.0, min(float(cfg["delay_s"]), 3600.0))
    except (TypeError, ValueError):
        cfg["delay_s"] = DEFAULTS["delay_s"]
    return cfg


def validate_url(url: str) -> str | None:
    """None when ``url`` is a usable webhook URL, else the reason."""
    parts = urlsplit((url or "").strip())
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return "the webhook URL must be an http(s) URL with a host"
    if parts.username or parts.password:
        return "put credentials in the URL path or query, not user:password@host"
    return None


def url_hint(url: str) -> str:
    """A display form that does not reveal the secret part (path / query): scheme://host/…"""
    parts = urlsplit((url or "").strip())
    if not parts.hostname:
        return ""
    port = f":{parts.port}" if parts.port else ""
    return f"{parts.scheme}://{parts.hostname}{port}/…"


def public_view(settings: dict | None = None) -> dict:
    """The config as the API returns it: the URL replaced by ``url_set`` + ``url_hint``."""
    cfg = config(settings)
    url = cfg.pop("url")
    return {**cfg, "url_set": bool(url), "url_hint": url_hint(url)}


def merge_update(current: dict | None, patch: dict) -> dict:
    """Apply a settings PUT patch to the stored ``notify`` dict. ``url`` absent or None keeps the stored URL,
    "" clears it, anything else must validate. Raises ValueError with an operator-facing reason."""
    out = dict(current or {})
    for key in ("enabled", "format", "min_severity", "events", "delay_s"):
        if key in patch and patch[key] is not None:
            out[key] = patch[key]
    if out.get("format") not in (None, *FORMATS):
        raise ValueError(f"unknown format '{out['format']}' (allowed: {', '.join(FORMATS)})")
    if out.get("min_severity") not in (None, *SEVERITIES):
        raise ValueError(f"unknown severity '{out['min_severity']}' (allowed: {', '.join(SEVERITIES)})")
    bad = [e for e in (out.get("events") or []) if e not in EVENTS]
    if bad:
        raise ValueError(f"unknown event(s): {', '.join(map(str, bad))} (allowed: {', '.join(EVENTS)})")
    url = patch.get("url")
    if url is not None:
        url = str(url).strip()
        if url:
            reason = validate_url(url)
            if reason:
                raise ValueError(reason)
        out["url"] = url
    return out


# ---- message building (pure) ----
def _sev_rank(sev: Any) -> int:
    s = str(sev or "").strip().lower()
    return SEVERITIES.index(s) if s in SEVERITIES else -1


def build_message(event: str, pentest_name: str, **fields: Any) -> dict:
    """The generic message for one event: {event, pentest, title, text, ...fields}."""
    name = pentest_name or "pentest"
    if event in ("finding", "validated"):
        sev = str(fields.get("severity") or "info").lower()
        verb = "Validated finding" if event == "validated" else "New finding"
        title = f"{verb} [{sev}]: {fields.get('title') or '(untitled)'}"
    elif event == "approval":
        title = f"Approval waiting: {fields.get('agent') or 'an agent'} wants to use {fields.get('tool') or 'a tool'}"
    elif event == "question":
        title = f"Question waiting from {fields.get('agent') or 'an agent'}"
    else:
        title = str(fields.get("title") or "sonata notification")
    detail = str(fields.get("detail") or "").strip()
    text = f"[sonata · {name}] {title}" + (f"\n{detail[:300]}" if detail else "")
    extra = {k: v for k, v in fields.items() if k not in ("detail", "title") and v not in (None, "")}
    if event in ("finding", "validated") and fields.get("title"):
        extra["finding_title"] = fields["title"]
    return {"event": event, "pentest": name, "title": title, "text": text, **extra}


def payload(fmt: str, msg: dict) -> dict:
    if fmt == "slack":
        return {"text": msg["text"]}
    if fmt == "discord":
        return {"content": msg["text"][:1900]}
    return {"source": "sonata", **msg}


# ---- delivery ----
def _rate_ok(now: float) -> bool:
    while _sent_times and now - _sent_times[0] > 60.0:
        _sent_times.popleft()
    return len(_sent_times) < RATE_PER_MIN


async def send(msg: dict, cfg: dict | None = None, *, key: str | None = None, force: bool = False) -> dict:
    """POST one message to the configured webhook. Returns {ok, status?, error?}. Never raises.
    ``key`` de-duplicates (an event is delivered at most once); ``force`` skips enabled / rate checks (test)."""
    global _dropped
    cfg = cfg or config()
    if not cfg["url"]:
        return {"ok": False, "error": "no webhook URL configured"}
    if not force:
        if not cfg["enabled"]:
            return {"ok": False, "error": "notifications are off"}
        if key is not None and key in _sent_keys:
            return {"ok": False, "error": "already sent"}
        now = time.monotonic()
        if not _rate_ok(now):
            _dropped += 1
            log.warning("notify: rate limit reached (%d/min), dropped %s", RATE_PER_MIN, msg.get("event"))
            return {"ok": False, "error": "rate limited"}
        _sent_times.append(now)
        if key is not None:
            _sent_keys.add(key)
    try:
        import httpx

        async with httpx.AsyncClient(transport=_transport, timeout=_TIMEOUT_S, follow_redirects=False) as client:
            resp = await client.post(cfg["url"], json=payload(cfg["format"], msg))
        ok = 200 <= resp.status_code < 300
        if not ok:
            log.warning("notify: webhook answered HTTP %s", resp.status_code)
        return {"ok": ok, "status": resp.status_code}
    except Exception as exc:  # noqa: BLE001 — a notification failure must never affect the run
        log.warning("notify: delivery failed: %s", type(exc).__name__)
        return {"ok": False, "error": type(exc).__name__}


# ---- bus tap ----
def _pentest_for(sid: str, ev: dict) -> dict | None:
    from .state import AGENT_META, PENTESTS
    from . import transcripts

    pid = ev.get("pentest_id") or (AGENT_META.get(sid) or {}).get("pentest_id") or transcripts._SID_PID.get(sid)
    return PENTESTS.get(pid) if pid else None


def _agent_name(sid: str) -> str:
    from .state import AGENT_META

    meta = AGENT_META.get(sid) or {}
    return str(meta.get("name") or meta.get("role") or sid[:8])


async def _later(rid: str, delay: float, msg: dict, cfg: dict) -> None:
    from .permissions import broker

    await _sleep(delay)
    if broker.is_pending(rid):  # still waiting for a human (the policy did not decide it)
        await send(msg, cfg, key=f"req:{rid}")


async def on_event(ev: dict) -> None:
    """Map one bus event to (at most) one notification."""
    kind = ev.get("kind")
    if kind not in ("finding", "permission_request", "ask_user"):
        return
    cfg = config()
    if not (cfg["enabled"] and cfg["url"]):
        return
    sid = str(ev.get("session_id") or "")
    pentest = _pentest_for(sid, ev)
    pname = str((pentest or {}).get("name") or "")
    if kind == "finding":
        f = ev.get("finding") or {}
        if _sev_rank(f.get("severity")) < _sev_rank(cfg["min_severity"]):
            return
        status = str(f.get("status") or "").lower()
        event = "validated" if status == "validated" else "finding"
        if event not in cfg["events"]:
            return
        fid = str(f.get("id") or f.get("title") or "")
        msg = build_message(event, pname, title=f.get("title"), severity=str(f.get("severity") or "").lower(),
                            finding_id=f.get("id"), location=f.get("location"))
        _spawn(send(msg, cfg, key=f"{event}:{(pentest or {}).get('id')}:{fid}"))
        return
    event = "approval" if kind == "permission_request" else "question"
    if event not in cfg["events"]:
        return
    rid = str(ev.get("request_id") or "")
    if not rid:
        return
    if event == "approval":
        msg = build_message(event, pname, agent=_agent_name(sid), tool=ev.get("tool"),
                            detail=str(ev.get("reason") or "")[:300])
    else:
        msg = build_message(event, pname, agent=_agent_name(sid))  # the question text itself stays local
    _spawn(_later(rid, cfg["delay_s"], msg, cfg))


def _spawn(coro: Any) -> None:
    """Run a delivery in the background so the bus tap never waits on the network."""
    t = asyncio.get_running_loop().create_task(coro)
    _inflight.add(t)
    t.add_done_callback(_inflight.discard)


async def _run(q: Any) -> None:
    global _queue
    from .state import bus

    try:
        while True:
            if getattr(q, "lagged", False):
                bus.unsubscribe(q)
                q = _queue = bus.subscribe()
            ev = await q.get()
            try:
                await on_event(ev)
            except Exception:
                log.exception("notify event handling failed")
    finally:
        bus.unsubscribe(q)


def start() -> None:
    """Start the bus tap on the running loop (idempotent). Cheap when notifications are off."""
    global _task, _queue
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return
    if _task is not None and not _task.done() and _task.get_loop() is loop:
        return
    from .state import bus

    _queue = bus.subscribe()
    _task = loop.create_task(_run(_queue))


async def shutdown() -> None:
    global _task
    for pending in list(_inflight):
        pending.cancel()
    t, _task = _task, None
    if t is not None and not t.done():
        t.cancel()
        try:
            await t
        except (asyncio.CancelledError, Exception):
            pass


def reset() -> None:
    """Forget delivery history (tests)."""
    global _dropped
    _sent_keys.clear()
    _sent_times.clear()
    _dropped = 0
