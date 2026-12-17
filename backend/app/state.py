"""Shared app state + workspace helpers — the in-memory structural state and the event bus that both the
REST routes (main.py) and the agent orchestration (orchestration.py) read and mutate.

Kept in one leaf module so main and orchestration can both import it without a circular dependency. The
dicts are mutated in place (never rebound), so `from .state import PENTESTS` stays valid after startup
rehydration (db.load → PENTESTS[id] = …).
"""

from __future__ import annotations

import asyncio
import os
import threading
import time
from pathlib import Path

from . import tool_output as _to
from . import tracing, transcripts
from .knowledge import SECTION_DIRS

def default_data_root() -> Path:
    """Root of the app-owned workspaces. $SONATA_DATA_DIR/pentests when that override is set (containers /
    packaged installs), else ~/.sonata/pentests — deliberately OUTSIDE the source tree, so an agent working
    in its workspace is never next to sonata's own code, database or key. Pentests created before this
    change keep their workspace under the legacy <repo>/.pentests (see `_data_dir`)."""
    data_dir = (os.environ.get("SONATA_DATA_DIR") or "").strip()
    if data_dir:
        return Path(data_dir).expanduser() / "pentests"
    return Path.home() / ".sonata" / "pentests"


def legacy_data_root() -> Path:
    """Where app-owned workspaces lived before they moved out of the source tree (read for compatibility)."""
    return Path(__file__).resolve().parents[2] / ".pentests"


def default_cwd() -> str:
    """Default working directory for a real agent when a pentest has none set: a scratch dir under the
    workspace root (never the source checkout), created if needed."""
    base = default_data_root() / "_default"
    try:
        base.mkdir(parents=True, exist_ok=True)
    except OSError:
        pass
    return str(base)


DEFAULT_CWD = default_cwd()
# App-owned workspace for pentests that have no source dir (blackbox).
DATA_ROOT = default_data_root()
LEGACY_DATA_ROOT = legacy_data_root()


def managed_workspace(pentest_id: str) -> Path:
    """<DATA_ROOT>/<id>, unless (backward compatibility) only the legacy <repo>/.pentests/<id> exists."""
    pid = pentest_id or "unscoped"
    new = Path(DATA_ROOT) / pid
    old = Path(LEGACY_DATA_ROOT) / pid
    if not new.exists() and old.is_dir():
        return old
    return new


# Agent artifacts live under <workspace>/outputs/ (so source and outputs are cleanly separated:
# the pentest dir is `src/` + `outputs/{overview,attack-surface,findings,validation}/`).
OUTPUTS_SUBDIR = "outputs"
# Folders that are pentest *artifacts*, not target source — excluded from the prompt's dir listing.
_LISTING_EXCLUDE = set(SECTION_DIRS) | {
    OUTPUTS_SUBDIR, ".pentests", ".git", "__pycache__", ".venv", "node_modules",
}
# Spawn safety caps: bound runaway / recursive fan-out. MAX_AGENTS_PER_PENTEST is the DEFAULT; a
# pentest's own `max_agents` overrides it (budget.max_agents). Pacing + token/time budgets live in budget.py.
MAX_AGENTS_PER_PENTEST = 24
# Base chain is code-analysis(0) → planner(1) → researcher(2) → validator(3). Exploitation CHAINING then
# deepens it (validator → validator per link: forge session → vault RCE → read secret → api-key …), so the
# default is generous — the real runaway guards are the per-pentest agent cap + the phase gate (each spawn is
# asked). A pentest's own `max_spawn_depth` (schemas.PentestBody) overrides this default for any run.
MAX_SPAWN_DEPTH = 12


# ---- structural state (in-memory; persisted to SQLite via db.py, rehydrated on startup) ----
PENTESTS: dict[str, dict] = {}
BLUEPRINTS: dict[str, dict] = {}
PROVIDERS: dict[str, dict] = {}
# External MCP servers the operator configured (IDA Pro, Burp, …). Attached to individual agents at
# launch (per-agent, not per-role); wired into the 3 native runtimes (claude/copilot/codex).
# Secrets (env, auth headers) live only here + the gitignored data/app.db — never committed.
MCP_SERVERS: dict[str, dict] = {}
SETTINGS: dict = {"tier_count": 2, "tiers": {}, "conclude_fallback": True,
                  "lessons_enabled": True,  # lessons.py: inject matching prior lessons into analysis/research agents
                  "auto_resume_on_restart": False,  # autonomy.py: resume autonomous pentests' sessions on startup
                  "powershell_tool": True,  # openai_adapter: offer run_powershell on a Windows host (off in-sandbox)
                  # Shells the agent run_shell tool may use (ordered, first = default). "auto" = the host's
                  # resolved shell plus PowerShell when powershell_tool is on. Values: auto|wsl|git-bash|bash|
                  # cmd|powershell. SONATA_SHELL (an explicit exe path) overrides the default (operator_shell).
                  "agent_shells": ["auto"],
                  "prices": {}}  # budget.py cost-estimate overrides: {model_prefix: {"in": usd/1M, "out": usd/1M}}

# Spawn metadata per live agent session (name/role/parent/model/runtime) — the same payload as the
# ephemeral `spawned` event. Lets the UI reconcile its agent tree after a WebSocket reconnect (spawned
# events aren't replayed, so a brief drop would otherwise leave a late agent bare / off the map).
AGENT_META: dict[str, dict] = {}
# session id → request ids of the ask_user questions it published (bus.publish records them; whether one is still
# open is the broker's call). Lets a plain operator message ANSWER a pending question instead of queuing a turn.
OPEN_QUESTIONS: dict[str, list[str]] = {}

# pid → the pentest's loot base (outputs dir), cached so the per-event secret redaction resolves it
# without an _outputs_dir() mkdir on the publish hot path. Cleared by the reset/delete purge.
_LOOT_BASE: dict[str, str] = {}


def loot_base_for(pentest_id: str | None) -> str | None:
    """The pentest's loot/outputs base (cached). None for an unknown pentest."""
    if not pentest_id:
        return None
    base = _LOOT_BASE.get(pentest_id)
    if base is None:
        p = PENTESTS.get(pentest_id)
        if p is None:
            return None
        try:
            base = _LOOT_BASE[pentest_id] = _outputs_dir(p)
        except OSError:
            return None
    return base


def forget_loot_base(pentest_id: str | None) -> None:
    _LOOT_BASE.pop(pentest_id or "", None)


# ---- workspace path helpers ----
def _resolve_cwd(c: str | None) -> str:
    """A valid spawn directory. Never hard-fail on a missing/blank working dir —
    blackbox / bug-bounty tests legitimately have no local code; fall back to a real dir."""
    c = (c or "").strip()
    if c and Path(c).is_dir():
        return c
    return DEFAULT_CWD


def _data_dir(pentest: dict) -> str:
    """The pentest workspace where the knowledge-store files live. Uses the pentest's working dir
    (so the user can browse them next to the source); for a source-less blackbox pentest, a dedicated
    app-owned dir under .pentests/<id>. Agents run with this as cwd, so they can read prior stage dirs."""
    wd = (pentest.get("working_dir") or "").strip()
    if wd and Path(wd).is_dir():
        return wd
    d = managed_workspace(pentest.get("id") or "unscoped")
    d.mkdir(parents=True, exist_ok=True)
    return str(d)


def _outputs_dir(pentest: dict) -> str:
    """Where the knowledge-store files are written: <workspace>/outputs/. Agents run with the
    workspace as cwd (reading ./src and ./outputs/…), but write their artifacts here."""
    d = Path(_data_dir(pentest)) / OUTPUTS_SUBDIR
    d.mkdir(parents=True, exist_ok=True)
    return str(d)


def _is_managed_dir(base: str) -> bool:
    """True only for app-owned workspaces under .pentests/ — guards destructive cleanup so we never
    delete a user's own working dir."""
    try:
        rp = Path(base).resolve()
        return any(rp == r.resolve() or r.resolve() in rp.parents
                   for r in (Path(DATA_ROOT), Path(LEGACY_DATA_ROOT)))
    except OSError:
        return False


def _dir_listing(cwd: str, limit: int = 60) -> str:
    """Top-level *source* entries of the working dir, so the agent doesn't guess paths (the cause of the
    `/root/app.py` denials). Excludes the pentest artifact dirs (overview/ findings/ …) so a later agent
    doesn't mistake earlier agents' output for target source."""
    try:
        entries = sorted(e for e in os.listdir(cwd) if e not in _LISTING_EXCLUDE)
    except OSError:
        return ""
    shown = entries[:limit]
    s = ", ".join(shown)
    extra = len(entries) - len(shown)
    if extra > 0:
        s += f", … (+{extra} more)"
    return s


# ---- event bus ----
class SubscriberQueue(asyncio.Queue):
    """A subscriber's event queue. `lagged` is set (once) when the consumer fell so far behind that its
    queue filled: the bus stops feeding it and the consumer must drop its connection so the client
    reconnects and re-hydrates from the transcript, rather than silently missing events."""

    lagged = False


# Per-subscriber backlog bound. Generous (a burst of per-token deltas is thousands of events) but finite,
# so one stalled socket can't grow memory without limit or stall publish for everyone else.
SUBSCRIBER_QUEUE_MAX = 20000


class EventBus:
    """Fan-out of AgentEvent dicts to every connected WebSocket subscriber."""

    def __init__(self) -> None:
        self._subscribers: set[asyncio.Queue[dict]] = set()
        self._seq = 0
        self._last_ts = 0.0
        # seq + ts are assigned under ONE lock: a thread that ever publishes via
        # run_coroutine_threadsafe can't interleave a half-assigned seq, and ts stays monotonic with seq so
        # the on-disk / on-wire order never inverts.
        self._seq_lock = threading.Lock()

    def subscribe(self, maxsize: int = SUBSCRIBER_QUEUE_MAX) -> SubscriberQueue:
        q = SubscriberQueue(maxsize=maxsize)
        self._subscribers.add(q)
        return q

    def unsubscribe(self, q: asyncio.Queue[dict]) -> None:
        self._subscribers.discard(q)

    def bump_seq_to(self, n: int) -> None:
        """Lift the counter above a floor (startup: above the persisted high-water seq, so post-restart
        agents get fresh larger seqs the client's monotonic dedup won't drop). Never lowers it."""
        if n > self._seq:
            self._seq = n

    async def publish(self, event: dict) -> None:
        # Monotonic seq lets the client dedupe if it ever sees an event twice (e.g. a duplicate WebSocket from
        # a dev hot-reload). seq AND ts are assigned together under one lock, and ts is forced non-decreasing
        # with seq, so neither the persisted transcript nor the WebSocket stream can invert order.
        with self._seq_lock:
            self._seq += 1
            seq = self._seq
            ts = event.get("ts")
            if not isinstance(ts, (int, float)):
                ts = max(time.time(), self._last_ts)
            ts = max(float(ts), self._last_ts)
            self._last_ts = ts
        event = {**event, "seq": seq, "ts": ts}
        if event.get("kind") == "ask_user" and event.get("request_id") and event.get("session_id"):
            qs = OPEN_QUESTIONS.setdefault(str(event["session_id"]), [])
            qs.append(str(event["request_id"]))
            del qs[:-20]
        # Redact secrets in what is PERSISTED and SERVED: loot values → ‹loot:ID›, auth headers →
        # ‹redacted›. Only the event copy — the model's own messages keep the real values. Resolved from the
        # event's pentest or the session→pentest map; a failure never blocks the publish.
        if event.get("kind") in _to.REDACT_KINDS:
            try:
                pid = event.get("pentest_id") or transcripts._SID_PID.get(event.get("session_id") or "")
                base = loot_base_for(pid)
                if base:
                    event = _to.redact_event(event, base)
            except Exception:  # noqa: BLE001
                pass
        transcripts.append(event)  # durable record (non-blocking) — replayed on refresh/restart
        if tracing.ENABLED:  # optional OpenTelemetry export (off by default; never raises)
            tracing.observe(event)
        # Never await a subscriber: publish sits in the per-token streaming hot path. A full queue means
        # that consumer is hopelessly behind — flag it and stop feeding it (its socket loop sees the flag,
        # closes, and the client re-hydrates) instead of blocking or silently dropping events.
        for q in list(self._subscribers):
            try:
                q.put_nowait(event)
            except asyncio.QueueFull:
                q.lagged = True  # type: ignore[attr-defined]
                self._subscribers.discard(q)


bus = EventBus()
