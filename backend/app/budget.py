"""Budgets + pacing: per-pentest token / time / agent limits, a max-concurrent-running cap
with a FIFO spawn queue, a minimum spawn gap, token accounting with a cost ESTIMATE, and the 85% / 100%
wrap-up / exhaustion decisions.

Everything here is OPT-IN: every pentest field defaults to None (= unlimited, today's behaviour) — with no
limits set, `admit_spawn` launches immediately, `own_loop_gate` always proceeds and nothing is ever
interrupted. Only the accounting (totals + cost estimate for the usage panel) is always on.

Pentest fields (all optional): `max_agents` (live agents, replaces the global constant as the default source),
`max_concurrent` (agents RUNNING at once — running / waiting_user / just started; more spawns QUEUE, never
drop), `spawn_delay_s` (minimum gap between agent starts), `token_budget` (in+out tokens, whole pentest),
`agent_token_budget` (per agent), `time_budget_min` (ACTIVE time: the summed intervals during which at least one agent of the pentest was
running / waiting — idle hours after a run ended do not count).

Usage-token semantics (read from each adapter; every runtime publishes CUMULATIVE `in_tokens`/`out_tokens`
for the life of ONE adapter instance, `context_tokens` = the last request's prompt size). `in_tokens` is ALL
prompt tokens — fresh input PLUS cache reads PLUS cache writes. The optional cumulative `cache_read_tokens` /
`cache_write_tokens` are SUBSETS of `in_tokens` (fresh = in − read − write); a runtime that doesn't report them
omits them and is metered exactly as before (every input token at full weight):
  * openai (own loop)  — sums prompt_tokens / completion_tokens of every model call (`_emit_usage`); cache read =
                         prompt_tokens_details.cached_tokens when the provider reports it. Restored from a
                         checkpoint on revert, copied on fork (a fork's first value includes its parent's).
  * claude (LiveAgent) — per API call (AssistantMessage.usage, deduped by message_id → usage arrives MID-turn)
                         and authoritatively per turn (ResultMessage.usage): input_tokens + cache_read_input_tokens
                         + cache_creation_input_tokens, and output_tokens; read = cache_read_input_tokens,
                         write = cache_creation_input_tokens.
  * copilot            — sums each distinct usage report (input/prompt, output/completion); no breakdown.
  * cursor             — sums input + cache read (+ cache write) / output from each terminal `result` event.
  * codex              — the SDK's thread-cumulative `total` (input_tokens / output_tokens, cached_input_tokens
                         is a subset of input_tokens); a resumed thread continues from its prior total.

BUDGETS meter BILLABLE-EQUIVALENT tokens, not raw ones (an agent re-reading a 50k cached context for 6 tool
calls is NOT 300k tokens of spend):  budget_tokens = fresh_in + CACHE_WRITE_WEIGHT*cache_write
+ CACHE_READ_WEIGHT*cache_read + out. Raw totals are kept and reported alongside (usage endpoint).
A NEW adapter instance (resume after restart, model switch that rebuilds the agent) restarts its counter at 0,
so a value that DROPS is treated as a counter reset: the previous high-water mark is banked into a base and
the new value added on top (`normalize_cumulative`). A repeated value is a no-op, so double ingestion is safe.

Totals are persisted per pentest in the doc DB (collection "usage"), so a restart doesn't zero them.
"""

from __future__ import annotations

import asyncio
import logging
import math
import time
import uuid
from collections import deque
from dataclasses import dataclass
from typing import Any, Awaitable, Callable

log = logging.getLogger("budget")

WRAP_AT = 0.85  # fraction of a budget at which the wrap-up instruction is injected
RUNNING_STATES = frozenset({"running", "waiting_user", "starting"})
END_STATES = frozenset({"done", "stopped", "error"})
# Budget weights for cached prompt tokens. They mirror Anthropic's RELATIVE pricing (cache read = 0.1x the
# input price); a cache write is metered at 1x for budget purposes (the 1.25x write premium is applied only to
# the COST estimate). Overridable via SETTINGS["cache_read_weight"] / SETTINGS["cache_write_weight"].
CACHE_READ_WEIGHT = 0.1
CACHE_WRITE_WEIGHT = 1.0
# Cost-estimate multipliers on the input price (Anthropic list pricing: cache read 0.1x, 5-minute cache write
# 1.25x). Used only when a runtime reports the breakdown.
COST_CACHE_READ_MULT = 0.1
COST_CACHE_WRITE_MULT = 1.25
# Runaway guard (spawn admission): the TOTAL number of agents ever launched in one pentest is capped at
# max(TOTAL_LAUNCH_MIN, TOTAL_LAUNCH_FACTOR * max_agents). `max_agents` itself only bounds agents that are
# still working (see active_agent_count), so without this ceiling recursive hand-offs could go on forever.
TOTAL_LAUNCH_FACTOR = 4
TOTAL_LAUNCH_MIN = 40
# Roles admitted while the pentest is in its wrap-up band (>= WRAP_AT of a budget): they FINISH existing work
# (validate recorded findings, write the report) rather than start new exploration.
WRAPUP_ADMIT_ROLES = frozenset({"validator", "reporter"})
# The only tools an exhausted own-loop agent may call in its one final step.
RECORDING_TOOLS = frozenset({"report_finding", "record_data", "write_board", "validate_finding", "propose_lesson",
                             "skeptic_verdict", "retest_verdict"})  # the last two: agent_verdicts.py
_FLUSH_EVERY_S = 5.0
_TICK_S = 2.0

WRAPUP_TEXT = ("[orchestrator] Budget nearly exhausted: record your results NOW with the pipeline tools "
               "(report_finding / record_data / write_board / validate_finding as your role allows) — no new "
               "exploration. Then summarise what is done and what remains.")
FINAL_TEXT = ("[orchestrator] Budget EXHAUSTED: this is your FINAL step. Only recording tools are available — "
              "record any unrecorded results now and summarise what remains. Do not start new work.")

# ---------------------------------------------------------------------------------------------------------
# Cost estimate. USD per 1M tokens, public LIST prices as of 2025-11 — ESTIMATES ONLY (no batch / regional
# discounts; prices change). When a runtime reports the cache breakdown, cache reads are priced at
# COST_CACHE_READ_MULT (0.1x) and cache writes at COST_CACHE_WRITE_MULT (1.25x) of the "in" price; without
# a breakdown every input token is priced at the full "in" price (an upper bound). A built-in prefix matches only the exact id or the id plus a date suffix
# (`claude-sonnet-4-5-20250929`, `gpt-4o-2024-08-06`), so an unlisted variant (gpt-5-pro, a newer minor
# version, an alias like "sonnet") is UNKNOWN → cost null, never a guess. Override / extend via
# SETTINGS["prices"] = {model_prefix: {"in": x, "out": y}} (operator prefixes match as plain prefixes).
# ---------------------------------------------------------------------------------------------------------
PRICES: dict[str, dict[str, float]] = {
    "claude-opus-4-5": {"in": 5.0, "out": 25.0},
    "claude-opus-4-1": {"in": 15.0, "out": 75.0},
    "claude-opus-4": {"in": 15.0, "out": 75.0},
    "claude-sonnet-4-5": {"in": 3.0, "out": 15.0},
    "claude-sonnet-4": {"in": 3.0, "out": 15.0},
    "claude-haiku-4-5": {"in": 1.0, "out": 5.0},
    "claude-3-5-haiku": {"in": 0.80, "out": 4.0},
    "gpt-4o": {"in": 2.50, "out": 10.0},
    "gpt-4o-mini": {"in": 0.15, "out": 0.60},
    "gpt-4.1": {"in": 2.0, "out": 8.0},
    "gpt-4.1-mini": {"in": 0.40, "out": 1.60},
    "gpt-4.1-nano": {"in": 0.10, "out": 0.40},
    "gpt-5": {"in": 1.25, "out": 10.0},
    "gpt-5-mini": {"in": 0.25, "out": 2.0},
    "gpt-5-nano": {"in": 0.05, "out": 0.40},
}


def _date_suffix_ok(rest: str) -> bool:
    import re

    return bool(re.fullmatch(r"(-\d{8}|-\d{4}-\d{2}-\d{2}|-latest)?", rest))


def price_for(model: str | None, overrides: dict | None = None) -> dict[str, float] | None:
    """{in, out} USD per 1M tokens for a model id, or None when unknown. Operator overrides win (plain
    longest-prefix); built-ins need the exact id or id+date suffix. A provider prefix ("openai/gpt-4o",
    "anthropic/claude-…") is stripped."""
    m = (model or "").strip().lower()
    if not m:
        return None
    m = m.rsplit("/", 1)[-1]
    for table, strict in ((overrides or {}, False), (PRICES, True)):
        best = None
        for prefix, p in table.items():
            k = str(prefix).strip().lower()
            if not k or not m.startswith(k):
                continue
            if strict and not _date_suffix_ok(m[len(k):]):
                continue
            if best is None or len(k) > len(best[0]):
                best = (k, p)
        if best is not None:
            try:
                return {"in": float(best[1]["in"]), "out": float(best[1]["out"])}
            except (KeyError, TypeError, ValueError):
                return None
    return None


def estimate_cost(tok_in: int, tok_out: int, model: str | None, overrides: dict | None = None,
                  cache_read: int = 0, cache_write: int = 0) -> float | None:
    """`tok_in` = ALL prompt tokens; `cache_read` / `cache_write` are subsets of it (0 = no breakdown)."""
    p = price_for(model, overrides)
    if p is None:
        return None
    cr, cw = max(0, int(cache_read or 0)), max(0, int(cache_write or 0))
    fresh = max(0, int(tok_in or 0) - cr - cw)
    inp = fresh + cr * COST_CACHE_READ_MULT + cw * COST_CACHE_WRITE_MULT
    return round((inp * p["in"] + tok_out * p["out"]) / 1_000_000, 6)


def _weights() -> tuple[float, float]:
    """(cache_read_weight, cache_write_weight) — SETTINGS overrides win over the module constants."""
    try:
        from .state import SETTINGS
    except Exception:
        SETTINGS = {}
    out = []
    for key, dflt in (("cache_read_weight", CACHE_READ_WEIGHT), ("cache_write_weight", CACHE_WRITE_WEIGHT)):
        try:
            v = SETTINGS.get(key)
            out.append(float(v) if v is not None and float(v) >= 0 else dflt)
        except (TypeError, ValueError, AttributeError):
            out.append(dflt)
    return out[0], out[1]


def budget_tokens(tok_in: int, tok_out: int, cache_read: int = 0, cache_write: int = 0,
                  weights: tuple[float, float] | None = None) -> float:
    """Billable-equivalent tokens: fresh_in + w_write*cache_write + w_read*cache_read + out. With no breakdown
    (cache_read = cache_write = 0) this is exactly tok_in + tok_out (today's numbers)."""
    wr, ww = weights or _weights()
    cr, cw = max(0, int(cache_read or 0)), max(0, int(cache_write or 0))
    fresh = max(0, int(tok_in or 0) - cr - cw)
    return fresh + ww * cw + wr * cr + max(0, int(tok_out or 0))


# ---------------------------------------------------------------------------------------------------------
# Pure decisions
# ---------------------------------------------------------------------------------------------------------
def normalize_cumulative(base: int, last: int, value: int) -> tuple[int, int]:
    """Fold one cumulative counter reading into (base, last); the true total is base + last. A reading lower
    than the last one means the adapter's counter restarted → bank the old high-water mark."""
    value = max(0, int(value or 0))
    if value < last:
        base += last
    return base, value


def burn_rate_from_samples(samples, now: float, window_s: float = 300.0) -> float | None:
    """USD/min over the last `window_s` from a series of (ts, cumulative_cost_usd) samples. Uses the
    oldest and newest samples inside the window; None when there are fewer than two usable, time-separated
    points (so a brand-new run reports null rather than a divide-by-zero spike)."""
    pts = [(float(t), float(c)) for (t, c) in (samples or []) if c is not None and (now - float(t)) <= window_s]
    if len(pts) < 2:
        return None
    t0, c0 = pts[0]
    t1, c1 = pts[-1]
    dt_min = (t1 - t0) / 60.0
    if dt_min <= 0:
        return None
    return round(max(0.0, (c1 - c0) / dt_min), 6)


def cache_hit_ratio(cache_read: int, prompt_in: int) -> float | None:
    """cache_read / all-prompt-tokens. None when nothing has been read yet."""
    if not prompt_in or prompt_in <= 0:
        return None
    return round(max(0.0, min(1.0, float(cache_read or 0) / float(prompt_in))), 4)


def budget_state(used: float, budget: float | None, *, wrap_at: float = WRAP_AT) -> str:
    """'ok' | 'wrap-up' (≥ wrap_at of the budget) | 'exhausted' (≥ 100%). No budget → 'ok'."""
    if budget is None:
        return "ok"
    if budget <= 0 or used >= budget:
        return "exhausted"
    return "wrap-up" if used >= wrap_at * budget else "ok"


_RANK = {"ok": 0, "wrap-up": 1, "exhausted": 2}


def worst(*states: str) -> str:
    return max(states or ("ok",), key=lambda s: _RANK.get(s, 0))


def slot_wait(running: int, max_concurrent: int | None, last_start: float | None, now: float,
              delay_s: float | None) -> float:
    """Seconds until a new agent may start: 0 = now, math.inf = no slot (wait for one to free)."""
    if max_concurrent is not None and running >= max_concurrent:
        return math.inf
    if delay_s and last_start is not None:
        return max(0.0, last_start + delay_s - now)
    return 0.0


def _pos_num(v: Any, cast=int):
    try:
        n = cast(v)
    except (TypeError, ValueError):
        return None
    return n if n > 0 else None


@dataclass(frozen=True)
class Limits:
    max_agents: int | None = None
    max_concurrent: int | None = None
    spawn_delay_s: float | None = None
    token_budget: int | None = None
    agent_token_budget: int | None = None
    time_budget_min: float | None = None
    # Separate buckets (feature: orchestrator mode / helper subagents) — kept OUT of any_budget so they never
    # change the WORKERS' engagement state; each is enforced on its own sessions.
    orchestrator_token_budget: int | None = None
    helper_token_budget: int | None = None
    helper_max_steps: int | None = None

    @property
    def paced(self) -> bool:
        return self.max_concurrent is not None or bool(self.spawn_delay_s)

    @property
    def any_budget(self) -> bool:
        return any(x is not None for x in (self.token_budget, self.agent_token_budget, self.time_budget_min))


# ---- the RESERVE for validation + the final report -------------------------------------------------------------
# `reserve_pct` (pentest field, default DEFAULT_RESERVE_PCT): the last slice of the token / time budget is kept for
# finishing work — once spend reaches (100 - reserve_pct)% the pentest is in its wrap-up band: no new research
# spawns, only validators (critical/high findings, validation_coverage) and the reporter. A budget run used to end
# "completed" with the reporter never run; now the pentest's REPORTER also gets a small reserve PAST exhaustion
# (`reporter_reserve_tokens`, default max(5% of token_budget, REPORTER_RESERVE_MIN)) so the final report is
# written once: the first reporter is still admitted when the budget is exhausted, and a running reporter is not
# stopped by the pentest-wide exhaustion until it has used its reserve.
DEFAULT_RESERVE_PCT = round((1 - WRAP_AT) * 100)
REPORTER_RESERVE_FRACTION = 0.05
REPORTER_RESERVE_MIN = 40_000


def reserve_pct(pentest: dict | None) -> float:
    v = _pos_num((pentest or {}).get("reserve_pct"), float)
    return min(50.0, max(1.0, v)) if v is not None else float(DEFAULT_RESERVE_PCT)


def wrap_at(pentest: dict | None) -> float:
    """The wrap-up threshold (fraction of a budget) for this pentest: 1 - reserve_pct/100."""
    return 1.0 - reserve_pct(pentest) / 100.0


def reporter_reserve_tokens(pentest: dict | None) -> int:
    """Tokens the reporter may still spend after the pentest budget is exhausted (0 disables)."""
    p = pentest or {}
    if "reporter_reserve_tokens" in p and p.get("reporter_reserve_tokens") is not None:
        try:
            return max(0, int(p["reporter_reserve_tokens"]))
        except (TypeError, ValueError):
            pass
    tb = limits(p).token_budget
    return max(int((tb or 0) * REPORTER_RESERVE_FRACTION), REPORTER_RESERVE_MIN)


def limits(pentest: dict | None) -> Limits:
    p = pentest or {}
    return Limits(
        max_agents=_pos_num(p.get("max_agents")),
        max_concurrent=_pos_num(p.get("max_concurrent")),
        spawn_delay_s=_pos_num(p.get("spawn_delay_s"), float),
        token_budget=_pos_num(p.get("token_budget")),
        agent_token_budget=_pos_num(p.get("agent_token_budget")),
        time_budget_min=_pos_num(p.get("time_budget_min"), float),
        orchestrator_token_budget=_pos_num(p.get("orchestrator_token_budget")),
        helper_token_budget=_pos_num(p.get("helper_token_budget")),
        helper_max_steps=_pos_num(p.get("helper_max_steps")),
    )


# Defaults for the helper subagent when the operator leaves the helper_* limits unset.
HELPER_DEFAULT_STEPS = 40
HELPER_BUDGET_FRACTION = 0.25  # of agent_token_budget when helper_token_budget is unset


def helper_token_cap(pentest: dict | None) -> int | None:
    """A helper's own token cap: helper_token_budget, else a fraction of agent_token_budget, else None."""
    lim = limits(pentest)
    if lim.helper_token_budget:
        return lim.helper_token_budget
    if lim.agent_token_budget:
        return max(1, int(lim.agent_token_budget * HELPER_BUDGET_FRACTION))
    return None


def helper_step_cap(pentest: dict | None) -> int:
    lim = limits(pentest)
    return int(lim.helper_max_steps or HELPER_DEFAULT_STEPS)


def orchestrator_used(pid: str) -> float:
    """Tokens consumed by the ORCHESTRATOR (overseer) sessions of this pentest — its own bucket."""
    return sum(REG.used(s) for s in REG.sessions.values()
               if s.get("pid") == pid and (s.get("kind") == "overseer"))


def orchestrator_state(pid: str, pentest: dict | None = None) -> str:
    """'ok' | 'wrap-up' | 'exhausted' for the orchestrator's own token bucket (independent of the workers)."""
    cap = limits(pentest or _pentests().get(pid)).orchestrator_token_budget
    return budget_state(orchestrator_used(pid), cap)


def orchestrator_over_budget(pid: str, pentest: dict | None = None) -> bool:
    return orchestrator_state(pid, pentest) == "exhausted"


def max_agents(pentest: dict | None) -> int:
    """The per-pentest live-agent cap: the pentest's `max_agents`, else the global default constant."""
    from . import state

    return limits(pentest).max_agents or state.MAX_AGENTS_PER_PENTEST


# ---------------------------------------------------------------------------------------------------------
# Registry (accounting + queue state). Sync and cheap: ingest() is called per event by the bus consumer.
# ---------------------------------------------------------------------------------------------------------
def _pentests() -> dict:
    from .state import PENTESTS

    return PENTESTS


def _meta(sid: str) -> dict:
    from .state import AGENT_META

    return AGENT_META.get(sid) or {}


def _settings_prices() -> dict | None:
    from .state import SETTINGS

    p = SETTINGS.get("prices")
    return p if isinstance(p, dict) else None


def _legacy_last_activity(pid: str) -> float | None:
    """Best last-activity estimate for a usage record that predates active-time tracking: the mtime of the
    pentest's transcript (appended on every event), else None."""
    try:
        from pathlib import Path

        from . import transcripts

        p = _pentests().get(pid)
        if not p:
            return None
        f = Path(transcripts._path(transcripts.dir_for(p)))
        return f.stat().st_mtime if f.is_file() else None
    except Exception:  # noqa: BLE001
        return None


def metered(s: dict) -> bool:
    """Does this session count toward the ENGAGEMENT's token/time budgets? Only pipeline agents do — the
    setup agent, quick chat and overseer are assistants: their usage is shown separately (`assistants`) and
    never spends the engagement's budget (a setup session once exhausted a draft's budget before it started)."""
    return (s.get("kind") or "agent") == "agent"


def _is_draft(pid: str | None) -> bool:
    return (_pentests().get(pid or "") or {}).get("status") == "draft"


class Registry:
    def __init__(self) -> None:
        self.sessions: dict[str, dict] = {}
        self.pentests: dict[str, dict] = {}
        self._dirty: set[str] = set()

    # ---- records ----
    def pentest(self, pid: str) -> dict:
        P = self.pentests.get(pid)
        if P is None:
            P = {"id": pid, "started_at": None, "queue": deque(), "last_start": None, "state": "ok",
                 "active_s": 0.0, "active_since": None, "last_activity": None, "legacy": False,
                 # rolling (ts, total_cost_usd) samples for burn_rate_usd_per_min
                 "cost_samples": deque(maxlen=1200)}
            self.pentests[pid] = P
            try:  # persisted totals survive a restart
                from .db import db

                doc = db.get("usage", pid) or {}
            except Exception:
                doc = {}
            P["started_at"] = doc.get("started_at")
            if "active_s" in doc:
                P["active_s"] = float(doc.get("active_s") or 0.0)
                P["last_activity"] = doc.get("last_activity")
            elif doc.get("started_at") is not None:  # record from before active-time tracking: old wall clock
                P["legacy"] = True
                P["last_activity"] = doc.get("last_activity") or _legacy_last_activity(pid)
            for sid, rec in (doc.get("sessions") or {}).items():
                if sid not in self.sessions and isinstance(rec, dict):
                    r = self._new_session(sid, pid)
                    r.update({k: rec.get(k, r[k]) for k in r if k in rec})
                    r["handed_off"] = True  # history from before a restart: none of it is live work
                    r["status"] = None  # nothing is live after a restart
                    self.sessions[sid] = r
        return P

    @staticmethod
    def _new_session(sid: str, pid: str | None) -> dict:
        return {"sid": sid, "pid": pid, "parent": None, "role": None, "name": None, "model": None,
                "runtime": None, "kind": "agent", "base_in": 0, "last_in": 0, "base_out": 0, "last_out": 0,
                "base_cr": 0, "last_cr": 0, "base_cw": 0, "last_cw": 0, "handed_off": False,
                "budget": None, "status": None, "wrap_sent": False, "final_used": False, "exhaust_noted": False,
                "ran": False}

    def session(self, sid: str, pid: str | None = None, kind: str | None = None) -> dict:
        s = self.sessions.get(sid)
        if s is None:
            m = _meta(sid)
            pid = pid or m.get("pentest_id")
            if pid:
                self.pentest(pid)  # load persisted totals FIRST, so a resumed session keeps its history
                s = self.sessions.get(sid)
        if s is None:
            s = self._new_session(sid, pid)
            for k_src, k in (("role", "role"), ("name", "name"), ("model", "model"), ("runtime", "runtime"),
                             ("parent_id", "parent"), ("session_kind", "kind")):
                if m.get(k_src) is not None:
                    s[k] = m[k_src]
            if kind:
                s["kind"] = kind
            self.sessions[sid] = s
        if pid and not s["pid"]:
            s["pid"] = pid
        if s["pid"] and metered(s):  # an assistant (setup/chat/overseer) never starts the engagement clock
            P = self.pentest(s["pid"])
            if P["started_at"] is None:
                P["started_at"] = time.time()
        return s

    @staticmethod
    def raw(s: dict) -> dict:
        """Raw cumulative counters of one session: in (all prompt tokens), out, cache_read, cache_write."""
        return {"in": s["base_in"] + s["last_in"], "out": s["base_out"] + s["last_out"],
                "cache_read": s.get("base_cr", 0) + s.get("last_cr", 0),
                "cache_write": s.get("base_cw", 0) + s.get("last_cw", 0)}

    @classmethod
    def used(cls, s: dict) -> float:
        """BUDGET usage of one session (billable-equivalent tokens; = in + out without a cache breakdown)."""
        r = cls.raw(s)
        return budget_tokens(r["in"], r["out"], r["cache_read"], r["cache_write"])

    def totals_full(self, pid: str) -> dict:
        """Raw totals + the budget-equivalent total for a pentest."""
        t = {"in": 0, "out": 0, "cache_read": 0, "cache_write": 0, "budget_equivalent": 0.0}
        for s in self.sessions.values():
            if s["pid"] == pid and metered(s):
                r = self.raw(s)
                for k in ("in", "out", "cache_read", "cache_write"):
                    t[k] += r[k]
                t["budget_equivalent"] += self.used(s)
        t["budget_equivalent"] = int(round(t["budget_equivalent"]))
        return t

    def pentest_used(self, pid: str) -> float:
        return sum(self.used(s) for s in self.sessions.values() if s["pid"] == pid and metered(s))

    def totals(self, pid: str) -> tuple[int, int]:
        tin = tout = 0
        for s in self.sessions.values():
            if s["pid"] == pid:
                tin += s["base_in"] + s["last_in"]
                tout += s["base_out"] + s["last_out"]
        return tin, tout

    # ---- state ----
    def _refresh_active(self, pid: str, now: float | None = None) -> None:
        """Fold the running/idle edge into the pentest's ACTIVE time: an interval is open while at least one
        of its sessions is running / waiting / starting, and closed (added to `active_s`) when none is."""
        P = self.pentest(pid)
        now = now or time.time()
        if P.get("legacy"):  # first live activity on an old record: bank its old estimate, then track properly
            st, la = P["started_at"], P.get("last_activity")
            P["active_s"] = max(0.0, (la - st)) if (st is not None and la is not None) else 0.0
            P["legacy"] = False
        active = any(s["pid"] == pid and metered(s) and s["status"] in RUNNING_STATES
                     for s in self.sessions.values())
        if active:
            if P["active_since"] is None:
                P["active_since"] = now
        elif P["active_since"] is not None:
            P["active_s"] += max(0.0, now - P["active_since"])
            P["active_since"] = None
        P["last_activity"] = max(now, P.get("last_activity") or 0.0)
        self._dirty.add(pid)

    def active_seconds(self, pid: str, now: float | None = None) -> float | None:
        """ACTIVE time of a pentest (see `_refresh_active`); None before anything ran. A record that predates
        the field falls back to wall clock since the first agent, CAPPED at its last known activity."""
        P = self.pentest(pid)
        now = now or time.time()
        if P["started_at"] is None:
            return None
        if P.get("legacy"):
            return max(0.0, (P.get("last_activity") or now) - P["started_at"])
        open_s = max(0.0, now - P["active_since"]) if P["active_since"] is not None else 0.0
        return P["active_s"] + open_s

    def _state_parts(self, pid: str, now: float | None = None) -> tuple[str, str, str]:
        p = _pentests().get(pid)
        lim, w = limits(p), wrap_at(p)
        tok = budget_state(self.pentest_used(pid), lim.token_budget, wrap_at=w)
        tim = "ok"
        act = self.active_seconds(pid, now)
        if lim.time_budget_min is not None and act is not None:
            tim = budget_state(act / 60.0, lim.time_budget_min, wrap_at=w)
        return worst(tok, tim), tok, tim

    def pentest_state(self, pid: str | None, now: float | None = None) -> str:
        if not pid or _is_draft(pid):  # budgets are never enforced on a DRAFT (nothing has started)
            return "ok"
        if not limits(_pentests().get(pid)).any_budget:
            return "ok"
        return self._state_parts(pid, now)[0]

    def pentest_reason(self, pid: str | None, now: float | None = None) -> str | None:
        """Which limit put the pentest in wrap-up / exhausted: 'tokens' | 'time' | None (state ok)."""
        if not pid or _is_draft(pid) or not limits(_pentests().get(pid)).any_budget:
            return None
        st, tok, tim = self._state_parts(pid, now)
        if st == "ok":
            return None
        return "tokens" if tok == st else "time"

    def agent_state(self, sid: str) -> str:
        s = self.sessions.get(sid)
        if s is None or not metered(s):  # assistants are not budget-limited
            return "ok"
        p = _pentests().get(s["pid"])
        own = budget_state(self.used(s), self.agent_cap(s), wrap_at=wrap_at(p))
        pst = self.pentest_state(s["pid"])
        if pst == "exhausted" and s.get("role") == "reporter":
            # the reporter's reserve past exhaustion (see reporter_reserve_tokens): it writes the final report
            if s.get("reserve_base") is None:
                s["reserve_base"] = self.used(s)
            res = reporter_reserve_tokens(p)
            rst = budget_state(self.used(s) - s["reserve_base"], res) if res > 0 else "exhausted"
            return worst(own, "wrap-up" if rst == "ok" else rst)
        return worst(own, pst)

    def agent_cap(self, s: dict) -> int | None:
        """The per-agent cap that applies NOW: the pentest's current `agent_token_budget`. Read live rather
        than frozen at launch, so an operator who raises (or removes) the limit mid-run un-sticks agents
        that were wrapped up or stopped under the old value — a stored per-session number could not be
        changed from the UI at all."""
        p = _pentests().get(s["pid"])
        if s.get("role") == "helper":  # a helper gets its OWN (smaller) cap, not the worker budget
            return helper_token_cap(p) if p is not None else s["budget"]
        if p is not None:
            return limits(p).agent_token_budget
        return s["budget"]

    def running_count(self, pid: str) -> int:
        from .live_agents import get as live_get

        n = 0
        for s in self.sessions.values():
            if s["pid"] != pid or s["kind"] != "agent" or s["status"] not in RUNNING_STATES:
                continue
            if s["status"] == "starting" or live_get(s["sid"]) is not None:
                n += 1
        return n

    # ---- ingestion ----
    def observe(self, sid: str, tok_in: int, tok_out: int, pid: str | None = None,
                cache_read: int | None = None, cache_write: int | None = None) -> None:
        s = self.session(sid, pid)
        s["base_in"], s["last_in"] = normalize_cumulative(s["base_in"], s["last_in"], tok_in)
        s["base_out"], s["last_out"] = normalize_cumulative(s["base_out"], s["last_out"], tok_out)
        # The breakdown counters follow the SAME counter-reset banking; a runtime that never reports them keeps
        # them at 0 (-> fallback metering). Clamped so a subset can never exceed its in-total.
        if cache_read is not None:
            s["base_cr"], s["last_cr"] = normalize_cumulative(s.get("base_cr", 0), s.get("last_cr", 0),
                                                              min(int(cache_read or 0), int(tok_in or 0)))
        if cache_write is not None:
            s["base_cw"], s["last_cw"] = normalize_cumulative(s.get("base_cw", 0), s.get("last_cw", 0),
                                                              min(int(cache_write or 0), int(tok_in or 0)))
        if s["pid"]:
            self._dirty.add(s["pid"])

    def register(self, meta: dict, pentest: dict | None = None) -> dict:
        """A session was launched (or announced): record its metadata and fix its effective budget."""
        sid = meta.get("session_id") or ""
        pid = meta.get("pentest_id") or (pentest or {}).get("id")
        s = self.session(sid, pid, kind=meta.get("session_kind"))
        for k_src, k in (("role", "role"), ("name", "name"), ("model", "model"), ("runtime", "runtime"),
                         ("parent_id", "parent"), ("session_kind", "kind")):
            if meta.get(k_src) is not None:
                s[k] = meta[k_src]
        par_sid = meta.get("parent_id")
        if par_sid and par_sid in self.sessions:
            self.sessions[par_sid]["handed_off"] = True  # the parent produced its hand-off (a successor)
        if s["budget"] is None and pid:
            own = limits(pentest or _pentests().get(pid)).agent_token_budget
            # Each agent gets the full per-agent cap rather than inheriting "what the parent has left": a
            # pipeline spawn is a HAND-OFF to the next stage, not a sub-task carved out of the parent's
            # work, and an inherited allowance would shrink at every stage (recon -> planner -> researcher
            # -> validator) until validators start already exhausted. The pentest-wide `token_budget` is the
            # shared limit across agents; this one only bounds a single runaway agent.
            s["budget"] = own
        if pid:
            self._dirty.add(pid)
        return s

    def ingest(self, ev: dict) -> list[tuple]:
        """Fold one bus event into the accounting; returns follow-up actions for the async layer."""
        kind = ev.get("kind")
        if kind == "handoff":  # fed the live reporter / coordinator: the FEEDER handed off
            frm = self.sessions.get(ev.get("from_id") or "")
            if frm is not None:
                frm["handed_off"] = True
            return []
        if kind in ("finding", "data"):  # the agent recorded its stage output
            s0 = self.sessions.get(ev.get("session_id") or "")
            if s0 is not None:
                s0["handed_off"] = True
            return []
        if kind not in ("usage", "spawned", "status", "model"):
            return []
        sid = ev.get("session_id") or ""
        if not sid:
            return []
        if kind == "spawned":
            self.register(ev)
            return []
        s = self.session(sid, ev.get("pentest_id"))
        if kind == "model":
            if ev.get("model"):
                s["model"] = ev["model"]
            return []
        if kind == "usage":
            before = self.agent_state(sid)
            self.observe(sid, ev.get("in_tokens", 0), ev.get("out_tokens", 0),
                         cache_read=ev.get("cache_read_tokens"), cache_write=ev.get("cache_write_tokens"))
            if ev.get("reasoning_tokens"):  # cumulative per session; a subset of out (informational only)
                try:
                    s["reasoning"] = max(int(s.get("reasoning") or 0), int(ev["reasoning_tokens"]))
                except (TypeError, ValueError):
                    pass
            return self._transitions(s, before)
        # status
        st = ev.get("state")
        prev = s["status"]
        # Classified end reason: the runtimes stamp `end_reason` on done/status events. Keep the
        # latest non-empty one so the usage snapshot can pass it through per agent.
        er = ev.get("end_reason")
        if er:
            s["end_reason"] = er
        if st in ("idle", "paused") and prev == "starting" and not s["ran"]:
            return []  # the adapter's boot-time idle: the agent hasn't picked up its task yet — keep the slot
        s["status"] = st
        if s["pid"]:
            ts = ev.get("ts")
            self._refresh_active(s["pid"], float(ts) if isinstance(ts, (int, float)) else None)
        if st == "running":
            s["ran"] = True
        acts: list[tuple] = []
        if s["pid"] and prev in RUNNING_STATES and st not in RUNNING_STATES:
            acts.append(("release", s["pid"]))
        if st in END_STATES:
            acts.append(("end", sid))
            _MIDTURN.pop(sid, None)
        elif st in ("idle", "paused") and sid in _MIDTURN:
            # A mid-turn wrap-up that no tool boundary picked up (the turn ended first) -> deliver it as a turn.
            acts.append(("deliver", sid, _MIDTURN.pop(sid)))
        if (st == "running" and s["runtime"] not in (None, "openai") and s["kind"] == "agent"
                and self.agent_state(sid) == "exhausted"):
            acts.append(("interrupt", sid, "budget exhausted — this turn was stopped; raise the budget in the "
                                           "pentest settings to continue."))
        return acts

    def _transitions(self, s: dict, before: str) -> list[tuple]:
        after = self.agent_state(s["sid"])
        acts: list[tuple] = []
        pid = s["pid"]
        if pid:
            P = self.pentest(pid)
            pst = self.pentest_state(pid)
            if pst != P["state"]:
                acts.extend(self._pentest_transition(pid, P["state"], pst))
        if after == before or s["kind"] != "agent":
            return acts
        native = s["runtime"] not in (None, "openai")
        if after == "ok":
            s["wrap_sent"] = s["final_used"] = s["exhaust_noted"] = False
        elif after == "wrap-up" and native and not s["wrap_sent"] and s["status"] in RUNNING_STATES:
            s["wrap_sent"] = True
            acts.append(("send", s["sid"], WRAPUP_TEXT))
        elif after == "exhausted" and native and not s["exhaust_noted"]:
            s["exhaust_noted"] = True
            acts.append(("interrupt", s["sid"], "budget exhausted — further model turns are denied for this agent "
                                                "(raise the budget in the pentest settings to continue)."))
        return acts

    def _pentest_transition(self, pid: str, old: str, new: str) -> list[tuple]:
        self.pentest(pid)["state"] = new
        acts: list[tuple] = []
        if new == "exhausted":
            acts.append(("pentest_exhausted", pid))
        if _RANK[new] > _RANK[old]:
            for s in list(self.sessions.values()):
                if s["pid"] != pid or s["kind"] != "agent" or s["runtime"] in (None, "openai"):
                    continue
                if new == "wrap-up" and not s["wrap_sent"] and s["status"] in RUNNING_STATES:
                    s["wrap_sent"] = True
                    acts.append(("send", s["sid"], WRAPUP_TEXT))
                elif new == "exhausted" and s.get("role") == "reporter" and reporter_reserve_tokens(
                        _pentests().get(pid)) > 0:
                    s["reserve_base"] = self.used(s)  # keeps running on its reserve (final report)
                elif new == "exhausted" and not s["exhaust_noted"] and s["status"] in RUNNING_STATES:
                    s["exhaust_noted"] = True
                    acts.append(("interrupt", s["sid"], "pentest budget exhausted — this agent's turn was stopped."))
        return acts

    def tick(self, now: float | None = None) -> list[tuple]:
        """Periodic: time budgets advance without events."""
        acts: list[tuple] = []
        for pid, P in list(self.pentests.items()):
            if P["started_at"] is None:
                continue
            st = self.pentest_state(pid, now)
            if st != P["state"]:
                acts.extend(self._pentest_transition(pid, P["state"], st))
        return acts

    def _total_cost(self, pid: str) -> float | None:
        """Current estimated USD cost of a pentest's metered + assistant sessions (None when every session's
        model is unpriced)."""
        prices = _settings_prices()
        total = 0.0
        known = False
        for s in self.sessions.values():
            if s["pid"] != pid:
                continue
            r = self.raw(s)
            c = estimate_cost(r["in"], r["out"], s["model"], prices, r["cache_read"], r["cache_write"])
            if c is not None:
                total += c
                known = True
        return round(total, 6) if known else None

    def sample_cost(self, pid: str, now: float | None = None) -> None:
        """Append one (ts, total_cost) point for burn-rate. Cheap; called on the consumer cadence."""
        P = self.pentest(pid)
        if P["started_at"] is None:
            return
        P.setdefault("cost_samples", deque(maxlen=1200)).append((now or time.time(), self._total_cost(pid)))

    def sample_all(self, now: float | None = None) -> None:
        now = now or time.time()
        for pid, P in list(self.pentests.items()):
            if P["started_at"] is not None:
                self.sample_cost(pid, now)

    # ---- persistence ----
    def flush(self) -> None:
        if not self._dirty:
            return
        from .db import db

        dirty, self._dirty = self._dirty, set()
        keep = ("parent", "role", "name", "model", "runtime", "kind", "base_in", "last_in", "base_out", "last_out",
                "base_cr", "last_cr", "base_cw", "last_cw", "budget")
        for pid in dirty:
            P = self.pentest(pid)
            act = self.active_seconds(pid)
            doc = {"id": pid, "started_at": P["started_at"],
                   "active_s": round(act, 1) if (act is not None and not P.get("legacy")) else P["active_s"],
                   "last_activity": P.get("last_activity"),
                   "sessions": {s["sid"]: {k: s[k] for k in keep} for s in self.sessions.values() if s["pid"] == pid}}
            try:
                db.put("usage", pid, doc)
            except Exception:
                log.exception("usage flush failed (pentest=%s)", pid)

    # ---- API view ----
    def snapshot(self, pid: str) -> dict:
        pentest = _pentests().get(pid) or {}
        lim = limits(pentest)
        P = self.pentest(pid)
        prices = _settings_prices()
        agents = []
        total_cost = 0.0
        known = 0
        complete = True
        asst = {"in": 0, "out": 0, "cache_read": 0, "cache_write": 0, "cost_usd": None}
        # ORCHESTRATOR MODE: the overseer's own token bucket, reported separately (never in `tokens`/`budget`).
        orch = {"in": 0, "out": 0, "cache_read": 0, "cache_write": 0, "cost_usd": None,
                "budget_equivalent": 0}
        # Helper subagents are metered agents (role == "helper"); surface their aggregate separately too.
        helpers = {"in": 0, "out": 0, "cost_usd": None, "budget_equivalent": 0, "count": 0}
        reasoning_total = 0
        for s in self.sessions.values():
            if s["pid"] != pid:
                continue
            r = self.raw(s)
            tin, tout = r["in"], r["out"]
            c = estimate_cost(tin, tout, s["model"], prices, r["cache_read"], r["cache_write"])
            if not metered(s):  # setup / chat / overseer: reported separately, outside tokens + budget
                if (s.get("kind") or "") == "overseer":  # the orchestrator seat — its own bucket
                    orch["in"] += tin
                    orch["out"] += tout
                    orch["cache_read"] += r["cache_read"]
                    orch["cache_write"] += r["cache_write"]
                    orch["budget_equivalent"] += int(round(self.used(s)))
                    if c is not None:
                        orch["cost_usd"] = round((orch["cost_usd"] or 0.0) + c, 6)
                else:
                    asst["in"] += tin
                    asst["out"] += tout
                    asst["cache_read"] += r["cache_read"]
                    asst["cache_write"] += r["cache_write"]
                    if c is not None:
                        asst["cost_usd"] = round((asst["cost_usd"] or 0.0) + c, 6)
                continue
            if s.get("role") == "helper":
                helpers["in"] += tin
                helpers["out"] += tout
                helpers["budget_equivalent"] += int(round(self.used(s)))
                helpers["count"] += 1
                if c is not None:
                    helpers["cost_usd"] = round((helpers["cost_usd"] or 0.0) + c, 6)
            if c is None:
                if tin or tout:
                    complete = False
            else:
                total_cost += c
                known += 1
            agents.append({"session_id": s["sid"], "name": s["name"], "role": s["role"], "model": s["model"],
                           "runtime": s["runtime"], "in": tin, "out": tout, "cost_usd": c,
                           "cache_read": r["cache_read"], "cache_write": r["cache_write"],
                           "budget_equivalent": int(round(self.used(s))),
                           "parent_id": _meta(s["sid"]).get("parent_id"),
                           # classified end reason: the stored one, else AGENT_META's, else None.
                           "end_reason": s.get("end_reason") or _meta(s["sid"]).get("end_reason"),
                           "state": self.agent_state(s["sid"])})
            if s.get("reasoning"):  # only when the provider reported reasoning tokens
                agents[-1]["reasoning"] = int(s["reasoning"])
                agents[-1]["tokens"] = {"reasoning": int(s["reasoning"])}
                reasoning_total += int(s["reasoning"])
        T = self.totals_full(pid)
        tin, tout, beq = T["in"], T["out"], T["budget_equivalent"]
        elapsed = round((time.time() - P["started_at"]) / 60.0, 2) if P["started_at"] else None
        act_s = self.active_seconds(pid)
        active_min = round(act_s / 60.0, 2) if act_s is not None else None
        # by_role: aggregate the METERED pipeline agents per role, so the usage panel shows which stage
        # dominates the spend. Assistants/orchestrator/helpers stay separate.
        by_role: dict[str, dict] = {}
        for a in agents:
            role = a.get("role") or "?"
            e = by_role.setdefault(role, {"in": 0, "out": 0, "cache_read": 0, "cache_write": 0,
                                          "cost_usd": None, "agents": 0, "budget_equivalent": 0})
            e["in"] += a["in"]
            e["out"] += a["out"]
            e["cache_read"] += a["cache_read"]
            e["cache_write"] += a["cache_write"]
            e["budget_equivalent"] += a["budget_equivalent"]
            e["agents"] += 1
            if a["cost_usd"] is not None:
                e["cost_usd"] = round((e["cost_usd"] or 0.0) + a["cost_usd"], 6)
        now = time.time()
        return {
            # in/out/total = RAW tokens (in = all prompt tokens incl. cache); cache_read / cache_write are subsets
            # of in; budget_equivalent = what the token budgets meter (see budget_tokens).
            "tokens": {"in": tin, "out": tout, "total": tin + tout, "cache_read": T["cache_read"],
                       "cache_write": T["cache_write"], "budget_equivalent": beq,
                       **({"reasoning": reasoning_total} if reasoning_total else {})},
            "cost_usd": round(total_cost, 6) if known else None,
            "cost_complete": complete,
            # Engagement-wide cache efficiency + recent spend rate, and the per-role aggregate.
            "cache_hit_ratio": cache_hit_ratio(T["cache_read"], tin),
            "burn_rate_usd_per_min": burn_rate_from_samples(P.get("cost_samples"), now),
            "by_role": by_role,
            "budget": {"token_budget": lim.token_budget,
                       "used_pct": round(100.0 * beq / lim.token_budget, 1) if lim.token_budget else None,
                       "time_budget_min": lim.time_budget_min, "elapsed_min": elapsed,
                       "elapsed_active_min": active_min,
                       "state": self.pentest_state(pid), "state_reason": self.pentest_reason(pid)},
            "concurrency": {"running": self.running_count(pid), "queued": len(P["queue"]),
                            "max_concurrent": lim.max_concurrent},
            "agents": agents,
            "assistants": asst,
            # ORCHESTRATOR MODE: the orchestrator's own bucket + its limit/state; helpers aggregated.
            "orchestrator": {**orch, "token_budget": lim.orchestrator_token_budget,
                             "used_pct": (round(100.0 * orch["budget_equivalent"] / lim.orchestrator_token_budget, 1)
                                          if lim.orchestrator_token_budget else None),
                             "state": orchestrator_state(pid, pentest)},
            "helpers": {**helpers, "token_cap": helper_token_cap(pentest)},
        }


REG = Registry()


def purge_pentest(pid: str | None) -> None:
    """Forget a pentest's usage accounting: the in-memory Registry (its pentest row + every session row) and
    the persisted "usage" doc. Called by main.purge_pentest_state on reset / delete. Best-effort."""
    if not pid:
        return
    try:
        from .db import db

        REG.pentests.pop(pid, None)
        for sid in [s for s, v in list(REG.sessions.items()) if (v or {}).get("pid") == pid]:
            REG.sessions.pop(sid, None)
            _MIDTURN.pop(sid, None)
        db.delete("usage", pid)
    except Exception:  # noqa: BLE001
        log.exception("budget purge failed (pentest=%s)", pid)


# Wrap-up text waiting for the agent's next TOOL boundary (Claude runtime: the PostToolUse hook returns it as
# `additionalContext`, so it reaches the model mid-turn). Undelivered at turn end -> sent as a normal turn.
_MIDTURN: dict[str, str] = {}


def take_midturn(sid: str) -> str | None:
    """Pop the pending mid-turn instruction for a session (called from the Claude PostToolUse hook)."""
    return _MIDTURN.pop(sid, None)

# Callbacks run when a session ends (status done/stopped/error) — e.g. browser_tool closes its context.
SESSION_END_HOOKS: list[Callable[[str], Awaitable[None]]] = []

# ---------------------------------------------------------------------------------------------------------
# Async layer: the bus consumer, spawn admission + queue drain, own-loop gate.
# ---------------------------------------------------------------------------------------------------------
_consumer: asyncio.Task | None = None
_drainers: dict[str, asyncio.Task] = {}


def ensure_started() -> None:
    """Start the bus consumer on the running loop (idempotent; restarts if its loop went away)."""
    global _consumer
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return
    if _consumer is not None and not _consumer.done() and _consumer.get_loop() is loop:
        return
    _consumer = loop.create_task(_consume())


async def _consume() -> None:
    from .state import bus

    q = bus.subscribe()
    last_flush = time.monotonic()
    try:
        while True:
            if getattr(q, "lagged", False):  # cumulative usage self-heals; status gaps are reconciled live
                bus.unsubscribe(q)
                q = bus.subscribe()
            try:
                ev = await asyncio.wait_for(q.get(), timeout=_TICK_S)
            except asyncio.TimeoutError:
                ev = None
            acts: list[tuple] = []
            while ev is not None:
                try:
                    acts.extend(REG.ingest(ev))
                except Exception:
                    log.exception("budget ingest failed")
                try:
                    ev = q.get_nowait()
                except asyncio.QueueEmpty:
                    ev = None
            acts.extend(REG.tick())
            REG.sample_all()  # A (ts, cost) point each loop for burn_rate_usd_per_min
            await apply(acts)
            if time.monotonic() - last_flush >= _FLUSH_EVERY_S:
                last_flush = time.monotonic()
                REG.flush()
    except asyncio.CancelledError:
        REG.flush()
        raise
    finally:
        bus.unsubscribe(q)


async def _note(sid: str, message: str, pid: str | None = None) -> None:
    from .state import bus

    ev = {"kind": "note", "session_id": sid, "message": message}
    if pid:
        ev["pentest_id"] = pid
    await bus.publish(ev)


async def apply(actions: list[tuple]) -> None:
    from .live_agents import get as live_get

    for act in actions:
        try:
            op = act[0]
            if op == "release":
                _kick(act[1])
            elif op == "end":
                for hook in list(SESSION_END_HOOKS):
                    try:
                        await hook(act[1])
                    except Exception:
                        log.exception("session-end hook failed")
            elif op == "send":
                agent = live_get(act[1])
                from .live_agents import is_paused, is_stopped
                if agent is not None and not is_paused(act[1]) and not is_stopped(act[1]):
                    s = REG.sessions.get(act[1]) or {}
                    if s.get("runtime") == "claude" and s.get("status") in RUNNING_STATES:
                        # Mid-turn: delivered at the next tool boundary (PostToolUse additionalContext); if the
                        # turn ends first, the idle transition delivers it as a normal turn ("deliver").
                        _MIDTURN[act[1]] = act[2]
                        await _note(act[1], "budget nearly exhausted — wrap-up instruction injected at the next "
                                            "tool call.")
                    else:
                        await _note(act[1], "budget nearly exhausted — wrap-up instruction queued for the next turn.")
                        await agent.send(act[2])
            elif op == "deliver":
                agent = live_get(act[1])
                from .live_agents import is_paused, is_stopped
                if agent is not None and not is_paused(act[1]) and not is_stopped(act[1]):
                    await agent.send(act[2])
            elif op == "interrupt":
                agent = live_get(act[1])
                from .live_agents import is_stopped
                if agent is not None and not is_stopped(act[1]):
                    await agent.interrupt()
                    await _note(act[1], act[2])
            elif op == "pentest_exhausted":
                await _pentest_exhausted(act[1])
        except Exception:
            log.exception("budget action failed: %r", act[:2])


async def _pentest_exhausted(pid: str) -> None:
    """Stop spawning (the existing spawn_paused switch, with a visible reason) + one pentest-level note."""
    from .db import db

    p = _pentests().get(pid)
    if p is None:
        return
    lim = limits(p)
    used = int(round(REG.pentest_used(pid)))
    if REG.pentest_reason(pid) != "time" and lim.token_budget is not None and used >= lim.token_budget:
        reason = f"token budget exhausted ({used:,} / {lim.token_budget:,} budget tokens)"
    else:
        reason = f"time budget exhausted ({lim.time_budget_min:g} active min)"
    p["spawn_paused"] = True
    p["spawn_paused_reason"] = reason
    try:
        db.put("pentests", pid, p)
    except Exception:
        log.exception("persisting spawn pause failed (pentest=%s)", pid)
    target = next((s["sid"] for s in REG.sessions.values()
                   if s["pid"] == pid and s["kind"] == "agent" and s["status"] in RUNNING_STATES | {"idle"}), None)
    if target is None:
        target = next((s["sid"] for s in REG.sessions.values() if s["pid"] == pid), "")
    await _note(target, f"PENTEST {reason}: spawning paused and running agents are wrapping up. Nothing resumes "
                        "automatically — raise the budget in the pentest settings and un-pause spawning to continue.",
                pid)


def on_launch(meta: dict, pentest: dict | None = None) -> None:
    """Called by launch_agent just before the `spawned` announcement (and before the agent starts)."""
    ensure_started()
    try:
        REG.register(meta, pentest)
    except Exception:
        log.exception("budget register failed")


def queued_count(pid: str | None) -> int:
    """Spawns waiting for a slot (they count toward max_agents, so a queue can't overshoot the cap)."""
    P = REG.pentests.get(pid or "")
    return len(P["queue"]) if P else 0


def drop_queued_for(parent_ids) -> list[str]:
    """Remove queued (not yet started) spawns whose parent is one of `parent_ids` — a stopped agent's pending
    children must not start later on their own. Returns the dropped session ids."""
    parents = set(parent_ids)
    dropped: list[str] = []
    for P in REG.pentests.values():
        q = P.get("queue")
        if not q:
            continue
        keep = [item for item in q if item[2] not in parents]
        for item in q:
            if item[2] in parents:
                dropped.append(item[0])
                s = REG.sessions.get(item[0])
                if s is not None:
                    s["status"] = "cancelled"
        if len(keep) != len(q):
            q.clear()
            q.extend(keep)
    return dropped


def handed_off(sid: str) -> bool:
    """Has this agent produced its stage hand-off — spawned a successor, fed the live reporter / coordinator, or
    recorded its output (a finding / data row)? Such an agent, once idle, does no further work unprompted."""
    s = REG.sessions.get(sid)
    if s is not None and s.get("handed_off"):
        return True
    from .state import AGENT_META

    for m in list(AGENT_META.values()):
        if m.get("parent_id") == sid or sid in (m.get("feeders") or ()):
            return True
    return False


def counts_toward_cap(sid: str) -> bool:
    """Does a LIVE agent occupy a `max_agents` slot? Yes while it is (or may still be, unprompted) doing work:
    running / waiting_user / starting / queued, an unknown status (conservative), or idle/paused WITHOUT its
    hand-off. No for done / error / stopped / closed, nor for an idle agent that already handed off (its session
    stays alive only so the operator can message it — a message makes it `running` again, and it counts again)."""
    s = REG.sessions.get(sid) or {}
    st = s.get("status")
    if st in END_STATES or st == "closed":
        return False
    if st in ("idle", "paused"):
        return not handed_off(sid)
    return True


def active_agent_count(pid: str | None) -> int:
    """Agents of a pentest that count toward `max_agents`: live agents per counts_toward_cap + queued spawns."""
    from .live_agents import _REGISTRY

    live = [a.session_id for a in list(_REGISTRY.values()) if a.kind == "agent" and a.pentest_id == pid]
    n = sum(1 for sid in live if counts_toward_cap(sid))
    return n + queued_count(pid)


def total_launch_cap(pentest: dict | None) -> int:
    """The runaway ceiling on agents EVER launched in a pentest (see TOTAL_LAUNCH_FACTOR)."""
    return max(TOTAL_LAUNCH_MIN, TOTAL_LAUNCH_FACTOR * max_agents(pentest))


def launched_count(pid: str | None) -> int:
    """Agents ever launched (or queued) in this pentest — including ended ones and those from before a restart."""
    from .live_agents import _REGISTRY
    from .state import AGENT_META

    sids = {s["sid"] for s in REG.sessions.values() if s["pid"] == pid and s["kind"] == "agent"}
    sids |= {sid for sid, m in list(AGENT_META.items())
             if m.get("pentest_id") == pid and (m.get("session_kind") or "agent") == "agent"}
    sids |= {a.session_id for a in list(_REGISTRY.values()) if a.kind == "agent" and a.pentest_id == pid}
    return len(sids)


def _reporter_launched(pid: str | None) -> bool:
    from .state import AGENT_META

    if any(s["pid"] == pid and s.get("role") == "reporter" for s in REG.sessions.values()):
        return True
    return any(m.get("pentest_id") == pid and m.get("role") == "reporter" for m in list(AGENT_META.values()))


def admission_error(pentest: dict, role: str | None) -> str | None:
    """THE shared spawn-admission rule (server spawn callback, overseer launch, fork/merge, headless). None =
    admit; otherwise the error returned to the caller, naming the limit hit. Order:
      1. budget EXHAUSTED → refuse everything (spawn_block_reason).
      2. runaway ceiling: agents ever launched >= total_launch_cap → refuse everything.
      3. wrap-up band (pentest token/time use >= WRAP_AT): only roles in WRAPUP_ADMIT_ROLES (validator, reporter)
         are admitted — they finish what exists instead of starting new exploration.
      4. the active cap: active_agent_count >= max_agents → refuse, EXCEPT the pentest's FIRST reporter, which is
         always admitted once (rules 1-2 still apply) so a report can be written."""
    pid = pentest.get("id")
    blocked = spawn_block_reason(pentest, role)
    if blocked:
        return blocked
    ceiling = total_launch_cap(pentest)
    if launched_count(pid) >= ceiling:
        return (f"Runaway guard: this pentest has already launched {ceiling} agents in total (the hard ceiling) — "
                "STOP spawning and do NOT retry. Record your results (report_finding / record_data / "
                "validate_finding as your role allows) and summarise what remains.")
    first_reporter = role == "reporter" and not _reporter_launched(pid)
    if pid and limits(pentest).any_budget and REG.pentest_state(pid) == "wrap-up" and role not in WRAPUP_ADMIT_ROLES:
        return (f"Pentest budget is at >= {round(wrap_at(pentest) * 100)}% (wrap-up band): only validator / reporter "
                "agents may start now, to finish existing work. Do NOT spawn or retry — record your results with "
                "the pipeline tools and summarise.")
    cap = max_agents(pentest)
    if not first_reporter and active_agent_count(pid) >= cap:
        return (f"Active-agent limit ({cap}) reached for this pentest — {cap} agents are still working. Do NOT "
                "retry the spawn: record your results (report_finding / record_data / validate_finding as your "
                "role allows) and summarise; a slot frees when a working agent finishes its stage.")
    return None


def in_wrapup_band(pentest: dict) -> bool:
    """Is the pentest at/above the wrap-up threshold on any budget? Used to gate validators in the
    wrap-up band to critical/high findings only."""
    pid = pentest.get("id")
    if not pid or not limits(pentest).any_budget:
        return False
    return REG.pentest_state(pid) == "wrap-up"


def final_reporter_allowed(pentest: dict, role: str | None) -> bool:
    """With the budget EXHAUSTED, the pentest's FIRST reporter is still admitted (on its reserve) — once."""
    pid = pentest.get("id")
    return (role == "reporter" and bool(pid) and not _reporter_launched(pid)
            and reporter_reserve_tokens(pentest) > 0)


def spawn_block_reason(pentest: dict, role: str | None = None) -> str | None:
    pid = pentest.get("id")
    if pid and limits(pentest).any_budget and REG.pentest_state(pid) == "exhausted" and \
            not final_reporter_allowed(pentest, role):
        return ("The pentest budget is EXHAUSTED — do NOT spawn or retry. Record your results and summarise; the "
                "operator decides whether to raise the budget.")
    return None


def _kick(pid: str) -> None:
    P = REG.pentests.get(pid)
    if not P or not P["queue"]:
        return
    t = _drainers.get(pid)
    if t is not None and not t.done():
        ev = P.get("wake")
        if ev is not None:
            ev.set()  # a slot freed: re-check now instead of at the next poll
        return
    try:
        _drainers[pid] = asyncio.get_running_loop().create_task(_drain(pid))
    except RuntimeError:
        pass


def _can_start_now(pid: str, pentest: dict) -> float:
    lim = limits(pentest)
    P = REG.pentest(pid)
    return slot_wait(REG.running_count(pid), lim.max_concurrent, P["last_start"], time.monotonic(), lim.spawn_delay_s)


def _mark_start(pid: str, sid: str) -> None:
    P = REG.pentest(pid)
    P["last_start"] = time.monotonic()
    s = REG.session(sid, pid)
    s["status"] = "starting"
    s["kind"] = "agent"


async def _start(pid: str, sid: str, factory: Callable[[str], Awaitable[dict]]) -> dict:
    _mark_start(pid, sid)
    try:
        res = await factory(sid)
    except Exception:
        REG.session(sid, pid)["status"] = "error"
        raise
    if not isinstance(res, dict) or res.get("error"):
        REG.session(sid, pid)["status"] = "error"
        _kick(pid)
    return res


async def admit_spawn(pentest: dict, parent_id: str | None, role: str, name: str | None,
                      factory: Callable[[str], Awaitable[dict]]) -> dict:
    """Spawn admission. Unpaced pentest → launch now (today's behaviour, fresh session id). Paced → start now if a
    slot is free and the spawn gap has passed, else QUEUE (FIFO) and return the reserved id at once."""
    pid = pentest.get("id") or ""
    blocked = spawn_block_reason(pentest, role)
    if blocked:
        return {"error": blocked}
    if not limits(pentest).paced or not pid:
        return await factory(None)  # unpaced: exactly today's launch (launch_agent mints the id)
    ensure_started()
    P = REG.pentest(pid)
    sid = uuid.uuid4().hex[:12]
    if not P["queue"] and _can_start_now(pid, pentest) == 0:
        return await _start(pid, sid, factory)
    P["queue"].append((sid, factory, parent_id))
    s = REG.session(sid, pid)
    s.update(role=role, parent=parent_id, kind="agent", status="queued")
    n = len(P["queue"])
    await _note(parent_id or sid, f"queued: {n} agent{'s' if n != 1 else ''} waiting for a slot "
                                  f"(max_concurrent={limits(pentest).max_concurrent}, "
                                  f"spawn_delay_s={limits(pentest).spawn_delay_s or 0:g}) — '{role}' starts "
                                  "automatically when one frees.", pid)
    _kick(pid)
    return {"id": sid, "name": name or f"{role}-{sid[:4]}", "role": role, "pending": True}


async def _drain(pid: str) -> None:
    P = REG.pentest(pid)
    P["wake"] = wake = asyncio.Event()

    async def _nap(s: float) -> None:
        try:
            await asyncio.wait_for(wake.wait(), timeout=s)
        except asyncio.TimeoutError:
            pass

    while P["queue"]:
        wake.clear()  # before the check, so a release that lands during it still wakes the nap
        pentest = _pentests().get(pid) or {"id": pid}
        head_role = (REG.sessions.get(P["queue"][0][0]) or {}).get("role")
        final_rep = REG.pentest_state(pid) == "exhausted" and final_reporter_allowed(pentest, head_role)
        if (pentest.get("spawn_paused") or REG.pentest_state(pid) == "exhausted") and not final_rep:
            await _nap(1.0)  # held, never dropped: the operator may un-pause / raise the budget
            continue
        wait = _can_start_now(pid, pentest)
        if wait > 0:
            await _nap(min(wait, 0.5))
            continue
        sid, factory, parent_id = P["queue"].popleft()
        try:
            await _start(pid, sid, factory)
        except Exception:
            log.exception("queued spawn failed (pentest=%s)", pid)
        if P["queue"]:
            n = len(P["queue"])
            await _note(parent_id or sid, f"queued: {n} agent{'s' if n != 1 else ''} waiting for a slot", pid)


# ---- own loop (openai_adapter) ----
def _own_limits(agent: Any) -> Limits | None:
    pid = getattr(agent, "pentest_id", None)
    if not pid:
        return None
    lim = limits(_pentests().get(pid))
    return lim if lim.any_budget else None


async def own_loop_gate(agent: Any) -> bool:
    """Before each own-loop model step: True = make the call, False = end the turn cleanly. ok → proceed;
    wrap-up → append the wrap-up instruction once; exhausted → ONE final step restricted to recording tools,
    then every further step/turn is refused with a note (never auto-resumed)."""
    if _own_limits(agent) is None:
        if getattr(agent, "_budget_allowed", None) is not None:
            agent._budget_allowed = None
        return True
    sid = agent.session_id
    REG.observe(sid, getattr(agent, "_tok_in", 0), getattr(agent, "_tok_out", 0), agent.pentest_id,
                cache_read=getattr(agent, "_tok_cr", None))
    s = REG.session(sid)
    if s["runtime"] is None:
        s["runtime"] = "openai"
    before = REG.pentest(s["pid"])["state"] if s["pid"] else "ok"
    pst = REG.pentest_state(s["pid"])
    if s["pid"] and pst != before:
        await apply(REG._pentest_transition(s["pid"], before, pst))
    st = REG.agent_state(sid)
    if st == "ok":
        s["wrap_sent"] = s["final_used"] = False
        agent._budget_allowed = None
        return True
    if st == "wrap-up":
        agent._budget_allowed = None
        s["final_used"] = False
        if not s["wrap_sent"]:
            s["wrap_sent"] = True
            agent._messages.append({"role": "user", "content": WRAPUP_TEXT})
            await agent.publish({"kind": "note", "session_id": sid,
                                 "message": "budget at ≥85% — wrap-up instruction injected."})
        return True
    if not s["final_used"]:
        s["final_used"] = True
        agent._budget_allowed = RECORDING_TOOLS
        agent._messages.append({"role": "user", "content": FINAL_TEXT})
        await agent.publish({"kind": "note", "session_id": sid, "message": (
            "budget exhausted — one final step with recording tools only, then this agent stops taking turns.")})
        return True
    await agent.publish({"kind": "note", "session_id": sid, "message": (
        "budget exhausted — turn ended without a model call. Raise the budget in the pentest settings, then "
        "message the agent to continue.")})
    return False


def tools_for(agent: Any) -> list:
    """The tool schemas for the next own-loop request (only recording tools during the final step)."""
    allowed = getattr(agent, "_budget_allowed", None)
    tools = agent._tools
    if allowed is None:
        return tools
    kept = [t for t in tools if (t.get("function") or {}).get("name") in allowed]
    return kept or tools  # an empty tools array 400s on some providers; deny_tool still blocks execution


def deny_tool(agent: Any, name: str) -> str | None:
    allowed = getattr(agent, "_budget_allowed", None)
    if allowed is None or name in allowed:
        return None
    return (f"DENIED: budget exhausted — only recording tools ({', '.join(sorted(allowed))}) are available in "
            "this final step.")


def usage_snapshot(pid: str) -> dict:
    return REG.snapshot(pid)


async def shutdown() -> None:
    """App shutdown: persist the usage totals and stop the consumer / queue drainers."""
    REG.flush()
    for t in [_consumer, *_drainers.values()]:
        if t is not None and not t.done():
            t.cancel()
