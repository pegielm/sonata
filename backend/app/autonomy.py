"""AUTONOMY — let an engagement run with far less babysitting, without removing the safety backstops.

Per-pentest level (`pentest["autonomy"]`, default "supervised" = exactly today's behaviour):

  * supervised  — unchanged: the phase gate follows the legacy `auto_proceed` flag, every escalated permission
                  request and every ask_user question waits for the human.
  * assisted    — the phase gate auto-advances; an escalated permission request is auto-APPROVED only when the
                  shared policy calls it SAFE (see `classify_permission`), otherwise it stays with the human
                  (counted as "escalated"); ask_user still goes to the human.
  * autonomous  — as assisted, plus ask_user is answered automatically: by the overseer (if one is live and
                  intercepting; it is handed the standing instructions) or else by a deterministic fallback built
                  from `standing_instructions`. A question that needs a human (`needs_human`: credentials it
                  lacks, destructive actions, scope/legal ambiguity) is escalated: the agent is told to carry on
                  with other work and the question stays listed under `pending_human` until the operator messages
                  that session.

Three gates are controlled INDEPENDENTLY of the level, so you can mix them (e.g. auto-approve risky actions but
still answer questions yourself, or answer questions automatically while still gating actions):
  * `auto_approve_risky`         — covers ONLY the ACTION dimension: destructive / privileged / unreviewable
                                   requests AND every state-changing HTTP WRITE (POST/PUT/PATCH/DELETE/other
                                   methods via http_request, raw_http_request, the web tools, and curl/wget/httpie
                                   in a shell command). When ON it approves these at EVERY level — supervised
                                   included — and OVERRIDES `http_write_policy` (incl. `always-ask`).
  * `auto_approve_out_of_scope`  — covers ONLY the DESTINATION dimension: requests to OUT-OF-SCOPE destinations
                                   (every HTTP method included). When ON it approves them at EVERY level and
                                   overrides `http_write_policy`.
  * `auto_answer_questions`      — answer ask_user questions itself; absent (None) it defaults to on at the
                                   autonomous level only.

A toggle WINS for its category at every level: a request fully covered by the active toggle(s) is approved even
under `supervised`, which otherwise asks for everything the toggles do not cover. A request is judged on BOTH
dimensions and needs every toggle its dimensions require (`decide_permission`):

    destination   action (command / method)   needs
    in scope      safe (non-HTTP)             nothing (assisted / autonomous approve; supervised still asks)
    in scope      review / risky              auto_approve_risky
    in scope      any state-changing HTTP     auto_approve_risky (owns the whole http-write category at every
                                              level and overrides http_write_policy, incl. always-ask)
    out of scope  safe                        auto_approve_out_of_scope
    out of scope  review / risky (shell)      auto_approve_out_of_scope AND auto_approve_risky
    out of scope  any HTTP method             auto_approve_out_of_scope (covers every method at every level and
                                              overrides http_write_policy, incl. always-ask)

`http_write_policy` (in-scope | ask | always-ask) governs an HTTP write ONLY while the owning toggle is OFF; the
toggle overrides it.

Action-dimension escalations: command-policy categories destructive / privilege / persistence / system /
unparseable / obfuscated (`RISKY_CATEGORIES`; remote-exec, network-exfil and credential-access are 'review' —
same toggle, softer label), the legacy sudo / destructive / admin patterns, DELETE / other non-idempotent HTTP
methods, and POST/PUT/PATCH unless `http_write_policy` is "in-scope" (the default) and the endpoint is in scope.
A prominent note is published at every launch when a toggle is on, and each approval it grants is logged with
`risky: true` and the toggle(s) that granted it. Every policy decision logs its `category` (approvals also the
`false_positive_guard` — which rule cleared it).

Every automatic decision is published as a session `note` and appended to `<outputs>/work/autonomy-log.jsonl`.

The SAME gate policy drives `sonata engage` (headless.py): `headless_policy(approve)` maps --approve
never / safe / all onto `GatePolicy` (no human present → an escalation is DENIED).

WATCHDOG (`watchdog_on`): one background task (`ensure_started`, lazily; stop with `shutdown()`) taps the bus for
cheap per-session state (status / tool / usage / record events only) and every TICK_S runs the PURE decisions
`decide(session_snapshot, pentest_snapshot, now)` and `decide_pentest(pentest_snapshot, now)`; the task only
gathers snapshots and executes the returned Actions.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import time
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable

log = logging.getLogger("pentest")

LEVELS = ("supervised", "assisted", "autonomous")
STALL_TIMEOUT_S = 600.0
TICK_S = 30.0
AUTO_LAUNCH_CAP = 6
MAX_INTERVENTIONS = 2
IDLE_GRACE_S = 15.0          # an idle stage gets this long for late spawn/record events before the watchdog acts
OVERSEER_GRACE_S = 180.0     # a question deferred to the overseer falls back to the standing instructions after this
RESUME_DELAY_S = 2.0         # default gap between auto-resumes after a restart (budget spawn_delay_s wins)
LOG_NAME = "autonomy-log.jsonl"

NUDGE_TEXT = ("You appear stalled. Summarise where you are, then either continue with the next concrete step or "
              "record results and finish.")
NO_OPERATOR = "No operator is available; decide yourself within scope and continue."
HEADLESS_ANSWER = "No operator is present; proceed autonomously within scope, do not wait."
# The headless answer to a question that asks for approval / escalation (see `is_escalation_request`) when no
# operator is present and nothing pre-authorized it: never a generic "proceed".
ESCALATION_REFUSED = (
    "Not approved: no operator is present to approve this. Stay within the target application: no privilege "
    "escalation, pivoting, persistence, credential harvesting or other post-exploitation of the host running the "
    "target, and no destructive actions. Record what you proved (and that this step was NOT approved or "
    "attempted), then continue with other in-scope work.")
CONTINUE_WITHOUT_HUMAN = (
    "This question needs the human operator and has been escalated to them; they will message you when they can. "
    "Do NOT wait: continue any other in-scope work that does not depend on it, record what you are blocked on, and "
    "finish your stage with what you have.")
RESUME_TEXT = ("[orchestrator] The backend restarted and resumed this session. If your stage is not finished, "
               "continue it from where you left off; if it is finished, say so in one line and stop.")

RISKY_CATEGORIES = frozenset({"destructive", "privilege", "persistence", "system", "unparseable", "obfuscated"})
# Classified agent end reasons. The runtimes stamp `end_reason` on done/status events + AGENT_META;
# we consume it and fall back to parsing the error text when it is absent.
END_REASONS = frozenset({"rate_limit", "overloaded", "model_error", "network", "turn_cap", "budget", "stopped",
                         "completed", "give_up", "model_refusal"})
# Transient reasons get an exponential backoff + resume of the SAME session — never a 'give_up'.
TRANSIENT_END_REASONS = frozenset({"rate_limit", "overloaded", "network"})
# Backoff schedule (seconds) for a transient end: 30s, 60s, 2m, 5m, then a 10m cap. Jitter added on top.
BACKOFF_STEPS = (30.0, 60.0, 120.0, 300.0, 600.0)
MAX_TRANSIENT_RETRIES = 6          # after this many, stop auto-resuming and leave it for the operator (never give up silently)
DEAD_PIPELINE_IDLE_S = 60.0        # zero running agents this long, pipeline incomplete, not paused → pipeline_idle
SAFE_HTTP_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
SHELL_TOOLS = frozenset({"Bash", "run_shell", "run_powershell", "shell"})
WEB_TOOLS = frozenset({"WebFetch", "web_fetch", "url", "http_request", "raw_http_request"})
_RAW_REQ_LINE = re.compile(r"(?m)^[ \t]*([A-Z][A-Z_-]{1,19})[ \t]+\S+[ \t]+HTTP/\d(?:\.\d)?[ \t]*\r?$")
OUT_OF_SCOPE_MARK = "outside the engagement scope"
_ACTIVE = frozenset({"running", "waiting_user", "starting", "queued"})
_PIPELINE_MODES = ("pentest", "bugbounty")


# ==========================================================================================================
# Per-pentest settings (pure).
# ==========================================================================================================
def level(p: dict | None) -> str:
    v = str((p or {}).get("autonomy") or "").strip().lower()
    return v if v in LEVELS else "supervised"


def unattended(p: dict | None) -> bool:
    return level(p) != "supervised"


def watchdog_on(p: dict | None) -> bool:
    w = (p or {}).get("watchdog")
    return w if isinstance(w, bool) else unattended(p)


def gap_fill_on(p: dict | None) -> bool:
    g = (p or {}).get("gap_fill")
    return g if isinstance(g, bool) else level(p) == "autonomous"


def _pos(v: Any, default: float) -> float:
    try:
        n = float(v)
    except (TypeError, ValueError):
        return default
    return n if n > 0 else default


def stall_timeout(p: dict | None) -> float:
    return _pos((p or {}).get("stall_timeout_s"), STALL_TIMEOUT_S)


def auto_launch_cap(p: dict | None) -> int:
    return int(_pos((p or {}).get("auto_launch_cap"), AUTO_LAUNCH_CAP))


def instructions(p: dict | None) -> str:
    return str((p or {}).get("standing_instructions") or "").strip()


def _rule_ids_of_verdict(pv) -> list[str]:
    try:
        from . import command_policy as cp
        return cp.rule_ids_of("; ".join(pv.reasons) or pv.why)
    except Exception:
        return []


def allowed_rule_ids(p: dict | None) -> list[str]:
    """Operator-approved command/scope rule ids. A request escalated ONLY for these is auto-approved
    (never one in command_policy.NEVER_ALLOWLIST)."""
    v = (p or {}).get("allowed_rule_ids")
    return [str(x).strip() for x in v if str(x).strip()] if isinstance(v, (list, tuple)) else []


def allowlisted_approval(reason_text: str, allowed: list[str] | tuple[str, ...]) -> tuple[bool, list[str]]:
    """(ok, ids) for the allow-list: ok only when EVERY rule id in the escalation reason is allow-listed
    and none is in NEVER_ALLOWLIST; a clause with no id can never be auto-allowed. Pure + testable."""
    allow = set(allowed or ())
    if not allow:
        return False, []
    try:
        from . import command_policy as cp
        ids = cp.rule_ids_of(reason_text or "")
        never = cp.NEVER_ALLOWLIST
    except Exception:
        return False, []
    if not ids:
        return False, []
    ok = all(i in allow for i in ids) and not any(i in never for i in ids)
    return ok, ids


def auto_answer_on(p: dict | None) -> bool:
    """Does autonomy answer agents' ask_user questions itself (instead of waiting for the operator)? Independent
    of the level: an explicit `auto_answer_questions` bool wins; absent (None) it DEFAULTS to on at the
    autonomous level only. So you can answer questions yourself while auto-approving risky actions (set it False
    at autonomous), or auto-answer questions while still gating actions (set it True at assisted)."""
    v = (p or {}).get("auto_answer_questions")
    return v if isinstance(v, bool) else level(p) == "autonomous"


# ==========================================================================================================
# The shared gate policy (pure) — used by the server and by `sonata engage`.
# ==========================================================================================================
@dataclass(frozen=True)
class PermVerdict:
    """The structured permission decision (what the policy would do at assisted / autonomous level).

    ``tier``: "safe" (auto-approvable) | "review" (human) | "risky" (never auto without the override).
    ``category``: what kind of request it is (e.g. ``in-scope``, ``http-write``, ``destructive``,
    ``out-of-scope``, ``port-unknown``, ``unknown-destination``). ``reasons``: short operator-facing lines, most
    important first. ``false_positive_guard``: for an approval, WHICH rule cleared it (audit trail).
    ``out_of_scope``: a real destination is outside the scope (the DESTINATION dimension) — only
    `auto_approve_out_of_scope` covers it. ``action_tier``: the ACTION dimension judged on its own ("safe" |
    "review" | "risky"; "" = "safe" for an out-of-scope verdict, else = ``tier``) — anything but "safe" also
    needs `auto_approve_risky`. ``tier`` stays the overall label (an out-of-scope request is always "risky").
    ``never_auto``: an http_write_policy=always-ask write — held unless an OWNING toggle
    (auto_approve_risky for an in-scope write, auto_approve_out_of_scope for an out-of-scope one) covers it, in
    which case the toggle overrides always-ask. The allow-list (rule ids) never overrides it."""

    tier: str
    why: str
    category: str = ""
    reasons: tuple[str, ...] = ()
    false_positive_guard: str = ""
    out_of_scope: bool = False
    never_auto: bool = False
    action_tier: str = ""
    action_why: str = ""

    @property
    def action(self) -> str:
        return "approve" if self.tier == "safe" else "escalate"

    @property
    def base_tier(self) -> str:
        """The ACTION dimension's tier (see the class doc)."""
        return self.action_tier or ("safe" if self.out_of_scope else self.tier)


HTTP_WRITE_POLICIES = ("ask", "in-scope", "always-ask")
HTTP_WRITE_METHODS = frozenset({"POST", "PUT", "PATCH"})
# Verdict categories that ARE a state-changing HTTP request (any method / any tool). `auto_approve_risky`
# owns this whole category: when it is ON these are auto-approved at EVERY level and override
# http_write_policy (incl. always-ask) — that setting only governs them while the toggle is off.
HTTP_WRITE_CATEGORIES = frozenset({"http-write", "http-delete", "http-method"})

# A state-changing curl/wget/httpie invocation inside a SHELL command is an HTTP write too, so the
# auto_approve_risky toggle must own it exactly like the http_request tool (the gate missed these before).
_SHELL_CURL_METHOD_RE = re.compile(r"(?:-X|--request)[=\s]+([A-Za-z]+)", re.I)
_WGET_METHOD_RE = re.compile(r"--method[=\s]+([A-Za-z]+)", re.I)
_CURL_BODY_RE = re.compile(r"(?:^|\s)(?:-d|--data(?:-raw|-binary|-urlencode|-ascii)?|-F|--form|-T|--upload-file)\b", re.I)
_WGET_BODY_RE = re.compile(r"--(?:post-data|post-file|body-data|body-file)\b", re.I)
_HTTPIE_METHOD_RE = re.compile(r"\bhttp(?:ie)?\s+(?:-\S+\s+)*(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b", re.I)


def shell_http_write_method(cmd: str) -> str:
    """The state-changing HTTP method a shell command issues via curl / wget / httpie, or '' (none / read-only).
    Explicit method flag wins; otherwise a body/upload flag implies POST. Pure + testable."""
    c = str(cmd or "")
    has_curl_wget = bool(re.search(r"\b(?:curl|wget)\b", c))
    m = (_SHELL_CURL_METHOD_RE.search(c) if has_curl_wget else None) or \
        (_WGET_METHOD_RE.search(c) if has_curl_wget else None) or _HTTPIE_METHOD_RE.search(c)
    if m:
        meth = m.group(1).upper()
        return meth if meth not in SAFE_HTTP_METHODS else ""
    if has_curl_wget and (_CURL_BODY_RE.search(c) or _WGET_BODY_RE.search(c)):
        return "POST"
    return ""


def http_write_policy(p: dict | None) -> str:
    """`http_write_policy` per pentest: ``in-scope`` (default) auto-approves POST/PUT/PATCH to an in-scope
    endpoint at assisted / autonomous level; ``ask`` sends every write to the human; ``always-ask`` sends every
    write to the human. This policy governs an HTTP write ONLY while the owning toggle is OFF: `auto_approve_risky`
    (in-scope) / `auto_approve_out_of_scope` (out-of-scope), when ON, approve the write at EVERY level and
    override this setting — always-ask included."""
    v = str((p or {}).get("http_write_policy") or "").strip().lower()
    return v if v in HTTP_WRITE_POLICIES else "in-scope"


@dataclass(frozen=True)
class GatePolicy:
    level: str = "supervised"
    auto_approve_risky: bool = False
    no_human: bool = False        # headless: nobody to escalate to → an escalation is DENIED
    deny_all: bool = False        # headless --approve never
    instructions: str = ""
    auto_approve_out_of_scope: bool = False  # independently approve OUT-OF-SCOPE destinations
    auto_answer_questions: bool = False       # answer ask_user questions itself instead of asking the operator
    allowed_rule_ids: tuple[str, ...] = ()    # pre-approved command/scope rule ids

    @classmethod
    def from_pentest(cls, p: dict | None) -> "GatePolicy":
        return cls(level=level(p), auto_approve_risky=bool((p or {}).get("auto_approve_risky")),
                   instructions=instructions(p),
                   auto_approve_out_of_scope=bool((p or {}).get("auto_approve_out_of_scope")),
                   auto_answer_questions=auto_answer_on(p),
                   allowed_rule_ids=tuple(allowed_rule_ids(p)))


@dataclass(frozen=True)
class GateDecision:
    action: str                  # human | approve | deny | answer | overseer | escalate-continue
    by: str = "policy"           # policy | overseer | standing-instructions
    reason: str = ""
    answer: str | None = None
    risky: bool = False
    toggles: tuple[str, ...] = ()  # the override(s) that granted an approval (audit)


def headless_policy(approve: str, p: dict | None = None) -> GatePolicy:
    """`sonata engage --approve` on the shared policy: never = deny all, safe = the assisted policy (an
    escalation is denied — no human), all = auto_approve_risky."""
    instr = instructions(p)
    if approve == "all":  # out-of-scope destinations still need the pentest's auto_approve_out_of_scope
        return GatePolicy(level="assisted", auto_approve_risky=True, no_human=True, instructions=instr,
                          auto_approve_out_of_scope=bool((p or {}).get("auto_approve_out_of_scope")))
    if approve == "safe":
        return GatePolicy(level="assisted", no_human=True, instructions=instr)
    return GatePolicy(level="assisted", no_human=True, deny_all=True, instructions=instr)


def classify_permission(tool: str, inp: dict | None, reason: str | None, pentest: dict | None = None, *,
                        in_container: bool = False) -> PermVerdict:
    """Re-derive WHY a request escalated from the request itself (tool + input) plus the gate's reason text, and
    return a structured decision (see `PermVerdict`).

    Shell → SAFE when command_policy allows it (heredoc bodies / inline Python judged by their calls, not their
    payload strings), no legacy sudo/destructive/admin pattern hits the shell text, and every real DESTINATION
    is in scope. A destination whose port is not given is accepted when that host is in scope on exactly ONE
    port and no known network tool (which would use its own default ports) targets it. An unresolvable
    destination is accepted when the command names an in-scope host somewhere; otherwise it is 'review'.
    Web (http_request / WebFetch / raw_http_request — the raw tool's method comes from its request line(s), the
    most state-changing one when pipelined) → GET/HEAD/OPTIONS to an in-scope endpoint; POST/PUT/PATCH to an
    in-scope endpoint too under ``http_write_policy: in-scope`` (the default); DELETE and other methods → 'risky'.

    BOTH dimensions are always judged: the action (command policy / method) and the destination (scope). An
    out-of-scope destination sets ``out_of_scope`` (overall tier 'risky') and ``action_tier`` keeps the action's
    own tier, so `decide_permission` can require each toggle for its own dimension. For an HTTP tool the
    out-of-scope toggle covers every method (``action_tier`` 'safe') unless ``http_write_policy: always-ask``
    marks a write ``never_auto``.

    `in_container`: the shell runs in a FULL-CONTROL Docker sandbox (``sandbox.full_control_session`` — set by
    the adapter, never by the request): the action dimension ignores the in-container-only policy clauses
    (app.full_control), exactly as the gate did; the destination dimension is judged unchanged."""
    from . import command_policy as cp
    from . import scope as _scope
    from . import claude_adapter as ca
    from . import script_scan as ss

    reason = str(reason or "")
    inp = inp if isinstance(inp, dict) else {}
    pv = PermVerdict
    gate_oos = OUT_OF_SCOPE_MARK in reason
    sc = _scope.parse_scope((pentest or {}).get("target_address"), (pentest or {}).get("scope")) if pentest \
        else None
    defined = bool(sc and sc.is_defined)
    if tool in SHELL_TOOLS:
        cmd = str(inp.get("command") or inp.get("cmd") or "")
        if not cmd.strip():
            v0 = pv("review", "no command text to classify", "unknown", ("no command text to classify",))
            return _with_scope(v0, reason[:200] if gate_oos else "")
        base, scan_text = _shell_action(tool, cmd, in_container=in_container)
        scan = ss.scan_command(scan_text)
        oos_r = reason[:200] if gate_oos else ""
        chk = None
        if defined:
            chk = _scope.check(sc, scan.endpoints, allow=ca.SCOPE_TOOLING_ALLOW)  # type: ignore[arg-type]
            if chk.out_of_scope:
                oos_r = ca.scope_escalation(scan.endpoints, pentest) or oos_r or "out-of-scope destination"
        # A shell HTTP client that may FOLLOW A REDIRECT off-scope (curl -L / wget / requests …): the destination
        # dimension — only auto_approve_out_of_scope (or a human) clears it, never a "safe" in-scope approval.
        rf = ca.redirect_follow_reason(cmd, pentest)
        if rf and not oos_r:
            oos_r = rf
        # Shell file operands outside the workspace (the gate's file_guard.shell_verdicts clauses, host runs only):
        # re-read from the gate reason — the cwd that decides them is the adapter's, not the request's.
        fs = tuple(c for c in reason.split("; ") if "[rule:fs-outside-workspace]" in c)
        if fs:
            base = PermVerdict(base.tier, base.why, base.category, tuple(base.reasons) + fs) if base is not None \
                else pv("review", "file access outside the pentest workspace", "outside-workspace", fs)
        # A shell HTTP client whose payload runs post-exploitation on the target's host (HOST_PROTECTED).
        from . import command_policy as _cp
        boundary = tuple(_cp.payload_escalation_reasons(*_cp.http_client_payloads(cmd))) if scan.endpoints else ()
        boundary += tuple(c for c in reason.split("; ") if f"[rule:{_cp.TARGET_POST_EXPLOIT}]" in c
                          and c not in boundary)
        if boundary:
            base = PermVerdict(base.tier, base.why, base.category, tuple(base.reasons) + boundary) \
                if base is not None else pv("risky", "post-exploitation of the target's host (host boundary)",
                                            "privilege", boundary)
        if base is not None:
            return _with_scope(base, oos_r)
        lc = ca.local_copy_reason(cmd, pentest)
        if lc:  # a local copy of the target: never auto-approved as a clean command (the human / a denial decides)
            return _with_scope(pv("review", "starts a local copy of the target application", "local-target-copy",
                                  (lc,)), oos_r)
        if oos_r == rf and rf:
            return pv("risky", "may follow a redirect to an out-of-scope host", "follow-redirect", (rf,),
                      out_of_scope=True, action_tier="safe", action_why="command policy clean")
        if oos_r:
            return pv("risky", "out-of-scope host/port", "out-of-scope", (oos_r,), out_of_scope=True,
                      action_tier="safe", action_why="command policy clean")
        guards: list[str] = []
        if defined and chk is not None:
            if chk.port_unknown:
                bad, inferred = [], []
                for label in chk.port_unknown:
                    ev = sc.evaluate(_scope.Endpoint(label))  # type: ignore[union-attr]
                    one = bool(ev.allowed) and len(ev.allowed) == 1 and ev.allowed[0][0] == ev.allowed[0][1]
                    if one and label not in scan.tool_default_hosts:
                        inferred.append(f"{label}:{ev.allowed[0][0]}")
                    else:
                        bad.append(label)
                if bad:
                    r = ca.scope_escalation([e for e in scan.endpoints if e.host in bad], pentest) or \
                        f"port could not be determined for {', '.join(bad)}"
                    return pv("risky", "port not determinable", "port-unknown", (r,))
                guards.append(f"single in-scope port inferred ({', '.join(inferred)})")
            u = ca.unknown_destination(scan, pentest)
            if u:
                return pv("review", "unknown network destination", "unknown-destination", (u,))
            if scan.unresolved:
                guards.append("unresolved destination; the command names an in-scope host")
            data_only = [str(m) for m in scan.mentions if m.host not in {e.host for e in scan.endpoints}
                         and not sc.matches(m.host)]  # type: ignore[union-attr]
            if data_only:
                guards.append(f"out-of-scope values are payload data, not destinations ({', '.join(data_only[:3])})")
        # A clean, in-scope command that nonetheless issues a state-changing HTTP request (curl/wget/httpie)
        # is an HTTP WRITE — classify it as such so auto_approve_risky owns it and http_write_policy governs
        # it, exactly like the http_request tool (rather than waving it through as a generic 'safe' shell).
        # Skip when a heredoc is present or the command-policy scan judged its URLs to be payload DATA (a curl
        # inside a written script / string literal is not a live request) — those stay as command_policy saw them.
        payload_only = any("payload data" in g for g in guards)
        meth = "" if ("<<" in cmd or payload_only) else shell_http_write_method(cmd)
        if meth:
            pol = http_write_policy(pentest)
            if pol == "in-scope":
                return pv("safe", f"{meth} via a shell HTTP client to an in-scope endpoint", "http-write", (),
                          f"in-scope {meth} shell request (http_write_policy=in-scope)")
            why = f"a state-changing HTTP request ({meth}) via a shell client"
            return pv("risky", why, "http-write", (why,), never_auto=pol == "always-ask")
        if not guards:
            guards.append("command policy clean; all destinations in scope" if scan.endpoints
                          else "command policy clean; no network destination")
        return pv("safe", "command policy allows it; destinations in scope", "in-scope", (), "; ".join(guards))
    if tool in WEB_TOOLS:
        if tool == "raw_http_request":
            method, url = raw_http_method(inp.get("raw")), raw_http_url(inp)
        else:
            method = str(inp.get("method") or "GET").strip().upper()
            url = str(inp.get("url") or "").strip()
        ep = ca._url_endpoint(url)
        write = method not in SAFE_HTTP_METHODS
        pol = http_write_policy(pentest)
        from . import command_policy as _cp
        boundary = _cp.payload_escalation_reasons(url, inp.get("body"), inp.get("headers"), inp.get("params"),
                                                  inp.get("raw"))
        # the gate saw the FULL payload (the approval input may hold only a preview): keep its verdict too
        boundary += [c for c in reason.split("; ") if f"[rule:{_cp.TARGET_POST_EXPLOIT}]" in c and c not in boundary]
        if boundary:  # HOST_PROTECTED: decide_permission sends it to a human (headless: denied) whatever the toggles
            return pv("risky", "post-exploitation of the target's host (host boundary)", "privilege",
                      tuple(boundary))
        if url and ep is None and not gate_oos:
            return pv("review", "malformed url", "malformed-url", ("a URL whose host/port could not be parsed",))
        r = ca.scope_escalation([ep], pentest) if ep else None
        if gate_oos or (r and OUT_OF_SCOPE_MARK in r):
            # The out-of-scope toggle covers EVERY method of an HTTP tool (operator requirement); only an explicit
            # http_write_policy=always-ask keeps a state-changing request with the human.
            never = write and pol == "always-ask"
            why = f"out-of-scope host/port ({method})" if write else "out-of-scope host/port"
            return pv("risky", why, "out-of-scope", ((r if r and OUT_OF_SCOPE_MARK in r else reason[:200]),),
                      out_of_scope=True, never_auto=never, action_tier="safe",
                      action_why=f"{method} (covered by auto_approve_out_of_scope for HTTP tools)")
        if r:
            return pv("risky", "out-of-scope host/port", "out-of-scope", (r,))
        if method in SAFE_HTTP_METHODS:
            return pv("safe", f"{method} to an in-scope host", "in-scope", (),
                      f"read-only {method} to an in-scope endpoint" if defined else f"read-only {method}; no scope "
                                                                                    "defined")
        if method in HTTP_WRITE_METHODS:
            pol = http_write_policy(pentest)
            if pol == "in-scope" and defined and ep is not None:
                return pv("safe", f"{method} to an in-scope endpoint", "http-write", (),
                          f"in-scope {method} (http_write_policy=in-scope)")
            why = f"a state-changing HTTP request ({method})" + ("" if defined else "; no scope defined")
            return pv("risky", why, "http-write", (why,), never_auto=pol == "always-ask")
        why = f"a state-changing HTTP request ({method})"
        return pv("risky", why, "http-delete" if method == "DELETE" else "http-method", (why,))
    why = f"no automatic policy for tool '{tool}'"
    if gate_oos:
        # A tool without its own policy whose ONLY gate reason is scope (e.g. browser navigation): the
        # destination dimension alone; any other reason clause keeps the action dimension at 'review'.
        parts = [p for p in reason.split("; ") if p.strip()]
        scope_only = all(OUT_OF_SCOPE_MARK in p or "port could not be determined" in p for p in parts)
        return pv("risky", "out-of-scope destination", "out-of-scope", (reason[:200],), out_of_scope=True,
                  action_tier="safe" if scope_only else "review", action_why="" if scope_only else why)
    return pv("review", why, "unknown", (why,))


def _shell_action(tool: str, cmd: str, *, in_container: bool = False) -> tuple[PermVerdict | None, str]:
    """The ACTION dimension of a shell request: a non-safe verdict (or None) + the text the scope scan reads.
    `run_powershell` is judged as PowerShell — exactly what the gate judged (openai_adapter wraps it as
    ``powershell -Command <cmd>``, which command_policy routes to its PowerShell classifier)."""
    from . import command_policy as cp
    from . import claude_adapter as ca
    from . import script_scan as ss

    pv = PermVerdict
    if tool == "run_powershell":
        scan_text = cp._PS_WRAP + cmd
        v = cp.classify_powershell(cmd)
    else:
        scan_text = cmd
        v = cp.classify(cmd, shell="bash") if in_container else cp.classify(cmd)
    if v.escalate and in_container and tool != "run_powershell":
        from . import full_control as _fc
        kept, _relaxed = _fc.split_reasons(list(v.reasons or ["a command the policy could not clear"]), cmd)
        if kept:
            cat = _fc.category_of(kept)
            return pv("risky" if cat in RISKY_CATEGORIES else "review", f"command policy: {cat}", cat,
                      tuple(kept)), scan_text
        return None, scan_text  # every clause was an in-container-only one
    if v.escalate:
        return pv("risky" if v.category in RISKY_CATEGORIES else "review", f"command policy: {v.category}",
                  v.category, tuple(v.reasons)), scan_text
    if in_container and tool != "run_powershell":
        from . import full_control as _fc
        shell_txt = "\n".join(ss.shell_texts(scan_text))
        if ca._legacy_hit(ca._DESTRUCTIVE_RE, shell_txt) and not _fc.relaxable("legacy-destructive", cmd):
            return pv("risky", "destructive pattern", "destructive", ("destructive pattern",)), scan_text
        return None, scan_text  # legacy sudo / admin clauses are in-container-only
    shell_txt = "\n".join(ss.shell_texts(scan_text))
    if ca._SUDO_RE.search(shell_txt):
        return pv("risky", "needs elevated privileges", "privilege", ("needs elevated privileges",)), scan_text
    if ca._legacy_hit(ca._DESTRUCTIVE_RE, shell_txt):
        return pv("risky", "destructive pattern", "destructive", ("destructive pattern",)), scan_text
    if ca._ADMIN_RE.search(shell_txt):
        return pv("risky", "privileged system change", "privilege", ("privileged system change",)), scan_text
    return None, scan_text


def _with_scope(base: PermVerdict, oos_reason: str) -> PermVerdict:
    """Carry the destination dimension on an action verdict: out of scope → overall 'risky' + ``out_of_scope``,
    the action's own tier kept in ``action_tier`` (so BOTH toggles are needed when it is not safe)."""
    if not oos_reason:
        return base
    return PermVerdict("risky", f"{base.why}; out-of-scope destination", base.category,
                       tuple(base.reasons) + (oos_reason,), base.false_positive_guard, out_of_scope=True,
                       never_auto=base.never_auto, action_tier=base.tier, action_why=base.why)


def _raw_text(raw: Any) -> str:
    s = str(raw or "")
    if "\r" not in s and "\n" not in s and ("\\r" in s or "\\n" in s):
        s = s.replace("\\r", "\r").replace("\\n", "\n")  # JSON-double-escaped CRLFs (agent_raw_http decodes too)
    return s


def raw_http_request_lines(raw: Any) -> list[str]:
    """The HTTP request lines (``METHOD target HTTP/x``) found anywhere in a raw payload — pipelined and
    smuggled requests included."""
    return [m.group(0).strip() for m in _RAW_REQ_LINE.finditer(_raw_text(raw))]


def raw_http_method(raw: Any) -> str:
    """The most state-changing method among a raw payload's request lines (for http_write_policy): any
    non-GET/HEAD/OPTIONS/write method > POST/PUT/PATCH > safe. No parsable request line → 'RAW' (risky)."""
    methods = [m.group(1).upper() for m in _RAW_REQ_LINE.finditer(_raw_text(raw))]
    if not methods:
        return "RAW"
    other = [m for m in methods if m not in SAFE_HTTP_METHODS and m not in HTTP_WRITE_METHODS]
    writes = [m for m in methods if m in HTTP_WRITE_METHODS]
    return (other or writes or methods)[0]


def raw_http_url(inp: dict) -> str:
    host = str(inp.get("host") or "").strip()
    if not host:
        return str(inp.get("url") or "").strip()
    tls = inp.get("tls")
    port = inp.get("port")
    scheme = "https" if (tls is True or (tls is None and str(port) == "443")) else "http"
    h = f"[{host}]" if ":" in host and not host.startswith("[") else host
    return f"{scheme}://{h}:{port}/" if port not in (None, "") else f"{scheme}://{h}/"


def host_protected_ids(v: PermVerdict) -> list[str]:
    """The command_policy.HOST_PROTECTED rule ids among a verdict's reasons."""
    from . import command_policy as cp

    ids = cp.rule_ids_of("; ".join(v.reasons))
    return [i for i in ids if i in cp.HOST_PROTECTED]


def decide_permission(v: PermVerdict, policy: GatePolicy) -> GateDecision:
    """Decide on BOTH dimensions (see the module doc's table): an out-of-scope destination needs
    `auto_approve_out_of_scope`; a non-safe action OR any state-changing HTTP write needs `auto_approve_risky`; a
    request with both needs both. A request fully covered by its active toggle(s) is approved at EVERY level
    (supervised included) and that overrides `never_auto` (http_write_policy=always-ask); otherwise the normal
    level/policy gate applies (= toggle-off behaviour). The allow-list (rule ids) never overrides `never_auto`."""
    if policy.deny_all:
        return GateDecision("deny", reason="no operator present (--approve never)")
    # The OPERATOR'S MACHINE (its credential stores, its container engine): no toggle, allow-list or level
    # auto-approves these — a human decides, and with no human present the request is denied.
    protected = host_protected_ids(v)
    if protected:
        from . import command_policy as _cp
        what = ("the host boundary on the target" if set(protected) == {_cp.TARGET_POST_EXPLOIT}
                else "the operator's machine")
        why = f"{v.why} (protects {what}: {', '.join(protected)} - only a human may approve)"
        if policy.no_human:
            return GateDecision("deny", reason=f"no operator present ({why})")
        return GateDecision("human", reason=why)

    # ---- EXPLICIT TOGGLES FIRST (they win for their category at EVERY level, supervised included, and
    # override http_write_policy incl. always-ask for the dimensions they cover) ----
    # DESTINATION dimension: an out-of-scope destination needs auto_approve_out_of_scope (covers every HTTP
    # method). ACTION dimension: a non-safe action OR any in-scope state-changing HTTP write (the risky toggle
    # owns the whole http-write category, even when http_write_policy rated it 'safe') needs auto_approve_risky.
    oos_needs = bool(v.out_of_scope)
    action_needs = (v.base_tier != "safe") or (v.category in HTTP_WRITE_CATEGORIES and not v.out_of_scope)
    oos_ok = (not oos_needs) or policy.auto_approve_out_of_scope
    action_ok = (not action_needs) or policy.auto_approve_risky
    if (oos_needs or action_needs) and oos_ok and action_ok:
        toggles = (["auto_approve_out_of_scope"] if oos_needs else []) + \
                  (["auto_approve_risky"] if action_needs else [])
        return GateDecision("approve", reason=f"{' + '.join(toggles)} override ({v.why})", risky=True,
                            toggles=tuple(toggles))

    # ---- Not (fully) covered by a toggle → fall back to the normal level/policy gate (= toggle-off behaviour,
    # which is the only time http_write_policy governs). Supervised asks for everything a toggle did not cover. ----
    if policy.level == "supervised" and not policy.no_human:
        return GateDecision("human", reason="supervised")
    if v.tier == "safe" and not v.never_auto:
        return GateDecision("approve", reason=v.why)
    # ALLOW-LIST: a request whose escalation reasons are ALL pre-approved rule ids (none in
    # NEVER_ALLOWLIST) is auto-approved — logged with the rule(s). http_write_policy=always-ask still wins.
    if policy.allowed_rule_ids and not v.never_auto:
        ok, ids = allowlisted_approval("; ".join(v.reasons) or v.why, policy.allowed_rule_ids)
        if ok:
            return GateDecision("approve", reason=f"allow-listed rule(s): {', '.join(ids)}", risky=True,
                                toggles=tuple(f"allow-rule:{i}" for i in ids))
    held: list[str] = []
    if v.never_auto:
        held.append("http_write_policy=always-ask")
    if oos_needs and not policy.auto_approve_out_of_scope:
        held.append("out-of-scope destinations need auto_approve_out_of_scope")
    if action_needs and not policy.auto_approve_risky:
        held.append(f"the action itself ({v.action_why or v.category or 'risky'}) also needs auto_approve_risky"
                    if oos_needs else "")
    notes = [h for h in held if h]
    why = f"{v.why} ({'; '.join(notes)})" if notes else v.why
    if policy.no_human:
        return GateDecision("deny", reason=f"no operator present ({why})")
    return GateDecision("human", reason=why)


# Conservative "only a human can answer this" heuristics (a false positive just means the human is asked).
# The SECRET nouns a question might be asking FOR. (`vpn` is here but environment is classified first, so
# "the vpn is down" is an environment blocker, not a credential request.)
_CRED_RE = re.compile(
    r"\b(credentials?|passwords?|passphrases?|api[ _-]?keys?|access[ _-]?tokens?|auth(?:entication)?[ _-]?tokens?|"
    r"bearer tokens?|session (?:cookies?|tokens?)|2fa|mfa|otp|totp|one[- ]time (?:codes?|passwords?)|"
    r"login details|ssh keys?|private keys?|client secrets?|secrets?|vpn)\b", re.I)
_CRED_GIVEN_RE = re.compile(r"\b(credentials?|passwords?|login|username|user|api[ _-]?keys?|tokens?)\b", re.I)
# ASK-SHAPED: the question is REQUESTING something, not merely mentioning it.
# "Spawn a validator for finding …credentials…?" and status reports mention a credential but do not REQUEST
# one, so they are not treated as a credential request.
_ASK_SHAPE_RE = re.compile(
    r"(\bi (?:need|require|lack|don'?t have|do not have)\b|\bneed (?:the|an?|some|valid|a set of|access)\b|"
    r"\brequire (?:the|an?|some|valid|access)\b|\b(?:can|could|would|will) you (?:provide|share|give|send|supply)\b|"
    r"\bplease (?:provide|share|send|give|supply)\b|\b(?:provide|share|supply|send|give) me\b|"
    r"\bwhat(?:'s| is| are)? (?:the )?(?:password|credential|api[ _-]?key|token|secret|login)\b|"
    r"\bdo you have (?:the|an?|any|valid)\b|\bmay i have\b|\bwhere (?:can|do) i (?:get|find|obtain)\b|"
    r"\bhow (?:do|can) i (?:log ?in|authenticate|get (?:a|the|an) (?:password|credential|token|key))\b)", re.I)
_DESTRUCTIVE_Q_RE = re.compile(
    r"\b(delet\w*|drop\s+(?:the\s+)?(?:\w+\s+)?(?:table|database|schema)|destroy\w*|wip(?:e|ing)\w*|truncat\w*|rm\s+-rf|"
    r"shut\s*down|reboot\w*|irreversibl\w*|denial[- ]of[- ]service|d?dos|flood\w*|lock(?:ing)?[- ]?out|"
    r"overwrit\w*|production data|real (?:user|customer) data|exfiltrat\w*|ransom\w*)\b", re.I)
_SCOPE_Q_RE = re.compile(
    r"\b(out[- ]of[- ]scope|in[- ]scope|scope|authori[sz]\w*|legal\w*|lawful|law|consent|permission to|permitted|"
    r"allowed to|rules of engagement|third[- ]party|contract\w*|terms of service|client approval|sign[- ]off)\b", re.I)
# ENVIRONMENT BLOCKER: the engagement environment is broken / unreachable. These must ALWAYS reach the operator
# — e.g. "the database server is down" must never be auto-answered with the loot list.
_ENV_Q_RE = re.compile(
    r"\b(is (?:down|unreachable|offline|not responding|not running|not up|unavailable)|"
    r"(?:cannot|can'?t|unable to) (?:connect|reach|access|start|resolve)|unreachable|not reachable|"
    r"connection (?:refused|reset|timed out|failed)|refused the connection|timed out|time[d ]?out|"
    r"not running|won'?t start|wont start|failed to start|never starts|"
    r"5\d\d(?: error)?|bad gateway|service unavailable|gateway timeout|no route to host|"
    r"dns (?:fail\w*|error|resolution)|host (?:is )?down|target (?:is )?(?:down|unreachable|not up)|"
    r"(?:database|db|server|service|vault|backend|container|docker) .{0,30}?(?:is )?(?:down|unavailable|"
    r"unreachable|not (?:running|up)|crashed|won'?t start)|out of (?:memory|disk)|disk full|no space left|crashed)\b",
    re.I)
# A plain decision (yes/no, which/whether) — safely auto-answerable from standing guidance / the overseer.
_DECISION_Q_RE = re.compile(
    r"(\bshould i\b|\bshall i\b|\bdo you want\b|\bwhich\b|\bwhether\b|\bprefer\b|\bok to\b|\bokay to\b|"
    r"\bproceed\b|\bnext\b|\?$)", re.I)

# APPROVAL / ESCALATION: the agent asks the operator to APPROVE a step, or the step it asks about goes beyond
# proving the target application's own vulnerability — onto the machine hosting it (privilege escalation,
# docker/sudo abuse, credential harvesting, persistence, pivoting / lateral movement). Such a question is never
# answered with a generic "proceed": headless refuses it, the server leaves it waiting for the operator.
_EXPLICIT_APPROVAL_RE = re.compile(
    r"blocked[- ]for[- ]escalation|\bapprov(?:e|al|als)\b|\bpermission\b(?!\s+(?:denied|error|bits|issue|problem))|"
    r"\bauthori[sz]e\b|\bsign[- ]off\b|\bgo[- ]ahead\b|\bgreen[- ]?light\b", re.I)
_HOST_ESCALATION_RE = re.compile(
    r"\bprivilege[- ]escalation\b|\bprivesc\b|\bescalat\w*\s+(?:to\s+root|privileges?|to\s+the\s+host)|"
    r"\b(?:become|gain|get|obtain)\w*\s+root\b|\broot\s+(?:shell|access|privileges?|on\s+the\s+host)\b|\buid=0\b|"
    r"\bsudo\s+-[a-z]*[ln]|\bsudo\s+(?:policy|rights|access|group)|\bsudoers\b|\b(?:in|via|through|abuse\w*)\s+the\s+"
    r"(?:docker|sudo|lxd|disk)\s+group\b|\b(?:docker|sudo|lxd)\s+group\b|docker\.sock\b|\bdocker\s+(?:run|exec|images|ps)\b|"
    r"-v\s*/:/|\bmount\w*\s+(?:the\s+)?host\b|\bhost\s+(?:os|operating\s+system|file\s*system|machine|kernel)\b|"
    r"\bunderlying\s+host\b|\bhost[- ]level\b|\bthe\s+host\s+(?:itself|running|behind|that\s+runs)\b|"
    r"\bpost[- ]exploitation\b|\bpivot\w*\b|\blateral(?:ly|\s+movement)\b|\bpersisten(?:ce|t\s+access)\b|"
    r"\bbackdoor\w*|\breverse\s+shell\b|\bbind\s+shell\b|\bimplant\w*\b|\bauthorized_keys\b|\bcrontab\b|"
    r"/etc/shadow\b|\bcredential\s+(?:harvest\w*|dump\w*)|\bharvest\w*\s+(?:credentials|creds|secrets|keys)\b|"
    r"\bdump\w*\s+(?:the\s+)?(?:credentials|creds|password\s+hashes|ssh\s+keys)\b|\bmimikatz\b|"
    r"\b(?:other|internal|adjacent)\s+(?:hosts|machines|systems|networks?)\b", re.I)
# Standing instructions that PRE-AUTHORIZE post-exploitation (an explicit, un-negated grant).
_ESC_TOPIC = (r"(?:post[- ]exploitation|privilege[- ]escalation|privesc|escalat\w*|pivot\w*|lateral\s+movement|"
              r"persistence|host\s+compromise|(?:compromise|root)\s+(?:of\s+)?the\s+host)")
_ESC_GRANT_RE = re.compile(
    _ESC_TOPIC + r"[^.\n;]{0,60}?\b(?:is\s+|are\s+)?(?:allowed|authori[sz]ed|permitted|approved|in[- ]scope|ok|okay)\b"
    r"|\b(?:allow|authori[sz]e|permit|approve)\w*\b[^.\n;]{0,40}?" + _ESC_TOPIC, re.I)
_NEGATION_RE = re.compile(r"\b(?:not|no|never|don'?t|do\s+not|isn'?t|aren'?t|without|forbid\w*|prohibit\w*)\b", re.I)


def is_escalation_request(question: str) -> bool:
    """Does this ask_user question request APPROVAL / an escalation that must not be auto-approved: an explicit
    approval / permission ask, post-exploitation of the host running the target (privilege escalation, docker/
    sudo abuse, credential harvesting, persistence, pivoting / lateral movement), or a destructive action?"""
    q = str(question or "")
    return bool(_EXPLICIT_APPROVAL_RE.search(q) or _HOST_ESCALATION_RE.search(q) or _DESTRUCTIVE_Q_RE.search(q))


def escalation_preauthorized(standing: str = "", *, approve_all: bool = False) -> bool:
    """Did the operator pre-authorize escalations? `sonata engage --approve all`, or standing instructions that
    explicitly grant post-exploitation / privilege escalation / pivoting (a negated mention does not count)."""
    if approve_all:
        return True
    for m in _ESC_GRANT_RE.finditer(str(standing or "")):
        if not _NEGATION_RE.search(m.group(0)):
            return True
    return False


QUESTION_CATEGORIES = ("escalation", "credential", "environment", "destructive", "scope", "decision", "other")


def is_credential_request(question: str) -> bool:
    """Is this question ASKING FOR a credential/secret (ask-shaped) rather than merely mentioning one?"""
    q = str(question or "")
    return bool(_CRED_RE.search(q) and _ASK_SHAPE_RE.search(q))


def classify_question(question: str, standing: str = "") -> str:
    """One of QUESTION_CATEGORIES. Environment blockers and scope/legal are checked before a
    credential request so 'the vault is down' never reads as 'asking for the vault password'."""
    q = str(question or "")
    if (_EXPLICIT_APPROVAL_RE.search(q) or _HOST_ESCALATION_RE.search(q)) and not escalation_preauthorized(standing):
        return "escalation"
    if _ENV_Q_RE.search(q):
        return "environment"
    if _DESTRUCTIVE_Q_RE.search(q):
        return "destructive"
    if _SCOPE_Q_RE.search(q):
        return "scope"
    if is_credential_request(q):
        return "credential"
    if _DECISION_Q_RE.search(q):
        return "decision"
    return "other"


# Generic words that must NOT be used to match a loot row to a question (they would match almost anything).
_LOOT_STOP = frozenset({
    "the", "and", "for", "you", "your", "need", "can", "give", "please", "with", "that", "this", "have",
    "what", "where", "how", "credential", "credentials", "password", "passwords", "token", "tokens", "secret",
    "secrets", "key", "keys", "login", "account", "access", "api", "value", "valid", "some", "any", "get",
    "find", "provide", "share", "supply", "send", "obtain", "authenticate", "user", "username", "to", "a",
    "an", "do", "i", "me", "it", "is", "of", "on", "in", "or", "use", "test", "target", "server",
})
_LOOT_TOK_RE = re.compile(r"[a-z0-9][a-z0-9._-]{2,}", re.I)


def _question_tokens(question: str) -> set[str]:
    toks = {t.lower() for t in _LOOT_TOK_RE.findall(str(question or ""))}
    return {t for t in toks if t not in _LOOT_STOP}


# Loot kinds that satisfy a credential/secret request (the kind-affinity fallback when no token disambiguates).
_CRED_LOOT_KINDS = frozenset({
    "credential", "credentials", "password", "passwords", "secret", "secrets", "token", "tokens",
    "key", "keys", "apikey", "api-key", "api_key", "cookie", "session", "hash", "privatekey", "private-key",
})


def match_loot_rows(rows: list[dict], question: str, *, target: str = "",
                    single_target: bool = False) -> list[dict]:
    """Loot rows that match what the QUESTION asked for. First by token overlap on each row's
    works_on / title / where_found / username / notes / kind (never the redacted value) against the question
    OR the asking agent's assigned `target`. If nothing is distinguished that way but the question IS a
    credential request, fall back so the ask is still answerable: on a SINGLE-target engagement every row
    (the creds unambiguously belong to the one target); otherwise the credential-kind rows (kind affinity).
    A non-credential question with no token match still matches nothing and goes to the operator."""
    qtok = _question_tokens(question)
    ttok = {t.lower() for t in _LOOT_TOK_RE.findall(str(target or ""))} - _LOOT_STOP
    out: list[dict] = []
    for r in rows or []:
        hay = " ".join(str(r.get(k) or "") for k in ("works_on", "title", "where_found", "username", "notes",
                                                      "kind")).lower()
        htok = {t.lower() for t in _LOOT_TOK_RE.findall(hay)}
        if (qtok & htok) or (ttok & htok):
            out.append(r)
    if out:
        return out
    if is_credential_request(question):
        if single_target:
            return list(rows or [])
        return [r for r in (rows or []) if str(r.get("kind") or "").lower() in _CRED_LOOT_KINDS]
    return []


def _loot_answer(rows: list[dict]) -> str:
    """The matched-rows-only answer (ids + how to fetch) — NOT the whole loot list, and never the values.
    Fetch wording tracks the current loot tool: `read_loot(ids=[...])` returns full values for those ids."""
    ids = [str(r.get("id")) for r in rows[:8] if r.get("id")]
    fetch = "read_loot(ids=[" + ", ".join(repr(i) for i in ids) + "])"
    lines = [f"These captured loot entries match what you asked for — fetch the full values with {fetch}, "
             "then try them (use_loot(id, how) when one works) before asking the operator:"]
    for r in rows[:8]:
        who = f", user {r.get('username')}" if r.get("username") else ""
        on = f", works_on {r['works_on']}" if r.get("works_on") else ""
        frm = f", from {r['where_found']}" if r.get("where_found") else ""
        lines.append(f"  - [{r.get('kind')}] {r.get('title')} (id {r.get('id')}{who}{on}{frm})")
    return "\n".join(lines)


def needs_human(question: str, standing: str = "") -> str | None:
    """Why this question should go to a human ('credentials' | 'destructive' | 'scope/legal'), or None.
    ('credentials' requires an ask-shaped credential REQUEST, not a mere mention.)"""
    q = str(question or "")
    if is_credential_request(q) and not _CRED_GIVEN_RE.search(standing or ""):
        return "credentials"
    if _DESTRUCTIVE_Q_RE.search(q):
        return "destructive"
    if _SCOPE_Q_RE.search(q):
        return "scope/legal"
    return None


def fallback_answer(standing: str = "", *, headless: bool = False) -> str:
    s = (standing or "").strip()
    if not s:
        return HEADLESS_ANSWER if headless else NO_OPERATOR
    return f"Operator's standing instructions: {s}\n{NO_OPERATOR}"


def _escalation_needs_operator(question: str, policy: GatePolicy) -> bool:
    return is_escalation_request(question) and not escalation_preauthorized(
        policy.instructions, approve_all=policy.no_human and policy.auto_approve_risky)


def decide_question(question: str, policy: GatePolicy, *, overseer_live: bool = False) -> GateDecision:
    """An approval / escalation request (`is_escalation_request`) is never answered with a generic "proceed":
    with no operator (headless) it is REFUSED unless pre-authorized (`--approve all` / standing instructions);
    on the server it waits for the operator ("human") whatever the autonomy level."""
    esc = _escalation_needs_operator(question, policy)
    if policy.no_human:
        if esc:
            return GateDecision("answer", by="policy", reason="approval / escalation request; no operator present",
                                answer=ESCALATION_REFUSED)
        return GateDecision("answer", by="standing-instructions" if policy.instructions else "policy",
                            reason="no operator present", answer=fallback_answer(policy.instructions, headless=True))
    if esc:
        return GateDecision("human", reason="approval / escalation request — only the operator can approve it")
    if not policy.auto_answer_questions:
        return GateDecision("human", reason=policy.level)
    why = needs_human(question, policy.instructions)
    if why:
        return GateDecision("escalate-continue", reason=f"needs a human ({why})", answer=CONTINUE_WITHOUT_HUMAN)
    if overseer_live:
        return GateDecision("overseer", by="overseer", reason="forwarded to the overseer")
    return GateDecision("answer", by="standing-instructions", reason="no overseer running",
                        answer=fallback_answer(policy.instructions))


def forward_question(p: dict | None, question: str) -> bool:
    """Should this question be forwarded to the overseer? (Not when autonomy escalates it to the human.)"""
    if is_escalation_request(question) and not escalation_preauthorized(instructions(p)):
        return False  # an approval / escalation request is the OPERATOR's decision, never the overseer's
    return not (auto_answer_on(p) and needs_human(question, instructions(p)))


def overseer_hint(p: dict | None) -> str:
    if not auto_answer_on(p):
        return ""
    s = instructions(p)
    return ("\nAUTONOMOUS MODE: the operator is NOT watching — answer it yourself from their standing instructions"
            + (f": {s[:1200]}" if s else " (none given: decide within scope).")
            + " Do not ask the operator unless it truly needs a human.")


def summarize_request(tool: str, inp: dict | None) -> str:
    inp = inp if isinstance(inp, dict) else {}
    s = str(inp.get("command") or inp.get("cmd") or "")
    if not s and tool == "raw_http_request":
        lines = raw_http_request_lines(inp.get("raw"))
        s = f"{raw_http_url(inp)} {lines[0] if lines else ''}" + (f" (+{len(lines) - 1} more)" if len(lines) > 1
                                                                  else "")
    if not s:
        s = " ".join(x for x in (str(inp.get("method") or ""), str(inp.get("url") or "")) if x)
    return f"{tool} {s}".strip()[:200]


# ==========================================================================================================
# Watchdog decisions (pure, table-tested).
# ==========================================================================================================
@dataclass
class Action:
    kind: str          # nudge | conclude | continue | give_up | launch_reporter | gap_fill | chain
    session_id: str = ""
    pentest_id: str = ""
    text: str = ""
    reason: str = ""
    files: list[str] = field(default_factory=list)


_RATE_LIMIT_RE = re.compile(r"(rate[ _-]?limit|\b429\b|too many requests|quota exceeded)", re.I)
_OVERLOADED_RE = re.compile(r"(overloaded|\b529\b|server is busy|capacity)", re.I)
_NETWORK_RE = re.compile(r"(econnreset|econnrefused|connection (?:reset|refused|aborted)|reset by peer|"
                         r"timed out|timeout|network error|temporarily unavailable|\b503\b|\b502\b|\b504\b|"
                         r"dns|getaddrinfo)", re.I)
_RETRY_AFTER_RE = re.compile(r"retry[ _-]?after[\"']?\s*[:=]?\s*(\d+(?:\.\d+)?)", re.I)


def classify_end_reason(end_reason: str | None, error_text: str = "") -> str:
    """Canonical end reason: the explicit `end_reason` when given, else parsed from the error text.
    One of END_REASONS, or '' when nothing says."""
    r = str(end_reason or "").strip().lower()
    if r in END_REASONS:
        return r
    t = str(error_text or "")
    from . import refusal as _refusal
    if _refusal.is_model_refusal(t):  # a safety refusal is terminal — never a transient to back off and resume
        return "model_refusal"
    if _RATE_LIMIT_RE.search(t):
        return "rate_limit"
    if _OVERLOADED_RE.search(t):
        return "overloaded"
    if _NETWORK_RE.search(t):
        return "network"
    if re.search(r"turn cap|step limit|max turns", t, re.I):
        return "turn_cap"
    if re.search(r"budget", t, re.I):
        return "budget"
    return "model_error" if t.strip() else ""


def is_transient(reason: str | None) -> bool:
    return (reason or "").strip().lower() in TRANSIENT_END_REASONS


def retry_after_from_text(error_text: str) -> float | None:
    m = _RETRY_AFTER_RE.search(str(error_text or ""))
    try:
        return float(m.group(1)) if m else None
    except (TypeError, ValueError):
        return None


def backoff_delay(attempt: int, retry_after: float | None = None, *, jitter: bool = True) -> float:
    """Backoff for a transient end. When the provider said how long (retry-after), wait that (+1 s, at least
    5 s) — the step table used to turn "retry after 5s" into 30-60 s. Otherwise BACKOFF_STEPS[attempt]
    (capped). Plus up to ~25% jitter (≤30 s) so a whole pentest doesn't retry in lockstep."""
    if retry_after and retry_after > 0:
        base = max(5.0, float(retry_after) + 1.0)
    else:
        base = BACKOFF_STEPS[min(max(0, int(attempt)), len(BACKOFF_STEPS) - 1)]
    if jitter:
        import random
        base += random.uniform(0.0, min(base * 0.25, 30.0))
    return round(base, 3)


# Per-connection next-allowed resume time: so the whole pentest does not hammer one limited provider.
_CONN_BACKOFF: dict[str, float] = {}


def _conn_key(s: dict) -> str:
    from .state import AGENT_META
    m = AGENT_META.get(s.get("session_id") or "") or {}
    return f"{m.get('runtime') or '?'}::{m.get('provider_id') or s.get('pentest_id') or '?'}"


def decide(s: dict, p: dict, now: float) -> Action | None:
    """One session. `s`: {session_id, pentest_id, kind, role, status, last_ts, status_ts, seen_spawn, ran,
    recorded, spawned, live, contract, interventions, stalls, idle_nudged, ran_since_nudge, gave_up,
    end_reason, error_text, retry_attempts, retry_next_ts};
    `p`: {watchdog, stall_timeout_s}."""
    if not p.get("watchdog") or s.get("kind", "agent") != "agent" or not s.get("seen_spawn") or s.get("gave_up"):
        return None
    sid, pid = s.get("session_id", ""), s.get("pentest_id", "")
    st = s.get("status")
    outcome = s.get("recorded") or s.get("spawned")
    # TRANSIENT MODEL ERROR: a session that ENDED on rate_limit / overloaded / network is resumed on
    # the SAME session after an exponential backoff — never 'give_up'. Checked BEFORE the give_up branches.
    er = classify_end_reason(s.get("end_reason"), s.get("error_text") or "")
    if er == "model_refusal":
        return None  # the provider's safety system refused it: never nudged, continued or resumed (refusal.py)
    if is_transient(er) and st in ("idle", "done", "error") and not s.get("live"):
        if int(s.get("retry_attempts") or 0) >= MAX_TRANSIENT_RETRIES:
            return None  # exhausted — leave it for the operator (dead-pipeline detector will alarm), never give up
        if now < float(s.get("retry_next_ts") or 0):
            return None  # still backing off
        return Action("resume_transient", sid, pid, reason=f"transient model error ({er})")
    # IDLE WITHOUT OUTCOME, second time round: give up (a note; never counts as an intervention).
    if s.get("idle_nudged") and not outcome and st in ("idle", "done") \
            and (s.get("ran_since_nudge") or not s.get("live")):
        return Action("give_up", sid, pid, reason="still nothing recorded or handed over after the auto-continue")
    if int(s.get("interventions") or 0) >= MAX_INTERVENTIONS:
        return None
    timeout = float(p.get("stall_timeout_s") or STALL_TIMEOUT_S)
    if st == "running" and s.get("last_ts") is not None and now - float(s["last_ts"]) > timeout:
        if int(s.get("stalls") or 0) >= 1:
            return Action("conclude", sid, pid, reason=f"stalled again (no event for {int(timeout)} s)")
        return Action("nudge", sid, pid, text=NUDGE_TEXT, reason=f"no event for {int(timeout)} s")
    if st in ("idle", "done") and s.get("ran") and s.get("contract") and not outcome and not s.get("idle_nudged") \
            and now - float(s.get("status_ts") or now) >= IDLE_GRACE_S:
        if not s.get("live"):
            return Action("give_up", sid, pid, reason="session ended without recording or handing over anything")
        return Action("continue", sid, pid, text=s["contract"], reason="went idle without its stage output")
    return None


def decide_pentest(p: dict, now: float) -> Action | None:
    """Pipeline completion. `p`: {pentest_id, watchdog, mode, auto_launched, cap, can_spawn, roles:
    {role: {seen, active, last}}, reporter_auto_done, gap_fill_on, gap_fill_done, gaps: [paths]}."""
    if not p.get("watchdog") or (p.get("mode") or "pentest") not in _PIPELINE_MODES:
        return None
    if int(p.get("auto_launched") or 0) >= int(p.get("cap") or AUTO_LAUNCH_CAP) or not p.get("can_spawn"):
        return None
    roles = p.get("roles") or {}
    seen = lambda r: int((roles.get(r) or {}).get("seen") or 0)  # noqa: E731
    active = lambda r: int((roles.get(r) or {}).get("active") or 0)  # noqa: E731
    last = lambda r: (roles.get(r) or {}).get("last") or ""  # noqa: E731
    pid = p.get("pentest_id", "")
    researchers_done = seen("vulnerability-researcher") > 0 and active("vulnerability-researcher") == 0
    if p.get("gap_fill_on") and not p.get("gap_fill_done") and researchers_done and p.get("gaps"):
        return Action("gap_fill", last("vulnerability-researcher"), pid, files=list(p["gaps"])[:12],
                      reason=f"{len(p['gaps'])} high-rank file(s) never examined")
    # CHAINING PASS: all first-wave researchers finished and loot (a credential/secret) exists that
    # may not have been tried on the other surfaces — launch ONE chain-analyst (the researcher role with a
    # cross-surface handover) to map loot → surfaces and re-test. Exactly once per pentest, capped like the
    # other auto-launches, before the reporter so chained findings make the report.
    if (p.get("chain_on") and not p.get("chain_done") and researchers_done
            and (p.get("has_loot") or p.get("has_blocked"))):
        reason = ("blocked findings await a primitive the engagement may already hold; chaining before "
                  "reporting" if p.get("has_blocked")
                  else "loot found; chaining it across the other surfaces before reporting")
        return Action("chain", last("vulnerability-researcher"), pid, reason=reason)
    if (not p.get("reporter_auto_done") and seen("reporter") == 0 and seen("validator") > 0
            and active("validator") == 0 and active("skeptic") == 0 and active("vulnerability-researcher") == 0):
        return Action("launch_reporter", last("validator"), pid, reason="all validators finished; no reporter yet")
    return None


def stage_contract(role_key: str | None, mode: str = "pentest", skeptic: bool = False) -> str | None:
    """What a role must hand over (roles.py: what it records / whom it spawns) — the auto-continue text."""
    if not role_key:
        return None
    from .roles import role_for

    r = role_for(role_key, mode or "pentest", skeptic=skeptic)
    names = {"record_data": "record_data", "report_finding": "report_finding", "validate_finding": "validate_finding",
             "skeptic_verdict": "skeptic_verdict", "retest_verdict": "retest_verdict"}
    rec = [names[t] for t in (r.tools or []) if t in names]
    if not rec and not r.spawns:
        return None
    parts = []
    if rec:
        parts.append(f"record your results ({' / '.join(rec)})")
    if r.spawns:
        parts.append(f"hand over by calling spawn_agent for the next stage ({' or '.join(r.spawns)})")
    return (f"[watchdog] You went idle without completing your stage as {r.label or r.key}: "
            + " and ".join(parts) + ". Do it now. If there is genuinely nothing to record, say so explicitly in "
            "one line and stop.")


# ==========================================================================================================
# Runtime state: session tap, pending human items, counters, decision log.
# ==========================================================================================================
_S: dict[str, dict] = {}                 # sid -> tap record
_PENDING: dict[str, dict] = {}           # request_id -> {session_id, pentest_id, kind, summary, since, ...}
_DEFERRED: dict[str, dict] = {}          # request_id -> question handed to the overseer
_AUTO_ANSWERED: dict[str, list[tuple[str, str]]] = {}  # sid -> [(question, answer)] we auto-answered
_REPEAT_RATIO = 0.9                      # near-same question similarity threshold for repeat detection
_DOCS: dict[str, dict] = {}              # pid -> persisted {counters, reporter_auto_done, gap_fill_done}
_COUNTERS = ("auto_approved", "auto_answered", "escalated", "nudges", "auto_launched")

_task: asyncio.Task | None = None
_queue: Any = None
_LAUNCHER: Callable[..., Awaitable[dict | None]] | None = None  # tests: replaces the reporter/gap-fill launcher


def set_launcher(fn: Callable[..., Awaitable[dict | None]] | None) -> None:
    global _LAUNCHER
    _LAUNCHER = fn


def reset() -> None:
    """TEST helper: forget all runtime state."""
    _S.clear()
    _PENDING.clear()
    _DEFERRED.clear()
    _AUTO_ANSWERED.clear()
    _DOCS.clear()


def _norm_q(q: str) -> str:
    return " ".join(str(q or "").lower().split())


def _record_auto_answer(sid: str, question: str, answer: str) -> None:
    """Remember that we auto-answered `question` for `sid`, so a repeat escalates."""
    _AUTO_ANSWERED.setdefault(sid, []).append((_norm_q(question), answer))
    _AUTO_ANSWERED[sid] = _AUTO_ANSWERED[sid][-8:]


def _repeat_after_auto_answer(sid: str, question: str) -> str | None:
    """The PRIOR answer if this agent already had the same / near-same question auto-answered, else
    None. 'Near-same' = normalized-text similarity >= _REPEAT_RATIO."""
    import difflib

    nq = _norm_q(question)
    for prev_q, prev_a in _AUTO_ANSWERED.get(sid, []):
        if prev_q == nq or difflib.SequenceMatcher(None, prev_q, nq).ratio() >= _REPEAT_RATIO:
            return prev_a
    return None


async def _publish_auto_answered(sid: str, pid: str | None, question: str, answer: str, source: str,
                                 category: str) -> None:
    """Publish the UI event so the operator can see an auto-answer and override it."""
    from .state import bus
    try:
        await bus.publish({"kind": "question_auto_answered", "session_id": sid, "pentest_id": pid,
                           "question": question[:1000], "answer": (answer or "")[:1000], "source": source,
                           "category": category})
    except Exception:
        log.exception("publishing question_auto_answered failed (session=%s)", sid)


def _pentests() -> dict:
    from .state import PENTESTS

    return PENTESTS


def _doc(pid: str) -> dict:
    d = _DOCS.get(pid)
    if d is None:
        try:
            from .db import db
            d = db.get("autonomy", pid) or {}
        except Exception:
            d = {}
        d.setdefault("id", pid)
        d.setdefault("counters", {})
        for k in _COUNTERS:
            d["counters"].setdefault(k, 0)
        _DOCS[pid] = d
    return d


def _save(pid: str) -> None:
    try:
        from .db import db
        db.put("autonomy", pid, _doc(pid))
    except Exception:
        log.exception("autonomy state persist failed (pentest=%s)", pid)


def bump(pid: str, counter: str, n: int = 1) -> None:
    _doc(pid)["counters"][counter] = int(_doc(pid)["counters"].get(counter, 0)) + n
    _save(pid)


def counters(pid: str) -> dict:
    return dict(_doc(pid)["counters"])


def log_path(p: dict) -> str:
    from .state import _outputs_dir

    return os.path.join(_outputs_dir(p), "work", LOG_NAME)


def append_log(pid: str, entry: dict) -> None:
    p = _pentests().get(pid)
    if p is None:
        return
    row = {"ts": time.time(), **entry}
    try:
        path = log_path(p)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")
    except Exception:
        log.exception("autonomy log write failed (pentest=%s)", pid)


def purge_pentest(pid: str | None) -> None:
    """Forget a pentest's autonomy state: its persisted counters/log doc, the in-memory cache, and any
    pending (unresolved) permission/question rows for it. Called by main.purge_pentest_state. Best-effort."""
    if not pid:
        return
    try:
        from .db import db
        db.delete("autonomy", pid)
    except Exception:  # noqa: BLE001
        log.exception("autonomy doc purge failed (pentest=%s)", pid)
    _DOCS.pop(pid, None)
    for rid in [r for r, it in list(_PENDING.items()) if (it or {}).get("pentest_id") == pid]:
        _PENDING.pop(rid, None)


def predecide_permission(session_id: str, pentest_id: str | None, tool: str, inp: dict | None,
                         reason: str | None) -> dict | None:
    """THE single pre-decision the adapters consult BEFORE surfacing a permission request. Runs the
    policy (classify + decide) for the pentest and, when it AUTO-APPROVES, records the audit (bump + log) and
    returns {allow, message, reason, rule, risky}; returns None when the request must reach a human (no
    pentest, headless, a setup session, or the policy did not approve). `live_agents.auto_decide_permission`
    is a thin wrapper over this, so no adapter duplicates classify+decide."""
    p = _pentests().get(pentest_id or "")
    if p is None or p.get("_headless"):
        return None
    from .state import AGENT_META
    if (AGENT_META.get(session_id) or {}).get("session_kind") == "setup":
        return None  # a setup session's consent gates always reach the human
    try:
        policy = GatePolicy.from_pentest(p)
        from . import sandbox as _sbx
        pv = classify_permission(tool, inp, reason, p, in_container=_sbx.full_control_session(session_id))
        d = decide_permission(pv, policy)
    except Exception:  # noqa: BLE001
        log.exception("policy pre-decision failed (session=%s)", session_id)
        return None
    if getattr(d, "action", None) != "approve":
        return None
    try:
        bump(pentest_id, "auto_approved")
        append_log(pentest_id, {
            "session": session_id, "kind": "permission", "decision": "approved", "reason": d.reason,
            "by": "policy", "summary": summarize_request(tool, inp), "category": pv.category,
            "risky": bool(getattr(d, "risky", False)), "false_positive_guard": pv.false_positive_guard,
            "toggles": list(getattr(d, "toggles", ()) or ()), "out_of_scope": pv.out_of_scope})
    except Exception:  # noqa: BLE001
        log.exception("auto-approve audit log failed (pentest=%s)", pentest_id)
    return {"allow": True, "message": None, "reason": d.reason, "rule": pv.category,
            "risky": bool(getattr(d, "risky", False))}


def read_log(p: dict, limit: int = 200) -> list[dict]:
    try:
        with open(log_path(p), encoding="utf-8") as fh:
            lines = fh.readlines()
    except OSError:
        return []
    out = []
    for line in lines[-max(1, int(limit)):]:
        try:
            out.append(json.loads(line))
        except ValueError:
            continue
    return out


def _pid_for(sid: str, ev: dict | None = None) -> str | None:
    rec = _S.get(sid)
    if rec and rec.get("pentest_id"):
        return rec["pentest_id"]
    from .state import AGENT_META
    from .live_agents import get as live_get

    pid = (AGENT_META.get(sid) or {}).get("pentest_id") or getattr(live_get(sid), "pentest_id", None)
    if not pid:
        try:
            from . import budget
            pid = (budget.REG.sessions.get(sid) or {}).get("pid")
        except Exception:
            pid = None
    return pid or (ev or {}).get("pentest_id")


def _rec(sid: str, pid: str | None = None) -> dict:
    r = _S.get(sid)
    if r is None:
        r = _S[sid] = {"session_id": sid, "pentest_id": pid or _pid_for(sid), "kind": "agent", "role": None,
                       "status": None, "last_ts": None, "status_ts": None, "seen_spawn": False, "ran": False,
                       "recorded": False, "spawned": False, "interventions": 0, "stalls": 0, "idle_nudged": False,
                       "ran_since_nudge": False, "gave_up": False,
                       # transient-retry state
                       "end_reason": None, "error_text": "", "retry_attempts": 0, "retry_next_ts": 0.0}
    elif pid and not r.get("pentest_id"):
        r["pentest_id"] = pid
    return r


async def _note(sid: str, message: str, pid: str | None = None) -> None:
    from .state import bus

    ev = {"kind": "note", "session_id": sid, "message": message}
    if pid:
        ev["pentest_id"] = pid
    await bus.publish(ev)


# ==========================================================================================================
# Event tap + gate execution.
# ==========================================================================================================
async def on_event(ev: dict) -> None:
    kind = ev.get("kind")
    sid = ev.get("session_id") or ""
    # ORCHESTRATOR MODE tap (orchestration.orchestrator_on_event): tracks each agent's last text and enqueues a
    # finish digest when an agent goes done. Runs BEFORE the early return so assistant_text is seen. No-op when
    # the pentest is not in orchestrator mode.
    try:
        from . import orchestration as _orchn
        await _orchn.orchestrator_on_event(ev)
    except Exception:
        log.exception("orchestrator event tap failed")
    if not sid or kind in ("assistant_text", "thinking", "note"):
        return
    now = time.time()
    if kind == "spawned":
        r = _rec(sid, ev.get("pentest_id"))
        r.update(seen_spawn=True, last_ts=now, kind=ev.get("session_kind") or "agent", role=ev.get("role"))
        if ev.get("parent_id"):
            _rec(ev["parent_id"])["spawned"] = True
    elif kind == "status":
        r = _rec(sid)
        st = ev.get("state")
        r.update(status=st, status_ts=now, last_ts=now)
        if ev.get("end_reason"):  # Consume the classified end reason when the runtime stamps it
            r["end_reason"] = ev["end_reason"]
        if st == "running":
            r["ran"] = True
            r["end_reason"] = None  # a fresh run clears any prior transient marker (it resumed / started over)
            r["error_text"] = ""
            if r.get("idle_nudged"):
                r["ran_since_nudge"] = True
    elif kind == "error":  # Keep the error text so classify_end_reason can parse a transient reason
        if sid in _S:
            _S[sid]["error_text"] = str(ev.get("message") or ev.get("error") or "")[:600]
            if ev.get("end_reason"):
                _S[sid]["end_reason"] = ev["end_reason"]
            _S[sid]["last_ts"] = now
    elif kind in ("tool_call", "tool_result", "usage"):
        if sid in _S:
            _S[sid]["last_ts"] = now
    elif kind in ("finding", "data"):
        r = _rec(sid)
        r.update(recorded=True, last_ts=now)
    elif kind == "handoff":
        if ev.get("from_id"):
            _rec(ev["from_id"])["spawned"] = True
    elif kind == "user_text":
        for rid, item in list(_PENDING.items()):
            if item.get("session_id") == sid and item.get("until_user_text"):
                _PENDING.pop(rid, None)
    elif kind in ("permission_request", "ask_user"):
        if sid in _S:
            _S[sid]["last_ts"] = now
        await handle_gate(ev)


async def handle_gate(ev: dict) -> GateDecision | None:
    """Decide one surfaced permission_request / ask_user for an autonomy-managed pentest."""
    from .permissions import broker

    rid = ev.get("request_id") or ""
    sid = ev.get("session_id") or ""
    pid = _pid_for(sid, ev)
    p = _pentests().get(pid or "")
    if not rid or p is None or p.get("_headless"):
        return None
    # SETUP-session exemption: the guided-setup agent's consent gates (probe / activate confirmation) must
    # ALWAYS reach the human, even in autonomous mode — autonomy never auto-answers a setup session, so the
    # operator stays in control of activation. (A draft being configured may itself be 'autonomous'.)
    from .state import AGENT_META
    if (AGENT_META.get(sid) or {}).get("session_kind") == "setup":
        return None
    policy = GatePolicy.from_pentest(p)
    lvl = policy.level
    now = time.time()
    if ev.get("kind") == "permission_request":
        tool, inp = str(ev.get("tool") or ""), ev.get("input") or {}
        summary = summarize_request(tool, inp)
        pv = classify_permission(tool, inp, ev.get("reason"), p)
        d = decide_permission(pv, policy)
        # Carry the escalation's rule ids + rule text + when, on every permission record autonomy logs.
        rule_ids = _rule_ids_of_verdict(pv)
        rule_text = "; ".join(pv.reasons) or pv.why
        if d.action == "approve":
            if broker.resolve(rid, {"allow": True, "message": None}):
                bump(pid, "auto_approved")
                by_allowlist = any(t.startswith("allow-rule:") for t in d.toggles)
                tag = f"override: {' + '.join(d.toggles)}" if d.risky and d.toggles else \
                    ("RISKY override" if d.risky else lvl)
                await _note(sid, f"auto-approved ({tag}): {summary}", pid)
                append_log(pid, {"session": sid, "kind": "permission", "decision": "approved", "reason": d.reason,
                                 "by": "allow-list" if by_allowlist else "policy", "summary": summary,
                                 "risky": d.risky, "category": pv.category,
                                 "false_positive_guard": pv.false_positive_guard, "toggles": list(d.toggles),
                                 "out_of_scope": pv.out_of_scope, "rule_ids": rule_ids, "rule_text": rule_text,
                                 "rule_created_at": now})
            return d
        _PENDING[rid] = {"request_id": rid, "session_id": sid, "pentest_id": pid, "kind": "permission",
                         "summary": f"{summary} — {ev.get('reason') or ''}"[:300], "since": now,
                         "rule_ids": rule_ids, "rule_text": rule_text}
        if lvl != "supervised":
            bump(pid, "escalated")
            await _note(sid, f"escalated to the operator ({lvl}): {summary} — {d.reason}", pid)
            append_log(pid, {"session": sid, "kind": "permission", "decision": "escalated", "reason": d.reason,
                             "by": "policy", "summary": summary, "category": pv.category, "rule_ids": rule_ids,
                             "rule_text": rule_text, "rule_created_at": now})
        return d
    q = str(ev.get("question") or "")
    short = q.replace("\n", " ")[:160]
    from .state import _outputs_dir
    from . import orchestrator as _orch
    base = _outputs_dir(p)
    cat = classify_question(q, instructions(p))

    async def _to_operator(reason: str, *, decision_reason: str) -> GateDecision:
        """Route a question to the operator: escalate-continue when autonomy is answering (tell the
        agent to carry on, keep it pending until the operator messages), else leave it plainly pending."""
        if _orch.enabled(p):  # orchestrator mode: the orchestrator owns unmatched/blocker questions
            try:
                _orch.enqueue(pid, "agent_question", {"question": q, "category": cat, "reason": reason},
                              agent_id=sid)
            except Exception:
                log.exception("orchestrator agent_question enqueue failed (pentest=%s)", pid)
        if auto_answer_on(p):
            if broker.resolve(rid, {"answer": CONTINUE_WITHOUT_HUMAN}):
                bump(pid, "escalated")
                _PENDING[rid] = {"request_id": rid, "session_id": sid, "pentest_id": pid, "kind": "question",
                                 "summary": short, "since": now, "until_user_text": True}
                await _note(sid, f"needs the operator — {reason}: {short}. The agent was told to continue other "
                                 "work; reply by messaging this session.", pid)
                append_log(pid, {"session": sid, "kind": "question", "decision": "escalated",
                                 "reason": decision_reason, "by": "policy", "summary": short, "category": cat})
            return GateDecision("escalate-continue", reason=decision_reason, answer=CONTINUE_WITHOUT_HUMAN)
        _PENDING[rid] = {"request_id": rid, "session_id": sid, "pentest_id": pid, "kind": "question",
                         "summary": short, "since": now}
        return GateDecision("human", reason=decision_reason)

    # APPROVAL / ESCALATION REQUEST: never auto-answered (not from loot, standing instructions or the overseer) —
    # it WAITS for the operator, whatever the autonomy level, unless the standing instructions pre-authorize it.
    if cat == "escalation":
        _PENDING[rid] = {"request_id": rid, "session_id": sid, "pentest_id": pid, "kind": "question",
                         "summary": short, "since": now}
        if auto_answer_on(p) or lvl != "supervised":
            bump(pid, "escalated")
        await _note(sid, f"waiting for the operator — approval / escalation request (never auto-answered): {short}",
                    pid)
        append_log(pid, {"session": sid, "kind": "question", "decision": "escalated",
                         "reason": "approval / escalation request", "by": "policy", "summary": short,
                         "category": cat})
        return GateDecision("human", reason="approval / escalation request — only the operator can approve it")

    # REPEAT DETECTION: the same / near-same question from this agent AFTER we already auto-answered
    # it escalates to the operator with the history — never a third identical auto-answer.
    repeat = _repeat_after_auto_answer(sid, q)
    if repeat is not None:
        await _note(sid, f"this question was already auto-answered once and is being asked again — escalating to "
                         f"the operator with the history (previous answer: {repeat[:200]}).", pid)
        return await _to_operator("repeated after an auto-answer",
                                  decision_reason="repeated question after an auto-answer")

    # CREDENTIAL REQUEST: only answer from loot when the question REQUESTS a credential/secret for a
    # target AND a loot row MATCHES that target/service — and then with the matching rows only (ids + how to
    # fetch), never the whole list. No match → the operator.
    if cat == "credential":
        try:
            from . import loot as _loot
            from . import finding_gate as _fg
            tgts = _fg.engagement_targets(p)
            agent_tgt = str((AGENT_META.get(sid) or {}).get("target") or "")
            rows = match_loot_rows(_loot.list_loot(base, reveal=False), q,
                                   target=agent_tgt, single_target=len(tgts) == 1)
        except Exception:
            log.exception("loot match for credential question failed (pentest=%s)", pid)
            rows = []
        if rows:
            answer = _loot_answer(rows)
            if broker.resolve(rid, {"answer": answer}):
                bump(pid, "auto_answered")
                _record_auto_answer(sid, q, answer)
                await _note(sid, f"auto-answered from matching loot ({len(rows)} row(s); try them before asking): "
                                 f"{short}", pid)
                append_log(pid, {"session": sid, "kind": "question", "decision": "answered",
                                 "reason": "matching loot rows", "by": "loot", "summary": short,
                                 "category": cat})
                await _publish_auto_answered(sid, pid, q, answer, "loot", cat)
            return GateDecision("answer", by="loot", reason="matching loot rows", answer=answer)
        return await _to_operator("credential request with no matching loot",
                                  decision_reason="credential request; no matching loot")

    # ENVIRONMENT BLOCKER: a broken/unreachable environment always reaches the operator — it is never
    # answered from loot or standing instructions.
    if cat == "environment":
        return await _to_operator("environment blocker", decision_reason="environment blocker")

    from .live_agents import find_by_kind

    ov = p.get("overseer_intercept", True) and find_by_kind(pid, "overseer") is not None
    d = decide_question(q, policy, overseer_live=bool(ov))
    if d.action == "answer":
        if broker.resolve(rid, {"answer": d.answer}):
            bump(pid, "auto_answered")
            _record_auto_answer(sid, q, d.answer or "")
            await _note(sid, f"auto-answered ({d.by}): {short}", pid)
            append_log(pid, {"session": sid, "kind": "question", "decision": "answered", "reason": d.reason,
                             "by": d.by, "summary": short, "category": cat})
            src = "standing" if d.by == "standing-instructions" else d.by
            await _publish_auto_answered(sid, pid, q, d.answer or "", src, cat)
    elif d.action == "escalate-continue":
        if broker.resolve(rid, {"answer": d.answer}):
            bump(pid, "escalated")
            _PENDING[rid] = {"request_id": rid, "session_id": sid, "pentest_id": pid, "kind": "question",
                             "summary": short, "since": now, "until_user_text": True}
            await _note(sid, f"needs the operator — {d.reason}: {short}. The agent was told to continue other work; "
                             "reply by messaging this session.", pid)
            append_log(pid, {"session": sid, "kind": "question", "decision": "escalated", "reason": d.reason,
                             "by": "policy", "summary": short, "category": cat})
    elif d.action == "overseer":
        _DEFERRED[rid] = {"request_id": rid, "session_id": sid, "pentest_id": pid, "since": now, "summary": short,
                          "category": cat}
    else:  # human
        _PENDING[rid] = {"request_id": rid, "session_id": sid, "pentest_id": pid, "kind": "question",
                         "summary": short, "since": now}
    return d


def record_overseer_answer(request_id: str, answer: str) -> None:
    """Called by the overseer's answer_agent control after it resolved a request (orchestration)."""
    item = _DEFERRED.pop(request_id, None)
    if item is None:
        return
    pid, sid = item["pentest_id"], item["session_id"]
    bump(pid, "auto_answered")
    _record_auto_answer(sid, item.get("summary") or "", answer)
    append_log(pid, {"session": sid, "kind": "question", "decision": "answered", "reason": "overseer answered",
                     "by": "overseer", "summary": item["summary"]})
    try:
        loop = asyncio.get_running_loop()
        loop.create_task(_note(sid, f"auto-answered (overseer): {item['summary']}", pid))
        loop.create_task(_publish_auto_answered(sid, pid, item.get("summary") or "", answer, "orchestrator",
                                                item.get("category") or "other"))
    except RuntimeError:
        pass


async def _expire_deferred(now: float) -> None:
    """A question the overseer did not answer within OVERSEER_GRACE_S → the standing-instructions fallback."""
    from .permissions import broker

    for rid, item in list(_DEFERRED.items()):
        if not broker.is_pending(rid):
            _DEFERRED.pop(rid, None)
            continue
        if now - item["since"] < OVERSEER_GRACE_S:
            continue
        _DEFERRED.pop(rid, None)
        p = _pentests().get(item["pentest_id"]) or {}
        if broker.resolve(rid, {"answer": fallback_answer(instructions(p))}):
            pid, sid = item["pentest_id"], item["session_id"]
            bump(pid, "auto_answered")
            await _note(sid, f"auto-answered (standing-instructions; overseer silent): {item['summary']}", pid)
            append_log(pid, {"session": sid, "kind": "question", "decision": "answered",
                             "reason": f"overseer did not answer within {int(OVERSEER_GRACE_S)} s",
                             "by": "standing-instructions", "summary": item["summary"]})


def pending_human(pid: str) -> list[dict]:
    from .permissions import broker

    out = []
    for rid, item in list(_PENDING.items()):
        if item.get("pentest_id") != pid:
            continue
        if not item.get("until_user_text") and not broker.is_pending(rid):
            _PENDING.pop(rid, None)
            continue
        out.append({"session_id": item["session_id"], "kind": item["kind"], "summary": item["summary"],
                    "since": item["since"]})
    return sorted(out, key=lambda x: x["since"])


# ==========================================================================================================
# Launch-time hooks (orchestration.launch_agent).
# ==========================================================================================================
def prepare_launch(pentest: dict) -> None:
    """Before the prompt is built: sync the phase gate (assisted/autonomous auto-advance — the codex/cursor
    bridges read `auto_proceed` live) and start the policy task when this pentest needs it."""
    if unattended(pentest):
        if not pentest.get("auto_proceed"):
            pentest["auto_proceed"] = True
            pentest["_auto_proceed_by_autonomy"] = True
    elif pentest.pop("_auto_proceed_by_autonomy", None):
        pentest["auto_proceed"] = False
    # Orchestrator mode needs the bus consumer running (to tap finish/urgent events) even when supervised.
    if (unattended(pentest) or watchdog_on(pentest)
            or bool(pentest.get("orchestrator_mode"))) and not pentest.get("_headless"):
        ensure_started()


async def after_launch(pentest: dict, session_id: str) -> None:
    # A toggle now acts at EVERY level (supervised included), so the warning fires whenever a toggle is on,
    # not only in unattended mode.
    if pentest.get("_headless"):
        return
    risky = bool(pentest.get("auto_approve_risky"))
    oos = bool(pentest.get("auto_approve_out_of_scope"))
    if not (risky or oos):
        return
    parts = []
    if risky:
        parts.append("auto_approve_risky is ON: destructive / privileged commands AND every state-changing HTTP "
                     "write (POST/PUT/PATCH/DELETE, any method — via the web tools or curl/wget/httpie) to "
                     "IN-SCOPE destinations are auto-APPROVED without the operator at every level, overriding "
                     "http_write_policy (always-ask included).")
    if oos:
        parts.append("auto_approve_out_of_scope is ON: traffic to OUT-OF-SCOPE destinations (third parties) is "
                     "auto-approved without the operator — every HTTP request regardless of method, overriding "
                     "http_write_policy.")
    if risky and oos:
        parts.append("Together they approve destructive / privileged commands aimed at out-of-scope hosts too.")
    elif risky:
        parts.append("Out-of-scope destinations are still escalated to the operator "
                     "(set auto_approve_out_of_scope to allow them).")
    else:
        parts.append("Destructive / privileged commands are still escalated, also when aimed at out-of-scope "
                     "hosts (that needs auto_approve_risky as well).")
    await _note(session_id, "WARNING — " + " ".join(parts)
                + " Every such approval is logged in outputs/work/autonomy-log.jsonl.", pentest.get("id"))


def _on_request_created(_rid: str, sid: str | None) -> None:
    if _task is not None and not _task.done():
        return
    pid = _pid_for(sid or "")
    p = _pentests().get(pid or "")
    if p is not None and unattended(p) and not p.get("_headless"):
        ensure_started()


# ==========================================================================================================
# Snapshots + watchdog tick + action execution.
# ==========================================================================================================
def _sessions_of(pid: str) -> list[dict]:
    return [r for r in _S.values() if r.get("pentest_id") == pid]


def session_snapshot(r: dict, p: dict) -> dict:
    from .live_agents import get as live_get
    from . import skeptic as _skeptic

    s = dict(r)
    s["live"] = live_get(r["session_id"]) is not None
    if not s.get("spawned"):
        try:
            from . import budget
            s["spawned"] = any(x.get("parent") == r["session_id"] for x in budget.REG.sessions.values())
        except Exception:
            pass
    try:
        s["contract"] = stage_contract(r.get("role"), p.get("mode") or "pentest", skeptic=_skeptic.enabled(p))
    except Exception:
        s["contract"] = None
    return s


def _can_spawn(pid: str, p: dict) -> bool:
    from . import budget

    if p.get("spawn_paused") or budget.spawn_block_reason(p):
        return False
    if budget.REG.pentest_state(pid) != "ok":
        return False
    return budget.admission_error(p, None) is None  # the shared admission rule (budget.py)


def pentest_snapshot(pid: str, p: dict) -> dict:
    from . import budget

    roles: dict[str, dict] = {}
    seen_sids: set[str] = set()

    def add(role: str | None, sid: str, status: str | None, ts: float) -> None:
        if not role or sid in seen_sids:
            return
        seen_sids.add(sid)
        e = roles.setdefault(role, {"seen": 0, "active": 0, "last": "", "_ts": -1.0})
        e["seen"] += 1
        if status in _ACTIVE:
            e["active"] += 1
        if ts >= e["_ts"]:
            e["_ts"], e["last"] = ts, sid

    for r in _sessions_of(pid):
        if r.get("kind", "agent") == "agent":
            add(r.get("role"), r["session_id"], r.get("status"), float(r.get("status_ts") or r.get("last_ts") or 0))
    for sid, x in list(budget.REG.sessions.items()):
        if x.get("pid") == pid and x.get("kind", "agent") == "agent":
            add(x.get("role"), sid, x.get("status"), 0.0)
    for e in roles.values():
        e.pop("_ts", None)
    d = _doc(pid)
    snap = {"pentest_id": pid, "watchdog": watchdog_on(p), "mode": p.get("mode") or "pentest",
            "stall_timeout_s": stall_timeout(p), "auto_launched": d["counters"].get("auto_launched", 0),
            "cap": auto_launch_cap(p), "can_spawn": _can_spawn(pid, p), "roles": roles,
            "spawn_paused": bool(p.get("spawn_paused")),
            "reporter_auto_done": bool(d.get("reporter_auto_done")), "gap_fill_on": gap_fill_on(p),
            "gap_fill_done": bool(d.get("gap_fill_done")), "gaps": [],
            "chain_done": bool(d.get("chain_done")), "chain_on": False, "has_loot": False,
            "has_blocked": False}
    # Chaining pass: assisted/autonomous only. Worth it when there is a primitive to wield (any loot
    # — a secret/signing key counts, not just a credential) OR a finding still stuck on 'needs-info' that a
    # gained primitive could unblock. Computed lazily once the first-wave researchers are done.
    rr = roles.get("vulnerability-researcher") or {}
    if unattended(p) and not snap["chain_done"] and rr.get("seen") and not rr.get("active"):
        try:
            from . import finding_gate, loot as _loot
            from .knowledge import knowledge as _kn
            from .state import _outputs_dir
            base = _outputs_dir(p)
            multi = len(finding_gate.engagement_targets(p)) > 1 or int(rr.get("seen") or 0) > 1
            snap["has_loot"] = _loot.has_any(base)
            snap["has_blocked"] = any((f.get("status") or "") == finding_gate.NEEDS_INFO
                                      for f in _kn.list_findings(base))
            # chain when there's cross-surface reach OR a blocked finding a primitive might unlock
            snap["chain_on"] = multi or snap["has_blocked"]
        except Exception:
            log.exception("loot check for chaining failed (pentest=%s)", pid)
    if snap["gap_fill_on"] and not snap["gap_fill_done"] and rr.get("seen") and not rr.get("active"):
        try:
            from . import coverage
            from .state import _outputs_dir
            snap["gaps"] = [g["path"] for g in coverage.compute(_outputs_dir(p)).get("gaps", [])]
        except Exception:
            log.exception("coverage for gap-fill failed (pentest=%s)", pid)
    return snap


async def tick(now: float | None = None) -> list[Action]:
    now = time.time() if now is None else now
    await _expire_deferred(now)
    done: list[Action] = []
    for pid, p in list(_pentests().items()):
        if p.get("_headless") or not watchdog_on(p):
            continue
        psnap = pentest_snapshot(pid, p)
        for r in _sessions_of(pid):
            a = decide(session_snapshot(r, p), psnap, now)
            if a is not None:
                await execute(a, p)
                done.append(a)
        a = decide_pentest(psnap, now)
        if a is not None:
            await execute(a, p)
            done.append(a)
        # DEAD-PIPELINE DETECTOR: track when this pentest first looked idle-but-incomplete.
        roles = psnap.get("roles") or {}
        pend = bool(pending_human(pid))
        idle_now = (not any_role_active(roles) and pipeline_incomplete(roles)
                    and not psnap.get("spawn_paused") and psnap.get("can_spawn") and not pend)
        if idle_now:
            _IDLE_SINCE.setdefault(pid, now)
        else:
            _IDLE_SINCE.pop(pid, None)
            _IDLE_ALARMED.pop(pid, None)
        ia = detect_pipeline_idle(psnap, now, idle_since=_IDLE_SINCE.get(pid), pending_human=pend)
        if ia is not None and pid not in _IDLE_ALARMED:
            await execute(ia, p)
            done.append(ia)
    return done


async def _auto_launch(p: dict, role: str, context: str, parent_id: str | None, depth: int) -> dict | None:
    if _LAUNCHER is not None:
        return await _LAUNCHER(p, role=role, context=context, parent_id=parent_id, depth=depth)
    from . import budget
    from . import orchestration as orch
    from . import orchestrator as _orch
    from .state import AGENT_META, PENTESTS

    seat = next((a for a in p.get("agents", []) if a.get("role") == role and (a.get("runtime") or "").strip()), None)
    src = seat or AGENT_META.get(parent_id or "") or {}
    runtime = (src.get("runtime") or "claude").strip()

    # ORCHESTRATOR MODE: a watchdog auto-launch (reporter / gap_fill researcher / chain validator) becomes a
    # PROPOSAL the orchestrator decides, not a direct launch — same as an agent's own spawn request.
    pid = p.get("id")
    if _orch.enabled(PENTESTS.get(pid, p)):
        prop = _orch.create_proposal(
            pid, role=role, brief=context, requested_by=parent_id or "watchdog",
            reason="watchdog auto-launch", model=src.get("model") or None, runtime=runtime,
            provider_id=src.get("provider_id"),
            extra={"parent_id": parent_id, "depth": depth, "mcp_ids": (seat or {}).get("mcp_ids"),
                   "reasoning_effort": (seat or {}).get("reasoning_effort")})
        orch.schedule_proposal_timeout(PENTESTS.get(pid, p), prop["id"])
        return {"queued": True, "proposal_id": prop["id"], "role": role}

    def factory(sid: str | None):
        return orch.launch_agent(p, role_key=role, context=context, model=src.get("model") or None, runtime=runtime,
                                 provider_id=src.get("provider_id"), parent_id=parent_id, depth=depth,
                                 mcp_ids=(seat or {}).get("mcp_ids"),
                                 reasoning_effort=(seat or {}).get("reasoning_effort"), session_id=sid)

    return await budget.admit_spawn(p, parent_id, role, None, factory)


async def execute(a: Action, p: dict) -> None:
    from .live_agents import get as live_get

    pid, sid = a.pentest_id or p.get("id", ""), a.session_id
    r = _S.get(sid) or {}
    agent = live_get(sid) if sid else None
    from .live_agents import is_paused, is_stopped
    if sid and (is_paused(sid) or is_stopped(sid)) and a.kind in ("nudge", "continue", "conclude"):
        return  # the operator froze / stopped this agent — the watchdog must not re-drive it
    try:
        if a.kind == "nudge":
            r["stalls"] = int(r.get("stalls") or 0) + 1
            r["interventions"] = int(r.get("interventions") or 0) + 1
            r["last_ts"] = time.time()
            if agent is not None:
                await agent.interrupt()
                await agent.send(a.text)
            bump(pid, "nudges")
            await _note(sid, f"watchdog: {a.reason} — interrupted and nudged.", pid)
        elif a.kind == "conclude":
            r["interventions"] = int(r.get("interventions") or 0) + 1
            r["gave_up"] = True
            bump(pid, "nudges")
            await _note(sid, f"watchdog: {a.reason} — concluding (record what was confirmed) and closing this session.",
                        pid)
            if agent is not None:
                asyncio.get_running_loop().create_task(_conclude_and_close(agent, r))
        elif a.kind == "continue":
            r.update(idle_nudged=True, ran_since_nudge=False)
            r["interventions"] = int(r.get("interventions") or 0) + 1
            if agent is not None:
                await agent.send(a.text)
            bump(pid, "nudges")
            await _note(sid, f"watchdog: {a.reason} — asked it once to complete its stage.", pid)
        elif a.kind == "give_up":
            r["gave_up"] = True
            await _note(sid, f"watchdog gave up on {r.get('role') or 'this agent'} ({sid}): {a.reason}. Its stage "
                             "produced nothing the next stage needs — the operator should check it.", pid)
        elif a.kind == "resume_transient":
            await _resume_transient(p, r)
        elif a.kind == "pipeline_idle":
            await _handle_pipeline_idle(p, a)
        elif a.kind in ("launch_reporter", "gap_fill", "chain"):
            d = _doc(pid)
            if a.kind == "launch_reporter":
                d["reporter_auto_done"] = True
                role, depth = "reporter", 3
                ctx = ("All validators have finished and no reporter was launched. Write the final report covering "
                       "EVERY validated finding (re-read outputs/findings/ and outputs/validation/), with the "
                       "executive summary and the coverage statement.")
            elif a.kind == "chain":
                d["chain_done"] = True
                # An EXPLOITING chainer (validator = has shell), not a static researcher: it must actually
                # wield primitives (forge sessions, use an RCE/file-read for secrets, reuse creds) and
                # RE-VALIDATE the needs-info findings those primitives unblock — not merely propose re-tests.
                role, depth = "validator", 2
                ctx = ("CROSS-SURFACE CHAINING (watchdog): the first wave finished. FIRST call read_loot and "
                       "re-read outputs/findings/ — note every VALIDATED primitive (a forgeable session / "
                       "leaked signing key, leaked credentials, an RCE or file-read, admin access) AND every "
                       "finding still 'needs-info'. Then CHAIN: for each needs-info finding whose only blocker "
                       "is a precondition the engagement now holds, WIELD the primitive (FORGE a session from a "
                       "leaked signing key — no password needed; USE an RCE/file-read to read a server secret "
                       "not in git such as .env/Web.config; reuse a credential on every login) and drive the "
                       "exploit to a real PoC, then validate_finding it. record_loot anything new and keep "
                       "chaining (foothold → escalation → RCE → flags) until the engagement's objectives are "
                       "reached or no primitive unblocks what remains. report_finding only what you confirm.")
            else:
                d["gap_fill_done"] = True
                role, depth = "vulnerability-researcher", 2
                ctx = ("GAP-FILL (watchdog): coverage shows these high-rank files were never examined. Research ONLY "
                       "these, report real findings, then hand over per the pipeline:\n- " + "\n- ".join(a.files))
            bump(pid, "auto_launched")  # counted BEFORE the launch → exactly once even if it fails
            res = await _auto_launch(p, role, ctx, sid or None, depth)
            ok = isinstance(res, dict) and not res.get("error")
            what = ("reporter" if a.kind == "launch_reporter"
                    else "chain validator" if a.kind == "chain"
                    else f"gap-fill researcher ({len(a.files)} files)")
            await _note(sid or (res or {}).get("id", ""),
                        f"watchdog: {a.reason} — auto-launched the {what}." if ok
                        else f"watchdog: tried to auto-launch the {what} but it failed: {(res or {}).get('error')}", pid)
        else:
            return
        append_log(pid, {"session": sid, "kind": "watchdog", "decision": a.kind, "reason": a.reason, "by": "policy"})
    except Exception:
        log.exception("watchdog action failed: %s %s", a.kind, sid)


async def _resume_transient(p: dict, r: dict) -> None:
    """Resume the SAME session after a transient model error, with a per-connection exponential backoff.
    Never spawns a new session; never gives up. Schedules a background sleep-then-resume so the tick does
    not block, and marks the next-allowed time so the whole pentest doesn't hammer the limited provider."""
    from . import orchestration as orch
    sid, pid = r["session_id"], r.get("pentest_id") or p.get("id")
    attempt = int(r.get("retry_attempts") or 0)
    retry_after = retry_after_from_text(r.get("error_text") or "")
    key = _conn_key(r)
    now = time.time()
    delay = backoff_delay(attempt, retry_after)
    conn_ready = max(0.0, _CONN_BACKOFF.get(key, 0.0) - now)  # don't resume before this connection's slot
    delay = max(delay, conn_ready)
    _CONN_BACKOFF[key] = now + delay + 5.0  # stagger same-connection resumes by 5 s
    r["retry_attempts"] = attempt + 1
    r["retry_next_ts"] = now + delay + CONCLUDE_TIMEOUT  # don't re-fire while this resume is in flight
    er = classify_end_reason(r.get("end_reason"), r.get("error_text") or "")
    await _note(sid, f"transient model error ({er}) — backing off {int(delay)}s then resuming the SAME session "
                     f"(attempt {attempt + 1}/{MAX_TRANSIENT_RETRIES}).", pid)
    append_log(pid, {"session": sid, "kind": "retry", "decision": "backoff_resume", "reason": er,
                     "by": "policy", "delay_s": round(delay, 1), "attempt": attempt + 1})

    async def _later() -> None:
        try:
            await asyncio.sleep(delay)
            from .live_agents import get as live_get, is_stopped
            if is_stopped(sid) or live_get(sid) is not None:
                return  # operator stopped it, or it already came back
            res = await orch.resume_session(sid)
            if isinstance(res, dict) and not res.get("error"):
                r["end_reason"] = None
                r["error_text"] = ""
                agent = live_get(sid)
                if agent is not None:
                    try:
                        await agent.send(RESUME_TEXT)
                    except Exception:
                        pass
        except Exception:
            log.exception("transient resume failed (session=%s)", sid)

    try:
        asyncio.get_running_loop().create_task(_later())
    except RuntimeError:
        pass


# Pentest-level dead-pipeline tracking: when did a pentest first look idle-but-incomplete.
_IDLE_SINCE: dict[str, float] = {}
_IDLE_ALARMED: dict[str, float] = {}


def pipeline_incomplete(roles: dict) -> bool:
    """True when the pipeline has started but not produced a settled reporter."""
    seen_any = any(int((v or {}).get("seen") or 0) for v in roles.values())
    rep = roles.get("reporter") or {}
    reporter_settled = int(rep.get("seen") or 0) > 0 and int(rep.get("active") or 0) == 0
    return seen_any and not reporter_settled


def any_role_active(roles: dict) -> bool:
    return any(int((v or {}).get("active") or 0) for v in roles.values())


def detect_pipeline_idle(psnap: dict, now: float, *, idle_since: float | None,
                         pending_human: bool, idle_s: float = DEAD_PIPELINE_IDLE_S) -> Action | None:
    """Pure dead-pipeline decision: zero running agents while the pipeline is incomplete, not paused
    and not waiting on a human → Action('pipeline_idle') once `idle_s` has elapsed since idleness began."""
    if not psnap.get("watchdog"):
        return None
    roles = psnap.get("roles") or {}
    if any_role_active(roles) or not pipeline_incomplete(roles):
        return None
    if psnap.get("spawn_paused") or pending_human or not psnap.get("can_spawn"):
        return None
    if idle_since is None or (now - idle_since) < idle_s:
        return None
    return Action("pipeline_idle", pentest_id=psnap.get("pentest_id", ""),
                  reason="no running agents while the pipeline is incomplete")


async def _handle_pipeline_idle(p: dict, a: Action) -> None:
    """Publish pipeline_idle; in assisted/autonomous resume the most-recently-ended resumable stalled session,
    in supervised only alarm."""
    from .state import bus
    pid = a.pentest_id or p.get("id", "")
    idle_since = _IDLE_SINCE.get(pid) or time.time()
    idle_s = max(0.0, time.time() - idle_since)
    await bus.publish({"kind": "pipeline_idle", "pentest_id": pid, "idle_s": round(idle_s, 1),
                       "reason": a.reason})
    append_log(pid, {"session": "", "kind": "pipeline", "decision": "pipeline_idle", "reason": a.reason,
                     "by": "policy", "idle_s": round(idle_s, 1)})
    _IDLE_ALARMED[pid] = time.time()
    if not unattended(p):
        return  # supervised: alarm only
    # assisted / autonomous: resume the most-recently-ended, resumable agent session (restart the stalled stage).
    from . import resume_store
    from . import orchestration as orch
    from .live_agents import get as live_get, is_stopped
    cand = sorted((r for r in _sessions_of(pid)
                   if r.get("kind", "agent") == "agent" and live_get(r["session_id"]) is None
                   and not is_stopped(r["session_id"])),
                  key=lambda r: float(r.get("status_ts") or 0), reverse=True)
    for r in cand:
        if resume_store.get(r["session_id"]):
            try:
                res = await orch.resume_session(r["session_id"])
            except Exception:
                log.exception("pipeline_idle resume failed (session=%s)", r["session_id"])
                continue
            if isinstance(res, dict) and not res.get("error"):
                await _note(r["session_id"], "watchdog: pipeline was idle/incomplete — resumed this stage.", pid)
                append_log(pid, {"session": r["session_id"], "kind": "pipeline", "decision": "resumed_stage",
                                 "reason": a.reason, "by": "policy"})
                return


async def _conclude_and_close(agent: Any, r: dict, timeout: float | None = None) -> None:
    from . import conclude as _conclude

    st = _conclude.state_for(agent.session_id)
    if st is not None:
        st.concluded = True  # the conclude fallback must not fire a second time on top of ours
    try:
        await agent.interrupt()
        await agent.send(_conclude.CONCLUDE_PROMPT)
        deadline = time.monotonic() + (timeout or _conclude.CONCLUDE_TIMEOUT)
        await asyncio.sleep(1.0)
        while time.monotonic() < deadline and r.get("status") == "running":
            await asyncio.sleep(1.0)
    except Exception:
        log.exception("watchdog conclude failed (session=%s)", agent.session_id)
    try:
        await agent.stop()
    except Exception:
        log.exception("watchdog close failed (session=%s)", agent.session_id)


# ==========================================================================================================
# Status.
# ==========================================================================================================
def status(pid: str) -> dict:
    from . import budget

    p = _pentests().get(pid) or {}
    pend = pending_human(pid)
    sess = _sessions_of(pid)
    running = any(r.get("status") in _ACTIVE for r in sess if r.get("kind", "agent") == "agent")
    if pend:
        state = "waiting-human"
    elif running and (budget.REG.pentest_state(pid) != "ok"
                      or any(r.get("role") == "reporter" and r.get("status") in _ACTIVE for r in sess)):
        state = "wrapping-up"
    elif running:
        state = "running"
    elif any(r.get("role") == "reporter" and r.get("ran") and r.get("status") in ("idle", "done", "stopped")
             for r in sess):
        state = "complete"
    else:
        state = "idle"
    idle_since = _IDLE_SINCE.get(pid)
    return {"level": level(p), "watchdog": watchdog_on(p), "standing_instructions": instructions(p),
            "auto_approve_risky": bool(p.get("auto_approve_risky")),
            "auto_approve_out_of_scope": bool(p.get("auto_approve_out_of_scope")),
            "auto_answer_questions": auto_answer_on(p), "counters": counters(pid),
            "pending_human": pend, "state": state,
            # dead-pipeline detector: when the pipeline first looked idle-but-incomplete, and why.
            "idle_since": idle_since,
            "idle_reason": ("no running agents while the pipeline is incomplete" if idle_since else None)}


# ==========================================================================================================
# Restart resilience (opt-in: SETTINGS["auto_resume_on_restart"]).
# ==========================================================================================================
async def resume_after_restart() -> list[str]:
    """Resume (sequentially, paced by budget spawn_delay_s) the resumable sessions of AUTONOMOUS pentests via
    the existing resume path. Off unless SETTINGS['auto_resume_on_restart'] is true."""
    from . import budget, resume_store
    from .state import SETTINGS

    if not SETTINGS.get("auto_resume_on_restart"):
        return []
    from . import orchestration as orch
    from .live_agents import count_for, get as live_get

    done: list[str] = []
    for h in resume_store.resumable():
        sid, pid = h.get("session_id") or "", h.get("pentest_id") or ""
        p = _pentests().get(pid)
        if p is None or level(p) != "autonomous" or (h.get("kind") or "agent") not in ("agent", "overseer"):
            continue
        if live_get(sid) is not None or count_for(pid) >= budget.max_agents(p):
            continue
        try:
            res = await orch.resume_session(sid)
        except Exception:
            log.exception("auto-resume failed (session=%s)", sid)
            continue
        if not isinstance(res, dict) or res.get("error"):
            continue
        done.append(sid)
        agent = live_get(sid)
        if agent is not None and (h.get("kind") or "agent") == "agent":
            try:
                await agent.send(RESUME_TEXT)
            except Exception:
                pass
        await _note(sid, "auto-resumed after a backend restart (auto_resume_on_restart).", pid)
        append_log(pid, {"session": sid, "kind": "resume", "decision": "resumed", "reason": "backend restart",
                         "by": "policy"})
        await asyncio.sleep(budget.limits(p).spawn_delay_s or RESUME_DELAY_S)
    return done


async def startup() -> None:
    """App startup hook: start the auto-resume in the background (never blocks startup)."""
    from .state import SETTINGS

    if SETTINGS.get("auto_resume_on_restart"):
        ensure_started()
        asyncio.get_running_loop().create_task(resume_after_restart())


# ==========================================================================================================
# The single background task.
# ==========================================================================================================
def ensure_started() -> None:
    """Start the tap + watchdog task on the running loop (idempotent). Subscribes SYNCHRONOUSLY, so an event
    published right after this call (e.g. the request whose creation triggered it) is not missed."""
    global _task, _queue
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return
    if _task is not None and not _task.done() and _task.get_loop() is loop:
        return
    from .state import bus

    if _queue is not None:
        bus.unsubscribe(_queue)
    _queue = bus.subscribe()
    _task = loop.create_task(_run(_queue))


async def _run(q: Any) -> None:
    global _queue
    from .state import bus

    last_tick = time.monotonic()
    try:
        while True:
            if getattr(q, "lagged", False):
                bus.unsubscribe(q)
                q = _queue = bus.subscribe()
            try:
                ev = await asyncio.wait_for(q.get(), timeout=max(0.05, TICK_S - (time.monotonic() - last_tick)))
            except asyncio.TimeoutError:
                ev = None
            while ev is not None:
                try:
                    await on_event(ev)
                except Exception:
                    log.exception("autonomy event handling failed")
                try:
                    ev = q.get_nowait()
                except asyncio.QueueEmpty:
                    ev = None
            if time.monotonic() - last_tick >= TICK_S:
                last_tick = time.monotonic()
                try:
                    await tick()
                except Exception:
                    log.exception("watchdog tick failed")
    finally:
        bus.unsubscribe(q)


async def shutdown() -> None:
    global _task, _queue
    t, _task = _task, None
    if t is not None and not t.done():
        t.cancel()
        try:
            await t
        except (asyncio.CancelledError, Exception):
            pass
    if _queue is not None:
        from .state import bus
        bus.unsubscribe(_queue)
        _queue = None


def _register() -> None:
    from .permissions import broker

    if _on_request_created not in broker.on_create:
        broker.on_create.append(_on_request_created)


_register()
