"""Deterministic engagement PREFLIGHT — no LLM, useful on its own.

`run(pentest, *, probe=False, verify=False)` returns a list of :class:`Check` rows describing everything that
would stop (or weaken) an engagement BEFORE any agent starts: missing targets, a scope that excludes its own
target, a working dir that isn't there, a roster with a hole in the pipeline, a runtime whose CLI is missing /
not logged in, budgets that will exhaust before validation, a sandbox asking for a Docker that isn't running,
and so on. Every check is a small PURE function (its inputs injected) so the tests can drive it with fakes —
no real CLIs, no network — exactly like :mod:`app.doctor`.

Three opt-in layers, each never implicit:
  * STATIC (always): offline structural checks over the pentest draft + cheap, cached environment facts.
  * ``probe=True`` (operator consent): DNS-resolve + ONE request per target, ONLY to hosts that are in the
    pentest's own targets/scope (every probe goes through the scope check first).
  * ``verify=True`` (a few tokens): real end-to-end readiness — a minimal model round-trip per distinct
    (runtime, provider, model) the roster uses, every attached MCP server, the agent-tool bridge, workspace
    write access, the managed target, and the sandbox. Cached 10 minutes per key (see :func:`verify_summary`).

A Check is a dict (see :func:`_check`): ``{id, level, area, title, detail, field, fix}`` where ``fix`` is
``{label, patch}`` — a concrete change the UI/agent can apply via ``POST .../preflight/apply``.
"""

from __future__ import annotations

import ipaddress
import os
import re
import shutil
from typing import Any, Callable

LEVELS = ("error", "warn", "info", "ok")
_LEVEL_RANK = {lvl: i for i, lvl in enumerate(LEVELS)}

# Runtimes whose agent CLI we detect on PATH (mirrors doctor._RUNTIME_CLIS). The own loop ("openai") needs a
# configured OpenAI-compatible connection instead of a CLI.
_CLI_RUNTIMES = ("claude", "copilot", "codex", "cursor")
# Runtimes that CANNOT host a read-only (confined) role: Cursor refuses a confined role outright, and the
# Codex read-only sandbox cannot record (confinement.py). A read-only seat on either is an error.
_NO_READONLY_RUNTIMES = ("cursor", "codex")

# Suggested budgets (clearly labelled suggestions — never applied silently). Derived from the bench guidance
# (a full engagement per target) and budget.py's price table: a per-target token allowance generous enough to
# reach validation, and a per-agent cap that bounds one runaway agent without starving the pipeline.
# ---- REFERENCE LIMITS (the ONE table; everything below and the setup agent's `recommended_limits` derive
# from it). Where the numbers come from: MEASURED real engagements on this platform cost 1-4 M weighted
# (budget-equivalent, see budget.budget_tokens) tokens PER TARGET for a full find->validate->report run; a CTF
# swarm is roughly half that. A single researcher/validator routinely uses 100-500 k. A pipeline needs at
# least one agent per stage, plus fan-out (the planner fans out up to 5 researchers, each finding gets a
# validator). `floor` = below this a run cannot complete (error); `low`..`high` = the typical range (below
# `low` is a warning). "Keep it cheap" means `low`, never below it.
REFERENCE_LIMITS: dict[str, dict] = {
    "pentest":   {"tokens_floor": 300_000, "tokens_low": 1_000_000, "tokens_high": 4_000_000,
                  "agent_floor": 100_000, "agent_low": 300_000, "agent_high": 800_000,
                  "fanout": 4, "time_low_min": 30.0, "time_high_min": 120.0},
    "bugbounty": {"tokens_floor": 300_000, "tokens_low": 1_000_000, "tokens_high": 4_000_000,
                  "agent_floor": 100_000, "agent_low": 300_000, "agent_high": 800_000,
                  "fanout": 4, "time_low_min": 30.0, "time_high_min": 120.0},
    "ctf":       {"tokens_floor": 150_000, "tokens_low": 500_000, "tokens_high": 2_000_000,
                  "agent_floor": 100_000, "agent_low": 250_000, "agent_high": 600_000,
                  "fanout": 2, "time_low_min": 20.0, "time_high_min": 90.0},
}


def pipeline_stage_count(pentest: dict) -> int:
    """Stages of the mode's pipeline, plus the skeptic when it is enabled."""
    from . import skeptic as _skeptic
    mode = _mode(pentest)
    n = len(_PIPELINES.get(mode, _PIPELINES["pentest"]))
    try:
        if mode != "ctf" and _skeptic.enabled(pentest):
            n += 1
    except Exception:  # noqa: BLE001
        pass
    return n


def recommended_limits(pentest: dict) -> dict:
    """The recommended budgets/caps for THIS engagement (mode x number of targets x pipeline size), derived
    from REFERENCE_LIMITS. Exposed to the setup agent (get_setup) and used by the limit sanity checks."""
    ref = REFERENCE_LIMITS.get(_mode(pentest), REFERENCE_LIMITS["pentest"])
    n = max(1, len(_targets(pentest)))
    stages = pipeline_stage_count(pentest)
    return {
        "targets": n, "pipeline_stages": stages,
        "token_budget": {"floor": ref["tokens_floor"] * n, "low": ref["tokens_low"] * n,
                         "high": ref["tokens_high"] * n},
        "agent_token_budget": {"floor": ref["agent_floor"], "low": ref["agent_low"], "high": ref["agent_high"]},
        "max_agents": {"min": stages, "recommended": stages + ref["fanout"]},
        "time_budget_min": {"low": ref["time_low_min"] * n, "high": ref["time_high_min"] * n},
        "basis": "measured real runs: 1-4M weighted tokens per target (CTF about half); one agent per "
                 "pipeline stage plus fan-out. Keep-it-cheap = the low end, never below it.",
    }


_CHEAP_HINTS = ("haiku", "mini", "flash", "lite", "small")


def known_models(runtime: str, provider_id: str | None = None) -> list[str]:
    """The model ids known for a runtime WITHOUT any network/CLI call: the adapters' cached lists (Claude
    falls back to its curated list), or an OpenAI-compatible connection's configured models."""
    rt = (runtime or "claude").strip().lower()
    try:
        if rt == "claude":
            from . import claude_adapter as _c
            return [m for m in (_c._claude_models_cache or _c.CLAUDE_MODELS_FALLBACK) if m]
        if rt == "copilot":
            from . import copilot_adapter as _c
            return [m for m in (_c._models_cache or []) if m]
        if rt == "cursor":
            from . import cursor_adapter as _c
            return [m for m in (_c._models_cache or []) if m]
        if rt == "codex":
            from . import codex_adapter as _c
            return [m for m in (_c._codex_models_cache or []) if m]
        if rt == "openai":
            from .orchestration import _OPENAI_KINDS
            from .state import PROVIDERS
            out: list[str] = []
            for p in PROVIDERS.values():
                if p.get("kind") in _OPENAI_KINDS and (not provider_id or p.get("id") == provider_id):
                    out += [m.strip() for m in (p.get("models") or "").split(",") if m.strip()]
            return out
    except Exception:  # noqa: BLE001
        pass
    return []


def cheapest_model(runtime: str, provider_id: str | None = None) -> str | None:
    for m in known_models(runtime, provider_id):
        if any(h in m.lower() for h in _CHEAP_HINTS):
            return m
    return None


# Suggested budgets when none are set: the LOW end of the recommended range (see REFERENCE_LIMITS).
_TOKENS_PER_TARGET = REFERENCE_LIMITS["pentest"]["tokens_low"]
_AGENT_TOKEN_CAP = REFERENCE_LIMITS["pentest"]["agent_low"]
_TIME_MIN_PER_TARGET = 45.0


def _check(cid: str, level: str, area: str, title: str, detail: str,
           field: str | None = None, fix: dict | None = None) -> dict:
    return {"id": cid, "level": level, "area": area, "title": title, "detail": detail,
            "field": field, "fix": fix}


def _fix(label: str, patch: dict) -> dict:
    return {"label": label, "patch": patch}


# ==================================================================================================
# Small shared helpers (pure).
# ==================================================================================================
def _targets(pentest: dict) -> list[str]:
    from . import finding_gate
    try:
        return finding_gate.engagement_targets(pentest)
    except Exception:
        t = (pentest or {}).get("target_address")
        return [str(t)] if t else []


def _roster(pentest: dict) -> list[dict]:
    return [a for a in (pentest.get("agents") or []) if isinstance(a, dict)]


def _mode(pentest: dict) -> str:
    return (pentest.get("mode") or "pentest").strip().lower()


def _seat_runtime(seat: dict) -> str:
    return (seat.get("runtime") or "").strip().lower() or "claude"


def _roster_runtimes(pentest: dict) -> list[str]:
    """Distinct runtimes the roster's seats use (a seat with no runtime inherits 'claude')."""
    seen: list[str] = []
    for a in _roster(pentest):
        rt = _seat_runtime(a)
        if rt not in seen:
            seen.append(rt)
    return seen


def _host_port_label(addr: str) -> str | None:
    """`host:port` (or bare host) for a target address, for a scope-append fix."""
    from . import scope as _scope
    ep = _scope.endpoint_from_url(addr) if "://" in addr else _scope.parse_endpoint(addr)
    if ep is None:
        return None
    if ep.port is not None:
        return f"{ep.host}:{ep.port}"
    return ep.host


def _is_private_host(host: str) -> bool | None:
    """True/False for an IP literal or loopback name; None when it's a DNS name (not resolved here)."""
    from . import scope as _scope
    if _scope._is_loopback(host):
        return True
    try:
        return ipaddress.ip_address(host).is_private
    except ValueError:
        return None


# ==================================================================================================
# TARGETS
# ==================================================================================================
def check_targets(pentest: dict) -> list[dict]:
    out: list[dict] = []
    mode = _mode(pentest)
    targets = _targets(pentest)
    working_dir = (pentest.get("working_dir") or "").strip()
    raw = [str(t).strip() for t in (pentest.get("targets") or []) if str(t or "").strip()]
    if (pentest.get("target_address") or "").strip():
        # The UI also keeps the primary target as targets[0]: count that entry once, not as its own duplicate.
        primary = str(pentest["target_address"]).strip()
        raw = [primary] + [r for r in raw if r != primary]

    if mode == "bugbounty" and not targets:
        out.append(_check("targets.none_for_mode", "error", "targets", "No target for bug bounty",
                          "Bug-bounty mode is black-box: it needs at least one in-scope target to probe. "
                          "Add the target URL/host.", field="target_address"))
    if mode == "ctf" and not targets and not working_dir:
        out.append(_check("targets.none_for_mode", "error", "targets", "No challenge target or directory",
                          "A CTF run needs either a remote target (host/URL) or a working directory holding the "
                          "challenge files.", field="target_address"))
    if mode == "pentest" and not targets and not working_dir:
        out.append(_check("targets.pentest_no_workspace_or_target", "error", "targets",
                          "No source and no target", "Pentest mode needs a working directory with source, a "
                          "target to test, or both — there is nothing for the agents to work on.",
                          field="working_dir"))

    # Per-entry parse checks.
    from . import scope as _scope
    seen: dict[str, str] = {}
    for entry in raw:
        ep = _scope.endpoint_from_url(entry) if "://" in entry else _scope.parse_endpoint(entry)
        if ep is None:
            out.append(_check(f"targets.unparseable", "warn", "targets", "Unparseable target",
                              f"Target entry {entry!r} could not be parsed as a host, IP, CIDR or URL.",
                              field="targets"))
            continue
        key = str(ep)
        if key in seen:
            out.append(_check("targets.duplicate", "info", "targets", "Duplicate target",
                              f"Target {entry!r} duplicates {seen[key]!r} (same host and port).", field="targets"))
        else:
            seen[key] = entry
        if "://" not in entry and ep.port is None and "." in ep.host and not _is_ip(ep.host):
            out.append(_check("targets.scheme_ambiguous", "info", "targets", "Target has no scheme or port",
                              f"{entry!r} has no scheme or port, so http vs https (and the port) is ambiguous. "
                              "Give it as a URL (e.g. https://host) or add :port to be unambiguous.",
                              field="targets"))
    return out


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


# ==================================================================================================
# SCOPE
# ==================================================================================================
def check_scope(pentest: dict) -> list[dict]:
    from . import autonomy as _au
    from . import scope as _scope
    out: list[dict] = []
    mode = _mode(pentest)
    scope_txt = (pentest.get("scope") or "").strip()
    level = _au.level(pentest)
    targets = _targets(pentest)

    if not scope_txt and level != "supervised":
        lvl = "error" if mode == "bugbounty" else "warn"
        out.append(_check("scope.empty_unsupervised", lvl, "scope", "No scope for an unattended run",
                          f"Autonomy is '{level}' but no scope / rules of engagement are set. Unattended agents "
                          "rely on scope as the hard boundary — out-of-scope traffic is only escalated when the "
                          "scope is known.", field="scope"))

    sc = _scope.parse_scope(pentest.get("target_address"), pentest.get("scope"))
    # The operator's DECLARED scope (without the target auto-allowed) — so "the scope text doesn't name the
    # target" is caught, not just an explicit exclusion.
    declared = _scope.parse_scope("", pentest.get("scope"))
    if scope_txt and declared.is_defined and targets:
        missing: list[str] = []
        for t in targets:
            ep = _scope.endpoint_from_url(t) if "://" in t else _scope.parse_endpoint(t)
            if ep is not None and not declared.evaluate(ep, host_level=True).ok:
                lbl = _host_port_label(t)
                if lbl:
                    missing.append(lbl)
        if missing:
            addition = ("\n" if scope_txt else "") + "In scope: " + ", ".join(dict.fromkeys(missing))
            out.append(_check("scope.excludes_target", "error", "scope", "Scope excludes a listed target",
                              "The scope text puts " + ", ".join(dict.fromkeys(missing)) + " out of scope, so "
                              "every request to it would be denied as out-of-scope. Name each target as in "
                              "scope.", field="scope",
                              fix=_fix("Add the target(s) to scope", {"scope": scope_txt + addition})))

    # Private/loopback scope while a target is public (info).
    if sc.is_defined and targets:
        from . import finding_gate
        pub_target = any(_is_private_host(h) is False for t in targets for h in finding_gate.target_hosts(t))
        priv_scope = sc.allows_loopback or any(n.is_private for n in sc.networks)
        if pub_target and priv_scope:
            out.append(_check("scope.private_with_public_target", "info", "scope",
                              "Scope names private ranges", "The scope includes private/loopback ranges while a "
                              "target is public — double-check you are testing the intended instance.",
                              field="scope"))
    return out


# ==================================================================================================
# WORKSPACE
# ==================================================================================================
def check_workspace(pentest: dict, *, isdir: Callable[[str], bool] | None = None,
                    listdir: Callable[[str], list[str]] | None = None,
                    is_source_repo: Callable[[str], bool] | None = None) -> list[dict]:
    import os
    isdir = isdir or os.path.isdir
    listdir = listdir or (lambda p: os.listdir(p))
    out: list[dict] = []
    mode = _mode(pentest)
    wd = (pentest.get("working_dir") or "").strip()
    source_mode = mode in ("pentest", "ctf")
    if not wd:
        if mode == "pentest" and not _targets(pentest):
            # already flagged by targets.pentest_no_workspace_or_target
            pass
        return out
    if not isdir(wd):
        lvl = "error" if source_mode else "warn"
        out.append(_check("workspace.not_a_directory", lvl, "workspace", "Working dir is not a directory",
                          f"working_dir {wd!r} does not exist or is not a directory.", field="working_dir"))
        return out
    try:
        entries = [e for e in listdir(wd) if e not in ("outputs", ".git")]
        readable = True
    except OSError:
        entries = []
        readable = False
    if not readable:
        out.append(_check("workspace.not_readable", "error" if source_mode else "warn", "workspace",
                          "Working dir not readable", f"working_dir {wd!r} could not be listed (permissions?).",
                          field="working_dir"))
        return out
    if source_mode and not entries:
        out.append(_check("workspace.empty", "error", "workspace", "Working dir is empty",
                          f"working_dir {wd!r} has no source files for the agents to analyse.",
                          field="working_dir"))
    repo = is_source_repo(wd) if is_source_repo is not None else _looks_like_sonata_repo(wd, listdir)
    if repo:
        out.append(_check("workspace.looks_like_sonata", "warn", "workspace", "Working dir looks like sonata",
                          "The working dir looks like the sonata repository itself — agents would analyse the "
                          "orchestrator, not your target. Point working_dir at the target's source.",
                          field="working_dir"))
    import os as _os
    odir = _os.path.join(wd, "outputs")
    if _os.path.isdir(odir):
        counts: list[str] = []
        for sec in ("findings", "validation", "overview", "attack-surface", "final", "work"):
            n = 0
            for _root, _dirs, files in _os.walk(_os.path.join(odir, sec)):
                n += len(files)
            if n:
                counts.append(f"{sec}: {n} file(s)")
        if counts:  # an empty outputs/ skeleton is not worth a row
            # No fix on purpose: a reset deletes artifacts, so it is offered only on the operator's request.
            out.append(_check("workspace.has_outputs", "info", "workspace", "Previous run outputs present",
                              "outputs/ in the working dir already holds " + ", ".join(counts) + " from an "
                              "earlier run; a new run will add to them. Reset the engagement first only if you "
                              "want a clean start.", field="working_dir"))
    return out


def _looks_like_sonata_repo(wd: str, listdir: Callable[[str], list[str]]) -> bool:
    try:
        names = set(listdir(wd))
    except OSError:
        return False
    if "backend" in names and "frontend" in names:
        import os
        try:
            return os.path.isdir(os.path.join(wd, "backend", "app"))
        except OSError:
            return False
    return False


# ==================================================================================================
# PIPELINE
# ==================================================================================================
_PIPELINES = {
    "pentest": ["code-analysis", "attack-surface-planner", "vulnerability-researcher", "validator", "reporter"],
    "bugbounty": ["recon-explorer", "attack-surface-planner", "vulnerability-researcher", "validator", "reporter"],
    "ctf": ["code-analysis", "ctf-coordinator", "solver"],
}
_DEFAULT_ROSTER = {m: list(stages) for m, stages in _PIPELINES.items()}


def check_pipeline(pentest: dict) -> list[dict]:
    from . import skeptic as _skeptic
    from .roles import ROLES, role_for
    out: list[dict] = []
    mode = _mode(pentest)
    roster = _roster(pentest)
    stages = _PIPELINES.get(mode, _PIPELINES["pentest"])
    default = _DEFAULT_ROSTER.get(mode, _DEFAULT_ROSTER["pentest"])

    if not roster:
        out.append(_check("pipeline.roster_empty", "error", "pipeline", "No roster",
                          "The pipeline has no agent seats, so nothing can launch. Load the default roster for "
                          f"this mode ({' → '.join(default)}).", field="agents",
                          fix=_fix("Load the default roster",
                                   {"agents": [{"id": r, "name": r, "role": r, "runtime": "claude"} for r in default]})))
        return out

    seat_roles = [str(a.get("role") or "").strip() for a in roster]
    # A stage of the mode with no seat.
    for i, stage in enumerate(stages):
        if stage not in seat_roles:
            if i == 0:
                out.append(_check("pipeline.first_stage_missing", "error", "pipeline",
                                  f"No {stage} seat", f"The first pipeline stage ({stage}) has no seat, so the "
                                  "engagement cannot start.", field="agents",
                                  fix=_fix(f"Add a {stage} seat",
                                           {"agents": roster + [{"id": stage, "name": stage, "role": stage,
                                                                 "runtime": _seat_runtime(roster[0])}]})))
            else:
                out.append(_check("pipeline.stage_missing", "warn", "pipeline", f"No {stage} seat",
                                  f"No seat for the {stage} stage. Upstream agents can still spawn it with "
                                  "inherited settings, but giving it an explicit seat lets you tune its runtime/"
                                  "model.", field="agents"))

    # Seats whose role doesn't belong to the mode.
    valid = set()
    for st in stages:
        valid.add(st)
    # skeptic belongs to pentest/bugbounty; retester is valid anywhere; allow any role the mode's roles can spawn.
    for st in stages:
        try:
            valid.update(role_for(st, mode, skeptic=True).spawns)
        except Exception:
            pass
    if _skeptic.enabled(pentest):
        valid.add("skeptic")
    for a in roster:
        role = str(a.get("role") or "").strip()
        if role and role not in ROLES:
            out.append(_check("pipeline.unknown_role", "warn", "pipeline", "Unknown role in roster",
                              f"Roster seat role {role!r} is not a known role.", field="agents"))
        elif role and role not in valid:
            out.append(_check("pipeline.role_wrong_mode", "warn", "pipeline", "Role not used by this mode",
                              f"Seat role {role!r} is not part of the {mode} pipeline — it will never be launched.",
                              field="agents"))

    # Skeptic enabled but its (inherited) runtime cannot run it.
    if _skeptic.enabled(pentest):
        skeptic_seat = next((a for a in roster if a.get("role") == "skeptic"), None)
        researcher_seat = next((a for a in roster if a.get("role") == "vulnerability-researcher"), None)
        src = skeptic_seat or researcher_seat
        rt = _seat_runtime(src) if src else "claude"
        if rt in _NO_READONLY_RUNTIMES:
            out.append(_check("pipeline.skeptic_runtime", "error", "pipeline",
                              "Skeptic cannot run on this runtime",
                              f"The skeptic is a read-only role, but its runtime ('{rt}') "
                              + ("refuses a read-only role" if rt == "cursor" else "runs read-only and cannot "
                                 "record its verdicts") + ". Turn the skeptic off, or give the researcher/skeptic "
                              "seat a runtime that supports read-only roles (claude / copilot / openai).",
                              field="skeptic", fix=_fix("Turn the skeptic off", {"skeptic": False})))

    # Seats with no explicit model run on the RUNTIME DEFAULT - say so, so "Haiku for everything" cannot
    # silently become the default model.
    no_model = [a for a in roster if not (a.get("model") or "").strip()]
    if no_model:
        fix = None
        rts = {(_seat_runtime(a), a.get("provider_id")) for a in roster}
        if len(rts) == 1:
            rt0, prov0 = next(iter(rts))
            cheap = cheapest_model(rt0, prov0)
            if cheap:
                fix = _fix(f"Set all seats to {cheap}", {"agents": [{**a, "model": cheap} for a in roster]})
        out.append(_check("pipeline.model_default", "warn", "pipeline", "Seats use the runtime default model",
                          f"{len(no_model)} of {len(roster)} seat(s) have no explicit model ("
                          + ", ".join(str(a.get("role")) for a in no_model[:6]) + "), so they run on the "
                          "runtime's DEFAULT model, which may be a larger, costlier model than intended. Set a "
                          "model per seat.", field="agents", fix=fix))

    # CTF without flag_format while flag_gate is on.
    if mode == "ctf" and pentest.get("flag_gate", True) and not (pentest.get("flag_format") or "").strip():
        suggested = _flag_pattern_from_text(pentest)
        fix = _fix("Set the flag format", {"flag_format": suggested}) if suggested else None
        out.append(_check("pipeline.ctf_no_flag_format", "warn", "pipeline", "No flag format",
                          "flag_gate is on but no flag_format is set, so the provenance gate falls back to a "
                          "permissive default — a malformed flag may slip through."
                          + (f" The brief mentions a pattern like {suggested!r}." if suggested else ""),
                          field="flag_format", fix=fix))
    return out


def _flag_pattern_from_text(pentest: dict) -> str | None:
    """A flag format ONLY if the operator's own free text already contains one — never invented."""
    import re
    text = " ".join(str(pentest.get(k) or "") for k in ("product", "access_notes", "scope", "name"))
    m = re.search(r"([A-Za-z][A-Za-z0-9_]{1,15})\{[^}\s]{1,40}\}", text)
    if m:
        return re.escape(m.group(1)) + r"\{[^}]+\}"
    return None


# ==================================================================================================
# RUNTIMES
# ==================================================================================================
def _default_sandbox_image() -> str:
    from . import sandbox as _sandbox
    return os.environ.get("SONATA_SANDBOX_IMAGE", "").strip() or _sandbox.DEFAULT_IMAGE


def _sandboxed_cli(pentest: dict, runtime: str) -> str | None:
    """The sandbox image this runtime's CLI runs in, when the pentest's Docker sandbox contains its workers;
    None when the CLI runs on the host (sandbox off, or this worker is not containerizable and falls back to
    the host, where its CLI IS required)."""
    if (pentest.get("sandbox") or "off") != "docker":
        return None
    try:
        from . import sandbox as _sandbox
        plan = _sandbox.worker_plan(pentest, runtime, None)
    except Exception:  # noqa: BLE001
        return None
    if not plan.containerized:
        return None
    return (pentest.get("sandbox_image") or "").strip() or _default_sandbox_image()


def _claude_seats_need_cli_auth(pentest: dict, gateway: Callable[[str | None], dict | None] | None = None) -> bool:
    """True when some Claude seat authenticates with the CLI's own credential (not a gateway connection's key)."""
    if gateway is None:
        try:
            from .orchestration import resolve_claude_conn as gateway
        except Exception:  # noqa: BLE001
            gateway = lambda _pid: None  # noqa: E731
    seats = [a for a in _roster(pentest) if _seat_runtime(a) == "claude"]
    for a in seats or [{}]:
        gw = gateway(a.get("provider_id")) or {}
        if not gw.get("api_key"):
            return True
    return False


def check_claude_sandbox_auth(pentest: dict, *, auth: Any = None,
                              gateway: Callable[[str | None], dict | None] | None = None) -> list[dict]:
    """Docker sandbox with containerized Claude seats: they need a long-lived token or an API key (the login file
    is no longer mounted — see claude_auth). Never shows the token. `auth`: an injected claude_auth.SandboxAuth."""
    if not _claude_seats_need_cli_auth(pentest, gateway):
        return [_check("runtimes.claude_sandbox_auth", "info", "runtimes", "Claude workers use a gateway key",
                       "Claude seats in the Docker sandbox authenticate with their gateway connection's API key; "
                       "your Claude login is not mounted into the container.", field=None)]
    from . import claude_auth
    a = auth if auth is not None else claude_auth.sandbox_auth(claude_auth.default_cli_env())
    if a.mode == "api_key":
        return [_check("runtimes.claude_sandbox_auth", "info", "runtimes", "Claude workers use an API key",
                       f"Claude workers in the Docker sandbox authenticate with {a.source} (forwarded by name). "
                       "Your Claude login is not mounted into the container.", field=None)]
    if a.mode == "token":
        where = {"env": "the CLAUDE_CODE_OAUTH_TOKEN environment variable", "settings": "Settings → Connections",
                 "file": "the SONATA_CLAUDE_TOKEN_FILE file"}.get(a.source, a.source)
        return [_check("runtimes.claude_sandbox_auth", "info", "runtimes", "Claude long-lived token configured",
                       f"Claude workers in the Docker sandbox use the long-lived token from {where} (forwarded by "
                       "name, never shown). Your Claude login is not mounted into the container. Agents inside "
                       "the container can read the token.", field=None)]
    if a.mode == "mount":
        return [_check("runtimes.claude_sandbox_auth", "warn", "runtimes", "Claude login mounted into the container",
                       "SONATA_SANDBOX_CREDS_CLAUDE opts into mounting your Claude login file read-only. The CLI "
                       "inside may refresh it and invalidate your host login. Prefer a long-lived token: "
                       + claude_auth.FIX_HINT + ".", field=None)]
    return [_check("runtimes.claude_sandbox_auth", "error", "runtimes", "No Claude token for Docker workers",
                   "Claude seats run inside the Docker sandbox, which no longer mounts your Claude login (the CLI "
                   "there would rotate its refresh token and log you out on the host). Fix: "
                   + claude_auth.FIX_HINT + ". An ANTHROPIC_API_KEY works too.", field="sandbox")]


def check_runtimes(pentest: dict, *, which: Callable[[str], str | None] | None = None,
                   login: Callable[[str], str] | None = None,
                   providers: list[dict] | None = None,
                   known_models: Callable[[str], list[str]] | None = None,
                   claude_auth: Any = None) -> list[dict]:
    """`which`: CLI lookup. `login(runtime) -> 'ok'|'not-logged-in'|'no-cli'|'unknown'`. `providers`: the
    configured OpenAI-compatible connections (for openai seats). `known_models(runtime)` -> ids (or [] =
    unknown — skip the model check). `claude_auth`: an injected claude_auth.SandboxAuth (tests)."""
    from . import confinement
    from .roles import role_for
    which = which or shutil.which
    login = login or (lambda rt: "unknown")
    providers = providers if providers is not None else []
    known_models = known_models or (lambda rt: [])
    out: list[dict] = []
    mode = _mode(pentest)
    roster = _roster(pentest)
    runtimes = _roster_runtimes(pentest)
    if not roster:
        return out  # pipeline.roster_empty already fired

    any_ok = False
    for rt in runtimes:
        if rt == "openai":
            usable = [p for p in providers if p.get("has_key") or p.get("kind") == "ollama"]
            if not usable:
                out.append(_check("runtimes.no_provider", "error", "runtimes", "No OpenAI-compatible connection",
                                  "A seat uses the openai runtime, but there is no usable OpenAI-compatible "
                                  "connection (base_url + api key + a model). Add one in Settings → Connections.",
                                  field="agents"))
            else:
                any_ok = True
            continue
        if rt not in _CLI_RUNTIMES:
            out.append(_check("runtimes.unknown", "warn", "runtimes", "Unknown runtime",
                              f"A seat uses an unknown runtime {rt!r}.", field="agents"))
            continue
        in_box = _sandboxed_cli(pentest, rt)
        if in_box is not None:
            # Docker sandbox: this runtime's workers exec the agent CLI INSIDE the per-pentest container, so the
            # HOST does not need it (requiring it was a false positive). The image must ship it instead.
            any_ok = True
            img = in_box
            if img == _default_sandbox_image():
                # The stock image certainly has no agent CLI: every worker would die at once with exit 127, so
                # this blocks. A custom default ($SONATA_SANDBOX_IMAGE) may ship one: warn only.
                from . import sandbox as _sandbox
                stock = img == _sandbox.DEFAULT_IMAGE
                out.append(_check(f"runtimes.cli_image:{rt}", "error" if stock else "warn", "runtimes",
                                  f"{rt} CLI runs in the sandbox image",
                                  f"The '{rt}' workers run inside the sandbox container, but the image is the "
                                  f"default '{img}', which "
                                  + ("ships no agent CLI, so every worker would fail at start" if stock
                                     else "may not ship the agent CLI")
                                  + ". Build the worker image (`make worker-image` -> sonata-worker) and set the "
                                  "sandbox image to it (`--sandbox-image sonata-worker`).",
                                  field="sandbox_image"))
            else:
                out.append(_check(f"runtimes.cli_in_sandbox:{rt}", "info", "runtimes",
                                  f"{rt} CLI runs in the sandbox image",
                                  f"The '{rt}' workers run inside the sandbox container (image '{img}'), so the "
                                  f"host does not need the {rt} CLI. The image must provide it (sonata-worker "
                                  "does); it authenticates with the runtime's key or token variable"
                                  + (" (see the Claude token check)." if rt == "claude" else
                                     " or a read-only credential mount."), field=None))
            if rt == "claude":
                out += check_claude_sandbox_auth(pentest, auth=claude_auth)
            continue
        state = login(rt)
        if rt == "claude" and state != "no-cli":
            out += check_claude_env_scrub(which=which)
        if state == "no-cli" or (state == "unknown" and not which(_cli_name(rt))):
            out.append(_check(f"runtimes.cli_missing:{rt}", "error", "runtimes", f"{rt} CLI not installed",
                              f"A seat uses the '{rt}' runtime but its CLI is not on PATH. Install and log in to "
                              f"the {rt} CLI, or move those seats to an available runtime.", field="agents",
                              fix=_switch_runtime_fix(pentest, rt)))
        elif state == "not-logged-in":
            out.append(_check(f"runtimes.not_logged_in:{rt}", "error", "runtimes", f"Not logged in to {rt}",
                              f"The '{rt}' CLI is installed but not logged in. Run `{_login_cmd(rt)}` in a "
                              "terminal, then re-check.", field="agents"))
        else:
            any_ok = True  # ok or unknown-with-cli-present

    if runtimes and not any_ok:
        out.append(_check("runtimes.none", "error", "runtimes", "No usable runtime",
                          "None of the roster's runtimes is available — no agent can run. Install/log in to a "
                          "CLI runtime, or configure an OpenAI-compatible connection.", field="agents"))

    # model-not-found (warn) + read-only role on a refusing runtime (error).
    for a in roster:
        role = str(a.get("role") or "").strip()
        rt = _seat_runtime(a)
        model = (a.get("model") or "").strip()
        if model and rt in _CLI_RUNTIMES:
            models = known_models(rt)
            if models and model not in models:
                out.append(_check("runtimes.model_unknown", "warn", "runtimes", "Model not in the known list",
                                  f"Model {model!r} is not in the known list for runtime '{rt}' (the list can "
                                  "lag — verify it works). Leave the model blank to use the runtime default.",
                                  field="agents"))
        # read-only role on cursor/codex.
        if role and rt in _NO_READONLY_RUNTIMES:
            try:
                rd = role_for(role, mode, skeptic=_skeptic_on(pentest))
            except Exception:
                rd = None
            if rd is not None and confinement.is_confined(confinement.role_confinement(rd)):
                alt = _first_available_runtime(providers, which, login)
                fix = None
                if alt:
                    fix = _fix(f"Move this seat to {alt}",
                               {"agents": [{**x, "runtime": alt} if x is _seat_identity(a, roster) else x
                                           for x in roster]})
                out.append(_check("runtimes.readonly_role_runtime", "error", "runtimes",
                                  "Read-only role on an incompatible runtime",
                                  f"Role '{role}' is read-only (source-only), but runtime '{rt}' "
                                  + ("refuses read-only roles" if rt == "cursor" else "runs read-only and "
                                     "cannot record") + ". Move this seat to claude / copilot / openai.",
                                  field="agents", fix=fix))
    return out


def check_claude_env_scrub(*, which: Callable[[str], str | None] | None = None,
                           platform: str | None = None) -> list[dict]:
    """Claude on the HOST: the CLI's subprocess env scrub needs its shell sandbox (bwrap + socat on Linux).
    Without them sonata does not enable the scrub (or every Bash call would fail) — say so, with the fix."""
    from . import claude_adapter

    ok, why = claude_adapter.subprocess_scrub_support(platform=platform, which=which)
    if ok:
        return []
    return [_check("runtimes.claude_env_scrub", "warn", "runtimes", "Claude shell env scrub unavailable",
                   f"{why}. Agents' shells still work and never see sonata's own provider credentials (env "
                   "quarantine), but the Claude CLI's own login token is not scrubbed from them. Install the "
                   f"packages (`{claude_adapter.SCRUB_INSTALL_HINT}`) and restart sonata to enable the scrub.")]


def _seat_identity(seat: dict, roster: list[dict]) -> dict:
    return seat


def _skeptic_on(pentest: dict) -> bool:
    from . import skeptic as _skeptic
    return _skeptic.enabled(pentest)


def _cli_name(rt: str) -> str:
    return {"claude": "claude", "copilot": "copilot", "codex": "codex", "cursor": "cursor-agent"}.get(rt, rt)


def _login_cmd(rt: str) -> str:
    return {"claude": "claude login", "copilot": "copilot (and /login)", "codex": "codex login",
            "cursor": "cursor-agent login"}.get(rt, f"{rt} login")


def _switch_runtime_fix(pentest: dict, bad_rt: str) -> dict | None:
    return None


def _first_available_runtime(providers: list[dict], which: Callable[[str], str | None],
                             login: Callable[[str], str]) -> str | None:
    for rt in ("claude", "copilot"):
        st = login(rt)
        if st == "ok" or (st == "unknown" and which(_cli_name(rt))):
            return rt
    if any(p.get("has_key") or p.get("kind") == "ollama" for p in providers):
        return "openai"
    return None


# ==================================================================================================
# LIMITS
# ==================================================================================================
def check_limits(pentest: dict, *, cost_known: Callable[[str | None], bool] | None = None) -> list[dict]:
    from . import autonomy as _au
    out: list[dict] = []
    level = _au.level(pentest)
    n_targets = max(1, len(_targets(pentest)))
    token_budget = pentest.get("token_budget")
    agent_budget = pentest.get("agent_token_budget")
    max_agents = pentest.get("max_agents")
    max_concurrent = pentest.get("max_concurrent")
    time_budget = pentest.get("time_budget_min")

    if isinstance(agent_budget, (int, float)) and isinstance(token_budget, (int, float)) \
            and agent_budget > token_budget:
        out.append(_check("limits.agent_gt_total", "error", "limits", "Per-agent budget exceeds the total",
                          f"agent_token_budget ({int(agent_budget):,}) is larger than the whole-engagement "
                          f"token_budget ({int(token_budget):,}); a single agent could exhaust the engagement.",
                          field="agent_token_budget",
                          fix=_fix("Cap the per-agent budget at the total", {"agent_token_budget": int(token_budget)})))

    if isinstance(max_concurrent, (int, float)) and isinstance(max_agents, (int, float)) \
            and max_concurrent > max_agents:
        out.append(_check("limits.concurrent_gt_agents", "warn", "limits", "Concurrency above the agent cap",
                          f"max_concurrent ({int(max_concurrent)}) is above max_agents ({int(max_agents)}); the "
                          "extra concurrency can never be used.", field="max_concurrent",
                          fix=_fix("Match concurrency to the agent cap", {"max_concurrent": int(max_agents)})))

    if level in ("assisted", "autonomous") and not isinstance(token_budget, (int, float)):
        suggested_total = _TOKENS_PER_TARGET * n_targets
        suggested_agent = _AGENT_TOKEN_CAP
        patch: dict = {"token_budget": suggested_total, "agent_token_budget": suggested_agent}
        out.append(_check("limits.budgets_unset", "warn", "limits", "No token budget set",
                          f"This is an unattended ('{level}') run with no token budget — it could run (and "
                          f"spend) without bound. Suggested (for {n_targets} target(s), a SUGGESTION only): "
                          f"token_budget≈{suggested_total:,}, agent_token_budget≈{suggested_agent:,}.",
                          field="token_budget", fix=_fix("Apply the suggested budgets", patch)))

    if level == "autonomous" and not isinstance(time_budget, (int, float)):
        suggested = _TIME_MIN_PER_TARGET * n_targets
        out.append(_check("limits.time_unset_autonomous", "warn", "limits", "No time budget (autonomous)",
                          f"An autonomous run has no time budget; nothing bounds wall-clock time. Suggested "
                          f"(a SUGGESTION): time_budget_min≈{suggested:g}.", field="time_budget_min",
                          fix=_fix("Apply the suggested time budget", {"time_budget_min": suggested})))

    # Sanity of the configured limits against the reference table (REFERENCE_LIMITS).
    rec = recommended_limits(pentest)
    tb, ab, ma = rec["token_budget"], rec["agent_token_budget"], rec["max_agents"]

    def _num(v) -> bool:
        return isinstance(v, (int, float)) and not isinstance(v, bool)

    if _num(token_budget) and token_budget < tb["low"]:
        hard = token_budget < tb["floor"]
        out.append(_check("limits.token_budget_too_low", "error" if hard else "warn", "limits",
                          "Token budget cannot finish a run" if hard else "Token budget below the typical range",
                          f"token_budget {int(token_budget):,} is "
                          + (f"below the floor of {tb['floor']:,}" if hard else "under the typical range")
                          + f" for {rec['targets']} target(s): measured runs use {tb['low']:,}-{tb['high']:,} "
                          "weighted tokens, so this would be exhausted before validation and reporting.",
                          field="token_budget",
                          fix=_fix(f"Set token_budget to {tb['low']:,}", {"token_budget": tb["low"]})))
    if _num(agent_budget) and agent_budget < ab["low"]:
        hard = agent_budget < ab["floor"]
        out.append(_check("limits.agent_budget_too_low", "error" if hard else "warn", "limits",
                          "Per-agent budget too low" if hard else "Per-agent budget below typical",
                          f"agent_token_budget {int(agent_budget):,} is "
                          + (f"below the floor of {ab['floor']:,}" if hard else "under the typical range")
                          + f": a researcher or validator routinely needs {ab['low']:,}-{ab['high']:,}, so agents "
                          "would be cut off mid-task.", field="agent_token_budget",
                          fix=_fix(f"Set agent_token_budget to {ab['low']:,}", {"agent_token_budget": ab["low"]})))
    if _num(max_agents) and max_agents < ma["recommended"]:
        hard = max_agents < ma["min"]
        out.append(_check("limits.max_agents_below_pipeline", "error" if hard else "warn", "limits",
                          "Fewer agents than pipeline stages" if hard else "Little room for fan-out",
                          (f"max_agents {int(max_agents)} is below the {ma['min']} pipeline stage(s) (including the "
                           "skeptic when on), so the pipeline cannot reach its last stage." if hard else
                           f"max_agents {int(max_agents)} covers the {ma['min']} stages but leaves little room for "
                           f"fan-out (several researchers, one validator per finding); {ma['recommended']} is the "
                           "usual minimum."), field="max_agents",
                          fix=_fix(f"Set max_agents to {ma['recommended']}", {"max_agents": ma["recommended"]})))
    tl = rec["time_budget_min"]["low"]
    if _num(time_budget) and time_budget < tl:
        out.append(_check("limits.time_too_short", "warn", "limits", "Time budget is short",
                          f"time_budget_min {time_budget:g} is under the typical {tl:g}-"
                          f"{rec['time_budget_min']['high']:g} active minutes for {rec['targets']} target(s).",
                          field="time_budget_min",
                          fix=_fix(f"Set time_budget_min to {tl:g}", {"time_budget_min": tl})))

    # Cost unknown for chosen models (info).
    known = cost_known or _cost_known_default
    models = {(a.get("model") or "").strip() for a in _roster(pentest) if (a.get("model") or "").strip()}
    unknown = sorted(m for m in models if not known(m))
    if unknown:
        out.append(_check("limits.cost_unknown", "info", "limits", "Cost estimate unavailable",
                          "No price is known for model(s): " + ", ".join(unknown) + " — the usage panel will "
                          "show tokens but not a dollar estimate. Add a price override in Settings if you want "
                          "one.", field="agents"))
    return out


def _cost_known_default(model: str | None) -> bool:
    from . import budget
    try:
        from .state import SETTINGS
        overrides = SETTINGS.get("prices") if isinstance(SETTINGS.get("prices"), dict) else None
    except Exception:
        overrides = None
    return budget.price_for(model, overrides) is not None


# ==================================================================================================
# AUTONOMY
# ==================================================================================================
def check_autonomy(pentest: dict) -> list[dict]:
    from . import autonomy as _au
    out: list[dict] = []
    level = _au.level(pentest)
    scope_defined = bool((pentest.get("scope") or "").strip())

    if level == "autonomous" and not (pentest.get("standing_instructions") or "").strip():
        out.append(_check("autonomy.no_instructions", "warn", "autonomy", "No standing instructions",
                          "Autonomous runs answer agent questions from the standing instructions; with none set, "
                          "questions fall back to a bare 'decide within scope'. Add guidance.",
                          field="standing_instructions"))

    if pentest.get("auto_approve_risky"):
        if not scope_defined:
            out.append(_check("autonomy.risky_no_scope", "error", "autonomy",
                              "Risky auto-approval with no scope",
                              "auto_approve_risky is ON but no scope is defined — destructive/privileged/"
                              "state-changing requests would be auto-approved with no scope boundary. Set a scope "
                              "or turn auto_approve_risky off.", field="auto_approve_risky",
                              fix=_fix("Turn auto_approve_risky off", {"auto_approve_risky": False})))
        else:
            out.append(_check("autonomy.risky", "warn", "autonomy", "Risky actions auto-approved",
                              "auto_approve_risky is ON: destructive / privileged / state-changing requests are "
                              "auto-approved without the operator. Each is logged, but confirm this is intended.",
                              field="auto_approve_risky"))

    if pentest.get("auto_approve_out_of_scope"):
        out.append(_check("autonomy.out_of_scope", "warn", "autonomy", "Out-of-scope traffic auto-approved",
                          "auto_approve_out_of_scope is ON: traffic to out-of-scope (third-party) destinations is "
                          "auto-approved. Confirm this is authorised.", field="auto_approve_out_of_scope"))

    ungated = sorted({_seat_runtime(a) for a in (pentest.get("agents") or []) if isinstance(a, dict)}
                     & {"cursor", "codex"})
    if ungated and level in ("supervised", "assisted"):
        out.append(_check("autonomy.ungated_runtime", "warn", "autonomy",
                          f"{' / '.join(r.capitalize() for r in ungated)} seats run without per-command approval",
                          f"The {', '.join(ungated)} runtime{'s' if len(ungated) > 1 else ''} cannot pause for the "
                          f"operator: their own shell and file tools run without sonata's per-command gate "
                          f"(only sonata's pipeline / HTTP tools are checked), so this {level} engagement's "
                          "approvals do not cover them. Use Claude, Copilot or an OpenAI-compatible seat where "
                          "you need approvals, and enable the Docker sandbox.", field="agents"))

    if level == "autonomous" and not _au.watchdog_on(pentest):
        out.append(_check("autonomy.watchdog_off", "info", "autonomy", "Watchdog off (autonomous)",
                          "The watchdog is off for an autonomous run — a stalled or idle stage will not be "
                          "nudged or auto-completed.", field="watchdog"))
    return out


# ==================================================================================================
# ORCHESTRATOR MODE (orchestrator.py)
# ==================================================================================================
def _orchestrator_seat_runtime(pentest: dict) -> str:
    """The runtime the orchestrator (overseer) seat will run on: an 'overseer'/'orchestrator' roster seat's
    runtime (even an unsupported one — that is what check_orchestrator reports), else what
    orchestrator.overseer_seat picks from the roster."""
    from . import orchestrator as _orch

    seat = next((a for a in _roster(pentest) if (a.get("role") or "").strip().lower()
                 in ("overseer", "orchestrator") and (a.get("runtime") or "").strip()), None)
    return _seat_runtime(seat) if seat else _orch.overseer_seat(pentest)["runtime"]


def check_orchestrator(pentest: dict) -> list[dict]:
    """Orchestrator-mode readiness: the orchestrator seat must run on a runtime that wires its decision tools;
    a 0 decision timeout means a stall waits forever on the operator; a missing orchestrator budget means
    coordination shares (and can starve) the workers' budget."""
    from . import orchestrator as _orch
    out: list[dict] = []
    if not _orch.enabled(pentest):
        return out
    rt = _orchestrator_seat_runtime(pentest)
    if not _orch.runtime_supports_controls(rt):
        out.append(_check("orchestrator.runtime", "error", "orchestrator", "Orchestrator runtime unsupported",
                          f"Orchestrator mode is ON but the orchestrator seat runs on '{rt}', which does not wire "
                          f"the decision tools (decide_proposal, skip/hold/release_stage). It could not decide "
                          f"proposals and the engagement would rely on the timeout fallback. Run the orchestrator "
                          f"on one of {', '.join(_orch.ORCHESTRATOR_RUNTIMES)}.", field="agents"))
    timeout = _orch.decision_timeout_s(pentest)
    if timeout <= 0:
        out.append(_check("orchestrator.timeout_zero", "warn", "orchestrator", "No decision timeout",
                          "orchestrator_decision_timeout_s is 0 — a spawn proposal the orchestrator never decides "
                          "waits forever, so the engagement can stall silently if the orchestrator is busy or "
                          "absent. Set a timeout (e.g. 180s) unless you will watch every proposal.",
                          field="orchestrator_decision_timeout_s"))
    if not pentest.get("orchestrator_token_budget"):
        out.append(_check("orchestrator.no_budget", "info", "orchestrator", "No orchestrator token budget",
                          "orchestrator_token_budget is unset — the orchestrator's coordination tokens are not "
                          "capped separately. Set one so coordination can't starve the workers' budget.",
                          field="orchestrator_token_budget"))
    return out


# ==================================================================================================
# ISOLATION
# ==================================================================================================
def check_isolation(pentest: dict, *, docker_available: Callable[[], bool] | None = None,
                    isolation: Callable[[], dict] | None = None) -> list[dict]:
    from . import autonomy as _au
    from . import sandbox as _sandbox
    out: list[dict] = []
    docker_available = docker_available or _sandbox.available
    sandbox_on = (pentest.get("sandbox") or "off") == "docker"
    if pentest.get("sandbox_full_control") and not sandbox_on:
        out.append(_check("isolation.full_control_no_docker", "info", "isolation", "Full control has no effect",
                          "sandbox_full_control only applies to the Docker sandbox; with sandbox=off agents run on "
                          "the host as your user and every approval gate applies.", field="sandbox_full_control"))
    if sandbox_on:
        docker_ok = docker_available()
        if not docker_ok:
            out.append(_check("isolation.docker_unavailable", "error", "isolation", "Docker not available",
                              "sandbox=docker, but Docker is not reachable (CLI missing or daemon down) — "
                              "sandboxed commands would be refused (fail closed). Start Docker, or turn the "
                              "sandbox off.", field="sandbox", fix=_fix("Turn the sandbox off", {"sandbox": "off"})))
        if pentest.get("sandbox_full_control"):
            if (pentest.get("sandbox_network") or "bridge") == "host":
                out.append(_check("isolation.full_control_host_network", "error", "isolation",
                                  "Full control cannot use the host network",
                                  "sandbox_full_control runs agents as root in the container; sharing the host's "
                                  "network namespace would expose every host-local service to them, so the "
                                  "container is refused. Use the bridge network.", field="sandbox_network",
                                  fix=_fix("Use the bridge network", {"sandbox_network": "bridge"})))
            iso = (isolation or _sandbox.isolation_info)() if docker_ok else {}
            lvl = str(iso.get("full_control_level") or iso.get("level") or "unknown")
            if lvl == "standard":
                out.append(_check("isolation.full_control_standard", "warn", "isolation",
                                  "Full control on a standard Docker engine", _sandbox.FULL_CONTROL_STANDARD_WARNING,
                                  field="sandbox_full_control"))
            elif lvl in ("gvisor", "rootless", "userns"):
                out.append(_check("isolation.full_control_level", "info", "isolation",
                                  f"Full control isolation: {_sandbox.ISOLATION_LABELS.get(lvl, lvl)}",
                                  "Agents run as root inside the container"
                                  + (" under gVisor (runtime runsc): their syscalls never reach the host kernel."
                                     if lvl == "gvisor" else
                                     "; container root maps to an unprivileged user on the host."),
                                  field="sandbox_full_control"))
        if not pentest.get("sandbox_strict"):
            # Native-runtime workers may fall back to the host when not containerizable.
            if any(rt in ("claude", "copilot", "codex", "cursor") for rt in _roster_runtimes(pentest)):
                out.append(_check("isolation.host_fallback", "warn", "isolation",
                                  "Workers may run on the host", "The sandbox is on but sandbox_strict is off, so "
                                  "a native-runtime worker that cannot be containerized would run on the HOST "
                                  "instead. Set sandbox_strict to refuse that.", field="sandbox_strict",
                                  fix=_fix("Require strict sandboxing", {"sandbox_strict": True})))
    else:
        if _au.level(pentest) == "autonomous" and pentest.get("auto_approve_risky"):
            out.append(_check("isolation.no_sandbox_risky", "warn", "isolation",
                              "Autonomous + risky with no sandbox", "An autonomous run with auto_approve_risky "
                              "runs commands on the host with no isolation. Consider sandbox=docker.",
                              field="sandbox"))
    return out


# ==================================================================================================
# TARGET LIFECYCLE
# ==================================================================================================
# A start command that runs the target in a container / VM rather than directly as the operator's user.
_CONTAINERIZED_START = re.compile(
    r"(?:^|[\s;&|(/\\])(?:docker|podman|nerdctl)(?:\.exe)?\s+(?:container\s+)?(?:run|start|compose\b)|"
    r"(?:^|[\s;&|(/\\])docker-compose(?:\.exe)?\s|(?:^|[\s;&|(/\\])(?:kubectl|vagrant|lxc|incus)\s|"
    r"\bmake\s+sample-target\b|\bsample-target/container\.sh\b", re.I)


def looks_containerized(start_cmd: str | None) -> bool:
    """Does a managed-target start command run the target in a container/VM (docker/podman run, compose,
    kubectl, vagrant, the bundled `make sample-target`) rather than as the operator's own process?"""
    return bool(_CONTAINERIZED_START.search(str(start_cmd or "")))


def check_target_lifecycle(pentest: dict) -> list[dict]:
    import os
    out: list[dict] = []
    start = (pentest.get("target_start_cmd") or "").strip()
    if not start:
        return out
    health_url = (pentest.get("target_health_url") or "").strip()
    health_tcp = (pentest.get("target_health_tcp") or "").strip()
    if not looks_containerized(start):
        out.append(_check("target.runs_on_host", "warn", "target-lifecycle", "Managed target runs on your machine",
                          "The managed target is started on the HOST as the operator's user (the Docker sandbox "
                          "contains the agents, not the target). If it has a remote-code-execution class "
                          "vulnerability, exploiting it gives the agents a shell with your rights (files, "
                          "credentials, and root-equivalent access when you are in the docker or sudo group). "
                          "Run such targets in a container instead (unprivileged user, --cap-drop ALL, "
                          "--security-opt no-new-privileges, --read-only, no host mounts, port on 127.0.0.1 "
                          "only) — e.g. `make sample-target` for the bundled demo app.",
                          field="target_start_cmd"))
    if not health_url and not health_tcp:
        out.append(_check("target.no_health_check", "warn", "target-lifecycle", "No health check",
                          "A target start command is set but there is no health check (URL or host:port), so the "
                          "platform can't tell when the target is actually ready. Add target_health_url or "
                          "target_health_tcp.", field="target_health_url"))
    target_cwd = (pentest.get("target_cwd") or pentest.get("working_dir") or "").strip()
    if target_cwd and not os.path.isdir(target_cwd):
        out.append(_check("target.cwd_missing", "warn", "target-lifecycle", "Target dir missing",
                          f"The target start command's directory {target_cwd!r} is not a directory.",
                          field="target_cwd"))
    # health URL host not among targets / scope.
    if health_url:
        from . import scope as _scope
        ep = _scope.endpoint_from_url(health_url) if "://" in health_url else _scope.parse_endpoint(health_url)
        if ep is not None:
            sc = _scope.parse_scope(pentest.get("target_address"), pentest.get("scope"))
            targets = _targets(pentest)
            from . import finding_gate
            target_hosts = {h for t in targets for h in finding_gate.target_hosts(t)}
            if not _scope._is_loopback(ep.host) and ep.host not in target_hosts and (
                    not sc.is_defined or not sc.matches(ep.host)):
                out.append(_check("target.health_host_unknown", "warn", "target-lifecycle",
                                  "Health host not a target", f"The health URL host ({ep.host}) is neither a "
                                  "listed target nor in scope — check it points at the target you are testing.",
                                  field="target_health_url"))
    return out


# ==================================================================================================
# ACCESS
# ==================================================================================================
# Fields whose change invalidates a recorded authorization confirmation.
AUTH_FIELDS = ("target_address", "targets", "scope", "working_dir")


def auth_snapshot(pentest: dict) -> dict:
    return {k: pentest.get(k) for k in AUTH_FIELDS}


def invalidate_authorization(pentest: dict, before: dict) -> bool:
    """Clear `authorization_confirmed_at` when any authorization-relevant field differs from `before`
    (an `auth_snapshot` taken before the change). The ONE implementation used by every update path."""
    if auth_snapshot(pentest) != before and "authorization_confirmed_at" in pentest:
        pentest.pop("authorization_confirmed_at", None)
        return True
    return False


def authorization_prompt(pentest: dict) -> str:
    targets = _targets(pentest)
    what = []
    if targets:
        what.append("target(s) " + ", ".join(targets))
    if (pentest.get("working_dir") or "").strip():
        what.append("source in " + str(pentest["working_dir"]))
    scope = (pentest.get("scope") or "").strip()
    return ("Confirm you are AUTHORIZED to test: " + ("; ".join(what) or "(nothing configured yet)")
            + ", within this scope: " + (scope[:600] if scope else "(no scope text set)") + ". (yes/no)")


def check_authorization(pentest: dict) -> list[dict]:
    if pentest.get("status") == "draft" or pentest.get("authorization_confirmed_at"):
        return []
    if not (_targets(pentest) or (pentest.get("working_dir") or "").strip()):
        return []
    return [_check("access.authorization_unconfirmed", "info", "access", "Authorization not confirmed",
                   "No operator confirmation of authorization and scope is recorded for this engagement.",
                   field=None)]


def check_access(*, bound_host: str | None = None, auth_enabled: bool | None = None) -> list[dict]:
    from . import auth
    host = bound_host if bound_host is not None else getattr(auth._S, "host", "127.0.0.1")
    enabled = auth_enabled if auth_enabled is not None else auth.enabled()
    if not auth.is_loopback_host(host) and not enabled:
        return [_check("access.bound_beyond_loopback", "warn", "access", "Backend exposed without a token",
                       f"The backend is bound to {host!r} (not loopback) with no auth token set — anyone who can "
                       "reach it controls the engagement. Set SONATA_TOKEN.", field=None)]
    return []


# ==================================================================================================
# PROBE (operator consent) — area "targets"
# ==================================================================================================
async def probe_targets(pentest: dict, *, timeout: float = 5.0, client_factory: Any = None) -> list[dict]:
    """DNS-resolve + ONE request per target, ONLY to in-scope hosts (every probe goes through the scope check).
    Reports reachability / status / redirect-to-out-of-scope and private-vs-public."""
    import asyncio
    import socket
    from . import scope as _scope
    out: list[dict] = []
    sc = _scope.parse_scope(pentest.get("target_address"), pentest.get("scope"))
    for t in _targets(pentest):
        ep = _scope.endpoint_from_url(t) if "://" in t else _scope.parse_endpoint(t)
        if ep is None:
            continue
        # The probe must itself be in scope (never touch anything but the pentest's own targets/scope).
        if sc.is_defined and not sc.evaluate(ep, host_level=True).ok:
            out.append(_check("targets.probe_skipped", "info", "targets", "Probe skipped (out of scope)",
                              f"{t} is not in scope, so it was not probed.", field="targets"))
            continue
        host = ep.host
        # DNS.
        try:
            addrs = await asyncio.get_running_loop().run_in_executor(None, _resolve, host)
        except Exception as exc:  # noqa: BLE001
            out.append(_check("targets.probe_dns", "warn", "targets", "Target does not resolve",
                              f"{host} did not resolve: {type(exc).__name__}.", field="targets"))
            continue
        priv = _is_private_host(host)
        if priv is None and addrs:
            priv = all(_addr_private(a) for a in addrs)
        priv_note = (" It resolves to a private address." if priv else " It resolves to a public address.") \
            if addrs else ""
        reached = await _probe_one(t, ep, timeout, client_factory, sc)
        lvl = "ok" if reached.get("ok") else "warn"
        detail = reached.get("detail", "")
        out.append(_check("targets.probe", lvl, "targets", f"Probe: {host}",
                          (detail + priv_note).strip(), field="targets"))
        if reached.get("redirect_out_of_scope"):
            out.append(_check("targets.probe_redirect_oos", "warn", "targets", "Redirects out of scope",
                              f"{t} redirects to {reached['redirect_out_of_scope']}, which is out of scope.",
                              field="scope"))
    return out


def _resolve(host: str) -> list[str]:
    import socket
    try:
        ipaddress.ip_address(host)
        return [host]
    except ValueError:
        pass
    infos = socket.getaddrinfo(host, None)
    return list(dict.fromkeys(i[4][0] for i in infos))


def _addr_private(a: str) -> bool:
    try:
        ip = ipaddress.ip_address(a)
        return ip.is_private or ip.is_loopback
    except ValueError:
        return False


async def _probe_one(raw: str, ep: Any, timeout: float, client_factory: Any, sc: Any = None) -> dict:
    scheme = (ep.scheme or "").lower()
    is_http = scheme in ("http", "https", "", "ws", "wss")
    if is_http:
        url = raw if "://" in raw else ("http://" + raw)
        try:
            import httpx
            factory = client_factory or (lambda: httpx.AsyncClient(timeout=timeout, follow_redirects=False))
            async with factory() as c:
                r = await c.get(url)
            loc = r.headers.get("location") if 300 <= r.status_code < 400 else None
            oos = None
            if loc:
                from . import scope as _scope
                lep = _scope.endpoint_from_url(loc) if "://" in loc else None
                # Only flag the redirect when its host is actually OUT of the engagement scope.
                if lep is not None and sc is not None and sc.is_defined \
                        and not sc.evaluate(lep, host_level=True).ok:
                    oos = lep.host
            return {"ok": True, "detail": f"HTTP {r.status_code} ({url}).", "redirect_out_of_scope": oos}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "detail": f"unreachable over HTTP: {type(exc).__name__}."}
    # TCP connect.
    import asyncio
    host = ep.host
    port = ep.port or 0
    if not port:
        return {"ok": False, "detail": "no port to TCP-connect to."}
    try:
        fut = asyncio.open_connection(host, port)
        reader, writer = await asyncio.wait_for(fut, timeout=timeout)
        writer.close()
        return {"ok": True, "detail": f"TCP connect to {host}:{port} succeeded."}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "detail": f"TCP connect to {host}:{port} failed: {type(exc).__name__}."}


# ==================================================================================================
# Orchestration: run + summary
# ==================================================================================================
def _sort(checks: list[dict]) -> list[dict]:
    return sorted(checks, key=lambda c: (_LEVEL_RANK.get(c.get("level"), 99), c.get("area") or "",
                                         c.get("id") or ""))


def _static_checks(pentest: dict, *, env: "PreflightEnv | None" = None) -> list[dict]:
    env = env or PreflightEnv.real()
    out: list[dict] = []
    out += check_targets(pentest)
    out += check_scope(pentest)
    out += check_workspace(pentest)
    out += check_pipeline(pentest)
    out += check_runtimes(pentest, which=env.which, login=env.login, providers=env.providers(),
                          known_models=env.known_models)
    out += check_limits(pentest)
    out += check_autonomy(pentest)
    out += check_orchestrator(pentest)
    out += check_isolation(pentest, docker_available=env.docker_available)
    out += check_target_lifecycle(pentest)
    out += check_access()
    out += check_authorization(pentest)
    return out


async def run(pentest: dict, *, probe: bool = False, verify: bool = False,
              env: "PreflightEnv | None" = None) -> list[dict]:
    """Full preflight. STATIC always; ``probe`` contacts each in-scope target once; ``verify`` runs the live
    readiness checks (model round-trips, MCP, bridge, workspace write, target, sandbox)."""
    pentest = pentest or {}
    env = env or PreflightEnv.real()
    checks = _static_checks(pentest, env=env)
    if probe:
        try:
            checks += await probe_targets(pentest)
        except Exception:  # noqa: BLE001
            pass
    if verify:
        try:
            from . import preflight_verify
        except Exception:
            preflight_verify = None  # type: ignore
        if preflight_verify is not None:
            checks += await preflight_verify.verify(pentest, env=env)
    if not any(c for c in checks):
        checks.append(_check("ok.ready", "ok", "pipeline", "No problems found",
                             "Static preflight found no errors, warnings or infos.", field=None))
    return _sort(checks)


def run_static(pentest: dict, *, env: "PreflightEnv | None" = None) -> list[dict]:
    """Synchronous static-only preflight (no probe, no verify) — used inside the launch guards."""
    checks = _static_checks(pentest or {}, env=env)
    if not checks:
        checks.append(_check("ok.ready", "ok", "pipeline", "No problems found",
                             "Static preflight found no errors, warnings or infos.", field=None))
    return _sort(checks)


def summary(checks: list[dict]) -> dict:
    errors = sum(1 for c in checks if c.get("level") == "error")
    warnings = sum(1 for c in checks if c.get("level") == "warn")
    infos = sum(1 for c in checks if c.get("level") == "info")
    out = {"errors": errors, "warnings": warnings, "infos": infos, "ready": errors == 0}
    # Live-verification summary — "verified" is true only when a full verify pass has succeeded within the
    # 10-minute cache window (see preflight_verify.verified_state); otherwise false with verified_at None.
    try:
        from . import preflight_verify
        verified, verified_at = preflight_verify.verified_state(checks)
    except Exception:
        verified, verified_at = False, None
    out["verified"] = verified
    out["verified_at"] = verified_at
    return out


def find_fix(checks: list[dict], check_id: str) -> dict | None:
    for c in checks:
        if c.get("id") == check_id and c.get("fix"):
            return c["fix"]
    return None


# ==================================================================================================
# Environment facts (injected deps) — real by default, fakeable in tests.
# ==================================================================================================
class PreflightEnv:
    """The environment facts the static checks need, bundled so tests can inject fakes (no CLIs, no network)."""

    def __init__(self, *, which: Callable[[str], str | None], login: Callable[[str], str],
                 providers: Callable[[], list[dict]], known_models: Callable[[str], list[str]],
                 docker_available: Callable[[], bool]) -> None:
        self.which = which
        self.login = login
        self._providers = providers
        self.known_models = known_models
        self.docker_available = docker_available

    def providers(self) -> list[dict]:
        return self._providers()

    @classmethod
    def real(cls) -> "PreflightEnv":
        from . import doctor

        def providers() -> list[dict]:
            try:
                from .state import PROVIDERS
                from .orchestration import _OPENAI_KINDS
                return [{"id": p.get("id"), "kind": p.get("kind"), "has_key": bool(p.get("api_key")),
                         "models": p.get("models")}
                        for p in PROVIDERS.values() if p.get("kind") in _OPENAI_KINDS]
            except Exception:
                return []

        def known_models(rt: str) -> list[str]:
            return []  # the model lists are fetched live/cached elsewhere; skip the check offline (lists lag)

        return cls(which=shutil.which, login=doctor.runtime_login, providers=providers,
                   known_models=known_models, docker_available=_docker_available)


def _docker_available() -> bool:
    try:
        from . import sandbox
        return sandbox.available()
    except Exception:
        return False
