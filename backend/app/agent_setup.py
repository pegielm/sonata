"""The guided-SETUP agent's tools — ONE implementation shared by every runtime (own loop, Claude SDK, the
Codex/Cursor bridge, Copilot), exactly like ``agent_http`` / ``agent_target``.

These tools are granted ONLY to the ``setup`` role (see :func:`granted`) and let the agent configure a DRAFT
engagement by talking to the operator: read the draft (`get_setup`), write config (`update_setup`), run the
deterministic + live checks (`run_preflight`), apply a suggested fix (`apply_fix`), test one runtime
(`test_runtime`), confirm authorization (`confirm_authorization`) and finish (`finish_setup`). There is
deliberately NO shell / file-write / web / spawn tool here — configuration only.

Consent gates (`run_preflight(probe=true)`, `confirm_authorization`, `finish_setup`) go through an injected
``ask`` coroutine (the runtime's normal ask_user broker). All side effects publish a ``setup_update`` event so
the UI stays in sync. Every write result ECHOES the resulting seats, and the activation summary is built
SERVER-SIDE from the stored draft, so the agent cannot report a setting it never applied.
"""

from __future__ import annotations

import json
import time
from typing import Any, Awaitable, Callable

_SEAT_EXAMPLE = '{"patch": {"set_seat": {"role": "validator", "runtime": "claude", "model": "haiku"}}}'
_ALL_SEATS_EXAMPLE = '{"patch": {"set_all_seats": {"runtime": "claude", "model": "haiku"}}}'
_ROSTER_EXAMPLE = ('{"patch": {"set_roster": [{"role": "code-analysis", "runtime": "claude", "model": "haiku"}, '
                   '{"role": "reporter", "runtime": "claude"}]}}')

# ---- tool schemas (name -> description / params / required), reused by every adapter ----
TOOLS: dict[str, dict[str, Any]] = {
    "get_setup": {
        "description": "Read the current DRAFT engagement: its config (secrets redacted), the resulting seats "
                       "(role -> runtime/model), the mode's pipeline stages, the available runtimes with their "
                       "model ids, saved presets, MCP servers, the RECOMMENDED LIMITS for this engagement, and "
                       "the latest preflight summary. Call this first and whenever you need the current state.",
        "params": {},
        "required": [],
    },
    "update_setup": {
        "description": "Write configuration to the draft. `patch` is an object; one example per operation:\n"
                       '- fields: {"patch": {"scope": "app.example.com only", "token_budget": 1000000}}\n'
                       f"- one seat (object, or a list of such objects): {_SEAT_EXAMPLE}\n"
                       f"- every seat at once: {_ALL_SEATS_EXAMPLE}\n"
                       f"- the whole roster (`set_roster` or `agents`): {_ROSTER_EXAMPLE}\n"
                       '- a saved preset: {"patch": {"load_preset": "my-preset"}}\n'
                       "A model may be an alias (e.g. \"haiku\") — it is resolved to the runtime's unique "
                       "matching model id, or rejected with the valid ids. Unknown fields and bad enum values "
                       "are rejected. The result echoes the resulting `seats` and the fresh preflight summary: "
                       "that result, not your intention, is what is applied.",
        "params": {
            "patch": {"type": "object", "description": "fields to set and/or set_seat / set_all_seats / "
                                                       "set_roster (agents) / load_preset"},
            "reason": {"type": "string", "description": "one-line explanation of the change"},
        },
        "required": ["patch"],
    },
    "run_preflight": {
        "description": "Run the preflight checks and return the summary + non-ok checks. probe=true contacts "
                       "each in-scope target ONCE (requires operator consent — you will be asked). verify=true "
                       "runs the REAL readiness checks: a model round-trip per seat, MCP servers, the tool "
                       'bridge, workspace write, the managed target, the sandbox. Example: {"verify": true}',
        "params": {
            "probe": {"type": "boolean", "description": "contact each in-scope target once (consent required)"},
            "verify": {"type": "boolean", "description": "run live readiness checks (model/MCP/bridge/target)"},
        },
        "required": [],
    },
    "apply_fix": {
        "description": "Apply one preflight check's suggested fix (by its check id) to the draft and persist. "
                       'Returns the resulting seats + fresh summary. Example: {"check_id": "pipeline.roster_empty"}',
        "params": {"check_id": {"type": "string", "description": "the id of the check whose fix to apply"}},
        "required": ["check_id"],
    },
    "test_runtime": {
        "description": "Try ONE runtime (claude|copilot|codex|cursor|openai) with a real minimal round-trip and "
                       "report whether it is reachable/logged-in, classifying any failure (not-logged-in / "
                       "key-rejected / model-not-found / rate-limited / network / timeout) with the exact fix. "
                       'Example: {"runtime": "claude"}',
        "params": {
            "runtime": {"type": "string", "description": "claude | copilot | codex | cursor | openai"},
            "provider_id": {"type": "string", "description": "for runtime=openai: which connection"},
        },
        "required": ["runtime"],
    },
    "confirm_authorization": {
        "description": "Ask the operator to confirm they are AUTHORIZED to test the configured targets / "
                       "working dir within the configured scope. The tool asks the question itself and records "
                       "the confirmation on the draft; changing targets, scope or working dir afterwards "
                       "clears it. Required before finish_setup. Example: {}",
        "params": {},
        "required": [],
    },
    "finish_setup": {
        "description": "Finish setup. Runs preflight; if there are errors it returns them and does nothing. It "
                       "requires the authorization confirmation (it asks if that is missing), refuses without a "
                       "recent passing live verification unless the operator accepts, then shows the operator "
                       "a summary BUILT FROM THE STORED DRAFT (your `summary` text is only appended as a note) "
                       "and, on yes, ACTIVATES the engagement — launching the first stage when start=true. "
                       'Example: {"summary": "ready to go", "start": true}',
        "params": {
            "summary": {"type": "string", "description": "optional note appended to the server-built summary"},
            "start": {"type": "boolean", "description": "launch the first stage immediately on activation"},
        },
        "required": [],
    },
}

BRIDGE_EXAMPLE = (
    '  get_setup → {"tool":"get_setup","args":{}}\n'
    '  update_setup → {"tool":"update_setup","args":{"patch":{"scope":"example.com"},"reason":"operator named it"}}\n'
    '  run_preflight → {"tool":"run_preflight","args":{"verify":true}}\n'
    '  finish_setup → {"tool":"finish_setup","args":{"summary":"...","start":true}}\n'
)


def granted(role_def: Any) -> bool:
    return getattr(role_def, "key", None) == "setup"


def _as_bool(v: Any) -> bool:
    return v if isinstance(v, bool) else str(v).strip().lower() in ("1", "true", "yes", "on")


def _yes(answer: Any) -> bool:
    return str(answer or "").strip().lower().startswith(("y", "confirm", "ok"))


def seats_of(pentest: dict) -> dict:
    """role -> {runtime, model} as STORED (model null = the runtime's default model)."""
    out: dict = {}
    for a in (pentest.get("agents") or []):
        if isinstance(a, dict) and a.get("role"):
            out[str(a["role"])] = {"runtime": a.get("runtime") or "claude", "model": a.get("model") or None}
    return out


def _summary_block(pentest: dict) -> dict:
    from . import preflight
    checks = preflight.run_static(pentest)
    non_ok = [c for c in checks if c.get("level") != "ok"][:5]
    return {"seats": seats_of(pentest), "summary": preflight.summary(checks), "issues": non_ok}


# ==================================================================================================
# get_setup
# ==================================================================================================
def _redact(pentest: dict) -> dict:
    out = {k: v for k, v in pentest.items() if k not in ("scope_warning",)}
    if out.get("target_env"):
        out["target_env"] = {k: "***" for k in out["target_env"]}
    return out


def _models_for(runtime: str, provider_id: str | None = None) -> list[str]:
    """Known model ids of a runtime (offline: cached/curated lists) — patchable in tests."""
    from . import preflight
    return preflight.known_models(runtime, provider_id)


def _runtimes_summary() -> list[dict]:
    """Runtime keys + known model ids + providers — best-effort and OFFLINE-SAFE (no live CLI calls): the setup
    agent uses this to pick a runtime/model, not to verify it (that's run_preflight/verify)."""
    from .state import PROVIDERS
    out: list[dict] = [{"key": k, "label": lbl, "models": _models_for(k)} for k, lbl in (
        ("claude", "Claude Code"), ("copilot", "Copilot CLI"), ("cursor", "Cursor CLI"), ("codex", "Codex SDK"))]
    for p in PROVIDERS.values():
        from .orchestration import _OPENAI_KINDS
        if p.get("kind") in _OPENAI_KINDS:
            out.append({"key": f"openai:{p['id']}", "label": p.get("name") or p.get("kind"),
                        "runtime": "openai", "provider_id": p["id"], "models": _models_for("openai", p["id"]),
                        "has_key": bool(p.get("api_key"))})
    return out


def suggested_scope(pentest: dict) -> str:
    """A scope PROPOSAL built from the engagement's targets (host:port each, everything else out) — offered when
    targets are set and the scope is still empty; the operator confirms or edits it."""
    from urllib.parse import urlsplit

    from . import finding_gate

    lines = []
    for t in finding_gate.engagement_targets(pentest):
        raw = str(t or "").strip()
        if not raw:
            continue
        u = urlsplit(raw if "://" in raw else "http://" + raw)
        host = u.hostname or ""
        if not host:
            continue
        port = u.port or ({"https": 443, "http": 80}.get(u.scheme))
        lines.append(f"{host}:{port}" if port else host)
    lines = list(dict.fromkeys(lines))
    if not lines:
        return ""
    return ("In scope: " + ", ".join(lines) + ".\nOut of scope: every other host and port, and the internet. "
            "No denial of service.")


async def _get_setup(pentest: dict) -> str:
    from . import mcp as _mcp, preflight
    from .db import db
    mode = (pentest.get("mode") or "pentest").strip().lower()
    presets = [{"name": p.get("name"), "mode": p.get("mode")} for p in db.all("presets")]
    out = {
        "draft": _redact(pentest),
        "status": pentest.get("status", "active"),
        "seats": seats_of(pentest),
        "pipeline": preflight._PIPELINES.get(mode, preflight._PIPELINES["pentest"]),
        "runtimes": _runtimes_summary(),
        "presets": presets,
        "mcp_servers": [{"name": c.get("name"), "id": c.get("id")} for c in _mcp.list_public()],
        "recommended_limits": preflight.recommended_limits(pentest),
        "authorization_confirmed_at": pentest.get("authorization_confirmed_at"),
        "preflight": preflight.summary(preflight.run_static(pentest)),
    }
    if not str(pentest.get("scope") or "").strip():
        sug = suggested_scope(pentest)
        if sug:
            out["suggested_scope"] = sug  # propose it (update_setup scope=...) and confirm with the operator
    return json.dumps(out, indent=1, default=str)


# ==================================================================================================
# update_setup
# ==================================================================================================
def _valid_fields() -> list[str]:
    from .schemas import PentestBody
    return [f for f in PentestBody.model_fields if f != "status"]


def resolve_model(runtime: str, provider_id: str | None, model: Any) -> tuple[str | None, str | None]:
    """(model_id, error). An exact id passes; an ALIAS ("haiku") resolves to the unique known id containing it;
    ambiguous / unknown → an error listing the valid ids. With no known list the value is taken as given."""
    m = str(model or "").strip()
    if not m:
        return None, None
    known = _models_for(runtime, provider_id)
    if not known or m in known:
        return m, None
    hits = [k for k in known if m.lower() in k.lower()]
    if len(hits) == 1:
        return hits[0], None
    if hits:
        return None, (f"model {m!r} is ambiguous for runtime '{runtime}' — it matches {hits}. Use one exact id.")
    return None, f"model {m!r} is not a known model of runtime '{runtime}'. Valid ids: {known}."


def _norm_seat(seat: Any, base: dict | None = None) -> tuple[dict | None, str | None]:
    """A roster seat from agent input (accepts `provider` or `provider_id`), model alias resolved."""
    if not isinstance(seat, dict) or not seat.get("role"):
        return None, f"each seat must be an object with a 'role'. Example: {_SEAT_EXAMPLE}"
    role = str(seat["role"])
    out = dict(base or {"id": role, "name": role, "role": role, "runtime": "claude"})
    if seat.get("runtime"):
        rt = str(seat["runtime"]).strip()
        if rt.startswith("openai:"):
            out["runtime"], out["provider_id"] = "openai", rt.split(":", 1)[1]
        else:
            out["runtime"] = rt
    prov = seat.get("provider_id", seat.get("provider"))
    if prov is not None:
        out["provider_id"] = prov
    for k in ("reasoning_effort", "name", "system_prompt", "mcp_ids"):
        if seat.get(k) is not None:
            out[k] = seat[k]
    if "model" in seat:
        mid, err = resolve_model(out.get("runtime") or "claude", out.get("provider_id"), seat.get("model"))
        if err:
            return None, err
        out["model"] = mid
    return out, None


def _apply_roster_ops(pentest: dict, patch: dict) -> str | None:
    """Mutates pentest['agents'] from agents|set_roster / load_preset / set_seat / set_all_seats (popped from
    `patch`). Returns an error string (with a minimal correct example) or None."""
    from .db import db
    agents = [dict(a) for a in (pentest.get("agents") or []) if isinstance(a, dict)]
    for key in ("set_roster", "agents"):
        if key in patch:
            roster = patch.pop(key)
            if not isinstance(roster, list):
                return f"{key} must be a list of seats. Example: {_ROSTER_EXAMPLE}"
            new: list[dict] = []
            for seat in roster:
                s, err = _norm_seat(seat)
                if err:
                    return err
                new.append(s)
            agents = new
    if "load_preset" in patch:
        name = str(patch.pop("load_preset") or "")
        preset = next((p for p in db.all("presets") if p.get("name") == name), None)
        if preset is None:
            names = ", ".join(p.get("name", "") for p in db.all("presets")) or "(none)"
            return f'no preset named {name!r} (have: {names}). Example: {{"patch": {{"load_preset": "<name>"}}}}'
        agents = [dict(a) for a in (preset.get("agents") or []) if isinstance(a, dict)]
    if "set_seat" in patch:
        seats = patch.pop("set_seat")
        seats = seats if isinstance(seats, list) else [seats]
        for seat in seats:
            role = seat.get("role") if isinstance(seat, dict) else None
            existing = next((a for a in agents if a.get("role") == role), None)
            s, err = _norm_seat(seat, existing)
            if err:
                return err
            if existing is not None:
                agents[agents.index(existing)] = s
            else:
                agents.append(s)
    if "set_all_seats" in patch:
        spec = patch.pop("set_all_seats")
        if not isinstance(spec, dict) or not any(spec.get(k) is not None for k in
                                                 ("runtime", "model", "provider", "provider_id", "reasoning_effort")):
            return ("set_all_seats must be an object with runtime / model / provider / reasoning_effort. "
                    f"Example: {_ALL_SEATS_EXAMPLE}")
        if not agents:
            return ("there are no seats yet — set the roster first (set_roster, load_preset, or "
                    'apply_fix {"check_id": "pipeline.roster_empty"}), then set_all_seats.')
        new = []
        for a in agents:
            s, err = _norm_seat({**spec, "role": a.get("role")}, a)
            if err:
                return err
            new.append(s)
        agents = new
    pentest["agents"] = agents
    return None


_ROSTER_KEYS = ("set_roster", "agents", "set_seat", "set_all_seats", "load_preset")

# Fields that make sonata run a command on THIS host (the managed target). The setup agent reads attacker-
# reachable text (target docs, pasted briefs), so it may only PROPOSE these: the operator sees the exact
# command, working dir and env keys and must answer yes.
TARGET_EXEC_FIELDS = ("target_start_cmd", "target_stop_cmd", "target_cwd", "target_env")
_AUTONOMY_RANK = {None: 0, "supervised": 0, "assisted": 1, "autonomous": 2}


def _weakenings(pentest: dict, patch: dict) -> list[str]:
    """Human-readable list of the safety settings `patch` would WEAKEN (sandbox off / looser, autonomy up,
    auto-approvals on, new allow-listed rule ids, automatic answers on). Tightening changes are not listed."""
    out = []

    def changed(k: str) -> bool:
        return k in patch and patch[k] != pentest.get(k)

    if changed("sandbox") and (pentest.get("sandbox") or "off") != "off" and patch["sandbox"] in (None, "off"):
        out.append(f"sandbox: {pentest.get('sandbox')} -> off")
    if changed("sandbox_network") and patch["sandbox_network"] == "host":
        out.append(f"sandbox_network: {pentest.get('sandbox_network') or 'bridge'} -> host")
    elif (changed("sandbox_network") and pentest.get("sandbox_network") == "none"
          and patch["sandbox_network"] != "none"):
        out.append(f"sandbox_network: none -> {patch['sandbox_network'] or 'bridge'}")
    for k in ("sandbox_strict", "sandbox_readonly_root"):
        if changed(k) and pentest.get(k) and not patch[k]:
            out.append(f"{k}: on -> off")
    # Full control (agents run as ROOT in the container, in-container approvals relaxed) LOWERS safety.
    if changed("sandbox_full_control") and patch["sandbox_full_control"] and not pentest.get("sandbox_full_control"):
        out.append("sandbox_full_control: off -> ON (agents run as root inside the Docker container and may "
                   "install tools; in-container commands are auto-approved)")
    if changed("autonomy") and _AUTONOMY_RANK.get(patch["autonomy"], 2) > _AUTONOMY_RANK.get(pentest.get("autonomy"), 0):
        out.append(f"autonomy: {pentest.get('autonomy') or 'supervised'} -> {patch['autonomy']}")
    for k in ("auto_approve_risky", "auto_approve_out_of_scope", "auto_answer_questions"):
        if changed(k) and patch[k] and not pentest.get(k):
            out.append(f"{k}: off -> ON")
    if "allowed_rule_ids" in patch:
        new = sorted(set(patch.get("allowed_rule_ids") or []) - set(pentest.get("allowed_rule_ids") or []))
        if new:
            out.append("allowed_rule_ids: + " + ", ".join(map(str, new)))
    return out


# Keys `_weakenings` can name (a weakening of any of them needs the operator's yes).
_WEAKENING_KEYS = ("sandbox", "sandbox_network", "sandbox_strict", "sandbox_readonly_root", "sandbox_full_control",
                   "autonomy", "auto_approve_risky", "auto_approve_out_of_scope", "auto_answer_questions",
                   "allowed_rule_ids")


def gated_keys(pentest: dict, patch: dict) -> list[str]:
    """The keys of `patch` that need the operator's consent: managed-target execution fields that change, and every
    field whose change would lower a safety setting (judged one key at a time)."""
    out = [k for k in TARGET_EXEC_FIELDS if k in patch and patch[k] != pentest.get(k)]
    out += [k for k in _WEAKENING_KEYS if k in patch and _weakenings(pentest, {k: patch[k]})]
    return out


def seat_changes(before: list[dict] | None, after: list[dict] | None) -> list[str]:
    """Model / runtime / provider changes to seats that ALREADY existed with that value set (adding the first
    roster, a new seat, or filling a model that was left to the runtime default is not one)."""
    old = {str(a.get("role") or ""): a for a in (before or []) if isinstance(a, dict)}
    out = []
    for a in after or []:
        b = old.get(str(a.get("role") or ""))
        if b is None:
            continue
        for k in ("runtime", "model", "provider_id"):
            # an EXPLICIT earlier choice that changes (filling in a missing model is not a change)
            if (b.get(k) or None) is not None and (a.get(k) or None) != (b.get(k) or None):
                out.append(f"{a.get('role')}.{k}: {b.get(k)} -> {a.get(k) or '(default)'}")
    return out


def target_exec_lines(src: dict) -> list[str]:
    """The managed-target execution settings as shown to the operator (env: KEYS only, never values)."""
    lines = []
    for k in ("target_start_cmd", "target_stop_cmd", "target_cwd"):
        v = str(src.get(k) or "").strip()
        if v:
            lines.append(f"{k}: {v}")
    env = src.get("target_env")
    if isinstance(env, dict) and env:
        lines.append("target_env keys: " + ", ".join(sorted(map(str, env))))
    return lines


async def _consent_for_risky_patch(pentest: dict, patch: dict,
                                   ask: Callable[[str], Awaitable[str]] | None,
                                   seat_lines: list[str] | None = None) -> str | None:
    """None when `patch` needs no consent or the operator said yes; else the refusal text."""
    exec_keys = [k for k in TARGET_EXEC_FIELDS if k in patch and patch[k] != pentest.get(k)]
    weak = _weakenings(pentest, patch)
    seat_lines = list(seat_lines or [])
    if not exec_keys and not weak and not seat_lines:
        return None
    parts = []
    if exec_keys:
        shown = target_exec_lines({k: patch.get(k) for k in exec_keys})
        parts.append("The setup agent wants to set the MANAGED TARGET command that sonata will run on this "
                     "host:\n  " + ("\n  ".join(shown) or "(clear the target command settings)"))
    if weak:
        parts.append(("It also wants" if parts else "The setup agent wants") + " to LOWER these safety settings:\n  "
                     + "\n  ".join(weak))
    if seat_lines:
        parts.append(("It also wants" if parts else "The setup agent wants") + " to CHANGE existing seats:\n  "
                     + "\n  ".join(seat_lines))
    if ask is None or not _yes(await ask("\n".join(parts) + "\nApply exactly this? (yes/no)")):
        what = [x for x in ("the managed-target command" if exec_keys else "",
                            ("lowering " + "; ".join(weak)) if weak else "",
                            ("changing seats (" + "; ".join(seat_lines) + ")") if seat_lines else "") if x]
        return ("ERROR: the operator did not approve " + " and ".join(what)
                + ". Nothing of that was changed. Ask the operator to set these in the UI instead.")
    return None


async def _update_setup(pentest: dict, args: dict, *, session_id: str,
                        publish: Callable[[dict], Awaitable[None]],
                        ask: Callable[[str], Awaitable[str]] | None = None) -> str:
    from . import relocate
    from .db import db
    from .schemas import PentestBody
    raw = args.get("patch")
    if not isinstance(raw, dict) or not raw:
        return ('ERROR: `patch` must be a non-empty object. Example: {"patch": {"scope": "app.example.com"}, '
                '"reason": "operator named it"}')
    patch = dict(raw)
    reason = str(args.get("reason") or "")
    if pentest.get("status", "active") != "draft":
        return "ERROR: update_setup only works on a DRAFT engagement (this one is active)."
    if "status" in patch:
        return "ERROR: 'status' is not settable — use finish_setup to activate the engagement."
    valid = set(_valid_fields())
    unknown = [k for k in patch if k not in valid and k not in _ROSTER_KEYS]
    if unknown:
        return (f"ERROR: unknown field(s) {unknown}. Nothing was changed. Valid fields: "
                f"{', '.join(sorted(valid))}. Roster changes use set_seat / set_all_seats / set_roster "
                f"(or agents) / load_preset, e.g. {_ALL_SEATS_EXAMPLE}")
    had_roster_op = any(k in patch for k in _ROSTER_KEYS)
    before_agents = pentest.get("agents")
    roster_err = _apply_roster_ops(pentest, patch)
    if roster_err:
        pentest["agents"] = before_agents  # nothing is applied on error
        return f"ERROR: {roster_err} Nothing was changed."
    # Validate enums/types by constructing a PentestBody from the merged config (extra keys are ignored).
    merged = {**{k: v for k, v in pentest.items() if k in valid or k == "name"}, **patch}
    try:
        PentestBody(**merged)
    except Exception as exc:  # pydantic ValidationError (+ anything else)
        pentest["agents"] = before_agents
        return f"ERROR: invalid value(s), nothing was changed: {exc}"
    # CONSENT, per field: the gated part (managed-target command, a lowered safety setting, a changed model /
    # runtime of an existing seat — never changed unasked) is asked about ON ITS OWN; the safe part of the same
    # patch is applied either way (a mixed patch used to be refused wholesale).
    gated = gated_keys(pentest, patch)
    seats = seat_changes(before_agents, pentest.get("agents")) if had_roster_op else []
    declined: list[str] = []
    if gated or seats:
        gpatch = {k: patch[k] for k in gated}
        refusal = await _consent_for_risky_patch(pentest, gpatch, ask, seat_lines=seats)
        if refusal:
            declined = gated + ([f"seat changes ({'; '.join(seats)})"] if seats else [])
            for k in gated:
                patch.pop(k, None)
            if seats:
                pentest["agents"] = before_agents
                had_roster_op = False
            if not patch and not had_roster_op:
                return refusal
    auth_before = __import__("app.preflight", fromlist=["x"]).auth_snapshot(pentest)
    relocate.apply_change(pentest, lambda: pentest.update(patch))  # working_dir change → migrate runtime files
    from . import preflight as _pf
    _pf.invalidate_authorization(pentest, auth_before)  # what was confirmed is no longer what is configured
    db.put("pentests", pentest["id"], pentest)
    # Published patch carries top-level fields; a roster change shows as the resulting `agents` list.
    pub_patch = dict(patch)
    if isinstance(pub_patch.get("target_env"), dict):  # values are write-only (main.public_pentest)
        pub_patch["target_env"] = {k: "********" for k in pub_patch["target_env"]}
    if had_roster_op:
        pub_patch["agents"] = pentest.get("agents") or []
    await publish({"kind": "setup_update", "session_id": session_id, "pentest_id": pentest["id"],
                   "patch": pub_patch, "reason": reason})
    out = {"ok": True, "applied": sorted(pub_patch), **_summary_block(pentest)}
    if declined:
        out["not_applied"] = declined
        out["note"] = ("The operator declined the gated part; the rest was applied. Do not retry the declined "
                       "fields — tell the operator they can set them in the UI.")
    return json.dumps(out, indent=1, default=str)


# ==================================================================================================
# run_preflight / apply_fix / test_runtime
# ==================================================================================================
async def _run_preflight(pentest: dict, args: dict, *, ask: Callable[[str], Awaitable[str]]) -> str:
    from . import preflight
    probe = _as_bool(args.get("probe"))
    verify = _as_bool(args.get("verify"))
    if verify and (pentest.get("target_start_cmd") or "").strip():
        # The live verification STARTS the managed target (a host command) when it is not running.
        from . import target_manager as _tm
        try:
            st = await _tm.status(pentest.get("id"), log_lines=0, probe_external=False)
            running = bool(st.get("pid"))
        except Exception:  # noqa: BLE001
            running = False
        if not running:
            q = ("The live verification will START the managed target on this host:\n  "
                 + "\n  ".join(target_exec_lines(pentest)) + "\n(then stop it again). Run it? (yes/no)")
            if not _yes(await ask(q)):
                return json.dumps({"verified": False, "reason": "the operator declined starting the managed "
                                   "target; run run_preflight without verify, or ask the operator to verify "
                                   "from the UI"}, indent=1)
    if probe:
        targets = preflight._targets(pentest)
        q = ("Probe the targets now? This sends ONE request to each: " + ", ".join(targets or ["(none)"]) +
             ". Only in-scope targets are contacted. (yes/no)")
        if not _yes(await ask(q)):
            probe = False
    checks = await preflight.run(pentest, probe=probe, verify=verify)
    non_ok = [c for c in checks if c.get("level") != "ok"]
    return json.dumps({"summary": preflight.summary(checks), "checks": non_ok[:20],
                       "probed": probe, "verified": verify}, indent=1, default=str)


async def _apply_fix(pentest: dict, args: dict, *, session_id: str,
                     publish: Callable[[dict], Awaitable[None]],
                     ask: Callable[[str], Awaitable[str]] | None = None) -> str:
    from . import preflight, relocate
    from .db import db
    if pentest.get("status", "active") != "draft":
        return "ERROR: apply_fix only works on a DRAFT engagement."
    checks = preflight.run_static(pentest)
    fix = preflight.find_fix(checks, str(args.get("check_id") or ""))
    if fix is None:
        have = [c["id"] for c in checks if c.get("fix")]
        return (f"ERROR: no applicable fix for check {args.get('check_id')!r}. Checks with a fix right now: "
                f"{have or '(none)'}. Example: {{\"check_id\": \"{(have or ['pipeline.roster_empty'])[0]}\"}}")
    patch = {k: v for k, v in (fix.get("patch") or {}).items() if k != "status"}
    refusal = await _consent_for_risky_patch(pentest, patch, ask)
    if refusal:
        return refusal
    relocate.apply_change(pentest, lambda: pentest.update(patch))
    db.put("pentests", pentest["id"], pentest)
    await publish({"kind": "setup_update", "session_id": session_id, "pentest_id": pentest["id"],
                   "patch": patch, "reason": f"applied fix: {fix.get('label')}"})
    return json.dumps({"ok": True, "applied": fix.get("label"), **_summary_block(pentest)}, indent=1, default=str)


async def _test_runtime(args: dict) -> str:
    from . import preflight_verify
    runtime = str(args.get("runtime") or "").strip().lower()
    if runtime not in ("claude", "copilot", "codex", "cursor", "openai"):
        return (f"ERROR: unknown runtime {runtime!r} (claude|copilot|codex|cursor|openai). "
                'Example: {"runtime": "claude"}')
    res = await preflight_verify._default_runtime_test(runtime, args.get("provider_id"), None)
    ok = bool(res.get("ok"))
    detail = str(res.get("detail") or "")
    out = {"runtime": runtime, "ok": ok, "detail": detail}
    if not ok:
        cls, fix = preflight_verify.classify_failure(detail, runtime)
        out["classification"] = cls
        out["fix"] = fix
    return json.dumps(out, indent=1, default=str)


# ==================================================================================================
# confirm_authorization / finish_setup — the activation gate (always confirmed by the operator)
# ==================================================================================================
def _authorization_question(pentest: dict) -> str:
    from . import preflight
    return preflight.authorization_prompt(pentest)


async def _confirm_authorization(pentest: dict, *, session_id: str, ask: Callable[[str], Awaitable[str]],
                                 publish: Callable[[dict], Awaitable[None]]) -> bool:
    from .db import db
    if not _yes(await ask(_authorization_question(pentest))):
        return False
    pentest["authorization_confirmed_at"] = time.time()
    db.put("pentests", pentest["id"], pentest)
    await publish({"kind": "setup_update", "session_id": session_id, "pentest_id": pentest["id"],
                   "patch": {"authorization_confirmed_at": pentest["authorization_confirmed_at"]},
                   "reason": "operator confirmed authorization and scope"})
    return True


def build_summary(pentest: dict) -> str:
    """The activation summary, built from the STORED draft (never from the agent's prose)."""
    from . import preflight
    lines = [f"Engagement: {pentest.get('name')} [{pentest.get('mode') or 'pentest'}]"]
    targets = preflight._targets(pentest)
    lines.append("Targets: " + (", ".join(targets) if targets else "(none)"))
    lines.append("Working dir: " + (str(pentest.get("working_dir") or "") or "(none)"))
    scope = (pentest.get("scope") or "").strip()
    lines.append("Scope: " + ((scope[:300] + ("…" if len(scope) > 300 else "")) if scope else "(none)"))
    tlines = target_exec_lines(pentest)
    lines.append("Managed target (runs on this host): " + (" · ".join(tlines) if tlines else "(none)"))
    lines.append(f"Autonomy: {pentest.get('autonomy') or 'supervised'} · sandbox: {pentest.get('sandbox') or 'off'}"
                 + (" · auto-approve risky: ON" if pentest.get("auto_approve_risky") else ""))
    if pentest.get("orchestrator_mode"):
        _ot = pentest.get("orchestrator_decision_timeout_s")
        lines.append("Orchestrator mode: ON · decision timeout "
                     + (f"{_ot:g}s" if isinstance(_ot, (int, float)) and not isinstance(_ot, bool) else "180s")
                     + (f" · token budget {int(pentest['orchestrator_token_budget']):,}"
                        if pentest.get("orchestrator_token_budget") else " · token budget: shared"))
    seats = seats_of(pentest)
    lines.append("Seats: " + ("; ".join(f"{r} → {s['runtime']}/{s['model'] or 'runtime DEFAULT model'}"
                                         for r, s in seats.items()) or "(none)"))

    def _n(v: Any) -> str:
        return f"{int(v):,}" if isinstance(v, (int, float)) and not isinstance(v, bool) else "unlimited"
    lines.append(f"Limits: token_budget {_n(pentest.get('token_budget'))} · per-agent "
                 f"{_n(pentest.get('agent_token_budget'))} · max_agents {pentest.get('max_agents') or 'default'} · "
                 f"time {pentest.get('time_budget_min') or 'unlimited'} min")
    at = pentest.get("authorization_confirmed_at")
    lines.append("Authorization: " + (time.strftime("confirmed %Y-%m-%d %H:%M", time.localtime(at))
                                      if isinstance(at, (int, float)) else "NOT confirmed"))
    s = preflight.summary(preflight.run_static(pentest))
    lines.append(f"Preflight: {s['errors']} error(s), {s['warnings']} warning(s) · live verification: "
                 + ("passed recently" if s.get("verified") else "not verified"))
    return "\n".join(lines)


async def _finish_setup(pentest: dict, args: dict, *, session_id: str,
                        ask: Callable[[str], Awaitable[str]],
                        publish: Callable[[dict], Awaitable[None]]) -> str:
    from . import preflight, preflight_verify
    from .setup_api import activate_core
    start = _as_bool(args.get("start"))
    note = str(args.get("summary") or "").strip()
    checks = preflight.run_static(pentest)
    errors = [c for c in checks if c.get("level") == "error"]
    if errors:
        return json.dumps({"ok": False, "reason": "preflight has errors — resolve them before finishing",
                           "errors": errors}, indent=1, default=str)
    # Authorization + scope must have been confirmed by the operator (asked by the tool itself).
    if not pentest.get("authorization_confirmed_at"):
        if not await _confirm_authorization(pentest, session_id=session_id, ask=ask, publish=publish):
            return json.dumps({"ok": False, "reason": "the operator did not confirm authorization and scope — "
                               "nothing was activated"}, indent=1, default=str)
    # Live-verification freshness gate.
    if not preflight_verify.verified_recently():
        q = ("Live verification has not passed in the last 10 minutes — I recommend run_preflight(verify=true) "
             "first. Activate WITHOUT a fresh verification anyway? (yes/no)")
        if not _yes(await ask(q)):
            return json.dumps({"ok": False, "reason": "operator declined to finish without fresh verification"},
                              indent=1, default=str)
    # Final confirmation — ALWAYS, in every autonomy mode — on a summary built from the stored draft.
    server_summary = build_summary(pentest)
    confirm = ("Ready to activate" + (" and launch the first stage" if start else "") + ":\n" + server_summary
               + (f"\nAgent note: {note[:400]}" if note else "") + "\nConfirm? (yes/no)")
    if not _yes(await ask(confirm)):
        return json.dumps({"ok": False, "reason": "operator did not confirm activation",
                           "summary_shown": server_summary}, indent=1, default=str)
    result = await activate_core(pentest, force=False, launch=start, verify=start, publish=publish)
    return json.dumps({"ok": bool(result.get("ok", True)), "activated": bool(result.get("ok", True)),
                       "summary_shown": server_summary, **result}, indent=1, default=str)


# ==================================================================================================
# The single dispatch entry point (used by every runtime's handler).
# ==================================================================================================
async def run(tool: str, args: dict, *, pentest_id: str | None, session_id: str,
              publish: Callable[[dict], Awaitable[None]],
              ask: Callable[[str], Awaitable[str]]) -> str:
    from .state import PENTESTS
    a = args if isinstance(args, dict) else {}
    if tool == "test_runtime":  # needs no engagement context
        return await _test_runtime(a)
    pentest = PENTESTS.get(pentest_id or "")
    if pentest is None:
        return "ERROR: no draft engagement in context for the setup tools."
    if tool == "get_setup":
        return await _get_setup(pentest)
    if tool == "update_setup":
        return await _update_setup(pentest, a, session_id=session_id, publish=publish, ask=ask)
    if tool == "run_preflight":
        return await _run_preflight(pentest, a, ask=ask)
    if tool == "apply_fix":
        return await _apply_fix(pentest, a, session_id=session_id, publish=publish, ask=ask)
    if tool == "confirm_authorization":
        ok = await _confirm_authorization(pentest, session_id=session_id, ask=ask, publish=publish)
        return json.dumps({"ok": ok, "authorization_confirmed_at": pentest.get("authorization_confirmed_at"),
                           **({} if ok else {"reason": "the operator did not confirm"})}, indent=1, default=str)
    if tool == "finish_setup":
        return await _finish_setup(pentest, a, session_id=session_id, ask=ask, publish=publish)
    return f"ERROR: unknown setup tool {tool!r}."


# ==================================================================================================
# Own-loop (OpenAIAgent) registration helper — mirrors agent_extra.register_openai.
# ==================================================================================================
def register_openai(agent: Any, tools: list, H: dict) -> None:
    """Register the setup tools on the own-loop runtime when the session's role is `setup`."""
    if not granted(agent.role_def):
        return
    from .openai_adapter import _fn
    sid, pid = agent.session_id, agent.pentest_id

    def _mk(name: str):
        async def handler(a: dict) -> str:
            return await run(name, a, pentest_id=pid, session_id=sid, publish=agent.publish,
                             ask=lambda q: _ask_via_broker(agent, q))
        return handler

    for name, spec in TOOLS.items():
        tools.append(_fn(name, spec["description"], spec["params"], spec["required"]))
        H[name] = _mk(name)


async def _ask_via_broker(agent: Any, question: str) -> str:
    """Ask the operator through the standard HITL broker (same path as ask_user), returning the answer text."""
    from .permissions import broker
    request_id, fut = broker.create(agent.session_id)
    await agent.publish({"kind": "ask_user", "session_id": agent.session_id, "request_id": request_id,
                         "question": question})
    await agent.publish({"kind": "status", "session_id": agent.session_id, "state": "waiting_user"})
    decision = await fut
    await agent.publish({"kind": "status", "session_id": agent.session_id, "state": "running"})
    return (decision or {}).get("answer") or ""
