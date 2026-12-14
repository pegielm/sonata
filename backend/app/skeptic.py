"""The optional SKEPTIC stage — routing between vulnerability-researcher → skeptic → validator.

  * `enabled(pentest)`       — is the stage on? (`pentest.skeptic`; unset → OFF now that the validator does a
                               refutation step first; explicit true keeps the separate stage; never in CTF,
                               whose pipeline has no validators).
  * `route(findings)`        — the pure routing decision after the skeptic: refuted → not validated;
                               survives / doubtful / no verdict → a validator (doubtful carries the reason).
  * `spawn_guard(...)`       — the ONE call site in orchestration's spawn callback that makes the routing
                               structural: at most one skeptic per researcher, never a validator for a
                               skeptic-refuted finding, and a doubtful finding's validator gets the reason.

The verdict rules themselves (never refute high/critical, refuted needs a citation) live in finding_gate.
"""

from __future__ import annotations

from . import finding_gate as _fg

ROLE = "skeptic"


def enabled(pentest: dict | None) -> bool:
    p = pentest or {}
    mode = (p.get("mode") or "pentest").strip().lower()
    if mode not in ("pentest", "bugbounty"):
        return False
    v = p.get("skeptic")
    if v is None:
        return False  # default OFF: the validator now runs a refutation step before confirming
    return bool(v)


def route(findings: list[dict]) -> dict:
    """{validate: [ids], skip: [ids], doubtful: {id: reason}} — refuted (by the skeptic) findings are skipped."""
    out: dict = {"validate": [], "skip": [], "doubtful": {}}
    for f in findings or []:
        fid = f.get("id")
        if not fid:
            continue
        v = (f.get("skeptic_verdict") or "").strip().lower()
        if v == _fg.SKEPTIC_REFUTED:
            out["skip"].append(fid)
            continue
        out["validate"].append(fid)
        if v == _fg.SKEPTIC_DOUBTFUL:
            out["doubtful"][fid] = (f.get("skeptic_reason") or "").strip()
    return out


def _referenced_findings(base: str, args: dict) -> list[dict]:
    from .knowledge import knowledge  # lazy: keep this module import-light

    terms = [t for t in str(args.get("refs") or "").split(",") if t.strip()]
    ids = set(knowledge.resolve_refs(base, terms)) if terms else set()
    found = [f for f in knowledge.list_findings(base) if f.get("id") in ids]
    if not found:  # no usable refs — fall back to finding ids named in the context
        ctx = str(args.get("context") or "")
        found = [f for f in knowledge.list_findings(base) if f.get("id") and f["id"] in ctx]
    return found


def spawn_guard(base: str, role: str, args: dict, spawn_counts: dict) -> dict:
    """{} to proceed unchanged, {"args": new_args} to proceed with an amended assignment, or {"error": msg}."""
    if role == ROLE:
        if spawn_counts.get(ROLE, 0) >= 1:
            return {"error": "You already handed your batch to a skeptic — ONE skeptic per batch. STOP, do not retry."}
        spawn_counts[ROLE] = spawn_counts.get(ROLE, 0) + 1
        return {}
    if role != "validator" or not base:
        return {}
    try:
        fs = _referenced_findings(base, args)
    except Exception:  # noqa: BLE001 — routing is best-effort; never block a spawn on a store hiccup
        return {}
    r = route(fs)
    if fs and not r["validate"]:
        titles = ", ".join(f"'{f.get('title')}'" for f in fs)
        return {"error": (f"{titles} was REFUTED by the skeptic (see its skeptic_reason / skeptic_citation) — it "
                          "is not sent to a validator. Do not retry; move to the next finding.")}
    if r["doubtful"]:
        notes = "\n".join(f"SKEPTIC NOTE (doubtful) on {fid}: {why or '(no reason given)'}"
                          for fid, why in r["doubtful"].items())
        return {"args": {**args, "context": (str(args.get("context") or "").rstrip() + "\n\n" + notes).strip()}}
    return {}
