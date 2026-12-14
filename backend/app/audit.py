"""Mechanical contradiction audit over a pentest's knowledge store — the batch counterpart to
`finding_gate`.

The gate is a WRITE-TIME check at one choke point: it stops an agent claiming `validated` without
captured evidence. It cannot see (a) rows that pre-date it, (b) rows a human hand-edited on disk,
(c) relationships BETWEEN rows — duplicates, orphans, never-triaged leads, silent coverage gaps.

Those are typical reporter failure modes: a summary that says "unvalidated: 2" while three findings are
still `open` (a pair de-duplicated *in prose*, invisible to tooling), or test-plan items flagged as
"assigned but silent" from intuition rather than from data. This module turns both into a check the orchestrator (or the operator) can run and *verify* instead of trusting a
narrative.

Deliberately read-only and dependency-free: it writes nothing, it only reports. `worst_level` lets a
caller decide policy (e.g. exit non-zero on any ERROR).
"""

from __future__ import annotations

import re
from pathlib import Path

from . import fingerprint as _fp
from .knowledge import knowledge

ERROR = "error"
WARN = "warn"
INFO = "info"
_ORDER = {INFO: 0, WARN: 1, ERROR: 2}

# Words too generic to signal that two finding titles describe the same bug.
_STOP = {
    "the", "a", "an", "is", "are", "in", "on", "of", "to", "and", "or", "not", "no", "any", "all",
    "via", "by", "for", "with", "from", "only", "does", "do", "can", "be", "it", "its", "that",
    "this", "when", "if", "endpoint", "endpoints", "api", "issue", "bug", "vulnerability",
}


def _tokens(text: str) -> set[str]:
    return {w for w in re.findall(r"[a-z0-9]+", (text or "").lower()) if w not in _STOP and len(w) > 2}


def _file_of(location: str) -> str:
    """The file part of a `path/to/file.py:120-140` location, so two findings on the same file at
    slightly different line ranges still compare equal."""
    loc = (location or "").strip()
    loc = re.split(r"[,;(]", loc)[0].strip()      # keep the first cited location only
    return re.sub(r":[0-9].*$", "", loc).strip().replace("\\", "/").lower()


def _poc_exists(base: str, poc: str) -> bool:
    """Does a finding's `poc_path` (workspace-relative, usually outputs/validation/x.py) exist on disk?"""
    poc = (poc or "").strip()
    if not poc:
        return False
    rel = poc[len("outputs/"):] if poc.startswith("outputs/") else poc
    try:
        return (Path(base) / rel).exists() or (Path(base).parent / poc).exists()  # base = <workspace>/outputs
    except OSError:
        return False


# Codes `integrity` shares with the older `audit` checks (audit keeps its own wording for these).
_INTEGRITY_OVERLAP = {"validated-without-proof", "poc-file-missing"}


def integrity(base: str, findings: list[dict] | None = None) -> list[dict]:
    """Per-finding INTEGRITY rows — the store checked against the disk and against itself. Same row shape
    as `audit`: {level, code, item, detail}. Codes:
      validated-without-proof        ERROR  validated, no evidence_id AND no PoC file on disk
      poc-file-missing               ERROR  poc_path set but the file is not there
      duplicate-of-missing           ERROR  duplicate_of points at an id that does not exist
      needs-info-without-reason      WARN   needs-info with no needs_info_reason
      duplicate-fingerprint-unlinked WARN   two findings share a fingerprint but neither links the other
    Read-only. Findings that pre-date the new fields are fingerprinted on the fly."""
    if findings is None:
        try:
            findings = knowledge.list_findings(base)
        except Exception:
            return [{"level": ERROR, "code": "unreadable-store", "item": base,
                     "detail": "could not read the findings directory"}]
    out: list[dict] = []
    ids = {f.get("id") for f in findings if f.get("id")}
    by_fp: dict[str, list[dict]] = {}

    for f in findings:
        fid = f.get("id") or "(unknown)"
        status = (f.get("status") or "open").strip().lower()
        ev = (f.get("evidence_id") or "").strip()
        poc = (f.get("poc_path") or "").strip()
        dup = (f.get("duplicate_of") or "").strip()
        poc_ok = _poc_exists(base, poc)

        prov = (f.get("provenance") or "").strip().lower()
        if status == "validated" and prov == "source":  # WHITE-BOX: backed by a source citation, not a PoC
            if not (f.get("citation") or "").strip():
                out.append({"level": WARN, "code": "source-validated-without-citation", "item": fid,
                            "detail": "status=validated, provenance=source but no citation — a source-backed "
                                      "validation must cite the exploitable code (file:line)."})
        elif status == "validated" and not ev and not poc_ok:
            out.append({"level": ERROR, "code": "validated-without-proof", "item": fid,
                        "detail": "status=validated but there is no evidence_id and no PoC file on disk — "
                                  "nothing backs the claim."})
        if poc and not poc_ok:
            out.append({"level": ERROR, "code": "poc-file-missing", "item": fid,
                        "detail": f"poc_path '{poc}' does not exist on disk."})
        if dup and dup not in ids:
            out.append({"level": ERROR, "code": "duplicate-of-missing", "item": fid,
                        "detail": f"duplicate_of '{dup}' does not match any finding id."})
        if status == "needs-info" and not (f.get("needs_info_reason") or "").strip():
            out.append({"level": WARN, "code": "needs-info-without-reason", "item": fid,
                        "detail": "needs-info with no needs_info_reason — say what blocked the proof "
                                  "(needs-setup / not-in-env / not-accessible / blocked-source / "
                                  "inconclusive / out-of-scope / other)."})
        fp = _fp.fingerprint_of(f)
        if fp:
            by_fp.setdefault(fp, []).append(f)

    def _root(f: dict) -> str:
        return (f.get("duplicate_of") or "").strip() or (f.get("id") or "")

    for fp, group in by_fp.items():
        for i, a in enumerate(group):
            for b in group[i + 1:]:
                if _root(a) == _root(b):
                    continue  # linked: one points at the other, or both at the same original
                out.append({"level": WARN, "code": "duplicate-fingerprint-unlinked",
                            "item": f"{a.get('id')} ~ {b.get('id')}",
                            "detail": f"same fingerprint {fp} (bug class + file + sink) but neither is "
                                      "marked duplicate_of the other."})

    out.sort(key=lambda r: -_ORDER[r["level"]])
    return out


def audit(base: str) -> list[dict]:
    """Every contradiction the store can prove about itself. Each item:
    {level, code, item, detail}."""
    out: list[dict] = []
    try:
        findings = knowledge.list_findings(base)
    except Exception:
        return [{"level": ERROR, "code": "unreadable-store", "item": base,
                 "detail": "could not read the findings directory"}]

    evidence_ids: set[str] = set()
    try:
        for section in ("validation",):
            for p in (Path(base) / section).rglob("*.md"):
                evidence_ids.add(p.stem)
        for p in (Path(base) / "evidence").glob("ev-*.json"):  # http_request evidence records (agent_http)
            evidence_ids.add(p.stem)
    except Exception:
        pass

    referenced: set[str] = set()

    for f in findings:
        fid = f.get("id") or "(unknown)"
        status = (f.get("status") or "open").strip().lower()
        ev = (f.get("evidence_id") or "").strip()
        poc = (f.get("poc_path") or "").strip()
        prov = (f.get("provenance") or "").strip()
        if ev:
            referenced.add(ev)
        # retest re-runs (agent_verdicts) cite their own evidence — count it as referenced, not orphaned.
        for h in (f.get("retest_history") if isinstance(f.get("retest_history"), list) else []):
            if isinstance(h, dict) and (h.get("evidence_id") or "").strip():
                referenced.add(str(h["evidence_id"]).strip())

        # 1. PoC-or-GTFO as an assertion — the check the predecessor's --check made famous.
        # A WHITE-BOX source-backed validation (provenance=source) is cited code, not a runtime PoC, so it
        # legitimately has no evidence_id — surface it as a review item, not a hard integrity error.
        if status == "validated" and prov == "source":
            out.append({"level": WARN, "code": "validated-by-source", "item": fid,
                        "detail": "validated by SOURCE ANALYSIS (cited code, no runtime PoC) — confirm "
                                  "against the live target where feasible."})
        elif status == "validated" and not ev:
            out.append({"level": ERROR, "code": "validated-without-evidence", "item": fid,
                        "detail": "status=validated but no evidence_id — the provenance gate would "
                                  "have downgraded this; it was likely hand-edited or pre-dates the gate."})
        if status == "validated" and prov == "unconfirmed":
            out.append({"level": WARN, "code": "validated-unconfirmed-provenance", "item": fid,
                        "detail": "validated, but its evidence never referenced the live target — "
                                  "confirm it wasn't a local-mock-only proof."})
        # 2. Dangling pointers: a PoC/evidence that isn't actually there.
        if poc:
            if not _poc_exists(base, poc):
                out.append({"level": ERROR, "code": "poc-file-missing", "item": fid,
                            "detail": f"poc_path '{poc}' does not exist on disk."})
        if ev and ev not in evidence_ids:
            out.append({"level": ERROR, "code": "evidence-row-missing", "item": fid,
                        "detail": f"evidence_id '{ev}' has no matching row under validation/."})
        # 3. Never triaged. `open` is the researcher's initial state — a finding that ends the
        #    engagement still `open` was never proved, disproved, or parked, and the reporter has to
        #    guess what it meant.
        if status == "open":
            out.append({"level": WARN, "code": "never-triaged", "item": fid,
                        "detail": "still status=open at audit time — no validator ever resolved it to "
                                  "validated / refuted / needs-info."})

    # 4. Duplicates — sonata has no ALIAS/MERGED pointer state, so a re-filed bug silently inflates
    #    the count (or gets de-duplicated in prose, which no tool can see).
    for i, a in enumerate(findings):
        for b in findings[i + 1:]:
            ta, tb = _tokens(a.get("title", "")), _tokens(b.get("title", ""))
            if not ta or not tb:
                continue
            overlap = len(ta & tb) / min(len(ta), len(tb))
            same_file = bool(_file_of(a.get("location", ""))) and \
                _file_of(a.get("location", "")) == _file_of(b.get("location", ""))
            if overlap >= 0.6 or (same_file and overlap >= 0.4):
                out.append({"level": WARN, "code": "possible-duplicate",
                            "item": f"{a.get('id')} ~ {b.get('id')}",
                            "detail": f"{int(overlap * 100)}% title overlap"
                                      + (" and the same source file" if same_file else "")
                                      + " — if it's the same bug mark one an alias of the other, "
                                        "don't leave both standing."})

    # 5. Orphan proof: evidence captured but wired to no finding (work that silently didn't count).
    for e in sorted(evidence_ids - referenced):
        if e.startswith("evidence-"):
            out.append({"level": INFO, "code": "orphan-evidence", "item": e,
                        "detail": "evidence row is not referenced by any finding's evidence_id."})

    # 6. Coverage: a planned attack surface that produced no finding AND no cleared-note is the
    #    "assigned but silent" gap a reporter could otherwise only flag by intuition.
    try:
        plans = [d for d in knowledge.list_data(base) if (d.get("kind") or "") == "test_plan"]
    except Exception:
        plans = []
    if plans and findings:
        blob = " ".join((f.get("title", "") + " " + f.get("location", "") + " " +
                         (f.get("detail") or "")[:400]).lower() for f in findings)
        for p in plans:
            key = _tokens(p.get("title", ""))
            if key and not (key & _tokens(blob)):
                out.append({"level": WARN, "code": "surface-silent", "item": p.get("id"),
                            "detail": "test plan has no finding that references its subject — either "
                                      "genuinely clean (record a cleared-note) or never actually tested."})

    # 7. Integrity rows audit does not already produce under its own codes (dangling duplicate_of,
    #    unreasoned needs-info, unlinked fingerprint twins).
    out.extend(r for r in integrity(base, findings) if r["code"] not in _INTEGRITY_OVERLAP)

    out.sort(key=lambda r: -_ORDER[r["level"]])
    return out


def worst_level(rows: list[dict]) -> str | None:
    """The most severe level present, or None for a clean audit."""
    return max((r["level"] for r in rows), key=lambda lv: _ORDER[lv], default=None)


def format_report(rows: list[dict]) -> str:
    if not rows:
        return "audit: clean — no contradictions found."
    icon = {ERROR: "✗", WARN: "!", INFO: "·"}
    lines = [f"{icon[r['level']]} [{r['code']}] {r['item']}\n    {r['detail']}" for r in rows]
    counts = {lv: sum(1 for r in rows if r["level"] == lv) for lv in (ERROR, WARN, INFO)}
    lines.append(f"\n{counts[ERROR]} error(s), {counts[WARN]} warning(s), {counts[INFO]} note(s).")
    return "\n".join(lines)
