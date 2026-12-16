"""Report / finding export — pure functions over (pentest dict, findings, report rows, transcript events).

Nothing here touches the disk, the app state or the network: `export_api.py` gathers the inputs and calls
in. Formats:

  * **SARIF 2.1.0** (`to_sarif`)   — one run, a rule per distinct CWE, one result per finding.
  * **JSON** (`to_json`)           — the stable `sonata.export/v1` document (schema documented on `to_json`).
  * **CSV** (`to_csv`)             — one row per finding, RFC 4180, fixed columns, formula-injection safe.
  * **Markdown** (`to_markdown`)   — a complete standalone report.
  * **HTML** (`to_html`)           — the same report as ONE self-contained print-ready file (inline CSS,
                                     no scripts, no external requests). "PDF" = print this from a browser.
  * **Timeline** (`build_timeline` / `timeline_to_markdown`) — the run's chronology from the transcript.

SECURITY: findings hold attacker-controlled strings (page titles, response bodies, payloads). The HTML
export therefore never emits target content unescaped: there is no markdown dependency in the backend, so
`md_to_html` is a small renderer for the subset agents actually write, built so that every piece of input
passes through `html.escape` exactly once and the ONLY markup that can appear is the fixed set of tags this
module writes itself. Raw HTML in markdown is shown as text; links are limited to http/https/mailto.
"""

from __future__ import annotations

import csv
import html
import io
import json
import math
import re
from datetime import datetime, timezone
from importlib import metadata
from typing import Any
from urllib.parse import quote

TOOL_NAME = "sonata"
TOOL_URI = "https://github.com/pegielm/sonata"
EXPORT_SCHEMA = "sonata.export/v1"
TIMELINE_SCHEMA = "sonata.timeline/v1"

SEVERITIES = ("critical", "high", "medium", "low", "info")
_SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}
STATUSES = ("open", "validated", "refuted", "needs-info")
STATUS_LABEL = {"open": "Open (not validated)", "validated": "Validated", "refuted": "Refuted",
                "needs-info": "Needs info"}
NEEDS_INFO_LABEL = {
    "needs-setup": "Needs setup",
    "not-in-env": "Not in environment",
    "not-accessible": "Not accessible",
    "blocked-source": "Blocked by missing source",
    "inconclusive": "Inconclusive",
    "out-of-scope": "Out of scope",
    "other": "Other",
}

# format → (file extension, Content-Type)
FORMATS: dict[str, tuple[str, str]] = {
    "sarif": ("sarif", "application/sarif+json"),
    "json": ("json", "application/json"),
    "csv": ("csv", "text/csv; charset=utf-8"),
    "markdown": ("md", "text/markdown; charset=utf-8"),
    "html": ("html", "text/html; charset=utf-8"),
}
TIMELINE_FORMATS: dict[str, tuple[str, str]] = {
    "markdown": ("md", "text/markdown; charset=utf-8"),
    "json": ("json", "application/json"),
}


def tool_version() -> str:
    try:
        return metadata.version(TOOL_NAME)
    except Exception:
        return "0.0.0"


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def slugify(s: str, cap: int = 60) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", (s or "").lower()).strip("-")
    return s[:cap].rstrip("-") or "pentest"


def filename(pentest: dict, ext: str, *, suffix: str = "", date: str | None = None) -> str:
    """`<slug>[-suffix]-<YYYY-MM-DD>.<ext>` — ASCII only, so it is safe in a Content-Disposition header."""
    date = date or datetime.now(timezone.utc).strftime("%Y-%m-%d")
    stem = slugify(str(pentest.get("name") or pentest.get("id") or "pentest"))
    return f"{stem}{'-' + suffix if suffix else ''}-{date}.{ext}"


# ---- normalisation + filtering -------------------------------------------------------------------


def _s(v: object) -> str:
    return "" if v is None else str(v).strip()


def severity_of(f: dict) -> str:
    s = _s(f.get("severity")).lower()
    return s if s in _SEV_RANK else "info"


def status_of(f: dict) -> str:
    s = _s(f.get("status")).lower().replace("_", "-").replace(" ", "-")
    return s or "open"


def is_validated(f: dict) -> bool:
    return status_of(f) == "validated"


def sort_findings(findings: list[dict]) -> list[dict]:
    """Severity order (critical first), then title — deterministic."""
    return sorted(findings, key=lambda f: (_SEV_RANK[severity_of(f)], _s(f.get("title")).lower(), _s(f.get("id"))))


def parse_statuses(raw: str | None) -> set[str] | None:
    """`validated,open` → {'validated','open'}; blank → None (no filter). `needs_info` is accepted."""
    if not raw or not raw.strip():
        return None
    out = {p.strip().lower().replace("_", "-").replace(" ", "-") for p in raw.split(",") if p.strip()}
    return out or None


def filter_findings(findings: list[dict], *, statuses: set[str] | None = None,
                    min_severity: str | None = None, include_unvalidated: bool = True) -> list[dict]:
    """Apply the export filters; the result is in severity order. Raises ValueError on a bad severity."""
    floor = None
    if min_severity:
        key = min_severity.strip().lower()
        if key not in _SEV_RANK:
            raise ValueError(f"unknown min_severity '{min_severity}'")
        floor = _SEV_RANK[key]
    out = []
    for f in findings:
        if statuses is not None and status_of(f) not in statuses:
            continue
        if floor is not None and _SEV_RANK[severity_of(f)] > floor:
            continue
        if not include_unvalidated and not is_validated(f):
            continue
        out.append(f)
    return sort_findings(out)


def counts(findings: list[dict]) -> dict:
    by_sev = {s: 0 for s in SEVERITIES}
    by_status: dict[str, int] = {s: 0 for s in STATUSES}
    for f in findings:
        by_sev[severity_of(f)] += 1
        st = status_of(f)
        by_status[st] = by_status.get(st, 0) + 1
    return {"total": len(findings), "validated": by_status.get("validated", 0),
            "by_severity": by_sev, "by_status": by_status}


# ---- CWE / CVSS ----------------------------------------------------------------------------------

_CWE_RE = re.compile(r"(?i)\bCWE[-_ :]?\s*(\d{1,5})\b")
_CWE_NAMES = {
    20: "Improper Input Validation", 22: "Path Traversal", 77: "Command Injection",
    78: "OS Command Injection", 79: "Cross-site Scripting", 89: "SQL Injection", 94: "Code Injection",
    119: "Improper Restriction of Operations within the Bounds of a Memory Buffer",
    120: "Classic Buffer Overflow", 125: "Out-of-bounds Read", 190: "Integer Overflow or Wraparound",
    200: "Exposure of Sensitive Information", 269: "Improper Privilege Management",
    276: "Incorrect Default Permissions", 284: "Improper Access Control", 285: "Improper Authorization",
    287: "Improper Authentication", 295: "Improper Certificate Validation",
    306: "Missing Authentication for Critical Function", 312: "Cleartext Storage of Sensitive Information",
    319: "Cleartext Transmission of Sensitive Information", 327: "Use of a Broken or Risky Cryptographic Algorithm",
    330: "Use of Insufficiently Random Values", 352: "Cross-Site Request Forgery",
    362: "Race Condition", 400: "Uncontrolled Resource Consumption", 416: "Use After Free",
    434: "Unrestricted Upload of File with Dangerous Type", 476: "NULL Pointer Dereference",
    502: "Deserialization of Untrusted Data", 522: "Insufficiently Protected Credentials",
    601: "Open Redirect", 611: "XML External Entity Reference", 639: "Insecure Direct Object Reference",
    732: "Incorrect Permission Assignment for Critical Resource", 787: "Out-of-bounds Write",
    798: "Use of Hard-coded Credentials", 862: "Missing Authorization", 863: "Incorrect Authorization",
    918: "Server-Side Request Forgery", 1321: "Prototype Pollution",
}
UNCLASSIFIED_RULE = "sonata/unclassified"


def cwe_ids(raw: object) -> list[str]:
    """Every CWE named in the field as canonical `CWE-<n>` (order kept, de-duplicated). A bare number
    (`89`) counts; anything else yields []."""
    text = _s(raw)
    nums = _CWE_RE.findall(text)
    if not nums and re.fullmatch(r"\d{1,5}", text):
        nums = [text]
    out: list[str] = []
    for n in nums:
        cid = f"CWE-{int(n)}"
        if cid not in out:
            out.append(cid)
    return out


def cwe_name(cid: str) -> str:
    try:
        return _CWE_NAMES.get(int(cid.split("-", 1)[1]), "")
    except Exception:
        return ""


_CVSS3_VEC = re.compile(r"(?i)CVSS:3\.[01]/([A-Z]{1,2}:[A-Z](?:/[A-Z]{1,3}:[A-Z])*)")
_ANY_VEC = re.compile(r"(?i)CVSS:\d\.\d/[A-Z0-9:/]+")
_SCORE = re.compile(r"(?<![\d.])(10(?:\.0+)?|\d(?:\.\d+)?)(?![\d.])")
_W = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}


def _roundup(x: float) -> float:
    i = round(x * 100000)
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def _cvss3_base(metrics: str) -> float | None:
    try:
        m = dict(part.split(":", 1) for part in metrics.upper().split("/"))
        changed = m["S"] == "C"
        if m["S"] not in ("U", "C"):
            return None
        pr = {"N": 0.85, "L": 0.68 if changed else 0.62, "H": 0.5 if changed else 0.27}[m["PR"]]
        iss = 1 - (1 - _W["C"][m["C"]]) * (1 - _W["I"][m["I"]]) * (1 - _W["A"][m["A"]])
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
        expl = 8.22 * _W["AV"][m["AV"]] * _W["AC"][m["AC"]] * pr * _W["UI"][m["UI"]]
        if impact <= 0:
            return 0.0
        return _roundup(min(1.08 * (impact + expl), 10)) if changed else _roundup(min(impact + expl, 10))
    except Exception:
        return None


def cvss_score(raw: object) -> float | None:
    """The CVSS base score in a free-text field: an explicit number wins (`9.8`, `9.8 (CVSS:3.1/…)`);
    otherwise a v3.x vector is scored. None when nothing parses."""
    text = _s(raw)
    if not text:
        return None
    rest = _ANY_VEC.sub(" ", text)
    for m in _SCORE.finditer(rest):
        try:
            v = float(m.group(1))
        except ValueError:
            continue
        if 0.0 <= v <= 10.0:
            return round(v, 1)
    vec = _CVSS3_VEC.search(text)
    return _cvss3_base(vec.group(1)) if vec else None


# ---- text helpers --------------------------------------------------------------------------------

_FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})\s*([^`]*)$")
_HEADING = re.compile(r"^ {0,3}(#{1,6})[ \t]+(.*?)[ \t]*#*[ \t]*$")


def one_line(s: object, cap: int = 0) -> str:
    out = re.sub(r"\s+", " ", _s(s))
    return out[: cap - 1].rstrip() + "…" if cap and len(out) > cap else out


def first_paragraph(text: object, cap: int = 600) -> str:
    """The first prose paragraph of a markdown body as one plain line (headings / fences skipped)."""
    for block in re.split(r"\n\s*\n", _s(text).replace("\r\n", "\n")):
        lines = [ln for ln in block.strip().split("\n") if ln.strip()]
        if not lines or _FENCE.match(lines[0]):
            continue
        lines = [ln for ln in lines if not _HEADING.match(ln)]
        if lines:
            return one_line(re.sub(r"[*_`]{1,3}", "", " ".join(lines)), cap)
    return ""


def demote_headings(text: str, min_level: int) -> str:
    """Shift markdown headings (outside fenced code) so the shallowest one sits at `min_level` — embedded
    finding prose must not outrank the report's own section headings."""
    lines = text.replace("\r\n", "\n").split("\n")
    fence = None
    levels: list[tuple[int, int]] = []
    for i, ln in enumerate(lines):
        fm = _FENCE.match(ln)
        if fm:
            if fence is None:
                fence = fm.group(1)[0]
            elif fm.group(1)[0] == fence and not fm.group(2).strip():
                fence = None
            continue
        if fence is None:
            hm = _HEADING.match(ln)
            if hm:
                levels.append((i, len(hm.group(1))))
    if not levels:
        return text
    shift = max(0, min_level - min(lv for _, lv in levels))
    if not shift:
        return text
    for i, lv in levels:
        lines[i] = "#" * min(6, lv + shift) + lines[i].lstrip()[lv:]
    return "\n".join(lines)


def executive_summary(reports: list[dict]) -> str:
    """The reporter's executive summary as markdown, or "" when there is none. Looked for, in order: an
    `Executive summary` section inside any report row; a report row TITLED as a summary (whole body)."""
    rows = sorted(reports, key=lambda r: (0 if re.search(r"(?i)exec|summary", _s(r.get("title"))) else 1,
                                          _s(r.get("title")).lower()))
    for r in rows:
        lines = _s(r.get("body")).replace("\r\n", "\n").split("\n")
        fence = None
        start = level = None
        end = len(lines)
        for i, ln in enumerate(lines):
            fm = _FENCE.match(ln)
            if fm:
                fence = fm.group(1)[0] if fence is None else (None if fm.group(1)[0] == fence else fence)
                continue
            if fence is not None:
                continue
            hm = _HEADING.match(ln)
            if not hm:
                continue
            if start is None:
                if re.match(r"(?i)^[\d.\s]*(executive\s+summary|summary)\b", re.sub(r"[*_`]", "", hm.group(2))):
                    start, level = i + 1, len(hm.group(1))
            elif len(hm.group(1)) <= level:
                end = i
                break
        if start is not None:
            text = "\n".join(lines[start:end]).strip()
            if text:
                return text
    for r in rows:
        if re.search(r"(?i)exec|summary", _s(r.get("title"))):
            lines = _s(r.get("body")).replace("\r\n", "\n").split("\n")
            while lines and (not lines[0].strip() or _HEADING.match(lines[0])):
                lines.pop(0)  # drop a leading heading that only repeats the title
            text = "\n".join(lines).strip()
            if text:
                return text
    return ""


# ---- the report model (shared by markdown + html) ------------------------------------------------


def pentest_summary(pentest: dict) -> dict:
    return {
        "id": pentest.get("id"),
        "name": _s(pentest.get("name")) or "Untitled pentest",
        "product": _s(pentest.get("product")),
        "target_type": _s(pentest.get("target_type")),
        "target_address": _s(pentest.get("target_address")),
        "mode": _s(pentest.get("mode")) or "pentest",
        "depth": _s(pentest.get("depth")),
        "scope": _s(pentest.get("scope")),
    }


def _date(v: object) -> str:
    return _s(v)[:10]


_REDACTED = re.compile(r"…\[\d+ chars\]$")


def loot_rows(loot: list[dict] | None) -> list[dict]:
    """Loot for an export: kind / title / where found / works on, and the value ALWAYS redacted (first 4 chars
    + length — never the secret). Free-form `notes` are left out (they can quote the secret)."""
    from . import loot as _loot

    out = []
    m = text_masker(loot)  # a where-found / title that quotes a secret (its own or another row's) is masked too
    for r in loot or []:
        v = _s(r.get("value"))
        own = (lambda t, v=v: t.replace(v, "[value masked]") if len(v) >= 4 and not _REDACTED.search(v) else t)
        out.append({"id": _s(r.get("id")), "kind": _s(r.get("kind")), "title": m(own(_s(r.get("title")))),
                    "where_found": m(own(_s(r.get("where_found")))), "works_on": m(own(_s(r.get("works_on")))),
                    "value": v if _REDACTED.search(v) else _loot.redact(v)})
    return out


# ---- secret hygiene: raw loot values in report text ------------------------------------------------
# Loot kinds whose VALUE is a secret (host-facts are descriptive and stay readable).
_SECRET_KINDS = frozenset({"credential", "secret", "flag"})
_MIN_SECRET_LEN = 6  # shorter values ('admin', 'test') collide with ordinary words; flags/secrets: 4
# Text fields of a finding that reach an export.
_FINDING_TEXT_FIELDS = ("title", "location", "detail", "impact", "reproduction", "mitigation", "sink",
                        "root_cause_key", "threat_actor", "boundary", "next_step", "gate_reason", "skeptic_reason",
                        "retest_notes", "citation")


def _secret_patterns(loot: list[dict] | None, *, kinds: frozenset[str] = _SECRET_KINDS,
                     extra: list[str] | tuple[str, ...] = ()) -> list[tuple[re.Pattern, dict]]:
    """(pattern, loot row) for every maskable RAW loot value (redacted rows are skipped), longest first. ``extra``:
    further secret strings (scope-text credentials, flag markers) masked as ``[secret masked]``."""
    out: list[tuple[str, dict]] = []
    for r in loot or []:
        v = _s(r.get("value")).strip()
        kind = _s(r.get("kind")).lower()
        if not v or _REDACTED.search(v) or kind not in kinds:
            continue
        if len(v) < (4 if kind in ("flag", "secret") else _MIN_SECRET_LEN):
            continue
        out.append((v, r))
    seen = {v for v, _r in out}
    for v in extra or ():
        v = _s(v).strip()
        if len(v) >= 4 and v not in seen and not _REDACTED.search(v):
            seen.add(v)
            out.append((v, {"id": "secret"}))
    pats = []
    for v, r in sorted(out, key=lambda vr: -len(vr[0])):
        lead = r"(?<![A-Za-z0-9])" if v[0].isalnum() else ""
        tail = r"(?![A-Za-z0-9])" if v[-1].isalnum() else ""
        pats.append((re.compile(lead + re.escape(v) + tail), r))
    return pats


def _mask_with(text: str, pats: list[tuple[re.Pattern, dict]]) -> str:
    for rx, r in pats:
        if text and rx.search(text):
            text = rx.sub(f"[loot:{_s(r.get('id')) or 'value'} masked]", text)
    return text


# Credentials an operator wrote into the SCOPE text ("test accounts: alice / Pass-123", "password: x",
# http://user:pw@host). Heuristic on purpose: a false positive only masks a harmless word in an export.
_SCOPE_PAIR = re.compile(r"(?<![\w/.:-])([A-Za-z][\w.@+-]{0,63})\s+/\s+([^\s,;()\[\]]{6,128})")
_SCOPE_KEYWORD = re.compile(r"(?i)\b(?:password|passwd|passphrase|pass|pwd|secret|api[ _-]?key|token)\b\s*(?:is|=|:)?\s*"
                            r"[\"'`]?([^\s\"'`,;()]{4,128})")
_SCOPE_COLON = re.compile(r"(?<![\w/.:@-])([A-Za-z][\w.-]{0,30}):([^\s:/@,;()]{6,128})(?=$|[\s,;)])")
_SCOPE_URLCRED = re.compile(r"[a-z][a-z0-9+.-]*://[^\s:/@]{1,64}:([^\s@/]{4,128})@", re.I)


def scope_secret_values(text: str | None) -> list[str]:
    """Credential-looking values in operator scope / brief text (test-account passwords …)."""
    t = _s(text)
    out: list[str] = []
    for m in _SCOPE_PAIR.finditer(t):
        v = m.group(2).rstrip(".")
        if re.search(r"[A-Za-z]", v) and re.search(r"[\d\W_]", v) and "://" not in v and \
                not re.fullmatch(r"[\d.:-]+", v):
            out.append(v)
    out += [m.group(1).rstrip(".") for m in _SCOPE_KEYWORD.finditer(t)
            if not re.fullmatch(r"(?i)(?:is|not|none|provided|given|required|n/a|for|the|of)", m.group(1))]
    out += [m.group(1) for m in _SCOPE_URLCRED.finditer(t)]
    out += [m.group(2) for m in _SCOPE_COLON.finditer(t)
            if re.search(r"[A-Za-z]", m.group(2)) and re.search(r"\d", m.group(2))
            and m.group(1).lower() not in ("http", "https", "ftp", "ssh", "port", "ports", "scope", "note")]
    return list(dict.fromkeys(v for v in out if len(v) >= 4))


def text_masker(loot: list[dict] | None, *, extra: list[str] | tuple[str, ...] = (),
                kinds: frozenset[str] = _SECRET_KINDS):
    """A ``str -> str`` that masks raw loot values (of ``kinds``) and ``extra`` secrets; identity when none."""
    pats = _secret_patterns(loot, kinds=kinds, extra=extra)
    if not pats:
        return lambda text: text
    return lambda text: _mask_with(text, pats) if isinstance(text, str) else text


def mask_tree(obj: Any, masker) -> Any:
    """A copy of a JSON-like structure with every string passed through ``masker`` (keys included)."""
    if isinstance(obj, str):
        return masker(obj)
    if isinstance(obj, list):
        return [mask_tree(x, masker) for x in obj]
    if isinstance(obj, tuple):
        return tuple(mask_tree(x, masker) for x in obj)
    if isinstance(obj, dict):
        return {(masker(k) if isinstance(k, str) else k): mask_tree(v, masker) for k, v in obj.items()}
    return obj


def mask_findings(findings: list[dict], loot: list[dict] | None, extra: list[str] | tuple[str, ...] = ()) -> list[dict]:
    """Copies of ``findings`` whose text fields have raw loot values (and ``extra`` secrets) masked (the inputs
    are not modified)."""
    pats = _secret_patterns(loot, extra=extra)
    if not pats:
        return findings
    out = []
    for f in findings:
        g = dict(f)
        for k in _FINDING_TEXT_FIELDS:
            if isinstance(g.get(k), str) and g[k]:
                g[k] = _mask_with(g[k], pats)
        out.append(g)
    return out


def mask_reports(reports: list[dict] | None, loot: list[dict] | None,
                 extra: list[str] | tuple[str, ...] = ()) -> list[dict] | None:
    pats = _secret_patterns(loot, extra=extra)
    if not pats or not reports:
        return reports
    return [{**r, "title": _mask_with(_s(r.get("title")), pats), "body": _mask_with(_s(r.get("body")), pats)}
            for r in reports]


# Reporter sections that legitimately cite no finding.
_GENERIC_SECTION = re.compile(r"(?i)summary|scope|method|introduction|overview|conclusion|appendix|recommend|"
                              r"timeline|limitation|loot|attack chain|background|executive|disclaimer|tools?\b")


def _finding_refs(text: str, findings: list[dict]) -> set[str]:
    """Ids of the findings a section references (by id, or by its full title)."""
    low = text.lower()
    hit = set()
    for f in findings:
        fid, title = _s(f.get("id")), one_line(f.get("title")).lower()
        if (fid and fid.lower() in low) or (len(title) >= 8 and title in low):
            hit.add(fid)
    return hit


def report_issues_for(findings: list[dict], reports: list[dict] | None = None, loot: list[dict] | None = None,
                      *, base: str | None = None) -> list[dict]:
    """Report hygiene check (pure apart from PoC-path existence checks under ``base`` = the outputs dir).
    ``loot`` must carry RAW values (``loot.list_loot(base, reveal=True)``). Returns a list of::

        {"kind": "loot_value",       "loot_id", "section", "detail"}   # a raw credential/secret/flag in the text
        {"kind": "missing_evidence", "finding_id", "detail"}            # validated without evidence/PoC, or a
                                                                        # PoC path that does not exist
        {"kind": "unlinked_finding", "section", "detail"}               # a report section citing no finding
        {"kind": "unlinked_finding", "finding_id", "detail"}            # a validated finding no section cites

    ``detail`` never contains the secret itself (only the loot id and its redacted form)."""
    from . import finding_gate
    from . import loot as _loot

    issues: list[dict] = []
    pats = _secret_patterns(loot)
    texts: list[tuple[str, str]] = []
    for r in reports or []:
        texts.append((f"report: {one_line(r.get('title')) or 'untitled section'}",
                      f"{_s(r.get('title'))}\n{_s(r.get('body'))}"))
    for f in findings:
        if status_of(f) == "refuted":
            continue
        for k in _FINDING_TEXT_FIELDS:
            if _s(f.get(k)):
                texts.append((f"finding {_s(f.get('id'))}: {k}", _s(f.get(k))))
    for rx, row in pats:
        for section, txt in texts:
            if rx.search(txt):
                issues.append({"kind": "loot_value", "loot_id": _s(row.get("id")), "section": section,
                               "detail": f"raw {_s(row.get('kind'))} value of {_s(row.get('id'))} "
                                         f"({_loot.redact(_s(row.get('value')))}) appears in the text — cite the "
                                         "loot id or mask it."})
    for f in findings:
        if not is_validated(f):
            continue
        fid = _s(f.get("id"))
        poc = _s(f.get("poc_path"))
        has_ev = bool(_s(f.get("evidence_id")))
        source = _s(f.get("provenance")) == finding_gate.PROV_SOURCE and _s(f.get("citation"))
        if not has_ev and not poc and not source:
            issues.append({"kind": "missing_evidence", "finding_id": fid,
                           "detail": "validated but has no evidence_id, PoC path or source citation."})
        if poc and base is not None and not finding_gate.poc_exists(poc, base):
            issues.append({"kind": "missing_evidence", "finding_id": fid,
                           "detail": f"PoC path '{poc}' does not exist on disk."})
    specific = [r for r in reports or [] if not _GENERIC_SECTION.search(_s(r.get("title")))]
    cited: set[str] = set()
    for r in reports or []:
        refs = _finding_refs(f"{_s(r.get('title'))}\n{_s(r.get('body'))}", findings)
        cited |= refs
        if not refs and r in specific:
            issues.append({"kind": "unlinked_finding", "section": one_line(r.get("title")) or "untitled section",
                           "detail": "this report section references no recorded finding (cite a finding id)."})
    if specific:
        for f in findings:
            if is_validated(f) and _s(f.get("id")) not in cited:
                issues.append({"kind": "unlinked_finding", "finding_id": _s(f.get("id")),
                               "detail": "validated finding is not referenced by any report section."})
    return issues


def report_issues(pentest: dict) -> list[dict]:
    """`report_issues_for` over a pentest's stored findings, reporter sections and (raw) loot."""
    from . import loot as _loot
    from .knowledge import knowledge
    from .state import _outputs_dir

    base = _outputs_dir(pentest)
    findings = knowledge.list_findings(base)
    reports = [r for r in knowledge.list_data(base) if r.get("kind") == "report"]
    return report_issues_for(findings, reports, _loot.list_loot(base, reveal=True), base=base)


def _target_groups_for(pentest: dict) -> list[dict]:
    from . import coverage, finding_gate

    try:
        return coverage._target_groups(finding_gate.engagement_targets(pentest))
    except Exception:  # noqa: BLE001 — a malformed target never breaks an export
        return []


def _group_index(groups: list[dict], f: dict) -> int:
    """Index of the target a finding belongs to (its location's host:port), -1 = none."""
    from . import coverage

    loc = re.sub(r"^[A-Z]+\s+", "", _s(f.get("location")))
    if not loc:
        return -1
    for i, g in enumerate(groups):
        if coverage._mentions(loc, g["tokens"]):
            return i
    return -1


def verdict_lines(f: dict) -> list[tuple[str, str]]:
    """Skeptic + retest verdicts of a finding as (label, one-line text) pairs (empty when none recorded)."""
    out = []
    if _s(f.get("skeptic_verdict")):
        out.append(("Skeptic", one_line(f.get("skeptic_verdict"))
                    + (f" — {one_line(f.get('skeptic_reason'), 300)}" if _s(f.get("skeptic_reason")) else "")
                    + (f" ({one_line(f.get('skeptic_citation'), 120)})" if _s(f.get("skeptic_citation")) else "")))
    if _s(f.get("retest_verdict")):
        out.append(("Retest", one_line(f.get("retest_verdict"))
                    + (f" ({one_line(f.get('retest_at'))})" if _s(f.get("retest_at")) else "")
                    + (f" — {one_line(f.get('retest_notes'), 300)}" if _s(f.get("retest_notes")) else "")))
    return out


def build_report(pentest: dict, findings: list[dict], reports: list[dict] | None = None,
                 *, generated_at: str | None = None, loot: list[dict] | None = None) -> dict:
    """Everything the standalone report shows, already ordered. `findings` should be pre-filtered.
    Body = validated findings; appendix = open / needs-info grouped by reason; refuted are only counted."""
    generated_at = generated_at or now_iso()
    p = pentest_summary(pentest)
    ordered = sort_findings(findings)
    main = [f for f in ordered if is_validated(f)]
    groups = _target_groups_for(pentest)
    multi = len(groups) > 1
    group_labels: list[str] = []
    target_sections: list[dict] = []
    if multi:  # per-target section order: findings under their target (location host:port); the rest -> Other
        idx = {id(f): _group_index(groups, f) for f in ordered}
        main = sorted(main, key=lambda f: (idx[id(f)] if idx[id(f)] >= 0 else len(groups)))  # stable: severity kept
        group_labels = [groups[idx[id(f)]]["display"] if idx[id(f)] >= 0 else "Other" for f in main]
        for i, g in enumerate(groups):
            target_sections.append({"target": g["display"], "key": g["key"], "aliases": g["aliases"],
                                    "finding_ids": [_s(f.get("id")) for f in ordered if idx[id(f)] == i]})
        other = [_s(f.get("id")) for f in ordered if idx[id(f)] < 0]
        if other:
            target_sections.append({"target": "Other", "key": "", "aliases": [], "finding_ids": other})
    refuted = [f for f in ordered if status_of(f) == "refuted"]
    pending = [f for f in ordered if not is_validated(f) and status_of(f) != "refuted"]

    groups: dict[str, list[dict]] = {}
    for f in pending:
        if status_of(f) == "needs-info":
            key = _s(f.get("needs_info_reason")).lower() or "other"
            label = NEEDS_INFO_LABEL.get(key, key)
        else:
            key, label = "~not-validated", "Not yet validated"
        groups.setdefault(f"{key}\x1f{label}", []).append(f)
    order = list(NEEDS_INFO_LABEL) + ["~not-validated"]
    appendix = [
        {"label": k.split("\x1f")[1], "findings": v}
        for k, v in sorted(groups.items(), key=lambda kv: (
            order.index(kv[0].split("\x1f")[0]) if kv[0].split("\x1f")[0] in order else len(order), kv[0]))
    ]

    target = " — ".join(x for x in (p["product"], p["target_address"]) if x)
    dates = sorted(d for d in (_date(f.get("created_at")) for f in ordered) if d)
    updated = sorted(d for d in (_date(f.get("updated_at")) for f in ordered) if d)
    meta = [("Engagement", p["name"]), ("Target", target), ("Target type", p["target_type"]),
            ("Mode", p["mode"] + (f" ({p['depth']})" if p["depth"] else "")),
            ("First finding recorded", dates[0] if dates else ""),
            ("Last finding update", updated[-1] if updated else ""),
            ("Report generated", _date(generated_at))]

    matrix = []
    for sev in SEVERITIES:
        row = [f for f in ordered if severity_of(f) == sev]
        matrix.append({"severity": sev, "validated": sum(1 for f in row if is_validated(f)),
                       "unvalidated": sum(1 for f in row if f in pending),
                       "refuted": sum(1 for f in row if f in refuted), "total": len(row)})

    summary = executive_summary(reports or [])
    c = counts(ordered)
    auto = (f"This export covers {c['total']} finding{'s' if c['total'] != 1 else ''}: "
            f"{len(main)} validated, {len(pending)} not validated, {len(refuted)} refuted. "
            + ("Validated findings by severity: "
               + ", ".join(f"{m['validated']} {m['severity']}" for m in matrix if m["validated"]) + "."
               if main else "No finding has been validated yet."))
    return {
        "title": f"Security assessment report — {p['name']}",
        "pentest": p, "generated_at": generated_at,
        "meta": [(k, v) for k, v in meta if v],
        "scope": p["scope"],
        "summary": summary, "summary_auto": auto,
        "matrix": matrix, "counts": c,
        "findings": main, "appendix": appendix, "refuted": refuted,
        "multi_target": multi, "group_labels": group_labels, "target_sections": target_sections,
        "loot": loot_rows(loot),
    }


def _status_line(f: dict) -> list[tuple[str, str]]:
    cwes = cwe_ids(f.get("cwe"))
    return [("Severity", severity_of(f).capitalize()),
            ("CVSS", _s(f.get("cvss")) or "n/a"),
            ("CWE", ", ".join(cwes) if cwes else (_s(f.get("cwe")) or "n/a")),
            ("Status", STATUS_LABEL.get(status_of(f), status_of(f)))]


def _evidence(f: dict) -> list[tuple[str, str]]:
    out = []
    if _s(f.get("evidence_id")):
        out.append(("Evidence record", _s(f.get("evidence_id"))))
    if _s(f.get("poc_path")):
        out.append(("Proof of concept", _s(f.get("poc_path"))))
    return out


# Section order is part of the contract: description, impact, reproduction, mitigation.
_SECTIONS = (("Description", "detail"), ("Impact", "impact"), ("Reproduction", "reproduction"),
             ("Mitigation", "mitigation"))


# ---- markdown ------------------------------------------------------------------------------------


def _md_code(s: str) -> str:
    s = one_line(s)
    if "`" not in s:
        return f"`{s}`"
    return f"`` {s} ``"


def _md_title(s: object) -> str:
    return one_line(s).lstrip("#").strip() or "Untitled finding"


def _md_cell(v: object) -> str:
    return one_line(v).replace("|", "\\|") or "—"


def to_markdown(pentest: dict, findings: list[dict], reports: list[dict] | None = None,
                *, generated_at: str | None = None, loot: list[dict] | None = None) -> str:
    r = build_report(pentest, findings, reports, generated_at=generated_at, loot=loot)
    out: list[str] = [f"# {one_line(r['title'])}", ""]
    out += [f"- **{k}:** {one_line(v)}" for k, v in r["meta"]]
    out.append("")
    if r["scope"]:
        out += ["## Scope and rules of engagement", "", demote_headings(r["scope"], 3), ""]
    out += ["## Executive summary", ""]
    out += [demote_headings(r["summary"], 3) if r["summary"] else r["summary_auto"], ""]
    if not r["summary"]:
        out += ["_No reporter-written summary exists yet; the paragraph above is generated from the findings._", ""]

    out += ["## Severity summary", "", "| Severity | Validated | Not validated | Refuted | Total |",
            "|---|---:|---:|---:|---:|"]
    for m in r["matrix"]:
        out.append(f"| {m['severity'].capitalize()} | {m['validated']} | {m['unvalidated']} | {m['refuted']} | {m['total']} |")
    c = r["counts"]
    out += [f"| **Total** | **{len(r['findings'])}** | **{sum(m['unvalidated'] for m in r['matrix'])}** "
            f"| **{len(r['refuted'])}** | **{c['total']}** |", ""]

    out += ["## Findings", ""]
    if not r["findings"]:
        out += ["_No validated findings._", ""]
    last_label = None
    for i, f in enumerate(r["findings"], 1):
        if r["multi_target"] and r["group_labels"][i - 1] != last_label:
            last_label = r["group_labels"][i - 1]
            out += [f"### Target: {_md_title(last_label)}", ""]
        out += [f"### {i}. {_md_title(f.get('title'))}", ""]
        out += [" · ".join(f"**{k}:** {one_line(v)}" for k, v in _status_line(f)), ""]
        if _s(f.get("location")):
            out += [f"**Location:** {_md_code(_s(f.get('location')))}", ""]
        for label, key in _SECTIONS:
            body = _s(f.get(key))
            if not body and key != "detail":
                continue
            out += [f"#### {label}", "", demote_headings(body, 5) if body else "_No description recorded._", ""]
        ev = _evidence(f)
        if ev:
            out += ["**Evidence:** " + "; ".join(f"{k} {_md_code(v)}" for k, v in ev), ""]
        for label, text in verdict_lines(f):
            out += [f"**{label}:** {text}", ""]

    if r["appendix"]:
        out += ["## Appendix: findings not validated", "",
                "These findings were recorded but not proven on the target. They are grouped by the reason "
                "validation did not complete.", ""]
        for g in r["appendix"]:
            out += [f"### {g['label']}", ""]
            for f in g["findings"]:
                out += [f"#### {_md_title(f.get('title'))}", ""]
                out += [" · ".join(f"**{k}:** {one_line(v)}" for k, v in _status_line(f)), ""]
                if _s(f.get("location")):
                    out += [f"**Location:** {_md_code(_s(f.get('location')))}", ""]
                para = first_paragraph(f.get("detail"))
                if para:
                    out += [para, ""]
                if _s(f.get("next_step")):
                    out += [f"**Next step:** {one_line(f.get('next_step'))}", ""]
                for label, text in verdict_lines(f):
                    out += [f"**{label}:** {text}", ""]
    if r["loot"]:
        out += ["## Appendix: attack chain / captured loot", "",
                "Credentials, secrets and host facts captured during the engagement. Values are redacted "
                "(first 4 characters and length only).", "",
                "| Kind | Title | Where found | Works on | Value (redacted) |", "|---|---|---|---|---|"]
        for e in r["loot"]:
            out.append(f"| {_md_cell(e['kind'])} | {_md_cell(e['title'])} | {_md_cell(e['where_found'])} "
                       f"| {_md_cell(e['works_on'])} | {_md_cell(e['value'])} |")
        out.append("")
    if r["refuted"]:
        out += [f"_{len(r['refuted'])} refuted finding{'s' if len(r['refuted']) != 1 else ''} omitted from this report._", ""]
    out += ["---", "", f"_Generated by {TOOL_NAME} {tool_version()} on {_date(r['generated_at'])}._", ""]
    return "\n".join(out)


# ---- markdown → HTML (safe subset) ---------------------------------------------------------------

_LIST = re.compile(r"^( *)([-*+]|\d{1,9}[.)])[ \t]+(.*)$")
_HR = re.compile(r"^ {0,3}([-*_])(?:[ \t]*\1){2,}[ \t]*$")
_TABLE_SEP = re.compile(r"^ {0,3}\|?[ \t]*:?-+:?[ \t]*(?:\|[ \t]*:?-+:?[ \t]*)*\|?[ \t]*$")
_QUOTE = re.compile(r"^ {0,3}>[ \t]?")
_SAFE_URL = re.compile(r"(?i)^(?:https?://|mailto:)[^\s\x00-\x1f\"'<>`\\]+$")
_CODE_SPAN = re.compile(r"(`+)(.+?)\1(?!`)")
_IMAGE = re.compile(r"!\[([^\]\n]*)\]\(([^()\s]*)(?:\s+\"[^\"\n]*\")?\)")
_LINK = re.compile(r"\[([^\]\n]+)\]\(\s*<?([^()\s<>]*)>?(?:\s+\"[^\"\n]*\")?\s*\)")
_BARE_URL = re.compile(r"(?<![\w\"'=/])(https?://[^\s<>\"'`\x00]+)")
_PLACEHOLDER = re.compile(r"\x00(\d+)\x00")
_MAX_DEPTH = 8


def esc(s: object) -> str:
    return html.escape("" if s is None else str(s), quote=True)


def inline_html(text: str) -> str:
    """Inline markdown → HTML. Code spans and links are lifted out into a stash FIRST (already escaped),
    the remainder is escaped as a whole, and only then are emphasis tags added — so no input character
    can reach the output as markup."""
    text = text.replace("\x00", "")
    stash: list[str] = []

    def keep(fragment: str) -> str:
        stash.append(fragment)
        return f"\x00{len(stash) - 1}\x00"

    def link(m: re.Match) -> str:
        label, url = m.group(1), m.group(2).strip()
        if _SAFE_URL.match(url):
            return keep(f'<a href="{esc(url)}" rel="noopener noreferrer nofollow">') + label + keep("</a>")
        return f"{label} ({url})" if url else label  # unsafe scheme → plain text, escaped below

    def bare(m: re.Match) -> str:
        url = m.group(1)
        tail = ""
        while url and url[-1] in ".,;:!?)]}":
            url, tail = url[:-1], url[-1] + tail
        if not _SAFE_URL.match(url):
            return m.group(0)
        return keep(f'<a href="{esc(url)}" rel="noopener noreferrer nofollow">{esc(url)}</a>') + tail

    text = _CODE_SPAN.sub(lambda m: keep(f"<code>{esc(m.group(2).strip())}</code>"), text)
    text = _IMAGE.sub(lambda m: f"[image: {m.group(1) or m.group(2)}]", text)  # never fetch remote images
    text = _LINK.sub(link, text)
    text = _BARE_URL.sub(bare, text)
    text = esc(text)
    text = re.sub(r"\*\*(?=\S)(.+?)(?<=\S)\*\*", r"<strong>\1</strong>", text)
    text = re.sub(r"(?<![\w_])__(?=\S)(.+?)(?<=\S)__(?![\w_])", r"<strong>\1</strong>", text)
    text = re.sub(r"(?<![*\w])\*(?=[^\s*])([^*\n]*?)(?<=[^\s*])\*(?!\*)", r"<em>\1</em>", text)
    text = re.sub(r"(?<![\w_])_(?=[^\s_])([^_\n]*?)(?<=[^\s_])_(?![\w_])", r"<em>\1</em>", text)
    text = re.sub(r"~~(?=\S)(.+?)(?<=\S)~~", r"<del>\1</del>", text)
    text = re.sub(r"(?: {2,}|\\)\n", "<br>\n", text)
    for _ in range(4):  # a link label may itself hold a stashed code span
        text, n = _PLACEHOLDER.subn(lambda m: stash[int(m.group(1))] if int(m.group(1)) < len(stash) else "", text)
        if not n:
            break
    return text


def _split_row(line: str) -> list[str]:
    line = line.strip()
    if line.startswith("|"):
        line = line[1:]
    if line.endswith("|") and not line.endswith("\\|"):
        line = line[:-1]
    return [c.replace("\\|", "|").strip() for c in re.split(r"(?<!\\)\|", line)]


def _is_block_start(line: str) -> bool:
    return bool(_FENCE.match(line) or _HEADING.match(line) or _HR.match(line) or _QUOTE.match(line)
                or _LIST.match(line))


def md_to_html(text: object, *, heading_shift: int = 0, _depth: int = 0) -> str:
    """Render the markdown subset findings use — headings, paragraphs, lists (nested), block quotes,
    fenced code, tables, inline code / bold / italic / links — to HTML. Everything else, including raw
    HTML, comes out as escaped text."""
    src = _s(text).replace("\r\n", "\n").replace("\r", "\n").replace("\x00", "").expandtabs(4)
    if not src:
        return ""
    if _depth > _MAX_DEPTH:
        return f"<p>{esc(src)}</p>"
    lines = src.split("\n")
    out: list[str] = []
    i, n = 0, len(lines)
    while i < n:
        line = lines[i]
        if not line.strip():
            i += 1
            continue
        fm = _FENCE.match(line)
        if fm:
            mark = fm.group(1)
            body: list[str] = []
            i += 1
            while i < n and not re.match(rf"^ {{0,3}}{re.escape(mark[0])}{{{len(mark)},}}\s*$", lines[i]):
                body.append(lines[i])
                i += 1
            i += 1  # the closing fence (or EOF)
            out.append(f"<pre><code>{esc(chr(10).join(body))}</code></pre>")
            continue
        hm = _HEADING.match(line)
        if hm:
            lv = max(1, min(6, len(hm.group(1)) + heading_shift))
            out.append(f"<h{lv}>{inline_html(hm.group(2))}</h{lv}>")
            i += 1
            continue
        if _HR.match(line):
            out.append("<hr>")
            i += 1
            continue
        if "|" in line and i + 1 < n and "-" in lines[i + 1] and "|" in lines[i + 1] and _TABLE_SEP.match(lines[i + 1]):
            head = _split_row(line)
            align = []
            for cell in _split_row(lines[i + 1]):
                align.append("ta-c" if cell.startswith(":") and cell.endswith(":") else
                             "ta-r" if cell.endswith(":") else "")
            i += 2
            rows: list[list[str]] = []
            while i < n and lines[i].strip() and "|" in lines[i]:
                rows.append(_split_row(lines[i]))
                i += 1

            def cls(j: int) -> str:
                return f' class="{align[j]}"' if j < len(align) and align[j] else ""

            parts = ["<table><thead><tr>"]
            parts += [f"<th{cls(j)}>{inline_html(c)}</th>" for j, c in enumerate(head)]
            parts.append("</tr></thead><tbody>")
            for row in rows:
                row = (row + [""] * len(head))[: len(head)]
                parts.append("<tr>" + "".join(f"<td{cls(j)}>{inline_html(c)}</td>" for j, c in enumerate(row)) + "</tr>")
            parts.append("</tbody></table>")
            out.append("".join(parts))
            continue
        if _QUOTE.match(line):
            body = []
            while i < n and lines[i].strip() and (_QUOTE.match(lines[i]) or not _is_block_start(lines[i])):
                body.append(_QUOTE.sub("", lines[i], count=1))
                i += 1
            out.append(f"<blockquote>{md_to_html(chr(10).join(body), heading_shift=heading_shift, _depth=_depth + 1)}</blockquote>")
            continue
        lm = _LIST.match(line)
        if lm:
            indent = len(lm.group(1))
            ordered = lm.group(2)[0].isdigit()
            items: list[list[str]] = []
            while i < n:
                cur = lines[i]
                m = _LIST.match(cur)
                if m and len(m.group(1)) <= indent + 1 and m.group(2)[0].isdigit() == ordered:
                    items.append([m.group(3)])
                    i += 1
                    continue
                if not cur.strip():
                    # a blank line stays inside the list only if what follows still belongs to it
                    j = i + 1
                    while j < n and not lines[j].strip():
                        j += 1
                    nxt = lines[j] if j < n else ""
                    nm = _LIST.match(nxt)
                    if nxt.startswith(" " * (indent + 2)) or (nm and len(nm.group(1)) <= indent + 1
                                                              and nm.group(2)[0].isdigit() == ordered):
                        if nxt.startswith(" " * (indent + 2)):
                            items[-1].append("")
                        i = j
                        continue
                    break
                if cur.startswith(" " * (indent + 2)):
                    items[-1].append(cur)
                    i += 1
                    continue
                if m or _is_block_start(cur):
                    break
                items[-1].append(cur.strip())  # lazy continuation of the item's paragraph
                i += 1
            tag = "ol" if ordered else "ul"
            parts = [f"<{tag}>"]
            for it in items:
                rest = it[1:]
                pad = min((len(x) - len(x.lstrip(" ")) for x in rest if x.strip() and x.startswith(" ")), default=0)
                rest = [x[pad:] if x.startswith(" " * pad) else x for x in rest]
                lead = [it[0]]
                k = 0
                while k < len(rest) and rest[k].strip() and not _is_block_start(rest[k]):
                    lead.append(rest[k].strip())
                    k += 1
                tail = "\n".join(rest[k:]).strip("\n")
                inner = inline_html("\n".join(lead))
                if tail.strip():
                    inner += md_to_html(tail, heading_shift=heading_shift, _depth=_depth + 1)
                parts.append(f"<li>{inner}</li>")
            parts.append(f"</{tag}>")
            out.append("".join(parts))
            continue
        raw = [line]
        i += 1
        while i < n and lines[i].strip() and not _is_block_start(lines[i]):
            raw.append(lines[i])
            i += 1
        # keep trailing double-space hard breaks: strip only the left side of continuation lines
        para = [raw[0].lstrip()] + [x.lstrip() for x in raw[1:]]
        para[-1] = para[-1].rstrip()
        out.append(f"<p>{inline_html(chr(10).join(para))}</p>")
    return "\n".join(out)


# ---- HTML ----------------------------------------------------------------------------------------

_CSS = """
:root{color-scheme:light;--ink:#16181d;--dim:#4b5262;--rule:#c9ced8;--soft:#f3f4f7;--link:#1d4ed8}
*{box-sizing:border-box}
html{font-size:16px}
body{margin:0;background:#fff;color:var(--ink);font:1rem/1.6 Georgia,"Iowan Old Style","Palatino Linotype","Times New Roman",serif;-webkit-text-size-adjust:100%}
main{max-width:46rem;margin:0 auto;padding:2.5rem 1.25rem 4rem}
h1,h2,h3,h4,h5,h6,table,.meta,.chip,.toc,.toolbar,.statline,.label,footer{font-family:system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif}
h1{font-size:2rem;line-height:1.2;margin:0 0 1rem;letter-spacing:-.01em}
h2{font-size:1.4rem;line-height:1.25;margin:2.75rem 0 .75rem;padding-bottom:.35rem;border-bottom:2px solid var(--ink)}
h3{font-size:1.15rem;line-height:1.3;margin:2rem 0 .5rem}
h4{font-size:.8rem;letter-spacing:.06em;text-transform:uppercase;color:var(--dim);margin:1.25rem 0 .35rem}
h5,h6{font-size:.95rem;margin:1rem 0 .3rem}
p{margin:0 0 .85rem}
ul,ol{margin:0 0 .85rem;padding-left:1.5rem}
li{margin:.15rem 0}
a{color:var(--link);overflow-wrap:anywhere}
code{font:.86em/1.5 ui-monospace,SFMono-Regular,Consolas,"Liberation Mono",Menlo,monospace;background:var(--soft);border:1px solid var(--rule);border-radius:3px;padding:.05em .3em;overflow-wrap:anywhere}
pre{margin:0 0 1rem;padding:.75rem .9rem;background:var(--soft);border:1px solid var(--rule);border-radius:4px;white-space:pre-wrap;overflow-wrap:anywhere}
pre code{background:none;border:0;padding:0;font-size:.82rem}
blockquote{margin:0 0 .85rem;padding:.1rem 0 .1rem 1rem;border-left:3px solid var(--rule);color:var(--dim)}
hr{border:0;border-top:1px solid var(--rule);margin:1.5rem 0}
table{width:100%;border-collapse:collapse;margin:0 0 1rem;font-size:.9rem}
th,td{padding:.4rem .6rem;border:1px solid var(--rule);text-align:left;vertical-align:top}
th{background:var(--soft);font-weight:600}
.ta-r,td.num,th.num{text-align:right;font-variant-numeric:tabular-nums}
.ta-c{text-align:center}
.toolbar{margin:0 0 2rem;padding:.6rem .9rem;border:1px solid var(--rule);border-radius:6px;background:var(--soft);color:var(--dim);font-size:.85rem}
.toolbar kbd{font:inherit;font-weight:600;color:var(--ink);border:1px solid var(--rule);border-bottom-width:2px;border-radius:4px;padding:0 .3em;background:#fff}
.cover{padding:3rem 0 2rem;border-bottom:1px solid var(--rule);margin-bottom:2rem}
.cover .kicker{font:600 .8rem/1 system-ui,-apple-system,"Segoe UI",sans-serif;letter-spacing:.12em;text-transform:uppercase;color:var(--dim);margin:0 0 1rem}
.meta{display:grid;grid-template-columns:max-content 1fr;gap:.3rem 1.25rem;margin:1.5rem 0 0;font-size:.92rem}
.meta dt{color:var(--dim)}
.meta dd{margin:0;overflow-wrap:anywhere}
.toc ol{list-style:none;padding:0;margin:0}
.toc li{margin:.3rem 0;display:flex;gap:.6rem;align-items:baseline}
.toc ol ol{margin:.3rem 0 .3rem 1.25rem}
.toc li.sub{display:block}
.toc a{color:var(--ink);text-decoration:none;border-bottom:1px solid var(--rule)}
.chip{display:inline-block;min-width:4.6rem;padding:.1rem .5rem;border:1.5px solid var(--ink);border-radius:999px;font-size:.72rem;font-weight:700;letter-spacing:.05em;line-height:1.5;text-align:center;text-transform:uppercase;white-space:nowrap;-webkit-print-color-adjust:exact;print-color-adjust:exact}
.sev-critical{background:#7f1d1d;border-color:#7f1d1d;color:#fff}
.sev-high{background:#c2410c;border-color:#c2410c;color:#fff}
.sev-medium{background:#fcd34d;border-color:#92400e;color:#16181d}
.sev-low{background:#dbeafe;border-color:#1e3a8a;color:#16181d}
.sev-info{background:#fff;border-color:#4b5262;border-style:dashed;color:#16181d}
.finding{margin:0 0 2rem;padding-top:.25rem}
.finding>h3{display:flex;gap:.7rem;align-items:baseline;flex-wrap:wrap}
.finding>h3 .t{flex:1 1 16rem;overflow-wrap:anywhere}
.statline{display:flex;flex-wrap:wrap;gap:.25rem 1.25rem;margin:0 0 .6rem;font-size:.88rem;color:var(--dim)}
.statline b{color:var(--ink);font-weight:600}
.label{font-weight:600;font-size:.88rem}
.note{color:var(--dim);font-style:italic}
footer{margin-top:3rem;padding-top:.75rem;border-top:1px solid var(--rule);color:var(--dim);font-size:.8rem}
@page{margin:18mm 16mm}
@media print{
  html{font-size:11pt}
  main{max-width:none;padding:0}
  .no-print{display:none!important}
  a{color:inherit;text-decoration:none}
  .cover{break-after:page;page-break-after:always;border-bottom:0;padding-top:30vh}
  .toc{break-after:page;page-break-after:always}
  h1,h2,h3,h4,h5,h6{break-after:avoid;page-break-after:avoid}
  .finding,table,pre,blockquote,tr{break-inside:avoid;page-break-inside:avoid}
  p,li{orphans:3;widows:3}
  pre,code,th,.toolbar{background:#fff}
}
""".strip()


def _chip(sev: str) -> str:
    return f'<span class="chip sev-{sev}">{esc(sev)}</span>'


def _statline_html(f: dict) -> str:
    return '<p class="statline">' + "".join(
        f"<span>{esc(k)}: <b>{esc(one_line(v))}</b></span>" for k, v in _status_line(f)) + "</p>"


def _verdicts_html(f: dict) -> str:
    return "".join(f'<p><span class="label">{esc(k)}:</span> {esc(v)}</p>' for k, v in verdict_lines(f))


def to_html(pentest: dict, findings: list[dict], reports: list[dict] | None = None,
            *, generated_at: str | None = None, loot: list[dict] | None = None) -> str:
    """The standalone report as one HTML file: inline CSS only, no scripts, no external requests."""
    r = build_report(pentest, findings, reports, generated_at=generated_at, loot=loot)
    b: list[str] = []
    b.append('<p class="toolbar no-print">Print-ready report. To save it as a PDF, press <kbd>Ctrl</kbd>+<kbd>P</kbd> '
             '(<kbd>⌘</kbd>+<kbd>P</kbd> on macOS) and choose “Save as PDF”. This note is not printed.</p>')
    b.append('<header class="cover"><p class="kicker">Security assessment report</p>'
             f"<h1>{esc(r['pentest']['name'])}</h1><dl class=\"meta\">")
    b += [f"<dt>{esc(k)}</dt><dd>{esc(one_line(v))}</dd>" for k, v in r["meta"]]
    b.append("</dl></header>")

    toc = ['<nav class="toc" aria-label="Contents"><h2 id="contents">Contents</h2><ol>']
    if r["scope"]:
        toc.append('<li><a href="#scope">Scope and rules of engagement</a></li>')
    toc.append('<li><a href="#summary">Executive summary</a></li>')
    toc.append('<li><a href="#severity">Severity summary</a></li>')
    toc.append('<li class="sub"><a href="#findings">Findings</a>')
    if r["findings"]:
        toc.append("<ol>")
        toc += [f'<li>{_chip(severity_of(f))}<a href="#finding-{i}">{i}. {esc(_md_title(f.get("title")))}</a></li>'
                for i, f in enumerate(r["findings"], 1)]
        toc.append("</ol>")
    toc.append("</li>")
    if r["appendix"]:
        toc.append('<li><a href="#appendix">Appendix: findings not validated</a></li>')
    if r["loot"]:
        toc.append('<li><a href="#loot">Appendix: attack chain / captured loot</a></li>')
    toc.append("</ol></nav>")
    b.append("".join(toc))

    if r["scope"]:
        b.append(f'<section><h2 id="scope">Scope and rules of engagement</h2>{md_to_html(r["scope"], heading_shift=2)}</section>')
    b.append('<section><h2 id="summary">Executive summary</h2>')
    if r["summary"]:
        b.append(md_to_html(demote_headings(r["summary"], 3)))
    else:
        b.append(f"<p>{esc(r['summary_auto'])}</p><p class=\"note\">No reporter-written summary exists yet; "
                 "the paragraph above is generated from the findings.</p>")
    b.append("</section>")

    b.append('<section><h2 id="severity">Severity summary</h2><table><thead><tr><th>Severity</th>'
             '<th class="num">Validated</th><th class="num">Not validated</th><th class="num">Refuted</th>'
             '<th class="num">Total</th></tr></thead><tbody>')
    for m in r["matrix"]:
        b.append(f"<tr><td>{_chip(m['severity'])}</td><td class=\"num\">{m['validated']}</td>"
                 f"<td class=\"num\">{m['unvalidated']}</td><td class=\"num\">{m['refuted']}</td>"
                 f"<td class=\"num\">{m['total']}</td></tr>")
    b.append(f"<tr><th>Total</th><th class=\"num\">{len(r['findings'])}</th>"
             f"<th class=\"num\">{sum(m['unvalidated'] for m in r['matrix'])}</th>"
             f"<th class=\"num\">{len(r['refuted'])}</th><th class=\"num\">{r['counts']['total']}</th></tr>")
    b.append("</tbody></table></section>")

    b.append('<section><h2 id="findings">Findings</h2>')
    if not r["findings"]:
        b.append('<p class="note">No validated findings.</p>')
    last_label = None
    for i, f in enumerate(r["findings"], 1):
        if r["multi_target"] and r["group_labels"][i - 1] != last_label:
            last_label = r["group_labels"][i - 1]
            b.append(f'<h3 class="target">Target: {esc(one_line(last_label))}</h3>')
        b.append(f'<article class="finding" id="finding-{i}"><h3>{_chip(severity_of(f))}'
                 f'<span class="t">{i}. {esc(_md_title(f.get("title")))}</span></h3>')
        b.append(_statline_html(f))
        if _s(f.get("location")):
            b.append(f'<p><span class="label">Location:</span> <code>{esc(one_line(f.get("location")))}</code></p>')
        for label, key in _SECTIONS:
            body = _s(f.get(key))
            if not body and key != "detail":
                continue
            b.append(f"<h4>{label}</h4>")
            b.append(md_to_html(demote_headings(body, 5)) if body else '<p class="note">No description recorded.</p>')
        ev = _evidence(f)
        if ev:
            b.append('<p><span class="label">Evidence:</span> '
                     + "; ".join(f"{esc(k)} <code>{esc(one_line(v))}</code>" for k, v in ev) + "</p>")
        b.append(_verdicts_html(f))
        b.append("</article>")
    b.append("</section>")

    if r["appendix"]:
        b.append('<section><h2 id="appendix">Appendix: findings not validated</h2><p>These findings were recorded '
                 "but not proven on the target. They are grouped by the reason validation did not complete.</p>")
        for g in r["appendix"]:
            b.append(f"<h3>{esc(g['label'])}</h3>")
            for f in g["findings"]:
                b.append(f'<article class="finding"><h5>{_chip(severity_of(f))} {esc(_md_title(f.get("title")))}</h5>')
                b.append(_statline_html(f))
                if _s(f.get("location")):
                    b.append(f'<p><span class="label">Location:</span> <code>{esc(one_line(f.get("location")))}</code></p>')
                para = first_paragraph(f.get("detail"))
                if para:
                    b.append(f"<p>{esc(para)}</p>")
                if _s(f.get("next_step")):
                    b.append(f'<p><span class="label">Next step:</span> {esc(one_line(f.get("next_step")))}</p>')
                b.append(_verdicts_html(f))
                b.append("</article>")
        b.append("</section>")
    if r["loot"]:
        b.append('<section><h2 id="loot">Appendix: attack chain / captured loot</h2><p>Credentials, secrets and host '
                 "facts captured during the engagement. Values are redacted (first 4 characters and length only).</p>"
                 "<table><thead><tr><th>Kind</th><th>Title</th><th>Where found</th><th>Works on</th>"
                 "<th>Value (redacted)</th></tr></thead><tbody>")
        for e in r["loot"]:
            b.append(f"<tr><td>{esc(one_line(e['kind']))}</td><td>{esc(one_line(e['title']))}</td>"
                     f"<td>{esc(one_line(e['where_found']))}</td><td>{esc(one_line(e['works_on']))}</td>"
                     f"<td><code>{esc(one_line(e['value']))}</code></td></tr>")
        b.append("</tbody></table></section>")
    if r["refuted"]:
        n = len(r["refuted"])
        b.append(f'<p class="note">{n} refuted finding{"s" if n != 1 else ""} omitted from this report.</p>')
    b.append(f"<footer>Generated by {esc(TOOL_NAME)} {esc(tool_version())} on {esc(_date(r['generated_at']))}.</footer>")

    return ("<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n"
            "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
            "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">\n"
            "<meta name=\"referrer\" content=\"no-referrer\">\n"
            f"<title>{esc(one_line(r['title']))}</title>\n<style>\n{_CSS}\n</style>\n</head>\n<body>\n<main>\n"
            + "\n".join(b) + "\n</main>\n</body>\n</html>\n")


# ---- JSON ----------------------------------------------------------------------------------------

# Fields dropped from exported findings: absolute paths on the operator's machine.
_LOCAL_ONLY = ("abs_path", "poc_abs_path")


def export_finding(f: dict) -> dict:
    out = {k: v for k, v in f.items() if k not in _LOCAL_ONLY}
    out["severity"] = severity_of(f)
    out["status"] = status_of(f)
    out["validated"] = is_validated(f)
    out["cwe_ids"] = cwe_ids(f.get("cwe"))
    out["cvss_score"] = cvss_score(f.get("cvss"))
    return out


def to_json_doc(pentest: dict, findings: list[dict], reports: list[dict] | None = None,
                *, generated_at: str | None = None, loot: list[dict] | None = None) -> dict:
    """The `sonata.export/v1` document::

        {
          "schema": "sonata.export/v1",
          "generated_at": "<ISO-8601 UTC>",
          "tool": {"name": "sonata", "version": "<x.y.z>"},
          "pentest": {id, name, product, target_type, target_address, mode, depth, scope},
          "counts": {"total": n, "validated": n,
                     "by_severity": {critical, high, medium, low, info},
                     "by_status": {open, validated, refuted, "needs-info", …}},
          "findings": [ {every stored finding field (id, title, severity, location, detail, impact,
                         reproduction, poc_path, mitigation, cvss, cwe, status, evidence_id, provenance,
                         gate_reason, root_cause_key, sink, threat_actor, boundary, fingerprint,
                         duplicate_of, needs_info_reason, next_step, source_role, created_at, updated_at,
                         path) + derived: validated (bool), cwe_ids ([str]), cvss_score (number|null)} ],
          "report": [ {"title": str, "body": "<markdown>"} ],       # the reporter's sections, if any
          "targets": [ {target, key, aliases, finding_ids} ],       # only with > 1 target; "Other" = no match
          "loot": [ {id, kind, title, where_found, works_on, value} ]   # value ALWAYS redacted (4 chars + length)
        }

    Findings are in severity order. Keys are only ever ADDED within v1; machine-local absolute paths
    (`abs_path`, `poc_abs_path`) are deliberately left out."""
    ordered = sort_findings(findings)
    rep_model = build_report(pentest, ordered, None, generated_at=generated_at, loot=loot)
    doc = {
        "schema": EXPORT_SCHEMA,
        "generated_at": generated_at or now_iso(),
        "tool": {"name": TOOL_NAME, "version": tool_version()},
        "pentest": pentest_summary(pentest),
        "counts": counts(ordered),
        "findings": [export_finding(f) for f in ordered],
        "report": [{"title": _s(r.get("title")), "body": _s(r.get("body"))} for r in (reports or [])],
    }
    if rep_model["target_sections"]:  # additive keys, present only when there is something to show
        doc["targets"] = rep_model["target_sections"]
    if rep_model["loot"]:
        doc["loot"] = rep_model["loot"]
    return doc


def to_json(pentest: dict, findings: list[dict], reports: list[dict] | None = None,
            *, generated_at: str | None = None, loot: list[dict] | None = None) -> str:
    return json.dumps(to_json_doc(pentest, findings, reports, generated_at=generated_at, loot=loot),
                      indent=2, ensure_ascii=False, default=str) + "\n"


# ---- CSV -----------------------------------------------------------------------------------------

CSV_COLUMNS = ("id", "title", "severity", "status", "validated", "cvss", "cvss_score", "cwe", "location",
               "sink", "root_cause_key", "threat_actor", "boundary", "detail", "impact", "reproduction",
               "mitigation", "evidence_id", "poc_path", "provenance", "needs_info_reason", "next_step",
               "fingerprint", "duplicate_of", "source_role", "created_at", "updated_at",
               # appended (v1 only ever ADDS): the skeptic verdict + the latest retest
               "skeptic_verdict", "retest_verdict", "retest_at", "retest_notes")
_FORMULA_LEAD = ("=", "+", "-", "@", "\t", "\r")


def csv_cell(v: object) -> str:
    """A cell that a spreadsheet will not evaluate: anything starting with = + - @ (or a tab / CR, which
    some apps skip before evaluating) gets a leading single quote."""
    if v is None:
        return ""
    if isinstance(v, bool):
        return "true" if v else "false"
    s = str(v).replace("\x00", "")
    return "'" + s if s.startswith(_FORMULA_LEAD) else s


def to_csv(findings: list[dict]) -> str:
    """One row per finding in `CSV_COLUMNS` order. RFC 4180: CRLF records, fields holding a comma, quote
    or line break are quoted, quotes doubled."""
    buf = io.StringIO(newline="")
    w = csv.writer(buf, quoting=csv.QUOTE_MINIMAL, lineterminator="\r\n")
    w.writerow(CSV_COLUMNS)
    for f in sort_findings(findings):
        row = export_finding(f)
        row["cwe"] = ", ".join(row["cwe_ids"]) or _s(f.get("cwe"))
        w.writerow([csv_cell(row.get(c)) for c in CSV_COLUMNS])
    return buf.getvalue()


# ---- SARIF 2.1.0 ---------------------------------------------------------------------------------

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
_URL = re.compile(r"(?i)^[a-z][a-z0-9+.-]*://\S+")
_HTTP_ROUTE = re.compile(r"(?i)^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+\S+")
_PATH_LINE = re.compile(r"^(?P<path>.+?)(?::|#L|\s+line\s+)(?P<line>\d{1,7})(?:(?::(?P<col>\d{1,6}))|(?:-L?(?P<end>\d{1,7})))?$",
                        re.IGNORECASE)
_PATHISH = re.compile(r"^[^\s:*?\"<>|]+$")
# with a line number attached a path may hold spaces, but must still look like one (a separator or an extension)
_LOOSE_PATH = re.compile(r"^(?=.*(?:/|\.\w{1,8}$))[^:*?\"<>|\n]+$")


def _artifact_uri(path: str) -> dict:
    p = path.strip().strip("`'\"").replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    if re.match(r"^[A-Za-z]:/", p):
        return {"uri": "file:///" + quote(p, safe="/:")}
    if p.startswith("/"):
        return {"uri": "file://" + quote(p, safe="/")}
    return {"uri": quote(p, safe="/"), "uriBaseId": "%SRCROOT%"}


def parse_location(raw: object) -> list[dict]:
    """A finding's free-text `location` → SARIF `location` objects. Never raises, never returns [].

      `src/app.py:42`, `src/app.py:42:7`, `a.py:10-20`, `a.py#L10`  → physicalLocation (+ region)
      `src/app.py`                                                  → physicalLocation, no region
      `https://host/login`, `POST /api/login`, anything else        → logicalLocation
    Several locations separated by `,` `;` or newlines each get an entry."""
    text = _s(raw)
    if not text:
        return []
    out: list[dict] = []
    for part in re.split(r"\s*(?:[;\n]|,\s)\s*", text):
        part = part.strip().strip("`")
        if not part:
            continue
        if _URL.match(part) or _HTTP_ROUTE.match(part):
            out.append({"logicalLocations": [{"fullyQualifiedName": part, "kind": "resource"}]})
            continue
        # tolerate a trailing note: "src/app.py:42 (login handler)"
        cand = part if _PATH_LINE.match(part) else part.split()[0]
        m = _PATH_LINE.match(cand)
        if m and int(m.group("line")) > 0 and _LOOSE_PATH.match(m.group("path").replace("\\", "/").replace(":", "", 1)):
            region: dict = {"startLine": int(m.group("line"))}
            if m.group("col") and int(m.group("col")) > 0:
                region["startColumn"] = int(m.group("col"))
            if m.group("end") and int(m.group("end")) >= region["startLine"]:
                region["endLine"] = int(m.group("end"))
            out.append({"physicalLocation": {"artifactLocation": _artifact_uri(m.group("path")), "region": region}})
        elif " " not in part and _PATHISH.match(part.replace("\\", "/").replace(":", "", 1)) and ("/" in part or "\\" in part or re.search(r"\.\w{1,8}$", part)):
            out.append({"physicalLocation": {"artifactLocation": _artifact_uri(part)}})
        else:
            out.append({"logicalLocations": [{"fullyQualifiedName": part}]})
    return out or [{"logicalLocations": [{"fullyQualifiedName": text}]}]


def to_sarif_doc(pentest: dict, findings: list[dict], *, generated_at: str | None = None) -> dict:
    ordered = sort_findings(findings)
    rules: list[dict] = []
    index: dict[str, int] = {}
    best: dict[str, float] = {}
    results: list[dict] = []
    for f in ordered:
        cwes = cwe_ids(f.get("cwe"))
        rid = cwes[0] if cwes else UNCLASSIFIED_RULE
        if rid not in index:
            index[rid] = len(rules)
            if cwes:
                name = cwe_name(rid)
                rules.append({
                    "id": rid,
                    "name": re.sub(r"[^A-Za-z0-9]+", "", (name or rid).title()) or rid.replace("-", ""),
                    "shortDescription": {"text": f"{rid}: {name}" if name else rid},
                    "helpUri": f"https://cwe.mitre.org/data/definitions/{rid.split('-')[1]}.html",
                    "properties": {"tags": ["security", f"external/cwe/{rid.lower()}"]},
                })
            else:
                rules.append({"id": rid, "name": "Unclassified",
                              "shortDescription": {"text": "Finding with no CWE classification"},
                              "properties": {"tags": ["security"]}})
        score = cvss_score(f.get("cvss"))
        if score is not None:
            best[rid] = max(best.get(rid, 0.0), score)

        title = one_line(f.get("title")) or "Untitled finding"
        para = first_paragraph(f.get("detail"), 1000)
        sev = severity_of(f)
        res: dict = {
            "ruleId": rid,
            "ruleIndex": index[rid],
            "level": SARIF_LEVEL[sev],
            "message": {"text": f"{title}\n\n{para}" if para else title},
            "properties": {
                "severity": sev,
                "cvss": _s(f.get("cvss")),
                "status": status_of(f),
                "cwe": cwes,
                "root_cause_key": _s(f.get("root_cause_key")),
                "sink": _s(f.get("sink")),
                "evidence_id": _s(f.get("evidence_id")),
                "validated": is_validated(f),
            },
        }
        if score is not None:
            res["properties"]["security-severity"] = f"{score:.1f}"
        locs = parse_location(f.get("location"))
        if locs:
            res["locations"] = locs
        if _s(f.get("fingerprint")):
            res["partialFingerprints"] = {"sonataFingerprint/v1": _s(f.get("fingerprint"))}
        if status_of(f) == "refuted":  # exported for completeness, but must not raise an alert
            res["suppressions"] = [{"kind": "external", "justification": "Refuted during validation"}]
        results.append(res)
    for rid, score in best.items():
        # GitHub code scanning reads the rule's `security-severity` (a string, 0.0–10.0) to rank alerts.
        rules[index[rid]]["properties"]["security-severity"] = f"{score:.1f}"

    p = pentest_summary(pentest)
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": TOOL_NAME, "version": tool_version(),
                                "informationUri": TOOL_URI, "rules": rules}},
            "automationDetails": {"id": f"{TOOL_NAME}/{slugify(p['name'])}/"},
            "originalUriBaseIds": {"%SRCROOT%": {"description": {"text": "The root of the assessed source tree"}}},
            "columnKind": "unicodeCodePoints",
            "results": results,
            "properties": {"pentest": p["name"], "target": p["target_address"], "mode": p["mode"],
                           "generated_at": generated_at or now_iso()},
        }],
    }


def to_sarif(pentest: dict, findings: list[dict], *, generated_at: str | None = None) -> str:
    return json.dumps(to_sarif_doc(pentest, findings, generated_at=generated_at), indent=2, ensure_ascii=False) + "\n"


def render(fmt: str, pentest: dict, findings: list[dict], reports: list[dict] | None = None,
           *, generated_at: str | None = None, loot: list[dict] | None = None, mask_secrets: bool = True) -> str:
    """Dispatch on format name. Raises KeyError for an unknown format.

    ``mask_secrets`` (default on): every RAW loot value (credential / secret / flag — pass ``loot`` with
    revealed values) found in finding text or reporter sections is replaced by ``[loot:<id> masked]`` in every
    format. The loot appendix itself is always redacted."""
    if mask_secrets:
        # credentials the operator wrote into the scope / brief (test accounts) are secrets in an export too
        extra = scope_secret_values(_s(pentest.get("scope")) + "\n" + _s(pentest.get("product")))
        if loot or extra:
            findings = mask_findings(findings, loot, extra)
            reports = mask_reports(reports, loot, extra)
            m = text_masker(loot, extra=extra)
            pentest = {**pentest, "scope": m(_s(pentest.get("scope"))), "product": m(_s(pentest.get("product")))}
    if fmt == "sarif":
        return to_sarif(pentest, findings, generated_at=generated_at)
    if fmt == "json":
        return to_json(pentest, findings, reports, generated_at=generated_at, loot=loot)
    if fmt == "csv":
        return to_csv(findings)
    if fmt == "markdown":
        return to_markdown(pentest, findings, reports, generated_at=generated_at, loot=loot)
    if fmt == "html":
        return to_html(pentest, findings, reports, generated_at=generated_at, loot=loot)
    raise KeyError(fmt)


# ---- run timeline --------------------------------------------------------------------------------

_VERDICTS = ("validated", "refuted", "needs-info")
_TIMELINE_LABEL = {
    "session_spawned": "Session started", "handover": "Handover", "stage_done": "Stage done",
    "finding_recorded": "Finding recorded", "validation_verdict": "Validation verdict", "flag": "Flag",
    "report_written": "Report written", "error": "Error", "session_stopped": "Session stopped",
    "operator_message": "Operator", "operator_question": "Question to operator",
}


def _iso(ts: object) -> str:
    try:
        return datetime.fromtimestamp(float(ts), timezone.utc).isoformat(timespec="seconds")
    except Exception:
        return ""


def build_timeline(events: list[dict]) -> list[dict]:
    """Fold the persisted transcript into the run's chronology: sessions starting and handing over, stages
    finishing, findings and verdicts, flags, errors and what the operator said. Token deltas, tool calls /
    results, usage, model and routine status changes are left out. Each entry:
    `{time, ts, type, session, role, text}` (+ `finding_id`, `severity`, `status` where relevant)."""
    names: dict[str, tuple[str, str]] = {}
    seen: dict[str, str] = {}  # finding id → last status seen
    out: list[dict] = []
    last_err: tuple[str, str] | None = None

    def add(ev: dict, typ: str, text: str, **extra: object) -> None:
        sid = _s(ev.get("session_id"))
        name, role = names.get(sid, (sid[:8], ""))
        out.append({"time": _iso(ev.get("ts")), "ts": ev.get("ts"), "type": typ, "session": name,
                    "role": role, "text": text, **extra})

    for ev in events:
        if not isinstance(ev, dict):
            continue
        kind = ev.get("kind")
        sid = _s(ev.get("session_id"))
        if kind == "spawned":
            names[sid] = (_s(ev.get("name")) or sid[:8], _s(ev.get("role")))
            parent = names.get(_s(ev.get("parent_id")), ("", ""))[0]
            what = _s(ev.get("session_kind")) or "agent"
            text = f"{what} started" + (f" by {parent}" if parent else "")
            if _s(ev.get("model")):
                text += f" on {_s(ev.get('model'))}"
            add(ev, "session_spawned", text)
            if _s(ev.get("handover")):
                add(ev, "handover", one_line(ev.get("handover"), 400), **{"from": parent})
        elif kind == "handoff":
            src = names.get(_s(ev.get("from_id")), (_s(ev.get("from_id"))[:8], ""))[0]
            add(ev, "handover", f"work handed over from {src}" if src else "work handed over", **{"from": src})
        elif kind == "done":
            add(ev, "stage_done", one_line(ev.get("summary"), 400) or "finished")
        elif kind == "finding":
            f = ev.get("finding") if isinstance(ev.get("finding"), dict) else {}
            fid = _s(f.get("id")) or _s(f.get("title"))
            status = status_of(f)
            if seen.get(fid) == status:
                continue  # a re-publish with no change of state
            first = fid not in seen
            seen[fid] = status
            extra = {"finding_id": _s(f.get("id")), "severity": severity_of(f), "status": status}
            title = one_line(f.get("title"), 160) or "untitled finding"
            if first:
                add(ev, "finding_recorded", f"[{severity_of(f)}] {title}", **extra)
            if status in _VERDICTS:
                why = one_line(f.get("gate_reason") or f.get("needs_info_reason"), 240)
                add(ev, "validation_verdict", f"{status}: {title}" + (f" — {why}" if why else ""), **extra)
        elif kind == "flag_gate":
            add(ev, "flag", one_line(f"{_s(ev.get('verdict')) or 'flag'}: {_s(ev.get('flag'))}"
                                     + (f" — {_s(ev.get('reason'))}" if _s(ev.get("reason")) else ""), 400),
                verdict=_s(ev.get("verdict")))
        elif kind == "data":
            entry = ev.get("entry") if isinstance(ev.get("entry"), dict) else {}
            ek = _s(entry.get("kind")).lower()
            if ek == "flag":
                tags = ", ".join(str(t) for t in (entry.get("tags") or []))
                add(ev, "flag", one_line(f"recorded: {_s(entry.get('title'))}" + (f" ({tags})" if tags else ""), 400))
            elif ek == "report":
                add(ev, "report_written", one_line(entry.get("title"), 200) or "report section")
        elif kind == "error":
            msg = one_line(ev.get("message"), 400)
            if last_err == (sid, msg):
                continue
            last_err = (sid, msg)
            add(ev, "error", msg or "error")
        elif kind == "status" and ev.get("state") == "stopped":
            add(ev, "session_stopped", "stopped")
        elif kind == "user_text":
            add(ev, "operator_message", one_line(ev.get("text"), 400))
        elif kind == "ask_user":
            add(ev, "operator_question", one_line(ev.get("question"), 400))
    out.sort(key=lambda e: e["ts"] if isinstance(e["ts"], (int, float)) else 0)  # stable: ties keep order
    return out


def timeline_doc(pentest: dict, events: list[dict], *, generated_at: str | None = None) -> dict:
    """`sonata.timeline/v1`: {schema, generated_at, tool, pentest, counts: {<type>: n}, events: [...]}."""
    tl = build_timeline(events)
    by_type: dict[str, int] = {}
    for e in tl:
        by_type[e["type"]] = by_type.get(e["type"], 0) + 1
    return {"schema": TIMELINE_SCHEMA, "generated_at": generated_at or now_iso(),
            "tool": {"name": TOOL_NAME, "version": tool_version()},
            "pentest": pentest_summary(pentest), "counts": by_type, "events": tl}


def timeline_to_json(pentest: dict, events: list[dict], *, generated_at: str | None = None) -> str:
    return json.dumps(timeline_doc(pentest, events, generated_at=generated_at), indent=2,
                      ensure_ascii=False, default=str) + "\n"


def timeline_to_markdown(pentest: dict, events: list[dict], *, generated_at: str | None = None) -> str:
    doc = timeline_doc(pentest, events, generated_at=generated_at)
    out = [f"# Run timeline — {one_line(doc['pentest']['name'])}", ""]
    tl = doc["events"]
    if not tl:
        return "\n".join(out + ["_No recorded activity yet._", ""])
    out += [f"{len(tl)} events from {tl[0]['time'] or 'unknown'} to {tl[-1]['time'] or 'unknown'} (UTC).", ""]
    day = None
    for e in tl:
        d = e["time"][:10] or "Undated"
        if d != day:
            day = d
            out += ["", f"## {d}", ""]
        who = e["session"] + (f" ({e['role']})" if e["role"] and e["role"] != e["session"] else "")
        clock = e["time"][11:19] or "--:--:--"
        out.append(f"- `{clock}` **{_TIMELINE_LABEL.get(e['type'], e['type'])}** — {who}: {e['text']}")
    out += ["", "---", "", f"_Generated by {TOOL_NAME} {doc['tool']['version']} on {_date(doc['generated_at'])}._", ""]
    return "\n".join(out)
