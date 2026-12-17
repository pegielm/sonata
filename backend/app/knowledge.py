"""The per-pentest knowledge store — a **file store** under the pentest workspace.

For a local, single-user, human-curated tool whose agents already live on the box, **files win**. Each item is a markdown file with YAML frontmatter, grouped into stage
directories inside the pentest's data dir:

    <workspace>/
      overview/        device/code map     (device-overview, code-analysis)   kind: overview/component/…
      attack-surface/  the test plan        (attack-surface-planner)          kind: test_plan
      findings/        confirmed findings   (vulnerability-researcher)        — severity/cvss/cwe in frontmatter
      validation/      PoC evidence         (validator)                       kind: evidence

The source lives alongside these (at the root, or in ./src). Agents READ prior-stage dirs natively and
WRITE only through the role-gated tools (so writes are structured, role-checked, and stream to the UI).

Design constraints (per review):
  * **read-through** — on-disk edits by the user just appear. Only the *parse* is memoised, keyed on the
    file's (mtime_ns, size) and re-checked by a stat on every read (see `_load`);
  * **per-file try/except** — one malformed file a human saved is skipped, never 500s the whole list;
  * **deterministic filenames** `<kind>-<slug>.md` — a re-run overwrites rather than piling duplicates,
    and the filename stem is the stable item id (so update/delete locate the file directly).
"""

from __future__ import annotations

import copy
import re
import threading
import time
from collections import OrderedDict
from datetime import datetime, timezone
from pathlib import Path

import yaml

from . import finding_gate
from . import fingerprint as _fp

# Stage directories (also the names we must exclude from the "source" listing in the prompt).
SECTION_DIRS = ("overview", "attack-surface", "findings", "validation", "final")
FINDINGS_DIR = "findings"
_SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
# A re-report under the same title: these keep their stored value when the new report leaves them empty …
_REREPORT_KEEP = ("location", "cvss", "cwe", "impact", "reproduction", "poc_path", "mitigation", "evidence_id",
                  "provenance", "gate_reason", "root_cause_key", "sink", "threat_actor", "boundary", "target",
                  "needs_info_reason", "next_step")
# … and these (set only by the validation / review / merge paths) are carried over unchanged.
_REREPORT_CARRY = ("validations", "citation", "held_by", "aliases", "merged_reports")

# A model occasionally leaks its tool-call markup into ONE argument, swallowing the arguments after it, e.g.
#   impact = 'Unauthenticated read ...</impact>\n<parameter name="mitigation">Resolve the path ...'
# (seen in a real run: the finding lost its mitigation and CVSS). Split such a value back into its fields.
_PARAM_LEAK_RE = re.compile(r'</[A-Za-z_][\w-]*>\s*<parameter name="([A-Za-z_][\w-]*)">')
_PARAM_TAIL_RE = re.compile(r'\s*</(?:parameter|[A-Za-z_][\w-]*)>\s*$')


def repair_leaked_params(d: dict) -> dict:
    """Undo leaked `</field>\n<parameter name="other">` markup inside string arguments: the text before the
    first marker stays in its field; each following part goes to the field it names, when that field is empty."""
    if not isinstance(d, dict) or not any(isinstance(v, str) and '<parameter name="' in v for v in d.values()):
        return d
    out = dict(d)
    for k, v in list(d.items()):
        if not isinstance(v, str) or '<parameter name="' not in v:
            continue
        parts = _PARAM_LEAK_RE.split(v)
        if len(parts) < 3:
            continue
        out[k] = parts[0].strip()
        for name, val in zip(parts[1::2], parts[2::2]):
            val = _PARAM_TAIL_RE.sub("", val).strip()
            if name and name != k and not str(out.get(name) or "").strip():
                out[name] = val
    return out

# Where a data `kind` is filed: (section, subfolder). An empty subfolder = the section root (the
# headline docs); detail kinds nest into subfolders so the overview folder reads like a small report:
#   overview/<main overview docs>.md  +  overview/components/  overview/endpoints/  overview/tech/ …
_KIND_PATH = {
    "overview": ("overview", ""),
    "scope": ("overview", ""),
    "note": ("overview", "notes"),
    "component": ("overview", "components"),
    "endpoint": ("overview", "endpoints"),
    "surface": ("overview", "surfaces"),
    "tech": ("overview", "tech"),
    "credential": ("overview", "credentials"),
    "test_plan": ("attack-surface", ""),
    "file-index": ("overview", ""),  # code-analysis's ranked security-relevance index (coverage.py)
    "evidence": ("validation", ""),
    "report": ("final", ""),
}
# Sections that hold data rows (everything except findings), scanned recursively for the subfolders.
_DATA_SECTIONS = ("overview", "attack-surface", "validation", "final")
# Finding fields written only by the skeptic_verdict / retest_verdict tools (agent_verdicts.py).
SKEPTIC_FIELDS = ("skeptic_verdict", "skeptic_reason", "skeptic_citation")
RETEST_FIELDS = ("retest_verdict", "retest_notes", "retest_at", "retest_history")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _write_file(path: Path, text: str) -> None:
    """Create `path`'s directory and write `text`. In a full-control Docker sandbox root inside the container may
    have created that directory / file in the bind-mounted workspace first: on EACCES the workspace is handed
    back to the user running sonata and the write is retried once (sandbox.retry_writable)."""
    from . import sandbox  # lazy (sandbox imports nothing from here)

    def _go() -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    sandbox.retry_writable(path, _go)


def _slug(s: str, cap: int = 60) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", (s or "").lower()).strip("-")
    return (s[:cap].rstrip("-")) or "item"


# A knowledge-store id (`finding-<slug>`, `<kind>-<slug>`, evidence ids …): letters, digits, `_` and `-`
# only — never a path separator or `..`. Ids come from agents and the API, so every lookup that turns an id
# into a file path checks this first (and `_inside` after resolving).
_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,160}$")
_KIND_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,40}$")


def safe_id(item_id: str | None) -> bool:
    return bool(_ID_RE.match(item_id or ""))


def _inside(p: Path, root: Path) -> bool:
    try:
        rp, rr = p.resolve(), root.resolve()
    except (OSError, RuntimeError):
        return False
    return rp == rr or rr in rp.parents


def kind_path(kind: str) -> tuple[str, str]:
    """(section, subfolder) for a data kind."""
    return _KIND_PATH.get((kind or "note").lower(), ("overview", ""))


def section_for_kind(kind: str) -> str:
    return kind_path(kind)[0]


def sections_for_kinds(kinds: list[str]) -> list[str]:
    out: list[str] = []
    for k in kinds:
        sec = FINDINGS_DIR if k == "finding" else section_for_kind(k)
        if sec not in out:
            out.append(sec)
    return out


def _dump(meta: dict, body: str) -> str:
    fm = yaml.safe_dump(meta, sort_keys=False, allow_unicode=True).strip()
    return f"---\n{fm}\n---\n\n{(body or '').strip()}\n"


# ---- parse cache ---------------------------------------------------------------------------------
# Listing re-parsed every markdown file (YAML frontmatter, pure-Python and slow) on every call; the UI
# lists on each tab switch and agents call digest/resolve repeatedly. Cache the PARSE, keyed on the
# file's identity on disk, so the store stays read-through: every call still stats the file, and any
# change to (mtime_ns, size) — a user saving in their editor, a delete, a store write — misses.
#   path → (st_mtime_ns, st_size, parsed)
_CACHE_MAX = 4096
_CACHE: "OrderedDict[str, tuple[int, int, tuple[dict, str] | None]]" = OrderedDict()
_CACHE_LOCK = threading.Lock()
# A file modified this recently is parsed but NOT cached: a second save inside the filesystem's timestamp
# granularity (same size) would be indistinguishable from the cached one. Same rule as git's "racily
# clean" index entries; 2 s covers the coarsest common granularity (FAT).
_RACY_NS = 2_000_000_000


def _invalidate(path: Path) -> None:
    """Drop a file's cached parse — called after every write the store itself makes."""
    with _CACHE_LOCK:
        _CACHE.pop(str(path), None)


def _load(path: Path) -> tuple[dict, str] | None:
    """Parse a frontmatter file → (meta, body), via the (mtime, size)-keyed parse cache. Returns None on
    any malformed file (skip, don't crash). The result is always a private copy — callers mutate `meta`."""
    key = str(path)
    try:
        st = path.stat()
    except OSError:
        with _CACHE_LOCK:
            _CACHE.pop(key, None)  # deleted (or unreadable) — forget it
        return None
    stamp = (st.st_mtime_ns, st.st_size)
    with _CACHE_LOCK:
        hit = _CACHE.get(key)
        if hit is not None and hit[:2] == stamp:
            _CACHE.move_to_end(key)
            return copy.deepcopy(hit[2])
    parsed = _parse(path)
    with _CACHE_LOCK:
        if time.time_ns() - st.st_mtime_ns > _RACY_NS:
            _CACHE[key] = (stamp[0], stamp[1], copy.deepcopy(parsed))
            _CACHE.move_to_end(key)
            while len(_CACHE) > _CACHE_MAX:
                _CACHE.popitem(last=False)
        else:
            _CACHE.pop(key, None)
    return parsed


def _parse(path: Path) -> tuple[dict, str] | None:
    """Uncached read + parse of one frontmatter file."""
    try:
        text = path.read_text(encoding="utf-8")
        if not text.lstrip().startswith("---"):
            return {}, text.strip()
        parts = text.split("---", 2)
        if len(parts) < 3:
            return None
        meta = yaml.safe_load(parts[1]) or {}
        if not isinstance(meta, dict):
            return None
        return meta, parts[2].strip()
    except Exception:
        return None


class FileStore:
    # ---- data rows -----------------------------------------------------
    def write_data(
        self,
        base: str,
        *,
        kind: str,
        title: str,
        body: str = "",
        location: str = "",
        tags: list[str] | None = None,
        source_role: str | None = None,
        source_session_id: str | None = None,
    ) -> dict:
        kind = (kind or "note").strip().lower()
        if not _KIND_RE.match(kind):
            kind = "note"  # never a path fragment: the kind becomes part of the file name
        section, subfolder = kind_path(kind)
        item_id = f"{kind}-{_slug(title)}"
        now = _now()
        created = now
        existing = self._find(base, item_id)
        if existing is not None:
            created = existing.get("created_at", now)  # preserve identity/age across overwrite
        meta = {
            "id": item_id,
            "kind": kind,
            "title": (title or "untitled").strip(),
            "location": (location or "").strip(),
            "tags": tags or [],
            "status": "open",
            "source_role": source_role,
            # which session authored the row (orchestrator finish-digest attribution); kept across overwrite.
            "source_session_id": source_session_id or (existing or {}).get("source_session_id"),
            "created_at": created,
            "updated_at": now,
        }
        d = Path(base) / section / subfolder if subfolder else Path(base) / section
        p = d / f"{item_id}.md"
        _write_file(p, _dump(meta, body))
        _invalidate(p)
        return self._shape_data(meta, body, section, base, p)

    def write_finding(self, base: str, finding: dict) -> dict:
        """Record a finding. Three cases:

        * a NEW vulnerability → a new `finding-<slug(title)>.md`;
        * a RE-REPORT under the same title (same id) → updated in place: fields the new report leaves empty keep
          their value, and the validation state (status, evidence, provenance, the validation trail) survives —
          a re-report used to reset a validated finding to 'open' and drop its evidence;
        * the SAME vulnerability under another title (same bug class at the same endpoint / overlapping
          file:line range, `fingerprint.merge_target`) → MERGED into the existing finding: the report is
          appended to its body, its title becomes an alias, the higher severity wins, the status is kept. The
          returned row is the existing finding's, with `merged_into` set (the agent is told; no second
          finding, so no second validator). Distinct classes on one endpoint (SQLi vs missing auth) never merge.
        """
        finding = repair_leaked_params(finding)
        title = (finding.get("title") or "untitled finding").strip()
        item_id = f"finding-{_slug(title)}"
        now = _now()
        d = Path(base) / FINDINGS_DIR
        existing = self._find(base, item_id)
        if existing is None and not finding.get("_no_merge"):
            try:
                cand = {**finding, "id": item_id, "title": title}
                target, why = _fp.merge_target(cand, self.list_findings(base))
            except Exception:  # noqa: BLE001 — a merge-analysis failure must never lose the finding
                target, why = "", ""
            if target:
                merged = self._merge_finding(base, target, finding, title, why)
                if merged is not None:
                    return merged
        existing = copy.deepcopy(existing) if existing else None
        created = existing.get("created_at", now) if existing else now
        meta = {
            "id": item_id,
            "title": title,
            "severity": (finding.get("severity") or "info").strip().lower(),
            "location": (finding.get("location") or "").strip(),
            "cvss": (finding.get("cvss") or "").strip(),
            "cwe": (finding.get("cwe") or "").strip(),
            "impact": (finding.get("impact") or "").strip(),
            "reproduction": (finding.get("reproduction") or "").strip(),
            "poc_path": (finding.get("poc_path") or "").strip(),
            "mitigation": (finding.get("mitigation") or "").strip(),
            "status": (finding.get("status") or "open").strip().lower(),
            # provenance trail (finding_gate): the evidence row that proves it + the gate's verdict/why.
            "evidence_id": (finding.get("evidence_id") or "").strip(),
            "provenance": (finding.get("provenance") or "").strip(),
            "gate_reason": (finding.get("gate_reason") or "").strip(),
            # optional structured dedup key + filing bar (fingerprint.py) and the reasoned needs-info.
            "root_cause_key": str(finding.get("root_cause_key") or "").strip(),
            "sink": str(finding.get("sink") or "").strip(),
            "threat_actor": str(finding.get("threat_actor") or "").strip(),
            "boundary": str(finding.get("boundary") or "").strip(),
            # the in-scope target this finding is on (UI groups findings per target); defaults to its location.
            "target": str(finding.get("target") or finding.get("location") or "").strip(),
            "needs_info_reason": finding_gate.coerce_needs_info_reason(finding.get("needs_info_reason")),
            "next_step": str(finding.get("next_step") or "").strip(),
            "source_role": finding.get("source_role"),
            # which session authored the finding (orchestrator finish-digest attribution); kept across re-report.
            "source_session_id": finding.get("source_session_id") or (existing or {}).get("source_session_id"),
            "created_at": created,
            "updated_at": now,
        }
        # skeptic + retest trail: set only by their own tools — a re-report of the same finding keeps it.
        for k in SKEPTIC_FIELDS + RETEST_FIELDS:
            v = finding.get(k)
            if v in (None, "", []) and existing:
                v = existing.get(k)
            if v not in (None, "", []):
                meta[k] = v
        if existing:
            # RE-REPORT of the same finding: what the new report leaves empty keeps its value, and the validation
            # state is the validators' (an explicit status in the report still wins).
            for k in _REREPORT_KEEP:
                if meta.get(k) in (None, "") and existing.get(k) not in (None, ""):
                    meta[k] = existing[k]
            if not str(finding.get("status") or "").strip():
                meta["status"] = str(existing.get("status") or "open").strip().lower()
            for k in _REREPORT_CARRY:
                if k not in meta and existing.get(k) not in (None, "", []):
                    meta[k] = existing[k]
        # Deterministic fingerprint + NON-BLOCKING duplicate link: a collision with another existing
        # finding is recorded as `duplicate_of` (surfaced to the agent/UI), never rejected.
        meta["fingerprint"] = _fp.fingerprint(meta["cwe"], meta["root_cause_key"], meta["location"], meta["sink"])
        body = (finding.get("detail") or "").strip()
        if existing and not body:
            loaded = _load(d / f"{item_id}.md")
            body = loaded[1] if loaded else ""
        dup = str(finding.get("duplicate_of") or "").strip()
        # One analysis pass gives both the duplicate link AND the `similar` set (same bug class + file/endpoint)
        # so the UI can offer "related findings" without re-scanning. An explicit duplicate_of still wins.
        try:
            an = _fp.analyze_duplicates(meta, self.list_findings(base), body=body)
            dup = dup or an["duplicate_of"]
            meta["similar"] = [s for s in an["similar"] if s and s != item_id]
        except Exception:
            meta["similar"] = []
        meta["duplicate_of"] = "" if dup == item_id else dup
        p = d / f"{item_id}.md"
        _write_file(p, _dump(meta, body))
        _invalidate(p)
        return self._shape_finding(meta, body, base, p)

    def _merge_finding(self, base: str, target_id: str, finding: dict, title: str, why: str) -> dict | None:
        """Fold a report of the SAME vulnerability into the existing finding `target_id` (see write_finding)."""
        path = self._resolve_finding_path(base, target_id)
        loaded = _load(path) if path is not None else None
        if not loaded:
            return None
        meta, body = copy.deepcopy(loaded[0]), loaded[1]
        now = _now()
        new_sev = (finding.get("severity") or "").strip().lower()
        if _SEV_RANK.get(new_sev, -1) > _SEV_RANK.get(str(meta.get("severity") or "").lower(), -1):
            meta["severity"] = new_sev  # keep the HIGHEST severity reported for the vulnerability
        for k in ("location", "cvss", "cwe", "impact", "reproduction", "mitigation", "poc_path", "sink",
                  "root_cause_key", "threat_actor", "boundary", "target"):
            v = str(finding.get(k) or "").strip()
            if v and not str(meta.get(k) or "").strip():
                meta[k] = v  # fill what the original left empty; never overwrite it
        aliases = meta.get("aliases") if isinstance(meta.get("aliases"), list) else []
        if title != meta.get("title") and title not in aliases:
            aliases.append(title)
        meta["aliases"] = aliases
        reports = meta.get("merged_reports") if isinstance(meta.get("merged_reports"), list) else []
        reports.append({"title": title, "severity": new_sev, "by": finding.get("source_session_id") or "",
                        "role": finding.get("source_role") or "", "at": now, "reason": why})
        meta["merged_reports"] = reports[-20:]
        detail = (finding.get("detail") or "").strip()
        if detail and detail not in body:
            who = " / ".join(x for x in (str(finding.get("source_role") or ""),
                                          str(finding.get("source_session_id") or "")) if x)
            body = (body.rstrip() + f"\n\n---\n**Merged report** — \"{title}\""
                    + (f" ({who})" if who else "") + f", {now}:\n\n" + detail[:4000]).strip()
        meta["fingerprint"] = _fp.fingerprint(meta.get("cwe"), meta.get("root_cause_key"), meta.get("location"),
                                              meta.get("sink"))
        meta["updated_at"] = now
        _write_file(path, _dump(meta, body))
        _invalidate(path)
        row = self._shape_finding(meta, body, base, path)
        row.update(merged_into=meta.get("id"), merged_title=title, merge_reason=why)
        return row

    # ---- updates / deletes (locate the file by id) ---------------------
    def update_data(self, base: str, eid: str, patch: dict) -> dict | None:
        hit = self._locate(base, eid)
        if hit is None:
            return None
        path, (meta, body) = hit
        if "body" in patch and patch["body"] is not None:
            body = patch["body"]
        for f in ("title", "location", "status", "tags"):
            if patch.get(f) is not None:
                meta[f] = patch[f]
        new_kind = patch.get("kind")
        meta["updated_at"] = _now()
        # kind change → move to the new section/subfolder; id stays stable.
        if new_kind and new_kind.lower() != meta.get("kind"):
            meta["kind"] = new_kind.lower()
            new_id = f"{meta['kind']}-{_slug(meta.get('title', ''))}"
            meta["id"] = new_id
            try:
                path.unlink()
            except OSError:
                pass
            _invalidate(path)
            sec, sub = kind_path(meta["kind"])
            nd = Path(base) / sec / sub if sub else Path(base) / sec
            path = nd / f"{new_id}.md"
        _write_file(path, _dump(meta, body))
        _invalidate(path)
        return self._shape_data(meta, body, section_for_kind(meta.get("kind", "note")), base, path)

    def _resolve_finding_path(self, base: str, fid: str) -> Path | None:
        """Locate a finding file from a possibly-loose id — agents often pass the TITLE or an un-prefixed
        slug instead of the canonical `finding-<slug>` id. Try, in order: exact id, finding-<slug(id)>,
        then a title/slug match across all findings."""
        fid = (fid or "").strip()
        d = Path(base) / FINDINGS_DIR
        for cand in (fid, f"finding-{_slug(fid)}" if not fid.startswith("finding-") else fid):
            if not safe_id(cand):
                continue  # a raw id with `/`, `\`, `..` … is never turned into a path
            p = d / f"{cand}.md"
            if p.exists() and _inside(p, d):
                return p
        target = _slug(fid).replace("finding-", "")
        if d.exists():
            for p in d.glob("*.md"):
                loaded = _load(p)
                if loaded and (_slug(loaded[0].get("title", "")) == target or p.stem.replace("finding-", "") == target):
                    return p
            for p in d.glob("*.md"):  # a title the finding was MERGED under (an alias) still resolves to it
                loaded = _load(p)
                aliases = loaded[0].get("aliases") if loaded else None
                if isinstance(aliases, list) and any(_slug(str(a)) == target for a in aliases):
                    return p
        return None

    def update_finding(self, base: str, fid: str, patch: dict) -> dict | None:
        patch = repair_leaked_params(patch)
        path = self._resolve_finding_path(base, fid)
        if path is None or not path.exists():
            return None
        loaded = _load(path)
        if loaded is None:
            return None
        meta, body = loaded
        if patch.get("detail") is not None:
            body = patch["detail"]
        for f in ("title", "severity", "location", "cvss", "cwe", "impact", "reproduction", "poc_path",
                  "mitigation", "status", "evidence_id", "provenance", "gate_reason", "citation",
                  "root_cause_key", "sink", "threat_actor", "boundary", "next_step", "duplicate_of",
                  "held_by", "target"):
            if patch.get(f) is not None:
                meta[f] = (str(patch[f]).strip().lower() if f in ("severity", "status") else patch[f])
        if patch.get("needs_info_reason") is not None:
            meta["needs_info_reason"] = finding_gate.coerce_needs_info_reason(patch["needs_info_reason"])
        # VALIDATION TRAIL: every validator verdict is appended so the UI shows who validated
        # what, when, and with which evidence — not just the latest status. An explicit `validation_entry`
        # wins; otherwise one is synthesized when this patch carries a validation verdict + provenance.
        entry = patch.get("validation_entry")
        if not isinstance(entry, dict) and str(patch.get("status") or "").strip().lower() in (
                "validated", "refuted", finding_gate.NEEDS_INFO) and patch.get("provenance") is not None:
            entry = {"by": patch.get("validated_by") or meta.get("source_session_id") or "",
                     "verdict": str(patch["status"]).strip().lower(),
                     "at": _now(), "evidence": str(patch.get("evidence_id") or "").strip()}
        if isinstance(entry, dict):
            hist = meta.get("validations") if isinstance(meta.get("validations"), list) else []
            meta["validations"] = hist + [entry]
        for f in ("skeptic_verdict", "skeptic_reason", "skeptic_citation", "retest_verdict", "retest_notes",
                  "retest_at"):
            if patch.get(f) is not None:
                meta[f] = patch[f]
        if isinstance(patch.get("retest_entry"), dict):  # append-only retest history
            hist = meta.get("retest_history") if isinstance(meta.get("retest_history"), list) else []
            meta["retest_history"] = hist + [patch["retest_entry"]]
        if meta.get("duplicate_of") and meta.get("duplicate_of") == meta.get("id"):
            meta["duplicate_of"] = ""
        # keep the fingerprint in step with the fields it is derived from (also back-fills old files)
        if any(patch.get(f) is not None for f in ("cwe", "location", "sink", "root_cause_key")) \
                or "fingerprint" not in meta:
            meta["fingerprint"] = _fp.fingerprint(meta.get("cwe"), meta.get("root_cause_key"),
                                                  meta.get("location"), meta.get("sink"))
        meta["updated_at"] = _now()
        _write_file(path, _dump(meta, body))
        _invalidate(path)
        return self._shape_finding(meta, body, base, path)

    def delete_item(self, base: str, item_id: str) -> bool:
        hit = self._locate(base, item_id)
        if hit is None:
            # findings live in their own dir
            if not safe_id(item_id):
                return False
            fp = Path(base) / FINDINGS_DIR / f"{item_id}.md"
            if fp.exists():
                fp.unlink()
                _invalidate(fp)
                return True
            return False
        path, _ = hit
        try:
            path.unlink()
            _invalidate(path)
            return True
        except OSError:
            return False

    # ---- reads ---------------------------------------------------------
    def list_data(self, base: str) -> list[dict]:
        rows: list[dict] = []
        for section in _DATA_SECTIONS:
            rows.extend(self._read_section_data(base, section))
        # `or ""`: a hand-written file can carry `created_at:` with no value (None), and None vs str
        # comparison raised TypeError — which 500'd the whole data list.
        rows.sort(key=lambda r: str(r.get("created_at") or ""), reverse=True)
        return rows

    def list_findings(self, base: str) -> list[dict]:
        out: list[dict] = []
        d = Path(base) / FINDINGS_DIR
        if not d.is_dir():
            return out
        for p in sorted(d.glob("*.md")):
            loaded = _load(p)
            if loaded is None:
                continue
            out.append(self._shape_finding(loaded[0], loaded[1], base, p))
        return out

    def get_finding(self, base: str, fid: str) -> dict | None:
        """One finding by (possibly loose) id — same resolution as update_finding."""
        path = self._resolve_finding_path(base, fid)
        loaded = _load(path) if path is not None else None
        return self._shape_finding(loaded[0], loaded[1], base, path) if loaded else None

    def get_data(self, base: str, eid: str) -> dict | None:
        hit = self._locate(base, eid)
        if hit is None:
            return None
        path, (meta, body) = hit
        return self._shape_data(meta, body, section_for_kind(meta.get("kind", "note")), base, path)

    def _all_items(self, base: str) -> list[dict]:
        return self.list_data(base) + self.list_findings(base)

    def resolve_refs(self, base: str, terms: list[str]) -> list[str]:
        """Map free-text terms (entry ids or titles a parent named when handing off) to entry ids, so a
        spawn can carry the SPECIFIC data passed to a child (vs. all entries of a kind)."""
        want = [t.strip() for t in terms if t and t.strip()]
        if not want:
            return []
        items = self._all_items(base)
        by_id = {it["id"] for it in items}
        out: list[str] = []
        for t in want:
            if t in by_id:
                out.append(t)
                continue
            s = _slug(t)
            hit = next((it["id"] for it in items if _slug(it["title"]) == s), None)
            if hit is None:  # a title the finding was merged under (an alias) or its alias id
                hit = next((it["id"] for it in items for a in (it.get("aliases") or [])
                            if s == _slug(str(a)) or t == f"finding-{_slug(str(a))}"), None)
            if hit is None:
                hit = next((it["id"] for it in items if s and s in _slug(it["title"])), None)
            if hit:
                out.append(hit)
        seen: set[str] = set()
        return [i for i in out if not (i in seen or seen.add(i))]

    def digest_for(self, base: str, ids: list[str], *, body_cap: int = 600) -> str:
        """A digest of exactly the given entry ids (the scoped handover for a child)."""
        idset = set(ids)
        lines: list[str] = []
        for it in self._all_items(base):
            if it["id"] not in idset:
                continue
            kind = it.get("kind") or "finding"
            head = f"- [{kind}] {it['title']}"
            if kind == "finding" or it.get("id"):
                head += f"  (id={it['id']})"
            _p = it.get("abs_path") or it.get("path")
            if _p:
                head += f"  [{_p}]"
            lines.append(head)
            body = (it.get("body") or it.get("detail") or "").strip()
            if body:
                lines.append("    " + (body[:body_cap] + " …" if len(body) > body_cap else body).replace("\n", "\n    "))
        return "\n".join(lines)

    def handover_context(self, base: str, ids: list[str], *, body_cap: int = 400, size_cap: int = 5000) -> str:
        """A STRUCTURED, size-capped scoped handover: the finding ids with their cited location +
        bounded detail/reproduction excerpt + what was already tried (status / evidence_id / gate_reason /
        next_step), the data/note rows (ids + bounded body), so a child relies on THIS instead of re-reading
        the same source files (one file was read by 18 sessions). Falls back to digest_for's layout for any
        non-finding rows."""
        idset = set(ids)
        findings: list[dict] = []
        data: list[dict] = []
        for it in self._all_items(base):
            if it["id"] not in idset:
                continue
            (findings if "severity" in it else data).append(it)
        lines: list[str] = []
        if findings:
            lines.append("FINDINGS handed to you (rely on these before re-reading source):")
            for f in findings:
                lines.append(f"- {f['id']} [{f.get('severity')}] {f.get('title')}"
                             + (f"  @ {f['location']}" if f.get("location") else ""))
                det = (f.get("detail") or "").strip().replace("\n", " ")
                if det:
                    lines.append("    detail: " + (det[:body_cap] + " …" if len(det) > body_cap else det))
                rep = (f.get("reproduction") or "").strip().replace("\n", " ")
                if rep:
                    lines.append("    reproduction: " + (rep[:body_cap] + " …" if len(rep) > body_cap else rep))
                tried = [f"status={f.get('status')}"]
                for k in ("evidence_id", "gate_reason", "needs_info_reason", "next_step"):
                    if f.get(k):
                        tried.append(f"{k}={f[k]}")
                if len(tried) > 1:
                    lines.append("    already tried: " + ", ".join(tried))
        if data:
            lines.append("CONTEXT rows (ids — Read a [path] only if you need the full body):")
            for d in data:
                head = f"- {d['id']} [{d.get('kind')}] {d.get('title')}"
                if d.get("data", {}).get("location"):
                    head += f"  @ {d['data']['location']}"
                _p = d.get("abs_path") or d.get("path")
                if _p:
                    head += f"  [{_p}]"
                lines.append(head)
                body = (d.get("body") or "").strip().replace("\n", " ")
                if body:
                    lines.append("    " + (body[:body_cap] + " …" if len(body) > body_cap else body))
        out = "\n".join(lines)
        return out[:size_cap] + "\n…[handover truncated]" if len(out) > size_cap else out

    def refs_for(self, base: str, kinds: list[str], *, limit: int = 30) -> list[str]:
        """The ids of the upstream entries a role consumes — attached to a spawn so the map edge can
        link to 'the data this child works from' (best-effort navigation, not a strict provenance record)."""
        ids: list[str] = []
        for section in sections_for_kinds(kinds):
            items = self.list_findings(base) if section == FINDINGS_DIR else self._read_section_data(base, section)
            for it in items:
                if it.get("id"):
                    ids.append(it["id"])
                if len(ids) >= limit:
                    return ids
        return ids

    def digest(self, base: str, kinds: list[str], *, limit: int = 60, body_cap: int = 500,
               index_only: bool = False) -> str:
        """Bounded text digest of the upstream sections a role consumes — folded into its kickoff
        context. This is the RELIABLE handoff (the files are for the human); each line names the entry's
        on-disk path so an agent that wants the full content can Read that exact path (no globbing).
        Finding lines carry ids so a validator can reference them.

        `index_only=True` emits the INDEX only — one line per entry (kind, title, id, path) with NO
        bodies. That is the default for an UNSCOPED handover: inlining up to `limit` bodies cost ~30 KB
        of mostly-irrelevant prose per child, which is both a token bill and (per context-rot research)
        active distractor injection that degrades the model on its real task. The store is files on disk
        and every agent has Read, so the index + path lets it pull just the few entries it actually needs
        (just-in-time retrieval). A SCOPED handover still inlines bodies — see `digest_for`."""
        sections = sections_for_kinds(kinds)
        lines: list[str] = []
        count = 0
        for section in sections:
            if section == FINDINGS_DIR:
                items = self.list_findings(base)
            else:
                items = self._read_section_data(base, section)
            for it in items:
                if count >= limit:
                    break
                count += 1
                _p = it.get("abs_path") or it.get("path")  # absolute so it reads regardless of agent cwd
                where = f"  [{_p}]" if _p else ""
                if section == FINDINGS_DIR:
                    lines.append(
                        f"- [finding] {it['title']}  (id={it['id']}, severity={it['severity']}"
                        f"{', ' + it['location'] if it.get('location') else ''}){where}"
                    )
                    detail = (it.get("detail") or "").strip()
                else:
                    head = f"- [{it['kind']}] {it['title']}"
                    if it.get("data", {}).get("location"):
                        head += f"  @ {it['data']['location']}"
                    lines.append(head + where)
                    detail = (it.get("body") or "").strip()
                if detail and not index_only:
                    if len(detail) > body_cap:
                        detail = detail[:body_cap] + " …"
                    lines.append("    " + detail.replace("\n", "\n    "))
        return "\n".join(lines)

    def clear(self, base: str, *, only_managed: bool) -> None:
        """Remove the stage dirs. Guarded: only when the base is an app-owned workspace
        (`.pentests/<id>`), never a user's working dir — we must not delete their files."""
        if not only_managed:
            return
        import shutil

        for section in SECTION_DIRS:
            p = Path(base) / section
            if p.is_dir():
                shutil.rmtree(p, ignore_errors=True)

    # ---- internals -----------------------------------------------------
    def _read_section_data(self, base: str, section: str) -> list[dict]:
        out: list[dict] = []
        d = Path(base) / section
        if not d.is_dir():
            return out
        for p in sorted(d.rglob("*.md")):  # recursive: section root + kind subfolders
            loaded = _load(p)
            if loaded is None:
                continue
            out.append(self._shape_data(loaded[0], loaded[1], section, base, p))
        return out

    def _locate(self, base: str, item_id: str) -> tuple[Path, tuple[dict, str]] | None:
        # files may live in a kind subfolder, so search recursively within the data sections.
        if not safe_id(item_id):
            return None
        for section in _DATA_SECTIONS:
            for p in (Path(base) / section).rglob(f"{item_id}.md"):
                loaded = _load(p)
                if loaded is not None:
                    return p, loaded
        return None

    def _find(self, base: str, item_id: str) -> dict | None:
        hit = self._locate(base, item_id)
        if hit:
            return hit[1][0]
        if not safe_id(item_id):
            return None
        fp = Path(base) / FINDINGS_DIR / f"{item_id}.md"
        if fp.exists():
            loaded = _load(fp)
            if loaded:
                return loaded[0]
        return None

    def read_body(self, base: str, item_id: str) -> str | None:
        """The markdown BODY of a data/evidence row by id — used by the finding_gate to inspect the captured
        target output a validator linked. Tolerant of a loose id: agents often pass the evidence row's TITLE
        or an un-prefixed slug instead of the canonical `<kind>-<slug>` id, so fall back to a slug/title
        scan across the data sections. Returns None if nothing matches (→ the gate treats it as no proof)."""
        iid = (item_id or "").strip()
        if not iid:
            return None
        hit = self._locate(base, iid)
        if hit is not None:
            return hit[1][1]
        want = _slug(iid)
        for section in _DATA_SECTIONS:
            for p in (Path(base) / section).rglob("*.md"):
                loaded = _load(p)
                if loaded and (
                    _slug(loaded[0].get("id", "")) == want
                    or _slug(loaded[0].get("title", "")) == want
                    or p.stem == iid
                ):
                    return loaded[1]
        return None

    def _paths(self, base: str, path: Path | None) -> dict:
        """The on-disk location of an entry, surfaced so the UI can show it + link to open it.
        `path` (workspace-relative, e.g. outputs/overview/components/x.md) and `abs_path`."""
        if path is None:
            return {"path": None, "abs_path": None}
        workspace = Path(base).parent  # base is <workspace>/outputs
        try:
            rel = str(Path(path).resolve().relative_to(workspace.resolve())).replace("\\", "/")
        except Exception:
            rel = str(path)
        abs_p = Path(path).resolve()
        # a store file that resolves outside the workspace (a planted symlink) is never linked for opening
        return {"path": rel, "abs_path": str(abs_p) if _inside(abs_p, workspace) else None}

    def _shape_data(self, meta: dict, body: str, section: str, base: str = "", path: Path | None = None) -> dict:
        return {
            "id": meta.get("id"),
            "kind": meta.get("kind", "note"),
            "title": meta.get("title", "untitled"),
            "body": body,
            "data": {"location": meta.get("location")} if meta.get("location") else {},
            "tags": meta.get("tags") or [],
            "refs": meta.get("refs") or [],
            "source_role": meta.get("source_role"),
            "source_session_id": meta.get("source_session_id"),
            "status": meta.get("status", "open"),
            "section": section,
            "created_at": meta.get("created_at"),
            "updated_at": meta.get("updated_at"),
            **self._paths(base, path),
        }

    def _poc_abs(self, base: str, poc: str) -> str | None:
        """Resolve a finding's PoC path (workspace-relative, e.g. outputs/validation/x.py) to an absolute
        path the UI can open (a vscode:// link). None if no PoC — or if the agent-supplied path resolves
        OUTSIDE the workspace: the UI never links to arbitrary host files."""
        poc = (poc or "").strip()
        if not poc:
            return None
        workspace = Path(base).parent  # base is <workspace>/outputs
        p = Path(poc)
        try:
            rp = (p if p.is_absolute() else workspace / p).resolve()
        except (OSError, RuntimeError, ValueError):
            return None
        return str(rp) if _inside(rp, workspace) else None

    def _shape_finding(self, meta: dict, body: str, base: str = "", path: Path | None = None) -> dict:
        return {
            "id": meta.get("id"),
            "title": meta.get("title", "untitled finding"),
            "severity": meta.get("severity", "info"),
            "location": meta.get("location", ""),
            "detail": body,
            "impact": meta.get("impact", ""),
            "reproduction": meta.get("reproduction", ""),
            "poc_path": meta.get("poc_path", ""),
            "poc_abs_path": self._poc_abs(base, meta.get("poc_path", "")),
            "mitigation": meta.get("mitigation", ""),
            "cvss": meta.get("cvss", ""),
            "cwe": meta.get("cwe", ""),
            "status": meta.get("status", "open"),
            # provenance trail written by the finding_gate (validation moat) — surfaced to UI + reporter.
            "evidence_id": meta.get("evidence_id", ""),
            "provenance": meta.get("provenance", ""),
            "gate_reason": meta.get("gate_reason", ""),
            # optional structured fields — absent in files that pre-date them → "".
            "root_cause_key": meta.get("root_cause_key") or "",
            "sink": meta.get("sink") or "",
            "threat_actor": meta.get("threat_actor") or "",
            "boundary": meta.get("boundary") or "",
            "fingerprint": meta.get("fingerprint") or "",
            "duplicate_of": meta.get("duplicate_of") or "",
            # related findings (same bug class + file/endpoint) and the per-verdict validation trail (UI).
            "similar": meta.get("similar") if isinstance(meta.get("similar"), list) else [],
            "validations": meta.get("validations") if isinstance(meta.get("validations"), list) else [],
            "held_by": meta.get("held_by") or "",     # session currently working this finding (if any)
            # other titles the SAME vulnerability was reported under (merged at report time) + those reports.
            "aliases": meta.get("aliases") if isinstance(meta.get("aliases"), list) else [],
            "merged_reports": meta.get("merged_reports") if isinstance(meta.get("merged_reports"), list) else [],
            "target": meta.get("target") or "",       # the in-scope target this finding is on
            "needs_info_reason": meta.get("needs_info_reason") or "",
            "next_step": meta.get("next_step") or "",
            # skeptic stage (survives / doubtful / refuted) + retest trail — absent on older files → "" / [].
            "skeptic_verdict": meta.get("skeptic_verdict") or "",
            "skeptic_reason": meta.get("skeptic_reason") or "",
            "skeptic_citation": meta.get("skeptic_citation") or "",
            "retest_verdict": meta.get("retest_verdict") or "",
            "retest_notes": meta.get("retest_notes") or "",
            "retest_at": meta.get("retest_at") or "",
            "retest_history": meta.get("retest_history") if isinstance(meta.get("retest_history"), list) else [],
            "source_role": meta.get("source_role"),
            "source_session_id": meta.get("source_session_id"),
            "created_at": meta.get("created_at"),
            "updated_at": meta.get("updated_at"),
            **self._paths(base, path),
        }


knowledge = FileStore()
