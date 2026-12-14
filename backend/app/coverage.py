"""COVERAGE GAPS — which security-relevant source files did the engagement actually examine?

code-analysis records ONE `file-index` row (body: TSV `rank<TAB>path<TAB>why`, rank 1–5, 5 = most
security-relevant). A file counts as TOUCHED when any attack-surface / test-plan row, any finding's location
(or sink), or any evidence row mentions its path. Paths are normalized (separators, case, './', quotes,
':line' suffixes) and matched on a path SUFFIX at a '/' boundary, so 'auth/login.py' in a plan touches
'src/auth/login.py'. A bare basename only matches when it is unique in the index.

`compute(base)` → {files: [{path, rank, why, touched_by: [ids]}], gaps: [...high-rank untouched...],
covered: n, total: n, threshold: 4, has_index: bool, index_id}. covered / total count the high-rank (≥ 4)
files only — the number the reporter states ("N of M high-rank files examined").
"""

from __future__ import annotations

import re

HIGH_RANK = 4
INDEX_KIND = "file-index"
# rows whose text can mark a file as touched (data kinds) — the attack-surface / plan rows and evidence
_TOUCH_KINDS = ("surface", "test_plan", "evidence")

_FENCE = re.compile(r"^\s*(```|~~~)")
_SEP_ROW = re.compile(r"^\s*\|?\s*:?-{2,}")
_SPACE_ROW = re.compile(r"^\s*\[?[Rr]?(\d+)(?:\s*/\s*5)?\]?[.):]?\s+(\S+)\s*(.*)$")
# a path-ish token: something with a '/' or '\', or a name with a file extension
_PATH_TOKEN = re.compile(r"[\w.\-~/\\@+]*[/\\][\w.\-~/\\@+]*|[\w\-~@+]+(?:\.[\w\-]+)+")


def normalize_path(p: str) -> str:
    s = str(p or "").strip().strip("`'\"<>()[]{},;").replace("\\", "/")
    s = re.sub(r"(?::\d+(?::\d+)?|#L\d+(?:-L?\d+)?|:\d+-\d+)$", "", s)  # :line / :line:col / #L10-L20
    s = re.sub(r"/{2,}", "/", s)
    while s.startswith("./"):
        s = s[2:]
    return s.strip("/").lower()


def _rank(raw: str) -> int | None:
    m = re.search(r"\d+", raw or "")
    if not m:
        return None
    return max(1, min(5, int(m.group())))


def parse_file_index(body: str) -> list[dict]:
    """Tolerant TSV parse → [{rank, path, why}] (highest rank kept per path, sorted rank desc then path).
    Accepts tabs, markdown-table pipes, or 'rank  path  why' with runs of spaces; skips headers, fences,
    comments and blank lines; clamps rank to 1–5."""
    best: dict[str, dict] = {}
    for line in (body or "").splitlines():
        if not line.strip() or _FENCE.match(line) or line.lstrip().startswith("#") or _SEP_ROW.match(line):
            continue
        if "\t" in line:
            cells = [c.strip() for c in line.split("\t")]
        elif "|" in line:
            cells = [c.strip() for c in line.strip().strip("|").split("|")]
        else:
            m = _SPACE_ROW.match(line)
            cells = [m.group(1), m.group(2), m.group(3)] if m else []
        cells = [c for c in cells if c]  # doubled tabs / empty pipe cells
        if len(cells) < 2:
            continue
        rank = _rank(cells[0])
        path_cell, why = cells[1], " ".join(c for c in cells[2:] if c).strip()
        if rank is None:  # maybe 'path<TAB>rank<TAB>why'
            rank = _rank(cells[1]) if len(cells) > 1 and re.fullmatch(r"\s*\d\s*", cells[1] or "") else None
            path_cell = cells[0]
        if rank is None:
            continue  # header ('rank  path  why') or junk
        path = normalize_path(path_cell)
        if not path or path in ("path", "file"):
            continue
        prev = best.get(path)
        if prev is None or rank > prev["rank"]:
            best[path] = {"rank": rank, "path": path, "why": why}
    return sorted(best.values(), key=lambda r: (-r["rank"], r["path"]))


def path_tokens(text: str) -> set[str]:
    return {normalize_path(t) for t in _PATH_TOKEN.findall(text or "") if normalize_path(t)}


def matches(path: str, token: str, *, unique_basename: bool = True) -> bool:
    """Does a mentioned `token` refer to the indexed `path` (both normalized)? Suffix match at '/' boundaries
    either way; a bare basename (no '/') only when it is unique in the index."""
    if not path or not token:
        return False
    if path == token:
        return True
    if path.endswith("/" + token):
        return "/" in token or unique_basename
    return token.endswith("/" + path)  # an absolute / longer path that ends with the indexed one


def compute_from(index_rows: list[dict], sources: list[tuple[str, str]]) -> dict:
    """Pure core: `sources` = [(item_id, text)] that may mention files."""
    basenames: dict[str, int] = {}
    for r in index_rows:
        b = r["path"].rsplit("/", 1)[-1]
        basenames[b] = basenames.get(b, 0) + 1
    toks = [(sid, path_tokens(text)) for sid, text in sources]
    files = []
    for r in index_rows:
        uniq = basenames.get(r["path"].rsplit("/", 1)[-1], 0) <= 1
        touched = [sid for sid, ts in toks if any(matches(r["path"], t, unique_basename=uniq) for t in ts)]
        files.append({**r, "touched_by": list(dict.fromkeys(touched))})
    high = [f for f in files if f["rank"] >= HIGH_RANK]
    gaps = [f for f in high if not f["touched_by"]]
    return {"files": files, "gaps": gaps, "covered": len(high) - len(gaps), "total": len(high),
            "threshold": HIGH_RANK, "has_index": bool(index_rows)}


def _target_groups(targets: list[str]) -> list[dict]:
    """Normalise to host:port keys, de-duplicate, and fold a bare-IP `ip:port` entry into the HOSTNAME target
    on the same port (an alias). Returns [{display, key, tokens: [host[:port]], aliases: [ip-keys]}]."""
    from . import finding_gate as fg

    parsed = []
    for t in targets:
        host, port, explicit = fg.target_key(t)
        if host:
            parsed.append((str(t).strip(), host, port, explicit))
    groups: dict[str, dict] = {}
    for disp, host, port, explicit in parsed:
        if fg.is_ip_host(host):
            continue
        key = f"{host}:{port}" if port is not None else host
        g = groups.get(key)
        if g is None:
            groups[key] = {"display": disp, "key": key, "tokens": [key if explicit else host], "aliases": [], "port": port}
        elif "://" in disp and "://" not in g["display"]:
            g["display"] = disp
    host_ports = {g["port"] for g in groups.values() if g["port"] is not None}
    for disp, host, port, explicit in parsed:
        if not fg.is_ip_host(host):
            continue
        key = f"{host}:{port}" if port is not None else host
        if port is not None and port in host_ports:
            for g in groups.values():  # alias of every hostname target on that port
                if g["port"] == port:
                    tok = key if explicit else host
                    if tok not in g["tokens"]:
                        g["tokens"].append(tok)
                        g["aliases"].append(key)
            continue
        if key not in groups:
            groups[key] = {"display": disp, "key": key, "tokens": [key if explicit else host], "aliases": [], "port": port}
        elif "://" in disp and "://" not in groups[key]["display"]:
            groups[key]["display"] = disp
    return list(groups.values())


def _mentions(text: object, tokens: list[str]) -> bool:
    t = str(text or "").lower()
    if not t:
        return False
    for tok in tokens:
        if re.search(r"(?<![\w.\-])" + re.escape(tok.lower()) + (r"(?![\w\-]|:\d)" if ":" not in tok else r"(?![\w\-])"), t):
            return True
    return False


def researcher_metas(base: str, pentest_id: str | None, live: list[dict] | None = None) -> list[dict]:
    """Researcher sessions of one pentest: the live AGENT_META rows merged with the transcript's `spawned`
    events (which survive a restart). Per session: the longest handover, the union of handover_refs."""
    from . import transcripts

    merged: dict[str, dict] = {}
    rows = list(live or [])
    try:
        rows += [e for e in transcripts.read_for(transcripts.base_for(pentest_id, base) or base)
                 if e.get("kind") == "spawned"]
    except Exception:  # noqa: BLE001
        pass
    for m in rows:
        sid = str(m.get("session_id") or m.get("id") or m.get("name") or "")
        if not sid or (m.get("pentest_id") and pentest_id and m.get("pentest_id") != pentest_id):
            continue
        cur = merged.setdefault(sid, {"role": m.get("role"), "name": m.get("name") or "", "handover": "", "handover_refs": []})
        if len(str(m.get("handover") or "")) > len(cur["handover"]):
            cur["handover"] = str(m.get("handover") or "")
        cur["handover_refs"] = list(dict.fromkeys([*cur["handover_refs"], *(m.get("handover_refs") or [])]))
    return list(merged.values())


def _is_researcher(m: dict) -> bool:
    role = str(m.get("role") or "")
    return "researcher" in role or "hunter" in role


def per_target(base: str, targets: list[str], agent_metas: list[dict] | None = None) -> list[dict]:
    """A per-target coverage summary for a multi-target engagement: for EACH in-scope target,
    how many surfaces were mapped, researchers assigned, and findings raised/validated/refuted against it,
    plus a status: untested | tested-no-findings | findings.

    Targets are normalised to host:port keys and de-duplicated (the URL spelling is displayed when given); an
    IP:port entry is an ALIAS of the hostname target on the same port (evidence mentioning either counts).
    REFUTED findings are counted separately and never make a target 'findings'. A researcher belongs to a
    target when its name / handover mentions it, else (no direct mention) when a handover ref resolves to a
    data row that does. `agent_metas` = [{role, handover, name, handover_refs}]."""
    from .knowledge import knowledge

    data = knowledge.list_data(base)
    findings = knowledge.list_findings(base)
    by_id = {str(d.get("id")): d for d in data}
    groups = _target_groups(targets)
    # first label of a hostname ("pdf" of pdf.example.local) as a whole word in a researcher NAME
    def _label_hit(name: str, g: dict) -> bool:
        host = g["key"].split(":")[0]
        label = host.split(".")[0]
        return bool(label) and "." in host and re.search(r"(?<![a-z0-9])" + re.escape(label) + r"(?![a-z0-9])", name.lower()) is not None

    def _data_hit(d: dict, tokens: list[str]) -> bool:
        return (_mentions(d.get("title"), tokens) or _mentions((d.get("data") or {}).get("location"), tokens)
                or _mentions(d.get("location"), tokens) or _mentions(d.get("body"), tokens))

    researchers = [m for m in (agent_metas or []) if _is_researcher(m)]
    direct: list[set[int]] = []
    for m in researchers:
        direct.append({i for i, g in enumerate(groups)
                       if _mentions(m.get("handover"), g["tokens"]) or _mentions(m.get("name"), g["tokens"])
                       or _label_hit(str(m.get("name") or ""), g)})
    out: list[dict] = []
    for i, g in enumerate(groups):
        tokens = g["tokens"]
        surfaces = sum(1 for d in data if (d.get("kind") in ("surface", "endpoint", "test_plan")) and _data_hit(d, tokens))
        tfind = [f for f in findings if _mentions(f.get("location"), tokens) or _mentions(f.get("title"), tokens)]
        refuted = sum(1 for f in tfind if (f.get("status") or "").lower() == "refuted")
        live = [f for f in tfind if (f.get("status") or "").lower() != "refuted"]
        validated = sum(1 for f in live if (f.get("status") or "").lower() == "validated")
        n_res = 0
        for m, hit in zip(researchers, direct):
            if i in hit:
                n_res += 1
            elif not hit and any((r in by_id and _data_hit(by_id[r], tokens)) for r in (m.get("handover_refs") or [])):
                n_res += 1
        status = "findings" if live else ("tested-no-findings" if (n_res or surfaces or refuted) else "untested")
        out.append({"target": g["display"], "key": g["key"], "aliases": g["aliases"], "surfaces": surfaces,
                    "researchers": n_res, "findings": len(live), "validated": validated, "refuted": refuted,
                    "status": status})
    return out


def compute(base: str) -> dict:
    from .knowledge import knowledge  # lazy: keep the pure helpers importable alone

    data = knowledge.list_data(base)
    idx = [d for d in data if (d.get("kind") or "") == INDEX_KIND]
    idx.sort(key=lambda d: str(d.get("updated_at") or ""), reverse=True)
    rows = parse_file_index(idx[0].get("body") or "") if idx else []
    sources: list[tuple[str, str]] = []
    for d in data:
        if (d.get("kind") or "") in _TOUCH_KINDS or d.get("section") == "attack-surface":
            loc = (d.get("data") or {}).get("location") or ""
            sources.append((d.get("id") or "", f"{d.get('title', '')}\n{loc}\n{d.get('body', '')}"))
    for f in knowledge.list_findings(base):
        sources.append((f.get("id") or "", f"{f.get('location', '')}\n{f.get('sink', '')}"))
    out = compute_from(rows, sources)
    out["index_id"] = idx[0].get("id") if idx else None
    return out
