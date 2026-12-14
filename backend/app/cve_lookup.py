"""CVE lookup for the `cve_lookup` agent tool: NVD CVE API 2.0 + the CISA Known Exploited Vulnerabilities
catalog (+ OSV.dev for package ecosystems), cached locally.

Inputs (one of): a CVE id (or several), a CPE 2.3 string, a product (+ optional vendor / version), or a package
+ ecosystem (OSV). Each CVE comes back with its CVSS (newest metric version available), a short summary, the
CWE ids, the affected product/version ranges from NVD's configurations, a KEV flag (known exploited in the
wild, with the date CISA added it and whether ransomware use is known) and the reference URLs.

Every request goes through research.guarded_request (public internet only, never a target host). NVD calls
respect NVD's rate limits (research.nvd_slot); the optional NVD API key comes from the research settings
(secret store) and is sent only to NVD. Parsed results are cached in the doc store (collection
``research_cache``) for ``cache_ttl_h`` hours (default 24), so repeat questions cost no network.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import time
from typing import Any

from . import research

log = logging.getLogger(__name__)

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
OSV_QUERY_URL = "https://api.osv.dev/v1/query"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/"

CACHE = "research_cache"
CVE_RE = re.compile(r"(?i)\bCVE-\d{4}-\d{4,7}\b")
CPE_RE = re.compile(r"^cpe:2\.3:[aoh*]:[^:\s]+(:[^:\s]*){0,10}$", re.I)
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+\-]{0,80}$")
_PAGE = 200
_MAX_IDS = 10
_SUMMARY_CAP = 500
_REFS_CAP = 6
_RANGES_CAP = 6

# Test seam: wall clock for cache ages.
_now = time.time


class LookupError_(Exception):  # noqa: N801 — model-facing message, not a builtin LookupError
    pass


# ---------------------------------------------------------------------------------------------------------
# Cache
# ---------------------------------------------------------------------------------------------------------
def _key(*parts: Any) -> str:
    return hashlib.sha256(json.dumps(parts, sort_keys=True, default=str).encode()).hexdigest()[:32]


def _cache_get(key: str, ttl_h: float) -> Any:
    if ttl_h <= 0:
        return None
    from .db import db

    try:
        doc = db.get(CACHE, key)
    except Exception:  # noqa: BLE001
        return None
    if not doc or _now() - float(doc.get("fetched_at") or 0) > ttl_h * 3600:
        return None
    return doc.get("data")


def _cache_put(key: str, data: Any, ttl_h: float) -> None:
    if ttl_h <= 0:
        return
    from .db import db

    try:
        db.put(CACHE, key, {"fetched_at": _now(), "data": data})
    except Exception:  # noqa: BLE001 — a cache write failure must not fail the lookup
        log.warning("research cache write failed")


# ---------------------------------------------------------------------------------------------------------
# Versions + NVD parsing (pure)
# ---------------------------------------------------------------------------------------------------------
def _vkey(v: str) -> tuple:
    out: list[tuple[int, Any]] = []
    for part in re.findall(r"\d+|[A-Za-z]+", v or ""):
        out.append((1, int(part)) if part.isdigit() else (0, part.lower()))
    return tuple(out)


def _cmp(a: str, b: str) -> int:
    ka, kb = _vkey(a), _vkey(b)
    return (ka > kb) - (ka < kb)


def _cpe_parts(cpe: str) -> list[str]:
    parts = re.split(r"(?<!\\):", cpe or "")
    return parts + ["*"] * (13 - len(parts))


def _norm_name(s: str) -> str:
    return re.sub(r"[\s\-]+", "_", (s or "").strip().lower())


def range_text(m: dict) -> str:
    p = _cpe_parts(m.get("criteria", ""))
    vendor, product, version = p[3], p[4], p[5]
    bounds = []
    for k, op in (("versionStartIncluding", ">="), ("versionStartExcluding", ">"),
                  ("versionEndIncluding", "<="), ("versionEndExcluding", "<")):
        if m.get(k):
            bounds.append(f"{op}{m[k]}")
    if not bounds and version not in ("*", "-", ""):
        bounds.append(f"={version}")
    return f"{vendor}:{product} " + (" ".join(bounds) if bounds else "(all versions)")


def version_affected(matches: list[dict], product: str, version: str) -> bool | None:
    """Does ``version`` of ``product`` fall in any vulnerable range? None = the CVE names no such product."""
    want = _norm_name(product)
    seen = False
    for m in matches:
        p = _cpe_parts(m.get("criteria", ""))
        if _norm_name(p[4]) != want:
            continue
        seen = True
        exact = p[5]
        bounds = {k: m.get(k) for k in ("versionStartIncluding", "versionStartExcluding", "versionEndIncluding",
                                        "versionEndExcluding") if m.get(k)}
        if not bounds:
            if exact in ("*", ""):
                return True
            if exact != "-" and _cmp(version, exact) == 0:
                return True
            continue
        ok = True
        if bounds.get("versionStartIncluding") and _cmp(version, bounds["versionStartIncluding"]) < 0:
            ok = False
        if bounds.get("versionStartExcluding") and _cmp(version, bounds["versionStartExcluding"]) <= 0:
            ok = False
        if bounds.get("versionEndIncluding") and _cmp(version, bounds["versionEndIncluding"]) > 0:
            ok = False
        if bounds.get("versionEndExcluding") and _cmp(version, bounds["versionEndExcluding"]) >= 0:
            ok = False
        if ok:
            return True
    return False if seen else None


def _cvss(metrics: dict) -> dict | None:
    for key, ver in (("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"),
                     ("cvssMetricV2", "2.0")):
        rows = metrics.get(key) or []
        if not rows:
            continue
        row = next((r for r in rows if r.get("type") == "Primary"), rows[0])
        data = row.get("cvssData") or {}
        sev = data.get("baseSeverity") or row.get("baseSeverity") or ""
        return {"version": ver, "score": data.get("baseScore"), "severity": str(sev).upper(),
                "vector": data.get("vectorString", "")}
    return None


def parse_nvd_item(item: dict) -> dict:
    cve = item.get("cve") or {}
    desc = next((d.get("value", "") for d in cve.get("descriptions") or [] if d.get("lang") == "en"), "")
    cwes: list[str] = []
    for w in cve.get("weaknesses") or []:
        for d in w.get("description") or []:
            v = d.get("value", "")
            if v and v not in cwes:
                cwes.append(v)
    matches: list[dict] = []
    for conf in cve.get("configurations") or []:
        for node in conf.get("nodes") or []:
            for m in node.get("cpeMatch") or []:
                if m.get("vulnerable"):
                    matches.append({k: m[k] for k in ("criteria", "versionStartIncluding", "versionStartExcluding",
                                                       "versionEndIncluding", "versionEndExcluding") if m.get(k)})
    refs = [{"url": r.get("url", ""), "tags": r.get("tags") or []} for r in cve.get("references") or []
            if r.get("url")]
    return {
        "id": cve.get("id", ""),
        "published": str(cve.get("published", ""))[:10],
        "status": cve.get("vulnStatus", ""),
        "summary": desc,
        "cvss": _cvss(cve.get("metrics") or {}),
        "cwes": cwes,
        "matches": matches,
        "references": refs,
        "nvd_kev": ({"date_added": cve.get("cisaExploitAdd"), "name": cve.get("cisaVulnerabilityName")}
                    if cve.get("cisaExploitAdd") else None),
    }


def _ref_priority(r: dict) -> int:
    tags = {t.lower() for t in r.get("tags") or []}
    if "exploit" in tags:
        return 0
    if tags & {"vendor advisory", "patch"}:
        return 1
    if "third party advisory" in tags:
        return 2
    return 3


# ---------------------------------------------------------------------------------------------------------
# Network fetches (cached)
# ---------------------------------------------------------------------------------------------------------
async def _nvd(params: dict, pentest: dict | None, cfg: dict) -> dict:
    """One NVD query → {"total": n, "items": [parsed …]} (cached)."""
    key = _key("nvd", params)
    hit = _cache_get(key, cfg["cache_ttl_h"])
    if hit is not None:
        return hit
    api_key = research.resolved(cfg, "nvd_api_key")
    wait = await research.nvd_slot(bool(api_key))
    if wait:
        raise LookupError_(wait)
    headers = {"Accept": "application/json", **({"apiKey": api_key} if api_key else {})}
    res = await research.guarded_request("GET", NVD_URL, pentest, params=params, headers=headers,
                                         max_bytes=16_000_000)
    if res.status == 404 and "cveId" in params:
        data = {"total": 0, "items": []}
        _cache_put(key, data, cfg["cache_ttl_h"])
        return data
    if res.status in (403, 429, 503):
        raise LookupError_(f"NVD answered HTTP {res.status} (rate limited or unavailable) — retry in a minute"
                           + ("" if api_key else "; an NVD API key in Settings raises the limit"))
    if res.status != 200:
        raise LookupError_(f"NVD answered HTTP {res.status}")
    if res.truncated:
        raise LookupError_("NVD answer too large — narrow the query (add a version or vendor)")
    try:
        doc = res.json()
    except ValueError:
        raise LookupError_("NVD returned an unreadable answer") from None
    items = [parse_nvd_item(v) for v in doc.get("vulnerabilities") or []]
    data = {"total": int(doc.get("totalResults") or len(items)), "items": items}
    _cache_put(key, data, cfg["cache_ttl_h"])
    return data


async def kev_catalog(pentest: dict | None, cfg: dict) -> dict[str, dict] | None:
    """{CVE id: {date_added, ransomware, name, action, due}} from the CISA KEV feed (cached ≥ 12 h). None when
    the feed cannot be fetched (the lookup still answers, with NVD's own KEV markers)."""
    ttl = max(cfg["cache_ttl_h"], 12.0) if cfg["cache_ttl_h"] > 0 else 0.0
    key = _key("kev")
    hit = _cache_get(key, ttl)
    if hit is not None:
        return hit
    try:
        res = await research.guarded_request("GET", KEV_URL, pentest, headers={"Accept": "application/json"},
                                             max_bytes=24_000_000)
        if res.status != 200 or res.truncated:
            return None
        doc = res.json()
    except Exception as exc:  # noqa: BLE001 — KEV is an enrichment; never fail the lookup on it
        log.info("KEV feed unavailable: %s", type(exc).__name__)
        return None
    cat: dict[str, dict] = {}
    for v in doc.get("vulnerabilities") or []:
        cid = str(v.get("cveID") or "").upper()
        if cid:
            cat[cid] = {"date_added": v.get("dateAdded"), "ransomware": v.get("knownRansomwareCampaignUse"),
                        "name": v.get("vulnerabilityName"), "action": v.get("requiredAction"),
                        "due": v.get("dueDate")}
    _cache_put(key, cat, ttl)
    return cat


def _parse_osv(v: dict) -> dict:
    aliases = [a for a in v.get("aliases") or [] if a.upper().startswith("CVE-")]
    ranges: list[str] = []
    for aff in v.get("affected") or []:
        pkg = aff.get("package") or {}
        name = f"{pkg.get('ecosystem', '?')}:{pkg.get('name', '?')}"
        for r in aff.get("ranges") or []:
            evs = r.get("events") or []
            parts = []
            for e in evs:
                if "introduced" in e:
                    parts.append(f">={e['introduced']}")
                if "fixed" in e:
                    parts.append(f"<{e['fixed']} (fixed)")
                if "last_affected" in e:
                    parts.append(f"<={e['last_affected']}")
            if parts:
                ranges.append(f"{name} " + " ".join(parts))
    sev = ""
    for s in v.get("severity") or []:
        if s.get("score"):
            sev = f"{s.get('type', '')} {s['score']}"
            break
    if not sev:
        dbs = v.get("database_specific") or {}
        sev = str(dbs.get("severity") or "")
    return {"id": v.get("id", ""), "aliases": aliases, "summary": v.get("summary") or v.get("details") or "",
            "severity": sev, "ranges": ranges,
            "references": [r.get("url", "") for r in v.get("references") or [] if r.get("url")]}


async def _osv(package: str, ecosystem: str, version: str, pentest: dict | None, cfg: dict) -> list[dict]:
    key = _key("osv", package, ecosystem, version)
    hit = _cache_get(key, cfg["cache_ttl_h"])
    if hit is not None:
        return hit
    body: dict[str, Any] = {"package": {"name": package, "ecosystem": ecosystem}}
    if version:
        body["version"] = version
    res = await research.guarded_request("POST", OSV_QUERY_URL, pentest, json_body=body,
                                         headers={"Accept": "application/json"}, max_bytes=8_000_000)
    if res.status != 200:
        raise LookupError_(f"OSV answered HTTP {res.status}")
    vulns = [_parse_osv(v) for v in (res.json().get("vulns") or [])]
    _cache_put(key, vulns, cfg["cache_ttl_h"])
    return vulns


# ---------------------------------------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------------------------------------
def _kev_for(item: dict, kev: dict[str, dict] | None) -> dict | None:
    k = (kev or {}).get(item["id"].upper())
    if k:
        return k
    if item.get("nvd_kev"):
        return {"date_added": item["nvd_kev"].get("date_added"), "ransomware": None}
    return None


def render_cve(item: dict, kev: dict[str, dict] | None, *, product: str = "", version: str = "") -> str:
    c = item.get("cvss")
    cvss = (f"CVSS {c['version']} {c['score']} {c['severity']}" + (f" ({c['vector']})" if c.get("vector") else "")
            if c else "CVSS n/a")
    k = _kev_for(item, kev)
    kev_txt = (f"KEV: YES (known exploited; added {k.get('date_added') or '?'}"
               + (f", ransomware use: {k['ransomware']}" if k.get("ransomware") else "") + ")") if k else "KEV: no"
    lines = [f"{item['id']} — {cvss} — {kev_txt} — published {item.get('published') or '?'}"
             + (f" [{item['status']}]" if item.get("status") else "")]
    if item.get("cwes"):
        lines.append("  CWE: " + ", ".join(item["cwes"][:4]))
    if product and version:
        hit = version_affected(item.get("matches") or [], product, version)
        lines.append(f"  {product} {version} in an affected range: "
                     + {True: "yes", False: "no (per NVD ranges — check the vendor advisory)", None: "unknown"}[hit])
    summary = re.sub(r"\s+", " ", item.get("summary") or "").strip()
    if summary:
        lines.append("  Summary: " + (summary[:_SUMMARY_CAP] + ("…" if len(summary) > _SUMMARY_CAP else "")))
    ranges = []
    for m in item.get("matches") or []:
        t = range_text(m)
        if t not in ranges:
            ranges.append(t)
    if ranges:
        more = f" (+{len(ranges) - _RANGES_CAP} more)" if len(ranges) > _RANGES_CAP else ""
        lines.append("  Affected: " + "; ".join(ranges[:_RANGES_CAP]) + more)
    refs = sorted(item.get("references") or [], key=_ref_priority)[:_REFS_CAP]
    for r in refs:
        tags = ", ".join(r.get("tags") or [])
        lines.append(f"  ref: {r['url']}" + (f" ({tags})" if tags else ""))
    return "\n".join(lines)


def _rank(item: dict, kev: dict | None) -> tuple:
    c = item.get("cvss") or {}
    score = c.get("score")
    digits = re.sub(r"\D", "", item.get("published") or "")
    return (0 if _kev_for(item, kev) else 1, -(float(score) if isinstance(score, (int, float)) else -1.0),
            -int(digits or 0))


# ---------------------------------------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------------------------------------
def parse_args(args: dict) -> tuple[dict, str | None]:
    """Normalise the tool arguments → (query, error)."""
    a = args if isinstance(args, dict) else {}
    q: dict[str, Any] = {}
    raw_ids = a.get("cve_id") or a.get("cve_ids") or ""
    if isinstance(raw_ids, list):
        raw_ids = " ".join(map(str, raw_ids))
    ids = []
    for m in CVE_RE.findall(str(raw_ids)):
        if m.upper() not in ids:
            ids.append(m.upper())
    if str(raw_ids).strip() and not ids:
        return {}, "ERROR: cve_id must look like CVE-2021-44228"
    q["ids"] = ids[:_MAX_IDS]
    cpe = str(a.get("cpe") or "").strip()
    if cpe and not CPE_RE.match(cpe):
        return {}, "ERROR: cpe must be a CPE 2.3 string, e.g. cpe:2.3:a:apache:http_server:2.4.49"
    q["cpe"] = cpe
    for k in ("product", "vendor", "version", "package", "ecosystem"):
        v = str(a.get(k) or "").strip()
        if v and k != "version" and not _NAME_RE.match(v.replace(" ", "_")):
            return {}, f"ERROR: {k} has unexpected characters"
        if len(v) > 80:
            return {}, f"ERROR: {k} is too long"
        q[k] = v
    try:
        q["limit"] = max(1, min(int(a.get("limit") or 10), 20))
    except (TypeError, ValueError):
        q["limit"] = 10
    q["kev_only"] = str(a.get("kev_only")).strip().lower() in ("1", "true", "yes")
    if not (q["ids"] or q["cpe"] or q["product"] or q["package"]):
        return {}, "ERROR: give a cve_id, a cpe, a product (+ version), or a package + ecosystem"
    if q["package"] and not q["ecosystem"]:
        return {}, "ERROR: package needs an ecosystem (e.g. PyPI, npm, Maven, Go, crates.io, RubyGems, Packagist)"
    return q, None


async def lookup(args: dict, pentest: dict | None) -> str:
    """Run one cve_lookup → plain text (the caller frames it as untrusted data). Raises nothing."""
    q, err = parse_args(args)
    if err:
        return err
    cfg = research.config()
    try:
        return await _lookup(q, pentest, cfg)
    except research.EgressError as exc:
        return f"REFUSED: {exc}"
    except LookupError_ as exc:
        return f"ERROR: cve_lookup: {exc}"
    except Exception as exc:  # noqa: BLE001 — network failure is a normal tool error
        return f"ERROR: cve_lookup failed: {type(exc).__name__}: {str(exc)[:200]}"


async def _lookup(q: dict, pentest: dict | None, cfg: dict) -> str:
    out: list[str] = []
    product, version = q["product"], q["version"]
    if q["package"]:
        vulns = await _osv(q["package"], q["ecosystem"], version, pentest, cfg)
        out.append(f"OSV.dev: {len(vulns)} advisories for {q['ecosystem']}:{q['package']}"
                   + (f" {version}" if version else "") + (" (affecting this version)" if version and vulns else ""))
        for v in vulns[: q["limit"]]:
            out.append(f"{v['id']}" + (f" ({', '.join(v['aliases'])})" if v["aliases"] else "")
                       + (f" — {v['severity']}" if v["severity"] else ""))
            if v["summary"]:
                s = re.sub(r"\s+", " ", v["summary"]).strip()
                out.append("  Summary: " + s[:_SUMMARY_CAP] + ("…" if len(s) > _SUMMARY_CAP else ""))
            if v["ranges"]:
                out.append("  Affected: " + "; ".join(v["ranges"][:_RANGES_CAP]))
            for r in v["references"][:3]:
                out.append(f"  ref: {r}")
        if not (q["ids"] or q["cpe"] or product):
            return "\n".join(out) if vulns else out[0] + "\n(no known advisories)"
        out.append("")

    items: list[dict] = []
    total = 0
    header = ""
    if q["ids"]:
        for cid in q["ids"]:
            data = await _nvd({"cveId": cid}, pentest, cfg)
            items += data["items"]
            if not data["items"]:
                out.append(f"{cid}: not found in NVD")
        total = len(items)
        header = f"NVD: {len(items)} of {len(q['ids'])} CVE id(s) found"
    else:
        if q["cpe"]:
            match = q["cpe"]
            label = q["cpe"]
            if not product:
                p = _cpe_parts(match)
                if p[4] not in ("*", ""):
                    product = p[4]
                if not version and p[5] not in ("*", "-", ""):
                    version = p[5]
        else:
            parts = ["cpe:2.3", "*", _norm_name(q["vendor"]) or "*", _norm_name(product)]
            if version:
                parts.append(version.replace(":", "\\:"))
            match = ":".join(parts)
            label = f"{q['vendor'] + ' ' if q['vendor'] else ''}{product}" + (f" {version}" if version else "")
        data = await _nvd({"virtualMatchString": match, "resultsPerPage": _PAGE}, pentest, cfg)
        total = data["total"]
        items = list(data["items"])
        if total > _PAGE:  # NVD lists oldest first — also take the newest page
            newest = await _nvd({"virtualMatchString": match, "resultsPerPage": _PAGE,
                                 "startIndex": max(0, total - _PAGE)}, pentest, cfg)
            seen = {i["id"] for i in items}
            items += [i for i in newest["items"] if i["id"] not in seen]
        header = f"NVD: {total} CVE(s) match {label}"
    items = [i for i in items if (i.get("status") or "").lower() != "rejected"]
    kev = await kev_catalog(pentest, cfg)
    if q["kev_only"]:
        items = [i for i in items if _kev_for(i, kev)]
    if not q["ids"]:
        items.sort(key=lambda i: _rank(i, kev))
    kev_n = sum(1 for i in items if _kev_for(i, kev))
    shown = items[: q["limit"]]
    header += (f"; {kev_n} known exploited (CISA KEV)" if kev is not None else "; KEV feed unavailable")
    if not q["ids"]:
        header += f"; showing {len(shown)}" + (" (KEV first, then by CVSS)" if shown else "")
        if total > len(shown):
            header += " — narrow with version / vendor / kev_only"
    out.append(header)
    for i in shown:
        out.append(render_cve(i, kev, product=product, version=version))
    return "\n".join(out)
