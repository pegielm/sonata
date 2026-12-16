"""Deterministic finding fingerprints for dedup (pure helpers — no I/O, no app imports).

Two findings describe the same bug when they share a bug class, a source file and a sink. Titles drift
between agents ("SQLi in login" vs "Login query is injectable"), so title-slug ids cannot dedup; a
fingerprint over the STRUCTURED fields can. The key is

    sha256( bug-class | file | sink )[:16]

  * bug-class — the CWE id when one was given (`CWE-89` == `cwe-89` == `89`), else the last segment of the
    `root_cause_key` convention `component:function:bug-class`;
  * file      — the finding's `location` with the line number / range stripped (line numbers shift between
    agents reading the same code);
  * sink      — the dangerous operation, case/whitespace-normalized (kept verbatim otherwise: it is what
    tells two bugs in one file apart).

A finding with no bug class, or with neither a file nor a sink, gets NO fingerprint ("") — hashing blanks
would make every sparse finding collide with every other.
"""

from __future__ import annotations

import hashlib
import re

FINGERPRINT_LEN = 16
_UNKNOWN = {"", "unknown", "n/a", "na", "none", "null", "-", "tbd", "?"}


def _norm(text: str | None) -> str:
    """Lower-case, forward slashes, whitespace collapsed."""
    return re.sub(r"\s+", " ", str(text or "").replace("\\", "/")).strip().lower()


def normalize_cwe(cwe: str | None) -> str:
    """'CWE-89' / 'cwe 89' / '89' / 'CWE-89: SQL Injection' → 'cwe-89'; unknown/blank → ''."""
    c = _norm(cwe)
    if c in _UNKNOWN:
        return ""
    m = re.search(r"cwe[\s_:-]*(\d+)", c) or re.fullmatch(r"(\d+)", c)
    return f"cwe-{int(m.group(1))}" if m else ""


def normalize_root_cause_key(key: str | None) -> str:
    """`component:function:bug-class`, case-insensitive, whitespace around the colons ignored."""
    k = _norm(key)
    if k in _UNKNOWN:
        return ""
    return ":".join(p.strip() for p in k.split(":")).strip(":")


def bug_class(cwe: str | None, root_cause_key: str | None = None) -> str:
    """The CWE if given, else the last segment of a well-formed root_cause_key, else ''."""
    c = normalize_cwe(cwe)
    if c:
        return c
    parts = [p for p in normalize_root_cause_key(root_cause_key).split(":") if p]
    return parts[-1] if len(parts) >= 2 else ""


def file_of(location: str | None) -> str:
    """The file part of the FIRST cited location, without line numbers:
    'src/App.py:120-140, src/x.py:3' → 'src/app.py'; './src/app.py (login)' → 'src/app.py'."""
    loc = re.split(r"[,;(]", str(location or ""))[0]
    loc = _norm(loc)
    loc = re.sub(r"(:\d[\d\-:,l ]*|#l?\d.*| lines? \d.*)$", "", loc).strip()
    return re.sub(r"^(\./)+", "", loc)


_METHOD_PATH = re.compile(r"^(?:get|post|put|patch|delete|head|options|trace)\s+(\S+)")


def endpoint_of(location: str | None) -> str:
    """For a WEB finding — a location that STARTS with a URL, `METHOD /path` or `/path` — the endpoint as
    `host[:port]/path` (or `/path`): lower-cased, no query/fragment, no trailing slash, and none of the free text
    agents append ('… - file parameter', '(query parameter: host)'). '' for a source-file location.

    Black-box findings have no file, and their `sink` is free text ('eval()' vs 'Python eval on expr'), so two
    hunters filing the same bug on the same endpoint would never share a fingerprint without this
    normalization."""
    first = _norm(re.split(r"[,;(]", str(location or ""))[0])
    m = _METHOD_PATH.match(first)
    if m:
        first = m.group(1)
    tok = first.split(" ")[0] if first else ""
    if tok.startswith(("http://", "https://")):
        tok = tok.split("://", 1)[1]
    elif not tok.startswith("/"):
        return ""
    tok = re.split(r"[?#]", tok)[0].rstrip("/")
    return tok or "/"


def normalize_sink(sink: str | None) -> str:
    s = _norm(sink)
    return "" if s in _UNKNOWN else re.sub(r"^(\./)+", "", s)


def fingerprint(cwe: str | None = "", root_cause_key: str | None = "", location: str | None = "",
                sink: str | None = "") -> str:
    """16 hex chars, or '' when there is not enough structure to fingerprint safely."""
    cls = bug_class(cwe, root_cause_key)
    ep = endpoint_of(location)
    if cls and ep:  # web finding: bug class + endpoint (the free-text sink would split one bug into many)
        return hashlib.sha256("|".join((cls, "endpoint", ep)).encode("utf-8")).hexdigest()[:FINGERPRINT_LEN]
    f, s = file_of(location), normalize_sink(sink)
    if not cls or not (f or s):
        return ""
    return hashlib.sha256("|".join((cls, f, s)).encode("utf-8")).hexdigest()[:FINGERPRINT_LEN]


def fingerprint_of(finding: dict) -> str:
    """A finding's fingerprint: the stored one, else computed from its fields (files that pre-date the
    field still participate in dedup)."""
    stored = str(finding.get("fingerprint") or "").strip().lower()
    return stored or fingerprint(finding.get("cwe"), finding.get("root_cause_key"),
                                 finding.get("location"), finding.get("sink"))


def _exact_duplicate(candidate: dict, existing: list[dict]) -> str | None:
    cid = candidate.get("id")
    fp = fingerprint_of(candidate)
    rck = normalize_root_cause_key(candidate.get("root_cause_key"))
    if not fp and not rck:
        return None
    hits: list[dict] = []
    for f in existing:
        fid = f.get("id")
        if not fid or fid == cid:
            continue
        if (fp and fingerprint_of(f) == fp) or (rck and normalize_root_cause_key(f.get("root_cause_key")) == rck):
            hits.append(f)
    return _prefer_original(hits)


def _prefer_original(hits: list[dict]) -> str | None:
    if not hits:
        return None
    originals = [f for f in hits if not str(f.get("duplicate_of") or "").strip()]
    return (originals or hits)[0]["id"]


# ---- secondary similarity key (same bug, different free-text sink wording) ----------------------------
# The same bug is often filed twice — same CWE, same file, the sink worded differently
# ("cursor.execute with f-string in login()" vs "SQL built via f-string passed to cursor.execute"). The
# primary fingerprint hashes the sink verbatim, so it never collides. The secondary key is
# (bug class, file or endpoint, function/route when known); a candidate sharing it is SIMILAR (surfaced), and a
# DUPLICATE only when the sink texts are a near match too — two distinct sinks in one file stay distinct.

SINK_SIMILARITY_THRESHOLD = 0.6
_SINK_STOP = frozenset("""a an the of in on at to into via with by from for and or is are be was using used use
passed pass passes built build builds called call calls through user input value param parameter unsanitized
unsanitised untrusted directly raw sink function method line file code query string""".split())
# the function a sink sits IN ('… in login()', 'def login(', 'handler reset_password()') — not the sink call itself
_FUNC_IN_TEXT = re.compile(r"\b(?:def|function|func|method|handler|in)\s+`?([A-Za-z_][\w.]*)\s*\(", re.I)
_ROUTE_IN_TEXT = re.compile(r"(?:^|[\s`'\"(])(/[\w\-./{}<>:%]*[\w}>])")
_DUP_OF = re.compile(r"(?i)\bduplicate\s+of\s*:?\s*[`'\"\[(]?\s*([a-z0-9][\w.\-]*[a-z0-9])")


def _tokens(text: str | None) -> set[str]:
    toks = re.findall(r"[a-z0-9_]+", _norm(text).replace(".", " ").replace("-", " "))
    return {t for t in toks if t not in _SINK_STOP and len(t) > 1}


def sink_similarity(a: str | None, b: str | None) -> float:
    """Token-set similarity of two free-text sinks in [0, 1]: |A∩B| / min(|A|, |B|) over normalised tokens
    (stop words dropped). 0 when either side has no tokens or fewer than two tokens are shared."""
    ta, tb = _tokens(a), _tokens(b)
    if not ta or not tb:
        return 0.0
    shared = len(ta & tb)
    if shared < 2 and min(len(ta), len(tb)) > 1:
        return 0.0
    return shared / min(len(ta), len(tb))


def function_of(finding: dict) -> str:
    """The function / handler a finding names: the middle segment of `component:function:bug-class`, else a
    `name()` in the location or sink. Lower-cased; '' when none."""
    parts = [p for p in normalize_root_cause_key(finding.get("root_cause_key")).split(":") if p]
    if len(parts) >= 3:
        return parts[-2]
    loc = str(finding.get("location") or "").strip()
    m = re.search(r"\(\s*(?:in\s+|function\s+|def\s+)?([A-Za-z_]\w*)(?:\(\))?\s*\)\s*$", loc)  # 'app.py:12 (login)'
    if m:
        return m.group(1).lower()
    for txt in (loc, str(finding.get("sink") or "")):
        m = _FUNC_IN_TEXT.search(txt)  # 'in login()', 'def login(', 'handler reset_password()'
        if m:
            return m.group(1).split(".")[-1].lower()
    return ""


def route_of(finding: dict) -> str:
    """An HTTP route a finding names (its endpoint, else a '/path' in its sink), '' when none."""
    ep = endpoint_of(finding.get("location"))
    if ep:
        return ep.split("/", 1)[1] if not ep.startswith("/") and "/" in ep else ep
    m = _ROUTE_IN_TEXT.search(str(finding.get("sink") or ""))
    return m.group(1).lower().rstrip("/") if m and not re.search(r"\.\w{1,5}$", m.group(1)) else ""


def similarity_key(finding: dict) -> tuple[str, str, str]:
    """(bug class, file or endpoint, function or route) — the secondary dedup key. ('', …) = not keyable."""
    cls = bug_class(finding.get("cwe"), finding.get("root_cause_key"))
    ep = endpoint_of(finding.get("location"))
    if ep:  # web finding: the endpoint IS the route
        return cls, ep, function_of(finding)
    return cls, file_of(finding.get("location")), function_of(finding) or route_of(finding)


def _same_place(a: tuple[str, str, str], b: tuple[str, str, str]) -> bool:
    """Same bug class and file/endpoint; the function/route must agree when BOTH name one."""
    if not a[0] or not a[1] or a[0] != b[0] or a[1] != b[1]:
        return False
    return not (a[2] and b[2] and a[2] != b[2])


def explicit_duplicate_of(candidate: dict, existing_ids: list[str] | set[str] | None = None, body: str = "") -> str:
    """A "duplicate of <finding-id>" written in the title / location / sink / detail / body → that id ('' when
    none). The id must be a known finding id (when ``existing_ids`` is given) or look like one ('finding-…')."""
    known = {str(i) for i in (existing_ids or [])}
    for txt in (candidate.get("title"), candidate.get("location"), candidate.get("sink"), candidate.get("detail"),
                body):
        for m in _DUP_OF.finditer(str(txt or "")):
            fid = m.group(1).lower() if m.group(1).lower().startswith("finding-") else m.group(1)
            if fid == candidate.get("id"):
                continue
            if fid in known or (not known and fid.startswith("finding-")):
                return fid
            for k in known:  # case-insensitive match on a known id
                if k.lower() == fid.lower():
                    return k
    return ""


def analyze_duplicates(candidate: dict, existing: list[dict], body: str = "") -> dict:
    """Pure dedup analysis for the recording path. Returns::

        {"duplicate_of": "<finding-id>" | "",      # explicit link, else primary fingerprint / root_cause_key,
                                                   # else secondary key + sink near-match
         "similar": ["<finding-id>", …],           # same bug class + file/endpoint (+ function/route when both
                                                   # name one) — candidates for the operator/agent to look at
         "reason": "explicit" | "fingerprint" | "near-match" | ""}

    Never merges two DIFFERENT functions/routes in one file, and never two sinks whose wording is not a near
    match (`sink_similarity` < SINK_SIMILARITY_THRESHOLD) — those stay distinct, only `similar`."""
    cid = candidate.get("id")
    others = [f for f in existing or [] if f.get("id") and f.get("id") != cid]
    out: dict = {"duplicate_of": "", "similar": [], "reason": ""}
    explicit = explicit_duplicate_of(candidate, [f["id"] for f in others], body=body)
    if explicit:
        out.update(duplicate_of=explicit, reason="explicit")
    else:
        exact = _exact_duplicate(candidate, others)
        if exact:
            out.update(duplicate_of=exact, reason="fingerprint")
    key = similarity_key(candidate)
    near: list[dict] = []
    for f in others:
        if not _same_place(key, similarity_key(f)):
            continue
        out["similar"].append(f["id"])
        fk = similarity_key(f)
        same_fn = bool(key[2] and fk[2] and key[2] == fk[2])
        if sink_similarity(candidate.get("sink") or candidate.get("title"), f.get("sink") or f.get("title")) \
                >= SINK_SIMILARITY_THRESHOLD or (same_fn and sink_similarity(candidate.get("title"), f.get("title"))
                                                 >= SINK_SIMILARITY_THRESHOLD):
            near.append(f)
    if not out["duplicate_of"] and near:
        out.update(duplicate_of=_prefer_original(near) or "", reason="near-match")
    if out["duplicate_of"] in out["similar"]:
        out["similar"].remove(out["duplicate_of"])
    return out


# ---- report-time MERGE (same vulnerability reported twice) -------------------------------------------------
# `analyze_duplicates` only LINKS a duplicate (duplicate_of) — both findings stay, both get validated. A real run
# filed "/whoami accepts forged unsigned/wrong-key JWTs …" and "/whoami trusts unverified JWT claims as identity …"
# (same CWE-347, same `app.py:29-34`, same jwt.decode at line 33) and validated each separately; their free-text
# root_cause_keys ('whoami:jwt_decode:…' vs 'app:whoami:…') named different "functions", so even the near-match
# missed. The merge key is structural: the SAME bug class at the SAME place —
#   * web: the same endpoint (method-insensitive path, `endpoint_of`);
#   * source: the same file with overlapping line ranges (the first cited `file:line[-line]`);
# and, when both name a sink line, the SAME sink line. Different classes never merge (SQLi vs missing auth on
# /login stay two findings), nor do two sinks at different lines of one file.

_FILE_LINES = re.compile(r"([\w.\-/\\]+\.[a-z0-9]{1,6}):(\d+)(?:\s*[-–]\s*(\d+))?", re.I)
_SINK_LINE_IN_LOC = re.compile(r"\b(?:sink|at|line)\s+(?:(?:at|line)\s+)?(?:[\w.\-/\\]+\.[a-z0-9]{1,6}:)?(\d+)\b", re.I)


def location_lines(location: str | None) -> tuple[str, int, int] | None:
    """The FIRST `file:line` / `file:start-end` cited in a location → (normalised file, start, end); None when the
    location has no line-qualified file."""
    m = _FILE_LINES.search(str(location or ""))
    if not m:
        return None
    a = int(m.group(2))
    b = int(m.group(3)) if m.group(3) else a
    return file_of(m.group(1)), min(a, b), max(a, b)


def sink_line(finding: dict) -> int | None:
    """The sink's line: a `file:N` in the sink field, else 'sink at app.py:41' / 'at line 33' in the location."""
    m = _FILE_LINES.search(str(finding.get("sink") or ""))
    if m:
        return int(m.group(2))
    m = _SINK_LINE_IN_LOC.search(str(finding.get("location") or ""))
    return int(m.group(1)) if m else None


# CWE FAMILIES for the merge: agents file one bug under sibling CWEs (an admin export without a role check as
# CWE-284 by one agent and CWE-862 by another; an invoice IDOR as 639 / 284 / 862 / 863). The merge compares the
# family; everything not listed is its own family. (Missing AUTHENTICATION — 306 — is deliberately not in the
# access-control family: "no login at all" and "logged in as the wrong user" are different bugs.)
_CWE_FAMILIES: dict[str, tuple[int, ...]] = {
    "access-control": (284, 285, 639, 862, 863, 566, 425, 732, 269, 266),
    "xss": (79, 80, 83, 85, 87),
    "sql-injection": (89, 564),
    "command-injection": (77, 78, 88),
    "code-injection": (94, 95, 1336, 917),
    "path-traversal": (22, 23, 35, 36, 73),
    "hard-coded-secret": (798, 321, 259, 547),
    "info-disclosure": (200, 209, 497, 215, 532, 538),
    "weak-password-storage": (916, 328, 759, 760),
    "brute-force": (307, 799),
    "session": (613, 384),
}
_FAMILY_OF = {f"cwe-{n}": fam for fam, nums in _CWE_FAMILIES.items() for n in nums}


def class_family(cwe: str | None, root_cause_key: str | None = None) -> str:
    """The merge family of a finding's bug class ('' when it has none)."""
    cls = bug_class(cwe, root_cause_key)
    return _FAMILY_OF.get(cls, cls)


# id-like path segments: /invoices/7 == /invoices/<inv_id> == /invoices/{id} == /invoices/:id
_ID_SEGMENT = re.compile(r"^(?:\d+|[0-9a-f]{8,}|[0-9a-f]{8}-[0-9a-f-]{27,}|<[^/>]*>|\{[^/}]*\}|:[a-z_]\w*|\$\w+|\*)$",
                         re.I)
_URL_IN_TEXT = re.compile(r"https?://([^/\s?#'\")\],;]+)(/[^\s?#'\")\],;]*)?", re.I)
_METHOD_ROUTE = re.compile(r"\b(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(/[\w\-./{}<>:%*]*)", re.I)


def normalize_route(path: str | None) -> str:
    """'/API/v1/Invoices/7/' → '/api/v1/invoices/{id}' (lower-case, no query, id-like segments generalized)."""
    p = re.split(r"[?#]", str(path or "").strip())[0].lower().rstrip("/.,")
    segs = ["{id}" if _ID_SEGMENT.match(x) else x for x in p.split("/") if x]
    return "/" + "/".join(segs) if segs else "/"


def _places(f: dict) -> tuple[set[tuple[str, str]], list[tuple[str, int, int]]]:
    """Every place a finding names: endpoints {(host or '', normalized route)} — URLs anywhere in its location /
    sink, `METHOD /path` and `/route` mentions in its location — and every cited `file:line[-line]` range."""
    loc, sink = str(f.get("location") or ""), str(f.get("sink") or "")
    eps: set[tuple[str, str]] = set()
    for txt in (loc, sink):
        for m in _URL_IN_TEXT.finditer(txt):
            eps.add((m.group(1).lower(), normalize_route(m.group(2) or "/")))
        for m in _METHOD_ROUTE.finditer(txt):
            eps.add(("", normalize_route(m.group(1))))
    stripped = _URL_IN_TEXT.sub(" ", loc)
    for m in _ROUTE_IN_TEXT.finditer(stripped):
        r = m.group(1)
        if not re.search(r"\.\w{1,5}$", r) and not _FILE_LINES.search(r) and r.count("/") >= 1 and len(r) > 2:
            eps.add(("", normalize_route(r)))
    eps = {(h, r) for h, r in eps if r != "/"}
    files: list[tuple[str, int, int]] = []
    for txt in (loc, sink):
        for m in _FILE_LINES.finditer(txt):
            a = int(m.group(2))
            b = int(m.group(3)) if m.group(3) else a
            files.append((file_of(m.group(1)), min(a, b), max(a, b)))
    return eps, files


def _same_file(a: str, b: str) -> bool:
    """'api/app.py' == '/home/u/runs/x/services/api/app.py' (one is a path suffix of the other)."""
    if not a or not b:
        return False
    a, b = a.lstrip("/"), b.lstrip("/")
    return a == b or a.endswith("/" + b) or b.endswith("/" + a)


def sink_range(finding: dict) -> tuple[str, int, int] | None:
    """(file, start, end) of the sink: the first `file:N[-M]` in the sink field, else a 'sink at line N'."""
    m = _FILE_LINES.search(str(finding.get("sink") or ""))
    if m:
        a = int(m.group(2))
        b = int(m.group(3)) if m.group(3) else a
        return file_of(m.group(1)), min(a, b), max(a, b)
    n = sink_line(finding)
    return ("", n, n) if n is not None else None


def same_vulnerability(a: dict, b: dict) -> str:
    """Why two findings are the SAME vulnerability ('endpoint' | 'location'), or '' when they are not (or not
    provably so). Requires the same non-empty bug-class FAMILY (class_family); never merges two sinks whose line
    ranges in one file do not overlap.

    Places compared (_places): an endpoint / route both name (host-less routes match any host; /invoices/7 ==
    /invoices/<id>), else overlapping line ranges of the same file (a relative path matches its absolute form) —
    so a black-box finding at `http://h/api/v1/invoices/7` and a white-box one at `api/app.py:191 (GET
    /api/v1/invoices/<id>)` meet. When BOTH name endpoints and none is shared they stay distinct."""
    fam = class_family(a.get("cwe"), a.get("root_cause_key"))
    if not fam or fam != class_family(b.get("cwe"), b.get("root_cause_key")):
        return ""
    ra, rb = sink_range(a), sink_range(b)
    if ra and rb and (not ra[0] or not rb[0] or _same_file(ra[0], rb[0])) and not (ra[1] <= rb[2] and rb[1] <= ra[2]):
        return ""  # two different sinks in one file
    ea, fa = _places(a)
    eb, fb = _places(b)
    if ea and eb:
        for ha, pa in ea:
            for hb, pb in eb:
                if pa == pb and (not ha or not hb or ha == hb):
                    return "endpoint"
        if not (fa and fb):
            return ""
    if any(_same_file(x[0], y[0]) and x[1] <= y[2] and y[1] <= x[2] for x in fa for y in fb):
        return "location"
    return ""


def merge_target(candidate: dict, existing: list[dict]) -> tuple[str, str]:
    """(finding id to MERGE the candidate into, reason) or ('', ''). Only original, non-refuted findings are merge
    targets (a refuted one is re-examined as a new finding instead of being silently absorbed). An existing
    finding that lists the candidate's title among its `aliases` (an earlier merge) always matches."""
    cid = candidate.get("id")
    title = _norm(candidate.get("title"))
    hits: list[dict] = []
    for f in existing or []:
        fid = f.get("id")
        if not fid or fid == cid or str(f.get("duplicate_of") or "").strip():
            continue
        if str(f.get("status") or "").strip().lower() == "refuted":
            continue
        aliases = f.get("aliases") if isinstance(f.get("aliases"), list) else []
        if title and title in {_norm(x) for x in aliases}:
            return fid, "alias"
        why = same_vulnerability(candidate, f)
        if why:
            hits.append({**f, "_why": why})
    if not hits:
        return "", ""
    hits.sort(key=lambda f: str(f.get("created_at") or ""))
    return hits[0]["id"], hits[0]["_why"]
