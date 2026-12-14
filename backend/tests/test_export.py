"""Report / finding export (`app.export`) and its routes (`app.export_api`)."""

from __future__ import annotations

import csv
import io
import json
import re

import pytest
from fastapi.testclient import TestClient

from app import export as X

XSS = '<script>alert(1)</script>'
IMG = '<img src=x onerror=alert(2)>'

PENTEST = {"id": "p1", "name": "Acme Shop <b>2026</b>", "product": "Acme Shop", "target_type": "web",
           "target_address": "https://shop.example.test", "mode": "pentest", "scope": "Only *.example.test\n\n- no DoS"}


def _f(**kw) -> dict:
    base = {"id": "finding-x", "title": "Untitled", "severity": "info", "location": "", "detail": "", "impact": "",
            "reproduction": "", "poc_path": "", "mitigation": "", "cvss": "", "cwe": "", "status": "open",
            "evidence_id": "", "root_cause_key": "", "sink": "", "fingerprint": "", "needs_info_reason": "",
            "next_step": "", "created_at": "2026-11-01T10:00:00+00:00", "updated_at": "2026-11-02T10:00:00+00:00",
            "abs_path": "C:/secret/outputs/findings/x.md", "poc_abs_path": None}
    return {**base, **kw}


@pytest.fixture
def findings() -> list[dict]:
    return [
        _f(id="finding-low", title="Verbose errors", severity="low", status="open", location="GET /debug"),
        _f(id="finding-sqli", title="SQL injection in login", severity="critical", status="validated",
           cwe="CWE-89", cvss="9.8 (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H)", location="src/auth/login.py:42",
           detail="The `user` parameter is concatenated into SQL.\n\n## Detail\n\nMore.", impact="Full DB read.",
           reproduction="1. Send `' OR 1=1--`\n2. Observe login", mitigation="Use **parameterised** queries.",
           evidence_id="evidence-sqli", fingerprint="abc123", root_cause_key="auth:login:sqli", sink="cursor.execute"),
        _f(id="finding-xss", title=f"Stored XSS {XSS}", severity="high", status="validated", cwe="79",
           cvss="CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N", location="https://shop.example.test/profile?x=1",
           detail=f"Payload {IMG} is reflected.\n\n[click](javascript:alert(3)) and [ok](https://example.test/a?b=1&c=2)\n\n"
                  f"```html\n{XSS}\n```\n\n| a | b |\n|---|---|\n| {IMG} | 2 |",
           impact=f"- item {XSS}\n- two"),
        _f(id="finding-ni", title="Possible SSRF", severity="medium", status="needs-info",
           needs_info_reason="needs-setup", next_step="Stand up the callback host", detail="Could not confirm."),
        _f(id="finding-ref", title="Not a bug", severity="high", status="refuted", cwe="CWE-89"),
    ]


# ---- helpers ---------------------------------------------------------------------------------------


def test_cwe_and_cvss_parsing():
    assert X.cwe_ids("CWE-89") == ["CWE-89"] and X.cwe_ids("cwe 79, CWE-079") == ["CWE-79"]
    assert X.cwe_ids("89") == ["CWE-89"] and X.cwe_ids("injection") == [] and X.cwe_ids(None) == []
    assert X.cvss_score("9.8") == 9.8 and X.cvss_score("7.5 (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N)") == 7.5
    assert X.cvss_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8      # scored from the vector
    assert X.cvss_score("CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N") == 5.4
    assert X.cvss_score("") is None and X.cvss_score("high") is None and X.cvss_score("CVSS:3.1/garbage") is None


def test_filters(findings):
    ids = lambda fs: [f["id"] for f in fs]  # noqa: E731
    assert ids(X.filter_findings(findings))[0] == "finding-sqli"                      # severity order
    assert ids(X.filter_findings(findings, include_unvalidated=False)) == ["finding-sqli", "finding-xss"]
    assert ids(X.filter_findings(findings, min_severity="high")) == ["finding-sqli", "finding-ref", "finding-xss"]
    assert ids(X.filter_findings(findings, statuses=X.parse_statuses("needs_info, open"))) == ["finding-ni", "finding-low"]
    assert X.parse_statuses(" ") is None
    with pytest.raises(ValueError):
        X.filter_findings(findings, min_severity="urgent")


def test_filename_is_header_safe():
    name = X.filename({"name": 'Ac"me\r\nShop é'}, "html", date="2026-11-29")
    assert name == "ac-me-shop-2026-11-29.html"
    assert X.filename({}, "md", suffix="timeline", date="2026-11-29") == "pentest-timeline-2026-11-29.md"


# ---- SARIF -----------------------------------------------------------------------------------------


def test_sarif_structure(findings):
    doc = json.loads(X.to_sarif(PENTEST, findings))
    assert doc["version"] == "2.1.0" and doc["$schema"].endswith("sarif-2.1.0.json")
    assert isinstance(doc["runs"], list) and len(doc["runs"]) == 1
    run = doc["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "sonata" and re.fullmatch(r"\d+\.\d+.*", driver["version"])
    rules = driver["rules"]
    assert [r["id"] for r in rules] == ["CWE-89", "CWE-79", "sonata/unclassified"]     # one per distinct CWE
    assert len({r["id"] for r in rules}) == len(rules)
    for r in rules:
        assert r["shortDescription"]["text"]
    assert rules[0]["helpUri"] == "https://cwe.mitre.org/data/definitions/89.html"
    assert rules[0]["properties"]["security-severity"] == "9.8"
    assert rules[1]["properties"]["security-severity"] == "5.4"
    assert "security-severity" not in rules[2]["properties"]

    assert len(run["results"]) == len(findings)
    for res in run["results"]:
        assert res["ruleId"] == rules[res["ruleIndex"]]["id"]
        assert res["level"] in ("none", "note", "warning", "error")
        assert isinstance(res["message"]["text"], str) and res["message"]["text"]
        assert set(res["properties"]) >= {"severity", "cvss", "status", "cwe", "root_cause_key", "sink",
                                          "evidence_id", "validated"}
        assert isinstance(res["properties"]["validated"], bool)
        for loc in res.get("locations", []):
            assert "physicalLocation" in loc or "logicalLocations" in loc
            if "physicalLocation" in loc:
                assert loc["physicalLocation"]["artifactLocation"]["uri"]
                assert loc["physicalLocation"].get("region", {"startLine": 1})["startLine"] >= 1

    by = {r["message"]["text"].split("\n")[0]: r for r in run["results"]}
    sqli = by["SQL injection in login"]
    assert sqli["level"] == "error" and sqli["ruleId"] == "CWE-89"
    assert sqli["message"]["text"].endswith("The user parameter is concatenated into SQL.")
    assert sqli["locations"] == [{"physicalLocation": {
        "artifactLocation": {"uri": "src/auth/login.py", "uriBaseId": "%SRCROOT%"}, "region": {"startLine": 42}}}]
    assert sqli["partialFingerprints"] == {"sonataFingerprint/v1": "abc123"}
    assert sqli["properties"]["validated"] is True and sqli["properties"]["evidence_id"] == "evidence-sqli"
    xss = next(r for r in run["results"] if r["ruleId"] == "CWE-79")
    assert xss["locations"][0]["logicalLocations"][0]["fullyQualifiedName"].startswith("https://")   # URL → logical
    assert "partialFingerprints" not in xss
    assert by["Possible SSRF"]["level"] == "warning" and by["Verbose errors"]["level"] == "note"
    assert by["Not a bug"]["suppressions"]                                             # refuted ≠ alert


@pytest.mark.parametrize("raw,uri,region", [
    ("src/a.py:10", "src/a.py", {"startLine": 10}),
    ("./src/a.py:10:4", "src/a.py", {"startLine": 10, "startColumn": 4}),
    ("src/a.py:10-20", "src/a.py", {"startLine": 10, "endLine": 20}),
    ("src/a.py#L7", "src/a.py", {"startLine": 7}),
    ("src\\a b.py:3", "src/a%20b.py", {"startLine": 3}),
    ("src/a.py:10 (login handler)", "src/a.py", {"startLine": 10}),
    ("src/a.py", "src/a.py", None),
    ("C:\\repo\\a.py:5", "file:///C:/repo/a.py", {"startLine": 5}),
])
def test_location_physical(raw, uri, region):
    (loc,) = X.parse_location(raw)
    phys = loc["physicalLocation"]
    assert phys["artifactLocation"]["uri"] == uri
    assert phys.get("region") == region


def test_location_odd_inputs_never_raise():
    assert X.parse_location("") == [] and X.parse_location(None) == []
    for raw in ("POST /api/login", "http://h:8080/x:1", "the login form", ":::", "a.py:0", "x" * 5000, "🙂:12"):
        locs = X.parse_location(raw)
        assert locs and all("physicalLocation" in loc or "logicalLocations" in loc for loc in locs)
    assert "logicalLocations" in X.parse_location("http://h:8080/x:1")[0]
    assert "logicalLocations" in X.parse_location("the login form")[0]
    assert len(X.parse_location("a.py:1, b.py:2; https://x.test/")) == 3


# ---- JSON / CSV ------------------------------------------------------------------------------------


def test_json_document(findings):
    doc = json.loads(X.to_json(PENTEST, findings, [{"title": "Executive summary", "body": "All bad."}]))
    assert set(doc) == {"schema", "generated_at", "tool", "pentest", "counts", "findings", "report"}
    assert doc["schema"] == "sonata.export/v1" and doc["tool"]["name"] == "sonata"
    assert doc["pentest"]["name"] == PENTEST["name"] and doc["pentest"]["target_address"]
    assert doc["counts"] == {"total": 5, "validated": 2,
                             "by_severity": {"critical": 1, "high": 2, "medium": 1, "low": 1, "info": 0},
                             "by_status": {"open": 1, "validated": 2, "refuted": 1, "needs-info": 1}}
    first = doc["findings"][0]
    assert first["id"] == "finding-sqli" and first["validated"] is True and first["cvss_score"] == 9.8
    assert first["cwe_ids"] == ["CWE-89"] and first["reproduction"] and first["fingerprint"] == "abc123"
    assert all("abs_path" not in f and "poc_abs_path" not in f for f in doc["findings"])   # no local paths
    assert doc["report"] == [{"title": "Executive summary", "body": "All bad."}]


def test_csv_quoting_and_formula_safety():
    rows = [_f(id="a", title='=HYPERLINK("http://evil","x")', severity="high", detail='He said "hi",\nthen left',
               impact="+1", mitigation="-1", next_step="@cmd", location="\t=1"),
            _f(id="b", title="Plain, with comma", severity="low", cvss="7.5")]
    text = X.to_csv(rows)
    assert text.endswith("\r\n") and text.split("\r\n")[0] == ",".join(X.CSV_COLUMNS)
    assert '"He said ""hi"",\nthen left"' in text                                    # RFC 4180 quoting
    parsed = list(csv.DictReader(io.StringIO(text, newline="")))
    assert [r["id"] for r in parsed] == ["a", "b"] and list(parsed[0]) == list(X.CSV_COLUMNS)
    a = parsed[0]
    assert a["title"] == "'=HYPERLINK(\"http://evil\",\"x\")"
    assert a["impact"] == "'+1" and a["mitigation"] == "'-1" and a["next_step"] == "'@cmd"
    assert a["location"].startswith("'")
    assert a["detail"] == 'He said "hi",\nthen left' and a["validated"] == "false"
    assert parsed[1]["title"] == "Plain, with comma" and parsed[1]["cvss_score"] == "7.5"
    for r in parsed:
        assert not any(v[:1] in ("=", "+", "-", "@") for v in r.values())


# ---- markdown --------------------------------------------------------------------------------------


def test_markdown_report(findings):
    reports = [{"title": "Final report", "body": "# Final report\n\n## Executive summary\n\nThe shop is exposed.\n\n"
                                                 "### Key risks\n\n- SQLi\n\n## Method\n\nNot this."}]
    md = X.to_markdown(PENTEST, findings, reports, generated_at="2026-11-29T12:00:00+00:00")
    assert md.startswith("# Security assessment report — Acme Shop <b>2026</b>\n")
    assert "- **Target:** Acme Shop — https://shop.example.test" in md and "- **Mode:** pentest" in md
    assert "- **Report generated:** 2026-11-29" in md and "## Scope and rules of engagement" in md
    assert "The shop is exposed." in md and "Not this." not in md and "### Key risks" in md
    assert "| Critical | 1 | 0 | 0 | 1 |" in md and "| High | 1 | 0 | 1 | 2 |" in md
    # findings in severity order; no internal ids in any heading
    assert md.index("### 1. SQL injection in login") < md.index("### 2. Stored XSS")
    assert not [ln for ln in md.split("\n") if ln.startswith("#") and "finding-" in ln]
    sqli = md[md.index("### 1."):md.index("### 2.")]
    assert "**Severity:** Critical · **CVSS:** 9.8 (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H) · **CWE:** CWE-89 · **Status:** Validated" in sqli
    assert "**Location:** `src/auth/login.py:42`" in sqli
    order = [sqli.index(h) for h in ("#### Description", "#### Impact", "#### Reproduction", "#### Mitigation", "**Evidence:**")]
    assert order == sorted(order)
    assert "##### Detail" in sqli and "\n## Detail" not in sqli                        # embedded heading demoted
    assert "Evidence record `evidence-sqli`" in sqli
    appendix = md[md.index("## Appendix: findings not validated"):]
    assert appendix.index("### Needs setup") < appendix.index("### Not yet validated")
    assert "#### Possible SSRF" in appendix and "**Next step:** Stand up the callback host" in appendix
    assert "#### Verbose errors" in appendix
    assert "1 refuted finding omitted" in md and "Not a bug" not in md


def test_markdown_without_reporter_summary(findings):
    md = X.to_markdown(PENTEST, findings, [])
    assert "This export covers 5 findings: 2 validated, 2 not validated, 1 refuted." in md
    assert "No reporter-written summary exists yet" in md
    assert "_No validated findings._" in X.to_markdown(PENTEST, [], [])


def test_executive_summary_sources():
    assert X.executive_summary([]) == ""
    assert X.executive_summary([{"title": "Method", "body": "# Method\n\nSteps."}]) == ""
    assert X.executive_summary([{"title": "Executive Summary", "body": "# Executive Summary\n\nShort."}]) == "Short."
    assert X.executive_summary([{"title": "Report", "body": "```\n## Executive summary\n```\n## 1. Executive Summary\nReal.\n## Next"}]) == "Real."


# ---- markdown → HTML -------------------------------------------------------------------------------


def test_md_renderer_subset():
    h = X.md_to_html("# Title\n\nA *b* **c** `d<e>` ~~f~~\nnext\n\n- one\n- two\n  1. deep\n\n1. first\n2) second\n\n"
                     "> quoted\n\n---\n\n```py\nprint('<x>')\n```\n\n| h1 | h2 |\n|:--|--:|\n| a | b |\n")
    assert "<h1>Title</h1>" in h and "<em>b</em>" in h and "<strong>c</strong>" in h
    assert "<code>d&lt;e&gt;</code>" in h and "<del>f</del>" in h
    assert "<ul><li>one</li><li>two<ol><li>deep</li></ol></li></ul>" in h
    assert "<ol><li>first</li><li>second</li></ol>" in h
    assert "<blockquote><p>quoted</p></blockquote>" in h and "<hr>" in h
    assert "<pre><code>print(&#x27;&lt;x&gt;&#x27;)</code></pre>" in h
    assert '<th>h1</th><th class="ta-r">h2</th>' in h and '<td>a</td><td class="ta-r">b</td>' in h
    assert X.md_to_html("## x", heading_shift=3) == "<h5>x</h5>"
    assert X.md_to_html("") == "" and X.md_to_html(None) == ""
    assert "snake_case_name" in X.md_to_html("a snake_case_name here")                # no stray <em>
    assert X.md_to_html("```\nunterminated <b>") == "<pre><code>unterminated &lt;b&gt;</code></pre>"


def test_md_links_are_restricted():
    h = X.md_to_html("[a](https://ok.test/p?x=1&y=2) [b](mailto:a@b.test) [c](javascript:alert(1)) "
                     "[d](data:text/html,x) [e](//evil.test) [f](JaVaScRiPt:x) bare https://bare.test/x. "
                     '[g](https://q.test/"onmouseover="x)')
    hrefs = re.findall(r'href="([^"]*)"', h)
    # the last link's URL holds a quote → not a link at all; only its clean prefix is auto-linked
    assert hrefs == ["https://ok.test/p?x=1&amp;y=2", "mailto:a@b.test", "https://bare.test/x", "https://q.test/"]
    assert "javascript:alert(1" in h and "onmouseover=&quot;x" in h                   # kept, but only as text
    for tag in re.findall(r"<a [^>]*>", h):
        assert re.fullmatch(r'<a href="(https?://|mailto:)[^"\s]*" rel="noopener noreferrer nofollow">', tag), tag


_ALLOWED_TAGS = {"p", "a", "em", "strong", "del", "code", "pre", "ul", "ol", "li", "blockquote", "hr", "br",
                 "table", "thead", "tbody", "tr", "th", "td", "h1", "h2", "h3", "h4", "h5", "h6"}


@pytest.mark.parametrize("payload", [
    XSS, IMG, "<svg/onload=alert(1)>", '"><script>alert(1)</script>', "`<script>`", "**<script>**",
    "[<img src=x onerror=1>](https://a.test)", "[x](https://a.test/'onclick='alert(1))", "| <script> |\n|---|\n| <b> |",
    "- <script>\n  - <iframe>", "> <script>", "# <script>", "```\n</code></pre><script>\n```", "\x000\x00<script>",
    "<a href=\"javascript:alert(1)\">x</a>", "![x](javascript:alert(1))", "![<script>](https://a.test/i.png)",
    "> " * 40 + "<script>",
])
def test_md_renderer_never_emits_input_markup(payload):
    out = X.md_to_html(payload)
    tags = set(re.findall(r"<\s*/?\s*([a-zA-Z][\w-]*)", out))
    assert tags <= _ALLOWED_TAGS, tags
    assert "<script" not in out.lower() and "<img" not in out.lower() and "<svg" not in out.lower()
    for attr in re.findall(r"<[a-z0-9]+\s+([^>]*)>", out):                            # only attributes we write
        assert re.fullmatch(r'(href="[^"]*" rel="noopener noreferrer nofollow"|class="ta-[rc]")', attr), attr
    assert not re.search(r'href="(?!https?://|mailto:)', out)


# ---- HTML ------------------------------------------------------------------------------------------


def test_html_report_escapes_target_content(findings):
    page = X.to_html(PENTEST, findings, [{"title": "Executive summary", "body": f"Risk is high {XSS}."}])
    assert page.startswith("<!doctype html>")
    low = page.lower()
    assert "<script" not in low and "<img" not in low and "onerror=" not in low.replace("onerror=alert(2)&gt;", "")
    assert "javascript:" not in re.sub(r"\(javascript:alert\(3\)\)", "", low) or 'href="javascript' not in low
    assert 'href="javascript' not in low
    assert "Stored XSS &lt;script&gt;alert(1)&lt;/script&gt;" in page                  # title: toc + heading
    assert page.count("&lt;script&gt;alert(1)&lt;/script&gt;") >= 5
    assert "&lt;img src=x onerror=alert(2)&gt;" in page
    assert "<h1>Acme Shop &lt;b&gt;2026&lt;/b&gt;</h1>" in page                        # pentest name too
    assert 'href="https://example.test/a?b=1&amp;c=2"' in page


def test_html_report_is_self_contained_and_print_ready(findings):
    page = X.to_html(PENTEST, findings, [])
    assert not re.search(r"<(script|link|iframe|object|embed|img|video|audio|form)\b", page, re.I)
    assert "url(" not in page and "@import" not in page
    for tag in re.findall(r"<[a-zA-Z][^>]*>", page):                                    # a '>' in text is always escaped
        assert not re.search(r"\b(src|srcset|style|on[a-z]+)\s*=", tag, re.I), tag
    hrefs = set(re.findall(r'href="([^"]*)"', page))
    assert hrefs and all(h.startswith("#") or h.startswith("https://") for h in hrefs)
    ids = set(re.findall(r'\bid="([^"]+)"', page))
    assert {h[1:] for h in hrefs if h.startswith("#")} <= ids                           # every toc anchor resolves
    assert {"finding-1", "finding-2", "summary", "severity", "findings", "appendix", "scope"} <= ids
    assert "@media print" in page and "break-inside:avoid" in page and "break-after:avoid" in page
    assert "print-color-adjust:exact" in page and 'class="toolbar no-print"' in page
    assert "Content-Security-Policy" in page and "default-src 'none'" in page
    assert 'class="chip sev-critical">critical</span>' in page                         # the label is always text
    assert page.index('id="finding-1"') < page.index('id="finding-2"')
    body = page[page.index('id="finding-1"'):page.index('id="finding-2"')]
    order = [body.index(f"<h4>{h}</h4>") for h in ("Description", "Impact", "Reproduction", "Mitigation")]
    assert order == sorted(order) and "<ol><li>Send <code>" in body and "<strong>parameterised</strong>" in body
    assert "finding-sqli" not in re.sub(r"<code>[^<]*</code>", "", page)                # no internal ids shown


# ---- timeline --------------------------------------------------------------------------------------


def _events() -> list[dict]:
    t = 1_795_000_000.0
    return [
        {"kind": "spawned", "session_id": "s1", "name": "researcher", "role": "vulnerability-researcher", "ts": t,
         "model": "m-1", "session_kind": "agent"},
        {"kind": "user_text", "session_id": "s1", "text": "focus on  login", "ts": t + 1},
        {"kind": "assistant_text", "session_id": "s1", "text": "thinking out loud", "ts": t + 2},
        {"kind": "tool_call", "session_id": "s1", "call_id": "c", "name": "Bash", "input": {}, "ts": t + 3},
        {"kind": "tool_result", "session_id": "s1", "call_id": "c", "output": "noise", "ts": t + 4},
        {"kind": "usage", "session_id": "s1", "in_tokens": 5, "ts": t + 5},
        {"kind": "status", "session_id": "s1", "state": "running", "ts": t + 5},
        {"kind": "finding", "session_id": "s1", "ts": t + 6,
         "finding": {"id": "finding-sqli", "title": "SQL injection", "severity": "high", "status": "open"}},
        {"kind": "finding", "session_id": "s1", "ts": t + 7,
         "finding": {"id": "finding-sqli", "title": "SQL injection", "severity": "high", "status": "open"}},
        {"kind": "done", "session_id": "s1", "summary": "Found one issue.\nHanding over.", "ts": t + 8},
        {"kind": "spawned", "session_id": "s2", "name": "validator", "role": "validator", "parent_id": "s1",
         "handover": "Validate the SQL injection", "ts": t + 9},
        {"kind": "finding", "session_id": "s2", "ts": t + 10,
         "finding": {"id": "finding-sqli", "title": "SQL injection", "severity": "high", "status": "validated",
                     "gate_reason": "evidence linked"}},
        {"kind": "flag_gate", "session_id": "s2", "verdict": "verified", "flag": "flag{x}", "reason": "seen in output", "ts": t + 11},
        {"kind": "data", "session_id": "s2", "entry": {"kind": "note", "title": "scratch"}, "ts": t + 12},
        {"kind": "data", "session_id": "s2", "entry": {"kind": "report", "title": "Executive summary"}, "ts": t + 13},
        {"kind": "error", "session_id": "s2", "message": "rate limited", "ts": t + 14},
        {"kind": "error", "session_id": "s2", "message": "rate limited", "ts": t + 15},
        {"kind": "status", "session_id": "s2", "state": "stopped", "ts": t + 90000},
        "not-a-dict",
    ]


def test_timeline_keeps_milestones_and_drops_noise():
    tl = X.build_timeline(_events())
    assert [e["type"] for e in tl] == [
        "session_spawned", "operator_message", "finding_recorded", "stage_done", "session_spawned", "handover",
        "validation_verdict", "flag", "report_written", "error", "session_stopped"]
    assert tl[0]["session"] == "researcher" and tl[0]["text"] == "agent started on m-1"
    assert tl[1]["text"] == "focus on login" and tl[3]["text"] == "Found one issue. Handing over."
    assert tl[4]["text"] == "agent started by researcher" and tl[5]["text"] == "Validate the SQL injection"
    assert tl[6]["text"] == "validated: SQL injection — evidence linked" and tl[6]["finding_id"] == "finding-sqli"
    assert tl[7]["text"].startswith("verified: flag{x}")
    assert all(e["time"].endswith("+00:00") for e in tl)
    assert X.build_timeline([]) == []


def test_timeline_renderings():
    doc = json.loads(X.timeline_to_json(PENTEST, _events()))
    assert doc["schema"] == "sonata.timeline/v1" and doc["counts"]["session_spawned"] == 2 and len(doc["events"]) == 11
    md = X.timeline_to_markdown(PENTEST, _events())
    assert md.startswith("# Run timeline — Acme Shop") and md.count("\n## ") == 2      # two calendar days
    assert "**Finding recorded** — researcher (vulnerability-researcher): [high] SQL injection" in md
    assert "noise" not in md and "thinking out loud" not in md
    assert "_No recorded activity yet._" in X.timeline_to_markdown(PENTEST, [])


# ---- routes ----------------------------------------------------------------------------------------


@pytest.fixture
def client():
    from app.main import app

    with TestClient(app) as c:
        yield c


def test_export_routes(client, tmp_path):
    assert client.get("/api/pentests/no-such-pentest/export").status_code == 404
    assert client.get("/api/pentests/no-such-pentest/export/timeline").status_code == 404
    pid = client.post("/api/pentests", json={"name": "Pytest Export!", "working_dir": str(tmp_path)}).json()["id"]
    try:
        client.post(f"/api/pentests/{pid}/findings", json={
            "title": f"Reflected {XSS}", "severity": "high", "status": "open", "cwe": "CWE-79", "cvss": "6.1",
            "location": "web/search.py:12", "detail": f"Echoes {IMG}"})
        client.post(f"/api/pentests/{pid}/findings", json={"title": "Banner leak", "severity": "low", "status": "open"})
        client.post(f"/api/pentests/{pid}/data", json={"kind": "report", "title": "Executive summary", "body": "Two issues."})

        assert client.get(f"/api/pentests/{pid}/export", params={"format": "pdf"}).status_code == 400
        assert client.get(f"/api/pentests/{pid}/export", params={"min_severity": "urgent"}).status_code == 400
        assert client.get(f"/api/pentests/{pid}/export/timeline", params={"format": "html"}).status_code == 400

        expect = {"sarif": ("application/sarif+json", "sarif"), "json": ("application/json", "json"),
                  "csv": ("text/csv", "csv"), "markdown": ("text/markdown", "md"), "html": ("text/html", "html")}
        for fmt, (ctype, ext) in expect.items():
            r = client.get(f"/api/pentests/{pid}/export", params={"format": fmt})
            assert r.status_code == 200, fmt
            assert r.headers["content-type"].startswith(ctype)
            assert re.fullmatch(rf'attachment; filename="pytest-export-\d{{4}}-\d\d-\d\d\.{ext}"',
                                r.headers["content-disposition"])
            assert r.headers["x-content-type-options"] == "nosniff"
            assert "default-src 'none'" in r.headers["content-security-policy"]

        sarif = client.get(f"/api/pentests/{pid}/export", params={"format": "sarif"}).json()
        assert [r["ruleId"] for r in sarif["runs"][0]["results"]] == ["CWE-79", "sonata/unclassified"]
        assert sarif["runs"][0]["results"][0]["partialFingerprints"]["sonataFingerprint/v1"]   # store-assigned

        page = client.get(f"/api/pentests/{pid}/export", params={"format": "html", "inline": "true"})
        assert page.headers["content-disposition"].startswith("inline;")
        assert "<script" not in page.text.lower() and "<img" not in page.text.lower()
        assert "Reflected &lt;script&gt;" in page.text and "Two issues." in page.text

        doc = client.get(f"/api/pentests/{pid}/export", params={"format": "json", "min_severity": "high"}).json()
        assert doc["counts"]["total"] == 1 and doc["findings"][0]["severity"] == "high"
        doc = client.get(f"/api/pentests/{pid}/export", params={"format": "json", "include_unvalidated": "false"}).json()
        assert doc["findings"] == []
        doc = client.get(f"/api/pentests/{pid}/export", params={"format": "json", "status": "open"}).json()
        assert doc["counts"]["total"] == 2

        r = client.get(f"/api/pentests/{pid}/export/timeline")
        assert r.status_code == 200 and r.headers["content-type"].startswith("text/markdown")
        assert re.search(r'filename="pytest-export-timeline-\d{4}-\d\d-\d\d\.md"', r.headers["content-disposition"])
        tl = client.get(f"/api/pentests/{pid}/export/timeline", params={"format": "json"}).json()
        assert tl["schema"] == "sonata.timeline/v1" and isinstance(tl["events"], list)
    finally:
        client.delete(f"/api/pentests/{pid}")


# ---- per-target sections, loot appendix, verdicts ----------------------------------------------------
MULTI = {**PENTEST, "target_address": "http://app-a.lab.test:8001", "scope": "app-b.lab.test:8002\n10.0.0.9:8001,8002"}
SECRET = "SuperSecretValue-98765"
LOOT = [{"id": "loot-1", "kind": "credential", "title": f"admin login {XSS}", "value": SECRET,
         "where_found": "app-a /login", "works_on": f"app-b {IMG}", "notes": f"note with {SECRET}"}]


def _multi_findings():
    return [
        _f(id="f-b", title="B issue", severity="medium", status="validated", location="http://10.0.0.9:8002/x"),
        _f(id="f-a", title="A issue", severity="high", status="validated", location="http://app-a.lab.test:8001/q",
           skeptic_verdict="survives", skeptic_reason="no control blocks it", retest_verdict="fixed"),
        _f(id="f-o", title="Other issue", severity="low", status="validated", location="GET /nowhere"),
    ]


def test_multi_target_sections_order_and_other():
    md = X.to_markdown(MULTI, _multi_findings())
    ia, ib, io = (md.index("### Target: http://app-a.lab.test:8001"), md.index("### Target: app-b.lab.test:8002"),
                  md.index("### Target: Other"))
    assert ia < md.index("A issue") < ib < md.index("B issue") < io < md.index("Other issue")
    assert "**Skeptic:** survives" in md and "**Retest:** fixed" in md
    page = X.to_html(MULTI, _multi_findings())
    assert "Target: app-b.lab.test:8002" in page and "Skeptic:" in page and "Retest:" in page
    doc = json.loads(X.to_json(MULTI, _multi_findings()))
    by = {t["target"]: t["finding_ids"] for t in doc["targets"]}
    assert by["http://app-a.lab.test:8001"] == ["f-a"] and by["app-b.lab.test:8002"] == ["f-b"] and by["Other"] == ["f-o"]
    assert "### Target:" not in X.to_markdown(PENTEST, _multi_findings())  # single target: no grouping
    assert "targets" not in json.loads(X.to_json(PENTEST, _multi_findings()))


def test_loot_appendix_is_redacted_and_escaped_in_all_formats():
    md = X.to_markdown(MULTI, _multi_findings(), loot=LOOT)
    page = X.to_html(MULTI, _multi_findings(), loot=LOOT)
    js = X.to_json(MULTI, _multi_findings(), loot=LOOT)
    for out in (md, page, js):
        assert SECRET not in out and "98765" not in out and "Supe…[22 chars]" in out
        assert "note with" not in out
    assert "Appendix: attack chain / captured loot" in md and "Appendix: attack chain / captured loot" in page
    low = page.lower()
    assert "<script" not in low and "<img" not in low
    assert "admin login &lt;script&gt;alert(1)&lt;/script&gt;" in page and "app-b &lt;img src=x onerror=alert(2)&gt;" in page
    doc = json.loads(js)
    assert doc["loot"][0]["value"] == "Supe…[22 chars]" and doc["loot"][0]["kind"] == "credential"
    # an already-redacted value (what list_loot returns) is not redacted twice
    assert X.loot_rows([{"value": "Supe…[22 chars]"}])[0]["value"] == "Supe…[22 chars]"
