"""General web search + page fetch for the `web_search` and `fetch_page` agent tools.

Providers (Settings → Research): ``duckduckgo`` (default, no key — its HTML endpoint, best-effort), ``brave``
(Brave Search API, needs an API key) and ``searxng`` (a SearXNG instance URL, JSON output enabled). Results
are title / url / snippet. ``fetch_page`` retrieves one public URL as cleaned readable text with size caps.

All traffic goes through research.guarded_request: public internet only, never an in-scope target host, the
connection pinned to the checked address, every redirect re-checked. The operator-configured SearXNG URL is
the one destination allowed on a private address (it is the operator's own service, not an agent's choice).
Callers frame the returned text as untrusted data.
"""

from __future__ import annotations

import html as _html
import re
from html.parser import HTMLParser
from urllib.parse import parse_qs, unquote, urlsplit

from . import research

DDG_URL = "https://html.duckduckgo.com/html/"
BRAVE_URL = "https://api.search.brave.com/res/v1/web/search"
_BROWSER_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
               "Chrome/124.0 Safari/537.36")
MAX_RESULTS = 10
_SNIPPET_CAP = 300
FETCH_MAX_BYTES = 3_000_000
FETCH_DEFAULT_CHARS = 20_000
FETCH_MAX_CHARS = 60_000
_TEXT_TYPES = ("text/html", "application/xhtml", "text/plain", "text/markdown", "application/json", "text/xml",
               "application/xml", "application/rss", "application/atom", "text/csv", "text/x-")


def _clean(s: str) -> str:
    s = re.sub(r"(?s)<[^>]+>", " ", s or "")
    return re.sub(r"\s+", " ", _html.unescape(s)).strip()


# ---------------------------------------------------------------------------------------------------------
# Providers → [{"title","url","snippet"}]
# ---------------------------------------------------------------------------------------------------------
def parse_ddg(page: str) -> list[dict]:
    out: list[dict] = []
    for block in re.split(r'(?=<div[^>]+class="[^"]*\bresult\b)', page or ""):
        if "result--ad" in block:
            continue
        m = re.search(r'<a[^>]+class="result__a"[^>]+href="([^"]+)"[^>]*>(.*?)</a>', block, re.S)
        if not m:
            continue
        href = _html.unescape(m.group(1))
        if href.startswith("//"):
            href = "https:" + href
        q = parse_qs(urlsplit(href).query)
        if "uddg" in q:
            href = unquote(q["uddg"][0])
        if "duckduckgo.com/y.js" in href:  # sponsored
            continue
        sn = re.search(r'class="result__snippet"[^>]*>(.*?)</(?:a|div|td)>', block, re.S)
        out.append({"title": _clean(m.group(2)), "url": href, "snippet": _clean(sn.group(1)) if sn else ""})
    return out


async def _ddg(query: str, count: int, pentest: dict | None, cfg: dict) -> list[dict]:
    res = await research.guarded_request("GET", DDG_URL, pentest, params={"q": query},
                                         headers={"User-Agent": _BROWSER_UA, "Accept": "text/html"},
                                         max_bytes=2_000_000)
    if res.status != 200:
        raise RuntimeError(f"DuckDuckGo answered HTTP {res.status} (it rate-limits automated clients)")
    return parse_ddg(res.text())[:count]


async def _brave(query: str, count: int, pentest: dict | None, cfg: dict) -> list[dict]:
    key = research.resolved(cfg, "brave_api_key")
    if not key:
        raise RuntimeError("the Brave provider has no API key (Settings → Research)")
    res = await research.guarded_request("GET", BRAVE_URL, pentest, params={"q": query, "count": count},
                                         headers={"Accept": "application/json", "X-Subscription-Token": key},
                                         max_bytes=2_000_000, follow_redirects=False)
    if res.status != 200:
        raise RuntimeError(f"Brave Search answered HTTP {res.status}")
    rows = ((res.json() or {}).get("web") or {}).get("results") or []
    return [{"title": _clean(r.get("title", "")), "url": r.get("url", ""),
             "snippet": _clean(r.get("description", ""))} for r in rows if r.get("url")][:count]


async def _searxng(query: str, count: int, pentest: dict | None, cfg: dict) -> list[dict]:
    base = research.resolved(cfg, "searxng_url")
    if not base:
        raise RuntimeError("the SearXNG provider has no instance URL (Settings → Research)")
    url = base.rstrip("/") + "/search"
    res = await research.guarded_request("GET", url, pentest, params={"q": query, "format": "json"},
                                         headers={"Accept": "application/json"}, max_bytes=2_000_000,
                                         follow_redirects=False, allow_private=True)
    if res.status != 200:
        raise RuntimeError(f"SearXNG answered HTTP {res.status} (is format=json enabled on the instance?)")
    rows = (res.json() or {}).get("results") or []
    return [{"title": _clean(r.get("title", "")), "url": r.get("url", ""),
             "snippet": _clean(r.get("content", ""))} for r in rows if r.get("url")][:count]


_PROVIDERS = {"duckduckgo": _ddg, "brave": _brave, "searxng": _searxng}


def render_results(query: str, provider: str, rows: list[dict]) -> str:
    lines = [f"web_search ({provider}) for: {query}"]
    for n, r in enumerate(rows, 1):
        sn = r.get("snippet") or ""
        if len(sn) > _SNIPPET_CAP:
            sn = sn[:_SNIPPET_CAP] + "…"
        lines.append(f"{n}. {r.get('title') or '(no title)'}\n   {r.get('url')}" + (f"\n   {sn}" if sn else ""))
    return "\n".join(lines)


async def search(args: dict, pentest: dict | None) -> str:
    """Run one web search → plain text (unframed). Raises nothing."""
    a = args if isinstance(args, dict) else {}
    query = re.sub(r"\s+", " ", str(a.get("query") or "")).strip()
    if not query:
        return "ERROR: empty query"
    if len(query) > 300:
        return "ERROR: query too long (max 300 characters)"
    leak = research.query_leak(query, pentest)
    if leak:
        return (f"REFUSED: the query was not sent because {leak}. Search queries leave this machine — search "
                "for the technology, product or version instead, never target names or engagement data.")
    try:
        count = max(1, min(int(a.get("count") or 8), MAX_RESULTS))
    except (TypeError, ValueError):
        count = 8
    cfg = research.config()
    provider = cfg["search_provider"]
    try:
        rows = await _PROVIDERS[provider](query, count, pentest, cfg)
    except research.EgressError as exc:
        return f"REFUSED: {exc}"
    except Exception as exc:  # noqa: BLE001 — a provider failure is a normal tool error
        return (f"ERROR: web_search ({provider}) failed: {type(exc).__name__}: {str(exc)[:200]}. Try again later, "
                "rephrase, or fetch_page a URL you already know (vendor advisory, docs).")
    if not rows:
        return (f"web_search ({provider}) found no results for: {query} (the endpoint may be rate-limiting). "
                "Try a more specific query or fetch_page a known URL.")
    return render_results(query, provider, rows)


# ---------------------------------------------------------------------------------------------------------
# fetch_page
# ---------------------------------------------------------------------------------------------------------
class _TextExtractor(HTMLParser):
    _SKIP = {"script", "style", "noscript", "svg", "template", "iframe", "canvas", "nav", "footer", "form",
             "button", "select"}
    _BLOCK = {"p", "div", "li", "tr", "br", "h1", "h2", "h3", "h4", "h5", "h6", "pre", "section", "article",
              "table", "ul", "ol", "header", "blockquote", "dt", "dd"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.title = ""
        self._skip = 0
        self._in_title = False
        self._pre = 0

    def handle_starttag(self, tag: str, attrs: list) -> None:
        if tag in self._SKIP:
            self._skip += 1
        elif tag == "title":
            self._in_title = True
        elif tag == "pre":
            self._pre += 1
        if tag in self._BLOCK:
            self.parts.append("\n")
        if tag in ("h1", "h2", "h3") and not self._skip:
            self.parts.append("# " if tag == "h1" else "## " if tag == "h2" else "### ")

    def handle_endtag(self, tag: str) -> None:
        if tag in self._SKIP and self._skip:
            self._skip -= 1
        elif tag == "title":
            self._in_title = False
        elif tag == "pre" and self._pre:
            self._pre -= 1
        if tag in self._BLOCK:
            self.parts.append("\n")

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title += data
            return
        if self._skip:
            return
        self.parts.append(data if self._pre else re.sub(r"[ \t\r\f\v]+", " ", data))


def html_to_text(page: str) -> tuple[str, str]:
    """(title, readable text) of an HTML page — scripts, styles, navigation and forms dropped."""
    p = _TextExtractor()
    try:
        p.feed(page or "")
        p.close()
    except Exception:  # noqa: BLE001 — malformed markup: fall back to tag stripping
        return "", _clean(page)
    text = "".join(p.parts)
    text = re.sub(r"[ \t]+\n", "\n", text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return re.sub(r"\s+", " ", p.title).strip(), text.strip()


async def fetch_page(args: dict, pentest: dict | None) -> str:
    """Fetch one public URL → plain text (unframed). Raises nothing."""
    a = args if isinstance(args, dict) else {}
    url = str(a.get("url") or "").strip()
    if not url:
        return "ERROR: empty url"
    if "://" not in url:
        url = "https://" + url
    try:
        max_chars = max(1000, min(int(a.get("max_chars") or FETCH_DEFAULT_CHARS), FETCH_MAX_CHARS))
    except (TypeError, ValueError):
        max_chars = FETCH_DEFAULT_CHARS
    leak = research.query_leak(url, pentest)
    if leak:
        return f"REFUSED: the URL was not fetched because {leak}."
    try:
        res = await research.guarded_request("GET", url, pentest, max_bytes=FETCH_MAX_BYTES,
                                             headers={"User-Agent": _BROWSER_UA,
                                                      "Accept": "text/html,text/plain,application/json;q=0.9,*/*;q=0.5"})
    except research.EgressError as exc:
        return f"REFUSED: {exc}"
    except Exception as exc:  # noqa: BLE001
        return f"ERROR: fetch_page failed: {type(exc).__name__}: {str(exc)[:200]}"
    ctype = res.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    head = f"GET {res.url} → HTTP {res.status}" + (f" ({ctype})" if ctype else "")
    if ctype and not ctype.startswith(_TEXT_TYPES) and not ctype.endswith(("+json", "+xml")):
        return f"{head}\nNot a text page ({ctype}, {len(res.body)} bytes) — content not shown."
    raw = res.text()
    title = ""
    if "html" in ctype or (not ctype and "<html" in raw[:2000].lower()):
        title, text = html_to_text(raw)
    else:
        text = raw.strip()
    note = []
    if res.truncated:
        note.append(f"download capped at {FETCH_MAX_BYTES // 1_000_000} MB")
    if len(text) > max_chars:
        note.append(f"showing the first {max_chars} of {len(text)} characters")
        text = text[:max_chars]
    return (head + (f"\nTitle: {title}" if title else "") + (f"\n[{'; '.join(note)}]" if note else "")
            + "\n\n" + text)


def provider_name() -> str:
    return research.config()["search_provider"]


__all__ = ["search", "fetch_page", "parse_ddg", "html_to_text", "render_results", "provider_name"]
