"""Internet research tools (research.py, websearch.py, cve_lookup.py, agent_research.py). The resolver and the
HTTP transport are mocked — no test touches the network."""

from __future__ import annotations

import asyncio
import json
import uuid

import httpx
import pytest

from app import agent_research, cve_lookup, research, state, websearch
from app.roles import get_role
from app.state import PENTESTS

PUBLIC = {"html.duckduckgo.com": "52.142.124.215", "api.search.brave.com": "151.101.2.217",
          "services.nvd.nist.gov": "129.6.13.20", "www.cisa.gov": "104.84.150.6", "api.osv.dev": "34.149.47.8",
          "docs.example.org": "93.184.215.14", "cdn.example.org": "93.184.215.15",
          "rebind.example.org": "10.0.0.7", "meta.example.org": "169.254.169.254",
          "v6.example.org": "::ffff:127.0.0.1", "app.acme.test": "93.184.215.99",
          "alias.example.org": "93.184.215.99", "search.lan.example": "192.168.1.20"}


def run(coro):
    return asyncio.run(coro)


@pytest.fixture(autouse=True)
def isolate(monkeypatch):
    async def fake_resolve(host, port):
        if host not in PUBLIC:
            raise OSError("NXDOMAIN")
        return [PUBLIC[host]]
    monkeypatch.setattr(research, "_resolve", fake_resolve)
    monkeypatch.setattr(research, "_transport", None)
    monkeypatch.setattr(cve_lookup, "CACHE", "research_cache_test_" + uuid.uuid4().hex[:8])  # fresh cache per test
    research.reset()
    monkeypatch.setitem(state.SETTINGS, "research", {})
    yield
    research.reset()


@pytest.fixture
def pentest(tmp_path):
    pid = "rs-" + uuid.uuid4().hex[:8]
    p = {"id": pid, "name": "r", "target_address": "http://app.acme.test", "scope": "*.acme.test",
         "working_dir": str(tmp_path), "agents": []}
    PENTESTS[pid] = p
    yield p
    PENTESTS.pop(pid, None)


class Net:
    """A MockTransport keyed by the ORIGINAL host (the Host header — the URL carries the pinned IP)."""

    def __init__(self, handlers):
        self.handlers = handlers
        self.seen: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.seen.append(request)
        host = request.headers["host"].split(":")[0]
        h = self.handlers.get(host)
        if h is None:
            return httpx.Response(599, text="unexpected host " + host)
        return h(request)


def use(monkeypatch, handlers) -> Net:
    net = Net(handlers)
    monkeypatch.setattr(research, "_transport", httpx.MockTransport(net))
    return net


# ---------------------------------------------------------------------------------------------------------
# Egress guard
# ---------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("addr", ["127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.0.1", "169.254.169.254",
                                  "100.64.0.1", "0.0.0.0", "224.0.0.1", "::1", "fe80::1", "fd00:ec2::254",
                                  "::ffff:10.0.0.1", "2002:0a00:0001::1", "192.0.2.1", "240.0.0.1"])
def test_ip_refusal_blocks_non_public(addr):
    assert research.ip_refusal(addr)


def test_ip_refusal_allows_public():
    assert research.ip_refusal("93.184.215.14") is None
    assert research.ip_refusal("2606:4700::1111") is None


@pytest.mark.parametrize("url,why", [
    ("ftp://docs.example.org/", "http"), ("https://u:p@docs.example.org/", "user:password"),
    ("http://localhost:8000/", "local"), ("http://db.internal/", "local"), ("http://intranet/", "single-label"),
    ("http://127.0.0.1/", "loopback"), ("http://169.254.169.254/latest/meta-data/", "link-local"),
    ("http://rebind.example.org/", "private"), ("http://meta.example.org/", "link-local"),
    ("http://v6.example.org/", "loopback"), ("http://nx.example.org/", "resolve"),
    ("http://[::1]:8080/", "loopback"),
])
def test_check_destination_refuses(url, why):
    with pytest.raises(research.EgressError) as e:
        run(research.check_destination(url, None))
    assert why in str(e.value)


def test_target_scope_is_never_a_research_destination(pentest):
    with pytest.raises(research.EgressError, match="TARGET"):
        run(research.check_destination("https://app.acme.test/", pentest))
    with pytest.raises(research.EgressError, match="TARGET"):
        run(research.check_destination("https://cdn.acme.test/x", pentest))  # wildcard scope
    # a public name that RESOLVES to an in-scope address is refused too
    pentest["scope"] = "93.184.215.99"
    with pytest.raises(research.EgressError, match="TARGET"):
        run(research.check_destination("https://alias.example.org/", pentest))
    ip, host, port = run(research.check_destination("https://docs.example.org/a", pentest))
    assert (ip, host, port) == ("93.184.215.14", "docs.example.org", 443)


def test_operator_searxng_may_be_private_but_never_a_target(pentest):
    assert run(research.check_destination("http://search.lan.example:8888/", pentest, allow_private=True))[0] == "192.168.1.20"
    pentest["scope"] = "192.168.1.0/24"
    with pytest.raises(research.EgressError, match="TARGET"):
        run(research.check_destination("http://search.lan.example:8888/", pentest, allow_private=True))


def test_request_is_pinned_and_redirects_rechecked(monkeypatch, pentest):
    def docs(req):
        if req.url.path == "/start":
            return httpx.Response(302, headers={"location": "https://cdn.example.org/next"})
        if req.url.path == "/evil":
            return httpx.Response(302, headers={"location": "http://rebind.example.org/admin"})
        if req.url.path == "/target":
            return httpx.Response(301, headers={"location": "https://app.acme.test/"})
        return httpx.Response(200, text="docs")
    net = use(monkeypatch, {"docs.example.org": docs, "cdn.example.org": lambda r: httpx.Response(200, text="cdn")})
    res = run(research.guarded_request("GET", "https://docs.example.org/start", pentest))
    assert res.status == 200 and res.text() == "cdn" and res.url == "https://cdn.example.org/next"
    first = net.seen[0]
    assert first.url.host == "93.184.215.14" and first.headers["host"] == "docs.example.org"  # pinned
    assert first.extensions.get("sni_hostname") == "docs.example.org"
    with pytest.raises(research.EgressError, match="private"):
        run(research.guarded_request("GET", "https://docs.example.org/evil", pentest))
    with pytest.raises(research.EgressError, match="TARGET"):
        run(research.guarded_request("GET", "https://docs.example.org/target", pentest))


def test_size_cap_truncates(monkeypatch):
    use(monkeypatch, {"docs.example.org": lambda r: httpx.Response(200, content=b"x" * 5000)})
    res = run(research.guarded_request("GET", "https://docs.example.org/big", None, max_bytes=1000))
    assert res.truncated and len(res.body) == 1000


def test_too_many_redirects(monkeypatch):
    use(monkeypatch, {"docs.example.org": lambda r: httpx.Response(302, headers={"location": "/again"})})
    with pytest.raises(research.EgressError, match="redirects"):
        run(research.guarded_request("GET", "https://docs.example.org/", None))


# ---------------------------------------------------------------------------------------------------------
# Switch, sandbox, privacy, pace
# ---------------------------------------------------------------------------------------------------------
def test_switch_and_sandbox_refuse(pentest, monkeypatch):
    net = use(monkeypatch, {})
    assert research.refusal(pentest, "web_search") is None
    pentest["allow_internet_research"] = False
    out = run(agent_research.run("web_search", {"query": "nginx advisory"}, pentest_id=pentest["id"]))
    assert out.startswith("REFUSED") and "switched off" in out
    pentest.update(allow_internet_research=True, sandbox="docker", sandbox_network="none")
    out = run(agent_research.run("cve_lookup", {"cve_id": "CVE-2021-41773"}, pentest_id=pentest["id"]))
    assert out.startswith("REFUSED") and "sandbox_network='none'" in out
    assert net.seen == []


def test_query_with_target_or_loot_is_not_sent(pentest, monkeypatch):
    net = use(monkeypatch, {})
    out = run(agent_research.run("web_search", {"query": "app.acme.test admin login bypass"}, pentest_id=pentest["id"]))
    assert out.startswith("REFUSED") and "app.acme.test" in out
    from app import loot
    from app.state import _outputs_dir
    loot.record(_outputs_dir(pentest), kind="secret", title="api token", value="Sup3rS3cretTok")
    out = run(agent_research.run("web_search", {"query": "what is sup3rs3crettok"}, pentest_id=pentest["id"]))
    assert out.startswith("REFUSED") and "loot" in out
    out = run(agent_research.run("fetch_page", {"url": "https://docs.example.org/?q=Sup3rS3cretTok"},
                                 pentest_id=pentest["id"]))
    assert out.startswith("REFUSED")
    assert net.seen == []


def test_rate_limit_waits_then_refuses(monkeypatch):
    now = [100.0]
    slept: list[float] = []

    async def sleep(s):
        slept.append(s)
        now[0] += s
    monkeypatch.setattr(research, "_clock", lambda: now[0])
    monkeypatch.setattr(research, "_sleep", sleep)

    async def go():
        assert await research.acquire("k", 2, 60.0, 0.5) is None
        assert await research.acquire("k", 2, 60.0, 0.5) is None  # waits the 0.5 s gap
        return await research.acquire("k", 2, 60.0, 0.5)  # window full for ~59.5 s → refused
    out = run(go())
    assert slept == [0.5] and out.startswith("RATE LIMITED")
    # NVD: 5 per 30 s without a key — the 6th waits for the window instead of hammering NVD
    async def nvd():
        for _ in range(6):
            assert await research.nvd_slot(False) is None
    run(nvd())
    assert any(s > 25 for s in slept)


# ---------------------------------------------------------------------------------------------------------
# Settings
# ---------------------------------------------------------------------------------------------------------
def test_config_merge_and_public_view():
    cur = research.merge_update({}, {"search_provider": "brave", "brave_api_key": " k1 ", "nvd_api_key": "n1",
                                     "cache_ttl_h": 6})
    assert cur == {"search_provider": "brave", "brave_api_key": "k1", "nvd_api_key": "n1", "cache_ttl_h": 6.0}
    kept = research.merge_update(cur, {"search_provider": "searxng", "searxng_url": "http://search.lan.example:8888"})
    assert kept["brave_api_key"] == "k1" and kept["searxng_url"].endswith(":8888")
    assert research.merge_update(kept, {"brave_api_key": ""})["brave_api_key"] == ""
    for bad in ({"search_provider": "bing"}, {"searxng_url": "ftp://x"}, {"cache_ttl_h": -1},
                {"searxng_url": "http://u:p@h.example/"}):
        with pytest.raises(ValueError):
            research.merge_update({}, bad)
    view = research.public_view({"research": kept})
    assert view["brave_api_key_set"] and view["nvd_api_key_set"] and view["searxng_url_set"]
    assert "k1" not in json.dumps(view) and "n1" not in json.dumps(view)
    assert view["searxng_url_hint"] == "http://search.lan.example:8888/…"
    assert research.config({"research": {"search_provider": "nope"}})["search_provider"] == "duckduckgo"


def test_keys_are_sealed_at_rest():
    from app import secret_store
    doc = {"tier_count": 2, "research": {"search_provider": "brave", "brave_api_key": "bk-123",
                                         "nvd_api_key": "nv-456", "searxng_url": ""}}
    stored = secret_store.seal_doc("settings", "research-test", doc)
    if secret_store.active_backend():
        assert "bk-123" not in json.dumps(stored) and "nv-456" not in json.dumps(stored)
    opened, _ = secret_store.open_doc("settings", "research-test", json.loads(json.dumps(stored)))
    assert opened["research"]["brave_api_key"] == "bk-123"
    secret_store.forget_doc("settings", "research-test")


def test_settings_api_never_returns_keys():
    from fastapi.testclient import TestClient
    from app.main import app
    with TestClient(app) as c:
        r = c.put("/api/settings", json={"research": {"search_provider": "brave", "brave_api_key": "bk-secret-1",
                                                       "nvd_api_key": "nvd-secret-2"}})
        assert r.status_code == 200
        body = r.text
        assert "bk-secret-1" not in body and "nvd-secret-2" not in body
        assert r.json()["research"]["brave_api_key_set"] is True
        assert "bk-secret-1" not in c.get("/api/settings").text
        assert c.put("/api/settings", json={"research": {"search_provider": "bing"}}).status_code == 422
        c.put("/api/settings", json={"research": {"search_provider": "duckduckgo", "brave_api_key": "",
                                                  "nvd_api_key": ""}})


# ---------------------------------------------------------------------------------------------------------
# web_search / fetch_page
# ---------------------------------------------------------------------------------------------------------
DDG_PAGE = """
<div class="result results_links results_links_deep web-result ">
  <h2 class="result__title"><a rel="nofollow" class="result__a"
     href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fnginx.org%2Fen%2Fsecurity_advisories.html&amp;rut=x">nginx <b>security</b> advisories</a></h2>
  <a class="result__snippet" href="#">Lists <b>CVE</b> fixes per version.</a>
</div>
<div class="result result--ad"><a class="result__a" href="https://duckduckgo.com/y.js?ad=1">Ad</a></div>
<div class="result results_links"><a class="result__a" href="https://example.org/writeup">Write-up &amp; PoC</a>
  <div class="result__snippet">Path traversal walkthrough</div></div>
"""


def test_parse_ddg():
    rows = websearch.parse_ddg(DDG_PAGE)
    assert [r["url"] for r in rows] == ["https://nginx.org/en/security_advisories.html", "https://example.org/writeup"]
    assert rows[0]["title"] == "nginx security advisories" and rows[0]["snippet"] == "Lists CVE fixes per version."
    assert rows[1]["title"] == "Write-up & PoC"


def test_web_search_default_provider_is_framed(monkeypatch, pentest):
    net = use(monkeypatch, {"html.duckduckgo.com": lambda r: httpx.Response(200, text=DDG_PAGE)})
    out = run(agent_research.run("web_search", {"query": "nginx 1.18 advisory"}, pentest_id=pentest["id"]))
    assert out.startswith("web_search (duckduckgo) for: nginx 1.18 advisory")
    assert "<<untrusted-data:web-search-result" in out and "nginx.org" in out
    assert net.seen[0].url.params["q"] == "nginx 1.18 advisory"  # exactly what the agent typed, nothing else


def test_brave_and_searxng_providers(monkeypatch):
    monkeypatch.setitem(state.SETTINGS, "research", {"search_provider": "brave", "brave_api_key": "bk-1"})
    brave = {"web": {"results": [{"title": "T <b>1</b>", "url": "https://a.example/", "description": "d"}]}}
    net = use(monkeypatch, {"api.search.brave.com": lambda r: httpx.Response(200, json=brave)})
    out = run(websearch.search({"query": "q"}, None))
    assert "T 1" in out and "https://a.example/" in out
    assert net.seen[0].headers["x-subscription-token"] == "bk-1"
    monkeypatch.setitem(state.SETTINGS, "research", {"search_provider": "brave"})
    assert "no API key" in run(websearch.search({"query": "q"}, None))
    monkeypatch.setitem(state.SETTINGS, "research", {"search_provider": "searxng",
                                                     "searxng_url": "http://search.lan.example:8888/"})
    sx = {"results": [{"title": "S", "url": "https://s.example/", "content": "c"}]}
    net = use(monkeypatch, {"search.lan.example": lambda r: httpx.Response(200, json=sx)})
    out = run(websearch.search({"query": "q"}, None))
    assert "https://s.example/" in out and net.seen[0].url.params["format"] == "json"


def test_search_failure_is_a_tool_error(monkeypatch):
    use(monkeypatch, {"html.duckduckgo.com": lambda r: httpx.Response(403, text="no")})
    assert run(websearch.search({"query": "q"}, None)).startswith("ERROR: web_search (duckduckgo) failed")
    assert run(websearch.search({"query": ""}, None)).startswith("ERROR")


def test_fetch_page_cleans_html_and_caps(monkeypatch, pentest):
    page = ("<html><head><title>Advisory  X</title><script>steal()</script></head><body><nav>menu</nav>"
            "<h1>CVE-2099-0001</h1><p>Affects 1.0 &lt; 1.2</p><footer>foot</footer>" + "<p>" + "y" * 5000
            + "</p></body></html>")
    use(monkeypatch, {"docs.example.org": lambda r: httpx.Response(200, text=page,
                                                                   headers={"content-type": "text/html; charset=utf-8"})})
    out = run(agent_research.run("fetch_page", {"url": "https://docs.example.org/adv", "max_chars": 1000},
                                 pentest_id=pentest["id"]))
    assert out.startswith("GET https://docs.example.org/adv → HTTP 200 (text/html)")
    assert "Title: Advisory X" in out and "# CVE-2099-0001" in out and "Affects 1.0 < 1.2" in out
    assert "steal()" not in out and "menu" not in out and "foot" not in out
    assert "showing the first 1000" in out and "<<untrusted-data:fetch-page-result" in out


def test_fetch_page_refuses_targets_and_binary(monkeypatch, pentest):
    use(monkeypatch, {"docs.example.org": lambda r: httpx.Response(200, content=b"%PDF",
                                                                   headers={"content-type": "application/pdf"})})
    assert "Not a text page" in run(websearch.fetch_page({"url": "https://docs.example.org/a.pdf"}, pentest))
    out = run(agent_research.run("fetch_page", {"url": "http://app.acme.test/"}, pentest_id=pentest["id"]))
    assert out.startswith("REFUSED") and "target" in out.lower()
    assert run(websearch.fetch_page({"url": "http://169.254.169.254/latest/"}, pentest)).startswith("REFUSED")


# ---------------------------------------------------------------------------------------------------------
# cve_lookup
# ---------------------------------------------------------------------------------------------------------
NVD_ITEM = {"cve": {
    "id": "CVE-2021-41773", "published": "2021-10-05T09:15:07.593", "vulnStatus": "Analyzed",
    "cisaExploitAdd": "2021-11-03",
    "descriptions": [{"lang": "en", "value": "A path traversal flaw in Apache HTTP Server 2.4.49."}],
    "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"version": "3.1", "baseScore": 7.5,
               "baseSeverity": "HIGH", "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}}]},
    "weaknesses": [{"description": [{"lang": "en", "value": "CWE-22"}]}],
    "configurations": [{"nodes": [{"cpeMatch": [
        {"vulnerable": True, "criteria": "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"}]}]}],
    "references": [{"url": "https://httpd.apache.org/security/vulnerabilities_24.html", "tags": ["Vendor Advisory"]},
                   {"url": "https://www.exploit-db.com/exploits/50383", "tags": ["Exploit"]}]}}
NVD_RANGE = {"cve": {
    "id": "CVE-2099-0002", "published": "2099-01-01T00:00:00", "vulnStatus": "Analyzed",
    "descriptions": [{"lang": "en", "value": "Range bug."}],
    "metrics": {"cvssMetricV2": [{"type": "Primary", "baseSeverity": "MEDIUM",
                                  "cvssData": {"version": "2.0", "baseScore": 5.0, "vectorString": "AV:N"}}]},
    "configurations": [{"nodes": [{"cpeMatch": [
        {"vulnerable": True, "criteria": "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
         "versionStartIncluding": "2.4.0", "versionEndExcluding": "2.4.50"}]}]}],
    "references": []}}
KEV = {"vulnerabilities": [{"cveID": "CVE-2021-41773", "dateAdded": "2021-11-03",
                            "knownRansomwareCampaignUse": "Known", "vulnerabilityName": "Apache path traversal"}]}


def test_version_ranges():
    m = cve_lookup.parse_nvd_item(NVD_RANGE)["matches"]
    assert cve_lookup.version_affected(m, "http_server", "2.4.49") is True
    assert cve_lookup.version_affected(m, "http_server", "2.4.50") is False
    assert cve_lookup.version_affected(m, "http_server", "2.3.9") is False
    assert cve_lookup.version_affected(m, "nginx", "1.0") is None
    assert cve_lookup.range_text(m[0]) == "apache:http_server >=2.4.0 <2.4.50"
    assert cve_lookup._cmp("2.4.10", "2.4.9") == 1 and cve_lookup._cmp("8.2p1", "8.2p1") == 0


def test_parse_args_validation():
    assert cve_lookup.parse_args({})[1].startswith("ERROR")
    assert cve_lookup.parse_args({"cve_id": "nope"})[1].startswith("ERROR")
    assert cve_lookup.parse_args({"cpe": "cpe:/a:x"})[1].startswith("ERROR")
    assert cve_lookup.parse_args({"package": "requests"})[1].startswith("ERROR")
    q, e = cve_lookup.parse_args({"cve_id": "cve-2021-41773, CVE-2021-42013 CVE-2021-41773", "limit": 99})
    assert e is None and q["ids"] == ["CVE-2021-41773", "CVE-2021-42013"] and q["limit"] == 20


def test_cve_by_id_with_kev_and_cache(monkeypatch, pentest):
    calls = {"nvd": 0, "kev": 0}

    def nvd(req):
        calls["nvd"] += 1
        assert req.url.params["cveId"] == "CVE-2021-41773"
        assert "apikey" not in {k.lower() for k in req.headers}
        return httpx.Response(200, json={"totalResults": 1, "vulnerabilities": [NVD_ITEM]})

    def kev(req):
        calls["kev"] += 1
        return httpx.Response(200, json=KEV)
    use(monkeypatch, {"services.nvd.nist.gov": nvd, "www.cisa.gov": kev})
    out = run(agent_research.run("cve_lookup", {"cve_id": "CVE-2021-41773"}, pentest_id=pentest["id"]))
    assert "CVE-2021-41773" in out and "CVSS 3.1 7.5 HIGH" in out and "KEV: YES" in out
    assert "ransomware use: Known" in out and "CWE-22" in out and "apache:http_server =2.4.49" in out
    assert out.index("exploit-db") < out.index("httpd.apache.org")  # exploit refs first
    assert "<<untrusted-data:cve-lookup-result" in out
    run(agent_research.run("cve_lookup", {"cve_id": "CVE-2021-41773"}, pentest_id=pentest["id"]))
    assert calls == {"nvd": 1, "kev": 1}  # second lookup served from the local cache


def test_cve_by_product_version_ranks_and_checks_range(monkeypatch):
    monkeypatch.setitem(state.SETTINGS, "research", {"nvd_api_key": "nvd-key-1", "cache_ttl_h": 0})
    seen = {}

    def nvd(req):
        seen["vms"] = req.url.params["virtualMatchString"]
        seen["key"] = req.headers.get("apikey")
        return httpx.Response(200, json={"totalResults": 2, "vulnerabilities": [NVD_RANGE, NVD_ITEM]})
    use(monkeypatch, {"services.nvd.nist.gov": nvd, "www.cisa.gov": lambda r: httpx.Response(500)})
    out = run(cve_lookup.lookup({"vendor": "apache", "product": "http server", "version": "2.4.49"}, None))
    assert seen == {"vms": "cpe:2.3:*:apache:http_server:2.4.49", "key": "nvd-key-1"}
    assert "NVD: 2 CVE(s) match apache http server 2.4.49" in out and "KEV feed unavailable" in out
    assert out.index("CVE-2021-41773") < out.index("CVE-2099-0002")  # NVD's own KEV marker + higher CVSS first
    assert "http server 2.4.49 in an affected range: yes" in out
    out = run(cve_lookup.lookup({"product": "http_server", "version": "2.4.49", "kev_only": True}, None))
    assert "CVE-2099-0002" not in out and "CVE-2021-41773" in out


def test_nvd_errors_are_tool_errors(monkeypatch):
    use(monkeypatch, {"services.nvd.nist.gov": lambda r: httpx.Response(403), "www.cisa.gov": lambda r: httpx.Response(500)})
    out = run(cve_lookup.lookup({"cve_id": "CVE-2021-41773"}, None))
    assert out.startswith("ERROR: cve_lookup") and "API key" in out


def test_osv_package_lookup(monkeypatch):
    osv = {"vulns": [{"id": "GHSA-xxxx", "aliases": ["CVE-2023-32681"], "summary": "Proxy-Authorization leak",
                      "affected": [{"package": {"ecosystem": "PyPI", "name": "requests"},
                                    "ranges": [{"events": [{"introduced": "2.3.0"}, {"fixed": "2.31.0"}]}]}],
                      "database_specific": {"severity": "MODERATE"}, "references": [{"url": "https://github.com/x"}]}]}
    body = {}

    def handler(req):
        body.update(json.loads(req.content))
        return httpx.Response(200, json=osv)
    use(monkeypatch, {"api.osv.dev": handler})
    out = run(cve_lookup.lookup({"package": "requests", "ecosystem": "PyPI", "version": "2.30.0"}, None))
    assert body == {"package": {"name": "requests", "ecosystem": "PyPI"}, "version": "2.30.0"}
    assert "GHSA-xxxx (CVE-2023-32681) — MODERATE" in out and "PyPI:requests >=2.3.0 <2.31.0 (fixed)" in out


# ---------------------------------------------------------------------------------------------------------
# Grants + runtime registration
# ---------------------------------------------------------------------------------------------------------
def test_grants_follow_role_web_tools():
    assert agent_research.granted_tools(get_role("validator")) == ["cve_lookup", "web_search", "fetch_page"]
    assert agent_research.granted_tools(get_role("vulnerability-researcher")) == ["cve_lookup", "web_search", "fetch_page"]
    for k in ("ctf-coordinator", "skeptic", "setup"):
        assert agent_research.granted_tools(get_role(k)) == []
    hint = agent_research.prompt_hint(get_role("validator"), "codex")
    assert "cve_lookup" in hint and '"tool":"cve_lookup"' in hint
    assert "research_search" in agent_research.prompt_hint(get_role("validator"), "copilot")
    assert agent_research.prompt_hint(get_role("skeptic"), "claude") == ""


def test_own_loop_registers_research_tools(tmp_path):
    from app.openai_adapter import OpenAIAgent

    async def pub(_e):
        pass
    a = OpenAIAgent("s-rs", pub, system_prompt="S", model="m", base_url="http://x", api_key="k", cwd=str(tmp_path),
                    pentest_id=None, role="validator")
    names = [t["function"]["name"] for t in a._tools]
    assert {"cve_lookup", "web_search", "fetch_page", "web_fetch"} <= set(names)
    assert names.count("web_search") == 1
    c = OpenAIAgent("s-rs2", pub, system_prompt="S", model="m", base_url="http://x", api_key="k", cwd=str(tmp_path),
                    pentest_id=None, role="ctf-coordinator")
    assert not ({"cve_lookup", "web_search", "fetch_page"} & {t["function"]["name"] for t in c._tools})


def test_bridge_dispatch(pentest):
    from types import SimpleNamespace as NS
    agent = NS(role_def=get_role("skeptic"), session_id="s", pentest_id=pentest["id"])
    assert run(agent_research.bridge_dispatch(agent, "web_search", {"query": "x"}))["ok"] is False
    assert run(agent_research.bridge_dispatch(agent, "record_data", {})) is None
    pentest["allow_internet_research"] = False
    agent = NS(role_def=get_role("validator"), session_id="s", pentest_id=pentest["id"])
    res = run(agent_research.bridge_dispatch(agent, "cve_lookup", {"cve_id": "CVE-2021-41773"}))
    assert res["ok"] is False and "switched off" in res["result"]


def test_claude_registration_and_switch(tmp_path, pentest):
    from app.claude_adapter import build_options

    async def pub(_e):
        return None
    opts = build_options("s", pub, system_prompt="", model=None, cwd=str(tmp_path), pentest_id=pentest["id"],
                         role=get_role("validator"))
    assert {"mcp__hitl__cve_lookup", "mcp__hitl__web_search", "mcp__hitl__fetch_page"} <= set(opts.allowed_tools)
    assert "WebSearch" not in (opts.disallowed_tools or [])
    pentest["allow_internet_research"] = False
    opts = build_options("s", pub, system_prompt="", model=None, cwd=str(tmp_path), pentest_id=pentest["id"],
                         role=get_role("validator"))
    assert "WebSearch" in opts.disallowed_tools  # Claude's built-in search follows the switch too
