"""Agents may never reach the sonata backend itself, whatever the scope says (self_guard + every network
tool), and an undefined scope refuses loopback / link-local destinations. Also: the own-loop web_fetch
follows redirects by hand and re-checks every hop. No real network."""

from __future__ import annotations

import asyncio

import httpx
import pytest

from app import auth, browser_tool, http_tool, raw_http_tool, self_guard
from app.claude_adapter import _escalation_reason, hard_deny_reason
from app.openai_adapter import fetch_checked
from app.scope import parse_scope


@pytest.fixture(autouse=True)
def _port(monkeypatch):
    monkeypatch.setattr(auth._S, "port", 8123)
    monkeypatch.setenv("PENTEST_BRIDGE_PORT", "8124")


LOCAL_SCOPE = parse_scope("http://127.0.0.1:3000", "localhost, 127.0.0.1")  # scope lists the loopback host


@pytest.mark.parametrize("host", ["127.0.0.1", "localhost", "LOCALHOST.", "127.1", "0x7f000001", "2130706433",
                                  "::1", "[::1]", "::ffff:127.0.0.1", "0.0.0.0", "app.localhost",
                                  "host.docker.internal", "127.5.6.7"])
def test_loopback_aliases_on_backend_ports_are_self(host):
    assert self_guard.is_self(host, 8123, resolve=False)
    assert self_guard.is_self(host, 8124, resolve=False)  # the bridge port
    assert not self_guard.is_self(host, 3000, resolve=False)
    assert not self_guard.is_self(host, None, resolve=False)


def test_non_local_hosts_are_not_self():
    for host in ("10.0.0.5", "target.test", "169.254.169.254"):
        assert not self_guard.is_self(host, 8123, resolve=False)


def test_undefined_scope_reason():
    assert self_guard.undefined_scope_reason("127.0.0.1", 3000)
    assert self_guard.undefined_scope_reason("169.254.169.254", 80)
    assert self_guard.undefined_scope_reason("fe80::1", 80)
    assert self_guard.undefined_scope_reason("10.0.0.5", 80) is None
    assert self_guard.undefined_scope_reason("target.test", 443, resolve=False) is None


def test_http_tool_refuses_backend_even_when_scope_lists_loopback(tmp_path):
    for url in ("http://127.0.0.1:8123/api/permissions/x", "http://localhost:8124/", "http://[::1]:8123/",
                "http://127.1:8123/"):
        assert "sonata backend itself" in (http_tool._scope_refusal(LOCAL_SCOPE, url) or ""), url
    assert http_tool._scope_refusal(LOCAL_SCOPE, "http://127.0.0.1:3000/") is None
    # undefined scope: loopback / link-local refused, an ordinary host is not
    assert http_tool._scope_refusal(parse_scope("", ""), "http://127.0.0.1:3000/")
    assert http_tool._scope_refusal(None, "http://127.0.0.1:3000/") is None  # explicit opt-out
    assert http_tool._scope_refusal(parse_scope("", ""), "http://169.254.169.254/latest/meta-data/")
    assert http_tool._scope_refusal(None, "http://10.0.0.5/") is None

    seen = []
    tr = httpx.MockTransport(lambda r: seen.append(r) or httpx.Response(200))
    res = asyncio.run(http_tool.http_request(method="GET", url="http://localhost:8123/api/settings",
                                             scope=LOCAL_SCOPE, evidence_dir=str(tmp_path), transport=tr))
    assert res.refused and not seen


def test_http_tool_redirect_to_backend_not_followed(tmp_path):
    seen = []

    def handler(r):
        seen.append(str(r.url))
        return httpx.Response(302, headers={"Location": "http://127.0.0.1:8123/api/settings"})

    res = asyncio.run(http_tool.http_request(method="GET", url="http://127.0.0.1:3000/", scope=LOCAL_SCOPE,
                                             evidence_dir=str(tmp_path), follow_redirects=True,
                                             transport=httpx.MockTransport(handler)))
    assert res.refused and seen == ["http://127.0.0.1:3000/"]


def test_raw_http_and_browser_refuse_backend():
    assert "sonata backend" in raw_http_tool._scope_refusal(LOCAL_SCOPE, "127.0.0.1", 8123, False)
    assert raw_http_tool._scope_refusal(LOCAL_SCOPE, "127.0.0.1", 3000, False) is None
    assert raw_http_tool._scope_refusal(parse_scope("", ""), "localhost", 3000, False)  # undefined: refused
    approved = {"127.0.0.1:8123", "127.0.0.1"}
    assert not browser_tool.request_allowed("http://127.0.0.1:8123/api/x", LOCAL_SCOPE, approved)
    assert browser_tool.request_allowed("http://127.0.0.1:3000/x", LOCAL_SCOPE)
    assert not browser_tool.request_allowed("http://169.254.169.254/", None)
    assert browser_tool.request_allowed("https://example.test/", None)
    assert browser_tool.nav_escalation("http://localhost:8123/", None, approved)


def test_shell_and_web_hard_deny():
    for cmd in ("curl -s http://127.0.0.1:8123/api/sessions/s1/auto -X POST",
                "curl localhost:8124/api/permissions/1 -d '{\"allow\":true}'",
                "wget -qO- http://[::1]:8123/api/pentests"):
        assert hard_deny_reason("Bash", {"command": cmd}), cmd
    assert hard_deny_reason("Bash", {"command": "curl http://127.0.0.1:3000/"}) is None
    assert hard_deny_reason("WebFetch", {"url": "http://localhost:8123/docs"})
    assert hard_deny_reason("web_fetch", {"url": "https://example.test/"}) is None


def test_undefined_scope_escalates_local_destinations():
    r = _escalation_reason("Bash", {"command": "curl http://127.0.0.1:3000/"}, pentest={"scope": ""})
    assert r and "scope is not defined" in r
    r = _escalation_reason("Bash", {"command": "curl http://169.254.169.254/latest/meta-data/"}, pentest=None)
    assert r and "link-local" in r
    assert _escalation_reason("Bash", {"command": "curl https://example.test/"}, pentest={"scope": ""}) is None


def test_web_fetch_rechecks_every_redirect_hop():
    pentest = {"target_address": "https://app.acme.test", "scope": "app.acme.test"}
    seen: list[str] = []

    def handler(r):
        seen.append(str(r.url))
        if r.url.host == "app.acme.test" and r.url.path == "/":
            return httpx.Response(302, headers={"Location": "https://evil.test/steal"})
        if r.url.path == "/to-self":
            return httpx.Response(301, headers={"Location": "http://127.0.0.1:8123/api/settings"})
        return httpx.Response(200, text="ok")

    tr = httpx.MockTransport(handler)
    r, err = asyncio.run(fetch_checked("https://app.acme.test/", pentest, transport=tr))
    assert r is None and "evil.test" in err and seen == ["https://app.acme.test/"]
    seen.clear()
    r, err = asyncio.run(fetch_checked("https://app.acme.test/to-self", pentest, transport=tr))
    assert r is None and "sonata backend" in err and seen == ["https://app.acme.test/to-self"]
    seen.clear()
    r, err = asyncio.run(fetch_checked("https://app.acme.test/page", pentest, transport=tr))
    assert err is None and r.status_code == 200
    # the operator approved an out-of-scope first URL: it is fetched, but its redirects are still checked
    seen.clear()
    r, err = asyncio.run(fetch_checked("https://other.test/to-self", pentest, approved_first=True, transport=tr))
    assert r is None and seen == ["https://other.test/to-self"]


def test_web_fetch_hop_cap():
    loop = httpx.MockTransport(lambda r: httpx.Response(302, headers={"Location": "/again"}))
    r, err = asyncio.run(fetch_checked("https://app.acme.test/", {"scope": "app.acme.test"}, transport=loop))
    assert r is None and "redirects" in err
