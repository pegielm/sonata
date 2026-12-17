"""Optional browser tool (app/browser_tool.py): unavailable path (Playwright absent), pure scope/argument
decisions, and the action dispatcher driven by a FAKE page (no browser is ever launched here)."""

from __future__ import annotations

import asyncio
import json
import os
import uuid
from types import SimpleNamespace as NS

import pytest

from app import agent_extra, browser_tool as bt
from app import scope as _scope
from app.roles import get_role
from app.state import PENTESTS


@pytest.fixture
def pentest(tmp_path):
    pid = "br-" + uuid.uuid4().hex[:8]
    p = {"id": pid, "name": "b", "target_address": "http://app.acme.test", "scope": "*.acme.test",
         "working_dir": str(tmp_path), "agents": []}
    PENTESTS[pid] = p
    yield p
    PENTESTS.pop(pid, None)


def test_unavailable_when_playwright_missing(monkeypatch, tmp_path):
    monkeypatch.setattr(bt, "available", lambda: False)
    out = asyncio.run(bt.run({"action": "goto", "url": "http://x.test"}, session_id="s", pentest_id=None,
                             cwd=str(tmp_path), approve=None))
    assert out == bt.UNAVAILABLE
    assert "pip install playwright" in out and "playwright install chromium" in out


def test_validate_arguments():
    assert bt.validate({"action": "nope"})[2].startswith("ERROR")
    assert bt.validate({"action": "goto"})[2].startswith("ERROR")
    assert bt.validate({"action": "goto", "url": "file:///etc/passwd"})[2].startswith("ERROR")
    assert bt.validate({"action": "goto", "url": "javascript:alert(1)"})[2].startswith("ERROR")
    a, p, e = bt.validate({"action": "goto", "url": "app.acme.test/x"})
    assert e is None and p["url"] == "https://app.acme.test/x"
    assert bt.validate({"action": "click"})[2].startswith("ERROR")
    assert bt.validate({"action": "type", "selector": "#q"})[2].startswith("ERROR")
    assert bt.validate({"action": "wait_for", "ms": 999999})[1]["ms"] == 10_000
    assert bt.validate({"action": "wait_for", "ms": "x"})[2].startswith("ERROR")
    assert bt.validate({"action": "eval"})[2].startswith("ERROR")
    assert bt.validate({"action": "content"}) == ("content", {}, None)


def test_scope_decisions(pentest):
    sc = _scope.parse_scope(pentest["target_address"], pentest["scope"])
    assert bt.request_allowed("http://app.acme.test/a.js", sc)
    assert bt.request_allowed("https://cdn.acme.test/x.css", sc)
    assert not bt.request_allowed("https://evil.example/x.js", sc)
    assert bt.request_allowed("https://evil.example/x.js", sc, {"evil.example"})  # operator-approved host
    assert bt.request_allowed("data:text/plain,hi", sc) and bt.request_allowed("about:blank", sc)
    undefined = _scope.parse_scope(None, None)
    assert bt.request_allowed("https://anything.example/", undefined)  # undefined scope → nothing blocked
    assert bt.nav_escalation("http://app.acme.test/", pentest) is None
    assert "outside the engagement scope" in bt.nav_escalation("https://evil.example/", pentest)
    assert bt.nav_escalation("https://evil.example/", pentest, {"evil.example"}) is None


def test_redact_cookie_value():
    assert bt.redact_value("abcdefghij") == "abcd…(10 chars)"
    assert bt.redact_value("abc") == "abc"


# ---------------------------------------------------------------- fake page
class FakeLocator:
    def __init__(self, page, text):
        self.page, self.text = page, text

    @property
    def first(self):
        return self

    async def click(self, timeout=None):
        self.page.calls.append(("click_text", self.text))


class FakePage:
    def __init__(self):
        self.url = "about:blank"
        self.calls = []
        self.keyboard = NS(press=self._press)

    async def _press(self, key):
        self.calls.append(("press", key))

    async def goto(self, url, wait_until=None, timeout=None):
        self.url = url.rstrip("/") + "/home"
        return NS(status=200)

    async def title(self):
        return "Home"

    async def click(self, sel, timeout=None):
        self.calls.append(("click", sel))

    def get_by_text(self, text):
        return FakeLocator(self, text)

    async def fill(self, sel, text, timeout=None):
        self.calls.append(("fill", sel, text))

    async def wait_for_selector(self, sel, timeout=None):
        return True

    async def wait_for_timeout(self, ms):
        return None

    async def inner_text(self, sel):
        return "Welcome " + "x" * 50_000

    async def inner_html(self, sel):
        return f"<div id='{sel}'>hi</div>"

    async def content(self):
        return "<html><body>hi</body></html>"

    async def evaluate(self, js):
        return {"cookie": "c", "n": 1}

    async def screenshot(self, path, full_page=False):
        with open(path, "wb") as fh:
            fh.write(b"\x89PNG")


class FakeContext:
    async def cookies(self):
        return [{"name": "session", "value": "supersecretvalue", "domain": "app.acme.test", "path": "/",
                 "httpOnly": True, "secure": False, "sameSite": "Lax"}]


def _unframe(text):
    """The data between an envelope's open and end markers."""
    lines = text.splitlines()
    start = next(i for i, ln in enumerate(lines) if ln.startswith("<<untrusted-data:"))
    end = next(i for i, ln in enumerate(lines) if ln.startswith("<<end-untrusted-data"))
    return "\n".join(lines[start + 1:end])


def _run(bs, args, pentest, tmp_path, approve=None, sid="s1"):
    return asyncio.run(bt.run(args, session_id=sid, pentest_id=pentest["id"], cwd=str(tmp_path), approve=approve,
                              _session=bs))


def test_dispatcher_actions_with_fake_page(pentest, tmp_path):
    bs = bt.BrowserSession(FakePage(), FakeContext())
    out = _run(bs, {"action": "goto", "url": "http://app.acme.test/"}, pentest, tmp_path)
    assert "→ 200" in out and "http://app.acme.test/home" in out and "evidence br-" in out
    ev_dir = tmp_path / "outputs" / "evidence"
    [meta_file] = [p for p in ev_dir.iterdir() if p.suffix == ".json"]  # goto evidence only (so far)
    meta = json.loads(meta_file.read_text(encoding="utf-8"))
    assert meta["kind"] == "browser_goto" and meta["status"] == 200 and meta["final_url"].endswith("/home")

    assert "clicked #go" in _run(bs, {"action": "click", "selector": "#go"}, pentest, tmp_path)
    assert "text='Login'" in _run(bs, {"action": "click", "text": "Login"}, pentest, tmp_path)
    assert "typed 5 chars" in _run(bs, {"action": "type", "selector": "#q", "text": "<svg>"}, pentest, tmp_path)
    assert "pressed Enter" in _run(bs, {"action": "press", "key": "Enter"}, pentest, tmp_path)
    assert "waited 50 ms" in _run(bs, {"action": "wait_for", "ms": 50}, pentest, tmp_path)
    content = _run(bs, {"action": "content"}, pentest, tmp_path)
    assert "Welcome" in content and "elided" in content and len(content) < 13_000  # clipped
    assert "<div" in _run(bs, {"action": "html", "selector": "#a"}, pentest, tmp_path)
    ev = _run(bs, {"action": "eval", "js": "() => 1"}, pentest, tmp_path)
    assert "<<untrusted-data:browser-eval" in ev  # page-derived output is framed as untrusted data
    assert json.loads(_unframe(ev)) == {"cookie": "c", "n": 1}
    shot = _run(bs, {"action": "screenshot"}, pentest, tmp_path)
    assert "outputs/evidence/br-shot-" in shot and any(p.suffix == ".png" for p in ev_dir.iterdir())
    cookies = json.loads(_run(bs, {"action": "cookies"}, pentest, tmp_path))
    assert cookies[0]["value"].startswith("supe") and "supersecretvalue" not in json.dumps(cookies)

    bs.on_console(NS(type="error", text="Uncaught ReferenceError"))
    bs.on_pageerror("XSS fired")
    bs.on_dialog_text("alert", "1")
    con = _run(bs, {"action": "console"}, pentest, tmp_path)
    assert "XSS fired" in con and "[dialog:alert] 1" in con
    assert "no console" in _run(bs, {"action": "console"}, pentest, tmp_path)  # drained

    bs.on_response(NS(request=NS(method="GET"), url="http://app.acme.test/api", status=401))
    assert "GET http://app.acme.test/api → 401" in _run(bs, {"action": "network"}, pentest, tmp_path)


def test_blocked_requests_are_listed_not_silent(pentest, tmp_path):
    bs = bt.BrowserSession(FakePage(), FakeContext())
    bs.blocked.append("GET https://evil.example/x.js (script)")
    out = _run(bs, {"action": "content"}, pentest, tmp_path)
    assert "BLOCKED out-of-scope" in out and "evil.example" in out
    assert "BLOCKED" not in _run(bs, {"action": "content"}, pentest, tmp_path)


def test_out_of_scope_goto_escalates(pentest, tmp_path):
    bs = bt.BrowserSession(FakePage(), FakeContext())
    # a runtime that can't pause (bridge) → refused, nothing navigated
    out = _run(bs, {"action": "goto", "url": "https://evil.example/"}, pentest, tmp_path, approve=None)
    assert out.startswith("REFUSED") and bs.page.url == "about:blank"
    asked = []

    async def deny(reason, inp):
        asked.append((reason, inp))
        return {"allow": False, "message": "no"}
    assert _run(bs, {"action": "goto", "url": "https://evil.example/"}, pentest, tmp_path, approve=deny).startswith("DENIED")
    assert asked and asked[0][1]["url"] == "https://evil.example/"

    async def allow(reason, inp):
        return {"allow": True}
    assert "→ 200" in _run(bs, {"action": "goto", "url": "https://evil.example/"}, pentest, tmp_path, approve=allow)
    # the approved host AND port only, for this session (was the bare host, i.e. every port of it)
    assert bs.approved == {"evil.example:443"}
    assert bt.request_allowed("https://evil.example/x.js", bs.scope, bs.approved)
    assert not bt.request_allowed("https://evil.example:8443/x.js", _scope.parse_scope(
        pentest["target_address"], pentest["scope"]), bs.approved)


def test_errors_are_tool_errors(pentest, tmp_path):
    page = FakePage()

    async def boom(sel, timeout=None):
        raise TimeoutError("Timeout 10000ms exceeded")
    page.click = boom
    out = _run(bt.BrowserSession(page, FakeContext()), {"action": "click", "selector": "#x"}, pentest, tmp_path)
    assert out.startswith("ERROR: browser click failed")


def test_grants_and_registration(tmp_path):
    rd_val, rd_rep, rd_coord = get_role("validator"), get_role("reporter"), get_role("ctf-coordinator")
    assert agent_extra.browser_granted(rd_val)
    assert agent_extra.lesson_granted(rd_rep) and not agent_extra.lesson_granted(rd_val)
    assert "propose_lesson" in agent_extra.prompt_hints(rd_rep, "openai")
    assert "browser" in agent_extra.prompt_hints(rd_val, "codex") and '"tool":"browser"' in agent_extra.prompt_hints(rd_val, "codex")
    assert "browser" in agent_extra.prompt_hints(rd_val, "copilot")  # wired in copilot_adapter too
    assert '"tool":"browser"' not in agent_extra.prompt_hints(rd_val, "copilot")  # no bridge example there

    from app.openai_adapter import OpenAIAgent

    async def pub(_e):
        pass
    a = OpenAIAgent("s-br", pub, system_prompt="S", model="m", base_url="http://x", api_key="k", cwd=str(tmp_path),
                    pentest_id=None, role="validator")
    names = {t["function"]["name"] for t in a._tools}
    assert "browser" in names and "propose_lesson" not in names
    r = OpenAIAgent("s-rep", pub, system_prompt="S", model="m", base_url="http://x", api_key="k", cwd=str(tmp_path),
                    pentest_id=None, role="reporter")
    assert "propose_lesson" in {t["function"]["name"] for t in r._tools}


def test_bridge_dispatch(monkeypatch, tmp_path):
    monkeypatch.setattr(bt, "available", lambda: False)
    agent = NS(role_def=get_role("validator"), session_id="s", pentest_id=None, cwd=str(tmp_path), _raw_full=[])
    res = asyncio.run(agent_extra.bridge_dispatch(agent, "browser", {"action": "content"}))
    assert res == {"ok": False, "result": bt.UNAVAILABLE}
    res = asyncio.run(agent_extra.bridge_dispatch(agent, "propose_lesson", {}))
    assert res["ok"] is False and "not available" in res["result"]
    assert asyncio.run(agent_extra.bridge_dispatch(agent, "record_data", {})) is None


def test_shutdown_is_harmless_when_unused():
    asyncio.run(bt.shutdown())
    assert os.environ is not None
