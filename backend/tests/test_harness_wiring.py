"""Wiring of command_policy / scope / http_tool into the runtimes' shared gate, the http_request agent tool,
and the finding gate's http-evidence verification. No real network: httpx.MockTransport only."""

from __future__ import annotations

import asyncio
from pathlib import Path

import httpx
import pytest

from app import agent_http
from app import finding_gate as fg
from app.claude_adapter import SCOPE_TOOLING_ALLOW, _escalation_reason
from app.permissions import broker
from app.state import PENTESTS

PT = {"id": "pt-wire", "target_address": "https://staging.acme.test", "scope": "*.api.acme.test"}


def esc(cmd: str, pentest: dict | None = None) -> str | None:
    return _escalation_reason("Bash", {"command": cmd}, pentest=pentest)


# ---------------------------------------------------------------- 1. command policy
LEGACY_ESCALATED = [
    "rm -rf /tmp/x", "sudo apt install x", "mkfs.ext4 /dev/sdb1", "dd if=/dev/zero of=/dev/sda", "diskpart",
    "format C:", "echo x > /dev/sda", "shutdown -h now", "reboot", "net user bob pw /add",
    "reg add HKLM\\Software\\X", "chmod 777 /etc", "chown -R root /", "doas rm x", "runas /user:admin cmd",
    "net localgroup administrators bob /add", "reg delete HKCU\\X /f", "echo hi | sudo tee /etc/x",
    # active scan / brute-force tooling stays gated exactly as before
    "nmap -sV 10.0.0.5", "sqlmap -u http://t/?id=1", "ffuf -w w.txt -u http://t/FUZZ", "hydra -l a -P p ssh://t",
    "gobuster dir -u http://t -w w", "nuclei -u http://t", "hashcat -m 0 h.txt w.txt", "john --wordlist=w h.txt",
    "cd x && john h.txt", "/usr/sbin/john h.txt", "bash -c 'john h.txt'",
]


@pytest.mark.parametrize("cmd", LEGACY_ESCALATED)
def test_every_legacy_escalation_still_escalates(cmd):
    assert esc(cmd) is not None


@pytest.mark.parametrize("cmd", ["rm -f -r x", "rm --recursive --force x", "find . -delete",
                                 "Remove-Item -Recurse x", "rmdir /s x", "git clean -fdx"])
def test_audit_misses_now_escalate(cmd):
    assert esc(cmd) is not None


@pytest.mark.parametrize("cmd", ["grep john /etc/passwd", "echo format c:", "cat users.txt | grep -i john"])
def test_documented_false_positives_dropped(cmd):
    assert esc(cmd) is None


def test_reasons_come_from_the_classifier():
    r = esc("rm -f -r x")
    assert r and "recursive" in r.lower()
    assert esc("ls -la") is None and esc("curl -s http://t/ | grep x") is None


# ---------------------------------------------------------------- 2. scope
def test_out_of_scope_host_escalates_and_names_it():
    r = esc("curl -s https://evil.example.com/x", PT)
    assert r and "outside the engagement scope" in r and "evil.example.com" in r


def test_in_scope_and_undefined_scope_do_not_escalate():
    assert esc("curl -s https://staging.acme.test/login", PT) is None
    assert esc("curl -s https://v1.api.acme.test/u", PT) is None
    assert esc("curl -s https://evil.example.com/x", {"id": "p", "target_address": "", "scope": ""}) is None
    assert esc("curl -s https://evil.example.com/x", None) is None


def test_tooling_allowlist_is_short_and_honoured():
    assert len(SCOPE_TOOLING_ALLOW) <= 8
    assert esc("pip download x -i https://pypi.org/simple", PT) is None
    assert esc("git clone https://github.com/a/b", PT) is None


def test_scope_adds_to_existing_reasons():
    r = esc("nmap -sV evil.example.com", PT)
    assert r and "scan" in r and "evil.example.com" in r


def test_scope_lookup_by_pentest_id(monkeypatch):
    monkeypatch.setitem(PENTESTS, PT["id"], PT)
    assert _escalation_reason("Bash", {"command": "curl http://evil.example.com"}, pentest_id=PT["id"])
    assert _escalation_reason("WebFetch", {"url": "https://evil.example.com/a"}, pentest_id=PT["id"])
    assert _escalation_reason("WebFetch", {"url": "https://staging.acme.test/a"}, pentest_id=PT["id"]) is None


def test_http_request_methods():
    assert _escalation_reason("http_request", {"method": "GET", "url": "https://staging.acme.test/"}, pentest=PT) is None
    r = _escalation_reason("http_request", {"method": "POST", "url": "https://staging.acme.test/"}, pentest=PT)
    assert r and "POST" in r


# ---------------------------------------------------------------- 3. http_request tool
def _transport(seen: list):
    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        return httpx.Response(200, headers={"Set-Cookie": "session=abcdef123456; HttpOnly", "Server": "nginx"},
                              content=b"hello admin token=XYZ")
    return httpx.MockTransport(handler)


def _run(args, tmp_path, approve=None, transport=None):
    return asyncio.run(agent_http.run(args, session_id="s-http", pentest_id=PT["id"], cwd=str(tmp_path),
                                      approve=approve, transport=transport))


def test_get_records_evidence_and_redacts_cookie(tmp_path, monkeypatch):
    monkeypatch.setitem(PENTESTS, PT["id"], PT)
    seen: list = []
    out = _run({"url": "https://staging.acme.test/x"}, tmp_path, transport=_transport(seen))
    assert "-> 200" in out and "evidence_id: ev-" in out and "token=XYZ" in out
    assert "abcdef123456" not in out and "session=…; HttpOnly" in out
    ev = out.split("evidence_id: ")[1].split()[0]
    assert (tmp_path / "outputs" / "evidence" / f"{ev}.json").is_file() and len(seen) == 1


def test_non_get_refused_without_approver_and_gated_with_one(tmp_path, monkeypatch):
    monkeypatch.setitem(PENTESTS, PT["id"], PT)
    seen: list = []
    out = _run({"method": "POST", "url": "https://staging.acme.test/x", "body": "a=b"}, tmp_path,
               transport=_transport(seen))
    assert out.startswith("REFUSED") and seen == []
    asked: list = []

    async def deny(reason, inp):
        asked.append(reason)
        return {"allow": False, "message": "no"}
    out = _run({"method": "POST", "url": "https://staging.acme.test/x"}, tmp_path, deny, _transport(seen))
    assert out.startswith("DENIED") and seen == [] and "POST" in asked[0]

    async def allow(reason, inp):
        return {"allow": True}
    out = _run({"method": "POST", "url": "https://staging.acme.test/x"}, tmp_path, allow, _transport(seen))
    assert "-> 200" in out and len(seen) == 1


def test_out_of_scope_host_needs_approval_then_is_sent(tmp_path, monkeypatch):
    monkeypatch.setitem(PENTESTS, PT["id"], PT)
    seen: list = []
    out = _run({"url": "https://other.example.com/"}, tmp_path, transport=_transport(seen))
    assert out.startswith("REFUSED") and "other.example.com" in out and seen == []

    async def allow(reason, inp):
        return {"allow": True}
    out = _run({"url": "https://other.example.com/"}, tmp_path, allow, _transport(seen))
    assert "-> 200" in out and len(seen) == 1


PT_PORT = {"id": "pt-port", "target_address": "http://vault.example.local:8002",
           "scope": "vault.example.local:8002 and 10.0.0.5:8002 only"}


@pytest.mark.parametrize("name", ["vault.example.local", "10.0.0.5"])
def test_port_scoped_engagement_gate(name):
    assert esc(f"curl -s http://{name}:8002/", PT_PORT) is None
    for port in (8001, 8003, 10000):
        r = esc(f"curl -s http://{name}:{port}/", PT_PORT)
        assert r and "outside the engagement scope" in r and f"{name}:{port}" in r and "8002" in r
        r = _escalation_reason("WebFetch", {"url": f"http://{name}:{port}/"}, pentest=PT_PORT)
        assert r and f"{name}:{port}" in r
        r = _escalation_reason("http_request", {"method": "GET", "url": f"http://{name}:{port}/"}, pentest=PT_PORT)
        assert r and f"{name}:{port}" in r
    assert _escalation_reason("http_request", {"method": "GET", "url": f"http://{name}:8002/a"},
                              pentest=PT_PORT) is None
    r = esc(f"curl -s {name}", PT_PORT)  # bare host → curl's default port 80
    assert r and f"{name}:80" in r
    r = esc(f"nmap -p 8001-8003 {name}", PT_PORT)
    assert r and f"{name}:8001,8003" in r and "outside the in-scope set" in r
    assert "outside the engagement scope" not in (esc(f"nmap -p 8002 {name}", PT_PORT) or "")
    r = esc(f"python3 x.py --target {name}", PT_PORT)  # port not determinable → escalate, naming the ports
    assert r and "could not be determined" in r and "8002" in r


def test_port_scoped_approval_widens_that_port_only(tmp_path, monkeypatch):
    monkeypatch.setitem(PENTESTS, PT_PORT["id"], PT_PORT)
    seen: list = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(str(req.url))
        if req.url.port == 8001:
            return httpx.Response(302, headers={"Location": "http://10.0.0.5:8003/"})
        return httpx.Response(200, content=b"ok")

    async def allow(reason, inp):
        return {"allow": True}
    out = asyncio.run(agent_http.run({"url": "http://10.0.0.5:8001/", "follow_redirects": True},
                                     session_id="s-port", pentest_id=PT_PORT["id"], cwd=str(tmp_path),
                                     approve=allow, transport=httpx.MockTransport(handler)))
    # the approved :8001 request was sent; its redirect to :8003 (same IP, NOT approved) was refused
    assert seen == ["http://10.0.0.5:8001/"] and "REFUSED to continue" in out and ":8003" in out


def test_grants_follow_web_fetch_or_shell():
    from app.roles import ROLES, role_for
    assert agent_http.granted(ROLES["validator"])
    assert agent_http.granted(role_for("vulnerability-researcher", "bugbounty"))
    assert not agent_http.granted(ROLES["ctf-coordinator"])


def test_own_loop_exposes_http_request_and_counts_it_as_provenance(tmp_path):
    from app.openai_adapter import OpenAIAgent, counts_as_provenance
    from app.roles import ROLES
    a = OpenAIAgent("s", lambda _e: None, system_prompt="", model="m", base_url="u", api_key="k",
                    cwd=str(tmp_path), pentest_id=None, role=ROLES["validator"])
    assert "http_request" in a._handlers
    b = OpenAIAgent("s", lambda _e: None, system_prompt="", model="m", base_url="u", api_key="k",
                    cwd=str(tmp_path), pentest_id=None, role=ROLES["ctf-coordinator"])
    assert "http_request" not in b._handlers
    assert counts_as_provenance("http_request", {"url": "x"})


# ---------------------------------------------------------------- 5a. own-loop tags its requests
def test_own_loop_requests_are_session_tagged(tmp_path):
    from app.openai_adapter import OpenAIAgent
    from app.roles import ROLES

    async def go():
        events: list = []

        async def pub(e):
            events.append(e)
        a = OpenAIAgent("s-tag", pub, system_prompt="", model="m", base_url="u", api_key="k",
                        cwd=str(tmp_path), pentest_id=None, role=ROLES["validator"])
        for name, args in (("run_shell", {"command": "rm -rf ./nothing-here"}), ("ask_user", {"question": "?"})):
            t = asyncio.create_task(a._handlers[name](args))
            for _ in range(200):
                if broker.pending_for("s-tag"):
                    break
                await asyncio.sleep(0.01)
            assert broker.pending_for("s-tag"), name
            assert broker.cancel_session("s-tag") == 1
            out = await t
            assert "DENIED" in out or "session stopped" in out
    asyncio.run(go())


# ---------------------------------------------------------------- 4. finding gate + http evidence
def _record(tmp_path) -> tuple[str, str]:
    from app.http_tool import http_request
    from app.scope import parse_scope
    ev_dir = str(tmp_path / "outputs" / "evidence")
    r = asyncio.run(http_request(method="GET", url="https://staging.acme.test/x", scope=parse_scope(
        PT["target_address"], PT["scope"]), evidence_dir=ev_dir, transport=_transport([])))
    return ev_dir, r.evidence_id


def test_http_evidence_verified_tampered_missing(tmp_path):
    ev_dir, ev = _record(tmp_path)
    assert fg.is_http_evidence_id(ev) and not fg.is_http_evidence_id("evidence-sqli-1a2b3c")
    text, err = fg.http_evidence(ev_dir, ev)
    assert not err and "staging.acme.test" in text
    st = fg.gate_validation("validated", evidence_text=text, target_address=PT["target_address"])
    assert st[0] == fg.VALIDATED and st[1] == fg.PROV_CONFIRMED
    _t, err = fg.http_evidence(ev_dir, "ev-20990101T000000000000Z-deadbeef")
    assert err and fg.gate_validation("validated", evidence_error=err)[0] == fg.NEEDS_INFO
    resp = Path(ev_dir) / f"{ev}.response.txt"
    resp.write_bytes(resp.read_bytes().replace(b"token=XYZ", b"token=ABC"))
    _t, err = fg.http_evidence(ev_dir, ev)
    st = fg.gate_validation("validated", evidence_error=err)
    assert err and st[:2] == (fg.NEEDS_INFO, fg.PROV_MISSING) and "hash" in st[2]
    assert fg.gate_validation("refuted", evidence_error=err)[0] == fg.REFUTED  # only 'validated' is gated


def test_val_finding_callback_verifies_http_evidence(tmp_path):
    from app.orchestration import make_callbacks
    base = tmp_path / "outputs"
    base.mkdir(parents=True, exist_ok=True)
    _ev_dir, ev = _record(tmp_path)
    rec_finding, _rd, val_finding, _cp = make_callbacks(str(base), PT["target_address"])
    row = rec_finding({"title": "IDOR on /x", "severity": "high", "detail": "d", "source_role": "researcher"})
    assert row and row.get("id")
    ok = val_finding({"id": row["id"], "status": "validated", "evidence_id": ev})
    assert ok["status"] == "validated" and ok.get("provenance") == fg.PROV_CONFIRMED
    bad = val_finding({"id": row["id"], "status": "validated", "evidence_id": "ev-20990101T000000000000Z-deadbeef"})
    assert bad["status"] == fg.NEEDS_INFO and "does not name an intact" in (bad.get("gate_reason") or "")
