"""The two approval toggles are INDEPENDENT dimensions (app.autonomy.classify_permission / decide_permission):

  * auto_approve_out_of_scope — the DESTINATION dimension only
  * auto_approve_risky        — the ACTION dimension only

A shell command that is both out of scope and risky needs both; HTTP tools to an out-of-scope destination are
covered by the out-of-scope toggle for every method, except a write under http_write_policy=always-ask.
Also covers raw_http_request's scope-aware gate (agent_raw_http) and its evidence redaction."""

from __future__ import annotations

import asyncio
import json
import uuid
from pathlib import Path

import pytest

from app import autonomy as au
from app.autonomy import GatePolicy

SCOPED = {"id": "", "target_address": "http://10.0.0.5", "scope": "10.0.0.5"}
NONE = GatePolicy("assisted")
OOS = GatePolicy("assisted", auto_approve_out_of_scope=True)
RISKY = GatePolicy("assisted", auto_approve_risky=True)
BOTH = GatePolicy("assisted", auto_approve_risky=True, auto_approve_out_of_scope=True)


def _decide(tool, inp, policy, pentest=SCOPED, reason="x"):
    return au.decide_permission(au.classify_permission(tool, inp, reason, pentest), policy)


def sh(cmd):
    return "Bash", {"command": cmd}


def web(method, url):
    return "http_request", {"method": method, "url": url}


# (request, pentest overrides, {policy: expected action})
TABLE = [
    # in scope + safe action → nothing needed
    (sh("curl -s http://10.0.0.5/"), {}, {"none": "approve", "oos": "approve", "risky": "approve", "both": "approve"}),
    # in scope + risky action → risky toggle only
    (sh("rm -rf ./outputs"), {}, {"none": "human", "oos": "human", "risky": "approve", "both": "approve"}),
    # out of scope + benign → out-of-scope toggle only
    (sh("curl -s http://8.8.8.8/"), {}, {"none": "human", "oos": "approve", "risky": "human", "both": "approve"}),
    # out of scope + risky (the combined case) → BOTH toggles
    (sh("rm -rf ~/ ; curl http://8.8.8.8/"), {}, {"none": "human", "oos": "human", "risky": "human",
                                                  "both": "approve"}),
    (sh("sudo nmap -sS 8.8.8.8"), {}, {"none": "human", "oos": "human", "risky": "human", "both": "approve"}),
    # HTTP tools: in scope
    (web("GET", "http://10.0.0.5/a"), {}, {"none": "approve", "oos": "approve", "risky": "approve", "both": "approve"}),
    (web("DELETE", "http://10.0.0.5/a"), {}, {"none": "human", "oos": "human", "risky": "approve", "both": "approve"}),
    (web("POST", "http://10.0.0.5/a"), {"http_write_policy": "ask"},
     {"none": "human", "oos": "human", "risky": "approve", "both": "approve"}),
    # in-scope write under always-ask: auto_approve_risky OWNS it and overrides always-ask (oos toggle doesn't).
    (web("POST", "http://10.0.0.5/a"), {"http_write_policy": "always-ask"},
     {"none": "human", "oos": "human", "risky": "approve", "both": "approve"}),
    # HTTP tools: out of scope → the out-of-scope toggle covers EVERY method …
    (web("GET", "http://8.8.8.8/"), {}, {"none": "human", "oos": "approve", "risky": "human", "both": "approve"}),
    (web("POST", "http://8.8.8.8/"), {}, {"none": "human", "oos": "approve", "risky": "human", "both": "approve"}),
    (web("PUT", "http://8.8.8.8/"), {"http_write_policy": "ask"},
     {"none": "human", "oos": "approve", "risky": "human", "both": "approve"}),
    (web("DELETE", "http://8.8.8.8/"), {}, {"none": "human", "oos": "approve", "risky": "human", "both": "approve"}),
    # … including a write under http_write_policy=always-ask: auto_approve_out_of_scope OWNS it and overrides
    # always-ask (every method, every level).
    (web("POST", "http://8.8.8.8/"), {"http_write_policy": "always-ask"},
     {"none": "human", "oos": "approve", "risky": "human", "both": "approve"}),
    (web("GET", "http://8.8.8.8/"), {"http_write_policy": "always-ask"},
     {"none": "human", "oos": "approve", "risky": "human", "both": "approve"}),
    (("WebFetch", {"url": "http://evil.example/"}), {},
     {"none": "human", "oos": "approve", "risky": "human", "both": "approve"}),
    # raw_http_request: method from the request line(s)
    (("raw_http_request", {"host": "10.0.0.5", "port": 80, "tls": False, "raw": "GET / HTTP/1.1\r\nHost: t\r\n\r\n"}),
     {}, {"none": "approve", "oos": "approve", "risky": "approve", "both": "approve"}),
    (("raw_http_request", {"host": "10.0.0.5", "port": 80, "tls": False,
                           "raw": "GET / HTTP/1.1\r\nHost: t\r\n\r\nDELETE /x HTTP/1.1\r\nHost: t\r\n\r\n"}),
     {}, {"none": "human", "oos": "human", "risky": "approve", "both": "approve"}),
    (("raw_http_request", {"host": "8.8.8.8", "port": 80, "tls": False, "raw": "POST / HTTP/1.1\r\n\r\n"}),
     {}, {"none": "human", "oos": "approve", "risky": "human", "both": "approve"}),
]
POLICIES = {"none": NONE, "oos": OOS, "risky": RISKY, "both": BOTH}


@pytest.mark.parametrize("req, extra, expected", TABLE)
def test_toggle_decision_table(req, extra, expected):
    tool, inp = req
    pt = {**SCOPED, **extra}
    got = {k: _decide(tool, inp, p, pt).action for k, p in POLICIES.items()}
    assert got == expected, (tool, inp, got)


def test_out_of_scope_risky_command_needs_both_toggles():
    v = au.classify_permission(*sh("rm -rf ~/ ; curl http://8.8.8.8/"), "contacts host(s) outside the "
                               "engagement scope: 8.8.8.8", SCOPED)
    assert v.out_of_scope and v.base_tier == "risky" and v.category == "destructive"
    d = au.decide_permission(v, OOS)
    assert d.action == "human" and "auto_approve_risky" in d.reason
    d = au.decide_permission(v, RISKY)
    assert d.action == "human" and "auto_approve_out_of_scope" in d.reason
    d = au.decide_permission(v, BOTH)
    assert d.action == "approve" and d.risky
    assert set(d.toggles) == {"auto_approve_out_of_scope", "auto_approve_risky"}
    assert "auto_approve_out_of_scope" in d.reason and "auto_approve_risky" in d.reason


def test_gate_reason_out_of_scope_mark_still_classifies_the_command():
    # even when only the gate's reason says "out of scope" (no pentest scope to re-check), the command is judged
    v = au.classify_permission("Bash", {"command": "rm -rf /srv"}, "contacts host(s) outside the engagement "
                               "scope: x", None)
    assert v.out_of_scope and v.base_tier == "risky"
    assert au.decide_permission(v, OOS).action == "human"
    benign = au.classify_permission("Bash", {"command": "curl http://x/"}, "contacts host(s) outside the "
                                    "engagement scope: x", None)
    assert au.decide_permission(benign, OOS).action == "approve"


def test_unknown_tool_with_only_a_scope_reason_needs_only_the_scope_toggle():
    v = au.classify_permission("browser", {"action": "goto"}, "contacts host(s) outside the engagement scope: a",
                               None)
    assert v.tier == "risky" and au.decide_permission(v, OOS).action == "approve"
    v2 = au.classify_permission("browser", {}, "contacts host(s) outside the engagement scope: a; something else",
                                None)
    assert au.decide_permission(v2, OOS).action == "human" and au.decide_permission(v2, BOTH).action == "approve"


def test_headless_all_still_needs_the_out_of_scope_toggle():
    v = au.classify_permission(*sh("curl http://8.8.8.8/"), "x", SCOPED)
    assert au.decide_permission(v, au.headless_policy("all", SCOPED)).action == "deny"
    assert au.decide_permission(v, au.headless_policy("all", {**SCOPED, "auto_approve_out_of_scope": True})
                                ).action == "approve"


def test_verdict_reports_both_dimensions():
    v = au.classify_permission(*sh("rm -rf ~/ ; curl http://8.8.8.8/"), "x", SCOPED)
    assert v.out_of_scope is True and v.base_tier == "risky"


def test_raw_method_parsing():
    assert au.raw_http_method("GET / HTTP/1.1\r\n\r\n") == "GET"
    assert au.raw_http_method("GET / HTTP/1.1\\r\\nHost: x\\r\\n\\r\\n") == "GET"  # literal escapes
    assert au.raw_http_method("GET / HTTP/1.1\r\nContent-Length: 40\r\n\r\nPOST /admin HTTP/1.1\r\n\r\n") == "POST"
    assert au.raw_http_method("POST / HTTP/1.1\r\n\r\nPURGE /x HTTP/1.1\r\n\r\n") == "PURGE"
    assert au.raw_http_method("garbage") == "RAW"
    assert au.classify_permission("raw_http_request", {"host": "10.0.0.5", "port": 80, "raw": "garbage"}, "x",
                                  SCOPED).tier == "risky"


# ------------------------------------------------------------------------------------------------ launch note
def _pentest(tmp_path, **kw):
    from app.state import AGENT_META, PENTESTS

    pid = uuid.uuid4().hex[:12]
    p = {"id": pid, "name": "t", "working_dir": str(tmp_path), "mode": "pentest", "agents": [],
         "target_address": "http://10.0.0.5", "scope": "10.0.0.5", **kw}
    PENTESTS[pid] = p
    sid = uuid.uuid4().hex[:12]
    AGENT_META[sid] = {"session_id": sid, "pentest_id": pid, "role": "validator"}
    return p, sid


def _notes(p, sid):
    from app.state import bus

    async def go():
        q = bus.subscribe()
        await au.after_launch(p, sid)
        bus.unsubscribe(q)
        out = []
        while not q.empty():
            e = q.get_nowait()
            if e.get("kind") == "note":
                out.append(e["message"])
        return out
    return " ".join(asyncio.run(go()))


def test_launch_note_tells_the_truth(tmp_path):
    p, sid = _pentest(tmp_path, autonomy="assisted", auto_approve_out_of_scope=True)
    n = _notes(p, sid)
    assert "auto_approve_out_of_scope is ON" in n and "regardless of method" in n
    assert "still escalated" in n and "auto_approve_risky" in n
    p, sid = _pentest(tmp_path, autonomy="assisted", auto_approve_out_of_scope=True, auto_approve_risky=True,
                      http_write_policy="always-ask")
    n = _notes(p, sid)
    assert "always-ask" in n and "Together" in n


def test_auto_approval_is_audited_with_its_toggles(tmp_path):
    from app.permissions import broker

    p, sid = _pentest(tmp_path, autonomy="assisted", auto_approve_out_of_scope=True, auto_approve_risky=True)

    async def ask():
        rid, fut = broker.create(sid)
        await au.on_event({"kind": "permission_request", "session_id": sid, "request_id": rid, "tool": "Bash",
                           "input": {"command": "rm -rf ~/x ; curl http://8.8.8.8/"}, "reason": "x"})
        return fut
    fut = asyncio.run(ask())
    assert fut.result()["allow"] is True
    e = au.read_log(p)[-1]
    assert e["decision"] == "approved" and e["risky"] is True and e["out_of_scope"] is True
    assert set(e["toggles"]) == {"auto_approve_out_of_scope", "auto_approve_risky"}
    assert "auto_approve_out_of_scope" in e["reason"] and "auto_approve_risky" in e["reason"]


# ------------------------------------------------------------------------------------------------ raw_http
def test_raw_approval_reason_states_scope_and_shows_pipelined_payload():
    from app import agent_raw_http as arh
    from app import scope as _scope

    pt = {**SCOPED}
    raw = "GET / HTTP/1.1\r\nHost: a\r\n\r\nPOST /admin HTTP/1.1\r\nHost: a\r\n\r\n" + "x" * 3000
    ep = _scope.endpoint_from_url("http://8.8.8.8:80")
    reason, inp = arh.approval_request(raw, "8.8.8.8", 80, False, pt, ep)
    assert au.OUT_OF_SCOPE_MARK in reason and "2 request lines" in reason and "POST" in reason
    assert inp["raw"] == raw and inp["hidden_bytes"] == 0 and len(inp["request_lines"]) == 2
    assert inp["method"] == "POST"
    ep_in = _scope.endpoint_from_url("http://10.0.0.5:80")
    reason, inp = arh.approval_request("GET / HTTP/1.1\r\n\r\n", "10.0.0.5", 80, False, pt, ep_in)
    assert "is in the engagement scope" in reason and au.OUT_OF_SCOPE_MARK not in reason
    # the reason feeds the same toggle logic as every other tool
    v = au.classify_permission("raw_http_request", {"host": "8.8.8.8", "port": 80, "raw": raw},
                               arh.approval_request(raw, "8.8.8.8", 80, False, pt, ep)[0], pt)
    assert v.out_of_scope and au.decide_permission(v, OOS).action == "approve"


def _run_raw(args, pid, approve):
    from app import agent_raw_http as arh

    return asyncio.run(arh.run(args, session_id="s-" + uuid.uuid4().hex[:6], pentest_id=pid, cwd="/nonexistent",
                               approve=approve))


def test_raw_denied_out_of_scope_never_widens_and_reason_says_so(tmp_path):
    p, _ = _pentest(tmp_path)
    seen = {}

    async def deny(reason, inp):
        seen["reason"], seen["inp"] = reason, inp
        return {"allow": False, "message": "no"}
    out = _run_raw({"host": "8.8.8.8", "port": 80, "tls": False, "raw": "GET / HTTP/1.1\r\n\r\n"}, p["id"], deny)
    assert out.startswith("DENIED") and au.OUT_OF_SCOPE_MARK in seen["reason"]


def test_raw_request_size_cap(tmp_path):
    from app import raw_http_tool

    p, _ = _pentest(tmp_path)

    async def never(reason, inp):  # pragma: no cover - must not be asked
        raise AssertionError("asked for approval of an oversized payload")
    out = _run_raw({"host": "10.0.0.5", "port": 80, "raw": "GET / HTTP/1.1\r\n\r\n" + "A" *
                    (raw_http_tool.MAX_REQUEST_BYTES + 1)}, p["id"], never)
    assert out.startswith("ERROR") and "cap" in out
    res = asyncio.run(raw_http_tool.raw_request(host="127.0.0.1", port=1, tls=False,
                                                raw=b"A" * (raw_http_tool.MAX_REQUEST_BYTES + 1), scope=None,
                                                evidence_dir=str(tmp_path)))
    assert res.refused and "cap" in (res.reason or "")


def test_raw_policy_path_logs_and_refuses_supervised(tmp_path):
    p, _ = _pentest(tmp_path)  # supervised: no human can be asked on this runtime → refused
    out = _run_raw({"host": "10.0.0.5", "port": 80, "raw": "GET / HTTP/1.1\r\n\r\n"}, p["id"], None)
    assert out.startswith("REFUSED") and "is in the engagement scope" in out


def test_raw_redaction_mirrors_http_tool(tmp_path):
    from app.http_tool import verify_evidence
    from app.raw_http_tool import raw_request

    async def go():
        async def handle(reader, writer):
            await reader.read(65536)
            writer.write(b"HTTP/1.1 200 OK\r\nSet-Cookie: session=SECRETSESSION; HttpOnly\r\n"
                         b"Content-Length: 5\r\n\r\nhello")
            await writer.drain()
            writer.close()
        srv = await asyncio.start_server(handle, "127.0.0.1", 0)
        port = srv.sockets[0].getsockname()[1]
        async with srv:
            return await raw_request(host="127.0.0.1", port=port, tls=False, read_timeout=2,
                                     raw="GET / HTTP/1.1\r\nHost: t\r\nAuthorization: Bearer TOPSECRETTOKEN\r\n"
                                         "Cookie: a=COOKIEVALUE\r\n\r\n", scope=None, evidence_dir=str(tmp_path))
    res = asyncio.run(go())
    model = res.for_model()
    assert "SECRETSESSION" not in model and "session=…; HttpOnly" in model  # name + attributes kept
    req = Path(res.evidence_paths["request"]).read_text(encoding="utf-8")
    resp = Path(res.evidence_paths["response"]).read_text(encoding="utf-8")
    assert "TOPSECRETTOKEN" not in req and "COOKIEVALUE" not in req and "Authorization: Bear…" in req
    assert "SECRETSESSION" not in resp and "hello" in resp  # bodies untouched, like http_tool
    assert verify_evidence(str(tmp_path), res.evidence_id) and verify_evidence(str(tmp_path), res.evidence_id,
                                                                               "hello")
    meta = json.loads(Path(res.evidence_paths["meta"]).read_text(encoding="utf-8"))
    assert meta["request_sha256"] and meta["raw_response_sha256"]
