"""The `http_request` agent tool — one implementation shared by every runtime that exposes it.

Wraps :func:`app.http_tool.http_request` (scope-checked, evidence-recorded) with the SAME approval gate as
shell commands (`claude_adapter._escalation_reason`): a non-GET/HEAD/OPTIONS method or an out-of-scope host
pauses for the operator. Evidence lands in ``<workspace>/outputs/evidence`` — the directory the finding gate
verifies ``ev-…`` evidence ids against (orchestration.make_callbacks).

Runtimes that cannot pause mid-tool for a human (the Codex/Cursor bridge helper times out after 40 s) pass
``approve=None``: a request that would escalate is then decided by the pentest's autonomy policy
(`autonomy.classify_permission` — e.g. an in-scope POST at assisted level is approved and logged); anything the
policy would hand to a human is REFUSED with an explanation, never silently sent.
"""

from __future__ import annotations

import json
import os
from typing import Any, Awaitable, Callable

from . import http_tool
from . import pacing as _pacing
from . import scope as _scope
from .claude_adapter import _AUTO_APPROVE, _escalation_reason, _pentest_doc, host_protected_reason

Approve = Callable[[str, dict], Awaitable[dict]]

DESCRIPTION = (
    "Send ONE HTTP request to the target and get the status, key headers and body back. The exact "
    "request/response is saved as evidence and the result includes an `evidence_id` (ev-…) — pass it to "
    "validate_finding as `evidence_id` to back a web finding. Prefer this over raw curl for web proofs. "
    "Non-GET methods and out-of-scope hosts are gated for operator approval. To hold a login, pass the same "
    "`session` name on the login request and every later one (cookies are kept in that jar, values hidden). "
    "TLS certificates are NOT verified "
    "by default (pentest targets are commonly self-signed), so HTTPS to a self-signed host just works — set "
    "verify_tls=true only if you specifically need to test certificate validity."
)
PARAMS: dict[str, Any] = {
    "method": {"type": "string", "description": "GET (default), HEAD, POST, PUT, PATCH, DELETE, OPTIONS, TRACE"},
    "url": {"type": "string", "description": "full http(s) URL"},
    "headers": {"type": "object", "additionalProperties": {"type": "string"},
                "description": "optional request headers (name → value)"},
    "body": {"type": "string", "description": "optional request body (raw text)"},
    "follow_redirects": {"type": "boolean", "description": "follow 3xx redirects (default false)"},
    "verify_tls": {"type": "boolean", "description": "verify the server's TLS certificate (default FALSE — "
                   "pentest targets are usually self-signed; leave off unless you are testing cert validity)"},
    "session": {"type": "string", "description": "optional cookie-jar name (e.g. \"alice\"): cookies the response "
                "sets are stored in this jar and sent on later requests naming the same jar — use it to stay "
                "logged in. Values are never shown to you; one jar per identity you test as."},
    "share_session": {"type": "boolean", "description": "make the named jar shared by every agent of this "
                      "pentest (default false: private to you)"},
}
REQUIRED = ["url"]
BRIDGE_EXAMPLE = ('  http_request (recorded HTTP proof; returns an evidence_id) → {"tool":"http_request","args":'
                  '{"method":"GET","url":"http://target/path","headers":{},"body":""}}\n')


def granted(role_def: Any) -> bool:
    """Roles that already have web_fetch or run_shell get http_request (no new capability class)."""
    no = set(getattr(role_def, "no_tools", None) or [])
    return "WebFetch" not in no or "Bash" not in no


def evidence_dir(cwd: str) -> str:
    return os.path.join(cwd, "outputs", "evidence")


def _headers(raw: Any) -> dict[str, str]:
    if isinstance(raw, str) and raw.strip():
        try:
            raw = json.loads(raw)
        except ValueError:
            return {}
    if not isinstance(raw, dict):
        return {}
    return {str(k): str(v) for k, v in raw.items() if str(k).strip()}


def _policy_approves(session_id: str, pentest: dict | None, method: str, url: str, reason: str,
                     body: str | None = None, headers: dict | None = None) -> bool:
    """For a runtime that cannot pause for the operator: would the pentest's autonomy policy auto-approve this
    request (assisted / autonomous only; supervised → no)? An approval is counted and logged like one made via the
    permission broker, so operators can audit it."""
    if not pentest:
        return False
    from . import autonomy as _au

    inp = {"method": method, "url": url}
    if body:
        inp["body"] = body
    if headers:
        inp["headers"] = headers
    pv = _au.classify_permission("http_request", inp, reason, pentest)
    d = _au.decide_permission(pv, _au.GatePolicy.from_pentest(pentest))
    if d.action != "approve":
        return False
    pid = str(pentest.get("id") or "")
    if pid:
        try:
            _au.bump(pid, "auto_approved")
            _au.append_log(pid, {"session": session_id, "kind": "permission", "decision": "approved",
                                 "reason": d.reason, "by": "policy", "summary": _au.summarize_request("http_request",
                                                                                                      inp),
                                 "risky": d.risky, "category": pv.category,
                                 "false_positive_guard": pv.false_positive_guard})
        except Exception:  # noqa: BLE001 — logging must never block the request decision
            pass
    return True


async def run(args: dict, *, session_id: str, pentest_id: str | None, cwd: str,
              approve: Approve | None, transport: Any = None) -> str:
    """Execute one agent `http_request` call; returns the model-facing text (``HttpResult.for_model``)."""
    a = args if isinstance(args, dict) else {}
    method = str(a.get("method") or "GET").strip().upper()
    url = str(a.get("url") or "").strip()
    if not url:
        return "ERROR: empty url"
    if "://" not in url:
        url = "https://" + url
    body = a.get("body")
    body = None if body in (None, "") else str(body)
    follow = a.get("follow_redirects")
    follow = follow if isinstance(follow, bool) else str(follow).strip().lower() in ("1", "true", "yes")
    # TLS verification is OFF by default: pentest targets (lab boxes, staging) routinely use self-signed certs,
    # and a CERTIFICATE_VERIFY_FAILED on every HTTPS request just pushes agents to curl -k workarounds.
    vt = a.get("verify_tls")
    verify_tls = vt if isinstance(vt, bool) else str(vt).strip().lower() in ("1", "true", "yes")
    pentest = _pentest_doc(None, pentest_id)
    from . import sandbox as _sandbox  # lazy: sandbox imports openai_adapter lazily too

    refused = _sandbox.network_refusal(pentest, "http_request")  # docker sandbox with sandbox_network='none'
    if refused:
        return refused
    sc = _scope.parse_scope((pentest or {}).get("target_address"), (pentest or {}).get("scope"))
    hdrs = _headers(a.get("headers"))
    reason = _escalation_reason("http_request", {"method": method, "url": url, "body": body, "headers": hdrs},
                                pentest=pentest)
    boundary = host_protected_reason(reason)
    if reason and session_id not in _AUTO_APPROVE and approve is None and _policy_approves(
            session_id, pentest, method, url, reason, body, hdrs):
        reason = None  # assisted / autonomous policy cleared it (e.g. an in-scope POST) — logged
    # the host boundary is never waived by a session-wide auto-approve: only a human decides it
    if reason and (boundary or session_id not in _AUTO_APPROVE):
        if approve is None:
            return (f"REFUSED: {reason}. This runtime cannot pause for operator approval of an HTTP request, so "
                    "nothing was sent — use GET/HEAD against in-scope hosts here, or state in your final message "
                    "what request needs the operator's approval.")
        decision = await approve(reason, {"method": method, "url": url, "headers": _headers(a.get("headers")),
                                          "body": (body or "")[:2000]})
        if not decision.get("allow"):
            return f"DENIED by operator: {decision.get('message') or 'denied'}"
        # the operator approved THIS host AND port: widen scope for that endpoint only (redirect hops — even to
        # another port of the same host — are still checked)
        ep = _scope.endpoint_from_url(url)
        if ep is not None and ep.port is not None and (not sc.is_defined or not sc.evaluate(ep).ok):
            sc = sc.widen(ep.host, ep.port)
    jar = None
    jname = str(a.get("session") or "").strip()
    if jname:
        from . import cookie_jar as _cj

        shared = a.get("share_session")
        shared = shared if isinstance(shared, bool) else str(shared).strip().lower() in ("1", "true", "yes")
        jar = _cj.jar_for(jname, session_id=session_id, pentest_id=pentest_id, shared=shared)
        if jar is None:
            return ("ERROR: invalid session name (letters, digits, . _ : - ; at most 64 chars) or too many cookie "
                    "jars")
    async with _pacing.paced(pentest, url) as pace:  # the pentest's noise profile (no-op when off)
        res = await http_tool.http_request(method=method, url=url, headers=_headers(a.get("headers")), body=body,
                                           follow_redirects=follow, scope=sc, evidence_dir=evidence_dir(cwd),
                                           verify_tls=verify_tls, transport=transport, cookie_jar=jar)
        if pace.active:
            pace.observe(res.status, res.header("retry-after"))
    out = res.for_model()
    return f"{out}\n{pace.note}" if pace.note else out
