"""The `raw_http_request` agent tool — low-level socket requests (app.raw_http_tool).

Companion to :mod:`app.agent_http`. Where ``http_request`` is a normalising client (safe, good for ordinary
proofs), this tool writes EXACT bytes on a TCP/TLS socket so on-the-wire attacks — HTTP request smuggling
(CL.TE/TE.CL/TE.TE), header/cache poisoning, pipelining — are expressible. Because it can send arbitrary
bytes to a port, it ALWAYS gates for operator approval. The scope check runs BEFORE asking: the approval
reason says whether host:port is in scope (with the standard "outside the engagement scope" text when it is
not, so autonomy's out-of-scope toggle applies), how many request lines (pipelined / smuggled requests) the
payload carries and their methods. On a runtime that cannot pause for a human the pentest's autonomy policy
decides (`autonomy.classify_permission("raw_http_request", …)` — method parsed from the request line(s) for
http_write_policy); supervised is refused with an explanation. Scope is widened for the endpoint only after
an approval. Evidence lands beside http_request evidence in ``<workspace>/outputs/evidence`` (sensitive
header values redacted exactly as http_tool does) and is verifiable by the finding gate.
"""

from __future__ import annotations

from typing import Any, Awaitable, Callable
from urllib.parse import urlsplit

from . import pacing as _pacing
from . import raw_http_tool
from . import scope as _scope
from .agent_http import evidence_dir
from .claude_adapter import _AUTO_APPROVE, _pentest_doc, host_protected_reason, scope_escalation

APPROVAL_PREVIEW = 2000  # bytes of `raw` shown inline when the payload is a single, short request

Approve = Callable[[str, dict], Awaitable[dict]]

DESCRIPTION = (
    "Send RAW bytes to a target host:port over a TCP socket (TLS-wrapped when tls=true, so https works) and "
    "read back the raw response(s). Unlike http_request, NOTHING is normalised — your request line, headers "
    "(including duplicate or conflicting Content-Length / Transfer-Encoding), CRLFs and body go on the wire "
    "verbatim, and you may concatenate several requests in `raw` to pipeline them on ONE connection. Use this "
    "for HTTP request smuggling (CL.TE / TE.CL / TE.TE desync), header-based cache poisoning, and other "
    "on-the-wire techniques http_request cannot express. The exchange is saved as evidence (ev-… id) you can "
    "pass to validate_finding. Seeing MORE than one 'HTTP/.. NNN' response to a single request is the "
    "smuggling tell-tale. Write CRLFs explicitly — either real line breaks or the escapes \\r\\n (both are "
    "accepted and put real CRLF bytes on the wire). This tool always requires operator approval."
)
PARAMS: dict[str, Any] = {
    "host": {"type": "string", "description": "target host (or pass `url` to fill host/port/tls)"},
    "port": {"type": "integer", "description": "target port (default 443 if tls else 80)"},
    "tls": {"type": "boolean", "description": "wrap the socket in TLS for https (default: true when port 443)"},
    "url": {"type": "string", "description": "optional http(s)://host[:port] to derive host/port/tls from"},
    "raw": {"type": "string", "description": "the EXACT bytes to send; include the request line, headers and "
            "CRLFs yourself (e.g. 'GET / HTTP/1.1\\r\\nHost: t\\r\\n\\r\\n'). Concatenate requests to pipeline."},
    "sni": {"type": "string", "description": "optional TLS SNI / server_hostname (default: host)"},
    "verify_tls": {"type": "boolean", "description": "verify the server certificate (default false — lab "
                   "targets are usually self-signed)"},
    "read_timeout": {"type": "number", "description": "seconds of socket inactivity before reading stops "
                     "(default 10); raise it to catch a delayed desync response"},
}
REQUIRED = ["raw"]
BRIDGE_EXAMPLE = ('  raw_http_request (raw socket bytes; smuggling/cache-poisoning; returns evidence_id) → '
                  '{"tool":"raw_http_request","args":{"host":"target","port":443,"tls":true,'
                  '"raw":"GET / HTTP/1.1\\r\\nHost: target\\r\\n\\r\\n"}}\n')


def granted(role_def: Any) -> bool:
    """Same capability class as http_request — any role with web_fetch or run_shell gets it."""
    no = set(getattr(role_def, "no_tools", None) or [])
    return "WebFetch" not in no or "Bash" not in no


def _derive(a: dict) -> tuple[str, int | None, bool | None]:
    host = str(a.get("host") or "").strip()
    port = a.get("port")
    tls = a.get("tls")
    tls = tls if isinstance(tls, bool) else (None if tls is None else str(tls).strip().lower() in ("1", "true", "yes"))
    url = str(a.get("url") or "").strip()
    if url:
        if "://" not in url:
            url = "https://" + url
        parts = urlsplit(url)
        host = host or (parts.hostname or "")
        if port is None and parts.port:
            port = parts.port
        if tls is None:
            tls = parts.scheme.lower() == "https"
    try:
        port = int(port) if port not in (None, "") else None
    except (TypeError, ValueError):
        port = None
    return host, port, tls


_ESCAPES = {"r": "\r", "n": "\n", "t": "\t", "0": "\0", "\\": "\\", '"': '"', "'": "'"}


def _decode_escapes(raw: str) -> str:
    """The tool tells the model to "write CRLFs explicitly as \\r\\n". Some models send ACTUAL CR/LF bytes
    (perfect — true raw fidelity); others send the LITERAL two-char sequences ``\\r`` ``\\n`` (JSON
    double-escaped). If we put those literal backslashes on the wire the request has NO real line terminator,
    the server waits forever and we read back 0 bytes. So: only when the payload
    contains NO real CR/LF but DOES contain literal ``\\r``/``\\n`` escapes, decode the standard C escapes to
    real bytes. A payload that already has real line breaks is sent byte-for-byte (smuggling fidelity)."""
    if "\r" in raw or "\n" in raw:
        return raw                                  # already has real line breaks — send exactly as given
    if "\\r" not in raw and "\\n" not in raw:
        return raw                                  # no escapes to decode — leave it untouched
    out: list[str] = []
    i, n = 0, len(raw)
    while i < n:
        c = raw[i]
        if c == "\\" and i + 1 < n:
            nxt = raw[i + 1]
            if nxt in _ESCAPES:
                out.append(_ESCAPES[nxt]); i += 2; continue
            if nxt == "x" and i + 3 < n:
                try:
                    out.append(chr(int(raw[i + 2:i + 4], 16))); i += 4; continue
                except ValueError:
                    pass
        out.append(c); i += 1
    return "".join(out)


def approval_request(raw: str, host: str, port: int, tls: bool, pentest: dict | None,
                     ep: Any) -> tuple[str, dict]:
    """(reason, approval input) for one raw request. The scope verdict is part of the reason; the full payload
    is shown when it pipelines more than one request or is longer than the preview, else the preview (which
    then IS the whole payload). Never hides bytes silently: ``hidden_bytes`` says how many are not shown."""
    from . import autonomy as _au

    lines = _au.raw_http_request_lines(raw)
    methods = [ln.split(None, 1)[0].upper() for ln in lines]
    n = len(raw.encode("utf-8"))
    if pentest and _scope.parse_scope(pentest.get("target_address"), pentest.get("scope")).is_defined:
        r = scope_escalation([ep], pentest) if ep is not None else \
            f"could not determine host/port of {host}:{port} for the scope check"
        scope_note = r or f"{host}:{port} is in the engagement scope"
    else:
        scope_note = "no engagement scope defined"
    what = (f"{len(lines)} request lines (pipelined / smuggled: {', '.join(methods[:8])})" if len(lines) > 1
            else f"request line: {lines[0][:120]}" if lines else "no parsable HTTP request line")
    reason = (f"raw socket request to {host}:{port} (tls={tls}) — arbitrary on-the-wire bytes "
              f"(request-smuggling / cache-poisoning capable); {what}; {n} bytes; {scope_note}")
    from . import command_policy as _cp
    for b in _cp.payload_escalation_reasons(raw):  # judged on the FULL payload, not the preview
        reason += "; " + b
    full = len(lines) > 1 or n > APPROVAL_PREVIEW
    shown = raw if full else raw[:APPROVAL_PREVIEW]
    inp = {"host": host, "port": port, "tls": tls, "raw": shown, "bytes": n, "request_lines": lines[:50],
           "method": _au.raw_http_method(raw), "hidden_bytes": n - len(shown.encode("utf-8"))}
    return reason, inp


def _policy_approves_raw(session_id: str, pentest: dict | None, inp: dict, reason: str) -> bool:
    """agent_http._policy_approves for raw_http_request: autonomy judges the raw tool itself (method from the
    request line(s), scope from host:port); an approval is counted and logged like a broker approval."""
    if not pentest:
        return False
    from . import autonomy as _au

    pv = _au.classify_permission("raw_http_request", inp, reason, pentest)
    d = _au.decide_permission(pv, _au.GatePolicy.from_pentest(pentest))
    if d.action != "approve":
        return False
    pid = str(pentest.get("id") or "")
    if pid:
        try:
            _au.bump(pid, "auto_approved")
            _au.append_log(pid, {"session": session_id, "kind": "permission", "decision": "approved",
                                 "reason": d.reason, "by": "policy",
                                 "summary": _au.summarize_request("raw_http_request", inp), "risky": d.risky,
                                 "category": pv.category, "false_positive_guard": pv.false_positive_guard,
                                 "toggles": list(d.toggles), "out_of_scope": pv.out_of_scope})
        except Exception:  # noqa: BLE001 — logging must never block the request decision
            pass
    return True


async def run(args: dict, *, session_id: str, pentest_id: str | None, cwd: str,
              approve: Approve | None) -> str:
    """Execute one agent `raw_http_request` call; returns the model-facing text."""
    a = args if isinstance(args, dict) else {}
    raw = a.get("raw")
    if not raw or not str(raw).strip():
        return "ERROR: empty `raw` payload — nothing to send"
    raw = _decode_escapes(str(raw))
    host, port, tls = _derive(a)
    if not host:
        return "ERROR: no host (give `host` or a `url`)"
    eff_port = port if port else (443 if (tls or (tls is None)) else 80)
    eff_tls = tls if isinstance(tls, bool) else (eff_port == 443)

    size = len(raw.encode("utf-8"))
    if size > raw_http_tool.MAX_REQUEST_BYTES:
        return (f"ERROR: raw payload is {size} bytes; the cap is {raw_http_tool.MAX_REQUEST_BYTES} bytes — nothing "
                "was sent. Smuggling / cache-poisoning proofs need only a few requests; trim the payload.")

    pentest = _pentest_doc(None, pentest_id)
    from . import sandbox as _sandbox  # lazy
    refused = _sandbox.network_refusal(pentest, "raw_http_request")
    if refused:
        return refused
    sc = _scope.parse_scope((pentest or {}).get("target_address"), (pentest or {}).get("scope"))

    url = f"{'https' if eff_tls else 'http'}://{host}:{eff_port}"
    ep = _scope.endpoint_from_url(url)
    reason, inp = approval_request(raw, host, eff_port, eff_tls, pentest, ep)
    widen = False
    if session_id not in _AUTO_APPROVE or host_protected_reason(reason):
        if approve is None:
            if not _policy_approves_raw(session_id, pentest, inp, reason):
                return (f"REFUSED: {reason}. This runtime cannot pause for operator approval, so nothing was "
                        "sent — state in your final message what raw request needs the operator's approval.")
            widen = True  # the autonomy policy approved it (logged) — an approval like the operator's
        else:
            decision = await approve(reason, inp)
            if not decision.get("allow"):
                return f"DENIED by operator: {decision.get('message') or 'denied'}"
            widen = True
    # Like http_request: only an APPROVAL of this request widens scope, and only for this host AND port.
    if widen and ep is not None and ep.port is not None and (not sc.is_defined or not sc.evaluate(ep).ok):
        sc = sc.widen(ep.host, ep.port)

    rt = a.get("read_timeout")
    try:
        rt = float(rt) if rt not in (None, "") else raw_http_tool.DEFAULT_READ_TIMEOUT
    except (TypeError, ValueError):
        rt = raw_http_tool.DEFAULT_READ_TIMEOUT
    rt = max(0.5, min(rt, 60.0))
    verify = a.get("verify_tls")
    verify = verify if isinstance(verify, bool) else str(verify).strip().lower() in ("1", "true", "yes")

    async with _pacing.paced(pentest, f"{host}:{eff_port}") as pace:  # noise profile (no-op when off)
        res = await raw_http_tool.raw_request(
            host=host, port=eff_port, tls=eff_tls, raw=str(raw), sni=(a.get("sni") or None),
            verify_tls=verify, read_timeout=rt, scope=sc, evidence_dir=evidence_dir(cwd))
        if pace.active:
            pace.observe(res.first_status)
    out = res.for_model()
    return f"{out}\n{pace.note}" if pace.note else out
