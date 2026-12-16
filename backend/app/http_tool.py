"""Evidence-recording HTTP requests for agents.

WHY this exists: findings backed by prose ("I ran curl and saw the token") cannot be checked. Every
exchange made through :func:`http_request` is scope-checked *before* anything is sent, then persisted as an
exact request/response pair under a deterministic evidence id, with a SHA-256 of the response body, so a
finding can cite ``ev-…`` and a provenance gate can later call :func:`verify_evidence` to confirm the
evidence exists, is untampered, and actually contains the claimed string.

Pure library: no FastAPI, no global state. Uses ``httpx`` when importable (it is in the venv as an openai
SDK dependency), otherwise falls back to ``urllib`` in a worker thread. Response bodies are never written
to the Python logger.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import re
import ssl
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlsplit

from .scope import Scope, endpoint_from_url

try:  # pragma: no cover - import guard
    import httpx
except ImportError:  # pragma: no cover
    httpx = None  # type: ignore[assignment]

__all__ = ["HttpResult", "http_request", "verify_evidence", "ALLOWED_METHODS", "REDACT_HEADERS"]

log = logging.getLogger(__name__)

ALLOWED_METHODS = frozenset({"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE"})
REDACT_HEADERS = frozenset({"authorization", "cookie", "set-cookie", "x-api-key", "proxy-authorization"})
_MODEL_HEADERS = ("content-type", "content-length", "location", "server", "x-powered-by", "set-cookie",
                  "www-authenticate", "content-security-policy", "access-control-allow-origin",
                  "access-control-allow-credentials", "x-frame-options", "strict-transport-security")
_REDIRECT_CODES = frozenset({301, 302, 303, 307, 308})
_MAX_REDIRECTS = 10
_HASH_CEILING = 64 * 1024 * 1024  # keep hashing past the storage cap up to this many bytes
_EVIDENCE_ID_RE = re.compile(r"^ev-\d{8}T\d{12}Z-[0-9a-f]{8}(?:-\d{1,4})?$")
_DEFAULT_UA = "sonata/0.1.0 (authorized testing)"


@dataclass
class HttpResult:
    """Outcome of one (possibly redirected) request. ``body`` holds at most ``max_body_bytes``."""

    method: str
    url: str
    final_url: str | None = None
    status: int | None = None
    status_text: str = ""
    http_version: str = "HTTP/1.1"
    headers: list[tuple[str, str]] = field(default_factory=list)  # un-redacted, in memory only
    body: bytes = b""
    body_size: int = 0  # bytes observed (may exceed len(body) when truncated)
    truncated: bool = False
    elapsed_ms: int = 0
    redirects: list[str] = field(default_factory=list)
    evidence_id: str | None = None
    evidence_paths: dict[str, str] = field(default_factory=dict)
    refused: bool = False
    reason: str | None = None  # why the request was refused
    error: str | None = None  # transport error (timeout, DNS, TLS, …)
    jar: str | None = None  # the cookie jar this request used (cookie_jar.py), by name
    jar_stored: list[str] = field(default_factory=list)  # cookie NAMES stored into it (values never shown)
    jar_sent: list[str] = field(default_factory=list)  # cookie NAMES sent from it

    @property
    def ok(self) -> bool:
        return not self.refused and self.error is None and self.status is not None

    def header(self, name: str) -> str | None:
        n = name.lower()
        return next((v for k, v in self.headers if k.lower() == n), None)

    def for_model(self, limit: int = 6000) -> str:
        """Compact rendering for the agent: status, key headers, body head+tail, evidence id."""
        if self.refused and self.status is None:
            return f"REFUSED {self.method} {self.url}: {self.reason}"
        lines: list[str] = []
        if self.error and self.status is None:
            lines.append(f"ERROR {self.method} {self.url}: {self.error}")
        else:
            lines.append(f"{self.method} {self.url} -> {self.status} {self.status_text} "
                         f"({self.body_size} bytes{'+' if self.truncated else ''}, {self.elapsed_ms} ms)")
            if self.redirects:
                lines.append("redirects: " + " -> ".join(self.redirects))
            if self.refused:
                lines.append(f"REFUSED to continue: {self.reason}")
            for k, v in self.headers:
                if k.lower() in _MODEL_HEADERS:
                    lines.append(f"{k}: {_redact_for_model(k, v)[:300]}")
        if self.jar:
            if self.jar_sent:
                lines.append(f"cookie jar '{self.jar}': sent {', '.join(self.jar_sent)}")
            if self.jar_stored:
                lines.append(f"cookie jar '{self.jar}': stored {', '.join(self.jar_stored)} (values hidden; pass "
                             f"session=\"{self.jar}\" to send them)")
        if self.evidence_id:
            lines.append(f"evidence_id: {self.evidence_id}")
        head = "\n".join(lines)
        if self.status is None:
            return head
        budget = max(200, limit - len(head) - 120)
        body = self.body
        resp_path = self.evidence_paths.get("response", "(not saved)")
        if len(body) <= budget:
            text = body.decode("utf-8", "replace")
            if self.truncated:
                text += (f"\n[… {self.body_size - len(body)} more bytes not stored (cap reached) — stored "
                         f"part at {resp_path}]")
        else:
            h, t = (budget * 2) // 3, budget // 3
            elided = self.body_size - h - t
            text = (body[:h].decode("utf-8", "replace")
                    + f"\n[… {elided} bytes elided — full response saved at {resp_path}]\n"
                    + body[-t:].decode("utf-8", "replace"))
        return f"{head}\n\n{text}"


@dataclass
class _Exchange:
    status: int
    status_text: str
    http_version: str
    req_headers: list[tuple[str, str]]
    req_target: str
    headers: list[tuple[str, str]]
    body: bytes
    size: int
    sha_full: str | None
    complete: bool


def _redact(name: str, value: str) -> str:
    if name.lower() in REDACT_HEADERS:
        return value[:4] + "…"
    return value


def _redact_for_model(name: str, value: str) -> str:
    """Model-facing redaction. Set-Cookie keeps the cookie NAME and its attributes (HttpOnly/Secure/SameSite
    are often the finding) but hides the value; other sensitive headers use the on-disk redaction."""
    if name.lower() == "set-cookie":
        first, sep, attrs = value.partition(";")
        cname = first.split("=", 1)[0].strip()
        return f"{cname}=…{sep}{attrs}" if "=" in first else _redact(name, value)
    return _redact(name, value)


def _scope_refusal(scope: Scope | None, url: str) -> str | None:
    parts = urlsplit(url)
    if parts.scheme.lower() not in ("http", "https"):
        return f"scheme {parts.scheme or '(none)'!r} not allowed (http/https only)"
    try:
        host = parts.hostname
    except ValueError:
        host = None
    if not host:
        return "URL has no host"
    from . import self_guard  # lazy

    ep0 = endpoint_from_url(url)
    port0 = ep0.port if ep0 is not None else None
    if port0 is None:
        try:
            port0 = parts.port or (443 if parts.scheme.lower() == "https" else 80)
        except ValueError:
            port0 = None
    hard = self_guard.self_reason(host, port0)
    if hard:
        return f"{hard} - nothing was sent"
    if scope is not None and not scope.is_defined:  # None = the caller opted out of scope checks
        r = self_guard.undefined_scope_reason(host, port0, resolve=False)
        if r:
            return f"{r} - nothing was sent"
    if scope is not None and scope.is_defined:
        ep = ep0  # host + port (the scheme default when the URL has none)
        if ep is None or ep.port is None:
            return f"could not determine the host/port of {url!r} for the scope check — nothing was sent"
        v = scope.evaluate(ep)
        if not v.ok:
            why = f" ({v.note})" if v.note else ""
            return f"{str(ep)!r} is outside the engagement scope{why} — nothing was sent"
    return None


def _evidence_id(method: str, url: str, body: bytes, now: datetime) -> str:
    digest = hashlib.sha256(method.encode() + url.encode() + body).hexdigest()[:8]
    return f"ev-{now.strftime('%Y%m%dT%H%M%S%f')}Z-{digest}"


async def _read_capped(chunks: Any, cap: int) -> tuple[bytes, int, str | None, bool]:
    buf = bytearray()
    h = hashlib.sha256()
    size = 0
    complete = True
    async for chunk in chunks:
        size += len(chunk)
        if len(buf) < cap:
            buf.extend(chunk[: cap - len(buf)])
        if size <= _HASH_CEILING:
            h.update(chunk)
        else:
            complete = False
            break
    return bytes(buf), size, (h.hexdigest() if complete else None), complete


async def _httpx_send(client: Any, method: str, url: str, headers: dict[str, str], body: bytes | None,
                      cap: int) -> _Exchange:
    req = client.build_request(method, url, headers=headers, content=body)
    resp = await client.send(req, stream=True)
    try:
        data, size, sha, complete = await _read_capped(resp.aiter_bytes(), cap)
    finally:
        await resp.aclose()
    target = req.url.raw_path.decode("ascii", "replace") or "/"
    return _Exchange(resp.status_code, resp.reason_phrase or "", resp.http_version or "HTTP/1.1",
                     list(req.headers.multi_items()), target, list(resp.headers.multi_items()), data, size,
                     sha, complete)


def _urllib_send_sync(method: str, url: str, headers: dict[str, str], body: bytes | None, cap: int,
                      timeout: float, verify_tls: bool) -> _Exchange:  # pragma: no cover - fallback path
    import urllib.error
    import urllib.request

    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a: Any, **k: Any) -> None:
            return None

    ctx = ssl.create_default_context()
    if not verify_tls:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    opener = urllib.request.build_opener(_NoRedirect, urllib.request.HTTPSHandler(context=ctx))
    req = urllib.request.Request(url, data=body, method=method, headers=headers)
    try:
        resp = opener.open(req, timeout=timeout)
    except urllib.error.HTTPError as e:  # non-2xx (and unfollowed 3xx) still carry a response
        resp = e
    h = hashlib.sha256()
    buf = bytearray()
    size = 0
    complete = True
    while True:
        chunk = resp.read(65536)
        if not chunk:
            break
        size += len(chunk)
        if len(buf) < cap:
            buf.extend(chunk[: cap - len(buf)])
        if size > _HASH_CEILING:
            complete = False
            break
        h.update(chunk)
    parts = urlsplit(url)
    target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    req_headers = [("Host", parts.netloc)] + list(req.header_items())
    return _Exchange(resp.status, getattr(resp, "reason", "") or "", "HTTP/1.1", req_headers, target,
                     list(resp.headers.items()), bytes(buf), size, h.hexdigest() if complete else None,
                     complete)


def _persist(evidence_dir: str, ev_id: str, method: str, url: str, req_body: bytes, ex: _Exchange | None,
             req_headers: list[tuple[str, str]], req_target: str, meta: dict[str, Any]) -> dict[str, str]:
    from . import sandbox  # lazy; full-control sandbox: reclaim a root-owned evidence dir and retry once

    return sandbox.retry_writable(evidence_dir, lambda: _persist_once(
        evidence_dir, ev_id, method, url, req_body, ex, req_headers, req_target, meta))


def _persist_once(evidence_dir: str, ev_id: str, method: str, url: str, req_body: bytes, ex: _Exchange | None,
                  req_headers: list[tuple[str, str]], req_target: str, meta: dict[str, Any]) -> dict[str, str]:
    d = Path(evidence_dir)
    d.mkdir(parents=True, exist_ok=True)
    req_path, resp_path, meta_path = (d / f"{ev_id}.request.txt", d / f"{ev_id}.response.txt",
                                      d / f"{ev_id}.json")
    req_head = f"{method} {req_target} HTTP/1.1\n" + "".join(
        f"{k}: {_redact(k, v)}\n" for k, v in req_headers) + "\n"
    req_path.write_bytes(req_head.encode("utf-8", "replace") + req_body)
    paths = {"request": str(req_path), "meta": str(meta_path)}
    if ex is not None:
        head = (f"{ex.http_version} {ex.status} {ex.status_text}\n"
                + "".join(f"{k}: {_redact(k, v)}\n" for k, v in ex.headers) + "\n").encode("utf-8", "replace")
        trailer = b""
        if ex.size > len(ex.body):
            trailer = (f"\n[… truncated: {ex.size} bytes received, first {len(ex.body)} stored]\n"
                       .encode("utf-8"))
        resp_path.write_bytes(head + ex.body + trailer)
        paths["response"] = str(resp_path)
        meta.update({
            "response_file": resp_path.name,
            "response_body_offset": len(head),
            "response_body_stored_bytes": len(ex.body),
            "stored_body_sha256": hashlib.sha256(ex.body).hexdigest(),
        })
    meta["request_file"] = req_path.name
    meta_path.write_text(json.dumps(meta, indent=2, sort_keys=True), encoding="utf-8")
    return paths


async def http_request(
    *,
    method: str,
    url: str,
    headers: dict[str, str] | None = None,
    body: str | bytes | None = None,
    timeout: float = 30.0,
    follow_redirects: bool = False,
    verify_tls: bool = True,
    scope: Scope | None,
    evidence_dir: str,
    max_body_bytes: int = 2_000_000,
    transport: Any = None,
    cookie_jar: Any = None,
) -> HttpResult:
    """Send one HTTP request (scope-checked, evidence-recorded). Never raises for network errors.

    ``scope`` is required (pass ``None`` explicitly to opt out); when it is defined, the initial host and
    every redirect hop must match it or nothing further is sent. ``transport`` is an optional
    ``httpx.AsyncBaseTransport`` (tests inject ``httpx.MockTransport``). ``cookie_jar``: an optional
    ``cookie_jar.CookieJar`` — its matching cookies are sent on every hop and every hop's Set-Cookie is stored in
    it (each hop passed the scope check before it was sent).
    """
    m = (method or "").strip().upper()
    result = HttpResult(method=m, url=url, jar=getattr(cookie_jar, "name", None))
    if m not in ALLOWED_METHODS:
        result.refused, result.reason = True, f"method {method!r} not allowed ({', '.join(sorted(ALLOWED_METHODS))})"
        return result
    refusal = _scope_refusal(scope, url)
    if refusal:
        result.refused, result.reason = True, refusal
        return result
    req_body = body.encode("utf-8") if isinstance(body, str) else (body or b"")
    hdrs = {"User-Agent": _DEFAULT_UA, **(headers or {})}
    started = datetime.now(UTC)
    ev_id = _evidence_id(m, url, req_body, started)
    base = ev_id
    n = 1
    while (Path(evidence_dir) / f"{ev_id}.json").exists():
        n += 1
        ev_id = f"{base}-{n}"
    loop = asyncio.get_running_loop()
    t0 = loop.time()

    cur_url, cur_method, cur_body, cur_headers = url, m, req_body, dict(hdrs)
    ex: _Exchange | None = None
    error: str | None = None
    client = None
    try:
        if httpx is not None:
            client = httpx.AsyncClient(transport=transport, verify=verify_tls, timeout=timeout,
                                       follow_redirects=False)
        for _hop in range(_MAX_REDIRECTS + 1):
            if cookie_jar is not None:
                ck_key = next((k for k in cur_headers if k.lower() == "cookie"), "Cookie")
                existing = cur_headers.get(ck_key, "")
                ck = cookie_jar.header_for(cur_url, existing=existing)
                if ck and ck != existing:
                    cur_headers[ck_key] = ck
                    have = {p.split("=", 1)[0].strip() for p in existing.split(";") if "=" in p}
                    result.jar_sent = list(dict.fromkeys(result.jar_sent + [
                        c.name for c in cookie_jar.cookies_for(cur_url) if c.name not in have]))
            if client is not None:
                ex = await asyncio.wait_for(
                    _httpx_send(client, cur_method, cur_url, cur_headers, cur_body or None, max_body_bytes),
                    timeout=timeout * 2 + 1)
            else:  # pragma: no cover - fallback path
                ex = await asyncio.to_thread(_urllib_send_sync, cur_method, cur_url, cur_headers,
                                             cur_body or None, max_body_bytes, timeout, verify_tls)
            if cookie_jar is not None and _scope_refusal(scope, cur_url) is None:
                result.jar_stored = list(dict.fromkeys(result.jar_stored + cookie_jar.store(cur_url, ex.headers)))
            loc = next((v for k, v in ex.headers if k.lower() == "location"), None)
            if not (follow_redirects and ex.status in _REDIRECT_CODES and loc):
                break
            nxt = urljoin(cur_url, loc)
            hop_refusal = _scope_refusal(scope, nxt)
            if hop_refusal:
                result.refused, result.reason = True, f"redirect to {nxt} not followed: {hop_refusal}"
                break
            result.redirects.append(nxt)
            if ex.status == 303 or (ex.status in (301, 302) and cur_method == "POST"):
                cur_method = "GET" if cur_method != "HEAD" else "HEAD"
                cur_body = b""
                cur_headers = {k: v for k, v in cur_headers.items()
                               if k.lower() not in ("content-type", "content-length")}
            if urlsplit(nxt).hostname != urlsplit(cur_url).hostname:
                cur_headers = {k: v for k, v in cur_headers.items() if k.lower() != "authorization"}
            cur_url = nxt
        else:
            result.refused, result.reason = True, f"more than {_MAX_REDIRECTS} redirects"
    except (TimeoutError, asyncio.TimeoutError) as exc:
        error = f"timeout after {timeout}s ({type(exc).__name__})"
    except Exception as exc:  # noqa: BLE001 — network failures are results, not crashes
        if httpx is not None and isinstance(exc, httpx.TimeoutException):
            error = f"timeout after {timeout}s ({type(exc).__name__})"
        else:
            error = f"{type(exc).__name__}: {exc}"
    finally:
        if client is not None:
            await client.aclose()

    finished = datetime.now(UTC)
    result.elapsed_ms = int((loop.time() - t0) * 1000)
    result.error = error
    if ex is not None and error is None:
        result.final_url = cur_url
        result.status, result.status_text, result.http_version = ex.status, ex.status_text, ex.http_version
        result.headers, result.body, result.body_size = ex.headers, ex.body, ex.size
        result.truncated = ex.size > len(ex.body)
    else:
        ex = None
    req_headers = ex.req_headers if ex else [("Host", urlsplit(cur_url).netloc)] + list(cur_headers.items())
    req_target = ex.req_target if ex else (urlsplit(cur_url).path or "/")
    meta: dict[str, Any] = {
        "evidence_id": ev_id,
        "method": m,
        "url": url,
        "final_url": result.final_url,
        "final_method": cur_method,
        "redirects": result.redirects,
        "status": result.status,
        "status_text": result.status_text,
        "elapsed_ms": result.elapsed_ms,
        "request_body_bytes": len(req_body),
        "response_body_bytes": ex.size if ex else None,
        "response_sha256": ex.sha_full if ex else None,
        "body_complete": ex.complete if ex else None,
        "truncated": result.truncated,
        "max_body_bytes": max_body_bytes,
        "started_at": started.isoformat(),
        "finished_at": finished.isoformat(),
        "refused": result.refused,
        "cookie_jar": result.jar,  # the jar NAME and cookie NAMES only — values never leave memory
        "cookies_sent": result.jar_sent,
        "cookies_stored": result.jar_stored,
        "refused_reason": result.reason,
        "error": error,
    }
    try:
        result.evidence_paths = _persist(evidence_dir, ev_id, cur_method, cur_url, cur_body, ex, req_headers,
                                         req_target, meta)
        result.evidence_id = ev_id
        log.debug("http evidence %s saved (%s %s -> %s)", ev_id, m, url, result.status)
    except OSError as exc:
        result.error = (result.error + "; " if result.error else "") + f"evidence not saved: {exc}"
    return result


def verify_evidence(evidence_dir: str, evidence_id: str, needle: str | None = None) -> bool:
    """True when the evidence files exist, the stored body hash matches, and ``needle`` (if given)
    appears in the stored response (status line, headers or body). Never raises."""
    if not isinstance(evidence_id, str) or not _EVIDENCE_ID_RE.match(evidence_id):
        return False  # also blocks path traversal via the id
    d = Path(evidence_dir)
    try:
        meta = json.loads((d / f"{evidence_id}.json").read_text(encoding="utf-8"))
        if meta.get("evidence_id") != evidence_id or not meta.get("response_file"):
            return False
        req = d / f"{evidence_id}.request.txt"
        resp = d / f"{evidence_id}.response.txt"
        if not req.is_file() or not resp.is_file():
            return False
        raw = resp.read_bytes()
        off, n = int(meta["response_body_offset"]), int(meta["response_body_stored_bytes"])
        stored = raw[off:off + n]
        if len(stored) != n or hashlib.sha256(stored).hexdigest() != meta.get("stored_body_sha256"):
            return False
        if not meta.get("truncated"):
            if hashlib.sha256(stored).hexdigest() != meta.get("response_sha256"):
                return False
        if needle is not None:
            return needle.encode("utf-8") in raw[: off + n]
        return True
    except (OSError, ValueError, KeyError, TypeError):
        return False
