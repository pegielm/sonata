"""Raw-socket HTTP(S) requests for agents — the low-level companion to :mod:`app.http_tool`.

WHY this exists: ``http_request`` goes through ``httpx``/``urllib``, which normalise the request for you —
they rewrite the request line, forbid a request that carries BOTH ``Content-Length`` and
``Transfer-Encoding``, collapse duplicate headers, and will not pipeline two requests on one connection.
That safety is exactly what makes HTTP request smuggling (CL.TE / TE.CL / TE.TE desync), header-based cache
poisoning and other on-the-wire attacks IMPOSSIBLE through it.

:func:`raw_request` instead opens a TCP socket (optionally TLS-wrapped, so HTTPS works too), writes the
EXACT bytes the agent supplies — nothing added, nothing reordered, nothing de-duplicated — and reads back
whatever the server sends, including MULTIPLE responses on one connection (the tell-tale of a successful
desync). It is scope-checked before the socket opens and records an evidence pair (``ev-…``) in the same
on-disk shape as :mod:`app.http_tool`, so the finding gate's ``verify_evidence`` accepts it unchanged.

Pure library: no FastAPI, no global state, never raises for network errors (they come back as a result).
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

from .http_tool import REDACT_HEADERS, _redact, _redact_for_model
from .scope import Scope, endpoint_from_url

__all__ = ["RawResult", "raw_request", "redact_raw", "DEFAULT_READ_TIMEOUT", "MAX_RAW_BYTES",
           "MAX_REQUEST_BYTES"]

log = logging.getLogger(__name__)

DEFAULT_READ_TIMEOUT = 10.0          # seconds of socket inactivity before we stop reading
_DEFAULT_CONNECT_TIMEOUT = 15.0
_DEFAULT_OVERALL_TIMEOUT = 60.0      # hard ceiling on the whole exchange
MAX_RAW_BYTES = 2_000_000            # cap on bytes kept in memory / stored
MAX_REQUEST_BYTES = 64 * 1024        # cap on the raw payload an agent may send (smuggling PoCs are small)
_HASH_CEILING = 64 * 1024 * 1024
_STATUS_RE = re.compile(rb"^HTTP/(\d(?:\.\d)?)\s+(\d{3})\s*([^\r\n]*)", re.IGNORECASE)
_RESP_BOUNDARY_RE = re.compile(rb"HTTP/\d(?:\.\d)?\s+\d{3}")
# A sensitive header line anywhere in a raw stream (every pipelined / smuggled message has its own headers).
_SENSITIVE_LINE = re.compile(
    rb"(?im)^([ \t]*(" + b"|".join(re.escape(h.encode()) for h in sorted(REDACT_HEADERS)) + rb")[ \t]*:[ \t]*)"
    rb"([^\r\n]*)")


def redact_raw(data: bytes, *, for_model: bool = False) -> bytes:
    """Apply http_tool's header redaction to every sensitive header line of a raw HTTP stream: on disk
    ``_redact`` (first 4 chars + …), for the model ``_redact_for_model`` (Set-Cookie keeps name + attributes).
    Bodies and every other line are untouched — exactly what http_tool does to its evidence files."""
    def rep(m: re.Match) -> bytes:
        name = m.group(2).decode("latin-1")
        value = m.group(3).decode("utf-8", "replace")
        red = _redact_for_model(name, value) if for_model else _redact(name, value)
        return m.group(1) + red.encode("utf-8", "replace")

    return _SENSITIVE_LINE.sub(rep, data or b"")


@dataclass
class RawResult:
    """Outcome of one raw exchange. ``response`` holds at most ``max_bytes`` of the raw socket output."""

    host: str
    port: int
    tls: bool
    request: bytes = b""              # exact bytes sent
    response: bytes = b""             # raw bytes received (may contain several HTTP responses)
    response_size: int = 0            # total bytes seen (may exceed len(response) when capped)
    truncated: bool = False
    first_status: int | None = None   # parsed from the first response line, convenience only
    first_status_text: str = ""
    response_count: int = 0           # number of "HTTP/x NNN" status lines seen (desync tell-tale)
    elapsed_ms: int = 0
    closed_by_peer: bool = False      # server closed the connection (vs. we stopped on inactivity)
    evidence_id: str | None = None
    evidence_paths: dict[str, str] = field(default_factory=dict)
    refused: bool = False
    reason: str | None = None
    error: str | None = None

    @property
    def ok(self) -> bool:
        return not self.refused and self.error is None and self.response_size > 0

    def for_model(self, limit: int = 6000) -> str:
        scheme = "https" if self.tls else "http"
        if self.refused and self.response_size == 0:
            return f"REFUSED raw {scheme}://{self.host}:{self.port}: {self.reason}"
        lines: list[str] = []
        if self.error and self.response_size == 0:
            return f"ERROR raw {scheme}://{self.host}:{self.port}: {self.error}"
        lines.append(f"raw {scheme}://{self.host}:{self.port} — sent {len(self.request)} bytes, "
                     f"received {self.response_size} bytes{'+' if self.truncated else ''} "
                     f"in {self.elapsed_ms} ms")
        tells = []
        if self.response_count > 1:
            tells.append(f"{self.response_count} HTTP responses on ONE connection "
                         "(possible request-smuggling desync)")
        tells.append("peer closed connection" if self.closed_by_peer else "stopped on read-inactivity timeout")
        lines.append("note: " + "; ".join(tells))
        if self.error:
            lines.append(f"(transport note: {self.error})")
        if self.evidence_id:
            lines.append(f"evidence_id: {self.evidence_id}")
        head = "\n".join(lines)
        resp_path = self.evidence_paths.get("response", "(not saved)")
        budget = max(400, limit - len(head) - 120)
        body = redact_raw(self.response, for_model=True)  # Authorization / Cookie / Set-Cookie … as http_tool
        if len(body) <= budget:
            text = body.decode("utf-8", "replace")
            if self.truncated:
                text += (f"\n[… {self.response_size - len(body)} more bytes not stored (cap reached) — "
                         f"stored part at {resp_path}]")
        else:
            h, t = (budget * 2) // 3, budget // 3
            elided = self.response_size - h - t
            text = (body[:h].decode("utf-8", "replace")
                    + f"\n[… {elided} bytes elided — full raw response saved at {resp_path}]\n"
                    + body[-t:].decode("utf-8", "replace"))
        return f"{head}\n\n--- raw response ---\n{text}"


def _scope_refusal(scope: Scope | None, host: str, port: int, tls: bool) -> str | None:
    if not host:
        return "no host given"
    if not (0 < port < 65536):
        return f"invalid port {port!r}"
    from . import self_guard  # lazy

    hard = self_guard.self_reason(host, port) or (
        self_guard.undefined_scope_reason(host, port, resolve=False) if scope is not None and not scope.is_defined
        else None)
    if hard:
        return f"{hard} - nothing was sent"
    if scope is not None and scope.is_defined:
        ep = endpoint_from_url(f"{'https' if tls else 'http'}://{host}:{port}")
        if ep is None or ep.port is None:
            return f"could not resolve {host}:{port} for the scope check — nothing was sent"
        v = scope.evaluate(ep)
        if not v.ok:
            why = f" ({v.note})" if v.note else ""
            return f"{host}:{port} is outside the engagement scope{why} — nothing was sent"
    return None


def _evidence_id(host: str, port: int, raw: bytes, now: datetime) -> str:
    digest = hashlib.sha256(f"{host}:{port}".encode() + raw).hexdigest()[:8]
    return f"ev-{now.strftime('%Y%m%dT%H%M%S%f')}Z-{digest}"


async def _drain(reader: asyncio.StreamReader, cap: int, read_timeout: float,
                 overall_deadline: float, loop: asyncio.AbstractEventLoop) -> tuple[bytes, int, str | None, bool, bool]:
    """Read until the peer closes, an inactivity ``read_timeout`` elapses, the overall deadline passes, or
    the hash ceiling is reached. Returns (stored, total_size, sha_or_None, complete, closed_by_peer)."""
    buf = bytearray()
    h = hashlib.sha256()
    size = 0
    complete = True
    closed = False
    while True:
        remaining = overall_deadline - loop.time()
        if remaining <= 0:
            break
        try:
            chunk = await asyncio.wait_for(reader.read(65536), timeout=min(read_timeout, remaining))
        except (TimeoutError, asyncio.TimeoutError):
            break  # inactivity: a keep-alive peer is done sending
        if not chunk:
            closed = True
            break
        size += len(chunk)
        if len(buf) < cap:
            buf.extend(chunk[: cap - len(buf)])
        if size <= _HASH_CEILING:
            h.update(chunk)
        else:
            complete = False
            break
    return bytes(buf), size, (h.hexdigest() if complete else None), complete, closed


def _persist(evidence_dir: str, ev_id: str, host: str, port: int, tls: bool, request: bytes,
             stored: bytes, meta: dict[str, Any]) -> dict[str, str]:
    from . import sandbox  # lazy; full-control sandbox: reclaim a root-owned evidence dir and retry once

    return sandbox.retry_writable(evidence_dir, lambda: _persist_once(
        evidence_dir, ev_id, host, port, tls, request, stored, meta))


def _persist_once(evidence_dir: str, ev_id: str, host: str, port: int, tls: bool, request: bytes,
                  stored: bytes, meta: dict[str, Any]) -> dict[str, str]:
    d = Path(evidence_dir)
    d.mkdir(parents=True, exist_ok=True)
    req_path, resp_path, meta_path = (d / f"{ev_id}.request.txt", d / f"{ev_id}.response.txt",
                                      d / f"{ev_id}.json")
    # Mirrors http_tool's evidence: header values of Authorization / Cookie / Set-Cookie / X-Api-Key /
    # Proxy-Authorization are redacted on disk (``_redact``), everything else — request line, other headers,
    # CL/TE framing, bodies — is kept byte-for-byte. The request file is prefaced by a dialled-connection banner.
    # The stored response is the redacted stream at offset 0, so verify_evidence hashes / needle-searches
    # exactly what is on disk; the hashes of the exact bytes sent / received are kept in the meta.
    banner = f"* raw {'https' if tls else 'http'} to {host}:{port}\n".encode()
    req_path.write_bytes(banner + redact_raw(request))
    red = redact_raw(stored)
    resp_path.write_bytes(red)
    stored_sha = hashlib.sha256(red).hexdigest()
    meta.update({
        "response_file": resp_path.name,
        "response_body_offset": 0,
        "response_body_stored_bytes": len(red),
        "stored_body_sha256": stored_sha,
        "request_file": req_path.name,
        "request_sha256": hashlib.sha256(request).hexdigest(),
        "redacted_headers": sorted(REDACT_HEADERS),
    })
    if meta.get("response_sha256") is not None:
        # verify_evidence compares the stored part with response_sha256 when not truncated: record the hash of
        # the (redacted) stored stream there, and the wire hash separately.
        meta["raw_response_sha256"] = meta["response_sha256"]
        if not meta.get("truncated"):
            meta["response_sha256"] = stored_sha
    meta_path.write_text(json.dumps(meta, indent=2, sort_keys=True), encoding="utf-8")
    return {"request": str(req_path), "response": str(resp_path), "meta": str(meta_path)}


async def raw_request(
    *,
    host: str,
    port: int | None = None,
    tls: bool | None = None,
    raw: str | bytes,
    sni: str | None = None,
    verify_tls: bool = False,
    connect_timeout: float = _DEFAULT_CONNECT_TIMEOUT,
    read_timeout: float = DEFAULT_READ_TIMEOUT,
    overall_timeout: float = _DEFAULT_OVERALL_TIMEOUT,
    max_bytes: int = MAX_RAW_BYTES,
    scope: Scope | None,
    evidence_dir: str,
) -> RawResult:
    """Open a TCP (optionally TLS) socket to ``host:port`` and write ``raw`` VERBATIM, then read the raw
    response(s). Scope-checked before connecting; evidence-recorded; never raises for network errors.

    ``raw`` is the exact wire payload — include your own request line, headers (duplicates and conflicting
    ``Content-Length``/``Transfer-Encoding`` are preserved), CRLFs and body. You may concatenate several
    requests to pipeline them on one connection (how desync is demonstrated). ``scope`` is required (pass
    ``None`` to opt out). ``tls`` defaults to True for port 443, else False. ``verify_tls`` defaults False
    (lab targets are usually self-signed)."""
    # Resolve tls/port: an explicit value wins; otherwise tls defaults to "port 443", and a missing port
    # defaults to 443 when tls else 80.
    if tls is None:
        tls = (int(port) == 443) if port else False
    tls = bool(tls)
    port = int(port) if port else (443 if tls else 80)
    req_bytes = raw.encode("utf-8") if isinstance(raw, str) else bytes(raw)
    result = RawResult(host=host, port=port, tls=tls, request=req_bytes)

    refusal = _scope_refusal(scope, host, port, tls)
    if refusal:
        result.refused, result.reason = True, refusal
        return result
    if not req_bytes:
        result.refused, result.reason = True, "empty raw payload — nothing to send"
        return result
    if len(req_bytes) > MAX_REQUEST_BYTES:
        result.refused, result.reason = True, (f"raw payload is {len(req_bytes)} bytes; the cap is "
                                               f"{MAX_REQUEST_BYTES} — nothing was sent")
        return result

    started = datetime.now(UTC)
    ev_id = _evidence_id(host, port, req_bytes, started)
    base, n = ev_id, 1
    while (Path(evidence_dir) / f"{ev_id}.json").exists():
        n += 1
        ev_id = f"{base}-{n}"

    loop = asyncio.get_running_loop()
    t0 = loop.time()
    overall_deadline = t0 + max(read_timeout, overall_timeout)
    stored, size, sha, complete, closed = b"", 0, None, True, False
    error: str | None = None
    writer = None
    try:
        ssl_ctx: ssl.SSLContext | None = None
        if tls:
            ssl_ctx = ssl.create_default_context()
            if not verify_tls:
                ssl_ctx.check_hostname = False
                ssl_ctx.verify_mode = ssl.CERT_NONE
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port, ssl=ssl_ctx, server_hostname=(sni or host) if tls else None),
            timeout=connect_timeout)
        writer.write(req_bytes)
        await asyncio.wait_for(writer.drain(), timeout=connect_timeout)
        stored, size, sha, complete, closed = await _drain(reader, max_bytes, read_timeout,
                                                           overall_deadline, loop)
    except (TimeoutError, asyncio.TimeoutError):
        error = f"timeout (connect {connect_timeout}s / overall {overall_timeout}s)"
    except ssl.SSLError as exc:
        error = f"TLS error: {exc} (try verify_tls=false, or tls=false for a plaintext port)"
    except OSError as exc:
        error = f"{type(exc).__name__}: {exc}"
    except Exception as exc:  # noqa: BLE001 — network failures are results, not crashes
        error = f"{type(exc).__name__}: {exc}"
    finally:
        if writer is not None:
            try:
                writer.close()
                await asyncio.wait_for(writer.wait_closed(), timeout=5)
            except Exception:  # noqa: BLE001
                pass

    finished = datetime.now(UTC)
    result.elapsed_ms = int((loop.time() - t0) * 1000)
    result.response, result.response_size = stored, size
    result.truncated = size > len(stored)
    result.closed_by_peer = closed
    result.error = error
    if stored:
        result.response_count = len(_RESP_BOUNDARY_RE.findall(stored))
        m = _STATUS_RE.match(stored)
        if m:
            result.first_status = int(m.group(2))
            result.first_status_text = m.group(3).decode("ascii", "replace").strip()

    meta: dict[str, Any] = {
        "evidence_id": ev_id,
        "tool": "raw_http_request",
        "host": host,
        "port": port,
        "tls": bool(tls),
        "sni": sni or host if tls else None,
        "request_bytes": len(req_bytes),
        "response_body_bytes": size,
        "response_sha256": sha,
        "body_complete": complete,
        "truncated": result.truncated,
        "max_body_bytes": max_bytes,
        "first_status": result.first_status,
        "response_count": result.response_count,
        "closed_by_peer": closed,
        "elapsed_ms": result.elapsed_ms,
        "started_at": started.isoformat(),
        "finished_at": finished.isoformat(),
        "refused": result.refused,
        "refused_reason": result.reason,
        "error": error,
    }
    try:
        result.evidence_paths = _persist(evidence_dir, ev_id, host, port, bool(tls), req_bytes, stored, meta)
        result.evidence_id = ev_id
        log.debug("raw evidence %s saved (%s:%s tls=%s -> %s bytes)", ev_id, host, port, tls, size)
    except OSError as exc:
        result.error = (result.error + "; " if result.error else "") + f"evidence not saved: {exc}"
    return result
