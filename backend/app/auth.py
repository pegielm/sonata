"""API authentication + local-origin guard — a pure-ASGI middleware covering HTTP AND WebSocket.

The API is equivalent to remote code execution on this host (agents get a shell), so:

  * **Token mode** (``SONATA_TOKEN`` set, or the server is bound to a non-loopback host — then a random
    token is generated at startup and the login URL printed once to the console): every request needs
    ``Authorization: Bearer <token>`` or the HttpOnly, SameSite=Strict ``sonata_session`` cookie. The browser
    bootstraps with ``GET /?token=<token>`` (or ``/auth?token=``) → cookie + redirect to ``/``; an
    unauthenticated browser navigation gets a tiny login page (POST /auth); API calls get 401 JSON. A
    cookie-authenticated state-changing request / WS upgrade must also come from a same-origin or loopback
    page (defence in depth on top of SameSite).
  * **Loopback mode** (no token, bound to 127.0.0.1/localhost/::1 — today's default): no auth, but
      - the ``Host`` header must be a loopback name (DNS-rebinding defence),
      - state-changing requests (not GET/HEAD/OPTIONS) and WebSocket upgrades carrying an ``Origin`` must
        come from a loopback origin (any port — the Vite dev server on :5173 works), so a web page on the
        internet cannot drive a local sonata,
      - a connection from a non-loopback client IP is refused (e.g. someone ran uvicorn on 0.0.0.0 directly).

Always open: ``GET /api/health``. Exempt from the session token (but not from the Host check): the internal
agent-tool bridge ``POST /api/session/{sid}/agent-tool`` — it is called by helper scripts and has its own
per-session token (bridge_auth.py).

Wiring: `cli.py` calls ``auth.configure(args.host, args.port)`` before ``uvicorn.run``. Without that call the
middleware configures itself lazily from ``$SONATA_HOST`` (default 127.0.0.1) on the first request.
Extra Host names for loopback mode can be allowed with ``SONATA_ALLOWED_HOSTS=name1,name2``.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import socket
from http.cookies import SimpleCookie
from urllib.parse import parse_qs, urlsplit

COOKIE = "sonata_session"
_COOKIE_MAX_AGE = 30 * 24 * 3600
_SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
_BRIDGE_RE = re.compile(r"^/api/session/[^/]+/agent-tool$")
# `testserver` is Starlette TestClient's default Host. It is a single-label name an internet attacker's
# DNS-rebinding domain can't be (their Host header would be the domain they own), so allowing it is harmless.
_LOOPBACK_NAMES = {"localhost", "127.0.0.1", "::1", "testserver"}


class _State:
    configured = False
    enabled = False
    token: str | None = None
    generated = False
    host = "127.0.0.1"
    port: int | None = None
    notice_printed = False


_S = _State()


# ---- configuration ----
def is_loopback_host(host: str | None) -> bool:
    h = (host or "").strip().strip("[]").lower()
    if not h:
        return True  # unspecified → our default (127.0.0.1)
    if h == "localhost" or h.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def configure(host: str | None = None, port: int | None = None) -> None:
    """Decide the auth mode for this process. `host` is the uvicorn bind host (cli passes args.host)."""
    h = (host if host is not None else os.environ.get("SONATA_HOST") or "127.0.0.1").strip()
    env_tok = (os.environ.get("SONATA_TOKEN") or "").strip()
    _S.host, _S.port, _S.configured = h, port, True
    _S.notice_printed = False
    if env_tok:
        _S.enabled, _S.token, _S.generated = True, env_tok, False
    elif not is_loopback_host(h):
        _S.enabled, _S.token, _S.generated = True, secrets.token_urlsafe(32), True
    else:
        _S.enabled, _S.token, _S.generated = False, None, False
    if _S.enabled:
        _print_notice()


def startup() -> None:
    """Optional lifespan hook: make sure the mode is decided (and the notice printed) at boot rather than on
    the first request. Idempotent; never overrides an explicit configure()."""
    if not _S.configured:
        configure()


def enabled() -> bool:
    _ensure()
    return _S.enabled


def _ensure() -> None:
    if not _S.configured:
        configure()


def _login_url() -> str:
    h = _S.host
    if h in ("0.0.0.0", "::", ""):
        try:
            h = socket.gethostname()
        except Exception:  # noqa: BLE001
            h = "localhost"
    if ":" in h and not h.startswith("["):
        h = f"[{h}]"
    port = f":{_S.port}" if _S.port else ""
    return f"http://{h}{port}/?token={_S.token}"


def _print_notice() -> None:
    if _S.notice_printed:
        return
    _S.notice_printed = True
    if _S.generated:
        print(f"[sonata] API auth ON (bound to {_S.host}) - open {_login_url()}  "
              "(set SONATA_TOKEN to choose a fixed token)", flush=True)
    else:
        print("[sonata] API auth ON (SONATA_TOKEN) — log in at "
              f"{_login_url().split('?')[0]}?token=<SONATA_TOKEN>", flush=True)


# ---- credential checks ----
def _session_value(token: str) -> str:
    """The cookie carries an HMAC of the token, not the token itself."""
    return hmac.new(token.encode(), b"sonata-session-v1", hashlib.sha256).hexdigest()


def _token_ok(candidate: str | None) -> bool:
    if not candidate or not _S.token:
        return False
    return hmac.compare_digest(candidate.encode(), _S.token.encode())


def _cookie_ok(candidate: str | None) -> bool:
    if not candidate or not _S.token:
        return False
    return hmac.compare_digest(candidate.encode(), _session_value(_S.token).encode())


def _headers(scope) -> dict[str, str]:
    out: dict[str, str] = {}
    for k, v in scope.get("headers") or []:
        name = k.decode("latin-1").lower()
        val = v.decode("latin-1")
        if name in out:
            val = out[name] + ("; " if name == "cookie" else ", ") + val
        out[name] = val
    return out


def _cookie(headers: dict[str, str]) -> str | None:
    raw = headers.get("cookie")
    if not raw:
        return None
    try:
        c = SimpleCookie()
        c.load(raw)
        m = c.get(COOKIE)
        return m.value if m else None
    except Exception:  # noqa: BLE001
        return None


def _bearer(headers: dict[str, str]) -> str | None:
    a = headers.get("authorization") or ""
    if a[:7].lower() == "bearer ":
        return a[7:].strip()
    return None


def _host_name(host_header: str) -> str:
    h = host_header.strip().lower()
    if h.startswith("["):
        return h[1:h.find("]")] if "]" in h else h
    return h.rsplit(":", 1)[0] if h.count(":") == 1 else h


def _allowed_host(host_header: str | None) -> bool:
    if not host_header:
        return False
    name = _host_name(host_header)
    extra = {x.strip().lower() for x in (os.environ.get("SONATA_ALLOWED_HOSTS") or "").split(",") if x.strip()}
    return name in _LOOPBACK_NAMES or name in extra or is_loopback_host(name)


def _loopback_origin(origin: str) -> bool:
    try:
        u = urlsplit(origin)
    except ValueError:
        return False
    if u.scheme not in ("http", "https") or not u.hostname:
        return False  # includes the opaque "null" origin (sandboxed iframes, file://)
    return is_loopback_host(u.hostname)


def _same_origin(origin: str, host_header: str | None) -> bool:
    try:
        u = urlsplit(origin)
    except ValueError:
        return False
    return bool(host_header) and u.scheme in ("http", "https") and u.netloc.lower() == host_header.strip().lower()


SANDBOX_BRIDGE_HOST = "host.docker.internal"


def _sandbox_bridge_call(path: str, method: str, is_ws: bool, host_header: str | None) -> bool:
    """A tool-bridge POST from a sandboxed worker inside a pentest's Docker container: Host is EXACTLY
    host.docker.internal, the path is EXACTLY the bridge route, and some pentest has the sandbox on. The
    per-session X-Bridge-Token (bridge_auth) stays the real check; this only lets the request reach it."""
    if is_ws or method != "POST" or not _BRIDGE_RE.match(path) or not host_header:
        return False
    if _host_name(host_header) != SANDBOX_BRIDGE_HOST:
        return False
    try:
        from . import sandbox  # lazy

        return sandbox.any_active()
    except Exception:  # noqa: BLE001
        return False


def _client_is_private(scope) -> bool:
    """Loopback or a private (RFC 1918 / ULA) address — where a Docker bridge network's traffic comes from."""
    client = scope.get("client")
    if not client:
        return True
    try:
        ip = ipaddress.ip_address(str(client[0]).split("%")[0])
    except ValueError:
        return True
    return ip.is_loopback or ip.is_private


def _client_is_remote(scope) -> bool:
    client = scope.get("client")
    if not client:
        return False
    try:
        return not ipaddress.ip_address(str(client[0]).split("%")[0]).is_loopback
    except ValueError:
        return False  # not an IP (unix socket, TestClient's "testclient") → local


# ---- responses ----
_LOGIN_HTML = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>sonata — sign in</title>
<style>body{{font:15px system-ui,sans-serif;background:#111;color:#eee;display:grid;place-items:center;
min-height:100vh;margin:0}}form{{background:#1c1c1c;padding:24px;border-radius:8px;width:min(360px,90vw)}}
input,button{{width:100%;box-sizing:border-box;padding:10px;margin-top:10px;border-radius:6px;
border:1px solid #444;background:#0b0b0b;color:#eee;font:inherit}}button{{background:#2d6cdf;border:0;
cursor:pointer}}.e{{color:#f77;margin-top:8px}}</style></head><body>
<form method="post" action="/auth"><div>sonata API token</div>
<input name="token" type="password" autocomplete="current-password" autofocus required>
<button type="submit">Sign in</button>{error}
<p style="color:#999;font-size:13px">The token is printed in the server console at startup
(or is the value of SONATA_TOKEN).</p></form></body></html>"""


async def _send(send, status: int, body: bytes, ctype: str, extra: list[tuple[bytes, bytes]] | None = None):
    headers = [(b"content-type", ctype.encode()), (b"content-length", str(len(body)).encode()),
               (b"cache-control", b"no-store")] + (extra or [])
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": body})


async def _json(send, status: int, detail: str):
    await _send(send, status, json.dumps({"detail": detail}).encode(), "application/json")


async def _login_page(send, error: str | None = None):
    err = f'<div class="e">{error}</div>' if error else ""  # constant strings only — never user input
    await _send(send, 401, _LOGIN_HTML.format(error=err).encode(), "text/html; charset=utf-8")


def _set_cookie_header(scope) -> tuple[bytes, bytes]:
    secure = "; Secure" if scope.get("scheme") == "https" else ""
    val = f"{COOKIE}={_session_value(_S.token or '')}; Path=/; HttpOnly; SameSite=Strict; Max-Age={_COOKIE_MAX_AGE}{secure}"
    return (b"set-cookie", val.encode())


async def _redirect_home(send, scope, with_cookie: bool):
    extra = [(b"location", b"/")] + ([_set_cookie_header(scope)] if with_cookie else [])
    await _send(send, 303, b"", "text/plain", extra)


async def _ws_reject(receive, send, code: int = 1008):
    msg = await receive()  # websocket.connect
    if msg.get("type") == "websocket.connect":
        await send({"type": "websocket.close", "code": code})


async def _read_body(receive, limit: int = 8192) -> bytes:
    body = b""
    while True:
        msg = await receive()
        if msg.get("type") != "http.request":
            break
        body += msg.get("body", b"")
        if len(body) > limit:
            break
        if not msg.get("more_body"):
            break
    return body


# ---- middleware ----
class AuthMiddleware:
    """Pure ASGI (no BaseHTTPMiddleware) so it guards the WebSocket upgrade exactly like HTTP."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        kind = scope.get("type")
        if kind not in ("http", "websocket"):
            return await self.app(scope, receive, send)
        _ensure()
        is_ws = kind == "websocket"
        h = _headers(scope)
        path = scope.get("path") or "/"
        method = "GET" if is_ws else (scope.get("method") or "GET").upper()
        host_header = h.get("host")
        origin = h.get("origin")

        async def deny(status: int, detail: str):
            if is_ws:
                return await _ws_reject(receive, send)
            return await _json(send, status, detail)

        if not _S.enabled:
            # ---- loopback mode: no credentials, but only this machine's own pages may drive it ----
            # Narrow exception: the tool bridge called from a sandboxed worker's container (Host
            # host.docker.internal, from loopback or a private docker-bridge address) — bridge route only.
            sbx_bridge = _sandbox_bridge_call(path, method, is_ws, host_header) and _client_is_private(scope)
            if _client_is_remote(scope) and not sbx_bridge:
                return await deny(403, "sonata runs without auth in loopback mode — set SONATA_TOKEN to expose it")
            if not _allowed_host(host_header) and not sbx_bridge:
                return await deny(421, "Host header is not a loopback name (DNS-rebinding guard)")
            if (is_ws or method not in _SAFE_METHODS) and origin is not None and not _loopback_origin(origin):
                return await deny(403, "cross-origin request refused")
            if not is_ws and path == "/auth":
                return await _redirect_home(send, scope, with_cookie=False)
            return await self.app(scope, receive, send)

        # ---- token mode ----
        if not is_ws and path == "/api/health":
            return await self.app(scope, receive, send)
        if not is_ws and method == "POST" and _BRIDGE_RE.match(path):
            return await self.app(scope, receive, send)  # bridge_auth enforces its per-session token

        query = parse_qs((scope.get("query_string") or b"").decode("latin-1"))
        if not is_ws and method == "GET" and path in ("/", "/auth") and "token" in query:
            if _token_ok(query["token"][0]):
                return await _redirect_home(send, scope, with_cookie=True)
            return await _login_page(send, "That token is not valid.")
        if not is_ws and method == "POST" and path == "/auth":
            form = parse_qs((await _read_body(receive)).decode("utf-8", "replace"))
            if _token_ok((form.get("token") or [""])[0].strip()):
                return await _redirect_home(send, scope, with_cookie=True)
            return await _login_page(send, "That token is not valid.")

        bearer_ok = _token_ok(_bearer(h))
        cookie_ok = (not bearer_ok) and _cookie_ok(_cookie(h))
        if bearer_ok:
            return await self.app(scope, receive, send)
        if cookie_ok:
            if (is_ws or method not in _SAFE_METHODS) and origin is not None and not (
                    _same_origin(origin, host_header) or _loopback_origin(origin)):
                return await deny(403, "cross-origin request refused")
            return await self.app(scope, receive, send)
        if not is_ws and method == "OPTIONS":
            return await self.app(scope, receive, send)  # CORS preflight: carries no credentials, runs nothing
        if is_ws:
            return await _ws_reject(receive, send)
        accept = h.get("accept") or ""
        if method in ("GET", "HEAD") and "text/html" in accept and not path.startswith("/api/"):
            return await _login_page(send)
        return await _json(send, 401, "authentication required (Authorization: Bearer <SONATA_TOKEN>)")
