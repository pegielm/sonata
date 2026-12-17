"""Internet RESEARCH plumbing shared by the `cve_lookup`, `web_search` and `fetch_page` agent tools.

These tools reach the public internet on the agent's behalf (vendor advisories, CVE data, exploit write-ups).
They are deliberately kept apart from target traffic:

* **Never the target.** A destination that is in the engagement scope (host, wildcard or network, checked for
  the name AND every address it resolves to) is refused — target traffic goes through http_request / the
  browser, with their scope, approval and pacing gates.
* **Public internet only (SSRF guard).** Only http(s); no user:password@ URLs; the host is resolved and EVERY
  address must be globally routable — loopback, RFC 1918 / ULA, link-local (incl. the 169.254.169.254 cloud
  metadata endpoint), CGNAT, multicast, reserved and unspecified addresses are refused, including IPv4 hidden
  in IPv6 (mapped / 6to4 / Teredo). The connection is PINNED to the checked address (the Host header and TLS
  SNI keep the name), so a DNS answer cannot change between the check and the connect, and every redirect hop
  is checked the same way. Environment proxies are ignored (a proxy would resolve the name itself).
* **Nothing leaves but what the agent typed.** A query is sent as typed — no target data, loot, credentials or
  finding details are added. A query that CONTAINS an in-scope host or a recorded loot value is refused, so a
  model cannot leak them to a search engine by accident.
* **Per-pentest switch.** ``allow_internet_research`` (default on) — off, or a Docker sandbox with
  ``sandbox_network='none'``, refuses every research call.
* **Modest pace.** Research calls share a per-pentest limit; NVD calls also respect NVD's public rate limits
  (5 requests / 30 s without an API key, 50 with one).

Configuration lives in the global settings under ``research`` ({search_provider, brave_api_key, searxng_url,
nvd_api_key, cache_ttl_h}); the keys and the SearXNG URL are secrets (sealed at rest by secret_store, never
returned by the API). Results handed to a model are untrusted data and are framed by the callers
(envelope.frame).
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin, urlsplit, urlunsplit

__all__ = ["EgressError", "FetchResult", "guarded_request", "check_destination", "refusal", "config",
           "public_view", "merge_update", "query_leak", "acquire", "PROVIDERS", "USER_AGENT"]

PROVIDERS = ("duckduckgo", "brave", "searxng")
DEFAULTS: dict[str, Any] = {"search_provider": "duckduckgo", "brave_api_key": "", "searxng_url": "",
                            "nvd_api_key": "", "cache_ttl_h": 24.0}
SECRET_FIELDS = ("brave_api_key", "searxng_url", "nvd_api_key")
USER_AGENT = "sonata-research/0.1 (+security research tool)"

# Research pace, per pentest: at most RATE_MAX calls per RATE_WINDOW_S seconds and RATE_GAP_S between starts.
RATE_MAX = 30
RATE_WINDOW_S = 60.0
RATE_GAP_S = 0.5
MAX_WAIT_S = 20.0
# NVD public API limits (https://nvd.nist.gov/developers/start-here): rolling 30 s window.
NVD_WINDOW_S = 30.0
NVD_MAX_NO_KEY = 5
NVD_MAX_KEY = 50

_TIMEOUT_S = 20.0
_MAX_REDIRECTS = 5

# Test seams: an httpx transport (None = real network), the resolver, the clock and the sleeper.
_transport: Any = None
_clock = time.monotonic
_sleep = asyncio.sleep


async def _resolve(host: str, port: int) -> list[str]:
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    out: list[str] = []
    for info in infos:
        addr = str(info[4][0]).split("%", 1)[0]  # drop an IPv6 zone id
        if addr not in out:
            out.append(addr)
    return out


class EgressError(Exception):
    """A research destination was refused (the message is model-facing)."""


# ---------------------------------------------------------------------------------------------------------
# Per-pentest switch + sandbox
# ---------------------------------------------------------------------------------------------------------
def enabled_for(pentest: dict | None) -> bool:
    return (pentest or {}).get("allow_internet_research") is not False


def refusal(pentest: dict | None, tool: str) -> str | None:
    """Model-facing refusal when research is not allowed for this pentest, else None."""
    if not enabled_for(pentest):
        return (f"REFUSED: {tool} is unavailable — internet research is switched off for this pentest (the "
                "operator's 'Allow internet research' setting). Nothing was sent.")
    from . import sandbox as _sandbox  # lazy

    return _sandbox.network_refusal(pentest, tool)


# ---------------------------------------------------------------------------------------------------------
# Address + scope checks
# ---------------------------------------------------------------------------------------------------------
_BLOCKED_NAMES = ("localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback")
_BLOCKED_SUFFIXES = (".localhost", ".local", ".internal", ".intranet", ".lan", ".home.arpa", ".corp")
_METADATA_NAMES = ("metadata", "metadata.google.internal", "instance-data", "instance-data.ec2.internal")


def _embedded_v4(ip: ipaddress.IPv6Address) -> list[ipaddress.IPv4Address]:
    out = []
    if ip.ipv4_mapped is not None:
        out.append(ip.ipv4_mapped)
    if ip.sixtofour is not None:
        out.append(ip.sixtofour)
    if ip.teredo is not None:
        out.extend(ip.teredo)
    # IPv4-compatible (::a.b.c.d, deprecated) and NAT64 well-known prefix (64:ff9b::/96)
    packed = ip.packed
    if packed[:12] == b"\x00" * 12 and packed[12:] != b"\x00\x00\x00\x00":
        out.append(ipaddress.IPv4Address(packed[12:]))
    if ip in ipaddress.ip_network("64:ff9b::/96"):
        out.append(ipaddress.IPv4Address(packed[12:]))
    return out


def ip_refusal(addr: str) -> str | None:
    """Why ``addr`` is not a public internet address (None = public)."""
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return f"'{addr}' is not an IP address"
    candidates: list[Any] = [ip]
    if isinstance(ip, ipaddress.IPv6Address):
        candidates += _embedded_v4(ip)
    # Each category is checked against EVERY form (the address and its embedded IPv4) before the next, so the
    # most specific reason wins on every Python: before 3.13, ::ffff:127.0.0.1 itself is "private", not loopback.
    checks = (
        (lambda c: c.is_loopback, "is a loopback address"),
        (lambda c: c.is_link_local, "is link-local (this includes cloud metadata endpoints)"),
        (lambda c: c.is_multicast, "is a multicast address"),
        (lambda c: c.is_unspecified, "is unspecified"),
        (lambda c: c.is_private, "is a private-network address"),
        (lambda c: c.is_reserved or not c.is_global, "is not a public internet address"),
    )
    for test, why in checks:
        if any(test(c) for c in candidates):
            return f"{addr} {why}"
    return None


def _host_refusal(host: str) -> str | None:
    h = host.lower().rstrip(".")
    if not h:
        return "the URL has no host"
    if h in _BLOCKED_NAMES or h in _METADATA_NAMES or h.endswith(_BLOCKED_SUFFIXES):
        return f"'{host}' is a local / internal name"
    if "." not in h and ":" not in h:
        return f"'{host}' is a single-label (local network) name"
    return None


def _scope_for(pentest: dict | None):
    from . import scope as _scope

    return _scope.parse_scope((pentest or {}).get("target_address"), (pentest or {}).get("scope"))


def in_target_scope(host_or_ip: str, pentest: dict | None) -> bool:
    """True when the host (or address) belongs to the engagement's targets."""
    if not pentest:
        return False
    sc = _scope_for(pentest)
    if not sc.is_defined:
        return False
    try:
        return bool(sc.matches(host_or_ip))
    except Exception:  # noqa: BLE001 — an unparsable host is simply not a scope match
        return False


async def check_destination(url: str, pentest: dict | None, *, allow_private: bool = False) -> tuple[str, str, int]:
    """Validate one research destination → (pinned_ip, host, port). Raises EgressError with the reason.

    ``allow_private`` is ONLY for an operator-configured endpoint (a self-hosted SearXNG); the target-scope
    check still applies to it."""
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").strip()
        port = parts.port
    except ValueError as exc:
        raise EgressError(f"malformed URL ({exc})") from None
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise EgressError("only http(s) URLs are allowed")
    if parts.username or parts.password:
        raise EgressError("URLs with user:password@ are not allowed")
    if port is None:
        port = 443 if scheme == "https" else 80
    if not host:
        raise EgressError("the URL has no host")
    if in_target_scope(host, pentest):
        raise EgressError(f"{host} is an in-scope TARGET host — research tools never contact targets; use "
                          "http_request or the browser for target traffic")
    literal: str | None
    try:
        literal = str(ipaddress.ip_address(host))
    except ValueError:
        literal = None
    if literal is None and not allow_private:
        why = _host_refusal(host)
        if why:
            raise EgressError(why)
    if literal is not None:
        addrs = [literal]
    else:
        try:
            addrs = await _resolve(host, port)
        except (OSError, UnicodeError) as exc:
            raise EgressError(f"could not resolve {host} ({type(exc).__name__})") from None
    if not addrs:
        raise EgressError(f"{host} did not resolve")
    for a in addrs:
        if not allow_private:
            why = ip_refusal(a)
            if why:
                raise EgressError(f"{host} resolves to {why}")
        if in_target_scope(a, pentest):
            raise EgressError(f"{host} resolves to {a}, an in-scope TARGET address — research tools never "
                              "contact targets")
    return addrs[0], host, port


# ---------------------------------------------------------------------------------------------------------
# Guarded HTTP (pinned connection, every redirect hop re-checked, size cap)
# ---------------------------------------------------------------------------------------------------------
@dataclass
class FetchResult:
    status: int
    url: str  # the final URL (after redirects)
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    truncated: bool = False

    def text(self) -> str:
        ctype = self.headers.get("content-type", "")
        charset = "utf-8"
        if "charset=" in ctype:
            charset = ctype.split("charset=", 1)[1].split(";", 1)[0].strip().strip('"') or "utf-8"
        try:
            return self.body.decode(charset, errors="replace")
        except LookupError:
            return self.body.decode("utf-8", errors="replace")

    def json(self) -> Any:
        import json as _json

        return _json.loads(self.body.decode("utf-8", errors="replace"))


def _pinned_url(url: str, ip: str) -> str:
    parts = urlsplit(url)
    host_part = f"[{ip}]" if ":" in ip else ip
    netloc = host_part + (f":{parts.port}" if parts.port else "")
    return urlunsplit((parts.scheme, netloc, parts.path or "/", parts.query, ""))


def _host_header(host: str, port: int, scheme: str) -> str:
    default = 443 if scheme == "https" else 80
    h = f"[{host}]" if ":" in host else host
    return h if port == default else f"{h}:{port}"


async def guarded_request(method: str, url: str, pentest: dict | None, *, params: dict | None = None,
                          headers: dict | None = None, json_body: Any = None, max_bytes: int = 2_000_000,
                          follow_redirects: bool = True, allow_private: bool = False,
                          timeout: float = _TIMEOUT_S) -> FetchResult:
    """One research HTTP request through the egress guard. Raises EgressError (refused destination) or an
    httpx error (network failure). Redirects are followed manually (≤5), each hop re-checked; a 303 or a
    301/302 after POST continues as GET."""
    import httpx

    if params:
        from urllib.parse import urlencode

        sep = "&" if urlsplit(url).query else "?"
        url = url + sep + urlencode({k: v for k, v in params.items() if v is not None})
    cur, meth, body = url, method.upper(), json_body
    hops = 0
    async with httpx.AsyncClient(transport=_transport, timeout=timeout, follow_redirects=False,
                                 trust_env=False) as client:
        while True:
            ip, host, port = await check_destination(cur, pentest, allow_private=allow_private)
            scheme = urlsplit(cur).scheme.lower()
            hdrs = {"User-Agent": USER_AGENT, "Accept": "*/*", **(headers or {}),
                    "Host": _host_header(host, port, scheme)}
            ext = {"sni_hostname": host} if scheme == "https" else {}
            req = client.build_request(meth, _pinned_url(cur, ip), headers=hdrs,
                                       json=body if meth != "GET" else None, extensions=ext)
            resp = await client.send(req, stream=True)
            try:
                if follow_redirects and resp.status_code in (301, 302, 303, 307, 308) and resp.headers.get("location"):
                    hops += 1
                    if hops > _MAX_REDIRECTS:
                        raise EgressError(f"too many redirects (>{_MAX_REDIRECTS})")
                    nxt = urljoin(cur, resp.headers["location"])
                    if resp.status_code == 303 or (resp.status_code in (301, 302) and meth != "GET"):
                        meth, body = "GET", None
                    cur = nxt
                    continue
                buf = bytearray()
                truncated = False
                async for chunk in resp.aiter_bytes():
                    buf.extend(chunk)
                    if len(buf) > max_bytes:
                        del buf[max_bytes:]
                        truncated = True
                        break
                return FetchResult(status=resp.status_code, url=cur,
                                   headers={k.lower(): v for k, v in resp.headers.items()},
                                   body=bytes(buf), truncated=truncated)
            finally:
                await resp.aclose()


# ---------------------------------------------------------------------------------------------------------
# Rate limits
# ---------------------------------------------------------------------------------------------------------
class _Window:
    def __init__(self) -> None:
        self.starts: deque[float] = deque()
        self.lock: asyncio.Lock | None = None
        self.loop: Any = None


_WINDOWS: dict[str, _Window] = {}


def reset() -> None:
    """Forget rate-limit history (tests)."""
    _WINDOWS.clear()


async def acquire(key: str, max_calls: int, window_s: float, gap_s: float = 0.0, max_wait_s: float = MAX_WAIT_S) -> str | None:
    """Wait for a slot in ``key``'s rolling window. Returns None when granted, or a model-facing refusal when
    the wait would exceed ``max_wait_s``."""
    w = _WINDOWS.setdefault(key, _Window())
    loop = asyncio.get_running_loop()
    if w.lock is None or w.loop is not loop:
        w.lock, w.loop = asyncio.Lock(), loop
    async with w.lock:
        now = _clock()
        while w.starts and now - w.starts[0] >= window_s:
            w.starts.popleft()
        wait = 0.0
        if len(w.starts) >= max_calls:
            wait = w.starts[0] + window_s - now
        if w.starts and gap_s:
            wait = max(wait, w.starts[-1] + gap_s - now)
        if wait > max_wait_s:
            return (f"RATE LIMITED: research calls are limited to {max_calls} per {int(window_s)} s here; try "
                    f"again in about {int(wait) + 1} s (or batch your questions into fewer calls).")
        if wait > 0:
            await _sleep(wait)
        w.starts.append(_clock())
        return None


async def research_slot(pentest_id: str | None) -> str | None:
    return await acquire(f"research:{pentest_id or '-'}", RATE_MAX, RATE_WINDOW_S, RATE_GAP_S)


async def nvd_slot(has_key: bool) -> str | None:
    return await acquire("nvd", NVD_MAX_KEY if has_key else NVD_MAX_NO_KEY, NVD_WINDOW_S, 0.0,
                         max_wait_s=NVD_WINDOW_S + 5.0)


# ---------------------------------------------------------------------------------------------------------
# Query privacy
# ---------------------------------------------------------------------------------------------------------
# Hostnames that only exist inside some network: naming one in a public search leaks the target's topology.
_INTERNAL_SUFFIXES = (".internal", ".local", ".lan", ".corp", ".intranet", ".localdomain", ".home.arpa", ".private",
                      ".intra", ".priv", ".home", ".localhost")


def _is_private_ip(host: str) -> bool:
    import ipaddress

    try:
        ip = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved


def _registrable(host: str) -> str:
    parts = [p for p in host.lower().split(".") if p]
    return ".".join(parts[-2:]) if len(parts) >= 2 else ""


def discovered_hosts(pentest: dict | None) -> set[str]:
    """Hostnames the agents found ON the target (knowledge data / endpoint / surface records, finding locations):
    hosts of URLs and host:port pairs that are internal-looking (internal suffixes, single-label names, private
    IPs) or share a registrable domain with an in-scope target. Public third-party hosts a record merely mentions
    (github.com, a CDN) are not included."""
    import re

    if not pentest or not pentest.get("id"):
        return set()
    try:
        from .knowledge import knowledge
        from .state import _outputs_dir

        base = _outputs_dir(pentest)
        rows = list(knowledge.list_data(base)) + list(knowledge.list_findings(base))
    except Exception:  # noqa: BLE001 — no knowledge store yet
        return set()
    from . import finding_gate

    target_domains = {d for d in (_registrable(h) for h in finding_gate.engagement_target_hosts(
        finding_gate.engagement_targets(pentest))) if d and not _is_private_ip(d)}
    out: set[str] = set()
    rx = re.compile(r"(?:[a-z][a-z0-9+.-]*://)([a-z0-9][a-z0-9.\-]*[a-z0-9])|"
                    r"(?<![\w.@/-])([a-z0-9][a-z0-9.\-]*[a-z0-9]):\d{2,5}\b|"
                    r"(?<![\w@/-])((?:[a-z0-9-]+\.)+[a-z][a-z0-9-]+)\b", re.I)
    for r in rows:
        text = " ".join(str(r.get(k) or "") for k in ("title", "location", "body", "detail", "target", "sink"))
        for m in rx.finditer(text):
            h = (m.group(1) or m.group(2) or m.group(3) or "").lower().strip(".")
            if not h or len(h) < 3:
                continue
            internal = h.endswith(_INTERNAL_SUFFIXES) or _is_private_ip(h)
            single = "." not in h and not h.isdigit() and (m.group(1) or m.group(2)) is not None
            same_org = _registrable(h) in target_domains and "." in h
            if (internal or single or same_org) and not re.fullmatch(r"[\w-]+\.(?:py|js|ts|php|rb|go|java|html?|"
                                                                     r"json|ya?ml|txt|md|cfg|conf|ini|sh|sql)", h):
                out.add(h)
    return out


def query_leak(text: str, pentest: dict | None) -> str | None:
    """Reason to refuse sending ``text`` off the machine: it names an in-scope target host/address, an internal
    hostname (*.internal / *.local / *.lan / *.corp …, a private IP) or a host the agents discovered on the target
    (single-label service names, sibling hosts of the target's domain), or contains a recorded loot value.
    None = fine."""
    t = (text or "").lower()
    if not t or not pentest:
        return None
    import re

    from . import scope as _scope

    for tok in re.findall(r"[a-z0-9][a-z0-9.\-:\[\]]*[a-z0-9\]]", t):
        tok = tok.strip("[]")
        if "." not in tok and ":" not in tok:
            continue
        if _scope.normalize_host(tok) and in_target_scope(tok, pentest):
            return f"it names the in-scope target '{tok}'"
        host = tok.rsplit(":", 1)[0] if tok.count(":") == 1 else tok
        if host.endswith(_INTERNAL_SUFFIXES):
            return f"it names the internal hostname '{host}'"
        if _is_private_ip(host):
            return f"it names the private address '{host}'"
    try:  # credentials the operator wrote into the scope (test accounts) never go to a search engine either
        from . import export as _x

        for v in _x.scope_secret_values(str(pentest.get("scope") or "")):
            if v.lower() in t:
                return "it contains a credential from the engagement scope"
    except Exception:  # noqa: BLE001
        pass
    if re.search(r"(?<![a-z0-9_$])[a-z][a-z0-9_-]{2,24}\{[^{}\s]{3,160}\}", t) and \
            str(pentest.get("mode") or "pentest") != "ctf":
        return "it contains a flag marker (loot)"
    found = discovered_hosts(pentest)
    if found:
        words = set(re.findall(r"[a-z0-9][a-z0-9.\-]*[a-z0-9]", t))
        hit = sorted(h for h in found if h in words)
        if hit:
            return f"it names '{hit[0]}', a host discovered on the target"
    if not pentest.get("id"):
        return None
    try:
        from . import loot as _loot
        from .state import _outputs_dir

        base = _outputs_dir(pentest)
        for row in _loot.list_loot(base, reveal=True):
            v = str(row.get("value") or "").strip().lower()
            if len(v) >= 6 and v in t:
                return f"it contains the value of loot entry {row.get('id')}"
    except Exception:  # noqa: BLE001 — no loot store yet
        pass
    return None


# ---------------------------------------------------------------------------------------------------------
# Settings (global, under SETTINGS["research"])
# ---------------------------------------------------------------------------------------------------------
def config(settings: dict | None = None) -> dict:
    if settings is None:
        from .state import SETTINGS as settings  # noqa: N811
    raw = (settings or {}).get("research") or {}
    cfg = {**DEFAULTS, **{k: v for k, v in raw.items() if k in DEFAULTS}}
    cfg["search_provider"] = cfg["search_provider"] if cfg["search_provider"] in PROVIDERS else "duckduckgo"
    for k in SECRET_FIELDS:
        cfg[k] = str(cfg[k] or "").strip()
    try:
        cfg["cache_ttl_h"] = max(0.0, min(float(cfg["cache_ttl_h"]), 24.0 * 30))
    except (TypeError, ValueError):
        cfg["cache_ttl_h"] = DEFAULTS["cache_ttl_h"]
    return cfg


def resolved(cfg: dict, key: str) -> str:
    """A secret field's usable value (an ``env:NAME`` reference is read from the environment)."""
    from . import secret_store

    v = cfg.get(key) or ""
    return secret_store.resolve(v) if v else ""


def _url_hint(url: str) -> str:
    parts = urlsplit((url or "").strip())
    if not parts.hostname:
        return ""
    port = f":{parts.port}" if parts.port else ""
    return f"{parts.scheme}://{parts.hostname}{port}/…"


def public_view(settings: dict | None = None) -> dict:
    """What the API returns: no key or URL, only whether each is set (+ the SearXNG host)."""
    cfg = config(settings)
    return {"search_provider": cfg["search_provider"], "cache_ttl_h": cfg["cache_ttl_h"],
            "brave_api_key_set": bool(cfg["brave_api_key"]), "nvd_api_key_set": bool(cfg["nvd_api_key"]),
            "searxng_url_set": bool(cfg["searxng_url"]), "searxng_url_hint": _url_hint(cfg["searxng_url"])}


def validate_searxng_url(url: str) -> str | None:
    parts = urlsplit((url or "").strip())
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return "the SearXNG URL must be an http(s) URL with a host"
    if parts.username or parts.password:
        return "put credentials in the URL path or query, not user:password@host"
    return None


def merge_update(current: dict | None, patch: dict) -> dict:
    """Apply a settings PUT patch to the stored ``research`` dict. A secret field absent or None keeps the
    stored value, "" clears it. Raises ValueError with an operator-facing reason."""
    out = dict(current or {})
    if patch.get("search_provider") is not None:
        if patch["search_provider"] not in PROVIDERS:
            raise ValueError(f"unknown search provider '{patch['search_provider']}' (allowed: {', '.join(PROVIDERS)})")
        out["search_provider"] = patch["search_provider"]
    if patch.get("cache_ttl_h") is not None:
        try:
            ttl = float(patch["cache_ttl_h"])
        except (TypeError, ValueError):
            raise ValueError("cache_ttl_h must be a number of hours") from None
        if ttl < 0 or ttl > 24 * 30:
            raise ValueError("cache_ttl_h must be between 0 and 720 hours")
        out["cache_ttl_h"] = ttl
    for key in SECRET_FIELDS:
        val = patch.get(key)
        if val is None:
            continue
        val = str(val).strip()
        if val and key == "searxng_url":
            why = validate_searxng_url(val)
            if why:
                raise ValueError(why)
        out[key] = val
    return out
