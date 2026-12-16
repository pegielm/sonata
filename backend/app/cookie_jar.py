"""Named cookie jars for the `http_request` tool — so an agent can hold a login session.

WHY: http_request redacts Set-Cookie values in its output (and evidence files keep them redacted), and it had no
jar, so an agent that logged in through it could never send the session back — it fell back to curl with the
cookie value pasted in, or gave up on authenticated testing.

``http_request(session="<name>")`` stores the cookies a response sets into the jar ``<name>`` and sends the
matching ones on later requests that name the same jar. Cookie VALUES never reach the model: the tool says
"stored in jar <name>: sid, csrftoken (values hidden)". Evidence files keep the Cookie / Set-Cookie headers
redacted exactly as before.

Ownership: a jar belongs to ONE agent session by default; ``share_session=true`` keys it by the pentest instead so
several agents (e.g. the researcher that logged in and the validator re-proving a finding) can use the same login.
Jars live in memory only (never on disk) and are dropped with their session / pentest.

Scope: a cookie is stored only from a response whose URL passed the scope check (http_request checks the first URL
and every redirect hop before sending), its Domain attribute must domain-match that host (no setting cookies for a
parent public suffix or an unrelated domain), and it is only ever sent to hosts that domain-match it — which the
scope check has cleared for that request anyway. Operator REPLAY of recorded evidence does not use a jar unless the
operator explicitly asks for one (traffic_api).
"""

from __future__ import annotations

import ipaddress
import re
import time
from dataclasses import dataclass
from http.cookies import CookieError, SimpleCookie
from urllib.parse import urlsplit

MAX_JARS_PER_OWNER = 16
MAX_COOKIES_PER_JAR = 64
_NAME_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")


@dataclass
class _Cookie:
    name: str
    value: str
    domain: str          # lower-case, no leading dot
    host_only: bool
    path: str
    secure: bool
    expires: float | None  # epoch seconds, None = session cookie


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def _domain_match(host: str, domain: str) -> bool:
    host, domain = host.lower(), domain.lower()
    return host == domain or (not _is_ip(host) and host.endswith("." + domain))


def _default_path(path: str) -> str:
    if not path or not path.startswith("/") or path.count("/") <= 1:
        return "/"
    return path[: path.rfind("/")] or "/"


def _path_match(req_path: str, cookie_path: str) -> bool:
    req_path = req_path or "/"
    if req_path == cookie_path:
        return True
    if req_path.startswith(cookie_path):
        return cookie_path.endswith("/") or req_path[len(cookie_path):len(cookie_path) + 1] == "/"
    return False


class CookieJar:
    def __init__(self, name: str) -> None:
        self.name = name
        self._cookies: dict[tuple[str, str, str], _Cookie] = {}

    def __len__(self) -> int:
        return len(self._cookies)

    def names(self) -> list[str]:
        return sorted({c.name for c in self._cookies.values()})

    def store(self, url: str, headers: list[tuple[str, str]], now: float | None = None) -> list[str]:
        """Store every Set-Cookie of a response from ``url``. Returns the cookie names stored (or deleted)."""
        now = time.time() if now is None else now
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        if not host:
            return []
        out: list[str] = []
        for k, v in headers:
            if k.lower() != "set-cookie":
                continue
            sc = SimpleCookie()
            try:
                sc.load(v)
            except CookieError:
                continue
            for morsel in sc.values():
                dom_attr = (morsel["domain"] or "").strip().lstrip(".").lower()
                if dom_attr:
                    if not _domain_match(host, dom_attr) or ("." not in dom_attr and dom_attr != host):
                        continue  # a cookie for another / a parent public-suffix domain: never stored
                    domain, host_only = dom_attr, False
                else:
                    domain, host_only = host, True
                path = morsel["path"] or _default_path(parts.path)
                expires: float | None = None
                if morsel["max-age"]:
                    try:
                        expires = now + int(morsel["max-age"])
                    except ValueError:
                        expires = None
                elif morsel["expires"]:
                    try:
                        from email.utils import parsedate_to_datetime

                        expires = parsedate_to_datetime(morsel["expires"]).timestamp()
                    except (TypeError, ValueError):
                        expires = None
                key = (domain, path, morsel.key)
                if expires is not None and expires <= now:
                    self._cookies.pop(key, None)  # the server cleared it (logout)
                    out.append(morsel.key)
                    continue
                if key not in self._cookies and len(self._cookies) >= MAX_COOKIES_PER_JAR:
                    continue
                self._cookies[key] = _Cookie(morsel.key, morsel.value, domain, host_only, path,
                                             bool(morsel["secure"]), expires)
                out.append(morsel.key)
        return list(dict.fromkeys(out))

    def cookies_for(self, url: str, now: float | None = None) -> list[_Cookie]:
        now = time.time() if now is None else now
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        secure = parts.scheme.lower() == "https"
        out = []
        for key, c in list(self._cookies.items()):
            if c.expires is not None and c.expires <= now:
                self._cookies.pop(key, None)
                continue
            if (host == c.domain if c.host_only else _domain_match(host, c.domain)) and \
                    _path_match(parts.path or "/", c.path) and (secure or not c.secure):
                out.append(c)
        return sorted(out, key=lambda c: -len(c.path))  # longer paths first (RFC 6265 §5.4)

    def header_for(self, url: str, *, existing: str = "") -> str:
        """The Cookie header value for ``url`` (jar cookies not already named in ``existing``)."""
        have = {p.split("=", 1)[0].strip() for p in existing.split(";") if "=" in p}
        pairs = [f"{c.name}={c.value}" for c in self.cookies_for(url) if c.name not in have]
        return "; ".join(p for p in ([existing.strip()] if existing.strip() else []) + pairs if p)


# ---- registry: (owner, jar name) → jar. owner = "s:<session id>" or "p:<pentest id>" (shared jars) ----
_JARS: dict[tuple[str, str], CookieJar] = {}


def valid_name(name: str) -> bool:
    return bool(_NAME_RE.match(name or ""))


def jar_for(name: str, *, session_id: str | None, pentest_id: str | None, shared: bool = False) -> CookieJar | None:
    """The named jar (created on first use), or None for an invalid name / no owner."""
    if not valid_name(name):
        return None
    owner = f"p:{pentest_id}" if shared and pentest_id else (f"s:{session_id}" if session_id else "")
    if not owner:
        return None
    key = (owner, name)
    jar = _JARS.get(key)
    if jar is None:
        if sum(1 for o, _n in _JARS if o == owner) >= MAX_JARS_PER_OWNER:
            return None
        jar = _JARS[key] = CookieJar(name)
    return jar


def existing(name: str, *, session_id: str | None = None, pentest_id: str | None = None) -> CookieJar | None:
    """An EXISTING jar (never created): the session's own when ``session_id`` is given, else the pentest's shared
    jar. Used by operator replay, which opts in to a jar explicitly."""
    owner = f"s:{session_id}" if session_id else (f"p:{pentest_id}" if pentest_id else "")
    return _JARS.get((owner, name)) if owner and valid_name(name) else None


def forget_session(session_id: str) -> None:
    for k in [k for k in _JARS if k[0] == f"s:{session_id}"]:
        _JARS.pop(k, None)


def purge_pentest(pentest_id: str) -> None:
    for k in [k for k in _JARS if k[0] == f"p:{pentest_id}"]:
        _JARS.pop(k, None)
