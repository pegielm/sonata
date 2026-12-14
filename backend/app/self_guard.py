"""Never let an agent reach sonata itself, and be strict about local destinations when scope is unknown.

The backend's own API (and the agent-tool bridge on the same port) is the control plane: an agent that can
talk to it could approve its own permission requests, raise its autonomy or reconfigure the host. The API
token (auth.py) is the real guard; this module is the defence in depth every network-capable tool applies
BEFORE anything is sent:

  * :func:`self_reason` — the destination is this backend (any loopback alias / unspecified address /
    ``host.docker.internal`` / the bind address — and, when the backend listens on a wildcard address, any
    address of this machine, e.g. the docker0 gateway a container sees — on the backend or bridge port).
    Refused regardless of scope:
    an engagement scope that lists ``localhost`` does not make sonata a target.
  * :func:`undefined_scope_reason` — when the engagement scope is NOT defined, loopback and link-local
    (169.254.0.0/16, fe80::/10 — cloud metadata lives there) destinations are refused too: without a scope
    nothing says the operator meant to attack this host.

Pure functions over (host, port); a host NAME is resolved only when the port is a backend port (cheap and
rare), so a name pointing at 127.0.0.1 cannot smuggle a request to the backend.
"""

from __future__ import annotations

import ipaddress
import os
import re
import socket

_LOOPBACK_NAMES = frozenset({"localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback"})
# The Docker host as seen from inside a sandbox container — the backend, when the port matches.
_HOST_ALIASES = frozenset({"host.docker.internal", "gateway.docker.internal"})
_NUMERIC_V4 = re.compile(r"^(?:0x[0-9a-f]+|[0-9]+)(?:\.(?:0x[0-9a-f]+|[0-9]+)){0,3}$", re.I)
_LINK_LOCAL_V4 = ipaddress.ip_network("169.254.0.0/16")
_LINK_LOCAL_V6 = ipaddress.ip_network("fe80::/10")


def backend_ports() -> set[int]:
    """The backend's HTTP port and the agent-tool bridge port (normally the same)."""
    ports: set[int] = set()
    try:
        from . import auth

        p = auth.bound_port()
        if p:
            ports.add(int(p))
    except Exception:  # noqa: BLE001
        pass
    for var in ("PENTEST_BRIDGE_PORT", "SONATA_PORT"):
        v = (os.environ.get(var) or "").strip()
        if v.isdigit():
            ports.add(int(v))
    if not ports:
        ports.add(8000)  # the default port
    return ports


def _clean(host: str | None) -> str:
    return (host or "").strip().strip("[]").rstrip(".").lower().split("%", 1)[0]


def _ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """An IP for `host`, including the legacy IPv4 spellings curl & co. accept (127.1, 0x7f000001,
    2130706433, 017700000001) and IPv4-mapped IPv6."""
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
        if _NUMERIC_V4.match(host):
            try:
                ip = ipaddress.IPv4Address(socket.inet_aton(host))
            except OSError:
                ip = None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip


def is_loopback(host: str | None) -> bool:
    """Loopback or unspecified (0.0.0.0 / :: reach this host too)."""
    h = _clean(host)
    if not h:
        return False
    if h in _LOOPBACK_NAMES or h.endswith(".localhost"):
        return True
    ip = _ip(h)
    return ip is not None and (ip.is_loopback or ip.is_unspecified)


def is_link_local(host: str | None) -> bool:
    ip = _ip(_clean(host))
    if ip is None:
        return False
    return ip in (_LINK_LOCAL_V4 if ip.version == 4 else _LINK_LOCAL_V6)


def _bind_host() -> str:
    try:
        from . import auth

        return _clean(auth._S.host)
    except Exception:  # noqa: BLE001
        return ""


def is_local_address(host: str | None) -> bool:
    """True when `host` is an IP address assigned to THIS machine (it can be bound locally)."""
    ip = _ip(_clean(host))
    if ip is None:
        return False
    if ip.is_loopback or ip.is_unspecified:
        return True
    fam = socket.AF_INET if ip.version == 4 else socket.AF_INET6
    try:
        with socket.socket(fam, socket.SOCK_STREAM) as s:
            s.bind((str(ip), 0))
        return True
    except OSError:
        return False


def _resolves_to_self(host: str, port: int) -> bool:
    try:
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    except (OSError, UnicodeError):
        return False
    bind = _bind_host()
    for info in infos:
        addr = _clean(str(info[4][0]))
        if is_loopback(addr) or (bind and addr == bind):
            return True
        if bind in ("0.0.0.0", "::") and is_local_address(addr):
            return True
    return False


def is_self(host: str | None, port: int | None, *, resolve: bool = True) -> bool:
    """Is (host, port) this sonata backend? Port unknown → False (callers handle port-less cases)."""
    if port is None or port not in backend_ports():
        return False
    h = _clean(host)
    if not h:
        return False
    if is_loopback(h) or h in _HOST_ALIASES:
        return True
    bind = _bind_host()
    if bind and not is_loopback(bind) and bind not in ("0.0.0.0", "::") and h == bind:
        return True
    if bind in ("0.0.0.0", "::") and _ip(h) is not None and is_local_address(h):
        return True  # a wildcard-bound backend answers on every address of this machine
    if resolve and _ip(h) is None:
        return _resolves_to_self(h, port)
    return False


def self_reason(host: str | None, port: int | None, *, resolve: bool = True) -> str | None:
    if is_self(host, port, resolve=resolve):
        return (f"{_clean(host)}:{port} is the sonata backend itself - agents may never call its API "
                "(refused regardless of the engagement scope)")
    return None


def undefined_scope_reason(host: str | None, port: int | None, *, resolve: bool = True) -> str | None:
    """Reason to refuse a destination when the engagement scope is NOT defined (or None)."""
    r = self_reason(host, port, resolve=resolve)
    if r:
        return r
    h = _clean(host)
    if is_loopback(h):
        return (f"{h} is this machine and the engagement scope is not defined - add it to the scope "
                "explicitly to test a local target")
    if is_link_local(h):
        return (f"{h} is a link-local address (cloud metadata lives there) and the engagement scope is not "
                "defined - add it to the scope explicitly")
    return None

