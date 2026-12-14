"""Engagement scope: parse what the operator authorised and check hosts an agent is about to touch.

WHY this exists: agents run real tools with shell access. A prompt that says "stay in scope" is not a
control — a weak model will happily ``nmap`` a CDN or the operator's own LAN. This module turns the
pentest's ``target_address`` + free-text ``scope`` into explicit rules (exact hosts, wildcard subdomains,
IP literals, CIDRs, exclusions — each optionally port-qualified) and checks hosts/endpoints pulled out of
a command or URL against them.

Port rules (shared lab hosts often run several unrelated targets on different ports of one IP):

====================================================  ==========================================
scope entry                                           ports in scope
====================================================  ==========================================
bare host / IP / ``*.wildcard`` / CIDR                all ports (unchanged legacy meaning)
``*.example.com``                                     every subdomain AND the apex ``example.com``
``exclude *.example.com``                             subdomains only (the apex is not excluded)
``host:8002`` / ``1.2.3.4:8002`` / ``[v6]:8002``      8002 only
``host:8000-8010`` / ``host:80,443``                  that range / list only
URL with explicit port ``http://host:8002/``          8002 only
URL without port, web scheme (http/https/ws/wss)      80 and 443 (http<->https redirects stay in)
URL without port, other known scheme (``ftp://h``)    that scheme's default port
URL without port, unknown scheme                      all ports
the same host listed several times                    union of the entries (any bare entry → all)
exclusion with a port (``exclude host:22``)           excludes that port only; exclusions win
====================================================  ==========================================

On the request side a URL without a port means its scheme's single default port (``http://h`` → 80). A
command endpoint whose port cannot be determined is *in* scope only when every port of that host is; against
a port-restricted host it is reported as ``port_unknown`` (callers escalate — never a silent allow).

Pure: no DNS, no network, no global state. Hostnames are never resolved, so an IP that a scoped hostname
happens to resolve to is *out of scope* unless the IP/CIDR is listed too — conservative by design.
"""

from __future__ import annotations

import ipaddress
import re
import shlex
from dataclasses import dataclass, field, replace
from urllib.parse import urlsplit

__all__ = ["Scope", "ScopeVerdict", "Endpoint", "EndpointVerdict", "parse_scope", "extract_hosts",
           "extract_endpoints", "endpoint_from_url", "parse_endpoint", "check", "normalize_host"]


IPNet = ipaddress.IPv4Network | ipaddress.IPv6Network
IPAddr = ipaddress.IPv4Address | ipaddress.IPv6Address
Ports = tuple[tuple[int, int], ...]  # sorted, merged inclusive ranges; () = none / not determinable

ALL_PORTS: Ports = ((0, 65535),)

# TLD-ish suffixes accepted for *free-floating* tokens (host-position args and URLs don't need this).
_KNOWN_TLDS = frozenset("""
com net org edu gov mil int io co ai app dev cloud info biz me tv us uk de fr nl be es it pl ru cn jp kr
in au ca br ch at se no fi dk cz sk hu ro bg gr pt ie il tr ua za mx ar cl nz sg hk tw vn th id my ph eu
xyz online site tech store shop page blog web live news link click top club
test example invalid localhost local internal lan corp home intranet private onion htb thm ctf lab
""".split())
# File extensions that must never be read as a TLD (several are real ccTLDs: .py .sh .md .rs .ps .so).
_FILE_EXTS = frozenset("""
txt log json xml yaml yml toml ini cfg conf csv tsv md rst html htm css js mjs ts tsx jsx py pyc rb pl
pm php sh bash zsh ps1 psm1 bat cmd exe dll so dylib o a c h cc cpp hpp hh cs go rs java class jar war
kt swift m mm r lua sql db sqlite bak old tmp swp gz tgz bz2 xz zip 7z rar tar deb rpm apk msi iso img
bin dat pem crt cer key pub der p12 pfx csr png jpg jpeg gif svg ico bmp webp pdf doc docx xls xlsx ppt
pptx odt mp3 mp4 wav avi mov mkv lock pid sock out err nse rules wordlist lst dic hash pot ipynb env
""".split())
_HOST_FLAGS = frozenset({"-h", "--host", "--hostname", "-u", "--url", "-t", "--target", "-host",
                         "-target", "-url", "--domain", "-d", "-rhost", "--rhost", "-rhosts", "--server"})
# Flags whose value may be a dot-less single label (e.g. `--host dbserver`).
_LABEL_OK_FLAGS = frozenset({"--host", "--hostname", "--target", "-host", "-target", "--server", "-rhost",
                             "--rhost"})
# Flags that look host-ish but carry something else for many tools.
_NETWORK_TOOLS = frozenset({
    "nmap", "masscan", "zmap", "rustscan", "naabu", "ssh", "scp", "sftp", "ping", "ping6", "fping", "nc",
    "ncat", "netcat", "socat", "telnet", "dig", "host", "nslookup", "whois", "traceroute", "tracert",
    "mtr", "curl", "wget", "nikto", "whatweb", "wafw00f", "sslscan", "sslyze", "testssl", "testssl.sh",
    "enum4linux", "smbclient", "rpcclient", "crackmapexec", "nxc", "netexec", "ldapsearch", "snmpwalk",
    "onesixtyone", "mysql", "psql", "redis-cli", "mongo", "mongosh", "ftp", "tftp", "rdesktop",
    "xfreerdp", "evil-winrm", "hydra", "medusa", "ncrack", "httpx", "nuclei", "dnsrecon", "dnsenum",
    "fierce", "amass", "subfinder", "gobuster", "feroxbuster", "dirb", "wpscan", "sqlmap", "ffuf",
})
# Tools whose target port we can read from a flag (case-sensitive: nmap -Pn is not -p, mysql -p is a password).
_PORT_FLAGS: dict[str, frozenset[str]] = {
    "nmap": frozenset({"-p"}),
    "masscan": frozenset({"-p", "--ports", "--port"}),
    "rustscan": frozenset({"-p", "--ports", "-r", "--range"}),
    "naabu": frozenset({"-p", "-port"}),
    "ssh": frozenset({"-p"}),
    "scp": frozenset({"-P"}),
    "sftp": frozenset({"-P"}),
    "redis-cli": frozenset({"-p"}),
    "mysql": frozenset({"-P", "--port"}),
    "psql": frozenset({"-p", "--port"}),
}
# Port a tool connects to when none is given (only for tools whose port flags are parsed above / positional).
_DEFAULT_TOOL_PORTS = {"ssh": 22, "scp": 22, "sftp": 22, "redis-cli": 6379, "mysql": 3306, "psql": 5432,
                       "telnet": 23, "ftp": 21, "curl": 80, "wget": 80}
# `tool host port` positional form (nc's -p is the SOURCE port, so it is deliberately not a port flag).
_POSITIONAL_PORT_TOOLS = frozenset({"nc", "ncat", "netcat", "telnet", "ftp"})
_SCHEME_PORTS = {"http": 80, "https": 443, "ws": 80, "wss": 443, "ftp": 21, "ftps": 990, "ssh": 22,
                 "sftp": 22, "telnet": 23, "smtp": 25, "pop3": 110, "imap": 143, "smb": 445, "ldap": 389,
                 "ldaps": 636, "mssql": 1433, "mysql": 3306, "rdp": 3389, "postgres": 5432,
                 "postgresql": 5432, "vnc": 5900, "redis": 6379, "mongodb": 27017, "rtsp": 554}
_WEB_SCHEMES = frozenset({"http", "https", "ws", "wss"})
_URL_RE = re.compile(r"\b([a-zA-Z][a-zA-Z0-9+.-]{1,15})://[^\s'\"<>`|;]+")
_LABEL_RE = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)$")
_PORT_ITEM = r"\d{1,5}(?:-\d{1,5})?"
# `host:80,443` / `host:80, 8000-8010`: protect the commas of a port list from the token splitter.
_PORTLIST_RE = re.compile(rf":{_PORT_ITEM}(?:,{_PORT_ITEM}(?![\d.:\w-]))+")
_EXCL_RE = re.compile(
    r"\b(out[\s-]*of[\s-]*scope|not\s+in\s+scope|exclud(?:e|es|ed|ing)|except|but\s+not|do\s+not\s+test|"
    r"don'?t\s+test|never\s+test|no\s+testing|off[\s-]*limits|forbidden|prohibited|blacklist(?:ed)?|"
    r"deny|denied)\b",
    re.I,
)
_INCL_HEADER_RE = re.compile(r"^\W*(in[\s-]*scope|targets?|allowed|scope)\W*$", re.I)
_LOOPBACK_NAMES = frozenset({"localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback"})


# --------------------------------------------------------------------------------------------------
# Port sets.
# --------------------------------------------------------------------------------------------------

def _merge(ranges: object) -> Ports:
    rs = sorted((int(a), int(b)) for a, b in ranges)  # type: ignore[attr-defined]
    out: list[list[int]] = []
    for a, b in rs:
        if out and a <= out[-1][1] + 1:
            out[-1][1] = max(out[-1][1], b)
        else:
            out.append([a, b])
    return tuple((a, b) for a, b in out)


def _minus(a: Ports, b: Ports) -> Ports:
    """Ports in ``a`` that are not in ``b``."""
    out: list[tuple[int, int]] = []
    for lo, hi in a:
        cur = lo
        for blo, bhi in b:
            if bhi < cur or blo > hi:
                continue
            if blo > cur:
                out.append((cur, blo - 1))
            cur = max(cur, bhi + 1)
            if cur > hi:
                break
        if cur <= hi:
            out.append((cur, hi))
    return _merge(out)


def _parse_ports(spec: str) -> Ports | None:
    """``8002`` / ``8000-8010`` / ``80,443`` / ``80+443`` / nmap ``-`` ``1-`` ``T:80,U:53`` → ranges; None = invalid."""
    items = [i.strip() for i in re.split(r"[,+]", (spec or "").strip())]
    ranges: list[tuple[int, int]] = []
    for it in items:
        it = re.sub(r"^[TUSP]:", "", it, flags=re.I)
        if not it:
            continue
        m = re.fullmatch(r"(\d{0,5})-(\d{0,5})", it)
        if m:
            lo = int(m.group(1)) if m.group(1) else 1
            hi = int(m.group(2)) if m.group(2) else 65535
        elif re.fullmatch(r"\d{1,5}", it):
            lo = hi = int(it)
        else:
            return None
        if not 0 <= lo <= hi <= 65535:
            return None
        ranges.append((lo, hi))
    return _merge(ranges) if ranges else None


def _fmt_ports(p: Ports, cap: int = 8) -> str:
    parts = [str(a) if a == b else f"{a}-{b}" for a, b in p]
    return ",".join(parts[:cap]) + (",..." if len(parts) > cap else "")


# --------------------------------------------------------------------------------------------------
# Hosts and endpoints.
# --------------------------------------------------------------------------------------------------

def normalize_host(raw: str) -> str | None:
    """Canonical form used for matching: lowercase, no port/brackets/trailing dot, IDN→punycode,
    compressed IPv6. Returns None for something that is not a plausible host."""
    h = (raw or "").strip().strip("'\"<>()[]{},;").strip()
    if not h:
        return None
    if "://" in h:
        try:
            h = urlsplit(h).hostname or ""
        except ValueError:
            return None
    else:
        if "@" in h:
            h = h.rsplit("@", 1)[1]
        m = re.match(r"^\[([0-9a-fA-F:.%]+)\](?::\d+)?$", raw.strip().strip("'\"<>(){},;"))
        if m:
            h = m.group(1)
        elif h.count(":") == 1:
            host, _, port = h.partition(":")
            if port and not port.isdigit():
                port = port.split("/", 1)[0]
                if not port.isdigit():
                    return None
            h = host
        if "/" in h and h.count(":") < 2:
            h = h.split("/", 1)[0]
    h = h.strip().rstrip(".").lower()
    if not h:
        return None
    try:
        ip = ipaddress.ip_address(h.split("%", 1)[0])
        return ip.compressed
    except ValueError:
        pass
    if h.startswith("*."):
        rest = normalize_host(h[2:])
        return f"*.{rest}" if rest else None
    try:
        h = h.encode("idna").decode("ascii")
    except UnicodeError:
        return None
    labels = h.split(".")
    if not all(_LABEL_RE.match(lbl) for lbl in labels):
        return None
    return h


def _is_loopback(host: str) -> bool:
    if host in _LOOPBACK_NAMES or host.endswith(".localhost"):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_loopback or ip.is_unspecified


@dataclass(frozen=True)
class Endpoint:
    """A host (normalised host, IP or CIDR) plus the port(s) it would be contacted on.

    ``ports == ()`` means the port could not be determined (e.g. ``nmap host`` without ``-p``)."""

    host: str
    ports: Ports = ()
    scheme: str | None = None

    @property
    def port(self) -> int | None:
        if len(self.ports) == 1 and self.ports[0][0] == self.ports[0][1]:
            return self.ports[0][0]
        return None

    def __str__(self) -> str:
        return _label(self.host, self.ports)


def _label(host: str, ports: Ports) -> str:
    if not ports:
        return host
    h = f"[{host}]" if ":" in host and "/" not in host else host
    return f"{h}:{_fmt_ports(ports)}"


def _split_netloc(netloc: str) -> tuple[str, str | None]:
    """'user@host:port' / '[v6]:port' → (host, port text or None)."""
    hi = netloc.rpartition("@")[2]
    if hi.startswith("["):
        end = hi.find("]")
        if end < 0:
            return hi, None
        rest = hi[end + 1:]
        return hi[1:end], (rest[1:] if rest.startswith(":") and rest[1:] else None)
    if hi.count(":") == 1:
        h, _, p = hi.partition(":")
        return h, (p or None)
    return hi, None


def endpoint_from_url(url: str, *, scope_side: bool = False) -> Endpoint | None:
    """Endpoint of a URL. A missing port means the scheme's default (request side: that one port; scope
    side: 80+443 for web schemes, the scheme default otherwise, all ports for an unknown scheme)."""
    try:
        parts = urlsplit(url.strip())
        _ = parts.hostname  # raises ValueError on a malformed IPv6 netloc
    except ValueError:
        return None
    scheme = (parts.scheme or "").lower() or None
    raw_host, port_txt = _split_netloc(parts.netloc)
    h = normalize_host(raw_host)
    if not h:
        return None
    if port_txt is not None:
        ports = _parse_ports(port_txt)
        if ports is None:
            return None if scope_side else Endpoint(h, (), scheme)
        return Endpoint(h, ports, scheme)
    if scope_side:
        if scheme in _WEB_SCHEMES:
            return Endpoint(h, ((80, 80), (443, 443)), scheme)
        if scheme in _SCHEME_PORTS:
            return Endpoint(h, ((_SCHEME_PORTS[scheme],) * 2,), scheme)
        return Endpoint(h, ALL_PORTS, scheme)
    if scheme in _SCHEME_PORTS:
        return Endpoint(h, ((_SCHEME_PORTS[scheme],) * 2,), scheme)
    return Endpoint(h, (), scheme)


def parse_endpoint(raw: str) -> Endpoint | None:
    """``host``, ``host:port[-range|,list]``, ``[v6]:port``, ``ip``, ``CIDR`` or a URL → Endpoint (None = junk).
    A bare host has ``ports == ()``."""
    s = (raw or "").strip().strip("'\"<>(){},;").strip()
    if not s:
        return None
    if "://" in s:
        return endpoint_from_url(s)
    if "/" in s and s.count(":") != 1:
        try:
            net = ipaddress.ip_network(s, strict=False)
        except ValueError:
            net = None
        if net is not None:
            return Endpoint(str(net.network_address) if net.num_addresses == 1 else str(net))
    host, port_txt = _split_netloc(s)
    if port_txt is not None:
        port_txt = port_txt.split("/", 1)[0]
    if not s.startswith("[") and s.count(":") >= 2:
        host, port_txt = s, None  # bare IPv6
    if "/" in host and host.count(":") < 2:
        host = host.split("/", 1)[0]
    h = normalize_host(host)
    if not h:
        return None
    if port_txt:
        ports = _parse_ports(port_txt)
        if ports is None:
            return None
        return Endpoint(h, ports)
    return Endpoint(h)


@dataclass(frozen=True)
class EndpointVerdict:
    status: str  # "in" | "out" | "port_unknown"
    label: str  # host[:ports] to show the operator (the offending ports when only some are out)
    allowed: Ports | None = None  # in-scope ports for this host; None = all ports; () = host not in scope
    note: str = ""  # why (which ports are in scope), for operator-facing reasons

    @property
    def ok(self) -> bool:
        return self.status == "in"


def _union(specs: list[Ports | None]) -> Ports | None:
    if any(s is None for s in specs):
        return None
    return _merge(r for s in specs for r in s)  # type: ignore[union-attr]


@dataclass(frozen=True)
class Scope:
    """Authorised targets. Exclusions always win over inclusions.

    ``*_ports`` maps a rule key (host, wildcard base or network) to the ports it covers; a key that is
    absent covers ALL ports, so a Scope built without the maps behaves exactly as the host-only original."""

    hosts: frozenset[str] = frozenset()
    wildcards: frozenset[str] = frozenset()  # base domains: "*.acme.test" stored as "acme.test"
    networks: tuple[IPNet, ...] = ()
    excluded_hosts: frozenset[str] = frozenset()
    excluded_wildcards: frozenset[str] = frozenset()
    excluded_networks: tuple[IPNet, ...] = ()
    host_ports: dict = field(default_factory=dict, hash=False)
    wildcard_ports: dict = field(default_factory=dict, hash=False)
    network_ports: dict = field(default_factory=dict, hash=False)
    excluded_host_ports: dict = field(default_factory=dict, hash=False)
    excluded_wildcard_ports: dict = field(default_factory=dict, hash=False)
    excluded_network_ports: dict = field(default_factory=dict, hash=False)

    @property
    def is_defined(self) -> bool:
        """False when nothing in-scope was parseable — scope is *unknown*, not *empty-allow*."""
        return bool(self.hosts or self.wildcards or self.networks)

    @property
    def allows_loopback(self) -> bool:
        if any(_is_loopback(h) for h in self.hosts) or "localhost" in self.wildcards:
            return True
        return any(self._net_is_loopback(n) for n in self.networks)

    @staticmethod
    def _net_is_loopback(n: IPNet) -> bool:
        return (n.overlaps(ipaddress.ip_network("127.0.0.0/8")) if n.version == 4
                else n.overlaps(ipaddress.ip_network("::1/128")))

    # -- rule lookups: (hit, ports) where ports None = all ports ---------------------------------------

    def _included(self, h: str, ip: IPAddr | None) -> tuple[bool, Ports | None]:
        specs: list[Ports | None] = []
        if _is_loopback(h):
            if not self.allows_loopback:
                return False, ()
            if h in _LOOPBACK_NAMES or h.endswith(".localhost") or (ip is not None and ip.is_loopback):
                specs += [self.host_ports.get(x) for x in self.hosts if _is_loopback(x)]
                if "localhost" in self.wildcards:
                    specs.append(self.wildcard_ports.get("localhost"))
                specs += [self.network_ports.get(n) for n in self.networks if self._net_is_loopback(n)]
                return True, _union(specs)
        if h in self.hosts:
            specs.append(self.host_ports.get(h))
        specs += [self.wildcard_ports.get(w) for w in self.wildcards if h.endswith("." + w)]
        if ip is not None:
            specs += [self.network_ports.get(n) for n in self.networks if ip.version == n.version and ip in n]
        return (True, _union(specs)) if specs else (False, ())

    def _excluded_ports(self, h: str, ip: IPAddr | None) -> tuple[bool, Ports | None]:
        specs: list[Ports | None] = []
        if h in self.excluded_hosts:
            specs.append(self.excluded_host_ports.get(h))
        specs += [self.excluded_wildcard_ports.get(w) for w in self.excluded_wildcards if h.endswith("." + w)]
        if ip is not None:
            specs += [self.excluded_network_ports.get(n) for n in self.excluded_networks
                      if ip.version == n.version and ip in n]
        return (True, _union(specs)) if specs else (False, ())

    def _net_rules(self, net: IPNet) -> tuple[tuple[bool, Ports | None], tuple[bool, Ports | None]]:
        inc = [self.network_ports.get(n) for n in self.networks if net.version == n.version
               and net.subnet_of(n)]  # type: ignore[arg-type]
        exc = [self.excluded_network_ports.get(n) for n in self.excluded_networks
               if net.version == n.version and net.overlaps(n)]
        for eh in self.excluded_hosts:  # an excluded single IP inside the requested range
            try:
                eip = ipaddress.ip_address(eh)
            except ValueError:
                continue
            if eip.version == net.version and eip in net:
                exc.append(self.excluded_host_ports.get(eh))
        return ((True, _union(inc)) if inc else (False, ())), ((True, _union(exc)) if exc else (False, ()))

    # -- public checks ---------------------------------------------------------------------------------

    def evaluate(self, target: Endpoint | str, *, host_level: bool = False) -> EndpointVerdict:
        """Judge one endpoint. ``host_level`` (only used when the endpoint has no port): answer "is SOME port
        of this host in scope" instead of reporting ``port_unknown`` against a port-restricted host."""
        ep = target if isinstance(target, Endpoint) else parse_endpoint(target)
        if ep is None:
            return EndpointVerdict("out", str(target), ())
        h = ep.host
        net = None
        if "/" in h:
            try:
                net = ipaddress.ip_network(h, strict=False)
            except ValueError:
                return EndpointVerdict("out", str(ep), ())
        if net is not None and net.num_addresses > 1:
            (inc_hit, allowed), (exc_hit, excl) = self._net_rules(net)
        else:
            if net is not None:
                h = str(net.network_address)
            try:
                ip: IPAddr | None = ipaddress.ip_address(h)
            except ValueError:
                ip = None
            inc_hit, allowed = self._included(h, ip)
            exc_hit, excl = self._excluded_ports(h, ip)
        label_host = h
        if not inc_hit or (exc_hit and excl is None):
            return EndpointVerdict("out", _label(label_host, ep.ports), ())
        excl = excl if exc_hit else ()
        effective: Ports | None = allowed if not excl else _minus(allowed if allowed is not None else ALL_PORTS,
                                                                  excl)  # type: ignore[arg-type]
        note = "" if effective is None else (
            f"{label_host} is in scope only on port(s) {_fmt_ports(effective)}" if effective
            else f"no port of {label_host} is in scope")
        if not ep.ports:
            if effective is None or (host_level and effective):
                return EndpointVerdict("in", label_host, effective)
            return EndpointVerdict("port_unknown", label_host, effective, note)
        if effective is None:
            return EndpointVerdict("in", _label(label_host, ep.ports), None)
        bad = _minus(ep.ports, effective)
        if not bad:
            return EndpointVerdict("in", _label(label_host, ep.ports), effective)
        if len(ep.ports) > 1 or ep.ports[0][0] != ep.ports[0][1]:
            note = (f"the requested port range {_fmt_ports(ep.ports)} includes ports outside the in-scope set "
                    f"({_fmt_ports(effective) if effective else 'none'}) for {label_host}")
        return EndpointVerdict("out", _label(label_host, bad), effective, note)

    def allows(self, host: str, port: int | None) -> bool:
        """Is ``host`` on ``port`` in scope? ``port=None`` (unknown) is in scope only when all ports are."""
        h = normalize_host(host) if "/" not in host else host
        if not h:
            return False
        return self.evaluate(Endpoint(h, ((port, port),) if port is not None else ())).ok

    def matches(self, host: str) -> bool:
        """True when ``host`` (host, IP, URL, host:port or CIDR) is in scope.

        Port-aware when the input names a port (``host:8001``, or a URL — whose missing port is the scheme
        default); a bare host/IP/CIDR is a HOST-level question ("is some port of it in scope")."""
        ep = parse_endpoint(host)
        if ep is None:
            return False
        return self.evaluate(ep, host_level=True).ok

    def widen(self, host: str, port: int | None) -> Scope:
        """A copy that also allows ``host`` on ``port`` (``None`` = all ports). Exclusions still win."""
        h = normalize_host(host)
        if not h:
            return self
        hp = dict(self.host_ports)
        if port is None:
            hp.pop(h, None)
        elif h in self.hosts and h not in hp:
            return self  # already all ports
        else:
            hp[h] = _merge(list(hp.get(h, ())) + [(port, port)])
        return replace(self, hosts=self.hosts | {h}, host_ports=hp)


@dataclass
class ScopeVerdict:
    in_scope: list[str] = field(default_factory=list)
    out_of_scope: list[str] = field(default_factory=list)
    unknown: bool = False  # scope not defined — caller decides (typically: escalate to the operator)
    unchecked: list[str] = field(default_factory=list)  # hosts not judged because scope is unknown
    allowed_noise: list[str] = field(default_factory=list)  # matched the explicit tooling allowlist
    port_unknown: list[str] = field(default_factory=list)  # port-restricted host, port not determinable
    notes: dict[str, str] = field(default_factory=dict)  # label → which ports are in scope / why it is out

    @property
    def ok(self) -> bool:
        return not self.unknown and not self.out_of_scope and not self.port_unknown

    @property
    def rule_ids(self) -> list[str]:
        """Stable ids of why this verdict is not ok (same namespace as command_policy rule ids; the gate's
        scope clause string maps back to them via ``command_policy.rule_id_of``)."""
        out = []
        if self.out_of_scope:
            out.append("scope-out-of-scope")
        if self.port_unknown:
            out.append("scope-port-unknown")
        if self.unknown and self.unchecked:
            out.append("scope-undefined")
        return out

    @property
    def rule_id(self) -> str | None:
        ids = self.rule_ids
        return ids[0] if ids else None


# --------------------------------------------------------------------------------------------------
# Parsing scope text.
# --------------------------------------------------------------------------------------------------

class _Builder:
    def __init__(self) -> None:
        self.inc_h: set[str] = set()
        self.inc_w: set[str] = set()
        self.inc_n: list[IPNet] = []
        self.exc_h: set[str] = set()
        self.exc_w: set[str] = set()
        self.exc_n: list[IPNet] = []
        # rule key → set of ranges, or None for all ports (absent from the final maps)
        self.ports: dict[tuple[str, bool, object], set[tuple[int, int]] | None] = {}

    def _note(self, kind: str, exclude: bool, key: object, ports: Ports | None) -> None:
        k = (kind, exclude, key)
        if ports is None or (k in self.ports and self.ports[k] is None):
            self.ports[k] = None
        else:
            self.ports.setdefault(k, set()).update(ports)  # type: ignore[union-attr]

    def add(self, token: str, exclude: bool, subdomains: bool = False) -> bool:
        t = token.strip().strip("'\"<>(),;").rstrip(".:")
        if not t:
            return False
        if "/" in t and "://" not in t:
            try:
                net = ipaddress.ip_network(t, strict=False)
            except ValueError:
                net = None
            if net is not None:
                (self.exc_n if exclude else self.inc_n).append(net)
                self._note("n", exclude, net, None)
                return True
        ports: Ports | None
        if "://" in t:
            ep = endpoint_from_url(t, scope_side=True)
            if ep is None:
                return False
            h, ports = ep.host, (None if ep.ports == ALL_PORTS else ep.ports)
        else:
            ep = parse_endpoint(t)
            if ep is None:
                return False
            h, ports = ep.host, (ep.ports or None)
        if "/" in h:  # CIDR with a port (rare): parse_endpoint keeps it as a host string
            try:
                net = ipaddress.ip_network(h, strict=False)
            except ValueError:
                return False
            (self.exc_n if exclude else self.inc_n).append(net)
            self._note("n", exclude, net, ports)
            return True
        if h.startswith("*."):
            (self.exc_w if exclude else self.inc_w).add(h[2:])
            self._note("w", exclude, h[2:], ports)
            if not exclude:  # `*.example.com` in scope also covers the apex `example.com` (the usual
                self.inc_h.add(h[2:])  # operator intent); an EXCLUDED wildcard stays subdomains-only
                self._note("h", False, h[2:], ports)
            return True
        (self.exc_h if exclude else self.inc_h).add(h)
        self._note("h", exclude, h, ports)
        if subdomains:
            (self.exc_w if exclude else self.inc_w).add(h)
            self._note("w", exclude, h, ports)
        return True

    def _map(self, kind: str, exclude: bool) -> dict:
        return {k[2]: _merge(v) for k, v in self.ports.items() if k[0] == kind and k[1] == exclude
                and v is not None}

    def build(self) -> Scope:
        nets = tuple(dict.fromkeys(self.inc_n))
        exc_nets = tuple(dict.fromkeys(self.exc_n))
        return Scope(frozenset(self.inc_h), frozenset(self.inc_w), nets,
                     frozenset(self.exc_h), frozenset(self.exc_w), exc_nets,
                     host_ports=self._map("h", False), wildcard_ports=self._map("w", False),
                     network_ports=self._map("n", False), excluded_host_ports=self._map("h", True),
                     excluded_wildcard_ports=self._map("w", True), excluded_network_ports=self._map("n", True))


def _protect_port_lists(text: str) -> str:
    return _PORTLIST_RE.sub(lambda m: m.group(0).replace(",", "+"), text)


def _text_candidates(text: str) -> list[str]:
    """Host-like tokens in prose: URLs, wildcards, CIDRs, IPs, hostnames with a TLD-ish suffix."""
    out: list[str] = []
    for m in _URL_RE.finditer(text):
        out.append(m.group(0))
    text = _protect_port_lists(_URL_RE.sub(" ", text))
    for raw in re.split(r"[\s,;]+", text):
        tok = raw.strip("'\"<>(){}").rstrip(".:!?")
        if not tok:
            continue
        if tok.startswith("[") and "]" in tok:
            out.append(tok)
            continue
        tok = tok.strip("[]")
        if "/" in tok:
            try:
                ipaddress.ip_network(tok, strict=False)
                out.append(tok)
            except ValueError:
                pass
            continue
        if _looks_like_ip(tok) or (tok.startswith("*.") and _plausible_name(tok[2:], need_tld=False)):
            out.append(tok)
            continue
        base = tok.split(":", 1)[0] if tok.count(":") == 1 else tok
        if _plausible_name(base, need_tld=True) or base.lower() in _LOOPBACK_NAMES:
            out.append(tok)
    return out


# A sentence about the residual set ("every other / any other / all other …", "everything else", "not listed").
_RESIDUAL_RE = re.compile(r"\b(other|else|not\s+listed)\b", re.I)


def _sentences(text: str | None) -> list[str]:
    """Non-empty stripped sentences, line by line: a line splits at '. ' / '! ' / '? ' before a capital letter
    (so 'In scope: http://h:1 only. Everything else is out of scope.' is two sentences; dotted IPs and host
    names never split — no whitespace follows their dots)."""
    out: list[str] = []
    for line in (text or "").splitlines():
        for part in re.split(r"(?<=[.!?])\s+(?=[A-Z])", line.strip()):
            if part.strip():
                out.append(part.strip())
    return out


def parse_scope(target_address: str | None, scope_text: str | None) -> Scope:
    """Build a Scope from the pentest's ``target_address`` and free-text ``scope``/rules of engagement.

    Line semantics: a header line like ``Out of scope:`` switches subsequent lines to exclusions until an
    ``In scope:`` header. Within a line, hosts after an exclusion phrase (``except``, ``out of scope:``,
    ``exclude``) are excluded; if the phrase has no hosts after it (``admin.acme.test is out of scope``),
    the hosts before it are excluded. ``… and all subdomains`` adds a wildcard. Ports: see the module doc.
    """
    b = _Builder()
    for tok in re.split(r"[\s,;]+", _protect_port_lists(target_address or "")):
        if tok:
            b.add(tok, exclude=False)
    mode_exclude = False
    for s in _sentences(scope_text):
        if _RESIDUAL_RE.search(s) and _EXCL_RE.search(s) and not s.rstrip().endswith(":"):
            # "Every other host … is out of scope" / "anything else is out of scope" / "hosts not listed are
            # excluded" describe the COMPLEMENT of what is in scope — the hosts they name are not exclusions
            # (and the sentence is no "Out of scope:" header either). Only explicit exclusions exclude.
            continue
        cands_all = _text_candidates(s)
        m = _EXCL_RE.search(s)
        if not cands_all:
            if m and s.rstrip().endswith(":") or (m and len(s) < 40):
                mode_exclude = True
            elif _INCL_HEADER_RE.match(s):
                mode_exclude = False
            continue
        subdomains = bool(re.search(r"\bsub-?domains?\b", s, re.I))
        if m:
            before, after = _text_candidates(s[: m.start()]), _text_candidates(s[m.end():])
            if after:
                for t in before:
                    b.add(t, exclude=mode_exclude, subdomains=subdomains)
                for t in after:
                    b.add(t, exclude=True)
            else:
                for t in before:
                    b.add(t, exclude=True)
            continue
        for t in cands_all:
            b.add(t, exclude=mode_exclude, subdomains=subdomains)
    return b.build()


# --------------------------------------------------------------------------------------------------
# Extracting hosts / endpoints from commands.
# --------------------------------------------------------------------------------------------------

def _looks_like_ip(tok: str) -> bool:
    t = tok.strip("[]")
    if t.count(":") == 1 and "." in t:  # 1.2.3.4:80
        t = t.split(":", 1)[0]
    try:
        ipaddress.ip_address(t.split("%", 1)[0])
        return True
    except ValueError:
        return False


def _plausible_name(name: str, *, need_tld: bool) -> bool:
    n = name.strip().rstrip(".").lower()
    if not n or "." not in n or n.startswith((".", "-")):
        return False
    labels = n.split(".")
    try:
        labels = n.encode("idna").decode("ascii").split(".")
    except UnicodeError:
        return False
    if not all(_LABEL_RE.match(lbl) for lbl in labels):
        return False
    tld = labels[-1]
    if tld.isdigit() or tld in _FILE_EXTS:
        return False
    if need_tld:
        return tld in _KNOWN_TLDS or tld.startswith("xn--") or (len(tld) == 2 and tld.isalpha())
    return any(c.isalpha() for c in tld)


def _nmap_range(tok: str) -> list[str] | None:
    m = re.fullmatch(r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.)(\d{1,3})-(\d{1,3})", tok)
    if not m:
        return None
    return [m.group(1) + m.group(2), m.group(1) + m.group(3)]


def _digits(p: str | None) -> str | None:
    return p if p and re.fullmatch(r"\d{1,5}", p) else None


# Programs whose `user@host` argument IS the destination (ssh-style logins, VCS remotes, mail senders whose
# recipient domain is where the mail goes). Anywhere else a `user@domain` token is an e-mail address — a form
# value, a grep pattern, a JSON field, a username — not a host the command contacts.
_AT_DEST_TOOLS = frozenset({
    "ssh", "scp", "sftp", "rsync", "sshpass", "autossh", "mosh", "ssh-copy-id", "sshfs", "git", "svn", "hg",
    "swaks", "sendmail", "mail", "mailx", "mutt", "msmtp", "ssmtp", "exim", "exim4", "postfix", "sendemail",
})
# impacket's `[domain/]user[:password]@target` positional form (psexec.py, secretsdump.py, impacket-wmiexec …)
_IMPACKET_TOOLS = frozenset({
    "psexec", "smbexec", "wmiexec", "atexec", "dcomexec", "secretsdump", "getuserspns", "getnpusers", "gettgt",
    "getst", "lookupsid", "mssqlclient", "smbclient", "reg", "services", "rpcdump", "samrdump", "ticketer",
    "addcomputer", "rbcd", "dacledit", "owneredit", "findelegation", "getadusers", "ntlmrelayx", "wmiquery",
})
_IMPACKET_USER = re.compile(r"^[\w.\- ]+/[\w.$\- ]+(?::.*)?$")


def _at_is_destination(tool: str, user: str, domain: str) -> bool:
    """Is ``user@domain`` (outside a URL) a destination for ``tool``? Yes for ssh/scp/git/mail tools, an
    impacket-style ``dom/user[:pw]@target``, a ``mailto:`` value, or an IP-literal domain (``admin@10.0.0.5``);
    otherwise it is an e-mail address / username used as data."""
    t = (tool or "").lower()
    t = t[:-3] if t.endswith(".py") else t
    if t in _AT_DEST_TOOLS or t.startswith("impacket-") or t in _IMPACKET_TOOLS:
        return True
    if user.lower().startswith("mailto:") or _IMPACKET_USER.match(user):
        return True
    return _looks_like_ip(domain.split(":", 1)[0].strip("[]"))


def _host_from_token(tok: str, *, host_position: bool, label_ok: bool,
                     tool: str | None = None) -> list[tuple[str, str | None]]:
    """Interpret one argv token → [(host, explicit port text or None)]. ``host_position`` relaxes the TLD
    requirement. ``tool``: the program the token is an argument of — a ``user@domain`` token is only a
    destination for ssh/scp/git/mail-style tools (see `_at_is_destination`); None = legacy (always a host)."""
    t = tok.strip().strip("'\"()<>{},;")
    if not t or t.startswith("-") and not host_position:
        return []
    if "=" in t and not t.startswith(("http", "[")) and "://" not in t:
        t = t.split("=", 1)[1]
        if not t:
            return []
    if t.startswith(("\\\\", "//")) and "://" not in t:  # UNC \\host\share
        h = re.split(r"[\\/]", t.lstrip("\\/"), maxsplit=1)[0]
        return [(h, None)] if _looks_like_ip(h) or _plausible_name(h, need_tld=False) else []
    if t.startswith(("/", "./", "../", "~", "$")) or re.match(r"^[a-zA-Z]:[\\/]", t):
        return []
    if "$" in t:  # `host:10000$suffix` → the literal host:port before the shell variable
        t = t.split("$", 1)[0]
        if not t or t.endswith(":"):
            return []
    rng = _nmap_range(t)
    if rng:
        return [(r, None) for r in rng]
    if "/" in t:
        try:
            net = ipaddress.ip_network(t, strict=False)
            return [(str(net) if net.num_addresses > 1 else str(net.network_address), None)]
        except ValueError:
            pass
    at_port: str | None = None
    if "@" in t:
        user, _, rest = t.rpartition("@")
        if not user:  # `dig @10.0.0.53` is a server; `curl -d @body.json` is a file
            return [(rest, None)] if _looks_like_ip(rest) or _plausible_name(rest, need_tld=True) else []
        if tool is not None and not _at_is_destination(tool, user, rest):
            return []  # an e-mail address / username (form value, grep pattern, JSON field) — data, not a host
        if not rest.startswith("["):
            t, _, p = rest.partition(":")
            at_port = _digits(p)
        else:
            t = rest
    if t.startswith("[") and "]" in t:
        inner = t[1:t.index("]")]
        after = t[t.index("]") + 1:]
        port = _digits(after[1:].split("/", 1)[0]) if after.startswith(":") else None
        return [(inner, port or at_port)] if _looks_like_ip(inner) else []
    if t.count(":") >= 2:
        return [(t, None)] if _looks_like_ip(t) else []
    base = t.split("/", 1)[0]
    if ":" in base:
        base, _, port = base.partition(":")
        if not port.split("/")[0].isdigit():
            return []
        if base and _looks_like_ip(base) or _plausible_name(base, need_tld=False):
            return [(base, _digits(port.split("/")[0]))]
        return []
    if _looks_like_ip(base):
        return [(base, at_port)]
    if base.lower() in _LOOPBACK_NAMES:
        return [(base, at_port)]
    if host_position:
        if _plausible_name(base, need_tld=False):
            return [(base, at_port)]
        if label_ok and _LABEL_RE.match(base.lower()) and not base.isdigit():
            return [(base, at_port)]
        return []
    return [(base, at_port)] if _plausible_name(base, need_tld=True) else []


class _Segment:
    """One simple command (between `|`, `;`, `&&` …): its tool, hosts and port hints."""

    def __init__(self) -> None:
        self.tool = ""
        self.hosts: list[list] = []  # [raw host, explicit Ports | None]
        self.flag_ports: Ports | None = None
        self.flag_bad = False
        self.positional: Ports | None = None

    def set_flag_ports(self, spec: str) -> None:
        p = _parse_ports(spec)
        if p is None:
            self.flag_bad = True
        else:
            self.flag_ports = _merge(list(self.flag_ports or ()) + list(p))

    def finish(self, out: list[tuple[str, Ports]]) -> None:
        for raw, explicit in self.hosts:
            if explicit is not None:
                ports: Ports = explicit
            elif self.tool in _PORT_FLAGS and (self.flag_ports is not None or self.flag_bad):
                ports = () if self.flag_bad else self.flag_ports  # type: ignore[assignment]
            elif self.tool in _POSITIONAL_PORT_TOOLS and self.positional is not None:
                ports = self.positional
            elif self.tool in _DEFAULT_TOOL_PORTS:
                d = _DEFAULT_TOOL_PORTS[self.tool]
                ports = ((d, d),)
            else:
                ports = ()
            out.append((raw, ports))


def _walk(command: str) -> list[tuple[str, Ports, str | None]]:
    """Raw (host, ports, scheme) triples in command order; ports ``()`` = not determinable."""
    found: list[tuple[str, Ports, str | None]] = []
    text = command or ""
    for m in _URL_RE.finditer(text):
        if m.group(1).lower() == "file":
            continue
        # `"http://host:10000$endpoint"` / `${BASE}`: a shell variable ends the literal part of the URL
        url = m.group(0).split("$", 1)[0]
        try:
            h = urlsplit(url).hostname
        except ValueError:
            h = None
        if h:
            ep = endpoint_from_url(url)
            found.append((h, ep.ports if ep else (), m.group(1).lower()))
    stripped = _URL_RE.sub(" ", text)
    try:
        argv = shlex.split(stripped, posix=True)
    except ValueError:
        argv = stripped.split()
    seg = _Segment()
    seg_out: list[tuple[str, Ports]] = []
    prev = ""
    for raw in argv:
        if raw in ("|", "||", "&&", ";", "&") or raw.endswith((";", "|")):
            seg.finish(seg_out)
            seg, prev = _Segment(), ""
            continue
        for piece in re.split(r"\s+", raw):
            if not piece:
                continue
            tool = seg.tool
            if not tool and not re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", piece) and piece not in ("sudo", "doas",
                                                                                              "proxychains",
                                                                                              "proxychains4"):
                seg.tool = re.split(r"[\\/]", piece)[-1].lower()
                prev = piece
                continue
            flag = prev.split("=", 1)[0] if prev.startswith("-") else ""
            pflags = _PORT_FLAGS.get(tool, frozenset())
            # -- port hints ---------------------------------------------------------------------------
            if pflags and not piece.startswith("-") and flag in pflags and "=" not in prev:
                seg.set_flag_ports(piece)
                prev = piece
                continue
            if pflags and piece.startswith("-"):
                f, eq, val = piece.partition("=")
                if eq and f in pflags:
                    seg.set_flag_ports(val)
                    prev = piece
                    continue
                short = next((pf for pf in pflags if len(pf) == 2 and piece.startswith(pf)
                              and len(piece) > 2), None)
                if short and not eq:
                    seg.set_flag_ports(piece[2:])
                    prev = piece
                    continue
            if tool in ("ssh", "scp", "sftp"):
                opt = piece[2:] if piece.startswith("-o") and len(piece) > 2 else (piece if prev == "-o" else "")
                if opt.lower().startswith("port="):
                    seg.set_flag_ports(opt.split("=", 1)[1])
                    prev = piece
                    continue
            if (tool in _POSITIONAL_PORT_TOOLS and seg.hosts and not prev.startswith("-")
                    and re.fullmatch(_PORT_ITEM, piece)):
                p = _parse_ports(piece)
                if p:
                    seg.positional = _merge(list(seg.positional or ()) + list(p))
                prev = piece
                continue
            # -- hosts --------------------------------------------------------------------------------
            in_host_pos = flag in _HOST_FLAGS or (tool in _NETWORK_TOOLS and not prev.startswith("-")
                                                  and not piece.startswith("-"))
            if piece.startswith("-") and "=" in piece:
                f, _, val = piece.partition("=")
                hits = _host_from_token(val, host_position=f in _HOST_FLAGS, label_ok=f in _LABEL_OK_FLAGS,
                                        tool=tool)
            elif flag in _HOST_FLAGS:
                hits = _host_from_token(piece, host_position=True, label_ok=flag in _LABEL_OK_FLAGS, tool=tool)
            else:
                hits = _host_from_token(piece, host_position=in_host_pos and "." in piece, label_ok=False,
                                        tool=tool)
            for h, port in hits:
                seg.hosts.append([h, ((int(port), int(port)),) if port else None])
            prev = piece
    seg.finish(seg_out)
    found.extend((h, p, None) for h, p in seg_out)
    return found


def _norm_found(h: str) -> str:
    return h if "/" in h else (normalize_host(h) or "")


def extract_hosts(command: str) -> list[str]:
    """Hosts / IPs / CIDRs a shell command (or URL list) would contact, normalised and de-duplicated.

    Heuristic and conservative toward *not* inventing hosts from file names or version numbers: a
    free-floating token needs a TLD-ish suffix, an IP literal, a ``:port``, or a URL scheme; host-position
    arguments (``-u``/``--host``/…, positional args of network tools) are trusted more.
    """
    out: list[str] = []
    for h, _p, _s in _walk(command):
        n = _norm_found(h)
        if n and n not in out:
            out.append(n)
    return out


def extract_endpoints(command: str) -> list[Endpoint]:
    """Like :func:`extract_hosts` but keeps the port(s) when they can be determined: URL ports (or the
    scheme default), ``host:port``, nmap/masscan/rustscan/naabu ``-p`` lists and ranges, ``ssh -p`` /
    ``scp -P`` / ``-o Port=``, ``nc host port``, and the default port of single-service clients (curl/wget
    bare host → 80, ssh → 22, …). Anything else has ``ports == ()`` (undeterminable)."""
    out: list[Endpoint] = []
    for h, p, s in _walk(command):
        n = _norm_found(h)
        if not n:
            continue
        ep = Endpoint(n, p, s)
        if ep not in out:
            out.append(ep)
    return out


def check(scope: Scope, hosts: list, *, allow: tuple[str, ...] | frozenset[str] = ()) -> ScopeVerdict:
    """Partition ``hosts`` (strings or :class:`Endpoint`) into in/out of scope.

    A string is judged like :meth:`Scope.matches` (port-aware only if it names a port). An Endpoint is
    judged on its ports; one with no determinable port against a port-restricted host lands in
    ``port_unknown`` (callers escalate). Out-of-scope entries are reported as ``host:port`` labels.

    ``allow`` is an explicit allowlist (exact hosts or ``*.domain``) for tooling noise that never reaches
    the target (e.g. a local package mirror). Empty by default: public resolvers/CDNs/package hosts are
    NOT auto-allowed. When the scope is undefined the verdict is ``unknown`` and hosts are ``unchecked``.
    """
    v = ScopeVerdict()
    allow_b = _Builder()
    for a in allow:
        allow_b.add(a, exclude=False)
    allow_scope = allow_b.build()
    if not scope.is_defined:
        v.unknown = True
    for item in hosts:
        if not item:
            continue
        is_ep = isinstance(item, Endpoint)
        label = str(item)
        host_only = item.host if is_ep else label
        if allow_scope.is_defined and allow_scope.matches(host_only):
            v.allowed_noise.append(label)
        elif v.unknown:
            v.unchecked.append(label)
        elif not is_ep:
            (v.in_scope if scope.matches(label) else v.out_of_scope).append(label)
        else:
            ev = scope.evaluate(item)
            if ev.status == "in":
                v.in_scope.append(label)
                continue
            target = v.out_of_scope if ev.status == "out" else v.port_unknown
            target.append(ev.label)
            if ev.note:
                v.notes[ev.label] = ev.note
    return v

