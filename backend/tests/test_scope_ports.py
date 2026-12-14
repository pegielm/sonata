"""Port-qualified engagement scope (app.scope): one shared lab IP running several unrelated targets on
different ports must not put every port of that IP in scope."""

from __future__ import annotations

import pytest

from app.scope import Endpoint, check, endpoint_from_url, extract_endpoints, extract_hosts, parse_scope

IP = "10.0.0.5"
VAULT = parse_scope("http://vault.example.local:8002",
                    "vault.example.local:8002 and 10.0.0.5:8002 only")


def _check(cmd: str):
    return check(VAULT, extract_endpoints(cmd))


@pytest.mark.parametrize("name", ["vault.example.local", IP])
def test_shared_ip_only_the_scoped_port_is_in(name: str) -> None:
    assert VAULT.allows(name, 8002)
    assert VAULT.matches(f"http://{name}:8002/login") and VAULT.matches(f"{name}:8002")
    for port in (8001, 8003, 10000):
        assert not VAULT.allows(name, port), (name, port)
        assert not VAULT.matches(f"http://{name}:{port}/"), (name, port)
        v = _check(f"curl -s http://{name}:{port}/")
        assert v.out_of_scope == [f"{name}:{port}"] and not v.ok
        assert "8002" in v.notes[f"{name}:{port}"]  # the reason says which ports are in scope
    assert _check(f"curl -s http://{name}:8002/api").ok


def test_bare_host_curl_means_port_80_and_is_out() -> None:
    v = _check(f"curl -s {IP}")
    assert v.out_of_scope == [f"{IP}:80"]
    v = _check(f"curl -s http://{IP}/")
    assert v.out_of_scope == [f"{IP}:80"]


def test_nmap_port_ranges() -> None:
    v = _check(f"nmap -sV -p 8001-8003 {IP}")
    assert v.out_of_scope == [f"{IP}:8001,8003"]
    assert "8001-8003" in v.notes[f"{IP}:8001,8003"] and "outside" in v.notes[f"{IP}:8001,8003"]
    assert _check(f"nmap -sV -p 8002 {IP}").ok
    assert _check(f"nmap -p8002 {IP}").ok
    assert _check(f"nmap -p- {IP}").out_of_scope == [f"{IP}:0-8001,8003-65535"] or \
        _check(f"nmap -p- {IP}").out_of_scope == [f"{IP}:1-8001,8003-65535"]
    assert _check(f"nmap -p 8001,8002 {IP}").out_of_scope == [f"{IP}:8001"]


def test_no_determinable_port_on_restricted_host_is_port_unknown() -> None:
    v = _check(f"nmap -sV {IP}")  # top-1000 default: which ports? → never silently allowed
    assert v.port_unknown == [IP] and not v.out_of_scope and not v.ok
    assert "8002" in v.notes[IP]
    assert not _check(f"python3 exploit.py --target {IP}").ok


def test_other_tools_ports() -> None:
    assert _check(f"nc -nv {IP} 8002").ok
    assert _check(f"nc -nv {IP} 8001").out_of_scope == [f"{IP}:8001"]
    assert _check(f"nc -p 8002 {IP} 8003").out_of_scope == [f"{IP}:8003"]  # nc -p is the SOURCE port
    assert _check(f"ssh -p 8002 root@{IP}").ok
    assert _check(f"ssh root@{IP}").out_of_scope == [f"{IP}:22"]
    assert _check(f"ssh -o Port=8001 root@{IP}").out_of_scope == [f"{IP}:8001"]
    assert _check(f"wget http://vault.example.local:8002/x && curl {IP}:8003").out_of_scope == [f"{IP}:8003"]


def test_extract_endpoints_shapes() -> None:
    assert extract_endpoints("curl https://a.test:8443/x") == [Endpoint("a.test", ((8443, 8443),), "https")]
    assert extract_endpoints("curl http://[2001:db8::1]:8080/") == [Endpoint("2001:db8::1", ((8080, 8080),), "http")]
    assert str(extract_endpoints("curl http://[2001:db8::1]:8080/")[0]) == "[2001:db8::1]:8080"
    assert extract_endpoints("nmap -p 80,443,8000-8010 10.0.0.1")[0].ports == ((80, 80), (443, 443), (8000, 8010))
    assert extract_endpoints("nmap 10.0.0.1")[0].ports == ()
    # extract_hosts is unchanged by the port work
    assert extract_hosts("nmap -p 8001-8003 10.0.0.1") == ["10.0.0.1"]
    assert extract_hosts("nc -nv a.test 4444") == ["a.test"]


def test_bare_host_scope_still_allows_every_port() -> None:
    s = parse_scope("10.0.0.5", "acme.test\n*.api.acme.test\n10.1.0.0/24")
    for host in ("10.0.0.5", "acme.test", "x.api.acme.test", "10.1.0.9"):
        for port in (22, 80, 8001, 65535):
            assert s.allows(host, port), (host, port)
        assert s.allows(host, None)  # unknown port is fine when every port is in scope
    assert check(s, extract_endpoints("nmap -p- 10.0.0.5 && nmap 10.1.0.0/24")).ok


def test_url_target_without_port_means_80_and_443() -> None:
    for target in ("http://app.acme.test", "https://app.acme.test/login"):
        s = parse_scope(target, None)
        assert s.allows("app.acme.test", 80) and s.allows("app.acme.test", 443)
        assert not s.allows("app.acme.test", 8080) and not s.allows("app.acme.test", 22)
        assert not s.allows("app.acme.test", None)  # unknown port on a port-restricted host
        assert s.matches("app.acme.test")  # host-level question: some port is in scope
    assert parse_scope("ftp://files.acme.test", None).allows("files.acme.test", 21)
    assert not parse_scope("ftp://files.acme.test", None).allows("files.acme.test", 80)


def test_ipv6_with_port() -> None:
    s = parse_scope("[2001:db8::1]:8443", None)
    assert s.allows("2001:db8::1", 8443) and not s.allows("2001:db8::1", 443)
    assert s.matches("https://[2001:db8::1]:8443/") and not s.matches("https://[2001:db8::1]/")
    assert check(s, [endpoint_from_url("https://[2001:db8::1]:9000/")]).out_of_scope == ["[2001:db8::1]:9000"]


def test_port_ranges_and_lists_in_scope_text() -> None:
    s = parse_scope(None, "lab.acme.test:8000-8010\n10.0.0.7:80,443\napi.acme.test:80, 8443")
    assert s.allows("lab.acme.test", 8000) and s.allows("lab.acme.test", 8010)
    assert not s.allows("lab.acme.test", 7999) and not s.allows("lab.acme.test", 8011)
    assert s.allows("10.0.0.7", 80) and s.allows("10.0.0.7", 443) and not s.allows("10.0.0.7", 8080)
    assert s.allows("api.acme.test", 80)
    assert parse_scope(None, "http://web.acme.test:80,443/").allows("web.acme.test", 443)


def test_same_host_listed_twice_is_a_union() -> None:
    s = parse_scope("http://h.acme.test:8002", "h.acme.test:8003")
    assert s.allows("h.acme.test", 8002) and s.allows("h.acme.test", 8003) and not s.allows("h.acme.test", 8001)
    assert parse_scope("http://h.acme.test:8002", "h.acme.test").allows("h.acme.test", 9999)  # bare → all


def test_port_qualified_exclusion() -> None:
    s = parse_scope(None, "10.0.0.0/24\nexclude 10.0.0.9:22\n*.acme.test except db.acme.test:5432")
    assert s.allows("10.0.0.9", 80) and not s.allows("10.0.0.9", 22)
    assert not s.allows("10.0.0.9", None)  # unknown port could be the excluded one
    assert s.allows("10.0.0.8", 22)
    assert s.allows("db.acme.test", 443) and not s.allows("db.acme.test", 5432)
    v = check(s, extract_endpoints("nmap -p 20-25 10.0.0.9"))
    assert v.out_of_scope == ["10.0.0.9:22"]
    # bare exclusions still exclude every port
    s2 = parse_scope(None, "10.0.0.0/24\nexclude 10.0.0.5")
    assert not s2.allows("10.0.0.5", 80) and not s2.matches("10.0.0.5")


def test_widen_adds_one_port() -> None:
    w = VAULT.widen(IP, 8001)
    assert w.allows(IP, 8001) and w.allows(IP, 8002) and not w.allows(IP, 8003)
    assert not VAULT.allows(IP, 8001)  # original untouched
    assert parse_scope(None, "acme.test").widen("evil.test", 443).allows("evil.test", 443)
    assert not parse_scope(None, "acme.test").widen("evil.test", 443).allows("evil.test", 80)


def test_unparseable_never_allowed() -> None:
    assert not VAULT.matches("http://[::1")
    assert endpoint_from_url("http://[::1") is None
