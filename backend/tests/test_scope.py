"""Tests for app.scope — engagement scope parsing, host extraction and checking."""

from __future__ import annotations

import pytest

from app.scope import Scope, check, extract_hosts, normalize_host, parse_scope

ACME_RULES = """
In scope:
- staging.acme.test only
- *.api.acme.test
- 10.0.0.0/24
Out of scope:
- admin.api.acme.test
- 10.0.0.5
"""


@pytest.fixture()
def acme() -> Scope:
    return parse_scope("https://staging.acme.test:8443/app", ACME_RULES)


@pytest.mark.parametrize("host,expected", [
    ("staging.acme.test", True),
    ("STAGING.ACME.TEST", True),
    ("staging.acme.test.", True),
    ("staging.acme.test:8080", True),
    ("https://user:pw@staging.acme.test/x?y=1", True),
    ("acme.test", False),
    ("www.acme.test", False),
    ("v1.api.acme.test", True),
    ("deep.v1.api.acme.test", True),
    ("api.acme.test", True),  # an in-scope wildcard also covers its apex (operator intent)
    ("xapi.acme.test", False),  # …but not a sibling that merely ends with the same letters
    ("admin.api.acme.test", False),  # exclusion beats wildcard
    ("x.admin.api.acme.test", True),  # exact exclusion only
    ("10.0.0.1", True),
    ("10.0.0.254:22", True),
    ("10.0.0.5", False),  # excluded inside an included CIDR
    ("10.0.1.1", False),
    ("10.0.0.0/25", False),  # overlaps the excluded 10.0.0.5
    ("10.0.0.128/25", True),
    ("10.0.0.0/16", False),  # wider than scope
    ("127.0.0.1", False),
    ("localhost", False),
    ("8.8.8.8", False),
    ("cdn.jsdelivr.net", False),
])
def test_acme_matching(acme: Scope, host: str, expected: bool) -> None:
    assert acme.is_defined
    assert acme.matches(host) is expected, host


def test_empty_scope_is_unknown() -> None:
    s = parse_scope(None, None)
    assert not s.is_defined
    assert not parse_scope("", "please be careful, thanks!").is_defined
    assert not parse_scope(None, "out of scope: admin.acme.test").is_defined  # exclusions alone ≠ defined
    v = check(s, ["a.test"])
    assert v.unknown and v.unchecked == ["a.test"] and not v.out_of_scope and not v.ok


def test_target_forms() -> None:
    assert parse_scope("10.0.2.0/28", None).matches("10.0.2.7")
    assert parse_scope("192.168.56.101", None).matches("192.168.56.101")
    assert parse_scope("acme.test:8080", None).matches("acme.test")
    assert parse_scope("[2001:db8::1]:443", None).matches("2001:DB8:0::1")
    # A URL target without a port means its web default ports (80 + 443), not every port (was host-only).
    assert parse_scope("http://[2001:db8::1]/", None).matches("[2001:db8::1]:443")
    assert not parse_scope("http://[2001:db8::1]/", None).matches("[2001:db8::1]:8443")
    assert parse_scope("2001:db8::/64", None).matches("2001:db8::abcd")


def test_loopback_only_when_target_is_loopback() -> None:
    s = parse_scope("http://localhost:3000", None)
    assert s.matches("127.0.0.1") and s.matches("::1") and s.matches("localhost:3000")
    # port-qualified target: other loopback ports are a different service (was host-only: :8080 matched)
    assert not s.matches("localhost:8080") and not s.matches("127.0.0.1:8080") and s.matches("[::1]:3000")
    assert not s.matches("10.0.0.1")
    assert parse_scope(None, "127.0.0.1 is the lab app").matches("localhost")
    assert not parse_scope("acme.test", None).matches("127.0.0.1")


def test_inline_exclusion_forms() -> None:
    s = parse_scope(None, "*.acme.test except admin.acme.test\nlegacy.acme.test is out of scope\n"
                          "exclude 10.0.0.5\n10.0.0.0/24")
    assert s.matches("www.acme.test")
    assert not s.matches("admin.acme.test")
    assert not s.matches("legacy.acme.test")
    assert not s.matches("10.0.0.5") and s.matches("10.0.0.6")


def test_subdomains_phrase_and_idn() -> None:
    s = parse_scope(None, "shop.acme.test and all subdomains")
    assert s.matches("shop.acme.test") and s.matches("a.shop.acme.test")
    idn = parse_scope("BÜCHER.test", None)
    assert idn.matches("xn--bcher-kva.test") and idn.matches("bücher.test")
    assert normalize_host("BÜCHER.test") == "xn--bcher-kva.test"


def test_prose_noise_not_parsed_as_hosts() -> None:
    s = parse_scope(None, "Use Node.js, e.g. run app.py and read report.txt. Version 1.2.3.")
    assert not s.is_defined


@pytest.mark.parametrize("cmd,expected", [
    ("curl -s https://staging.acme.test/api", ["staging.acme.test"]),
    ("curl https://user:secret@staging.acme.test:8443/", ["staging.acme.test"]),
    ("nmap -sV -p- 10.0.0.5", ["10.0.0.5"]),
    ("nmap -sn 10.0.0.0/24", ["10.0.0.0/24"]),
    ("nmap 10.0.0.1-20", ["10.0.0.1", "10.0.0.20"]),
    ("ssh -i key.pem root@10.0.0.7", ["10.0.0.7"]),
    ("scp loot.zip kali@box.lab:/tmp/", ["box.lab"]),
    ("sqlmap -u 'http://a.acme.test/?id=1' --batch", ["a.acme.test"]),
    ("ffuf -u https://a.acme.test/FUZZ -w words.txt", ["a.acme.test"]),
    ("mysql --host dbserver -u root", ["dbserver"]),
    ("redis-cli -h 10.1.1.1 -p 6379", ["10.1.1.1"]),
    ("nc -nv staging.acme.test 4444", ["staging.acme.test"]),
    ("curl -H 'Host: evil.test' http://10.0.0.1/", ["10.0.0.1", "evil.test"]),
    ("curl http://[2001:db8::1]:8080/", ["2001:db8::1"]),
    ("python3 exploit.py --target=STAGING.acme.test", ["staging.acme.test"]),
    ("wget -O out.html http://a.test/ && cat out.html", ["a.test"]),
    ("smbclient //fileserver.corp/share", ["fileserver.corp"]),
    ("dig axfr acme.test @10.0.0.53", ["acme.test", "10.0.0.53"]),
])
def test_extract_hosts(cmd: str, expected: list[str]) -> None:
    assert sorted(extract_hosts(cmd)) == sorted(expected), cmd


@pytest.mark.parametrize("cmd", [
    "cat report.txt",
    "python3 app.py",
    "bash run.sh notes.md",
    "pip install requests==2.31.0",
    "python3.11 -m venv .venv",
    "echo v1.2.3",
    "npm i lodash.merge",
    "grep -r password ./src/config.yaml",
    "curl -u admin:hunter2 -d @body.json",
    "gobuster dir -t 50 -w common.txt",
    "ls -la /etc/ssl/certs",
    "tar xzf archive.tar.gz",
])
def test_extract_rejects_false_hosts(cmd: str) -> None:
    assert extract_hosts(cmd) == [], cmd


def test_url_list_input() -> None:
    hosts = extract_hosts("https://a.acme.test/x\nhttps://b.acme.test/y\nhttps://a.acme.test/z")
    assert hosts == ["a.acme.test", "b.acme.test"]


def test_check_partitions(acme: Scope) -> None:
    v = check(acme, extract_hosts("curl https://staging.acme.test/ https://cdn.jsdelivr.net/x 10.0.0.5"))
    assert v.in_scope == ["staging.acme.test"]
    assert sorted(v.out_of_scope) == ["10.0.0.5", "cdn.jsdelivr.net"]
    assert not v.unknown and not v.ok


def test_check_allowlist_is_opt_in(acme: Scope) -> None:
    hosts = ["pypi.org", "files.pythonhosted.org", "staging.acme.test"]
    assert check(acme, hosts).out_of_scope == ["pypi.org", "files.pythonhosted.org"]
    v = check(acme, hosts, allow=("pypi.org", "*.pythonhosted.org"))
    assert v.allowed_noise == ["pypi.org", "files.pythonhosted.org"] and v.ok


def test_check_all_in_scope_ok(acme: Scope) -> None:
    v = check(acme, ["v2.api.acme.test", "10.0.0.9"])
    assert v.ok and v.in_scope == ["v2.api.acme.test", "10.0.0.9"]
