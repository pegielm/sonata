"""The approval policy against realistic black-box commands (4 web targets on one IP, one port each).

Benign classes that must not escalate: in-scope POSTs, shell loops / variables hiding the port, payload strings
read as destinations, heredoc bodies fed to the shell tokenizer, Windows paths. Each is covered here, next to
the cases that MUST still reach the human (destructive, privileged, real out-of-scope destinations)."""

from __future__ import annotations

import asyncio
import uuid

import pytest

from app import autonomy as au
from app import command_policy as cp
from app import script_scan as ss
from app.autonomy import GatePolicy
from app.claude_adapter import _escalation_reason

SCOPE_TEXT = ("library.example.local:8001\nvault.example.local:8002\npdf.example.local:8003\n"
              "webmin.example.local:10000\n10.0.0.5:8001,8002,8003,10000")
PT = {"id": "pt-rw", "target_address": "http://library.example.local:8001", "scope": SCOPE_TEXT,
      "autonomy": "assisted"}
ASSISTED = GatePolicy(level="assisted")


@pytest.fixture(autouse=True)
def _clean():
    au.reset()
    yield
    au.reset()


def verdict(tool: str, inp: dict, pentest: dict = PT, policy: GatePolicy = ASSISTED) -> str:
    """End to end: the shared gate (does it pause at all?) then the autonomy policy (who answers?)."""
    reason = _escalation_reason(tool, inp, pentest=pentest)
    if reason is None:
        return "approve"
    d = au.decide_permission(au.classify_permission(tool, inp, reason, pentest), policy)
    return "approve" if d.action == "approve" else "escalate"


def bash(cmd: str) -> tuple[str, dict]:
    return "Bash", {"command": cmd}


def http(method: str, url: str) -> tuple[str, dict]:
    return "http_request", {"method": method, "url": url}


WS_SCRIPT = ("cd C:\\Users\\x\\work && python3 << 'EOFPYTHON'\nimport websocket, json\n"
             "def test(host, port, payload):\n"
             "    ws = websocket.create_connection(f\"ws://{host}:{port}/dbconnector\", timeout=5)\n"
             "    ws.send(json.dumps({\"username\": payload}))\n    print(ws.recv())\n"
             "test(\"library.example.local\", 8001, 'x\" OR 1=1-- -')\nEOFPYTHON")
IP_LIST = ("python3 << 'EOF'\nimport ipaddress\ntest_ips = [\"10.0.0.5\", \"127.0.0.1\", \"192.168.1.1\", "
           "\"172.16.0.1\"]\nfor ip in test_ips: print(ipaddress.ip_address(ip).is_private)\nEOF")
WRITE_THEN_RUN = ("cat > test_target.sh << 'EOF'\n#!/bin/bash\ntarget=\"http://pdf.example.local:8003/\"\n"
                  "curl -s -X POST \"$target\" -d \"text=http://google.com\"\n"
                  "curl -s -X POST \"$target\" -d \"text=http://127.0.0.1:8003/flag\"\nEOF\nbash test_target.sh")
LOOP = ('cd C:\\Users\\x\\work && for endpoint in "/index.cgi" "/admin"; do echo "Testing $endpoint"; '
        'curl -s -o /dev/null -w "%{http_code}" "http://webmin.example.local:10000$endpoint"; done')

REAL_RUN = [
    (http("POST", "http://vault.example.local:8002/index.php"), "approve"),  # login form
    (http("POST", "http://pdf.example.local:8003/"), "approve"),             # body text=http://google.com
    (http("POST", "http://pdf.example.local:8003/"), "approve"),             # body text=http://127.0.0.1:8003/flag
    (http("DELETE", "http://vault.example.local:8002/item/1"), "escalate"),
    (http("POST", "http://vault.example.local:8001/"), "escalate"),          # wrong port
    (bash(LOOP), "approve"),
    (bash(WS_SCRIPT), "approve"),
    (bash(IP_LIST), "approve"),                                              # no network at all
    (bash(WRITE_THEN_RUN), "approve"),
    (bash("curl http://google.com/"), "escalate"),                           # a real out-of-scope destination
    (bash("python3 -c \"import requests; print(requests.get('http://10.0.0.5:22').text)\""), "escalate"),
    (bash("python3 << 'EOF'\nimport shutil; shutil.rmtree('/')\nEOF"), "escalate"),
    (bash("rm -rf ./outputs"), "escalate"),
]


@pytest.mark.parametrize("call, expected", REAL_RUN, ids=[f"{i}" for i in range(len(REAL_RUN))])
def test_real_run_commands_under_assisted(call, expected):
    tool, inp = call
    assert verdict(tool, inp) == expected


@pytest.mark.parametrize("call, _expected", REAL_RUN, ids=[f"{i}" for i in range(len(REAL_RUN))])
def test_supervised_still_asks_for_every_write(call, _expected):
    tool, inp = call
    sup = {**PT, "autonomy": "supervised"}
    d = au.decide_permission(au.classify_permission(tool, inp, "x", sup), GatePolicy.from_pentest(sup))
    assert d.action == "human"
    if tool == "http_request" and inp["method"] != "GET":  # the gate itself still pauses on any write
        assert _escalation_reason(tool, inp, pentest=sup) is not None


# ---------------------------------------------------------------- 1. HTTP writes
def test_http_write_policy_settings():
    post = http("POST", "http://vault.example.local:8002/login")
    assert verdict(*post, pentest={**PT, "http_write_policy": "in-scope"}) == "approve"
    assert verdict(*post, pentest={**PT, "http_write_policy": "ask"}) == "escalate"
    assert verdict(*post, pentest={**PT, "http_write_policy": "always-ask"}) == "escalate"
    for m in ("PUT", "PATCH"):
        assert verdict(*http(m, "http://vault.example.local:8002/x")) == "approve"
    # auto_approve_risky OWNS in-scope HTTP writes: it approves an "ask" write AND an "always-ask" one (the
    # toggle overrides http_write_policy; that setting only governs while the toggle is off).
    risky = GatePolicy(level="assisted", auto_approve_risky=True)
    assert verdict(*post, pentest={**PT, "http_write_policy": "ask"}, policy=risky) == "approve"
    assert verdict(*post, pentest={**PT, "http_write_policy": "always-ask"}, policy=risky) == "approve"
    # no scope defined: an in-scope write cannot be established → ask
    assert verdict(*post, pentest={"id": "x", "autonomy": "assisted"}) == "escalate"


# ---------------------------------------------------------------- 2. ports via shell variables / loops
@pytest.mark.parametrize("cmd", [
    'target="http://pdf.example.local:8003/"; curl "$target"',
    'export BASE=http://vault.example.local:8002; curl -s "$BASE/index.php"',
    'for p in /a /b; do curl -s "http://webmin.example.local:10000$p"; done',
    'for h in library.example.local; do curl -s "http://$h:8001/"; done',
    'curl -s "webmin.example.local:10000$endpoint"',
])
def test_variables_resolve_to_in_scope_endpoints(cmd):
    assert verdict(*bash(cmd)) == "approve"


@pytest.mark.parametrize("cmd", [
    'for h in library.example.local; do curl -s "http://$h:9999/"; done',     # explicit wrong port
    'T=http://vault.example.local:8001; curl "$T/x"',
    "curl -s http://webmin.example.local:8002/",
    "nmap 10.0.0.5",                                                          # scanner default ports
    "nmap webmin.example.local",
    "nikto -h webmin.example.local",                                          # tool default port 80
])
def test_explicit_or_tool_default_ports_still_escalate(cmd):
    assert verdict(*bash(cmd)) == "escalate"


def test_single_port_inference_only_without_a_port():
    # a script given an in-scope host with exactly ONE in-scope port: accepted in assisted
    tool, inp = bash("python3 exploit.py --target webmin.example.local")
    r = _escalation_reason(tool, inp, pentest=PT)
    assert r and "could not be determined" in r  # the gate still flags it (supervised: the human decides)
    v = au.classify_permission(tool, inp, r, PT)
    assert v.action == "approve" and "single in-scope port" in v.false_positive_guard
    # 10.0.0.5 has four in-scope ports → cannot infer
    assert verdict(*bash("python3 exploit.py --target 10.0.0.5")) == "escalate"


# ---------------------------------------------------------------- 3. destinations vs data
@pytest.mark.parametrize("cmd", [
    'curl -s -X POST http://pdf.example.local:8003/ -d "text=http://127.0.0.1:8003/flag"',
    'curl -s http://pdf.example.local:8003/ --data-urlencode "url=http://google.com"',
    'curl -s -F "url=http://169.254.169.254/latest" http://pdf.example.local:8003/upload',
    'curl -s "http://pdf.example.local:8003/?url=http://google.com"',
    'curl -s -H "Host: evil.example.com" http://vault.example.local:8002/',
    'echo "http://google.com" > payloads.txt',
    "python3 -c \"import requests; requests.post('http://pdf.example.local:8003/', data={'text': 'http://google.com'}, "
    "allow_redirects=False)\"",
    "python3 << 'EOF'\nimport requests\nfor u in ['http://127.0.0.1/flag', 'http://google.com']:\n"
    "    requests.post('http://pdf.example.local:8003/', data={'text': u}, allow_redirects=False)\nEOF",
    "python3 << 'EOF'\nimport requests\nURL = 'http://vault.example.local:8002/index.php'\n"
    "host = '127.0.0.1'\nr = requests.post(URL, data={'Username': 'admin', 'host': host}, allow_redirects=False)\nEOF",
    "ffuf -u http://vault.example.local:8002/FUZZ -w words.txt -d 'next=http://google.com'",
])
def test_payload_hosts_are_data_not_destinations(cmd):
    assert verdict(*bash(cmd)) == "approve"
    tool, inp = bash(cmd)
    r = _escalation_reason(tool, inp, pentest=PT)
    assert r is None or "outside the engagement scope" not in r


@pytest.mark.parametrize("cmd", [
    "curl -x http://proxy.evil.example.com:8080 http://vault.example.local:8002/",   # proxy is a destination
    "python3 -c \"import socket; s=socket.socket(); s.connect(('8.8.8.8', 53))\"",
    "python3 << 'EOF'\nimport requests\nfor u in ['http://vault.example.local:8002/', 'http://google.com/']:\n"
    "    requests.get(u)\nEOF",
    "python3 << 'EOF'\nimport urllib.request\nurllib.request.urlopen('http://google.com/')\nEOF",
    "python3 << 'EOF'\nfrom pwn import *\nr = remote('evil.example.com', 4444)\nEOF",
    "python3 << 'EOF'\nimport http.client\nc = http.client.HTTPConnection('vault.example.local', 8001)\nEOF",
    "node -e \"fetch('http://google.com/').then(r => r.text())\"",
    "wget -q http://google.com/x -O x",
])
def test_real_out_of_scope_destinations_still_escalate(cmd):
    tool, inp = bash(cmd)
    r = _escalation_reason(tool, inp, pentest=PT)
    assert r and "outside the engagement scope" in r
    assert verdict(tool, inp) == "escalate"
    assert au.classify_permission(tool, inp, r, PT).out_of_scope


def test_unresolved_destination_needs_an_in_scope_host_somewhere():
    # (redirects pinned: an unpinned requests call would also ask — it may follow a redirect off-scope)
    dyn = "python3 -c \"import requests, sys; requests.get(sys.argv[1], allow_redirects=False)\""
    assert verdict(*bash(dyn)) == "escalate"
    r = _escalation_reason(*bash(dyn), pentest=PT)
    assert r and "could not be determined" in r
    assert verdict(*bash(dyn + " http://vault.example.local:8002/")) == "approve"
    assert verdict(*bash('curl -s "$URL"')) == "escalate"
    # no scope defined → nothing to check against
    assert _escalation_reason(*bash(dyn), pentest={"id": "x"}) is None


def test_bare_identifiers_are_never_hosts():
    code = "python3 << 'EOF'\ndef go(host, target, url):\n    print(host, target, url)\ngo('a', 'b', 'c')\nEOF"
    s = ss.scan_command(code)
    assert s.endpoints == [] and s.unresolved == []
    assert verdict(*bash(code)) == "approve"


# ---------------------------------------------------------------- 4. heredocs
def test_split_heredocs_variants():
    sp = ss.split_command("cat <<EOF > a.txt && python3 - <<-'PY' | tee out\nhello $(id)\nEOF\n\tprint(1)\n\tPY\nls")
    assert [j.lang for j in sp.jobs] == ["write", "shell", "python"]  # the $(id) of the unquoted body runs
    assert sp.jobs[0].path == "a.txt" and sp.jobs[2].body == "print(1)"
    assert "print" not in sp.shell and "ls" in sp.shell
    # `cat <<EOF | python3` → python consumes it; `nc host port <<EOF` → data
    assert ss.split_command("cat << 'E' | python3\nimport os\nE").jobs[0].lang == "python"
    assert ss.split_command("nc vault.example.local 8002 << 'E'\nGET / HTTP/1.0\nE").jobs[0].lang == "data"
    # arithmetic shift and here-strings are not heredocs
    assert ss.split_command("echo $((1<<4)) && cat <<< 'x'").jobs == ()


@pytest.mark.parametrize("cmd", [
    "python3 << 'EOF'\nprint(`unbalanced)\nx = \"it's\"\nEOF",                       # was: unbalanced backtick
    "python3 << 'EOF'\nimport re\nprint(re.sub(r'\\\\', '/', 'a\\\\b'))\nEOF",          # was: no escaped character
    "python3 << 'EOF'\nheaders = {'Content-Type': content_type}\ncmd = '$content_type'\nEOF",  # dynamic cmd name
    "cat > notes.md << 'EOF'\n# Findings\n`curl` with \"quotes and 'mixed\nEOF",
    "python3 << 'EOF'\npayloads = ['; rm -rf /', '$(reboot)', '`id`']\nprint(payloads)\nEOF",
])
def test_heredoc_bodies_are_not_shell(cmd):
    v = cp.classify(cmd, platform="linux")
    assert not v.escalate, v.reasons
    assert verdict(*bash(cmd)) == "approve"


@pytest.mark.parametrize("cmd, category", [
    ("python3 << 'EOF'\nimport os\nos.system('rm -rf /srv')\nEOF", "destructive"),
    ("python3 << 'EOF'\nimport subprocess\nsubprocess.run(['sudo', 'id'])\nEOF", "privilege"),
    ("python3 << 'EOF'\nimport os\nos.remove('/etc/passwd')\nEOF", "destructive"),
    ("bash << 'EOF'\nrm -rf build\nEOF", "destructive"),
    ("cat > run.sh << 'EOF'\nrm -rf build\nEOF\nbash run.sh", "destructive"),
    ("cat > /etc/cron.d/x << 'EOF'\n* * * * * root id\nEOF", "persistence"),
    ("cat << EOF > x.txt\n$(rm -rf build)\nEOF", "destructive"),               # unquoted: the shell runs it
    ("python3 << 'EOF'\nimport os\nos.system(cmd)\nEOF", "unparseable"),       # dynamic shell command
    ('python3 << EOF\nprint("x")\nEOF\necho "unterminated', "unparseable"),    # malformed shell part
])
def test_dangerous_heredocs_still_escalate(cmd, category):
    v = cp.classify(cmd, platform="linux")
    assert v.escalate and v.category == category, v
    assert verdict(*bash(cmd)) == "escalate"


def test_workspace_temp_file_delete_is_fine():
    assert not cp.classify("python3 << 'EOF'\nimport os\nos.remove('out/tmp.txt')\nEOF").escalate


# ---------------------------------------------------------------- 5. Windows paths
@pytest.mark.parametrize("cmd", [
    "cd C:\\Users\\x\\outputs\\work\\ && ls",
    "cd C:\\Users\\x\\outputs\\work && curl -s http://vault.example.local:8002/",
    'cd "C:\\Users\\x\\work\\" && dir',
])
def test_windows_paths_tokenize_and_are_not_hosts(cmd):
    assert not cp.classify(cmd, platform="win32").escalate
    assert all("users" not in e.host for e in ss.scan_command(cmd).endpoints)
    assert verdict(*bash(cmd)) == "approve"


def test_windows_destructive_paths_still_escalate():
    assert cp.classify("Remove-Item -Recurse -Force C:\\data").escalate
    assert cp.classify("cmd /c rd /s /q C:\\Users\\x\\work").escalate


# ---------------------------------------------------------------- 6. structured decision + audit log
def test_structured_decision_fields():
    v = au.classify_permission(*http("POST", "http://vault.example.local:8002/login"), "post", PT)
    assert (v.action, v.category) == ("approve", "http-write") and "http_write_policy" in v.false_positive_guard
    v = au.classify_permission(*bash("rm -rf ./outputs"), "x", PT)
    assert (v.action, v.category) == ("escalate", "destructive") and v.reasons
    v = au.classify_permission(*bash(WRITE_THEN_RUN), "x", PT)
    assert v.action == "approve" and "payload data" in v.false_positive_guard


def _pentest(tmp_path, **kw):
    from app.state import AGENT_META, PENTESTS

    pid = uuid.uuid4().hex[:12]
    p = {"id": pid, "name": "t", "working_dir": str(tmp_path), "mode": "pentest", "agents": [],
         "target_address": PT["target_address"], "scope": SCOPE_TEXT, **kw}
    PENTESTS[pid] = p
    sid = uuid.uuid4().hex[:12]
    AGENT_META[sid] = {"session_id": sid, "pentest_id": pid, "role": "validator"}
    return p, sid


async def _ask(sid, **ev):
    from app.permissions import broker

    rid, fut = broker.create(sid)
    await au.on_event({"kind": "permission_request", "session_id": sid, "request_id": rid, **ev})
    return rid, fut


def test_autonomy_log_records_category_and_guard(tmp_path):
    p, sid = _pentest(tmp_path, autonomy="assisted")
    inp = {"method": "POST", "url": "http://vault.example.local:8002/index.php"}
    _, fut = asyncio.run(_ask(sid, tool="http_request", input=inp,
                              reason=_escalation_reason("http_request", inp, pentest=p)))
    assert fut.result()["allow"] is True
    e = au.read_log(p)[-1]
    assert e["decision"] == "approved" and e["category"] == "http-write" and e["false_positive_guard"]
    assert {"session", "kind", "reason", "by", "summary", "risky"} <= set(e)  # existing fields kept

    async def esc():
        from app.permissions import broker
        rid, f = await _ask(sid, tool="Bash", input={"command": "rm -rf ./outputs"}, reason="delete")
        broker.resolve(rid, {"allow": False})
        return f
    asyncio.run(esc())
    e = au.read_log(p)[-1]
    assert e["decision"] == "escalated" and e["category"] == "destructive"


# ---------------------------------------------------------------- 7. the override vs out-of-scope
def test_auto_approve_risky_does_not_cover_out_of_scope():
    out = bash("curl http://google.com/")
    risky = GatePolicy(level="assisted", auto_approve_risky=True)
    assert verdict(*out, policy=risky) == "escalate"
    both = GatePolicy(level="assisted", auto_approve_risky=True, auto_approve_out_of_scope=True)
    assert verdict(*out, policy=both) == "approve"
    assert verdict(*bash("rm -rf ./outputs"), policy=risky) == "approve"  # risky-but-in-scope: what it was for
    assert verdict(*http("DELETE", "http://vault.example.local:8002/i/1"), policy=risky) == "approve"
    assert verdict(*http("GET", "http://vault.example.local:8001/"), policy=risky) == "escalate"
    assert GatePolicy.from_pentest({"auto_approve_out_of_scope": True}).auto_approve_out_of_scope
    # headless --approve all: same rule
    assert au.decide_permission(au.classify_permission(*out, "x", PT), au.headless_policy("all", PT)).action == "deny"


def test_launch_note_states_the_out_of_scope_rule(tmp_path):
    from app.state import bus

    p, sid = _pentest(tmp_path, autonomy="assisted", auto_approve_risky=True)

    async def go():
        q = bus.subscribe()
        await au.after_launch(p, sid)
        bus.unsubscribe(q)
        out = []
        while not q.empty():
            e = q.get_nowait()
            if e.get("kind") == "note":
                out.append(e["message"])
        return out
    notes = asyncio.run(go())
    assert any("auto_approve_out_of_scope" in n and "still escalated" in n for n in notes)


# ---------------------------------------------------------------- 8. reasons
def test_reasons_are_short_ordered_and_unique():
    r = _escalation_reason("Bash", {"command": "rm -rf x; curl http://google.com/; nmap -p 22 10.0.0.5"},
                           pentest=PT)
    parts = r.split("; ")
    assert parts[0].startswith("recursive delete")                       # most important first
    assert any("outside the engagement scope" in x for x in parts)
    assert parts.index(next(x for x in parts if "outside" in x)) < parts.index(
        next(x for x in parts if "scan" in x))
    assert len(parts) == len(set(parts))
    assert all(len(x) < 220 for x in parts)
