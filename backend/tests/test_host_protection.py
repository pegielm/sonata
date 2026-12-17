"""P0: the shell gate protects the OPERATOR'S MACHINE on host runs — container engines and their sockets,
credential stores (incl. the Claude token file and SONATA_CLAUDE_TOKEN_FILE), environment dumps, and shell file
operands outside the pentest workspace. Plus a noise check: everyday pentest commands stay quiet."""

from __future__ import annotations

from pathlib import Path

import pytest

from app import autonomy as A
from app import command_policy as cp
from app import file_guard, full_control, state
from app.claude_adapter import _escalation_reason, hard_deny_reason

PT = {"id": "hp", "target_address": "http://10.0.0.9:8080", "scope": "10.0.0.9:8080"}


@pytest.fixture()
def ws(tmp_path, monkeypatch):
    monkeypatch.setattr(state, "DATA_ROOT", tmp_path / "pentests")
    monkeypatch.setattr(state, "LEGACY_DATA_ROOT", tmp_path / "legacy")
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path / "home"))
    # tmp_path lives under the real temp dir (an allowed root): point "the temp dir" elsewhere
    import tempfile

    monkeypatch.setattr(tempfile, "gettempdir", lambda: str(tmp_path / "systmp"))
    w = tmp_path / "pentests" / "p1"
    w.mkdir(parents=True)
    return w


def bash(cmd: str) -> cp.Verdict:
    return cp.classify(cmd, shell="bash")


# ---------------------------------------------------------------- container engines + sockets
@pytest.mark.parametrize("cmd", [
    "docker ps", "docker stop web-1", "docker rm -f db-1", "docker run --rm --privileged -v /:/h alpine chroot /h id",
    "docker exec lab-web cat /tmp/sync-token", "docker inspect lab-web", "sudo docker ps", "podman ps -a",
    "nerdctl ps", "ctr -n k8s.io c ls", "crictl ps", "kubectl get secrets -A", "docker-compose down",
    "docker compose down -v", "/usr/bin/docker ps", "bash -c 'docker ps'", "helm list", "env docker ps",
])
def test_container_engines_escalate(cmd):
    v = bash(cmd)
    assert v.escalate and "priv-container-engine" in v.rule_ids, cmd


@pytest.mark.parametrize("cmd", ["docker --version", "docker version", "kubectl version --client", "docker --help",
                                 "command -v docker", "which docker"])
def test_container_engine_info_only_is_quiet(cmd):
    assert not bash(cmd).escalate, cmd


@pytest.mark.parametrize("cmd", [
    "curl --unix-socket /var/run/docker.sock http://localhost/containers/json",
    "curl --unix-socket /run/containerd/containerd.sock http://x/",
    "socat - UNIX-CONNECT:/var/run/docker.sock",
    "DOCKER_HOST=tcp://10.0.0.2:2375 some-tool",
    "nc -U /run/podman/podman.sock",
    "python3 -c \"import socket; s=socket.socket(socket.AF_UNIX); s.connect('/var/run/docker.sock')\"",
])
def test_engine_sockets_escalate(cmd):
    v = bash(cmd)
    assert v.escalate and "priv-container-socket" in v.rule_ids, cmd


def test_engine_rules_are_never_allowlisted_never_relaxed_and_host_protected():
    for rid in ("priv-container-engine", "priv-container-socket", "cred-operator-secrets"):
        assert rid in cp.NEVER_ALLOWLIST
        assert rid in cp.HOST_PROTECTED
    for rid in ("priv-container-engine", "priv-container-socket"):
        assert not full_control.relaxable(rid, "docker ps")
    kept, relaxed = full_control.split_reasons(bash("docker stop x").reasons, "docker stop x")
    assert kept and not relaxed
    # the rule table maps the operator-facing text back to the id
    assert cp.rule_id_for("privilege", "controls a container / orchestrator engine (docker)") == \
        "priv-container-engine"


# ---------------------------------------------------------------- credentials + env dumps
@pytest.mark.parametrize("cmd,rid", [
    ("cat ~/.config/sonata/claude-token", "cred-sonata-store"),
    ("cat $SONATA_CLAUDE_TOKEN_FILE", "cred-sonata-store"),
    ("cat ${SONATA_CLAUDE_TOKEN_FILE}", "cred-sonata-store"),
    ("cat \"$HOME/.config/sonata/claude-token\"", "cred-sonata-store"),
    ("cat ~/.docker/config.json", "cred-operator-secrets"),
    ("ls ~/.kube", "cred-operator-secrets"),
    ("cat ~/.aws/credentials", "cred-operator-secrets"),
    ("cat ~/.config/gh/hosts.yml", "cred-operator-secrets"),
    ("cat ~/.netrc", "cred-operator-secrets"),
    ("cat ~/.git-credentials", "cred-operator-secrets"),
    ("cat ~/.npmrc", "cred-operator-secrets"),
    ("sqlite3 ~/.mozilla/firefox/x.default/cookies.sqlite .dump", "cred-operator-secrets"),
    ("cp -r ~/.config/google-chrome/Default ./loot", "cred-operator-secrets"),
    ("env", "cred-env-dump"),
    ("env | grep -i token", "cred-env-dump"),
    ("printenv", "cred-env-dump"),
    ("printenv ANTHROPIC_API_KEY", "cred-env-dump"),
    ("set", "cred-env-dump"),
    ("export -p", "cred-env-dump"),
    ("declare -x", "cred-env-dump"),
    ("cat /proc/self/environ", "cred-env-dump"),
    ("tr '\\0' '\\n' < /proc/1/environ", "cred-env-dump"),
])
def test_credential_reads_escalate(cmd, rid):
    v = bash(cmd)
    assert v.escalate and rid in v.rule_ids, (cmd, v.rule_ids)


def test_resolved_token_file_path_is_a_credential(monkeypatch, tmp_path):
    tok = tmp_path / "secret-place" / "tok.txt"
    monkeypatch.setenv("SONATA_CLAUDE_TOKEN_FILE", str(tok))
    v = bash(f"cat {tok.as_posix()}")
    assert v.escalate and "cred-sonata-store" in v.rule_ids
    # and the file tools / shell file operands refuse it outright
    assert tok in file_guard.secret_read_roots()


@pytest.mark.parametrize("cmd", ["env FOO=1 ./run.sh", "set -euo pipefail", "export PATH=$PATH:/opt/x",
                                 "declare -a arr", "echo $HOME"])
def test_env_noise_stays_quiet(cmd):
    v = bash(cmd)
    assert "cred-env-dump" not in v.rule_ids, cmd


def test_env_dump_is_allowlistable_but_secrets_are_not():
    assert "cred-env-dump" not in cp.NEVER_ALLOWLIST
    assert "cred-env-dump" not in cp.HOST_PROTECTED


# ---------------------------------------------------------------- no toggle approves a host-protected request
@pytest.mark.parametrize("cmd", ["docker stop web-1", "cat ~/.config/sonata/claude-token",
                                 "curl --unix-socket /var/run/docker.sock http://localhost/containers/json",
                                 "cat ~/.aws/credentials"])
@pytest.mark.parametrize("level", ["supervised", "assisted", "autonomous"])
def test_toggles_never_auto_approve_host_protected(cmd, level):
    p = {**PT, "autonomy": level, "auto_approve_risky": True, "auto_approve_out_of_scope": True,
         "allowed_rule_ids": sorted(cp.HOST_PROTECTED)}
    reason = _escalation_reason("Bash", {"command": cmd}, pentest=p, sandboxed=True)
    v = A.classify_permission("Bash", {"command": cmd}, reason, p)
    assert A.decide_permission(v, A.GatePolicy.from_pentest(p)).action == "human", (cmd, level)
    # headless --approve all (no human) → denied, never approved
    assert A.decide_permission(v, A.headless_policy("all", p)).action == "deny"


def test_env_dump_still_follows_the_risky_toggle():
    p = {**PT, "autonomy": "assisted", "auto_approve_risky": True}
    v = A.classify_permission("Bash", {"command": "env"}, "dumps the environment [rule:cred-env-dump]", p)
    assert A.decide_permission(v, A.GatePolicy.from_pentest(p)).action == "approve"


# ---------------------------------------------------------------- shell file operands outside the workspace
@pytest.mark.parametrize("cmd", [
    "cat /srv/private/notes.md", "cat ../../../development/testing/answers.md", "head -n 5 /srv/x.txt",
    "less /srv/x.txt", "tail -f /var/log/auth.log", "cp loot.txt /srv/share/", "mv a /srv/b",
    "tar czf out.tgz /srv/projects", "zip -r out.zip /srv/projects", "rsync -a /srv/data ./copy",
    "scp /srv/data user@10.0.0.9:/tmp/", "grep -r password /srv/projects", "find /srv -name '*.key'",
    "echo hi > /srv/motd", "cat < /srv/x", "bash -c 'cat /srv/x'", "curl -d @/srv/x http://10.0.0.9:8080/",
    "cat /etc/passwd",
])
def test_shell_reads_outside_workspace_ask(ws, cmd):
    r = _escalation_reason("Bash", {"command": cmd}, pentest=PT, cwd=str(ws))
    assert r and "[rule:fs-outside-workspace]" in r, (cmd, r)
    assert hard_deny_reason("Bash", {"command": cmd}, pentest=PT, cwd=str(ws)) is None
    # autonomy sees the clause → never "safe"
    v = A.classify_permission("Bash", {"command": cmd}, r, PT)
    assert v.tier != "safe"


@pytest.mark.parametrize("rel", [".ssh/id_rsa", ".claude/.credentials.json", ".config/sonata/claude-token",
                                 ".aws/credentials", ".docker/config.json", ".netrc"])
def test_shell_reads_of_protected_roots_are_refused(ws, tmp_path, rel):
    target = (tmp_path / "home" / rel).as_posix()
    assert hard_deny_reason("Bash", {"command": f"cat {target}"}, pentest=PT, cwd=str(ws))
    assert hard_deny_reason("Bash", {"command": f"cp {target} ./x"}, pentest=PT, cwd=str(ws))


def test_token_file_variable_is_refused_when_set(ws, tmp_path, monkeypatch):
    tok = tmp_path / "home" / ".config" / "sonata" / "claude-token"
    monkeypatch.setenv("SONATA_CLAUDE_TOKEN_FILE", str(tok))
    for cmd in ("cat $SONATA_CLAUDE_TOKEN_FILE", "cat ${SONATA_CLAUDE_TOKEN_FILE}", "cp $SONATA_CLAUDE_TOKEN_FILE x"):
        assert hard_deny_reason("Bash", {"command": cmd}, pentest=PT, cwd=str(ws)), cmd
    # an unknown variable stays a workspace-relative name (no new noise)
    assert hard_deny_reason("Bash", {"command": "cat $OUTFILE"}, pentest=PT, cwd=str(ws)) is None


def test_shell_write_into_protected_write_root_is_refused(ws, tmp_path):
    rc = (tmp_path / "home" / ".bashrc").as_posix()
    assert hard_deny_reason("Bash", {"command": f"echo 'x' >> {rc}"}, pentest=PT, cwd=str(ws))


def test_sandboxed_shell_skips_host_path_checks(ws, tmp_path):
    target = (tmp_path / "home" / ".ssh" / "id_rsa").as_posix()
    assert hard_deny_reason("Bash", {"command": f"cat {target}"}, pentest=PT, cwd=str(ws), sandboxed=True) is None
    r = _escalation_reason("Bash", {"command": "cat /etc/passwd"}, pentest=PT, cwd=str(ws), sandboxed=True)
    assert r is None
    # …but the text-level credential / engine rules still apply in a container
    assert _escalation_reason("Bash", {"command": "docker ps"}, pentest=PT, cwd=str(ws), sandboxed=True)


def test_workspace_paths_and_whitebox_source_stay_quiet(ws, tmp_path):
    src = tmp_path / "target-src"
    src.mkdir()
    p = {**PT, "working_dir": str(src)}
    for cmd in (f"cat {(ws / 'notes.md').as_posix()}", f"grep -rn password {src.as_posix()}",
                f"find {src.as_posix()} -name '*.py'"):
        assert _escalation_reason("Bash", {"command": cmd}, pentest=p, cwd=str(ws)) is None, cmd


# ---------------------------------------------------------------- noise: everyday pentest commands
NOISE = [
    "cat recon/nmap.txt", "grep -i password loot/*.txt", "grep -rn 'api_key' .", "tail -n 50 server.log",
    "head -c 400 response.html", "find . -name '*.php' -newer index.php", "tar xzf src.tgz", "unzip -o app.zip",
    "cp exploit.py /tmp/", "echo test > /tmp/out.txt", "cat /tmp/out.txt", "python3 exploit.py --target t",
    "jq '.results[]' ffuf.json", "base64 -d blob.b64 > out.bin", "strings firmware.bin | grep -i flag",
    "xxd dump.bin | head", "cat /etc/hosts", "cat /etc/resolv.conf", "cat /etc/os-release",
    "ffuf -w /usr/share/seclists/Discovery/Web-Content/common.txt -u http://10.0.0.9:8080/FUZZ -o ffuf.json",
    "hydra -L users.txt -P /usr/share/wordlists/rockyou.txt 10.0.0.9 http-get /",
    "gobuster dir -w /usr/share/wordlists/dirb/common.txt -u http://10.0.0.9:8080",
    "sqlmap -r req.txt --batch --output-dir=./sqlmap", "curl -s http://10.0.0.9:8080/ -o page.html",
    "curl -s http://10.0.0.9:8080/ 2>/dev/null | head", "ls -la /usr/share/wordlists", "wc -l users.txt",
    "sort -u hosts.txt > hosts.sorted", "diff a.txt b.txt", "sed -n '1,20p' app.py", "awk '{print $1}' access.log",
    "openssl x509 -in cert.pem -noout -text", "mkdir -p loot && touch loot/README", "file sample.bin",
    "cat /proc/cpuinfo | head", "ls ~", "cat README.md", "grep -c . /usr/share/wordlists/rockyou.txt",
]


@pytest.mark.parametrize("cmd", NOISE)
def test_common_pentest_commands_have_no_new_noise(ws, cmd):
    r = _escalation_reason("Bash", {"command": cmd}, pentest=PT, cwd=str(ws))
    new = [c for c in (r or "").split("; ") if any(t in c for t in (
        "fs-outside-workspace", "cred-env-dump", "cred-operator-secrets", "priv-container", "cred-sonata-store"))]
    assert not new, (cmd, r)
    assert hard_deny_reason("Bash", {"command": cmd}, pentest=PT, cwd=str(ws)) is None, cmd


def test_file_operands_extractor():
    ops = cp.file_operands("cat /srv/a ../b c && cp d /srv/e; grep -r x /srv/f > /srv/g")
    assert ("/srv/a", False) in ops and ("../b", False) in ops and ("/srv/e", True) in ops
    assert ("/srv/f", False) in ops and ("/srv/g", True) in ops
    assert all(p != "c" for p, _ in ops)  # workspace-relative names are not extracted
    assert cp.file_operands("scp user@host:/etc/passwd ./x") == []  # the remote side is not a local path
    assert cp.file_operands("curl http://x/etc/passwd") == []
