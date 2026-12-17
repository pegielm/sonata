"""ClaudeAgentAdapter — runs a real Claude agent and normalizes it into AgentEvents.

Policy: agents run whatever they need **freely**; the platform
escalates to the human only when the agent is unsure/blocked (it calls `ask_user`) or when
a tool action needs elevated rights (sudo/admin) or is destructive. That escalation is a
**PreToolUse hook** that awaits the PermissionBroker; everything else auto-allows.

All mechanics here were validated against claude-agent-sdk 0.2.87 before being written.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import urllib.request
import uuid
from typing import Any, Awaitable, Callable

log = logging.getLogger("claude_adapter")

from claude_agent_sdk import (
    AssistantMessage,
    ClaudeAgentOptions,
    HookMatcher,
    ResultMessage,
    TextBlock,
    ThinkingBlock,
    ToolResultBlock,
    ToolUseBlock,
    UserMessage,
    create_sdk_mcp_server,
    tool,
)

from .finding_gate import gate_message as _gate_msg
from . import command_policy as _cp
from . import envguard as _envguard
from . import confinement as _conf
from . import operator_shell as _operator_shell
from . import scope as _scope
from . import finding_gate as _fg
from .flag_gate import current_flag_format
from .permissions import broker
from .roles import (
    DATA_KINDS,
    TOOL_RECORD_DATA,
    TOOL_REPORT_FINDING,
    TOOL_VALIDATE_FINDING,
    Role,
    get_role,
)

Publish = Callable[[dict], Awaitable[None]]

# Escalation policy — when a tool call must pause for the human.
_SUDO_RE = re.compile(r"(?:^|\s)(sudo|doas|runas|pkexec)(?:\s|$)", re.I)
_DESTRUCTIVE_RE = re.compile(
    r"\brm\s+-[a-z]*r|\bmkfs\b|\bdd\s+if=|\bdiskpart\b|\bformat\s+[a-z]:|>\s*/dev/sd|\bshutdown\b|\breboot\b",
    re.I,
)
_ADMIN_RE = re.compile(r"\b(net user|net localgroup|reg add|reg delete|chmod\s+777|chown\s+-R)\b", re.I)
# Active scan / fuzz / brute-force tooling — gated so the operator approves it (and never on an out-of-scope
# or remote target without an explicit OK). A weak model won't honour a "please ask" prompt; the gate will.
_SCAN_RE = re.compile(
    r"\b(nmap|masscan|zmap|unicornscan|nikto|gobuster|dirb|dirbuster|feroxbuster|ffuf|wfuzz|dirsearch|"
    r"hydra|medusa|patator|ncrack|crackmapexec|sqlmap|wpscan|nuclei|katana|arjun|hashcat|john)\b", re.I)


# Per-session "auto-approve escalations" (yolo) — sessions in this set skip the human gate.
_AUTO_APPROVE: set[str] = set()


def set_auto_approve(session_id: str, on: bool) -> None:
    if on:
        _AUTO_APPROVE.add(session_id)
    else:
        _AUTO_APPROVE.discard(session_id)


def host_protected_reason(reason: str | None) -> bool:
    """A gate reason carrying a command_policy.HOST_PROTECTED rule (the operator's credential stores / container
    engine, or post-exploitation of the target's host): a human decides EACH such request — a session's blanket
    auto-approve does not cover it."""
    if not reason:
        return False
    from . import command_policy as _cpol
    return any(i in _cpol.HOST_PROTECTED for i in _cpol.rule_ids_of(reason))


# The two documented legacy false positives: `john` / `format X:` matched anywhere in the string, so
# `grep john /etc/passwd` or `echo format c:` escalated. They now count only in COMMAND position (start of
# a segment, after a wrapper like sudo/xargs, or inside a quoted `-c '…'`); every other legacy hit is kept.
_CMD_POS = r"(?:^|[;&|(`'\"]\s*|\$\(\s*|\b(?:sudo|doas|nohup|time|exec|xargs|env|command)\s+)(?:\S*[\\/])?"
_ARG_ONLY_FP = {
    "john": re.compile(_CMD_POS + r"john(?:\.exe)?\b", re.I),
    "format": re.compile(_CMD_POS + r"format(?:\.com)?\s+[a-z]:", re.I),
}

# Scope check allowlist: tooling hosts an agent legitimately contacts that are never the target (package
# registries / source hosting for installing tools). Kept SHORT on purpose — everything else that is not in
# the engagement scope escalates to the operator. (scope.py never resolves DNS; this is only a noise filter.)
SCOPE_TOOLING_ALLOW: tuple[str, ...] = (
    "pypi.org", "files.pythonhosted.org", "registry.npmjs.org",
    "github.com", "raw.githubusercontent.com", "objects.githubusercontent.com",
)
_HTTP_SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
_WEB_TOOLS = frozenset({"WebFetch", "web_fetch", "http_request"})


def _legacy_hit(rx: re.Pattern, cmd: str) -> bool:
    for m in rx.finditer(cmd):
        word = next((w for w in _ARG_ONLY_FP if m.group(0).lower().startswith(w)), None)
        if word and not _ARG_ONLY_FP[word].search(cmd):
            continue  # the word only appears as an argument — the documented false positive
        return True
    return False


def _pentest_doc(pentest: dict | None, pentest_id: str | None) -> dict | None:
    if pentest is not None:
        return pentest
    if not pentest_id:
        return None
    from .state import PENTESTS  # lazy: keep the adapter import-light / cycle-free

    return PENTESTS.get(pentest_id)


def scope_escalation(hosts: list, pentest: dict | None) -> str | None:
    """Reason to pause when any host/endpoint is outside a DEFINED engagement scope (undefined scope → None,
    i.e. no change). ``hosts`` holds host strings or `scope.Endpoint`s (port-aware: a port outside the
    in-scope ports of that host is out of scope; an undeterminable port on a port-restricted host also
    escalates). An escalation, never a block: extraction is heuristic (no DNS; `config.local` can look like
    a host), so the operator decides."""
    return "; ".join(r for _p, r in _scope_parts(hosts, pentest)) or None


def _scope_parts(hosts: list, pentest: dict | None) -> list[tuple[int, str]]:
    """(priority, reason) pairs for `scope_escalation` — 1 = out of scope, 3 = port not determinable."""
    if not hosts:
        return []
    sc = _scope.parse_scope(pentest.get("target_address"), pentest.get("scope")) if pentest else None
    if sc is None or not sc.is_defined:
        # Undefined scope: nothing says the operator meant THIS machine or a link-local (cloud metadata)
        # address — ask before an agent touches one (self_guard; the backend itself is a hard deny upstream).
        from . import self_guard

        hits = []
        for h in hosts:
            host, port = (h.host, h.port) if isinstance(h, _scope.Endpoint) else (str(h), None)
            r = self_guard.undefined_scope_reason(host, port, resolve=False)
            if r:
                hits.append(r)
        return [(1, r) for r in dict.fromkeys(hits)][:3]
    v = _scope.check(sc, hosts, allow=SCOPE_TOOLING_ALLOW)
    parts: list[tuple[int, str]] = []

    def _fmt(items: list[str]) -> str:
        more = f" (+{len(items) - 6} more)" if len(items) > 6 else ""
        notes = list(dict.fromkeys(v.notes[i] for i in items[:6] if i in v.notes))
        return f"{', '.join(items[:6])}{more}" + (f" ({'; '.join(notes)})" if notes else "")

    if v.out_of_scope:
        parts.append((1, f"contacts host(s) outside the engagement scope: {_fmt(v.out_of_scope)}"))
    if v.port_unknown:
        parts.append((3, f"port could not be determined for port-restricted host(s): {_fmt(v.port_unknown)}"))
    return parts


def unknown_destination(scan: Any, pentest: dict | None) -> str | None:
    """A command whose network destination(s) could not be resolved statically AND that names no in-scope host
    anywhere (as a destination or even as data) → we cannot tell where it talks: reason to escalate. When it
    does name an in-scope host, an unresolved destination is assumed to be that target (see script_scan)."""
    if not pentest or not getattr(scan, "unresolved", None):
        return None
    sc = _scope.parse_scope(pentest.get("target_address"), pentest.get("scope"))
    if not sc.is_defined:
        return None
    if any(sc.matches(e.host) for e in list(scan.endpoints) + list(scan.mentions)):
        return None
    return f"network destination could not be determined: {', '.join(scan.unresolved[:3])}"


def _url_endpoint(url: str) -> Any:
    """`scope.Endpoint` for a web-tool URL (no scheme → https), or None when it cannot be parsed."""
    if not url:
        return None
    return _scope.endpoint_from_url(url if "://" in url else "https://" + url)


_HOSTPORT_RE = re.compile(r"(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9_.\-]+):(\d{1,5})(?![\d.])")


def hard_deny_reason(tool_name: str, tool_input: dict, *, pentest: dict | None = None,
                     pentest_id: str | None = None, cwd: str | None = None,
                     sandboxed: bool = False) -> str | None:
    """A reason to REFUSE a tool call outright (no operator prompt, no autonomy auto-approval), or None.

    Today: any shell / web call whose destination is the sonata backend itself (self_guard), file-tool paths
    outside what the agent may touch (file_guard), and — on the operator's machine (not `sandboxed`, i.e. the
    shell does not run in a sonata Docker container) — a shell command whose file operand is a protected root
    (sonata data, the Claude token file, credential stores: file_guard.shell_verdicts) — and a shell HTTP client
    that follows redirects while `auto_approve_out_of_scope` is off (`redirect_refusal`). Runs BEFORE
    `_escalation_reason` in every gate."""
    from . import self_guard
    from . import script_scan as _ss

    if not isinstance(tool_input, dict):
        return None
    from . import file_guard

    fv = file_guard.verdict(tool_name, tool_input, cwd=cwd, pentest=_pentest_doc(pentest, pentest_id))
    if fv and fv[0] == "deny":
        return fv[1]
    if tool_name == "Bash":
        cmd = str(tool_input.get("command") or tool_input.get("cmd") or "")
        if cmd and not sandboxed:
            for action, why in file_guard.shell_verdicts(cmd, cwd=cwd, pentest=_pentest_doc(pentest, pentest_id)):
                if action == "deny":
                    return why
        if cmd:
            scan = _ss.scan_command(cmd)
            for ep in list(scan.endpoints) + list(scan.mentions):
                r = self_guard.self_reason(ep.host, ep.port, resolve=False)
                if r:
                    return r
            # plus any literal host:port the extractor skipped (a bare `localhost:8000`, `127.1:8000`, …)
            for m in _HOSTPORT_RE.finditer(cmd):
                r = self_guard.self_reason(m.group(1), int(m.group(2)), resolve=False)
                if r:
                    return r
            r = redirect_refusal(cmd, _pentest_doc(pentest, pentest_id))
            if r:
                return r
        return None
    if tool_name in _WEB_TOOLS:
        ep = _url_endpoint(str(tool_input.get("url") or "").strip())
        if ep is not None:
            return self_guard.self_reason(ep.host, ep.port)
        return None
    return None


# ---- shell HTTP clients that FOLLOW REDIRECTS (P0: an in-scope URL that 302s to an out-of-scope host) ----------
# The scope gate sees only the URL in the command; a client that follows redirects then talks to wherever the
# target sends it (verified: `curl -L` ended on an out-of-scope decoy). With a DEFINED scope such a command is a
# destination-dimension escalation (only auto_approve_out_of_scope / a human clears it) unless it pins redirects.
FOLLOW_REDIRECT_RULE_ID = "net-follow-redirect"
_FOLLOW_HINT = ("use the http_request tool (it scope-checks every redirect hop) or curl without -L "
                "(or with --max-redirs 0)")
_PY_FOLLOW = re.compile(r"\brequests\.(?:get|post|put|patch|delete|head|options|request|Session)\b|"
                        r"\burllib(?:\.request|2)?\.(?:urlopen|Request|build_opener)\b|\bfrom\s+urllib(?:\.request)?\s+"
                        r"import\b[^\n]*\burlopen\b|\burlopen\s*\(|\baiohttp\.|\bhttpx\.[^\n]*follow_redirects\s*=\s*True",
                        re.I)
_PY_PINNED = re.compile(r"allow_redirects\s*=\s*False|follow_redirects\s*=\s*False|max_redirects\s*=\s*0", re.I)
_JS_FOLLOW = re.compile(r"\bfetch\s*\(|\baxios\b|\bgot\s*\(", re.I)
_JS_PINNED = re.compile(r"redirect\s*:\s*['\"](?:manual|error)['\"]|maxRedirects\s*:\s*0|followRedirect\s*:\s*false",
                        re.I)


def _follows_redirects(cmd: str) -> str:
    """The redirect-following client in a shell command ('curl -L', 'wget', …) or ''."""
    from . import script_scan as _ss

    hits: list[str] = []

    def argv_hit(argv: list[str]) -> None:
        eff = _cp._strip_wrappers(list(argv), _cp._Acc(), {"depth": 0, "platform": "linux"}) or []
        if not eff:
            return
        prog, args = _cp._base(eff[0]), eff[1:]
        low = [a.lower() for a in args]
        if prog == "curl":
            follow = any(a in ("--location", "--location-trusted") for a in low) or \
                any(re.fullmatch(r"-[a-zA-Z]*L[a-zA-Z]*", a) for a in args)
            pinned = any(a in ("--max-redirs=0",) for a in low) or any(
                a == "--max-redirs" and k + 1 < len(low) and low[k + 1] == "0" for k, a in enumerate(low))
            if follow and not pinned:
                hits.append("curl -L")
        elif prog == "wget":
            pinned = "--max-redirect=0" in low or any(
                a == "--max-redirect" and k + 1 < len(low) and low[k + 1] == "0" for k, a in enumerate(low))
            if not pinned and not any(a in ("--version", "-v", "--help", "-h") for a in low):
                hits.append("wget (follows redirects by default)")
        elif prog in ("http", "https", "httpie", "xh") and any(a in ("--follow", "-f") or
                                                                   re.fullmatch(r"-[a-zA-Z]*F[a-zA-Z]*", b)
                                                                   for a, b in zip(low, args)):
            hits.append(f"{prog} --follow")
        elif prog in ("iwr", "irm", "invoke-webrequest", "invoke-restmethod"):
            if not any(a.startswith("-maximumredirection") and (a.endswith(":0") or
                       (k + 1 < len(low) and low[k + 1] == "0")) for k, a in enumerate(low)):
                hits.append(f"{prog} (follows redirects by default)")
        elif prog in _cp._INTERPRETERS or re.fullmatch(r"python\d(\.\d+)?", prog):
            for k, a in enumerate(args):
                if a in ("-c", "-e", "--eval") and k + 1 < len(args):
                    code_hit(prog, args[k + 1])
                    break

    def code_hit(prog: str, code: str) -> None:
        if prog.startswith("python") or prog in ("py",):
            if _PY_FOLLOW.search(code) and not _PY_PINNED.search(code):
                hits.append(f"{prog} requests/urllib (follow redirects by default)")
        elif prog in ("node",):
            if _JS_FOLLOW.search(code) and not _JS_PINNED.search(code):
                hits.append("node fetch/axios (follow redirects by default)")

    try:
        sp = _ss.split_command(cmd) if "<<" in cmd else None
        if sp is not None:
            for job in sp.jobs:
                if job.lang == "python":
                    code_hit("python3", job.body)
                elif job.lang == "js":
                    code_hit("node", job.body)
                elif job.lang == "shell":
                    r = _follows_redirects(job.body)
                    if r:
                        hits.append(r)
        texts = _ss.shell_texts(cmd)
    except Exception:  # noqa: BLE001
        texts = [cmd]
    for text in texts:
        try:
            segs, subs = _cp._lex(text)
        except Exception:  # noqa: BLE001
            continue
        for sub in subs:
            r = _follows_redirects(sub)
            if r:
                hits.append(r)
        for seg in segs:
            try:
                argv = _cp._split_argv(seg.text)
            except Exception:  # noqa: BLE001
                continue
            eff = _cp._strip_wrappers(list(argv), _cp._Acc(), {"depth": 0, "platform": "linux"}) or []
            if eff and _cp._base(eff[0]) in _cp._SHELLS:
                for k, a in enumerate(eff[1:]):
                    if re.fullmatch(r"-[a-zA-Z]*c[a-zA-Z]*", a) and k + 2 < len(eff):
                        r = _follows_redirects(eff[k + 2])
                        if r:
                            hits.append(r)
                        break
                continue
            argv_hit(argv)
    return hits[0] if hits else ""


def redirect_follow_reason(cmd: str, doc: dict | None) -> str | None:
    """The gate clause for a shell HTTP client that may follow a redirect off-scope, when the engagement scope is
    DEFINED (no scope: nothing to leave). Destination dimension — see autonomy.classify_permission."""
    if not doc or not cmd:
        return None
    try:
        if not _scope.parse_scope(doc.get("target_address"), doc.get("scope")).is_defined:
            return None
    except Exception:  # noqa: BLE001
        return None
    hit = _follows_redirects(cmd)
    if not hit:
        return None
    return (f"an HTTP client that follows redirects ({hit}) - a redirect can lead to an out-of-scope host the "
            f"scope check never sees; {_FOLLOW_HINT} [rule:{FOLLOW_REDIRECT_RULE_ID}]")


def redirect_refusal(cmd: str, doc: dict | None) -> str | None:
    """REFUSE (instead of asking the operator) a shell HTTP client that may follow a redirect off-scope, with
    guidance on the safe alternative. Agents reached for `curl -L` / python requests constantly and each one
    became an approval prompt; the pinned forms do the same job. Only `auto_approve_out_of_scope` lets such a
    command through to the normal gate (which then approves it on that toggle)."""
    if not doc or doc.get("auto_approve_out_of_scope"):
        return None
    if not redirect_follow_reason(cmd, doc):
        return None
    hit = _follows_redirects(cmd)
    return (f"an HTTP client that follows redirects ({hit}) can be sent to an out-of-scope host the scope check "
            "never sees, so it is not run. Use the http_request tool (it scope-checks every redirect hop), or pin "
            "redirects: curl without -L or with --max-redirs 0, wget --max-redirect=0, python requests with "
            "allow_redirects=False, fetch with redirect: 'manual'. Do not retry the same request in another "
            f"redirect-following form. [rule:{FOLLOW_REDIRECT_RULE_ID}]")


def local_copy_reason(cmd: str, doc: dict | None) -> str | None:
    """The gate clause for a shell command that starts a local copy of a web app (`python app.py`, `flask run`,
    …) in a pentest / bug-bounty engagement that HAS an in-scope target — validators kept proving findings on a
    copy of the target on a loopback port (out of scope, denied, not evidence). None otherwise (no target: a
    pure white-box review; CTF: running the given challenge locally is normal)."""
    if not doc or str(doc.get("mode") or "pentest") == "ctf" or not cmd:
        return None
    from . import finding_gate as _fg
    from . import script_scan as _ss

    if not _fg.engagement_targets(doc):
        return None
    hit = _cp.local_app_launch("\n".join(_ss.shell_texts(cmd)))
    if not hit:
        return None
    return (f"starts a local copy of the target application ({hit[:60]}) instead of using the in-scope target "
            f"[rule:{_cp.LOCAL_APP_RULE_ID}]")


def _escalation_reason(tool_name: str, tool_input: dict, *, pentest: dict | None = None,
                       pentest_id: str | None = None, shell: str | None = None,
                       cwd: str | None = None, in_container: bool = False,
                       sandboxed: bool = False) -> str | None:
    """Return a human-readable reason to pause, or None to auto-allow. The shared gate for every runtime.

    Shell: escalates when EITHER `command_policy.classify` OR the legacy regexes say so (operator-facing
    reasons come from the classifier when it has them); active scan tools stay gated exactly as before.
    Heredoc bodies / inline scripts are judged by `script_scan` (their payload strings are data, not commands).
    Shell + web/http requests: also escalates when a real DESTINATION (not a payload value) is outside the
    pentest's defined scope (`pentest` dict, or looked up live by `pentest_id`), or when a command's destination
    cannot be determined and it names no in-scope host. Non-GET `http_request` calls always escalate here
    (supervised = the human decides); `autonomy.classify_permission` auto-approves in-scope writes for
    assisted / autonomous. Reasons: one short clause each, most important first, no duplicates.

    `in_container` (set by the adapter ONLY when this shell runs in a FULL-CONTROL Docker sandbox): the
    command-policy / legacy clauses that only matter on the operator's machine are dropped (app.full_control —
    package installs, privilege/persistence/system changes, deletes outside /workspace, …). Scope, unknown
    destinations, active scans, host-credential rules, network-exfil and unparseable/obfuscated clauses stay.

    `sandboxed` (any sonata Docker sandbox — full control implies it): the shell's paths are the container's, so
    the out-of-workspace shell file check (file_guard.shell_verdicts) is skipped; every other clause stays."""
    from . import script_scan as _ss

    cmd = ""
    if isinstance(tool_input, dict):
        cmd = str(tool_input.get("command") or tool_input.get("cmd") or "")
    reasons: list[tuple[int, str]] = []  # (priority, text): 0 policy, 1 out of scope, 2 unknown dest, 3/4 other
    hosts: list = []
    doc = _pentest_doc(pentest, pentest_id)
    if tool_name == "Bash" and cmd:
        # Classify with the shell the command will ACTUALLY run in (bash/cmd/powershell) so the approval gate
        # judges it correctly. Defaults to the classifier's own host-shell inference when unset.
        v = _cp.classify(cmd, shell=shell) if shell else _cp.classify(cmd)
        shell_txt = "\n".join(_ss.shell_texts(cmd))  # heredoc bodies of python & co. are not shell text
        policy: list[str] = []
        if v.escalate:
            policy = list(v.reasons or ["a command the policy could not clear"])
        else:  # legacy patterns the classifier did not flag — kept so no old escalation is lost
            if _SUDO_RE.search(shell_txt):
                policy.append("needs elevated privileges (sudo / admin)")
            if _legacy_hit(_DESTRUCTIVE_RE, shell_txt):
                policy.append("a destructive / irreversible command")
            if _ADMIN_RE.search(shell_txt):
                policy.append("a privileged system change")
        if in_container and policy:
            from . import full_control as _fc
            policy, _relaxed = _fc.split_reasons(policy, cmd)
        reasons.extend((0, r) for r in policy)
        lc = local_copy_reason(cmd, doc)
        if lc:
            reasons.append((3, lc))
        if _legacy_hit(_SCAN_RE, shell_txt):
            reasons.append((4, "runs an active scan / fuzz / brute-force tool"))
        scan = _ss.scan_command(cmd)
        hosts = scan.endpoints
        u = unknown_destination(scan, doc)
        if u:
            reasons.append((2, u))
        if not (sandboxed or in_container):
            from . import file_guard as _fg_sh

            for action, why in _fg_sh.shell_verdicts(cmd, cwd=cwd, pentest=doc):
                reasons.append((0 if action == "deny" else 3, why))
        rf = redirect_follow_reason(cmd, doc)
        if rf:
            reasons.append((3, rf))
        if hosts:  # a shell HTTP client (curl / wget / python requests …): its payload can carry RCE commands
            reasons.extend((0, r) for r in _cp.payload_escalation_reasons(*_cp.http_client_payloads(cmd)))
    elif tool_name in _WEB_TOOLS and isinstance(tool_input, dict):
        url = str(tool_input.get("url") or "").strip()
        method = str(tool_input.get("method") or "GET").strip().upper()
        reasons.extend((0, r) for r in _cp.payload_escalation_reasons(
            url, tool_input.get("body"), tool_input.get("headers"), tool_input.get("params")))
        if tool_name == "http_request" and method not in _HTTP_SAFE_METHODS:
            reasons.append((3, f"a state-changing HTTP request ({method})"))
        ep = _url_endpoint(url)
        hosts = [ep] if ep else []
        if url and ep is None:
            if doc and _scope.parse_scope(doc.get("target_address"), doc.get("scope")).is_defined:
                reasons.append((2, "a URL whose host/port could not be parsed for the scope check"))
    if hosts:
        reasons.extend(_scope_parts(hosts, doc))
    from . import file_guard  # native file tools (Read/Write/Edit/…): a path outside the workspace asks

    fv = file_guard.verdict(tool_name, tool_input, cwd=cwd, pentest=doc)
    if fv:
        reasons.append((0 if fv[0] == "deny" else 3, fv[1]))
    ordered = [r for _p, r in sorted(reasons, key=lambda pr: pr[0])]
    return "; ".join(dict.fromkeys(ordered)) or None


_SEVERITIES = ["critical", "high", "medium", "low", "info"]


def _id_note(row: dict | None) -> str:
    """', id <id>' when the persisted row has one — validators / later tools need the id."""
    rid = (row or {}).get("id")
    return f", id {rid}" if rid else ""


def max_turns_note(msg: Any) -> str | None:
    """A ResultMessage that ended because the turn cap was hit (SDK: subtype 'error_max_turns' and/or
    terminal_reason 'max_turns' — claude_agent_sdk/types.py ResultMessage, _errors.py) → the operator note,
    else None."""
    if getattr(msg, "subtype", None) == "error_max_turns" or getattr(msg, "terminal_reason", None) == "max_turns":
        n = getattr(msg, "num_turns", None)
        cap = f" ({n} turns)" if n else ""
        return (f"Turn cap reached{cap} — the agent stopped before finishing its task. The session is idle "
                "and resumable: send it a message to continue (or resume it if it has ended).")
    return None

# The Claude Agent SDK / `claude` CLI (local login) has NO model-list API — the only live source is the
# Anthropic /v1/models endpoint, which needs an API key. So: fetch live when a key is available (env or a
# configured Claude connection), else fall back to this curated list. Cached after the first call.
# Newest first — the Claude 5 family leads, with the 4.x line kept selectable for comparison runs.
# NB: this list goes stale silently (a plan/login-only setup has no API key, so the live fetch above never
# runs and every operator sees exactly these strings). Refresh it when a new model ships.
CLAUDE_MODELS_FALLBACK = [
    "claude-fable-5-2", "claude-opus-5-5", "claude-sonnet-5-5", "claude-haiku-5-5",
    "claude-opus-5", "claude-sonnet-5",
    "claude-opus-4-8", "claude-sonnet-4-6", "claude-haiku-4-5-20251001",
]
_claude_models_cache: list[str] | None = None


async def list_claude_models(api_key: str | None = None, force: bool = False) -> list[str]:
    global _claude_models_cache
    if _claude_models_cache is not None and not force:
        return _claude_models_cache
    from . import envguard

    key = api_key or envguard.getenv("ANTHROPIC_API_KEY")
    if not key:
        _claude_models_cache = list(CLAUDE_MODELS_FALLBACK)  # login-only: no key to query the API with
        return _claude_models_cache

    def _fetch() -> list[str]:
        req = urllib.request.Request(
            "https://api.anthropic.com/v1/models?limit=100",
            headers={"x-api-key": key, "anthropic-version": "2023-06-01"},
        )
        with urllib.request.urlopen(req, timeout=10) as r:
            data = json.load(r)
        return [m["id"] for m in data.get("data", []) if m.get("id")]

    try:
        ids = await asyncio.to_thread(_fetch)
        _claude_models_cache = ids or list(CLAUDE_MODELS_FALLBACK)
    except Exception:
        log.exception("anthropic /v1/models failed; using curated fallback")
        _claude_models_cache = list(CLAUDE_MODELS_FALLBACK)
    return _claude_models_cache


# Per-turn step cap (SDK ClaudeAgentOptions.max_turns). UNCAPPED by default: budgets (budget.py), the phase
# gate and the per-pentest agent cap are the real brakes, and the old fixed cap stopped agents mid-work. A
# per-pentest `max_turns` override (schemas.PentestBody) sets an explicit cap for any role when you want one.
def role_max_turns(role_def: Any, pentest: dict | None = None) -> int | None:
    # Helper subagents get their own small step cap (helper_max_steps, default 40).
    if getattr(role_def, "key", None) == "helper":
        from . import budget as _b
        return _b.helper_step_cap(pentest)
    override = (pentest or {}).get("max_turns")
    if isinstance(override, int) and override > 0:
        return override
    return None  # no default cap — SDK max_turns=None runs until the task is done (or a budget stops it)


# The Claude CLI's BUILT-IN subagent tools. A sonata agent must fan out through the platform (spawn_agent /
# spawn_subagent): a native subagent bypasses the agent cap, budgets, roster runtimes, the transcript and the
# validation pipeline. In real runs researchers "spawned a validator" with the built-in Agent tool, so their
# findings never reached a real validator. ("Task" is the tool's older name.)
NATIVE_SUBAGENT_TOOLS = ("Agent", "Task")


# The Claude CLI's BUILT-IN tools sonata intends an agent to have — passed as the explicit base set
# (ClaudeAgentOptions.tools → `--tools`), so any built-in a future CLI adds is OFF by default. MCP tools (the
# platform's mcp__hitl__* and operator-attached servers) are not affected by this list. Names a given CLI does
# not know are ignored by it (BashOutput / KillShell are older names of TaskOutput / TaskStop).
# NOT included on purpose: the CLI's own PowerShell tool (the gate only classifies Bash — sonata's own-loop
# run_powershell is the gated PowerShell path), Agent/Task (subagents bypass the platform), ListAgents /
# SendMessage (reach the operator's OTHER Claude sessions), DesignSync / Artifact* / Workflow / Skill / Cron* /
# Monitor / PushNotification / ScheduleWakeup / worktrees / ToolSearch.
CLAUDE_BUILTIN_TOOLS: tuple[str, ...] = (
    "Bash", "Read", "Write", "Edit", "MultiEdit", "Glob", "Grep", "NotebookEdit", "WebFetch", "WebSearch",
    "TaskOutput", "TaskStop", "BashOutput", "KillShell", "TodoWrite",
)
# Backstop deny list (also refused by the PreToolUse hook): built-ins seen in the CLI's default set that a
# sonata agent must never have, should the base-set option ever be ignored.
CLAUDE_DENIED_BUILTINS: tuple[str, ...] = (
    "ListAgents", "SendMessage", "SendUserMessage", "DesignSync", "PowerShell", "Artifact", "ArtifactComments",
    "ArtifactData", "Workflow", "Skill", "CronCreate", "CronDelete", "CronList", "Monitor", "PushNotification",
    "ScheduleWakeup", "EnterWorktree", "ExitWorktree", "RemoteTrigger", "TeamCreate", "TeamDelete", "ToolSearch",
    "McpTaskCheck", "ReportFindings", "EnterPlanMode", "ExitPlanMode", "AskUserQuestion", "SlashCommand",
)


def _builtin_tools(role_def: Role, pentest_id: str | None) -> list[str]:
    """The explicit built-in base set for this agent: CLAUDE_BUILTIN_TOOLS minus everything disallowed for it."""
    deny = set(_disallowed_tools(role_def, pentest_id))
    for tool_, companions in _COMPANIONS.items():  # a role without Edit must not keep MultiEdit, etc.
        if tool_ in deny:
            deny.update(companions)
    return [t for t in CLAUDE_BUILTIN_TOOLS if t not in deny]


# A denied tool takes its companions with it (no_tools lists the primary name only).
_COMPANIONS: dict[str, tuple[str, ...]] = {
    "Edit": ("MultiEdit",), "Write": ("MultiEdit", "NotebookEdit"),
    "Bash": ("TaskOutput", "TaskStop", "BashOutput", "KillShell"),
}


def _disallowed_tools(role_def: Role, pentest_id: str | None) -> list[str]:
    """The role's structural no_tools, the CLI's built-in subagent tools (NATIVE_SUBAGENT_TOOLS), the backstop
    CLAUDE_DENIED_BUILTINS, plus Claude's built-in WebSearch when the pentest switched internet research off
    (the platform's own research tools refuse in that case too)."""
    out = list(role_def.no_tools or [])
    out += [t for t in NATIVE_SUBAGENT_TOOLS if t not in out]
    out += [t for t in CLAUDE_DENIED_BUILTINS if t not in out]
    from . import research as _research  # lazy

    if not _research.enabled_for(_pentest_doc(None, pentest_id)) and "WebSearch" not in out:
        out.append("WebSearch")
    return out


# ---- CLAUDE_CODE_SUBPROCESS_ENV_SCRUB needs the CLI's own sandbox on Linux --------------------------------------
# With the scrub ON the CLI wraps every Bash call in its sandbox (bubblewrap + socat on Linux); when those are
# missing EVERY Bash call fails ("Sandbox is required but failed to initialize: socat not installed") — the
# shell was unusable on Linux/WSL hosts. Set it only where it works; elsewhere sonata's own env quarantine
# (envguard: provider/API credentials are moved out of os.environ before any agent starts) still applies and the
# gate escalates environment dumps (cred-env-dump).
SCRUB_INSTALL_HINT = "sudo apt-get install bubblewrap socat"
_SCRUB_WARNED = False


def subprocess_scrub_support(*, platform: str | None = None,
                             which: Callable[[str], str | None] | None = None) -> tuple[bool, str]:
    """(supported, why-not) for the Claude CLI's subprocess env scrub on THIS host. Linux needs bwrap + socat on
    PATH; Windows and macOS need nothing extra."""
    import shutil
    import sys

    plat = (platform or sys.platform).lower()
    which = which or shutil.which
    if plat.startswith("linux"):
        missing = [b for b in ("bwrap", "socat") if not which(b)]
        if missing:
            return False, (f"the Claude CLI's shell sandbox needs {' and '.join(missing)} (not on PATH); install "
                           f"with `{SCRUB_INSTALL_HINT}`")
    return True, ""


def _scrub_env() -> dict[str, str]:
    global _SCRUB_WARNED
    ok, why = subprocess_scrub_support()
    if ok:
        return {"CLAUDE_CODE_SUBPROCESS_ENV_SCRUB": "1"}
    if not _SCRUB_WARNED:
        _SCRUB_WARNED = True
        log.warning("Claude CLI subprocess env scrub disabled: %s. Shell commands still run without provider "
                    "credentials in sonata's environment (envguard), but the Claude CLI's own credential may be "
                    "visible to them.", why)
    return {}


def permission_approver(publish: Publish, session_id: str, pentest_id: str | None,
                        tool: str) -> Callable[[str, dict], Awaitable[dict]]:
    """The `approve(reason, input)` callback of an in-process tool that pauses for the operator (http_request,
    raw_http_request): the SHARED permission path (live_agents.request_permission) — autonomy pre-decision, then a
    REGISTERED pending request the live-sessions API lists (it used to publish an unregistered event only)."""
    async def approve(reason: str, inp: dict) -> dict:
        from . import live_agents  # lazy: live_agents imports this module
        return await live_agents.request_permission(publish, session_id, pentest_id, tool, inp, reason)
    return approve


def build_options(
    session_id: str,
    publish: Publish,
    *,
    system_prompt: str,
    model: str | None,
    cwd: str,
    pentest_id: str | None,
    role: Role | str | None = None,
    max_turns: int | None = None,
    record_finding: Callable[[dict], dict | None] = lambda _f: None,
    record_data: Callable[[dict], dict | None] = lambda _e: None,
    validate_finding: Callable[[dict], dict | None] = lambda _p: None,
    spawn_agent: Callable[[dict], Awaitable[dict | None]] | None = None,
    overseer_controls: dict[str, Any] | None = None,
    on_ask_user: Callable[[dict], Awaitable[None]] | None = None,
    extra_mcp: dict[str, Any] | None = None,       # external MCP servers attached to this agent
    extra_allowed: list[str] | None = None,        # their allowed_tools entries (mcp__<server>)
    resume: str | None = None,                     # a prior SDK session id to CONTINUE
    effort: str | None = None,                     # low|medium|high|xhigh|max — reasoning effort
    anthropic_base_url: str | None = None,         # route the SDK through an Anthropic-compatible gateway
    anthropic_api_key: str | None = None,          #   instead of the operator's CLI login
):
    role_def = role if isinstance(role, Role) else get_role(role)
    # Bounded per-session tail of REAL execution output (Bash / WebFetch results, captured by the PostToolUse
    # hook below) — the flag provenance gate verifies a recorded flag against THIS.
    exec_out = _conf.ExecOutputBuffer()

    # ---- ask_user tool: the agent's "I'm unsure / blocked / need a decision" channel ----
    @tool(
        "ask_user",
        "Ask the human operator for a decision, clarification, or help. Use this whenever you are "
        "unsure, blocked, something failed, or a judgement call is needed — instead of guessing.",
        {"question": str},
    )
    async def ask_user(args: dict[str, Any]) -> dict[str, Any]:
        request_id, fut = broker.create(session_id)  # tagged: a stopped session resolves it
        await publish(
            {
                "kind": "ask_user",
                "session_id": session_id,
                "request_id": request_id,
                "question": args.get("question", ""),
            }
        )
        # If a delegate (the overseer) is available, also forward the question to it — it may answer
        # on the operator's behalf. The operator can still answer in the window; first answer wins.
        if on_ask_user:
            try:
                await on_ask_user(
                    {"request_id": request_id, "question": args.get("question", ""), "session_id": session_id}
                )
            except Exception:
                pass
        await publish({"kind": "status", "session_id": session_id, "state": "waiting_user"})
        decision = await fut
        await publish({"kind": "status", "session_id": session_id, "state": "running"})
        return {"content": [{"type": "text", "text": decision.get("answer") or "(no answer provided)"}]}

    # ---- report_finding tool: rich structured finding → the Vulnerabilities view ----
    # Only severity + title + detail are required; cvss/cwe/impact/reproduction are optional so the
    # model isn't forced to fabricate a CVSS vector when it can't determine one (use "unknown").
    @tool(
        "report_finding",
        "Record a CONFIRMED security finding so it appears in the operator's Vulnerabilities view. Provide "
        "as much as you can; for cvss/cwe put 'unknown' if you cannot determine them — do not guess a "
        "precise vector. Be specific and avoid duplicates.",
        {
            "type": "object",
            "properties": {
                "title": {"type": "string", "description": "short, specific finding name"},
                "severity": {"type": "string", "enum": _SEVERITIES},
                "location": {"type": "string", "description": "file:line, URL, endpoint, or component"},
                "detail": {"type": "string", "description": "what the issue is and why it is exploitable"},
                "impact": {"type": "string", "description": "what an attacker gains / business impact"},
                "reproduction": {"type": "string", "description": "reproduction in two labelled parts — "
                    "'Setup:' (prereqs / how to set up) then 'Run:' (exact commands to run the PoC, or the "
                    "manual steps if no code is needed)"},
                "poc_path": {"type": "string", "description": "workspace-relative path to the PoC code file "
                    "you wrote (e.g. outputs/validation/sqli_poc.py); omit if the issue needs no runnable PoC"},
                "mitigation": {"type": "string", "description": "how to fix it (the remediation)"},
                "cvss": {"type": "string", "description": "CVSS v3.1 vector or base score; 'unknown' if unsure"},
                "cwe": {"type": "string", "description": "CWE id e.g. CWE-89; 'unknown' if unsure"},
                **_fg.FINDING_EXTRA_SCHEMA,
            },
            "required": ["title", "severity", "detail"],
        },
    )
    async def report_finding(args: dict[str, Any]) -> dict[str, Any]:
        sev = str(args.get("severity", "info")).strip().lower()
        _reject = _fg.reject_finding(str(args.get("title", "")), str(args.get("detail", "")), sev,
                                     impact=str(args.get("impact", "")), reproduction=str(args.get("reproduction", "")))
        if _reject:
            return {"content": [{"type": "text", "text": _reject}], "is_error": True}
        finding = {
            "session_id": session_id,
            "pentest_id": pentest_id,
            "source_role": role_def.key,
            "title": (str(args.get("title", "")).strip() or "untitled finding"),
            "severity": sev if sev in _SEVERITIES else "info",
            "location": str(args.get("location", "")).strip(),
            "detail": str(args.get("detail", "")).strip(),
            "impact": str(args.get("impact", "")).strip(),
            "reproduction": str(args.get("reproduction", "")).strip(),
            "poc_path": str(args.get("poc_path", "")).strip(),
            "mitigation": str(args.get("mitigation", "")).strip(),
            "cvss": str(args.get("cvss", "")).strip(),
            "cwe": str(args.get("cwe", "")).strip(),
            **_fg.extra_finding_fields(args),
        }
        # The callback persists (writes the file) and returns the canonical row (with its slug id);
        # publish THAT so the UI's id matches the file — no duplicate on reload.
        row = record_finding(finding) or {**finding, "id": uuid.uuid4().hex[:12]}
        row.setdefault("pentest_id", pentest_id)
        await publish({"kind": "finding", "session_id": session_id, "finding": row})
        return {
            "content": [
                {"type": "text", "text": f"Recorded finding '{row['title']}' ({row['severity']}){_id_note(row)}." + _fg.duplicate_note(row)}
            ]
        }

    # ---- record_data tool: write a structured row into the shared knowledge store ----
    @tool(
        "record_data",
        "Record a STRUCTURED row into the shared pentest knowledge store (the 'database') so downstream "
        "agents and the operator can build on it. Pick the right `kind`. This is for understanding/plans/"
        "evidence — NOT for reporting vulnerabilities (that is report_finding's job).",
        {
            "type": "object",
            "properties": {
                "kind": {"type": "string", "enum": DATA_KINDS, "description": "which kind of row this is"},
                "title": {"type": "string", "description": "short label for this row"},
                "body": {"type": "string", "description": "the details, in markdown"},
                "location": {"type": "string", "description": "optional file/path/url/component it concerns"},
                "tags": {"type": "string", "description": "optional comma-separated tags"},
            },
            "required": ["kind", "title", "body"],
        },
    )
    async def record_data_tool(args: dict[str, Any]) -> dict[str, Any]:
        kind = str(args.get("kind", "note")).strip().lower()
        if kind not in DATA_KINDS:
            kind = "note"
        location = str(args.get("location", "")).strip()
        tags = [t.strip() for t in str(args.get("tags", "")).split(",") if t.strip()]
        body = str(args.get("body", "")).strip()
        gate_on = kind == "flag" and _conf.pentest_flag_gate_on(pentest_id)
        if gate_on:
            # Flag provenance gate — same semantics as own-loop/Codex/Cursor: VERIFIED only when the flag
            # appears in REAL execution output this session captured (Bash/WebFetch via the PostToolUse hook).
            g = _conf.gate_flag_entry(body, tags, exec_out.text(), current_flag_format(pentest_id, None))
            await publish({"kind": "flag_gate", "session_id": session_id, "pentest_id": pentest_id,
                           "verdict": g["verdict"], "flag": g["flag"], "reason": g["reason"]})
            if g["rejected"]:
                return {"content": [{"type": "text", "text": (
                    f"FLAG REJECTED (placeholder): {g['reason']} NOT recorded — capture the real flag.")}],
                    "is_error": True}
            body, tags = g["body"], g["tags"]
        entry = {
            "session_id": session_id,
            "pentest_id": pentest_id,
            "source_role": role_def.key,
            "kind": kind,
            "title": (str(args.get("title", "")).strip() or "untitled"),
            "body": body,
            "location": location,
            "tags": tags,
        }
        # NB: call the CALLBACK `record_data`, not this tool fn — the fn name intentionally differs
        # (record_data_tool) so it can't shadow the callback parameter and recurse. The callback
        # persists the file and returns the canonical row; publish that.
        row = record_data(entry) or entry
        row.setdefault("pentest_id", pentest_id)
        await publish({"kind": "data", "session_id": session_id, "entry": row})
        # Auto-alert teammates if a SOLVER recorded a board signal (FACT/DEAD-END/PRIMITIVE/STUCK/INTENT) the
        # "long" way via record_data — same gate as write_board (solver-only board).
        from . import board as _b
        if role_def.key in _b.GATED_ROLES and (
                kind == "flag" or (kind == "note" and _b.is_alert_title(entry["title"]))):
            try:
                from . import live_agents as _la
                await _la.broadcast_board(pentest_id, session_id, _b.alert_text(role_def.key, entry["title"]),
                                          channel=_b.channel_for(session_id))
            except Exception:
                pass
        if gate_on:
            text = f"Recorded flag '{entry['title']}' tagged '{tags[-1]}'{_id_note(row)}."
        else:
            text = f"Recorded {kind} '{entry['title']}' into the knowledge store{_id_note(row)}."
        return {"content": [{"type": "text", "text": text}]}

    # ---- validate_finding tool: confirm/refute an EXISTING finding by id (no duplicate) ----
    @tool(
        "validate_finding",
        "Confirm or refute an existing finding by its id (from your context). This UPDATES that finding — "
        "it does not create a new one. Provide the status and the reproduction you actually executed.",
        {
            "type": "object",
            "properties": {
                "finding_id": {"type": "string", "description": "the id of the finding to update"},
                "status": {"type": "string", "enum": ["validated", "refuted", "needs-info", "open"]},
                "reproduction": {"type": "string", "description": "the PoC steps you executed, as 'Setup:' "
                    "then 'Run:' (exact commands)"},
                "poc_path": {"type": "string", "description": "workspace-relative path to the PoC code file "
                    "you wrote (e.g. outputs/validation/sqli_poc.py); omit if none"},
                "evidence_id": {"type": "string", "description": "id of the record_data(kind='evidence') row "
                    "whose body holds the CAPTURED target output proving this (the real request/response, "
                    "leaked data, executed-command output). REQUIRED to reach 'validated' — without linked "
                    "evidence the finding is recorded as 'needs-info', not validated."},
                **_fg.VALIDATION_EXTRA_SCHEMA,
            },
            "required": ["finding_id", "status"],
        },
    )
    async def validate_finding_tool(args: dict[str, Any]) -> dict[str, Any]:
        patch = {
            "id": str(args.get("finding_id", "")).strip(),
            "status": str(args.get("status", "open")).strip().lower(),
            "reproduction": str(args.get("reproduction", "")).strip() or None,
            "poc_path": str(args.get("poc_path", "")).strip() or None,
            "evidence_id": str(args.get("evidence_id", "")).strip() or None,
            **_fg.extra_validation_fields(args),
        }
        row = validate_finding(patch)
        if row is None:
            return {
                "content": [{"type": "text", "text": f"No finding with id '{patch['id']}' to update."}],
                "is_error": True,
            }
        row.setdefault("pentest_id", pentest_id)
        await publish({"kind": "finding", "session_id": session_id, "finding": row})
        return {"content": [{"type": "text", "text": _gate_msg(patch["status"], row)}]}

    # ---- spawn_agent tool: fan out a scoped sub-agent attached to this one ----
    @tool(
        "spawn_agent",
        "Spawn the next-stage agent (or fan out scoped sub-agents) attached to you. Use this to advance the "
        "pipeline yourself instead of asking the operator. Give the child a clear `context` describing "
        "exactly what to do. SPAWN SPARINGLY — each agent is expensive: GROUP related work into ONE child "
        "(one child per DISTINCT surface/finding/area, not one per tiny item), and do NOT spawn a child for "
        "work a sibling is already doing. Spawning a second agent of the same role on the same scope is "
        "REFUSED as a duplicate — if you get that error, wait for the live one and read its output instead of "
        "retrying. If you get a 'limit reached' result, STOP and do not retry.",
        {
            "type": "object",
            "properties": {
                "role": {"type": "string", "enum": role_def.spawns, "description": "the child's role"},
                "name": {"type": "string", "description": "a SHORT, DISTINCT name for this child naming the "
                         "exact scope it owns (e.g. 'sqli-login-form', 'validate-vault-deser', "
                         "'recon-api.example.test') — NOT a generic role name. Two children with the same "
                         "name/scope are treated as duplicates, so a precise name prevents wasted re-spawns."},
                "context": {
                    "type": "string",
                    "description": "the specific scoped assignment / handover for this child",
                },
                "refs": {
                    "type": "string",
                    "description": "comma-separated EXACT titles of the specific data entries you are "
                    "handing this child (e.g. the one test plan it should test). This scopes the child to "
                    "just that data and links the map edge to it. Omit only if the child needs everything.",
                },
            },
            "required": ["role", "context"],
        },
    )
    async def spawn_agent_tool(args: dict[str, Any]) -> dict[str, Any]:
        if spawn_agent is None:
            return {"content": [{"type": "text", "text": "spawning is not available here."}], "is_error": True}
        res = await spawn_agent(args)
        if not res or res.get("error"):
            msg = (res or {}).get("error", "spawn failed")
            return {"content": [{"type": "text", "text": msg}], "is_error": True}
        if res.get("queued"):  # handed to an already-running agent (e.g. the single reporter) instead of spawning
            return {"content": [{"type": "text", "text": (
                f"Handed this off to the existing {res['role']} (it will fold it in). Do not spawn another."
            )}]}
        return {
            "content": [
                {
                    "type": "text",
                    "text": f"Spawned {res['role']} agent '{res['name']}' (id {res['id']}) on the assignment.",
                }
            ]
        }

    # ---- overseer control tools: drive the pentest via the SAME paths the UI uses ----
    @tool(
        "set_auto_proceed",
        "Toggle the phase gate for this pentest. on=true: agents auto-advance without asking; "
        "off: agents ask the operator before each stage.",
        {"on": bool},
    )
    async def set_auto_proceed_tool(args: dict[str, Any]) -> dict[str, Any]:
        on = bool(args.get("on"))
        overseer_controls["set_auto_proceed"](on)
        return {"content": [{"type": "text", "text": f"auto-proceed set to {on}."}]}

    @tool(
        "pause_spawning",
        "Pause or resume automatic agent spawning. on=true pauses (operator/overseer drives manually).",
        {"on": bool},
    )
    async def pause_spawning_tool(args: dict[str, Any]) -> dict[str, Any]:
        on = bool(args.get("on"))
        overseer_controls["pause_spawning"](on)
        return {"content": [{"type": "text", "text": f"spawn pause set to {on}."}]}

    @tool(
        "launch_agent",
        "Launch a pentest agent (it appears in the operator's UI). Use this to start a stage or place a "
        "follow-up agent. Give it a clear `context` describing what to do.",
        {
            "type": "object",
            "properties": {
                "role": {"type": "string", "description": "the agent's role (e.g. code-analysis, validator)"},
                "context": {"type": "string", "description": "the scoped assignment for the agent"},
            },
            "required": ["role"],
        },
    )
    async def launch_agent_tool(args: dict[str, Any]) -> dict[str, Any]:
        res = await overseer_controls["launch_agent"](args.get("role", ""), args.get("context"))
        if not res or res.get("error"):
            return {"content": [{"type": "text", "text": (res or {}).get("error", "launch failed")}], "is_error": True}
        return {"content": [{"type": "text", "text": f"Launched {res['role']} agent '{res['name']}'."}]}

    @tool("get_state", "Get the current state of this pentest (agents + their status, findings, settings).", {})
    async def get_state_tool(_args: dict[str, Any]) -> dict[str, Any]:
        import json as _json

        return {"content": [{"type": "text", "text": _json.dumps(overseer_controls["get_state"]())}]}

    @tool(
        "answer_agent",
        "Answer an agent's pending question on the operator's behalf (use the request_id from a forwarded "
        "question). Only do this when you have the operator's guidance for it.",
        {"request_id": str, "answer": str},
    )
    async def answer_agent_tool(args: dict[str, Any]) -> dict[str, Any]:
        ok = overseer_controls["answer_agent"](
            str(args.get("request_id", "")), str(args.get("answer", ""))
        )
        msg = "Answered the agent." if ok else "No such pending request (already answered or expired)."
        return {"content": [{"type": "text", "text": msg}]}

    # ---- orchestrator-mode control tools ----
    import json as _ojson

    @tool("decide_proposal",
          "Decide a pending spawn PROPOSAL: approve as-is, modify (role/brief/target/model), reject (reason "
          "required — e.g. duplicate/already-covered), handover (give the brief to a live agent via "
          "handover_to), or auto_proceed.",
          {"type": "object", "properties": {
              "proposal_id": {"type": "string"},
              "decision": {"type": "string", "enum": ["approve", "modify", "reject", "handover", "auto_proceed"]},
              "reason": {"type": "string"}, "role": {"type": "string"}, "brief": {"type": "string"},
              "target": {"type": "string"}, "model": {"type": "string"}, "handover_to": {"type": "string"}},
           "required": ["proposal_id", "decision"]})
    async def decide_proposal_tool(args: dict[str, Any]) -> dict[str, Any]:
        res = await overseer_controls["decide_proposal"](
            str(args.get("proposal_id", "")), str(args.get("decision", "")), reason=str(args.get("reason", "")),
            role=args.get("role"), brief=args.get("brief"), target=args.get("target"),
            model=args.get("model"), handover_to=args.get("handover_to"))
        return {"content": [{"type": "text", "text": _ojson.dumps(res)}],
                **({"is_error": True} if res.get("error") else {})}

    @tool("update_engagement_state",
          "Overwrite the single engagement STATE NOTE (targets, coverage per surface, open leads, credentials "
          "found + where tried, decisions pending). It is re-injected at the top of every turn — keep it "
          "current and concise.", {"type": "object", "properties": {"text": {"type": "string"}},
                                    "required": ["text"]})
    async def update_engagement_state_tool(args: dict[str, Any]) -> dict[str, Any]:
        overseer_controls["update_state_note"](str(args.get("text", "")))
        return {"content": [{"type": "text", "text": "engagement state note updated."}]}

    @tool("list_live_agents", "List live agents with role/name/brief/parent for this pentest.", {})
    async def list_live_agents_tool(_args: dict[str, Any]) -> dict[str, Any]:
        return {"content": [{"type": "text", "text": _ojson.dumps(overseer_controls["list_live_agents"]())}]}

    @tool("read_coverage", "Read coverage per surface/target + file-index gaps for this pentest.", {})
    async def read_coverage_tool(_args: dict[str, Any]) -> dict[str, Any]:
        return {"content": [{"type": "text", "text": _ojson.dumps(overseer_controls["read_coverage"]())}]}

    @tool("stop_subtree", "Stop a dead-end branch/agent subtree (cascade) by session id.",
          {"type": "object", "properties": {"session_id": {"type": "string"}}, "required": ["session_id"]})
    async def stop_subtree_tool(args: dict[str, Any]) -> dict[str, Any]:
        res = await overseer_controls["stop_subtree"](str(args.get("session_id", "")))
        return {"content": [{"type": "text", "text": _ojson.dumps(res)}]}

    @tool("review_finding",
          "Record review: action = duplicate (set duplicate_of) | dismiss (reason) | retest | follow-up.",
          {"type": "object", "properties": {"finding_id": {"type": "string"}, "action": {"type": "string"},
                                            "reason": {"type": "string"}, "duplicate_of": {"type": "string"}},
           "required": ["finding_id", "action"]})
    async def review_finding_tool(args: dict[str, Any]) -> dict[str, Any]:
        res = overseer_controls["review_finding"](str(args.get("finding_id", "")), str(args.get("action", "")),
                                                  reason=str(args.get("reason", "")),
                                                  duplicate_of=str(args.get("duplicate_of", "")))
        return {"content": [{"type": "text", "text": _ojson.dumps(res)}]}

    @tool("skip_stage",
          "Mark a pipeline STAGE (role) satisfied-by-decision: no agent is spawned for it (a later proposal "
          "for it is auto-rejected), but downstream stages still run. Use when a stage is unnecessary here.",
          {"type": "object", "properties": {"stage": {"type": "string"}, "reason": {"type": "string"}},
           "required": ["stage"]})
    async def skip_stage_tool(args: dict[str, Any]) -> dict[str, Any]:
        res = overseer_controls["skip_stage"](str(args.get("stage", "")), str(args.get("reason", "")))
        return {"content": [{"type": "text", "text": _ojson.dumps(res)}]}

    @tool("hold_stage",
          "HOLD a stage (role): its spawn proposals wait (the timeout does NOT proceed) until you release_stage "
          "it, or until the agent named in until_agent finishes. Use to sequence work.",
          {"type": "object", "properties": {"stage": {"type": "string"}, "until_agent": {"type": "string"},
                                            "reason": {"type": "string"}}, "required": ["stage"]})
    async def hold_stage_tool(args: dict[str, Any]) -> dict[str, Any]:
        res = overseer_controls["hold_stage"](str(args.get("stage", "")), args.get("until_agent"),
                                              str(args.get("reason", "")))
        return {"content": [{"type": "text", "text": _ojson.dumps(res)}]}

    @tool("release_stage", "Release a stage you held; its waiting proposals can proceed again.",
          {"type": "object", "properties": {"stage": {"type": "string"}}, "required": ["stage"]})
    async def release_stage_tool(args: dict[str, Any]) -> dict[str, Any]:
        res = overseer_controls["release_stage"](str(args.get("stage", "")))
        return {"content": [{"type": "text", "text": _ojson.dumps(res)}]}

    # ---- read_board / write_board: the shared team blackboard — SAME store + format as the
    # own-loop runtime, so a Claude solver and a DeepSeek solver genuinely cooperate on ONE board. ----
    from . import board as _board
    _board_base = os.path.join(cwd, "outputs")

    @tool(
        "read_board",
        "Read the team BLACKBOARD — the swarm's shared solving insights (operator directives, dead-ends, "
        "verified facts/primitives, what teammates are working on now, captured flags). Call before "
        "starting a direction, when switching approaches, and when stuck.",
        {},
    )
    async def read_board_tool(_args: dict[str, Any]) -> dict[str, Any]:
        # channel scopes what this agent sees (its attack surface in pentest; None = whole board in CTF).
        return {"content": [{"type": "text", "text": _board.format_board(_board_base, _board.channel_for(session_id))}]}

    @tool(
        "write_board",
        "Post a SOLVING INSIGHT to the team blackboard so teammates see it immediately (auto-alerts them). "
        "kind: 'fact' you VERIFIED in real output, 'dead-end' you ruled out (so nobody retries it), "
        "'primitive' capability you gained, 'intent' = what you're ABOUT to work on (so others don't "
        "overlap), or 'stuck'. Keep it to the insight, not a re-description of the challenge.",
        {
            "type": "object",
            "properties": {
                "kind": {"type": "string", "enum": _board.BOARD_KINDS},
                "text": {"type": "string", "description": "the insight, one or two sentences"},
            },
            "required": ["kind", "text"],
        },
    )
    async def write_board_tool(args: dict[str, Any]) -> dict[str, Any]:
        text = str(args.get("text", "")).strip()
        if not text:
            return {"content": [{"type": "text", "text": "ERROR: empty text."}], "is_error": True}
        ch = _board.channel_for(session_id)  # file under (and alert) only this agent's channel/surface
        title = _board.note_title(str(args.get("kind", "fact")), text)
        entry = {"session_id": session_id, "pentest_id": pentest_id, "source_role": role_def.key,
                 "kind": "note", "title": title, "body": text, "location": "", "tags": _board.channel_tags(ch)}
        row = record_data(entry) or entry
        row.setdefault("pentest_id", pentest_id)
        await publish({"kind": "data", "session_id": session_id, "entry": row})
        n = 0
        try:
            from . import live_agents as _la  # lazy: live_agents imports this module (avoid a cycle)
            n = await _la.broadcast_board(pentest_id, session_id, _board.alert_text(role_def.key, title), channel=ch)
        except Exception:
            pass
        return {"content": [{"type": "text",
                "text": f"Posted '{title}'." + (f" Alerted {n} teammate(s)." if n else "")}]}

    # ---- http_request: evidence-recording HTTP (app.agent_http), same approval gate as shell ----
    from . import agent_http as _ah  # lazy: agent_http imports this module

    # the shared path: autonomy pre-decision + PENDING_REQUESTS registration (listed by the live API)
    _approve_http = permission_approver(publish, session_id, pentest_id, "http_request")

    @tool("http_request", _ah.DESCRIPTION, {"type": "object", "properties": _ah.PARAMS, "required": _ah.REQUIRED})
    async def http_request_tool(args: dict[str, Any]) -> dict[str, Any]:
        out = await _ah.run(args, session_id=session_id, pentest_id=pentest_id, cwd=cwd, approve=_approve_http)
        failed = out.startswith(("ERROR", "REFUSED", "DENIED"))
        if not failed:
            exec_out.add(out)  # real target output → flag provenance, like Bash/WebFetch via post_tool
        return {"content": [{"type": "text", "text": out}], **({"is_error": True} if failed else {})}

    # ---- raw_http_request: low-level socket bytes (app.agent_raw_http) for smuggling / cache poisoning ----
    from . import agent_raw_http as _arh  # lazy: imports claude_adapter helpers

    _approve_raw = permission_approver(publish, session_id, pentest_id, "raw_http_request")

    @tool("raw_http_request", _arh.DESCRIPTION,
          {"type": "object", "properties": _arh.PARAMS, "required": _arh.REQUIRED})
    async def raw_http_request_tool(args: dict[str, Any]) -> dict[str, Any]:
        out = await _arh.run(args, session_id=session_id, pentest_id=pentest_id, cwd=cwd, approve=_approve_raw)
        failed = out.startswith(("ERROR", "REFUSED", "DENIED"))
        if not failed:
            exec_out.add(out)  # raw target output → flag provenance, like http_request
        return {"content": [{"type": "text", "text": out}], **({"is_error": True} if failed else {})}

    from . import agent_target as _at  # lazy, like agent_http (target lifecycle manager status / ensure-running)

    @tool("target_status", _at.DESCRIPTION, {"type": "object", "properties": _at.PARAMS, "required": _at.REQUIRED})
    async def target_status_tool(args: dict[str, Any]) -> dict[str, Any]:
        out = await _at.run(args, pentest_id=pentest_id)
        return {"content": [{"type": "text", "text": out}], **({"is_error": True} if out.startswith("ERROR") else {})}

    from . import agent_verdicts as _av  # skeptic_verdict / retest_verdict (shared with every runtime)

    async def _verdict_result(out: str, row: dict | None) -> dict[str, Any]:
        if row is not None:
            row.setdefault("pentest_id", pentest_id)
            await publish({"kind": "finding", "session_id": session_id, "finding": row})
        return {"content": [{"type": "text", "text": out}], **({"is_error": True} if row is None else {})}

    @tool("skeptic_verdict", _av.SKEPTIC_DESCRIPTION,
          {"type": "object", "properties": _av.SKEPTIC_PARAMS, "required": _av.SKEPTIC_REQUIRED})
    async def skeptic_verdict_tool(args: dict[str, Any]) -> dict[str, Any]:
        return await _verdict_result(*_av.run_skeptic(args, pentest_id=pentest_id, session_id=session_id))

    @tool("retest_verdict", _av.RETEST_DESCRIPTION,
          {"type": "object", "properties": _av.RETEST_PARAMS, "required": _av.RETEST_REQUIRED})
    async def retest_verdict_tool(args: dict[str, Any]) -> dict[str, Any]:
        return await _verdict_result(*_av.run_retest(args, pentest_id=pentest_id, session_id=session_id,
                                                     exec_output=exec_out.text()))

    # ---- record_loot / read_loot: the ENGAGEMENT-WIDE loot channel (loot.py), shared across surfaces ----
    from . import agent_loot as _al

    @tool("record_loot", _al.RECORD_DESCRIPTION,
          {"type": "object", "properties": _al.RECORD_PARAMS, "required": _al.RECORD_REQUIRED})
    async def record_loot_tool(args: dict[str, Any]) -> dict[str, Any]:
        out, row = _al.run_record(args, pentest_id=pentest_id, session_id=session_id, source_role=role_def.key)
        if row is not None:
            from . import loot as _loot_mod
            from . import board as _b
            try:
                from . import live_agents as _la
                await _la.broadcast_board(pentest_id, session_id, _loot_mod.alert_text(
                    row["kind"], row["title"], row.get("where_found", ""), role_def.key,
                    _b.channel_for(session_id)), channel=None)  # engagement-wide: every surface
            except Exception:
                pass
        return {"content": [{"type": "text", "text": out}], **({"is_error": True} if row is None else {})}

    @tool("read_loot", _al.READ_DESCRIPTION,
          {"type": "object", "properties": _al.READ_PARAMS, "required": _al.READ_REQUIRED})
    async def read_loot_tool(args: dict[str, Any]) -> dict[str, Any]:
        return {"content": [{"type": "text", "text": _al.run_read(args, pentest_id=pentest_id, session_id=session_id)}]}

    @tool("use_loot", _al.USE_DESCRIPTION,
          {"type": "object", "properties": _al.USE_PARAMS, "required": _al.USE_REQUIRED})
    async def use_loot_tool(args: dict[str, Any]) -> dict[str, Any]:
        return {"content": [{"type": "text", "text": _al.run_use(args, pentest_id=pentest_id, session_id=session_id)}]}

    # Tool set + allow-list are gated by ROLE, not by prompt wording, so a custom system prompt
    # can never re-grant report_finding to an analysis role.
    tools = [ask_user]
    allowed = ["mcp__hitl__ask_user"]
    if _ah.granted(role_def):
        tools.append(http_request_tool)
        allowed.append("mcp__hitl__http_request")
        tools.append(raw_http_request_tool)
        allowed.append("mcp__hitl__raw_http_request")
    if _at.granted(role_def):
        tools.append(target_status_tool)
        allowed.append("mcp__hitl__target_status")
    from . import agent_extra as _ax  # lazy (it imports this module): browser + propose_lesson, role-gated
    for _xt, _xn in _ax.claude_tools(session_id=session_id, pentest_id=pentest_id, role_def=role_def, cwd=cwd,
                                     publish=publish, exec_out=exec_out):
        tools.append(_xt)
        allowed.append(_xn)
    from . import agent_research as _ares  # cve_lookup / web_search / fetch_page (public internet; role-gated)
    for _rt, _rn in _ares.claude_tools(session_id=session_id, pentest_id=pentest_id, role_def=role_def):
        tools.append(_rt)
        allowed.append(_rn)
    from . import agent_subagent as _asub  # spawn_subagent helper (every acting role + the overseer)
    for _st, _sn in _asub.claude_tools(session_id=session_id, pentest_id=pentest_id, role_def=role_def,
                                       kind="overseer" if overseer_controls is not None else None):
        tools.append(_st)
        allowed.append(_sn)
    # Guided-setup tools (role 'setup' only; no shell/web/spawn) — shared agent_setup implementation.
    from . import agent_setup as _asetup
    if _asetup.granted(role_def):
        async def _setup_ask(q: str) -> str:
            request_id, fut = broker.create(session_id)
            await publish({"kind": "ask_user", "session_id": session_id, "request_id": request_id,
                           "question": q})
            await publish({"kind": "status", "session_id": session_id, "state": "waiting_user"})
            d = await fut
            await publish({"kind": "status", "session_id": session_id, "state": "running"})
            return (d or {}).get("answer") or ""

        def _mk_setup_tool(tname: str, spec: dict):
            @tool(tname, spec["description"],
                  {"type": "object", "properties": spec["params"], "required": spec["required"]})
            async def _setup_tool(args: dict[str, Any]) -> dict[str, Any]:
                out = await _asetup.run(tname, args, pentest_id=pentest_id, session_id=session_id,
                                        publish=publish, ask=_setup_ask)
                return {"content": [{"type": "text", "text": out}],
                        **({"is_error": True} if out.startswith("ERROR") else {})}
            return _setup_tool

        for _sn, _sspec in _asetup.TOOLS.items():
            tools.append(_mk_setup_tool(_sn, _sspec))
            allowed.append(f"mcp__hitl__{_sn}")
    # The blackboard is the SOLVER cooperation layer only — not analysis/planner/pentest roles
    # (a code-analysis agent that got a board ping abandoned its analysis to "solve").
    if role_def.key in _board.GATED_ROLES:
        tools.extend([read_board_tool, write_board_tool])
        allowed.extend(["mcp__hitl__read_board", "mcp__hitl__write_board"])
    if TOOL_REPORT_FINDING in role_def.tools:
        tools.append(report_finding)
        allowed.append("mcp__hitl__report_finding")
    if TOOL_RECORD_DATA in role_def.tools:
        tools.append(record_data_tool)
        allowed.append("mcp__hitl__record_data")
    if TOOL_VALIDATE_FINDING in role_def.tools:
        tools.append(validate_finding_tool)
        allowed.append("mcp__hitl__validate_finding")
    if _av.skeptic_granted(role_def):
        tools.append(skeptic_verdict_tool)
        allowed.append("mcp__hitl__skeptic_verdict")
    if _av.retest_granted(role_def):
        tools.append(retest_verdict_tool)
        allowed.append("mcp__hitl__retest_verdict")
    if _al.record_granted(role_def):
        tools.append(record_loot_tool)
        allowed.append("mcp__hitl__record_loot")
    if _al.read_granted(role_def):
        tools.append(read_loot_tool)
        allowed.append("mcp__hitl__read_loot")
    if _al.use_granted(role_def):
        tools.append(use_loot_tool)
        allowed.append("mcp__hitl__use_loot")
    if role_def.spawns and spawn_agent is not None:
        tools.append(spawn_agent_tool)
        allowed.append("mcp__hitl__spawn_agent")
    if overseer_controls is not None:  # the overseer: add control-plane tools
        for t in (set_auto_proceed_tool, pause_spawning_tool, launch_agent_tool, get_state_tool, answer_agent_tool):
            tools.append(t)
            allowed.append(f"mcp__hitl__{t.name}")
        if overseer_controls.get("_orchestrator_mode"):  # orchestrator-mode control/review tools
            for t in (decide_proposal_tool, update_engagement_state_tool, list_live_agents_tool,
                      read_coverage_tool, stop_subtree_tool, review_finding_tool,
                      skip_stage_tool, hold_stage_tool, release_stage_tool):
                tools.append(t)
                allowed.append(f"mcp__hitl__{t.name}")
    hitl = create_sdk_mcp_server("hitl", tools=tools)
    # External MCP servers (IDA Pro / Burp / …) attached to this agent, alongside our in-process
    # hitl server. Their tools are authorized by the `mcp__<server>` allow entries + the PreToolUse hook.
    mcp_servers: dict[str, Any] = {"hitl": hitl}
    if extra_mcp:
        mcp_servers.update(extra_mcp)
    if extra_allowed:
        allowed.extend(extra_allowed)

    _builtins = frozenset(_builtin_tools(role_def, pentest_id))

    # ---- PreToolUse hook: selective escalation gate ----
    async def pre_tool(input_data: dict, tool_use_id: str | None, context: Any) -> dict:
        tool_name = input_data.get("tool_name", "")
        tool_input = input_data.get("tool_input", {}) or {}
        _ALLOW = {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "allow"}}
        if tool_name.startswith("mcp__"):
            # Our own hitl tools AND any operator-attached external MCP server (IDA Pro / Burp / …):
            # MCP calls are sanctioned by the operator configuring + attaching the server, so allow them
            # (the escalation gate below still covers native shell/file heavy commands).
            return _ALLOW
        if tool_name not in _builtins and tool_name not in NATIVE_SUBAGENT_TOOLS:
            # belt and braces: a built-in outside the explicit base set (a new CLI tool, ListAgents/SendMessage…)
            return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                           "permissionDecisionReason": (
                                               f"REFUSED: the built-in tool {tool_name} is not available to sonata "
                                               "agents. Use your shell, file and mcp__hitl__* tools.")}}
        if tool_name in NATIVE_SUBAGENT_TOOLS:  # belt and braces: also in disallowed_tools
            return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                           "permissionDecisionReason": (
                                               "REFUSED: the built-in subagent tool is not available here. Hand "
                                               "work on with the spawn_agent tool (pipeline roles: validator, "
                                               "reporter, ...) or spawn_subagent (a short helper job).")}}
        # The SDK's Bash tool runs in this host's resolved shell (Git Bash on Windows) — classify with it.
        _shell = _operator_shell.shell_kind() if tool_name == "Bash" else None
        from . import sandbox as _sbx
        _boxed = tool_name == "Bash" and _sbx.sandboxed_session(session_id)
        hard = hard_deny_reason(tool_name, tool_input, pentest_id=pentest_id, cwd=cwd, sandboxed=_boxed)
        if hard:  # never asked, never auto-approved (not even in _AUTO_APPROVE sessions)
            return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                           "permissionDecisionReason": f"REFUSED: {hard}"}}
        # Full-control Docker sandbox: this session's CLI (and so its Bash tool) runs as root INSIDE the
        # disposable container — registered by live_agents when the sandboxed transport was built, never
        # inferred from the tool input. In-container-only policy clauses are then relaxed (app.full_control);
        # scope / self-guard / host-credential gates are not. The container's shell is bash.
        _in_box = tool_name == "Bash" and _sbx.full_control_session(session_id)
        reason = _escalation_reason(tool_name, tool_input, pentest_id=pentest_id, cwd=cwd,
                                    shell=("bash" if _in_box else
                                           _operator_shell.classify_shell_arg(_shell) if _shell else None),
                                    in_container=_in_box, sandboxed=_boxed)
        if not reason or (session_id in _AUTO_APPROVE and not host_protected_reason(reason)):
            # Explicit allow (not `{}`): agents run whatever they need freely; we escalate ONLY on
            # sudo/admin/destructive. Returning `{}` would defer to the CLI's own heuristics, which
            # intermittently prompt on benign file-writing commands. NB: this also waives the CLI's
            # workspace path boundary — the _escalation_reason regex is the sole gate. Acceptable for a
            # local, authorized pentest tool.
            return _ALLOW
        from . import live_agents  # lazy: live_agents imports this module (_emit) at top
        request_id, fut = broker.create(session_id)
        # Decide the autonomy policy BEFORE surfacing — an in-scope auto-approval proceeds with no
        # permission_request / waiting_user flip, emitting a lightweight `auto_approved` note instead.
        auto = live_agents.auto_decide_permission(session_id, pentest_id, tool_name, tool_input, reason)
        if auto is not None:
            broker.resolve(request_id, {"allow": True, "message": None})
            await live_agents.emit_auto_approved(publish, session_id, pentest_id, tool_name,
                                                 auto.get("rule"), reason)
            await fut
            return _ALLOW
        fields = live_agents.permission_request_fields(request_id, tool_name, tool_input, reason, _shell)
        live_agents.register_pending(request_id, {**fields, "session_id": session_id, "pentest_id": pentest_id})
        await publish({"kind": "permission_request", "session_id": session_id, **fields})
        await publish({"kind": "status", "session_id": session_id, "state": "waiting_user"})
        try:
            decision = await fut
        finally:
            live_agents.resolve_pending(request_id)
            await publish({"kind": "permission_resolved", "session_id": session_id, "request_id": request_id})
        await publish({"kind": "status", "session_id": session_id, "state": "running"})
        if decision.get("allow"):
            return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "allow"}}
        return {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": decision.get("message") or "denied by operator",
            }
        }

    # ---- PostToolUse hook: capture EXECUTION output for the flag provenance gate ----
    # SDK: PostToolUseHookInput{tool_name, tool_input, tool_response, tool_use_id} (claude_agent_sdk/types.py).
    # Only shell / web-fetch class tools count; MCP + our own hitl tools are excluded by is_execution_tool.
    async def post_tool(input_data: dict, tool_use_id: str | None, context: Any) -> dict:
        try:
            if _conf.is_execution_tool(input_data.get("tool_name", "")):
                exec_out.add(_conf.tool_response_text(input_data.get("tool_response")))
        except Exception:
            log.exception("post_tool capture failed (session=%s)", session_id)
        # Budget wrap-up delivered MID-TURN at this tool boundary (budget.apply queues it for a running Claude
        # agent): the SDK's PostToolUse `additionalContext` reaches the model before its next step.
        try:
            from . import budget as _budget
            pending = _budget.take_midturn(session_id)
        except Exception:
            pending = None
        if pending:
            return {"hookSpecificOutput": {"hookEventName": "PostToolUse", "additionalContext": pending}}
        return {}

    return ClaudeAgentOptions(
        system_prompt=system_prompt,
        model=model or None,
        cwd=cwd,
        permission_mode="default",
        setting_sources=[],  # hermetic: don't inherit the user's allow-rules / CLAUDE.md
        mcp_servers=mcp_servers,
        tools=sorted(_builtins),  # the explicit built-in base set: unknown / future CLI built-ins are off
        allowed_tools=allowed,
        **({"resume": resume} if resume else {}),  # CONTINUE a prior SDK session in-place
        **({"effort": effort} if effort else {}),  # reasoning effort — sent only when set

        disallowed_tools=_disallowed_tools(role_def, pentest_id),  # role no_tools (+ WebSearch if research is off)
        hooks={"PreToolUse": [HookMatcher(matcher=None, hooks=[pre_tool])],
               "PostToolUse": [HookMatcher(matcher=None, hooks=[post_tool])]},
        max_turns=max_turns if (isinstance(max_turns, int) and max_turns > 0) else None,
        # Load the pipeline tools (mcp__hitl__*) up front. With the CLI's deferred tool search on, every agent
        # first spends turns on `ToolSearch select:mcp__hitl__record_data` before it can record or spawn
        # anything.
        # The SDK overlays os.environ (already quarantined by envguard) with this: add back ONLY the Claude
        # CLI's own credential (if the operator authenticates with one), and have the CLI scrub Anthropic /
        # cloud credentials from the environment of every shell / hook it spawns.
        env={
            **_envguard.runtime_auth("claude"),
            **_scrub_env(),  # only where the CLI's sandbox can start (bwrap + socat on Linux)
            "ENABLE_TOOL_SEARCH": "false",
            # Point the SDK's Bash tool at the SAME Git Bash the shared resolver picked, so the Claude runtime
            # and the own-loop agree on the shell. Only when the resolved kind is git-bash — the SDK
            # CLI expects a Git-for-Windows bash here, not a WSL launcher.
            **({"CLAUDE_CODE_GIT_BASH_PATH": _operator_shell.shell_exe() or ""}
               if _operator_shell.shell_kind() == "git-bash" else {}),
            # Anthropic-compatible GATEWAY (one serving /v1/messages): point the SDK's CLI at a custom base
            # URL + key instead of the operator's ambient login. The Anthropic SDK/CLI wants the bare origin
            # (no /v1), so strip a trailing /v1. The key goes as ANTHROPIC_API_KEY (x-api-key), which such
            # gateways accept. A claude connection WITHOUT a base_url leaves these unset → normal CLI login.
            **({"ANTHROPIC_BASE_URL": re.sub(r"/v1/?$", "", anthropic_base_url.strip())}
               if (anthropic_base_url or "").strip() else {}),
            **({"ANTHROPIC_API_KEY": anthropic_api_key.strip()} if (anthropic_api_key or "").strip() else {}),
        },
    )


def _stringify(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for c in content:
            parts.append(c.get("text") or str(c) if isinstance(c, dict) else str(c))
        return "\n".join(parts)
    return "" if content is None else str(content)


def _jsonable(content: Any) -> Any:
    if content is None or isinstance(content, (str, int, float, bool)):
        return content
    if isinstance(content, dict):
        return {str(k): _jsonable(v) for k, v in content.items()}
    if isinstance(content, (list, tuple)):
        return [_jsonable(v) for v in content]
    if hasattr(content, "model_dump"):
        return _jsonable(content.model_dump())
    if hasattr(content, "__dict__"):
        return {str(k): _jsonable(v) for k, v in vars(content).items() if not str(k).startswith("_")}
    return str(content)


def _tool_result_event(session_id: str, call_id: str, content: Any, is_error: bool) -> dict:
    """Build a tool_result event. ONLY attach structured_output + content_type when the result is genuinely
    JSON — the UI renders a JSON tree whenever structured_output is present and then HIDES the plain text
    (TerminalBody blanks `text` when `structured` exists). Tagging EVERY result as application/json (the old
    behaviour) therefore buried readable text tools — http_request / raw_http_request / run_shell / web_fetch —
    behind a useless JSON view of [{"type":"text","text":…}], i.e. "http_request content not visible in UI".
    This mirrors the own-loop adapter, which sets structured_output only when the output parses as JSON."""
    out = _stringify(content)
    ev: dict[str, Any] = {"kind": "tool_result", "session_id": session_id, "call_id": call_id,
                          "output": out, "is_error": bool(is_error)}
    s = out.lstrip()
    if s[:1] in ("{", "["):
        try:
            ev["structured_output"] = json.loads(out)
            ev["content_type"] = "application/json"
        except (ValueError, TypeError):
            pass  # looked like JSON but isn't — show it as text
    return ev


# Last `model` published per session, so we emit a `model` event only when it CHANGES: the SDK puts
# the model on every AssistantMessage, which re-emitted it on every assistant turn (3,735 events / 26% of a
# run). Cleared by `forget_session` at session end and by the reset/delete purge.
_LAST_MODEL: dict[str, str] = {}


def forget_session(session_id: str) -> None:
    """Drop per-session bookkeeping (the last-model dedup) when a session ends or is purged."""
    _LAST_MODEL.pop(session_id, None)


async def _emit(session_id: str, msg: Any, publish: Publish) -> None:
    if isinstance(msg, AssistantMessage):
        if getattr(msg, "model", None) and _LAST_MODEL.get(session_id) != msg.model:
            _LAST_MODEL[session_id] = msg.model
            await publish({"kind": "model", "session_id": session_id, "model": msg.model})
        if getattr(msg, "error", None):
            await publish({"kind": "error", "session_id": session_id, "message": f"model error: {msg.error}"})
        for b in msg.content:
            if isinstance(b, TextBlock):
                await publish({"kind": "assistant_text", "session_id": session_id, "text": b.text + "\n", "delta": True})
            elif isinstance(b, ThinkingBlock):
                await publish({"kind": "thinking", "session_id": session_id, "text": b.thinking})
            elif isinstance(b, ToolUseBlock):
                tc = {"kind": "tool_call", "session_id": session_id, "call_id": b.id, "name": b.name,
                      "input": b.input}
                if b.name == "Bash":  # the SDK's shell runs in the host's resolved shell
                    tc["shell"] = _operator_shell.shell_kind()
                await publish(tc)
            elif isinstance(b, ToolResultBlock):
                await publish(_tool_result_event(session_id, b.tool_use_id, b.content, bool(b.is_error)))
    elif isinstance(msg, UserMessage):
        # tool results frequently arrive as UserMessage content blocks
        if isinstance(msg.content, list):
            for b in msg.content:
                if isinstance(b, ToolResultBlock):
                    await publish(_tool_result_event(session_id, b.tool_use_id, b.content, bool(b.is_error)))
    elif isinstance(msg, ResultMessage):
        # Turn end (not session end). The LiveAgent owns the session lifecycle via `idle`/`done`
        # status, so we don't emit a per-turn `done` here — that would be noisy in a multi-turn chat.
        # But a turn that ended on the max_turns cap must not look like a normal finish.
        note = max_turns_note(msg)
        if note:
            await publish({"kind": "note", "session_id": session_id, "message": note})
        return


