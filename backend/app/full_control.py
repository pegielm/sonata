"""Approval relaxation for commands that run INSIDE a full-control Docker sandbox (``sandbox_full_control``).

In full-control mode the pentest's container is disposable and the agent is root inside it (sandbox.py), so the
command-policy rules that protect the OPERATOR'S MACHINE from a command are moot for a command that provably runs
in that container: installing packages, changing ownership/permissions, writing system paths, creating services
or cron jobs, killing processes, `curl … | sh` installers — all of that only changes the throwaway container.

WHAT IS RELAXED (auto-approved, no operator prompt) — only for a SHELL command whose shell is known to run in the
full-control container (the adapter registers that: Claude's sandboxed CLI transport, Copilot's in-container
CLI, the own loop's DockerExecutor — see ``sandbox.set_full_control_session``):
  * command-policy rule ids with a prefix in :data:`RELAX_PREFIXES` (privilege, persistence, system, remote-exec)
    and the ids in :data:`RELAX_IDS` (package removal, process kills, log clearing, system-path deletes, …);
  * the legacy sudo / admin regex clauses;
  * deletions (:data:`PATH_DELETE_IDS`, the legacy destructive clause) ONLY when every operand is an absolute path
    outside the bind-mounted ``/workspace`` — the workspace is the operator's pentest data on the host, so
    ``rm -rf build/`` (relative, cwd = /workspace) or anything naming /workspace still asks.

WHAT IS NEVER RELAXED (still escalates / refuses exactly as before):
  * the engagement scope: every ``scope-*`` clause (out-of-scope / unknown destination / unknown port), so a
    container root still cannot talk to an out-of-scope host without approval; the active-scan clause;
  * self-guard: a destination that is the sonata backend (``hard_deny_reason`` runs before this module — it
    refuses e.g. ``host.docker.internal:<backend port>`` outright);
  * host credentials: every ``cred-*`` id (the agent-CLI credential file IS bind-mounted read-only into the
    container, ~/.ssh, sonata's own data);
  * network exfil / shells (``net-*``), unparseable / dynamic / obfuscated commands (``parse-*``, ``dyn-*``,
    ``obf-*``, ``ps-*``, ``inline-exec*``) — nobody can tell what they do or where they talk;
  * the fork bomb, history rewrites / force pushes, shred, truncation, inline-code deletes and any other rule
    not listed above (an id this module does not know is kept);
  * state-changing HTTP requests (``http-write``) — they act on the target, not the container.

Tools that run in the BACKEND process (http_request, raw_http_request, the browser, the file tools on the host,
the research tools with their SSRF guards) never reach this module: their gates are unchanged.
"""

from __future__ import annotations

import posixpath
import re
import shlex

RELAX_PREFIXES: tuple[str, ...] = ("priv-", "persist-", "system-", "remote-exec-")
RELAX_IDS: frozenset[str] = frozenset({
    "exec-awk-system", "legacy-sudo", "legacy-admin",
    "destructive-delete-system-path", "destructive-dd-system-path", "destructive-remove-packages",
    "destructive-kill-all", "destructive-kill-by-name", "destructive-kill-process", "destructive-clear-logs",
    "destructive-crontab-remove", "destructive-shutdown", "destructive-raw-device-write", "destructive-disk-format",
})
# Deletions: relaxed only when no operand can reach the bind-mounted workspace (see _touches_workspace).
PATH_DELETE_IDS: frozenset[str] = frozenset({
    "destructive-rm-recursive", "destructive-bulk-delete", "destructive-forced-delete",
    "destructive-wildcard-delete", "legacy-destructive",
})
# Never relaxed, whatever the prefix lists above say (belt and braces).
NEVER_RELAX_PREFIXES: tuple[str, ...] = ("cred-", "net-", "parse-", "dyn-", "obf-", "ps-", "inline-exec", "scope-")
NEVER_RELAX_IDS: frozenset[str] = frozenset({
    "destructive-fork-bomb", "destructive-rm-no-preserve-root", "legacy-active-scan", "http-write",
    "remote-exec-lolbin",  # Windows proxy-execution binaries: never an in-container (Linux) install pattern
    # the container engine / its socket: in a sonata container there is none (it fails), and if one were ever
    # mounted it would control the HOST's containers — never relaxed
    "priv-container-engine", "priv-container-socket",
})

_WORKSPACE = "/workspace"
_DELETE_VERBS = {"rm", "rmdir", "unlink", "find"}
_SEGMENT_SPLIT = re.compile(r"\|\||&&|[;|&\n()]")


def _touches_workspace(cmd: str) -> bool:
    """Conservative: True unless every delete-command operand is an absolute path outside /workspace (and not
    `/` itself). Anything dynamic ($, backticks, globs at the root) or unparseable counts as touching it."""
    text = str(cmd or "")
    if "`" in text or "$" in text:
        return True
    for seg in _SEGMENT_SPLIT.split(text):
        try:
            toks = shlex.split(seg, posix=True)
        except ValueError:
            return True
        while toks and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", toks[0]):  # VAR=x prefixes
            toks.pop(0)
        if not toks:
            continue
        prog = posixpath.basename(toks[0])
        if prog in ("sudo", "doas", "env", "xargs", "nice", "nohup", "timeout", "command", "exec", "busybox",
                    "bash", "sh", "dash", "zsh", "su", "runuser", "chroot"):
            return True  # a wrapper hides the real operands — do not guess
        if prog not in _DELETE_VERBS:
            continue
        operands = [t for t in toks[1:] if not t.startswith("-")]
        if prog == "find":  # find's operands are the start paths before the first expression token
            ops = []
            for t in toks[1:]:
                if t.startswith("-") or t in ("(", "!", ")"):
                    break
                ops.append(t)
            operands = ops
            if not operands:
                return True  # `find -delete` defaults to the cwd (= the workspace)
        if not operands:
            continue
        for op in operands:
            if not op.startswith("/"):
                return True  # relative: resolved against the cwd, which is (inside) /workspace
            norm = posixpath.normpath(op)
            if norm in ("/", "//") or norm == _WORKSPACE or norm.startswith(_WORKSPACE + "/"):
                return True  # the workspace itself, or a parent of it
            if any(ch in norm.split("/")[1] for ch in "*?[{"):
                return True  # a glob at the top level could match /workspace
    return False


def relaxable(rule_id: str | None, cmd: str = "") -> bool:
    """May this escalation clause be auto-approved for a command running in the full-control container?"""
    rid = (rule_id or "").strip()
    if not rid or rid in NEVER_RELAX_IDS or rid.startswith(NEVER_RELAX_PREFIXES):
        return False
    if rid in RELAX_IDS or rid.startswith(RELAX_PREFIXES):
        return True
    if rid in PATH_DELETE_IDS:
        return not _touches_workspace(cmd)
    return False


def split_reasons(reasons: list[str], cmd: str) -> tuple[list[str], list[str]]:
    """(kept, relaxed) reason clauses for an in-container command. A clause without a rule id is KEPT."""
    from . import command_policy as cp

    kept: list[str] = []
    relaxed: list[str] = []
    for r in reasons:
        (relaxed if relaxable(cp.rule_id_of(r), cmd) else kept).append(r)
    return kept, relaxed


_ID_CATEGORY = (("parse-", "unparseable"), ("dyn-", "unparseable"), ("ps-", "unparseable"),
                ("inline-exec", "unparseable"), ("obf-", "obfuscated"), ("remote-exec", "remote-exec"),
                ("net-", "network-exfil"), ("destructive-", "destructive"), ("priv-", "privilege"),
                ("persist-", "persistence"), ("system-", "system"), ("cred-", "credential-access"))
_CATEGORY_RANK = ("unparseable", "destructive", "remote-exec", "obfuscated", "network-exfil", "privilege",
                  "persistence", "system", "credential-access", "none")


def category_of(reasons: list[str]) -> str:
    """The most severe command-policy category among `reasons` (by their rule ids)."""
    from . import command_policy as cp

    cats = []
    for r in reasons:
        rid = cp.rule_id_of(r) or ""
        cats.append(next((c for p, c in _ID_CATEGORY if rid.startswith(p)), "unparseable"))
    return min(cats, key=_CATEGORY_RANK.index) if cats else "none"
