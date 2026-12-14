"""PowerShell and cmd.exe escalation classifiers (the Windows half of :mod:`app.command_policy`).

WHY this exists: ``command_policy`` tokenises shell-style (POSIX). Run against PowerShell it misses the
PowerShell idioms that do the damage — ``[IO.Directory]::Delete(…)``, ``$_.Delete()``, ``& ('Remove-'+'Item')``,
``sal x Remove-Item``, ``Start-Process cmd -ArgumentList '/c rd /s /q …'``, ``iex (… FromBase64String …)`` —
and it chokes on harmless PowerShell (``$r = Invoke-WebRequest …`` looked like a "dynamic command name").

This module parses PowerShell into statements → pipelines → elements (with nested ``( )`` / ``{ }`` / ``$( )``
groups classified recursively), resolves aliases (built-in and ones the script defines), literal variables,
constant string concatenation and ``-EncodedCommand`` payloads, and judges each command by name with the same
category vocabulary as ``command_policy``. Native programs (reg, schtasks, net, netsh, taskkill, git, python …)
go through ``command_policy``'s per-program rules, so the two shells agree. cmd.exe text (``cmd /c …`` from any
shell, or ``run_shell`` on a Windows host without bash) gets its own small lexer (``^`` escapes, ``%VAR%``,
``if`` / ``for … do`` / ``start`` / ``call`` prefixes) feeding the same rules.

Design rule: ordinary pentest / admin work must pass without a prompt (Get-*, Select-*, Test-NetConnection,
Invoke-WebRequest to a host — the SCOPE check judges destinations —, writing files in the working directory,
running python / nmap …). What escalates is specific and named: recursive / forced deletion in any spelling,
dynamic or obfuscated invocation that cannot be read statically, download-and-execute, persistence and
security-control tampering, account / privilege changes, killing processes or services that are not our own
children, and (review tier) access to the OPERATOR host's credential stores. Never raises: an internal error
escalates (``command_policy.classify*`` wrap every entry point).
"""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass, field
from typing import Any

from . import command_policy as cp

__all__ = ["classify_ps_into", "classify_cmd_into", "powershell_args", "native_hook", "credential_hits",
           "PS_WRAP_PREFIX"]

# The exact text openai_adapter's run_powershell builds for the shared gate: f"powershell -Command {cmd}".
PS_WRAP_PREFIX = "powershell -Command "


class _PSParseError(Exception):
    pass


# --------------------------------------------------------------------------------------------------
# Shared per-classification state (stored on the command_policy accumulator so nested shells share it).
# --------------------------------------------------------------------------------------------------
@dataclass
class _State:
    aliases: dict[str, str] = field(default_factory=dict)   # alias (lower) -> canonical command
    vars: dict[str, str] = field(default_factory=dict)      # $name (lower) -> literal string value
    blocks: set[str] = field(default_factory=set)           # $name holding a literal { scriptblock }
    hashes: dict[str, Any] = field(default_factory=dict)    # $name holding a literal @{ hashtable } (group tok)
    children: set[str] = field(default_factory=set)         # $name holding Start-Process -PassThru (own child)
    com_shells: set[str] = field(default_factory=set)       # $name holding WScript.Shell / Shell.Application
    downloads: set[str] = field(default_factory=set)        # basenames of files downloaded in this command


def _state(acc: Any) -> _State:
    st = getattr(acc, "win", None)
    if st is None:
        st = _State()
        acc.win = st
    return st


# --------------------------------------------------------------------------------------------------
# Tables.
# --------------------------------------------------------------------------------------------------
_PS_ALIASES = {
    "ri": "remove-item", "rm": "remove-item", "rmdir": "remove-item", "rd": "remove-item", "del": "remove-item",
    "erase": "remove-item", "iex": "invoke-expression", "saps": "start-process", "start": "start-process",
    "icm": "invoke-command", "sal": "set-alias", "nal": "new-alias", "spps": "stop-process", "kill": "stop-process",
    "spsv": "stop-service", "iwr": "invoke-webrequest", "irm": "invoke-restmethod", "ii": "invoke-item",
    "ac": "add-content", "ni": "new-item", "cpi": "copy-item", "copy": "copy-item", "cp": "copy-item",
    "mi": "move-item", "move": "move-item", "mv": "move-item", "gci": "get-childitem", "ls": "get-childitem",
    "dir": "get-childitem", "gc": "get-content", "cat": "get-content", "type": "get-content",
    "echo": "write-output", "write": "write-output", "sp": "set-itemproperty", "si": "set-item",
    "gcm": "get-command", "ipmo": "import-module", "gwmi": "get-wmiobject", "rwmi": "remove-wmiobject",
    "swmi": "set-wmiinstance", "iwmi": "invoke-wmimethod", "sajb": "start-job", "%": "foreach-object",
    "foreach": "foreach-object", "?": "where-object", "where": "where-object", "clc": "clear-content",
    "tee": "tee-object", "set": "set-variable", "sv": "set-variable", "ihy": "invoke-history", "r": "invoke-history",
    "rjb": "remove-job", "epal": "export-alias", "ipal": "import-alias",
}
_KEYWORDS = frozenset("""if elseif else foreach for while do until switch try catch finally function filter param
return throw break continue exit trap begin process end in class enum using data dynamicparam workflow
parallel sequence inlinescript configuration""".split())
_DELETERS = frozenset({"remove-item"})
# Canonical commands whose renaming via an alias is itself an obfuscation tell.
_DANGEROUS = frozenset("""remove-item invoke-expression start-process invoke-command invoke-item stop-process
stop-service set-mppreference add-mppreference set-executionpolicy format-volume clear-disk new-service
register-scheduledtask set-itemproperty new-itemproperty remove-itemproperty add-localgroupmember new-localuser
restart-computer stop-computer clear-eventlog remove-ciminstance remove-wmiobject invoke-webrequest
invoke-restmethod start-bitstransfer add-type new-object set-alias new-alias invoke-wmimethod invoke-cimmethod
cmd powershell pwsh rundll32 regsvr32 mshta certutil bitsadmin reg schtasks sc net netsh vssadmin wmic format
diskpart bcdedit wevtutil taskkill shutdown cipher""".split())
_SHELLISH = frozenset({"cmd", "powershell", "pwsh", "wscript", "cscript", "mshta", "rundll32", "regsvr32",
                       "msiexec", "bash", "sh", "wsl", "python", "python3", "py", "node", "perl", "ruby", "php",
                       "installutil", "regasm", "regsvcs", "msbuild", "forfiles", "wmic"})
_LOADERS = _SHELLISH | {"start-process", "invoke-item", "start", "call", "explorer"}
_FETCH_CMDS = frozenset({"invoke-webrequest", "invoke-restmethod", "curl", "wget", "start-bitstransfer",
                         "bitsadmin", "certutil", "invoke-command"})
_FETCH_TEXT = re.compile(r"downloadstring|downloaddata|downloadfile|openread|uploadstring|invoke-webrequest|"
                         r"invoke-restmethod|\biwr\b|\birm\b|\bcurl\b|\bwget\b|start-bitstransfer|net\.webclient|"
                         r"httpclient|getstringasync|getasync|xmlhttp|msxml2|winhttp", re.I)
_WRITE_CMDS = frozenset({"set-content", "add-content", "out-file", "new-item", "copy-item", "move-item",
                         "tee-object", "set-item", "export-csv", "export-clixml", "rename-item"})
_PERSIST_PATH = re.compile(r"start\s*menu[\\/]+programs[\\/]+startup|[\\/]startup[\\/]|\$profile\b|"
                           r"profile\.ps1\b|microsoft\.powershell_profile", re.I)
_SYSTEM_WRITE = re.compile(r"(?:^|[\\/'\"])(?:[a-z]:)?[\\/]+(?:windows|program files[^\\/]*|programdata[\\/]+"
                           r"microsoft[\\/]+windows[\\/]+start menu)(?:[\\/]|$)", re.I)
_SPECIAL_DIR = re.compile(r"^\$(?:env:)?(?:userprofile|home|systemroot|windir|systemdrive|programfiles|"
                          r"programdata|appdata|localappdata|homedrive)(?:[\\/]+\*?)?$", re.I)
_REG_PATH = re.compile(r"^(?:hk(?:lm|cu|cr|u|cc)|hkey_[a-z_]+|registry::)", re.I)
_WMI_PERSIST = re.compile(r"__eventfilter|commandlineeventconsumer|activescripteventconsumer|"
                          r"__filtertoconsumerbinding", re.I)
_TYPE_RE = re.compile(r"\[\s*([A-Za-z_`][\w.`]*(?:\[[\w.,\s\[\]`]*\])?)\s*\]")
_VAR_NAME = re.compile(r"[A-Za-z_][\w]*(?::[A-Za-z_][\w]*)?|[_?^$]")
_IDENT = re.compile(r"[A-Za-z_`][\w`]*")
_REDIR = re.compile(r"[1-6*]?(?:>>|>)(?:&[12])?|<")
_NUMBER = re.compile(r"[-+]?\d[\w.]*")
_WS = " \t\f\v\u00a0"
_SQ = "'\u2018\u2019\u201a\u201b"
_DQ = '"\u201c\u201d\u201e'
_WORD_STOP = set(_WS + "\r\n;|&(){},>" + _SQ + _DQ)

# Credential stores of the OPERATOR's host (review tier: legitimate on an authorised target, but this runs here).
_CRED_RULES: tuple[tuple[re.Pattern, str], ...] = (
    (re.compile(r"\breg(?:\.exe)?\s+(?:save|export|copy)\s+[\"']?(?:hklm|hkey_local_machine)[\\/]+"
                r"(?:sam|system|security)\b", re.I), "saves the SAM / SYSTEM / SECURITY registry hive"),
    (re.compile(r"\blsass\b[\s\S]{0,200}?(?:procdump|minidump|comsvcs|createdump|out-minidump|dumpert|nanodump|"
                r"\.dmp\b|-ma\b)|(?:procdump|minidump|comsvcs|createdump|out-minidump|nanodump)[\s\S]{0,200}?"
                r"\blsass\b", re.I), "dumps LSASS process memory"),
    (re.compile(r"\bcomsvcs(?:\.dll)?\W+(?:#24|minidump)", re.I), "dumps process memory via comsvcs.dll MiniDump"),
    (re.compile(r"\bvaultcmd(?:\.exe)?\b", re.I), "reads the Windows Credential Vault (vaultcmd)"),
    (re.compile(r"\bcmdkey(?:\.exe)?\b", re.I), "lists / manages stored Windows credentials (cmdkey)"),
    (re.compile(r"\b(?:mimikatz|invoke-mimikatz|sekurlsa::|lsadump::|kiwi_cmd|safetykatz|pypykatz\s+live)",
                re.I), "runs a credential-dumping tool (mimikatz family)"),
    (re.compile(r"\bntdsutil(?:\.exe)?\b", re.I), "copies the Active Directory database (ntdsutil)"),
    (re.compile(r"harddiskvolumeshadowcopy\d*[\\/]+windows[\\/]+system32[\\/]+config", re.I),
     "copies registry hives out of a volume shadow copy"),
    (re.compile(r"passwordvault|get-storedcredential|\bcred(?:read|enumerate)w?\b", re.I),
     "reads stored Windows credentials"),
    (re.compile(r"protecteddata\]?::unprotect|cryptunprotectdata", re.I), "decrypts DPAPI-protected secrets"),
    (re.compile(r"user data[\\/]+(?:default|profile[^\\/'\"]*)[\\/]+(?:login data|network[\\/]+cookies|cookies)|"
                r"\blogins\.json\b|\bkey[34]\.db\b", re.I), "reads browser saved passwords / cookies"),
)


def credential_hits(text: str, acc: Any) -> None:
    for rx, why in _CRED_RULES:
        if rx.search(text or ""):
            acc.add("credential-access", f"{why} — this runs on the OPERATOR's machine, not the target")


# --------------------------------------------------------------------------------------------------
# PowerShell lexer / parser: statements -> pipelines -> elements (token lists); groups nest.
# --------------------------------------------------------------------------------------------------
@dataclass
class Tok:
    kind: str                 # word | str | var | splat | op | type | member | group | redir
    val: str
    raw: str = ""
    ws: bool = False          # whitespace before this token
    ticks: bool = False       # backtick escapes inside a bareword / member name (obfuscation tell)
    dyn: bool = False         # expandable string / bareword containing $var or $( )
    sub: Any = None           # group: parsed statements; str: list of $( ) group toks
    opener: str = ""          # group opener: ( { $( @( @{ [


def _parse(s: str, i: int, closer: str, depth: int) -> tuple[list, int]:
    if depth > 60:
        raise _PSParseError("nesting too deep")
    n = len(s)
    stmts: list = []
    pipe: list = []
    elem: list = []
    ws = True

    def push(t: Tok) -> None:
        nonlocal ws
        t.ws = ws
        elem.append(t)
        ws = False

    def end_elem() -> None:
        nonlocal elem
        if elem:
            pipe.append(elem)
            elem = []

    def end_pipe() -> None:
        nonlocal pipe
        end_elem()
        if pipe:
            stmts.append(pipe)
            pipe = []

    while i < n:
        c = s[i]
        nxt = s[i + 1] if i + 1 < n else ""
        if closer and c == closer:
            end_pipe()
            return stmts, i + 1
        if c in _WS:
            ws = True
            i += 1
            continue
        if c == "`" and nxt in "\r\n":
            i += 2
            if nxt == "\r" and i < n and s[i] == "\n":
                i += 1
            ws = True
            continue
        if c in "\r\n":
            ws = True
            i += 1
            if not elem and pipe:
                continue  # newline right after `|` continues the pipeline
            end_pipe()
            continue
        if c == "<" and nxt == "#":
            j = s.find("#>", i + 2)
            i = n if j < 0 else j + 2
            ws = True
            continue
        if c == "#" and ws:
            while i < n and s[i] not in "\r\n":
                i += 1
            continue
        if c == ";":
            end_pipe()
            i += 1
            ws = True
            continue
        if c == "|":
            if nxt == "|":
                end_pipe()
                i += 2
            else:
                end_elem()
                i += 1
            ws = True
            continue
        if c == "&":
            if nxt == "&":
                end_pipe()
                i += 2
                ws = True
                continue
            if not elem or (elem[-1].kind == "op" and elem[-1].val in ("=", ",")):
                push(Tok("op", "&"))
                i += 1
                continue
            end_pipe()  # trailing `&` = background job
            i += 1
            ws = True
            continue
        if c in "<>" or (c in "123456*" and nxt == ">" and ws):
            m = _REDIR.match(s, i)
            if m:
                push(Tok("redir", m.group(0)))
                i = m.end()
                ws = True
                continue
        if c in "({" or (c in "$@" and nxt in "({"):
            opener = c if c in "({" else c + nxt
            start = i + len(opener)
            sub, j = _parse(s, start, ")" if opener.endswith("(") else "}", depth + 1)
            push(Tok("group", opener, raw=s[start:j - 1], sub=sub, opener=opener))
            i = j
            continue
        if c == "[":
            m = _TYPE_RE.match(s, i)
            if m and (ws or not elem or elem[-1].kind == "op"):
                name = m.group(1)
                push(Tok("type", name.replace("`", "").lower(), raw=name, ticks="`" in name))
                i = m.end()
                continue
            sub, j = _parse(s, i + 1, "]", depth + 1)
            push(Tok("group", "[", raw=s[i + 1:j - 1], sub=sub, opener="["))
            i = j
            continue
        if c in ")}]":
            raise _PSParseError("unbalanced bracket")
        if c in _SQ:
            j, buf = i + 1, []
            while True:
                if j >= n:
                    raise _PSParseError("unbalanced quotes")
                ch = s[j]
                if ch in _SQ:
                    if j + 1 < n and s[j + 1] in _SQ:
                        buf.append("'")
                        j += 2
                        continue
                    break
                buf.append(ch)
                j += 1
            v = "".join(buf)
            push(Tok("str", v, raw=v))
            i = j + 1
            continue
        if c in _DQ:
            j, buf, subs, dyn = i + 1, [], [], False
            while True:
                if j >= n:
                    raise _PSParseError("unbalanced quotes")
                ch = s[j]
                if ch == "`" and j + 1 < n:
                    buf.append(s[j + 1])
                    j += 2
                    continue
                if ch in _DQ:
                    if j + 1 < n and s[j + 1] in _DQ:
                        buf.append('"')
                        j += 2
                        continue
                    break
                if ch == "$" and j + 1 < n and s[j + 1] == "(":
                    sub, k = _parse(s, j + 2, ")", depth + 1)
                    subs.append(Tok("group", "$(", raw=s[j + 2:k - 1], sub=sub, opener="$("))
                    buf.append(s[j:k])
                    dyn = True
                    j = k
                    continue
                if ch == "$" and j + 1 < n and (s[j + 1].isalnum() or s[j + 1] in "_{"):
                    dyn = True
                buf.append(ch)
                j += 1
            push(Tok("str", "".join(buf), raw=s[i + 1:j], dyn=dyn, sub=subs))
            i = j + 1
            continue
        if c == "@" and nxt in "'\"":
            end_pat = "\n" + nxt + "@"
            j = s.find(end_pat, i + 2)
            if j < 0:
                raise _PSParseError("unterminated here-string")
            body = s[i + 2:j].lstrip(" \t").lstrip("\r\n").rstrip("\r")
            subs = []
            if nxt == '"':
                for m in re.finditer(r"\$\(", body):
                    try:
                        sub, k = _parse(body, m.end(), ")", depth + 1)
                        subs.append(Tok("group", "$(", raw=body[m.end():k - 1], sub=sub, opener="$("))
                    except _PSParseError:
                        pass
            push(Tok("str", body, raw=body, dyn=nxt == '"' and "$" in body, sub=subs))
            i = j + len(end_pat)
            continue
        if c == "$" or (c == "@" and (nxt.isalnum() or nxt == "_")):
            if c == "$" and nxt == "{":
                j = s.find("}", i + 2)
                if j < 0:
                    raise _PSParseError("unbalanced ${")
                push(Tok("var", s[i + 2:j].lower()))
                i = j + 1
                continue
            m = _VAR_NAME.match(s, i + 1)
            if m:
                j = m.end()
                if c == "$" and j < n and s[j] in "\\/":  # argument-mode path: $env:TEMP\a.exe
                    while j < n and s[j] not in _WORD_STOP and not (closer and s[j] == closer):
                        j += 1
                    push(Tok("word", s[i:j], raw=s[i:j], dyn=True))
                    i = j
                    continue
                push(Tok("var" if c == "$" else "splat", m.group(0).lower()))
                i = m.end()
                continue
        if c == ":" and nxt == ":":
            m = _IDENT.match(s, i + 2)
            name = m.group(0) if m else ""
            push(Tok("member", "::" + name.replace("`", "").lower(), raw=name, ticks="`" in name))
            i = m.end() if m else i + 2
            continue
        if c == "." and not ws and elem and elem[-1].kind in ("var", "group", "str", "type", "member"):
            if nxt in _SQ + _DQ:  # $x.'Delete'() — a quoted member name
                q = nxt
                j = s.find(q, i + 2)
                if j < 0:
                    raise _PSParseError("unbalanced quotes")
                name = s[i + 2:j]
                push(Tok("member", "." + name.lower(), raw=name, ticks=True))
                i = j + 1
                continue
            if nxt in "$(":
                push(Tok("member", ".<dynamic>", raw=nxt))
                i += 1
                continue
            m = _IDENT.match(s, i + 1)
            if m:
                name = m.group(0)
                push(Tok("member", "." + name.replace("`", "").lower(), raw=name, ticks="`" in name))
                i = m.end()
                continue
        if c == "." and not elem and (nxt in _WS or nxt in "&$('\"" or nxt == ""):
            push(Tok("op", "."))  # dot-source
            i += 1
            continue
        if c == ",":
            push(Tok("op", ","))
            i += 1
            ws = True
            continue
        if c == "=" and nxt != "=":
            push(Tok("op", "="))
            i += 1
            ws = True
            continue
        if c in "+-*/%" and nxt == "=" and ws:
            push(Tok("op", "="))
            i += 2
            ws = True
            continue
        if c == "+" and (nxt in _WS or nxt in "'\"$(" or nxt == ""):
            push(Tok("op", "+"))
            i += 1
            ws = True
            continue
        # bareword
        j, buf, ticks = i, [], False
        while j < n:
            ch = s[j]
            if ch == "`":
                if j + 1 < n and s[j + 1] not in "\r\n":
                    buf.append(s[j + 1])
                    ticks = True
                    j += 2
                    continue
                break
            if closer and ch == closer:
                break
            if ch in _WORD_STOP:
                break
            if ch == "=" and not elem and buf and re.fullmatch(r"[A-Za-z_]\w*", "".join(buf)):
                break  # hashtable key:  @{Name='x'}
            buf.append(ch)
            j += 1
        if j == i:
            i += 1  # stray character
            continue
        w = "".join(buf)
        push(Tok("word", w, raw=s[i:j], ticks=ticks, dyn=bool(re.search(r"\$[\w{(]", w))))
        i = j
    if closer:
        raise _PSParseError(f"missing '{closer}'")
    end_pipe()
    return stmts, i


# --------------------------------------------------------------------------------------------------
# Literal resolution.
# --------------------------------------------------------------------------------------------------
_STR_VAR = re.compile(r"\$\{([^}]+)\}|\$([A-Za-z_][\w]*(?::[A-Za-z_][\w]*)?)")


def _expand(text: str, st: _State) -> str | None:
    if "$(" in text:
        return None
    ok = True

    def rep(m: re.Match) -> str:
        nonlocal ok
        name = (m.group(1) or m.group(2)).lower()
        if name in st.vars:
            return st.vars[name]
        ok = False
        return m.group(0)

    out = _STR_VAR.sub(rep, text)
    return out if ok else None


def _lit(t: Tok, st: _State) -> str | None:
    if t.kind == "word":
        return _expand(t.val, st) if t.dyn else t.val
    if t.kind == "str":
        return _expand(t.val, st) if t.dyn else t.val
    if t.kind == "var":
        return st.vars.get(t.val)
    if t.kind == "group" and t.opener == "(":
        return _fold(t, st)[0]
    return None


def _lit_path(t: Tok, st: _State) -> str | None:
    """A literal, or a path whose DIRECTORY is dynamic but whose file name is literal ($env:TEMP\\a.exe) —
    the file name is what decides what runs / what was downloaded."""
    v = _lit(t, st)
    if v is not None:
        return v
    if t.kind in ("word", "str") and re.search(r"[\\/]", t.val):
        tail = re.split(r"[\\/]", t.val)[-1]
        if tail and "$" not in tail and "(" not in tail:
            return t.val
    return None


def _tokstr(t: Tok, st: _State) -> str:
    v = _lit(t, st)
    if v is not None:
        return v
    return ("$" + t.val) if t.kind == "var" else t.val


def _fold(g: Tok, st: _State) -> tuple[str | None, bool]:
    """Constant-fold ``('Remove-'+'Item')`` → ('Remove-Item', concatenated?)."""
    sub = g.sub or []
    if len(sub) != 1 or len(sub[0]) != 1:
        return None, False
    toks = sub[0][0]
    if not toks:
        return None, False
    parts: list[str] = []
    for k, t in enumerate(toks):
        if k % 2 == 1:
            if not (t.kind == "op" and t.val == "+"):
                return None, False
            continue
        if t.kind not in ("str", "var", "group", "word"):
            return None, False
        v = _lit(t, st)
        if v is None:
            return None, False
        parts.append(v)
    if len(toks) % 2 == 0:
        return None, False
    return "".join(parts), len(parts) > 1


def _canon(name: str, st: _State) -> str:
    low = name.strip().lower()
    if "\\" in low and not re.match(r"^[a-z]:|^\.|^\\\\", low):
        low = low.rsplit("\\", 1)[-1]  # module-qualified: Microsoft.PowerShell.Management\Remove-Item
    if low in st.aliases:
        return st.aliases[low]
    if low in _PS_ALIASES:
        return _PS_ALIASES[low]
    if re.search(r"[\\/]", low) or re.search(r"\.(exe|com|bat|cmd)$", low):
        return cp._base(low)
    return low


def _basename(p: str) -> str:
    p = p.strip().strip("'\"").rstrip("\\/")
    p = p.split(",", 1)[0]  # rundll32 file.dll,Entry
    return re.split(r"[\\/]", p)[-1].lower()


def _params(toks: list[Tok], st: _State) -> tuple[dict[str, list[Tok]], list[list[Tok]]]:
    """Split command arguments into {param(lower, no dash): [value toks]} and positional values. A value may be
    a comma list (tok , tok , tok). Switch-like params (no value follows / next is another param) map to []."""
    named: dict[str, list[Tok]] = {}
    pos: list[list[Tok]] = []
    k = 0

    def take(k: int) -> tuple[list[Tok], int]:
        vals = [toks[k]]
        k += 1
        while k + 1 < len(toks) and toks[k].kind == "op" and toks[k].val == ",":
            vals.append(toks[k + 1])
            k += 2
        return vals, k

    while k < len(toks):
        t = toks[k]
        if t.kind == "word" and t.val.startswith("-") and len(t.val) > 1 and not _NUMBER.fullmatch(t.val):
            name, _, inline = t.val[1:].partition(":")
            name = name.lower()
            if inline:
                named[name] = [Tok("word", inline)]
                k += 1
                continue
            nt = toks[k + 1] if k + 1 < len(toks) else None
            if nt is None or (nt.kind == "word" and nt.val.startswith("-") and not _NUMBER.fullmatch(nt.val)):
                named[name] = []
                k += 1
                continue
            vals, k = take(k + 1)
            named[name] = vals
            continue
        if t.kind == "op":
            k += 1
            continue
        vals, k = take(k)
        pos.append(vals)
    return named, pos


def _param(named: dict[str, list[Tok]], full: str, min_len: int = 1, *aliases: str) -> list[Tok] | None:
    for p, v in named.items():
        if p in aliases or (len(p) >= min_len and full.startswith(p)):
            return v
    return None


def _argv(toks: list[Tok], st: _State) -> list[str]:
    out: list[str] = []
    for t in toks:
        if t.kind == "member" and out:
            out[-1] += t.val
            continue
        if t.kind == "op":
            if t.val == ",":
                continue
            out.append(t.val)
            continue
        if t.kind == "group":
            out.append("__BLOCK__" if t.opener == "{" else "__SUBST__")
            continue
        if t.kind == "type":
            out.append(f"[{t.val}]")
            continue
        if t.kind in ("var", "splat"):
            v = st.vars.get(t.val) if t.kind == "var" else None
            out.append(v if v is not None else ("$" if t.kind == "var" else "@") + t.val)
            continue
        v = _lit(t, st)
        out.append(v if v is not None else t.val)
    return out


def _expand_splats(toks: list[Tok], st: _State) -> tuple[list[Tok], bool]:
    """Replace @name splats of literal hashtables with -Key value toks. Returns (toks, all_resolved)."""
    out: list[Tok] = []
    ok = True
    for t in toks:
        if t.kind != "splat":
            out.append(t)
            continue
        g = st.hashes.get(t.val)
        if g is None:
            ok = False
            out.append(t)
            continue
        for pipe in g.sub or []:
            for el in pipe:
                if len(el) >= 3 and el[0].kind in ("word", "str") and el[1].kind == "op" and el[1].val == "=":
                    out.append(Tok("word", "-" + el[0].val))
                    rhs = el[2:]
                    if not (len(rhs) == 1 and rhs[0].kind == "var" and rhs[0].val in ("true", "false")):
                        out.extend(rhs)
    return out, ok


# --------------------------------------------------------------------------------------------------
# PowerShell classification.
# --------------------------------------------------------------------------------------------------
def classify_ps_into(text: str, acc: Any, depth: int = 0) -> None:
    """Classify PowerShell source ``text`` into the command_policy accumulator ``acc``."""
    if depth > cp._MAX_DEPTH:
        acc.add("unparseable", "command nesting too deep to inspect")
        return
    st = _state(acc)
    text = text or ""
    try:
        stmts, _ = _parse(text, 0, "", 0)
    except _PSParseError as exc:
        acc.add("unparseable", f"PowerShell command could not be parsed safely ({exc})")
        return
    except RecursionError:
        acc.add("unparseable", "PowerShell command nesting too deep to inspect")
        return
    credential_hits(text, acc)
    if _WMI_PERSIST.search(text):
        acc.add("persistence", "creates a permanent WMI event subscription (persistence)")
    if cp._IEX_DOWNLOAD.search(text):
        acc.add("remote-exec", "Invoke-Expression of downloaded content (download cradle)")
    _stmts(stmts, acc, st, depth)


def classify_wrapped_into(rest: str, acc: Any, depth: int = 0) -> None:
    """The text after ``powershell -Command ``. run_powershell passes raw PowerShell; a shell user writes
    ``powershell -Command "…"`` whose quotes the Windows command line strips — a lone string literal as the
    whole command is that quoted form, so its CONTENT is what runs."""
    try:
        stmts, _ = _parse(rest or "", 0, "", 0)
    except (_PSParseError, RecursionError):
        stmts = None
    if stmts and len(stmts) == 1 and len(stmts[0]) == 1 and len(stmts[0][0]) == 1 \
            and stmts[0][0][0].kind == "str":
        classify_ps_into(stmts[0][0][0].val, acc, depth)
        return
    classify_ps_into(rest, acc, depth)


def _stmts(stmts: list, acc: Any, st: _State, depth: int) -> None:
    for pipe in stmts:
        fetch = False
        for idx, elem in enumerate(pipe):
            _elem(elem, acc, st, depth, piped=idx > 0, from_fetch=fetch)
            fetch = fetch or _is_fetch(elem, st)


def _is_fetch(elem: list[Tok], st: _State) -> bool:
    for t in elem:
        if t.kind == "word" and _canon(t.val, st) in _FETCH_CMDS:
            return True
        if t.kind == "member" and t.val.lstrip(".:") in ("downloadstring", "downloaddata", "openread",
                                                         "getstringasync", "readasstringasync"):
            return True
        if t.kind == "group" and _FETCH_TEXT.search(t.raw or ""):
            return True
    return False


def _groups(elem: list[Tok], acc: Any, st: _State, depth: int) -> None:
    for t in elem:
        if t.kind == "group":
            _stmts(t.sub or [], acc, st, depth + 1)
        elif t.kind == "str" and t.sub:
            for g in t.sub:
                _stmts(g.sub or [], acc, st, depth + 1)


def _elem(elem: list[Tok], acc: Any, st: _State, depth: int, *, piped: bool, from_fetch: bool) -> None:
    if depth > cp._MAX_DEPTH:
        acc.add("unparseable", "command nesting too deep to inspect")
        return
    # redirections: `> target` — judge the target path, drop both tokens
    toks: list[Tok] = []
    k = 0
    while k < len(elem):
        t = elem[k]
        if t.kind == "redir":
            if not re.search(r"&[12]$", t.val) and k + 1 < len(elem):
                tgt = _lit(elem[k + 1], st) or ""
                _write_target(tgt, "redirection", acc)
                k += 2
                continue
            k += 1
            continue
        toks.append(t)
        k += 1
    if not toks:
        return
    # assignment:  $x = …   [type]$x = …   $x.Prop = …
    eq = next((k for k, t in enumerate(toks) if t.kind == "op" and t.val == "="), None)
    if eq is not None and eq > 0 and all(t.kind in ("var", "type", "member", "group") for t in toks[:eq]) \
            and any(t.kind == "var" for t in toks[:eq]):
        lhs = next(t for t in toks[:eq] if t.kind == "var")
        rhs = toks[eq + 1:]
        _assign(lhs.val if toks[eq - 1].kind == "var" else "", rhs, acc, st, depth, piped, from_fetch)
        return
    _groups(toks, acc, st, depth)
    _members(toks, acc, st, depth)
    first = toks[0]
    if first.kind == "op" and first.val in ("&", "."):
        if len(toks) < 2:
            return
        target = toks[1]
        args = toks[2:]
        if target.kind == "group" and target.opener == "{":
            return  # & { … } — the block was classified above
        if target.kind == "var" and target.val in st.blocks:
            return
        name, obf = None, False
        if target.kind == "group" and target.opener == "(":
            name, obf = _fold(target, st)
            if name is None:
                name = _gcm_target(target, st)
        else:
            name = _lit_path(target, st)
            obf = target.ticks
        if name is None:
            acc.add("unparseable", f"invokes a command whose name cannot be read statically "
                                   f"({first.val} {(target.raw or target.val)[:40]})")
            return
        if obf:
            acc.add("obfuscated", f"builds the command name at run time ({name})")
        _command(name, args, acc, st, depth, piped, from_fetch, raw_name=name)
        return
    if first.kind == "word" and not first.val.startswith("-") and not _NUMBER.fullmatch(first.val):
        if first.val.lower() in _KEYWORDS:
            return  # its ( ) / { } groups were classified above
        if first.ticks:
            acc.add("obfuscated", f"backtick-escaped command name ({first.raw[:40]})")
        if first.dyn:
            name = _lit_path(first, st)
            if name is None:
                acc.add("unparseable", f"dynamic command name ({first.val[:40]}) cannot be inspected")
                return
        else:
            name = first.val
        _command(name, toks[1:], acc, st, depth, piped, from_fetch, raw_name=name)
        return
    # expression mode (string / variable / group / type first): members + groups judged above


def _gcm_target(g: Tok, st: _State) -> str | None:
    """& (Get-Command Remove-Item) / & (gcm Remove-Item) → 'Remove-Item' (wildcards stay unresolved)."""
    sub = g.sub or []
    if len(sub) != 1 or len(sub[0]) != 1:
        return None
    el = sub[0][0]
    if len(el) >= 2 and el[0].kind == "word" and _canon(el[0].val, st) == "get-command":
        named, pos = _params(el[1:], st)
        v = _param(named, "name", 1) or (pos[0] if pos else None)
        if v and len(v) == 1:
            s = _lit(v[0], st)
            if s and not re.search(r"[*?\[]", s):
                return s
    return None


def _assign(name: str, rhs: list[Tok], acc: Any, st: _State, depth: int, piped: bool, from_fetch: bool) -> None:
    if name:
        st.vars.pop(name, None)
        st.blocks.discard(name)
        st.hashes.pop(name, None)
    if not rhs:
        return
    if name and len(rhs) == 1:
        t = rhs[0]
        if t.kind == "group" and t.opener == "{":
            st.blocks.add(name)
        elif t.kind == "group" and t.opener == "@{":
            st.hashes[name] = t
        else:
            v = _lit(t, st)
            if v is not None and t.kind in ("str", "word", "var", "group"):
                st.vars[name] = v
    elif name and len(rhs) % 2 == 1 and all(t.kind == "op" and t.val == "+" for t in rhs[1::2]):
        v, _ = _fold(Tok("group", "(", sub=[[rhs]], opener="("), st)
        if v is not None:
            st.vars[name] = v
    text = " ".join(t.raw or t.val for t in rhs)
    if name and rhs[0].kind == "word" and _canon(rhs[0].val, st) == "start-process" and \
            re.search(r"(?:^|\s)-pa\w*", text, re.I):
        st.children.add(name)
    if name and re.search(r"wscript\.shell|shell\.application|mmc20\.application|shellbrowserwindow", text, re.I):
        st.com_shells.add(name)
    _elem(rhs, acc, st, depth, piped=piped, from_fetch=from_fetch)


def _members(toks: list[Tok], acc: Any, st: _State, depth: int) -> None:
    """.NET / COM method calls: [IO.Directory]::Delete(…), $_.Delete(), $p.Kill(), [scriptblock]::Create(…) …"""
    for k, t in enumerate(toks):
        if t.kind != "member":
            continue
        name = t.val.lstrip(".:")
        static = t.val.startswith("::")
        recv = toks[k - 1] if k > 0 else None
        call = k + 1 < len(toks) and toks[k + 1].kind == "group" and toks[k + 1].opener == "("
        arg = toks[k + 1] if call else None
        rtype = recv.val if recv is not None and recv.kind == "type" else ""
        if t.ticks and call:
            acc.add("obfuscated", f"method name hidden with quotes / backticks (.{t.raw[:30]})")
        if name == "<dynamic>":
            acc.add("unparseable", "calls a method whose name cannot be read statically")
            continue
        if not call:
            continue
        if name.startswith("delete"):
            if name.startswith(("deletesubkey", "deletevalue")):
                acc.add("system", f"deletes registry keys / values via .NET (.{t.raw})")
            elif static and re.search(r"(?:^|\.)(?:file|directory|filesystem)$", rtype):
                acc.add("destructive", f"deletes files / directories via .NET ([{rtype}]::{t.raw})")
            else:
                acc.add("destructive", f"calls .{t.raw}() — deletes the object (file, directory, shadow copy …)")
        elif name in ("kill",):
            if not (recv is not None and recv.kind == "var" and recv.val in st.children):
                acc.add("destructive", "kills a process via .Kill() that this command did not start")
        elif static and name == "create" and rtype.endswith("scriptblock"):
            v = _single_literal(arg, st)
            if v is None:
                acc.add("unparseable", "builds a script block from a dynamic string ([scriptblock]::Create)")
            else:
                classify_ps_into(v, acc, depth + 1)
        elif name in ("invokescript", "newscriptblock", "expandstring"):
            acc.add("unparseable", f"dynamic script execution via $ExecutionContext (.{t.raw})")
        elif name in ("invoke", "invokereturnasis", "begininvoke"):
            if recv is not None and recv.kind == "var" and recv.val in st.blocks:
                continue
            if rtype == "powershell" or (recv is not None and recv.kind in ("group", "member", "var")):
                acc.add("unparseable", f"invokes a script block / method that cannot be read statically "
                                       f"(.{t.raw}())")
        elif name in ("addscript", "addcommand"):
            v = _single_literal(arg, st)
            if v is None:
                acc.add("unparseable", "adds a dynamic script to a PowerShell runspace")
            else:
                (classify_ps_into(v, acc, depth + 1) if name == "addscript" else
                 _command(v, [], acc, st, depth + 1, False, False, raw_name=v))
        elif static and name == "start" and rtype.endswith("process"):
            vals = _literal_list(arg, st)
            if vals is None or not vals:
                acc.add("unparseable", "starts a process whose command cannot be read statically "
                                       "([Diagnostics.Process]::Start)")
            else:
                _native_line(vals[0], " ".join(vals[1:]), acc, st, depth + 1)
        elif static and name in ("load", "loadfrom", "loadfile", "unsafeloadfrom") and "assembly" in rtype:
            acc.add("unparseable", f"reflectively loads a .NET assembly ([{rtype}]::{t.raw})")
        elif name == "downloadfile":
            vals = _literal_list(arg, st)
            if vals and len(vals) >= 2:
                st.downloads.add(_basename(vals[1]))
        elif name in ("run", "exec", "shellexecute") and recv is not None and (
                (recv.kind == "var" and recv.val in st.com_shells)
                or (recv.kind == "group" and re.search(r"wscript\.shell|shell\.application", recv.raw, re.I))):
            v = _single_literal(arg, st, first_only=True)
            if v is None:
                acc.add("unparseable", f"COM shell .{t.raw}() of a command that cannot be read statically")
            else:
                classify_cmd_into(v, acc, depth + 1)
        elif name == "create" and recv is not None and re.search(r"win32_process", recv.raw or recv.val, re.I):
            v = _single_literal(arg, st, first_only=True)
            if v is None:
                acc.add("unparseable", "WMI Win32_Process.Create of a command that cannot be read statically")
            else:
                classify_cmd_into(v, acc, depth + 1)


def _literal_list(g: Tok | None, st: _State) -> list[str] | None:
    """('a', 'b', $lit) → ['a', 'b', …]; None when any element is not a literal."""
    if g is None or not g.sub:
        return [] if g is not None else None
    if len(g.sub) != 1 or len(g.sub[0]) != 1:
        return None
    out: list[str] = []
    for t in g.sub[0][0]:
        if t.kind == "op" and t.val == ",":
            continue
        v = _lit(t, st)
        if v is None:
            return None
        out.append(v)
    return out


def _single_literal(g: Tok | None, st: _State, first_only: bool = False) -> str | None:
    vals = _literal_list(g, st)
    if not vals:
        return None
    if first_only or len(vals) == 1:
        return vals[0]
    return None


def _write_target(path: str, how: str, acc: Any) -> None:
    if not path:
        return
    if _PERSIST_PATH.search(path):
        acc.add("persistence", f"writes into a startup folder / PowerShell profile ({how}: {path[:60]})")
    elif _SYSTEM_WRITE.search(path):
        acc.add("system", f"writes into a Windows system path ({how}: {path[:60]})")


def _ctx(depth: int, piped: bool, from_fetch: bool) -> dict:
    return {"depth": depth, "platform": "win32", "piped": piped, "piped_from_fetch": from_fetch,
            "subst_fetch": False}


def _command(name: str, args: list[Tok], acc: Any, st: _State, depth: int, piped: bool, from_fetch: bool,
             *, raw_name: str) -> None:
    canon = _canon(name, st)
    args, splat_ok = _expand_splats(args, st)
    if not splat_ok and canon in _DANGEROUS:
        acc.add("unparseable", f"{canon} with splatted parameters that cannot be read statically")
    if _basename(raw_name) in st.downloads:
        acc.add("remote-exec", f"runs a file this command downloaded ({_basename(raw_name)})")
    named, pos = _params(args, st)
    argv = _argv(args, st)
    if canon in _LOADERS:
        for a in argv:
            if _basename(a) in st.downloads:
                acc.add("remote-exec", f"runs a file this command downloaded ({_basename(a)})")
    if canon in _DELETERS:
        _ps_remove(canon, named, pos, argv, acc, st, piped)
        return
    if canon == "invoke-expression":
        _ps_iex(args, named, pos, acc, st, depth, piped, from_fetch)
        return
    if canon == "start-process":
        _ps_start_process(named, pos, acc, st, depth)
        return
    if canon in ("set-alias", "new-alias"):
        _ps_alias(named, pos, acc, st)
        return
    if canon in ("invoke-command", "start-job", "start-threadjob"):
        sb = _param(named, "scriptblock", 1)
        if sb and len(sb) == 1 and sb[0].kind == "var" and sb[0].val not in st.blocks:
            acc.add("unparseable", f"{canon} -ScriptBlock from a variable that cannot be read statically")
        return
    if canon in ("stop-process", "spps"):
        refs = [t for t in args if t.kind == "var"]
        if refs and all(t.val in st.children for t in refs):
            return  # stopping a process this command started (-PassThru)
        if any(a.lower() in ("$pid",) for a in argv):
            return
        cp._classify_argv(["stop-process"] + argv, acc, _ctx(depth, piped, from_fetch))
        return
    if canon == "set-executionpolicy":
        scope = _param(named, "scope", 1)
        if scope and _lit(scope[0], st) and _lit(scope[0], st).lower() == "process":
            return  # process-scoped: affects only this throwaway shell
        acc.add("privilege", "changes the PowerShell execution policy (Set-ExecutionPolicy)")
        return
    if canon == "add-type":
        if _param(named, "typedefinition", 1) is not None or _param(named, "memberdefinition", 1) is not None \
                or (pos and _param(named, "assemblyname", 2) is None and _param(named, "path", 2) is None
                    and _param(named, "literalpath", 2) is None):
            acc.add("unparseable", "compiles inline .NET code (Add-Type) that is not inspected")
        return
    if canon in ("invoke-webrequest", "invoke-restmethod"):
        out = _param(named, "outfile", 2)
        if out:
            v = _lit_path(out[0], st)
            if v:
                st.downloads.add(_basename(v))
        return
    if canon == "start-bitstransfer":
        dst = _param(named, "destination", 1) or (pos[1] if len(pos) > 1 else None)
        if dst:
            v = _lit_path(dst[0], st)
            if v:
                st.downloads.add(_basename(v))
        return
    if canon in ("new-item", "set-item") and any(a.lower().startswith("alias:") for a in argv):
        acc.add("obfuscated", "defines an alias through the Alias: drive")
        return
    if canon in ("remove-ciminstance", "remove-wmiobject"):
        acc.add("destructive", f"deletes WMI / CIM objects ({canon}) — e.g. volume shadow copies")
        return
    if canon == "clear-recyclebin":
        acc.add("destructive", "empties the recycle bin (Clear-RecycleBin)")
        return
    if canon == "clear-content":
        tgt = cp._is_system_target([a for a in argv if not a.startswith("-")])
        if tgt:
            acc.add("destructive", f"clears file contents on a system / wildcard path ({tgt})")
        return
    if canon in ("restart-service", "suspend-service"):
        acc.add("system", f"restarts / suspends a service ({canon})")
        return
    if canon in ("remove-eventlog", "limit-eventlog"):
        acc.add("destructive", f"removes / changes event logs ({canon})")
        return
    if canon in ("set-netfirewallprofile", "disable-netfirewallrule", "remove-netfirewallrule",
                 "new-netfirewallrule", "set-netfirewallrule"):
        acc.add("system", f"changes the Windows firewall ({canon})")
        return
    if canon in ("enable-localuser", "add-adgroupmember", "new-aduser", "set-adaccountpassword",
                 "remove-localgroupmember", "disable-localuser", "set-localgroup", "new-localgroup"):
        acc.add("privilege", f"account / group change ({canon})")
        return
    if canon in ("set-wmiinstance", "new-ciminstance", "invoke-wmimethod", "invoke-cimmethod"):
        text = " ".join(argv)
        if re.search(r"win32_process", text, re.I) and re.search(r"\bcreate\b", text, re.I):
            lits = [_lit(t, st) for t in args if t.kind == "str"]
            lits = [x for x in lits if x and " " in x or (x and not x.lower().startswith(("win32_", "create")))]
            if not lits:
                acc.add("unparseable", "WMI Win32_Process create of a command that cannot be read statically")
            for x in lits:
                classify_cmd_into(x, acc, depth + 1)
        if any(t.kind == "group" and t.opener == "@{" and re.search(r"commandline", t.raw, re.I) for t in args):
            for t in args:
                if t.kind == "group" and t.opener == "@{":
                    m = re.search(r"commandline\s*=\s*(['\"])(.*?)\1", t.raw, re.I | re.S)
                    if m:
                        classify_cmd_into(m.group(2), acc, depth + 1)
                    else:
                        acc.add("unparseable", "WMI process create of a command that cannot be read statically")
        return
    if canon in _WRITE_CMDS:
        for a in argv:
            _write_target(a, canon, acc)
        if canon in ("new-item", "set-item", "copy-item", "move-item") and any(_REG_PATH.match(a) for a in argv):
            joined = " ".join(argv)
            acc.add("persistence" if cp._REG_PERSIST.search(joined) else "system",
                    f"modifies the Windows registry ({canon})")
        return
    if canon in ("powershell", "pwsh"):
        powershell_args(argv, acc, depth + 1, from_fetch)
        return
    if canon == "cmd":
        _cmd_switch_text(argv, acc, depth)
        return
    # everything else: the shared per-program rules (natives and the cmdlets command_policy knows)
    low = name.strip().lower()
    first = canon if (low in st.aliases or low in _PS_ALIASES) else _static_name(name)
    cp._classify_argv([first] + argv, acc, _ctx(depth, piped, from_fetch))


def _ps_remove(canon: str, named: dict, pos: list, argv: list[str], acc: Any, st: _State, piped: bool) -> None:
    if _param(named, "whatif", 2) is not None:
        return  # dry run
    paths = [_tokstr(t, st) for vals in pos for t in vals]
    for p, vals in named.items():
        if p in ("lp", "pspath") or (len(p) >= 2 and ("path".startswith(p) or "literalpath".startswith(p))):
            paths.extend(_tokstr(t, st) for t in vals)
    if any(_REG_PATH.match(p or "") for p in paths):
        acc.add("system", "deletes registry keys (Remove-Item on a registry path)")
    recurse = _param(named, "recurse", 1) is not None or any(a.lower() == "/s" for a in argv)
    force = _param(named, "force", 2) is not None
    if recurse:
        acc.add("destructive", "recursive delete (Remove-Item -Recurse)")
    if force:
        acc.add("destructive", "forced delete (Remove-Item -Force)")
    tgt = cp._is_system_target([p for p in paths if p]) or next(
        (p for p in paths if p and _SPECIAL_DIR.match(p.strip())), None)
    if tgt:
        acc.add("destructive", f"delete targeting a system / home / wildcard path ({tgt})")
    if piped:
        acc.add("destructive", "bulk delete of piped input (Remove-Item)")


def _ps_iex(args: list[Tok], named: dict, pos: list, acc: Any, st: _State, depth: int, piped: bool,
            from_fetch: bool) -> None:
    vals = _param(named, "command", 1) or (pos[0] if pos else None)
    if not vals:
        if piped:
            if from_fetch:
                acc.add("remote-exec", "pipes downloaded content into Invoke-Expression (download cradle)")
            else:
                acc.add("unparseable", "Invoke-Expression of piped input that cannot be read statically")
        return
    t = vals[0]
    v = _lit(t, st)
    if v is not None and len(vals) == 1:
        classify_ps_into(v, acc, depth + 1)
        return
    raw = " ".join(x.raw or x.val for x in vals)
    if from_fetch or _FETCH_TEXT.search(raw) or any(_FETCH_TEXT.search(g.raw or "") for g in vals
                                                   if g.kind == "group"):
        acc.add("remote-exec", "Invoke-Expression of downloaded content (download cradle)")
    else:
        acc.add("unparseable", "Invoke-Expression of a value that cannot be read statically")
    for m in re.finditer(r"frombase64string\s*\(\s*['\"]([A-Za-z0-9+/=\s]+)['\"]", raw, re.I):
        inner = _b64_text(m.group(1))
        if inner:
            acc.add("obfuscated", "executes base64-encoded PowerShell")
            classify_ps_into(inner, acc, depth + 1)


def _b64_text(payload: str) -> str | None:
    try:
        b = base64.b64decode(re.sub(r"\s+", "", payload), validate=True)
    except (binascii.Error, ValueError):
        return None
    for enc in ("utf-16-le", "utf-8"):
        try:
            s = b.decode(enc)
        except UnicodeDecodeError:
            continue
        if s and all(ch.isprintable() or ch in "\r\n\t" for ch in s):
            return s
    return None


def _ps_alias(named: dict, pos: list, acc: Any, st: _State) -> None:
    nm = _param(named, "name", 1) or (pos[0] if pos else None)
    val = _param(named, "value", 1) or (pos[1] if len(pos) > 1 else None)
    name = _lit(nm[0], st) if nm else None
    target = _lit(val[0], st) if val else None
    if not name or not target:
        acc.add("unparseable", "defines an alias whose name / target cannot be read statically")
        return
    canon = _canon(target, st)
    st.aliases[name.lower()] = canon
    if canon in _DANGEROUS:
        acc.add("obfuscated", f"defines alias '{name}' for {target} (renames a dangerous command)")


def _ps_start_process(named: dict, pos: list, acc: Any, st: _State, depth: int) -> None:
    verb = _param(named, "verb", 1)
    if verb and any((_lit(t, st) or "").lower() == "runas" for t in verb):
        acc.add("privilege", "Start-Process -Verb RunAs (elevation)")
    if _param(named, "credential", 1) is not None:
        acc.add("privilege", "starts a process as another user (Start-Process -Credential)")
    fp = _param(named, "filepath", 1, "path", "pspath") or (pos[0] if pos else None)
    al = _param(named, "argumentlist", 1, "args") or (pos[1] if len(pos) > 1 else None)
    prog = _lit_path(fp[0], st) if fp else None
    if prog is None:
        acc.add("unparseable", "Start-Process of a program that cannot be read statically")
        return
    parts = [_lit(t, st) for t in (al or [])]
    base = _canon(prog, st)
    if any(p is None for p in parts):
        if base in _SHELLISH:
            acc.add("unparseable", f"Start-Process {base} with arguments that cannot be read statically")
        return
    _native_line(prog, " ".join(p for p in parts if p is not None), acc, st, depth + 1)


def _native_line(prog: str, argstr: str, acc: Any, st: _State, depth: int) -> None:
    """A program + Windows command-line argument string (Start-Process / Process.Start) → classify."""
    base = _canon(prog, st)
    if _basename(prog) in st.downloads:
        acc.add("remote-exec", f"runs a file this command downloaded ({_basename(prog)})")
    if base == "cmd":
        _cmd_switch_text(_win_split(argstr), acc, depth, raw=argstr)
        return
    argv = _win_split(argstr)
    if base in ("powershell", "pwsh"):
        powershell_args(argv, acc, depth + 1)
        return
    if base in _SHELLISH:
        for a in argv:
            if _basename(a) in st.downloads:
                acc.add("remote-exec", f"runs a file this command downloaded ({_basename(a)})")
    cp._classify_argv([_static_name(prog)] + argv, acc, _ctx(depth, False, False))


def _static_name(prog: str) -> str:
    """$env:TEMP\\a.exe → a.exe: the per-program rules judge the file name; a dynamic directory is not a
    dynamic command (``_lit_path`` already required a literal file name)."""
    return re.split(r"[\\/]", prog)[-1] if prog.startswith("$") else prog


def _win_split(s: str) -> list[str]:
    """Windows command-line splitting (double quotes group, no backslash escapes)."""
    out, buf, q, had = [], [], False, False
    for ch in s or "":
        if ch == '"':
            q = not q
            had = True
            continue
        if ch in " \t" and not q:
            if buf or had:
                out.append("".join(buf))
            buf, had = [], False
            continue
        buf.append(ch)
    if buf or had:
        out.append("".join(buf))
    return out


def powershell_args(args: list[str], acc: Any, depth: int, from_fetch: bool = False) -> None:
    """``powershell [-NoProfile …] (-Command <text> | -EncodedCommand <b64> | -File x | <text>)`` arguments."""
    if depth > cp._MAX_DEPTH:
        acc.add("unparseable", "command nesting too deep to inspect")
        return
    st = _state(acc)
    value_params = {"executionpolicy", "ep", "ex", "exec", "windowstyle", "w", "win", "version", "v",
                    "configurationname", "workingdirectory", "wd", "outputformat", "of", "o", "inputformat",
                    "if", "settingsfile", "psconsolefile", "custompipename", "encodedarguments", "ea"}
    k = 0
    while k < len(args):
        a = args[k]
        if not (a.startswith(("-", "/")) and len(a) > 1):
            classify_ps_into(" ".join(args[k:]), acc, depth)  # positional = -Command
            return
        p = a[1:].split(":", 1)[0].lower()
        if p in value_params or (len(p) >= 3 and "executionpolicy".startswith(p)) or \
                (len(p) >= 4 and "windowstyle".startswith(p)):
            k += 2
            continue
        if p in ("e", "ec", "en", "enc", "enco") or (len(p) >= 3 and "encodedcommand".startswith(p)):
            payload = args[k + 1] if k + 1 < len(args) else ""
            inner = _b64_utf16(payload)
            if inner is None:
                acc.add("unparseable", "powershell -EncodedCommand payload could not be decoded")
                return
            classify_ps_into(inner, acc, depth)
            return
        if p == "c" or (len(p) >= 2 and "command".startswith(p)):
            rest = " ".join(args[k + 1:])
            if rest.strip() == "-":
                if from_fetch:
                    acc.add("remote-exec", "downloads and pipes content straight into PowerShell")
                else:
                    acc.add("unparseable", "PowerShell reads its command from stdin (-Command -)")
                return
            classify_ps_into(rest, acc, depth)
            return
        if p == "f" or (len(p) >= 2 and "file".startswith(p)):
            f = args[k + 1] if k + 1 < len(args) else ""
            if f == "-" and from_fetch:
                acc.add("remote-exec", "downloads and pipes content straight into PowerShell")
            elif _basename(f) in st.downloads:
                acc.add("remote-exec", f"runs a script this command downloaded ({_basename(f)})")
            return  # a script file — not inspectable here, same as `bash script.sh`
        k += 1
    if from_fetch:
        acc.add("remote-exec", "downloads and pipes content straight into PowerShell")


def _b64_utf16(payload: str) -> str | None:
    try:
        return base64.b64decode(payload, validate=True).decode("utf-16-le")
    except Exception:  # noqa: BLE001 — missing / bad payload cannot be inspected
        return None


# --------------------------------------------------------------------------------------------------
# cmd.exe.
# --------------------------------------------------------------------------------------------------
def _cmd_switch_text(argv: list[str], acc: Any, depth: int, raw: str | None = None) -> None:
    """cmd's own arguments: classify the text after /c /k /r (anything else: an interactive shell → nothing)."""
    if raw is not None:
        m = re.search(r"(?:^|\s)/[ckr](?=\s|\"|$)", raw, re.I)
        if m:
            classify_cmd_into(raw[m.end():].strip(), acc, depth + 1)
        return
    for k, a in enumerate(argv):
        if a.lower() in ("/c", "/k", "/r"):
            rest = argv[k + 1:]
            # one argument = the whole command line (cmd strips its surrounding quotes); else re-quote paths
            classify_cmd_into(rest[0] if len(rest) == 1 else " ".join(_q(x) for x in rest), acc, depth + 1)
            return
        if re.fullmatch(r"/[ckr]\S+", a, re.I):  # cmd /cdir
            classify_cmd_into(" ".join([a[2:]] + [_q(x) for x in argv[k + 1:]]), acc, depth + 1)
            return


def _q(x: str) -> str:
    return f'"{x}"' if " " in x and not x.startswith('"') else x


def _cmd_lex(text: str) -> list[tuple[str, bool, int]]:
    """Split cmd text into (segment, piped, pipeline_no) on & && || | newline ( ). ``^`` escapes are kept as
    ``\\x00^`` markers so the name check can see them; quotes are kept."""
    segs: list[tuple[str, bool, int]] = []
    buf: list[str] = []
    q = False
    piped_next = False
    pipeline = 0
    i, n = 0, len(text)

    def flush(next_piped: bool, new_pipeline: bool) -> None:
        nonlocal piped_next, pipeline
        s = "".join(buf).strip()
        buf.clear()
        if s:
            segs.append((s, piped_next, pipeline))
        piped_next = next_piped
        if new_pipeline:
            pipeline += 1

    while i < n:
        c = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if c == '"':
            q = not q
            buf.append(c)
            i += 1
            continue
        if q:
            buf.append(c)
            i += 1
            continue
        if c == "^":
            if nxt in "\r\n":
                i += 2
                continue
            if nxt:
                buf.append("\x00" + nxt)
            i += 2
            continue
        if c in "\r\n":
            flush(False, True)
            i += 1
            continue
        if c == "&":
            prev = buf[-1][-1:] if buf else ""
            if prev in ("<", ">"):
                buf.append(c)
                i += 1
                continue
            flush(False, True)
            i += 2 if nxt == "&" else 1
            continue
        if c == "|":
            if nxt == "|":
                flush(False, True)
                i += 2
                continue
            flush(True, False)
            i += 1
            continue
        if c in "()":
            flush(False, True)
            i += 1
            continue
        buf.append(c)
        i += 1
    flush(False, True)  # an unclosed quote runs to the end of the line, as in cmd itself
    return segs


_CMD_REDIR = re.compile(r"^\d?(?:>>|>|<)(?:&\d)?$")


def classify_cmd_into(text: str, acc: Any, depth: int = 0) -> None:
    """Classify cmd.exe command text into ``acc``."""
    if depth > cp._MAX_DEPTH:
        acc.add("unparseable", "command nesting too deep to inspect")
        return
    st = _state(acc)
    text = text or ""
    credential_hits(text.replace("^", ""), acc)
    try:
        segs = _cmd_lex(text)
    except _PSParseError as exc:
        acc.add("unparseable", f"cmd command could not be parsed safely ({exc})")
        return
    fetch: dict[int, bool] = {}
    for seg, piped, pl in segs:
        argv = _cmd_argv(seg)
        _cmd_segment(argv, acc, st, depth, piped, fetch.get(pl, False))
        if argv and cp._base(argv[0].replace("\x00", "")) in cp._FETCHERS:
            fetch[pl] = True


def _cmd_argv(seg: str) -> list[str]:
    """Whitespace split honouring double quotes; quotes removed; caret markers kept (\\x00x)."""
    out: list[str] = []
    buf: list[str] = []
    q = had = False
    i, n = 0, len(seg)
    while i < n:
        ch = seg[i]
        if ch == '"':
            q = not q
            had = True
            i += 1
            continue
        if not q and ch in "<>":  # redirection operator: its own token (`echo x>out.txt`, `2>&1`)
            prefix = buf.pop() if len(buf) == 1 and buf[0].isdigit() else ""
            if buf or had:
                out.append("".join(buf))
            buf, had = [], False
            j = i + 1
            if ch == ">" and j < n and seg[j] == ">":
                j += 1
            if j + 1 < n and seg[j] == "&" and seg[j + 1].isdigit():
                j += 2
            out.append(prefix + seg[i:j])
            i = j
            continue
        if ch in " \t" and not q:
            if buf or had:
                out.append("".join(buf))
            buf, had = [], False
            i += 1
            continue
        buf.append(ch)
        i += 1
    if buf or had:
        out.append("".join(buf))
    return out


def _cmd_segment(argv: list[str], acc: Any, st: _State, depth: int, piped: bool, from_fetch: bool) -> None:
    # redirections
    clean: list[str] = []
    k = 0
    while k < len(argv):
        a = argv[k]
        if _CMD_REDIR.match(a.replace("\x00", "")):
            if not re.search(r"&\d$", a) and k + 1 < len(argv):
                _write_target(argv[k + 1].replace("\x00", ""), "redirection", acc)
                k += 2
                continue
            k += 1
            continue
        clean.append(a)
        k += 1
    argv = clean
    # prefixes: @ call start if for
    while argv:
        a0 = argv[0].replace("\x00", "")
        low = a0.lower().lstrip("@")
        if not low:
            argv = argv[1:]
            continue
        if low in ("call", "else", "do"):
            argv = argv[1:]
            continue
        if low == "start":
            rest = argv[1:]
            j = 0
            if rest and (rest[0] == "" or " " in rest[0]) and len(rest) > 1:
                j = 1  # "window title"
            while j < len(rest) and rest[j].startswith("/"):
                j += 2 if rest[j].lower() == "/d" else 1
            argv = rest[j:]
            continue
        if low == "if":
            rest = argv[1:]
            while rest and rest[0].lower() in ("/i", "not"):
                rest = rest[1:]
            if rest and rest[0].lower() in ("exist", "errorlevel", "defined", "cmdextversion"):
                rest = rest[2:]
            elif len(rest) >= 3 and rest[1].lower() in ("equ", "neq", "lss", "leq", "gtr", "geq"):
                rest = rest[3:]
            elif rest and "==" in rest[0]:
                rest = rest[1:] if not rest[0].endswith("==") else rest[2:]
            elif len(rest) >= 2 and rest[1] == "==":
                rest = rest[3:]
            argv = rest
            continue
        if low == "for":
            idx = next((j for j, x in enumerate(argv) if x.lower() == "do"), None)
            argv = argv[idx + 1:] if idx is not None else []
            continue
        break
    if not argv:
        return
    raw0 = argv[0]
    name = raw0.replace("\x00", "").lstrip("@")
    if "\x00" in raw0 and re.search(r"[A-Za-z]\x00|\x00[A-Za-z]", raw0):
        acc.add("obfuscated", f"caret-escaped command name ({name[:40]})")
    if re.search(r"%[^%]*:~[^%]*%|![^!]*:~[^!]*!", name):
        acc.add("obfuscated", "builds the command name from variable substrings (%VAR:~n,m%)")
        acc.add("unparseable", f"dynamic command name ({name[:40]}) cannot be inspected")
        return
    m = re.match(r"^%([A-Za-z_]+)%(.*)$", name)
    if m:
        var, tail = m.group(1).lower(), m.group(2)
        if var == "comspec" and not tail:
            name = "cmd"
        elif tail.startswith(("\\", "/")):
            name = tail  # %SystemRoot%\System32\x.exe → its base name decides
        else:
            acc.add("unparseable", f"dynamic command name ({name[:40]}) cannot be inspected")
            return
    elif re.search(r"%[A-Za-z_]+%|![A-Za-z_]+!", name):
        acc.add("unparseable", f"dynamic command name ({name[:40]}) cannot be inspected")
        return
    args = [a.replace("\x00", "") for a in argv[1:]]
    base = cp._base(name)
    if _basename(name) in st.downloads:
        acc.add("remote-exec", f"runs a file this command downloaded ({_basename(name)})")
    if base in _LOADERS:
        for a in args:
            if _basename(a) in st.downloads:
                acc.add("remote-exec", f"runs a file this command downloaded ({_basename(a)})")
    if base == "cmd":
        _cmd_switch_text(args, acc, depth)
        return
    if base in ("powershell", "pwsh"):
        powershell_args(args, acc, depth + 1, from_fetch)
        return
    if base in ("del", "erase"):
        sw = cp._win_switches(args)
        if "/f" in sw:
            acc.add("destructive", f"forced delete ({base} /f)")
        if any(re.search(r"(?:^|[\\/])\*(?:\.\*)?$", a) for a in args if not a.startswith("/")):
            acc.add("destructive", f"wildcard delete ({base} *)")
    cp._classify_argv([name] + args, acc, _ctx(depth, piped, from_fetch))


# --------------------------------------------------------------------------------------------------
# Destination rendering for the scope scan.
# --------------------------------------------------------------------------------------------------
_HOSTPORT_CALL = re.compile(r"(?:tcpclient|udpclient|\bconnect(?:async)?|beginconnect)\s*\(\s*['\"]?"
                            r"([A-Za-z0-9][\w.\-]*)['\"]?\s*,\s*(\d{1,5})\s*[,)]", re.I)
_TNC = re.compile(r"\b(test-netconnection|tnc)\s+(?:-computername\s+|-cn\s+)?['\"]?([A-Za-z0-9][\w.\-]*)['\"]?"
                  r"((?:\s+-(?!port)\w+(?:\s+[^\s-]\S*)?)*)\s+-port\s+(\d{1,5})", re.I)


def ps_scan_text(text: str) -> str:
    """Render PowerShell text so the shell-oriented destination walker (script_scan / scope) sees its hosts:
    ``TcpClient('10.0.0.5', 445)`` → ``10.0.0.5:445``, ``Test-NetConnection h -Port 445`` → ``h:445``, and call
    punctuation / quotes become spaces (``DownloadString('http://h/x')`` → ``http://h/x``)."""
    t = _HOSTPORT_CALL.sub(lambda m: f" {m.group(1)}:{m.group(2)} ", text or "")
    t = _TNC.sub(lambda m: f"{m.group(1)} {m.group(2)}:{m.group(4)} {m.group(3)}", t)
    return re.sub(r"[()\[\]{},;'\"`|&<>]", " ", t)


# --------------------------------------------------------------------------------------------------
# Native-program hook (called by command_policy._classify_argv for every shell).
# --------------------------------------------------------------------------------------------------
def native_hook(prog: str, args: list[str], acc: Any, ctx: dict) -> None:
    """Windows LOLBins and download bookkeeping, shared by bash / cmd / PowerShell argv rules."""
    low = [a.lower() for a in args]
    joined = " ".join(low)
    st = getattr(acc, "win", None)
    if prog == "mshta" and args:
        acc.add("remote-exec", "mshta runs a remote / inline script (HTA)")
    elif prog == "regsvr32" and re.search(r"/i:\s*(?:https?:|\\\\)|scrobj", joined):
        acc.add("remote-exec", "regsvr32 loads a remote scriptlet (squiblydoo)")
    elif prog == "rundll32" and re.search(r"javascript:|vbscript:|url\.dll|ieframe\.dll|shell32\.dll\W+"
                                         r"shellexec_rundll|advpack\.dll", joined):
        acc.add("remote-exec", "rundll32 executes a script / URL handler (proxy execution)")
    elif prog == "msiexec" and re.search(r"https?://|\\\\", joined):
        acc.add("remote-exec", "msiexec installs a remote package")
    elif prog in ("installutil", "regasm", "regsvcs", "msbuild", "cmstp", "odbcconf", "pcalua", "forfiles"):
        if prog == "forfiles":
            m = next((k for k, a in enumerate(low) if a in ("/c", "-c")), None)
            if m is not None and m + 1 < len(args):
                classify_cmd_into(args[m + 1], acc, ctx.get("depth", 0) + 1)
            return
        acc.add("remote-exec", f"{prog} executes arbitrary code (signed-binary proxy execution)")
    elif prog == "wmic":
        if "process" in low and "create" in low:
            k = low.index("create")
            if k + 1 < len(args):
                classify_cmd_into(" ".join(args[k + 1:]), acc, ctx.get("depth", 0) + 1)
            else:
                acc.add("unparseable", "wmic process call create without a readable command")
        if "shadowcopy" in low and "delete" in low:
            acc.add("destructive", "deletes volume shadow copies (wmic shadowcopy delete)")
        if "useraccount" in low and any(x in low for x in ("set", "rename", "delete")):
            acc.add("privilege", "changes accounts (wmic useraccount)")
    if st is None:
        return
    # download bookkeeping (PowerShell / cmd classifications only)
    if prog in ("curl", "wget"):
        for k, a in enumerate(args):
            if a in ("-o", "--output", "-O", "--output-document") and k + 1 < len(args):
                if not (prog == "curl" and a == "-O"):
                    st.downloads.add(_basename(args[k + 1]))
                    continue
            if prog == "curl" and a in ("-O", "--remote-name"):
                url = next((x for x in args if re.match(r"https?://", x, re.I)), "")
                if url:
                    st.downloads.add(_basename(url.split("?", 1)[0]))
        if prog == "wget" and not any(a in ("-O", "--output-document", "-qO-", "-O-") for a in args):
            url = next((x for x in args if re.match(r"https?://", x, re.I)), "")
            if url:
                st.downloads.add(_basename(url.split("?", 1)[0]))
    elif prog == "certutil" and any(a in ("-urlcache", "/urlcache", "-verifyctl", "/verifyctl") for a in low):
        pos = [a for a in args if not a.startswith(("-", "/"))]
        files = [a for a in pos if not re.match(r"https?://", a, re.I)]
        url = next((a for a in pos if re.match(r"https?://", a, re.I)), "")
        if files:
            st.downloads.add(_basename(files[-1]))
        elif url:
            st.downloads.add(_basename(url.split("?", 1)[0]))
    elif prog == "certutil" and any(a in ("-decode", "/decode", "-decodehex", "/decodehex") for a in low):
        pos = [a for a in args if not a.startswith(("-", "/"))]
        if len(pos) >= 2:
            st.downloads.add(_basename(pos[-1]))  # decoded payload: treat like a download
    elif prog == "bitsadmin" and "/transfer" in low:
        pos = [a for a in args if not a.startswith("/")]
        if pos:
            st.downloads.add(_basename(pos[-1]))
