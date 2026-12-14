"""Static scan of shell commands and inline scripts for the approval gate.

WHY this exists: feeding a whole command line — heredoc bodies, Python payload lists, SSRF test strings — to
the shell tokenizer and to a "find every host-looking token" extractor produces many false alarms: a heredoc
body "could not be parsed", an SSRF payload ``text=http://127.0.0.1/flag`` "contacted" loopback, a function
parameter named ``host`` was a "host". This module separates the parts a shell actually runs from the data it passes around:

* :func:`split_command` — splits heredocs off the shell text (``<<EOF``, ``<<'EOF'``, ``<<-EOF``, several per
  line) and says who consumes each body: an interpreter (python / node / bash …) runs it, ``cat > f`` /
  ``tee f`` writes it to a file (a later ``bash f`` / ``python3 f`` in the SAME command runs that body), any
  other program just reads it as data.
* :func:`scan_command` — the network DESTINATIONS of a command: URL / host arguments of network clients
  (curl/wget/nc/ssh/nmap … positional args, ``-x`` proxy), with ``-d/--data*/-F/--json/-H`` … values dropped
  as DATA; simple shell variables (``x=lit``; ``for x in a b``) are resolved; inline Python is analysed with
  :mod:`ast` (``requests.get(<first arg>)``, ``websocket.create_connection``, ``socket.connect((h, p))``,
  urllib / http.client / pwntools …), resolving literals, f-strings, concatenation, loop variables and
  function parameters through their call sites. Strings that are never a destination are only MENTIONS.
* :func:`python_risks` — basic destructive-call detection for Python (``shutil.rmtree``, ``os.remove`` of a
  non-workspace path, ``os.system`` / ``subprocess`` command strings handed back for shell classification).

Conservative by construction: anything it cannot resolve is reported as an UNRESOLVED destination (the gate
decides), and a parse failure falls back to the plain "every host-looking token" extraction.
Pure: no I/O, no DNS.
"""

from __future__ import annotations

import ast
import functools
import itertools
import re
import shlex
from dataclasses import dataclass, field

from . import scope as _scope
from .scope import Endpoint

__all__ = ["Job", "Split", "DestScan", "PyResult", "normalize_windows_paths", "split_command", "shell_texts",
           "scan_command", "python_analyze", "MARK"]

MARK = "\x00"  # stands for a value that could not be resolved statically
_CAP = 32
_DYN = "$DYN"  # how an unresolved piece is rendered inside a reconstructed shell command

# --------------------------------------------------------------------------------------------------
# Windows paths: `cd C:\Users\x\work && …` must not reach a POSIX tokenizer with live backslashes.
# --------------------------------------------------------------------------------------------------
_WIN_PATH = re.compile(r"(?<![\w\\/:.$%])([A-Za-z]:\\[^\s'\"|;&<>()`]*)")


def normalize_windows_paths(text: str) -> str:
    """``C:\\Users\\x\\`` → ``C:/Users/x/`` (only drive-letter paths; UNC / registry paths are untouched)."""
    if ":\\" not in (text or ""):
        return text
    return _WIN_PATH.sub(lambda m: m.group(1).replace("\\", "/"), text)


# --------------------------------------------------------------------------------------------------
# Heredocs.
# --------------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Job:
    """One piece of code / data split out of a command. ``lang``: python | js | shell | perl | ruby | php |
    lua | powershell (code that runs), ``write`` (a file written with the body), ``data`` (read as input)."""

    lang: str
    body: str
    origin: str
    path: str | None = None


@dataclass(frozen=True)
class Split:
    shell: str  # the command with heredoc operators and bodies removed
    jobs: tuple[Job, ...] = ()


_HD_OP = re.compile(r"<<(-?)[ \t]*(?:'([^'\n]*)'|\"([^\"\n]*)\"|(\\?)([^\s;&|<>()'\"]+))")
_ASSIGN = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$", re.S)
_WRAPPERS = {"sudo", "doas", "env", "nohup", "time", "command", "exec", "nice", "stdbuf", "timeout", "setsid",
             "unbuffer", "proxychains", "proxychains4", "torsocks", "xargs", "ionice", "builtin"}
_RESERVED = {"do", "then", "else", "elif", "if", "while", "until", "!", "{", "}", "time", "fi", "done", "coproc"}


def _lang(prog: str) -> str | None:
    p = prog.lower()
    if p in ("python", "python2", "python3", "py", "pypy", "pypy3") or re.fullmatch(r"python\d(\.\d+)?", p):
        return "python"
    if p in ("node", "nodejs", "deno", "bun"):
        return "js"
    if p in ("bash", "sh", "zsh", "dash", "ksh", "ash", "mksh", "busybox"):
        return "shell"
    if p in ("perl", "ruby", "php", "lua"):
        return p
    if p in ("powershell", "pwsh"):
        return "powershell"
    return None


def _base(tok: str) -> str:
    b = re.split(r"[\\/]", tok)[-1].lower()
    for ext in (".exe", ".com", ".bat", ".cmd"):
        if b.endswith(ext):
            b = b[: -len(ext)]
    return b


def _argv(text: str) -> list[str]:
    try:
        return shlex.split(text, posix=True)
    except ValueError:
        return text.split()


def _skip_prefix(argv: list[str]) -> int:
    """Index of the effective program after assignments, reserved words and transparent wrappers."""
    i = 0
    while i < len(argv):
        a = argv[i]
        if _ASSIGN.match(a) or a in _RESERVED:
            i += 1
            continue
        b = _base(a)
        if b in _WRAPPERS:
            i += 1
            while i < len(argv) and argv[i].startswith("-"):
                i += 2 if argv[i] in ("-u", "-g", "-n", "-c", "-s", "-k", "-f", "-I", "-P", "-L", "-d") else 1
            if b == "timeout" and i < len(argv):
                i += 1  # the duration
            continue
        break
    return i


def _redirects(argv: list[str]) -> tuple[list[str], list[str]]:
    """(argv without redirections, stdout redirect targets)."""
    out: list[str] = []
    targets: list[str] = []
    skip_next = False
    for k, a in enumerate(argv):
        if skip_next:
            skip_next = False
            continue
        m = re.fullmatch(r"(\d*|&)(>>?|<|>\|)(&?\d*)(.*)", a)
        if m and (m.group(1) or m.group(2)):
            op, rest = m.group(2), m.group(4)
            if m.group(3) and not rest:  # 2>&1
                continue
            target = rest if rest else (argv[k + 1] if k + 1 < len(argv) else "")
            if not rest:
                skip_next = True
            if op.startswith(">") and m.group(1) in ("", "1", "&"):
                targets.append(target)
            continue
        out.append(a)
    return out, targets


def _norm_path(p: str) -> str:
    p = p.strip().strip("'\"").replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    return p


def _same_file(a: str, b: str) -> bool:
    a, b = _norm_path(a), _norm_path(b)
    if not a or not b:
        return False
    if a == b:
        return True
    if "/" not in a or "/" not in b:
        return a.rsplit("/", 1)[-1] == b.rsplit("/", 1)[-1]
    return False


def _segment_bounds(shell: str, start: int) -> tuple[str, str, int]:
    """From ``start``: (segment text up to the next unquoted separator, the separator, index after it)."""
    i, n, quote = start, len(shell), None
    while i < n:
        c = shell[i]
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
        elif c in ";\n()":
            return shell[start:i], c, i + 1
        elif c in "&|":
            if shell.startswith("&&", i) or shell.startswith("||", i):
                return shell[start:i], shell[i:i + 2], i + 2
            if c == "&" and i > 0 and shell[i - 1] in "<>":
                i += 1
                continue
            if c == "&" and shell.startswith("&>", i):
                i += 1
                continue
            return shell[start:i], c, i + 1
        i += 1
    return shell[start:], "", n


def _segments(shell: str) -> list[str]:
    out, i = [], 0
    while i < len(shell):
        seg, _sep, i = _segment_bounds(shell, i)
        if seg.strip():
            out.append(seg)
    return out


def _skip_arith(text: str, i: int) -> int:
    """``text[i:]`` starts with ``((`` (or ``$((``): index just past the matching ``))``."""
    j = text.index("((", i) + 2
    depth = 2
    while j < len(text) and depth:
        if text[j] == "(":
            depth += 1
        elif text[j] == ")":
            depth -= 1
        j += 1
    return j


def _scan_heredocs(text: str) -> tuple[str, list[dict]]:
    out: list[str] = []
    olen = 0
    found: list[dict] = []
    pending: list[dict] = []
    seg_start = 0
    quote: str | None = None
    i, n = 0, len(text)

    def emit(s: str) -> None:
        nonlocal olen
        out.append(s)
        olen += len(s)

    while i < n:
        c = text[i]
        if quote == "'":
            emit(c)
            if c == "'":
                quote = None
            i += 1
            continue
        if c == "\\" and i + 1 < n:
            emit(text[i:i + 2])
            i += 2
            continue
        if text.startswith("$((", i) or (quote is None and text.startswith("((", i)):
            j = _skip_arith(text, i)
            emit(text[i:j])
            i = j
            continue
        if quote == '"':
            emit(c)
            if c == '"':
                quote = None
            i += 1
            continue
        if c in "'\"":
            quote = c
            emit(c)
            i += 1
            continue
        if c == "#" and (olen == 0 or out[-1][-1:].isspace() or out[-1][-1:] in ";&|("):
            while i < n and text[i] != "\n":
                i += 1
            continue
        if text.startswith("<<<", i):  # a here-string, not a heredoc
            emit("<<<")
            i += 3
            continue
        if c == "<" and text.startswith("<<", i):
            m = _HD_OP.match(text, i)
            if m:
                delim = m.group(2) if m.group(2) is not None else (
                    m.group(3) if m.group(3) is not None else m.group(5))
                quoted = m.group(2) is not None or m.group(3) is not None or bool(m.group(4))
                pending.append({"delim": delim, "strip": m.group(1) == "-", "quoted": quoted,
                                "seg_start": seg_start, "body": ""})
                emit(" ")
                i = m.end()
                continue
        if c in ";&|()":
            emit(c)
            i += 1
            seg_start = olen
            continue
        if c == "\n":
            emit("\n")
            i += 1
            seg_start = olen
            for p in pending:
                lines: list[str] = []
                while i < n:
                    j = text.find("\n", i)
                    line = text[i:] if j < 0 else text[i:j]
                    i = n if j < 0 else j + 1
                    cmp = line.lstrip("\t") if p["strip"] else line
                    if cmp.rstrip("\r \t") == p["delim"]:
                        break
                    lines.append(cmp)
                p["body"] = "\n".join(lines)
                found.append(p)
            pending = []
            continue
        emit(c)
        i += 1
    found.extend(pending)  # operator without a following newline → empty body
    return "".join(out), found


def _consumer(shell: str, seg_start: int, hops: int = 0) -> tuple[str, str | None, str]:
    """(lang/write/data, written path, program) for the simple command owning a heredoc."""
    seg, sep, nxt = _segment_bounds(shell, seg_start)
    argv, targets = _redirects(_argv(seg))
    k = _skip_prefix(argv)
    if k >= len(argv):
        return "data", None, ""
    prog, args = _base(argv[k]), argv[k + 1:]
    lang = _lang(prog)
    if lang:
        code_flags = {"python": ("-c", "-m"), "js": ("-e", "--eval", "-p", "--print"), "shell": (),
                      "perl": ("-e", "-E"), "ruby": ("-e",), "php": ("-r",), "lua": ("-e",),
                      "powershell": ("-c", "-command", "-file", "-f")}[lang]
        if any(a.lower() in code_flags for a in args):
            return "data", None, prog
        if lang == "shell" and any(re.fullmatch(r"-[a-zA-Z]*c[a-zA-Z]*", a) for a in args):
            return "data", None, prog
        positional = [a for a in args if not a.startswith("-")]
        if positional and positional[0] != "-" and not (lang == "shell" and "-s" in args):
            return "data", None, prog  # the body is stdin of a script file
        return lang, None, prog
    if prog in ("cat", "tee"):
        files = targets + ([a for a in args if not a.startswith("-")] if prog == "tee" else [])
        if files:
            return "write", files[0], prog
        if sep == "|" and hops < 2:
            return _consumer(shell, nxt, hops + 1)
    return "data", None, prog


def _shebang_lang(body: str, path: str) -> str | None:
    first = body.lstrip().split("\n", 1)[0]
    if first.startswith("#!"):
        parts = first[2:].split()
        if parts:
            prog = _base(parts[0])
            if prog == "env" and len(parts) > 1:
                prog = _base(parts[1])
            lang = _lang(prog)
            if lang:
                return lang
    ext = path.rsplit(".", 1)[-1].lower() if "." in path else ""
    return {"sh": "shell", "bash": "shell", "py": "python", "js": "js", "mjs": "js", "pl": "perl",
            "rb": "ruby", "php": "php", "ps1": "powershell", "lua": "lua"}.get(ext)


def _substitutions(body: str) -> list[str]:
    """``$( … )`` and backtick command substitutions a shell performs inside an UNQUOTED heredoc body."""
    from . import command_policy as _cp  # lazy: command_policy imports this module

    subs: list[str] = []
    i = 0
    while True:
        j = body.find("$(", i)
        if j < 0:
            break
        if body.startswith("$((", j):
            i = j + 3
            continue
        try:
            k = _cp._find_close(body, j + 2)
        except _cp._ParseError:
            break
        subs.append(body[j + 2:k])
        i = k + 1
    subs += re.findall(r"`([^`]+)`", body)
    return subs


@functools.lru_cache(maxsize=512)
def split_command(command: str) -> Split:
    """Split heredocs off ``command``. Without ``<<`` the command is returned unchanged with no jobs."""
    if "<<" not in (command or ""):
        return Split(command or "")
    shell, found = _scan_heredocs(command)
    jobs: list[Job] = []
    written: list[tuple[str, str]] = []
    for hd in found:
        kind, path, prog = _consumer(shell, hd["seg_start"])
        body = hd["body"]
        if kind == "write" and path:
            jobs.append(Job("write", body, f"heredoc written to {path} by {prog}", path))
            written.append((path, body))
        else:
            jobs.append(Job(kind, body, f"heredoc for {prog or 'the shell'}"))
        if not hd["quoted"]:
            jobs.extend(Job("shell", s, "command substitution in a heredoc") for s in _substitutions(body))
    # a later `bash f` / `python3 f` / `./f` in the same command runs a body written above
    if written:
        for seg in _segments(shell):
            argv, _t = _redirects(_argv(seg))
            k = _skip_prefix(argv)
            if k >= len(argv):
                continue
            prog, args = argv[k], argv[k + 1:]
            lang, target = _lang(_base(prog)), None
            if lang or _base(prog) in ("source", "."):
                lang = lang or "shell"
                pos = [a for a in args if not a.startswith("-")]
                target = pos[0] if pos else None
            elif prog.startswith(("./", "/", "~")) or "/" in prog:
                target = prog
            if not target:
                continue
            for path, body in written:
                if _same_file(target, path):
                    run_lang = lang or _shebang_lang(body, path) or "shell"
                    jobs.append(Job(run_lang, body, f"{path} run by {_base(prog)}", path))
    return Split(shell, tuple(jobs))


def shell_texts(command: str) -> list[str]:
    """The texts a shell runs: the command without heredoc bodies, plus every shell-language body."""
    sp = split_command(normalize_windows_paths(command or ""))
    return [sp.shell] + [j.body for j in sp.jobs if j.lang == "shell"]


# --------------------------------------------------------------------------------------------------
# Destination scan (shell).
# --------------------------------------------------------------------------------------------------

@dataclass
class DestScan:
    endpoints: list[Endpoint] = field(default_factory=list)  # real destinations (resolved)
    unresolved: list[str] = field(default_factory=list)  # destinations that could not be resolved
    mentions: list[Endpoint] = field(default_factory=list)  # every host literal seen (data included)
    tool_default_hosts: set[str] = field(default_factory=set)  # known network tool, no explicit port

    def add(self, ep: Endpoint | None) -> None:
        if ep is not None and ep not in self.endpoints:
            self.endpoints.append(ep)

    def unres(self, desc: str) -> None:
        d = desc.replace(MARK, "…").replace("\n", " ")[:80]
        if d not in self.unresolved:
            self.unresolved.append(d)


# Programs whose arguments are never network destinations.
_NON_NETWORK = frozenset("""
echo printf cat grep egrep fgrep rg ag sed awk gawk mawk jq yq head tail sort uniq wc tr cut tee ls dir cd pwd
pushd popd mkdir touch cp mv ln file strings base64 base32 xxd od hexdump md5sum sha1sum sha256sum sha512sum
diff cmp comm column rev less more test [ [[ ]] true false export unset set read sleep date which type whoami
id uname basename dirname realpath readlink stat chmod chown du df free ps nl fold fmt paste join split csplit
iconv dos2unix unix2dos unzip zip tar gzip gunzip zcat bzip2 xz 7z html2text xmllint ipcalc sipcalc local
declare typeset readonly return exit wait shift trap alias history clear tput seq yes expr bc let rm rmdir
hashid hash-identifier john hashcat name-that-hash haiti tree
""".split())
_CURL_VALUE_FLAGS = frozenset("""
-d --data --data-ascii --data-binary --data-raw --data-urlencode -F --form --form-string --json -H --header -A
--user-agent -e --referer -b --cookie -c --cookie-jar -u --user -o --output -w --write-out -T --upload-file -K
--config -D --dump-header -U --proxy-user -E --cert --key --cacert --capath -m --max-time --connect-timeout
--retry --retry-delay --retry-max-time -X --request -r --range -z --time-cond -Y --speed-limit -y --speed-time
--limit-rate --oauth2-bearer --aws-sigv4 --variable --url-query --trace --trace-ascii --stderr --max-filesize
--local-port --interface --dns-servers --expect100-timeout --hostpubmd5 --pass --proto --proto-redir
""".split())
_WGET_VALUE_FLAGS = frozenset("""
--post-data --post-file --body-data --body-file --header -O --output-document -o --output-file -a --append-output
-U --user-agent --user --password --http-user --http-password --referer -e --execute -P --directory-prefix -t
--tries -T --timeout --method --load-cookies --save-cookies --wait -w --limit-rate -Q --quota
""".split())
_GENERIC_DATA_FLAGS = frozenset("""
--data --data-raw --data-binary --data-urlencode --post-data --body --body-data --json --form -H --header --headers
--cookie --cookies --referer --user-agent --payload --string --param --params --post --random-agent-string
""".split())
_TOOL_DATA_FLAGS = {"ffuf": frozenset({"-d", "-H", "-X", "-b", "-mc", "-fc", "-fs", "-fw", "-fl"}),
                    "wfuzz": frozenset({"-d", "-H", "-X", "-b", "--hc", "--hh", "--hl", "--hw"}),
                    "sqlmap": frozenset({"--data", "--cookie", "-H", "--headers", "-p", "--prefix", "--suffix",
                                         "--tamper", "--technique", "--dbms"}),
                    "nuclei": frozenset({"-H", "-t", "-tags", "-severity"}),
                    "http": frozenset(), "xh": frozenset()}
_NET_EXTRA = frozenset({"http", "https", "xh", "httpie", "openssl", "aria2c", "lwp-request", "websocat", "wscat"})


def _drop_values(prog: str, args: list[str]) -> list[str]:
    if prog == "curl":
        flags = _CURL_VALUE_FLAGS
    elif prog == "wget":
        flags = _WGET_VALUE_FLAGS
    else:
        flags = _GENERIC_DATA_FLAGS | _TOOL_DATA_FLAGS.get(prog, frozenset())
    out: list[str] = []
    skip = False
    for a in args:
        if skip:
            skip = False
            continue
        if a.startswith("--") and "=" in a:
            if a.split("=", 1)[0] in flags:
                continue
            out.append(a)
            continue
        if a in flags:
            skip = True
            continue
        if prog == "curl" and re.fullmatch(r"-[a-zA-Z]{2,}", a):
            if f"-{a[-1]}" in flags:
                skip = True  # `-sd x`: the last letter takes the value
            out.append(a)
            continue
        if prog in ("curl", "wget") and len(a) > 2 and a[:2] in flags and not a.startswith("--"):
            continue  # glued short flag value: -dfoo
        out.append(a)
    return out


def _host_part(arg: str) -> str:
    a = arg.split("://", 1)[1] if "://" in arg else arg
    return re.split(r"[/?#]", a, maxsplit=1)[0]


def _walk_into(text: str, out: DestScan, tool_hint: str | None = None) -> None:
    """The legacy heuristic extractor on ``text`` → destinations."""
    for h, p, s in _scope._walk(text.replace("__SUBST__", "$SUBST")):
        n = _scope._norm_found(h)
        if not n:
            continue
        out.add(Endpoint(n, p, s))
        if not p and (tool_hint or "") in (_scope._NETWORK_TOOLS | _NET_EXTRA):
            out.tool_default_hosts.add(n)


_VAR_RE = re.compile(r"\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))")


def _expand(text: str, env: dict[str, list[str]], cap: int = 16) -> list[str]:
    names = [n for n in dict.fromkeys((m.group(1) or m.group(2)) for m in _VAR_RE.finditer(text)) if n in env]
    if not names:
        return [text]
    out: list[str] = []
    for combo in itertools.islice(itertools.product(*(env[n] or [f"${n}"] for n in names)), cap):
        val = dict(zip(names, combo))
        out.append(_VAR_RE.sub(lambda m: val.get(m.group(1) or m.group(2), m.group(0)), text))
    return out


def _drop_reserved(argv: list[str]) -> list[str]:
    i = 0
    while i < len(argv) and argv[i] in _RESERVED:
        i += 1
    return argv[i:]


def _flag_value(args: list[str], flags: tuple[str, ...]) -> tuple[str | None, list[str]]:
    """Value of the first ``flag CODE`` (code for -c / -e …) and the args after it."""
    for k, a in enumerate(args):
        if a in flags and k + 1 < len(args):
            return args[k + 1], args[k + 2:]
        if not a.startswith("-"):
            break
    return None, args


def _scan_argv(argv: list[str], out: DestScan, depth: int) -> None:
    argv, _targets = _redirects(argv)
    k = _skip_prefix(argv)
    if k >= len(argv):
        return
    raw0, args = argv[k], argv[k + 1:]
    prog = _base(raw0)
    if "__SUBST__" in raw0 or raw0.startswith("$") or prog in _NON_NETWORK:
        return  # a dynamic program name is the command policy's business (it escalates)
    lang = _lang(prog)
    if lang == "shell":
        for j, a in enumerate(args):
            if re.fullmatch(r"-[a-zA-Z]*c[a-zA-Z]*", a) and j + 1 < len(args):
                _scan_shell(args[j + 1], out, depth + 1)
                return
            if not a.startswith("-"):
                break
        return  # `bash file`: a body written in this command is scanned via its heredoc job
    if lang == "python":
        code, rest = _flag_value(args, ("-c",))
        if code is not None:
            _scan_python(code, out, depth)
            args = rest
        _walk_into(shlex.join([prog] + args), out)
        return
    if lang == "js":
        code, rest = _flag_value(args, ("-e", "--eval", "-p", "--print"))
        if code is not None:
            _scan_js(code, out)
            args = rest
        _walk_into(shlex.join([prog] + args), out)
        return
    if lang in ("perl", "ruby", "php", "lua", "powershell"):
        _walk_into(shlex.join([prog] + args), out)
        return
    cleaned = _drop_values(prog, args)
    if prog in _scope._NETWORK_TOOLS or prog in _NET_EXTRA:
        for a in cleaned:
            if a.startswith("-"):
                continue
            hp = _host_part(a)
            if "$" in hp or "__SUBST__" in hp:
                out.unres(f"{prog} {a}")
    _walk_into(shlex.join([prog] + cleaned), out, prog)


_DEV_TCP_EP = re.compile(r"/dev/(tcp|udp)/([^/\s'\";&|<>()]+)/([^\s'\";&|<>()]+)", re.I)


def _scan_dev_tcp(text: str, out: DestScan) -> None:
    """bash ``/dev/tcp/<host>/<port>`` (and udp) redirections are network destinations: the scope gate judges
    them like any other endpoint (command_policy does not escalate an in-scope probe)."""
    if "/dev/" not in text:
        return
    for m in _DEV_TCP_EP.finditer(text):
        host, port = m.group(2), m.group(3)
        if "$" in host or "__SUBST__" in host or MARK in host:
            out.unres(m.group(0))
            continue
        h = _scope.normalize_host(host)
        if not h:
            out.unres(m.group(0))
            continue
        p = port if re.fullmatch(r"\d{1,5}", port) and int(port) <= 65535 else None
        out.add(Endpoint(h, ((int(p), int(p)),) if p else ()))


def _scan_segment(text: str, env: dict[str, list[str]], out: DestScan, depth: int) -> None:
    try:
        argv = _drop_reserved(shlex.split(text, posix=True))
    except ValueError:
        _walk_into(text, out)
        return
    if not argv:
        return
    if argv[0] == "for" and len(argv) >= 3 and argv[2] == "in":
        vals: list[str] = []
        for w in argv[3:]:
            vals.extend(_expand(w, env))
        env[argv[1]] = [v for v in vals if "__SUBST__" not in v][:_CAP] or [f"${argv[1]}"]
        return
    lead = argv[1:] if argv[0] in ("export", "local", "declare", "readonly", "typeset") else argv
    lead = [a for a in lead if not a.startswith("-")]
    if lead and all(_ASSIGN.match(a) for a in lead):
        for a in lead:
            name, val = _ASSIGN.match(a).groups()  # type: ignore[union-attr]
            env[name] = [v for v in _expand(val, env) if "__SUBST__" not in v][:_CAP] or [f"${name}"]
        return
    for variant in _expand(text, env):
        _scan_dev_tcp(variant, out)
        try:
            av = _drop_reserved(shlex.split(variant, posix=True))
        except ValueError:
            _walk_into(variant, out)
            continue
        _scan_argv(av, out, depth)


def _scan_job(job: Job, out: DestScan, depth: int) -> None:
    if job.lang == "shell":
        _scan_shell(job.body, out, depth + 1)
    elif job.lang == "python":
        _scan_python(job.body, out, depth)
    elif job.lang == "js":
        _scan_js(job.body, out)
    elif job.lang in ("perl", "ruby", "php", "lua", "powershell"):
        _walk_into(job.body, out)  # no parser for these: every host literal counts (conservative)
    # write / data: not executed here


def _scan_shell(text: str, out: DestScan, depth: int) -> None:
    from . import command_policy as _cp  # lazy: command_policy imports this module

    if depth > 6:
        out.unres("nesting too deep to inspect")
        return
    sp = split_command(normalize_windows_paths(text or ""))
    for job in sp.jobs:
        _scan_job(job, out, depth)
    try:
        segs, subs = _cp._lex(sp.shell)
    except _cp._ParseError:
        _walk_into(sp.shell, out)
        return
    for s in subs:
        _scan_shell(s, out, depth + 1)
    env: dict[str, list[str]] = {}
    for seg in segs:
        _scan_segment(seg.text, env, out, depth)


def scan_command(command: str) -> DestScan:
    """Network destinations of a shell command (see the module doc). Never raises: an internal error falls
    back to the legacy every-host-token extraction."""
    out = DestScan()
    cmd = command or ""
    try:
        _scan_shell(cmd, out, 0)
    except Exception:  # noqa: BLE001 — fail closed: the old (over-inclusive) extraction
        out = DestScan(endpoints=list(_scope.extract_endpoints(cmd)))
    for ep in _scope.extract_endpoints(cmd):
        if ep not in out.mentions:
            out.mentions.append(ep)
    return out


# --------------------------------------------------------------------------------------------------
# JavaScript (regex level — node -e / node heredocs).
# --------------------------------------------------------------------------------------------------
_JS_CALL = re.compile(r"(?:\bfetch|\baxios(?:\.(?:get|post|put|patch|delete|head|request))?|\bgot(?:\.(?:get|post|"
                      r"put|patch|delete))?|\bhttps?\.(?:get|request)|\bnew\s+WebSocket|\bneedle|"
                      r"\bsuperagent\.(?:get|post|put|delete))\s*\(\s*")


def _scan_js(code: str, out: DestScan) -> None:
    for m in _JS_CALL.finditer(code):
        rest = code[m.end():]
        q = rest[:1]
        val: str | None = None
        if q in ("'", '"', "`"):
            end = rest.find(q, 1)
            if end > 0:
                val = rest[1:end]
                if q == "`":
                    val = re.sub(r"\$\{[^}]*\}", MARK, val)
        else:
            ident = re.match(r"[A-Za-z_$][\w$]*", rest)
            if ident:
                d = re.search(r"(?:const|let|var)\s+" + re.escape(ident.group(0)) + r"\s*=\s*(['\"`])(.*?)\1", code)
                if d:
                    val = re.sub(r"\$\{[^}]*\}", MARK, d.group(2)) if d.group(1) == "`" else d.group(2)
        if val is None:
            out.unres(f"{m.group(0).strip()}…)")
            continue
        _add_value(out, val, None, None, f"{m.group(0).strip()}…)")
    if re.search(r"\bnet\.(?:connect|createConnection)\s*\(|\btls\.connect\s*\(", code):
        out.unres("net.connect(…)")


# --------------------------------------------------------------------------------------------------
# Python (ast).
# --------------------------------------------------------------------------------------------------
_HTTP_VERBS = frozenset({"get", "post", "put", "patch", "delete", "head", "options"})
_HTTP_MODULES = frozenset({"requests", "httpx", "grequests", "treq", "cloudscraper", "niquests"})
_CLIENT_CTORS = frozenset({"requests.Session", "requests.session", "httpx.Client", "httpx.AsyncClient",
                           "aiohttp.ClientSession", "urllib3.PoolManager", "urllib3.ProxyManager",
                           "cloudscraper.create_scraper", "cloudscraper.CloudScraper", "requests.sessions.Session",
                           "niquests.Session"})
_SSH_CTORS = frozenset({"paramiko.SSHClient", "paramiko.client.SSHClient"})
_SOCKET_CTORS = frozenset({"socket.socket", "socket.create_connection", "ssl.wrap_socket"})
_URL_FUNCS = frozenset({"urllib.request.urlopen", "urllib2.urlopen", "urllib.urlopen", "urllib.request.Request",
                        "urllib2.Request", "websocket.create_connection", "websocket.WebSocketApp",
                        "websocket.WebSocket", "websockets.connect", "websockets.client.connect",
                        "websockets.sync.client.connect", "aiohttp.request", "pymongo.MongoClient",
                        "urllib.request.build_opener().open"})
# canonical name → (default port, host kw names, port kw names)
_HOSTPORT = {
    "http.client.HTTPConnection": 80, "http.client.HTTPSConnection": 443, "httplib.HTTPConnection": 80,
    "httplib.HTTPSConnection": 443, "telnetlib.Telnet": 23, "ftplib.FTP": 21, "ftplib.FTP_TLS": 21,
    "smtplib.SMTP": 25, "smtplib.SMTP_SSL": 465, "poplib.POP3": 110, "poplib.POP3_SSL": 995,
    "imaplib.IMAP4": 143, "imaplib.IMAP4_SSL": 993, "pwn.remote": None, "pwnlib.tubes.remote.remote": None,
    "asyncio.open_connection": None, "redis.Redis": 6379, "redis.StrictRedis": 6379, "pymysql.connect": 3306,
    "MySQLdb.connect": 3306, "mysql.connector.connect": 3306, "psycopg2.connect": 5432, "ldap3.Server": 389,
    "nmap.PortScanner().scan": None, "ftplib.FTP().connect": 21, "smtplib.SMTP().connect": 25,
}
_EXEC_FUNCS = frozenset({
    "os.system", "os.popen", "subprocess.run", "subprocess.call", "subprocess.check_call",
    "subprocess.check_output", "subprocess.Popen", "subprocess.getoutput", "subprocess.getstatusoutput",
    "commands.getoutput", "commands.getstatusoutput", "pty.spawn", "os.execv", "os.execvp", "os.execl",
    "os.execlp", "os.execve", "os.execvpe", "os.execle", "os.execlpe", "os.spawnl", "os.spawnlp", "os.spawnv",
    "os.spawnvp", "asyncio.create_subprocess_shell", "asyncio.create_subprocess_exec", "os.popen2", "os.popen3",
})
_CWD_FUNCS = frozenset({"os.getcwd", "os.getcwdb", "pathlib.Path.cwd", "Path.cwd", "os.path.curdir"})
_PATH_IDENTITY = frozenset({"os.path.abspath", "os.path.realpath", "os.path.normpath", "os.fspath", "os.path.expandvars",
                            "pathlib.Path.resolve", "str"})
_PATH_JOIN = frozenset({"os.path.join", "posixpath.join", "ntpath.join"})
_PATH_CTORS = frozenset({"Path", "PurePath", "PosixPath", "WindowsPath", "PurePosixPath", "PureWindowsPath"})


def _join_path(parts: list[str]) -> str:
    """os.path.join / pathlib semantics on resolved string parts: an absolute part restarts the path."""
    out = ""
    for p in parts:
        p = str(p)
        if p.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", p) or not out:
            out = p
        elif p:
            out = out.rstrip("/\\") + "/" + p
    return out[2:] if out.startswith("./") and len(out) > 2 else out


_TREE_DELETE = frozenset({"shutil.rmtree", "os.removedirs"})
_WRITE_OPEN = frozenset({"open", "io.open", "builtins.open", "codecs.open"})
_COPY_DEST = frozenset({"shutil.copy", "shutil.copy2", "shutil.copyfile", "shutil.move", "os.rename", "os.replace",
                        "shutil.copytree"})
_FILE_DELETE = frozenset({"os.remove", "os.unlink", "os.rmdir"})
_NOT_NETWORK_CONNECT_ROOTS = frozenset({"sqlite3", "duckdb", "apsw", "dbm", "shelve"})


@dataclass(frozen=True)
class PyResult:
    parse_ok: bool
    endpoints: tuple[Endpoint, ...] = ()
    unresolved: tuple[str, ...] = ()
    commands: tuple[str, ...] = ()  # shell command strings it runs (os.system / subprocess …)
    hits: tuple[tuple[str, str], ...] = ()  # (category, reason) for the command policy


class _Scope:
    def __init__(self, node: ast.AST | None, parent: "_Scope | None", name: str | None = None,
                 method: bool = False) -> None:
        self.node, self.parent, self.name, self.method = node, parent, name, method
        self.assign: dict[str, list[ast.expr]] = {}
        self.loops: dict[str, list[ast.expr]] = {}
        self.params: dict[str, tuple[int | None, ast.expr | None]] = {}
        self.unknown: set[str] = set()

    def binds(self, name: str) -> bool:
        return name in self.assign or name in self.loops or name in self.params or name in self.unknown


def _product(parts: list[list[str]]) -> list[str]:
    out = []
    for combo in itertools.islice(itertools.product(*parts), _CAP):
        out.append("".join(combo))
    return out or [MARK]


class _Py:
    def __init__(self, tree: ast.Module) -> None:
        self.tree = tree
        self.alias: dict[str, str] = {}
        self.star: set[str] = set()
        self.module = _Scope(tree, None)
        self.scope_of: dict[int, _Scope] = {}
        self.funcs: dict[str, list[_Scope]] = {}
        self.calls: list[tuple[ast.Call, _Scope]] = []
        self._visiting: set[tuple[int, str]] = set()
        self._build(tree, self.module)

    # -- building ------------------------------------------------------------------------------------
    def _bind_target(self, t: ast.expr, value: ast.expr | None, sc: _Scope) -> None:
        if isinstance(t, ast.Name):
            if value is None:
                sc.unknown.add(t.id)
            else:
                sc.assign.setdefault(t.id, []).append(value)
        elif isinstance(t, (ast.Tuple, ast.List)):
            if isinstance(value, (ast.Tuple, ast.List)) and len(value.elts) == len(t.elts):
                for a, b in zip(t.elts, value.elts):
                    self._bind_target(a, b, sc)
            else:
                for a in t.elts:
                    self._bind_target(a, None, sc)
        elif isinstance(t, ast.Starred):
            self._bind_target(t.value, None, sc)

    def _bind_loop(self, t: ast.expr, it: ast.expr, sc: _Scope) -> None:
        if isinstance(t, ast.Name):
            sc.loops.setdefault(t.id, []).append(it)
        else:
            for n in ast.walk(t):
                if isinstance(n, ast.Name):
                    sc.unknown.add(n.id)

    def _build(self, node: ast.AST, sc: _Scope) -> None:
        for child in ast.iter_child_nodes(node):
            self._visit(child, sc, in_class=isinstance(node, ast.ClassDef))

    def _visit(self, n: ast.AST, sc: _Scope, in_class: bool = False) -> None:
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            name = getattr(n, "name", None)
            fs = _Scope(n, sc, name, method=in_class)
            a = n.args
            pos = list(a.posonlyargs) + list(a.args)
            defaults = [None] * (len(pos) - len(a.defaults)) + list(a.defaults)
            for idx, (arg, d) in enumerate(zip(pos, defaults)):
                fs.params[arg.arg] = (idx, d)
            for arg, d in zip(a.kwonlyargs, a.kw_defaults):
                fs.params[arg.arg] = (None, d)
            for extra in (a.vararg, a.kwarg):
                if extra is not None:
                    fs.unknown.add(extra.arg)
            if name:
                self.funcs.setdefault(name, []).append(fs)
                sc.unknown.discard(name)
            for d in a.defaults + [x for x in a.kw_defaults if x is not None]:
                self._visit(d, sc)
            for dec in getattr(n, "decorator_list", []):
                self._visit(dec, sc)
            body = n.body if isinstance(n.body, list) else [n.body]
            for stmt in body:
                self._visit(stmt, fs)
            return
        if isinstance(n, ast.ClassDef):
            for stmt in n.body:
                self._visit(stmt, sc, in_class=True)
            return
        if isinstance(n, ast.Import):
            for a in n.names:
                self.alias[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
        elif isinstance(n, ast.ImportFrom):
            mod = n.module or ""
            for a in n.names:
                if a.name == "*":
                    self.star.add(mod)
                else:
                    self.alias[a.asname or a.name] = f"{mod}.{a.name}" if mod else a.name
        elif isinstance(n, ast.Assign):
            for t in n.targets:
                self._bind_target(t, n.value, sc)
        elif isinstance(n, (ast.AnnAssign,)) and n.value is not None:
            self._bind_target(n.target, n.value, sc)
        elif isinstance(n, ast.AugAssign) and isinstance(n.target, ast.Name):
            sc.assign.setdefault(n.target.id, []).append(ast.BinOp(left=ast.Name(id=n.target.id, ctx=ast.Load()),
                                                                     op=n.op, right=n.value))
        elif isinstance(n, ast.NamedExpr):
            self._bind_target(n.target, n.value, sc)
        elif isinstance(n, (ast.For, ast.AsyncFor)):
            self._bind_loop(n.target, n.iter, sc)
        elif isinstance(n, (ast.With, ast.AsyncWith)):
            for item in n.items:
                if item.optional_vars is not None:
                    self._bind_target(item.optional_vars, item.context_expr, sc)
        elif isinstance(n, ast.comprehension):
            self._bind_loop(n.target, n.iter, sc)
        elif isinstance(n, ast.ExceptHandler) and n.name:
            sc.unknown.add(n.name)
        elif isinstance(n, ast.Call):
            self.calls.append((n, sc))
        for child in ast.iter_child_nodes(n):
            self._visit(child, sc, in_class=False)

    # -- names ---------------------------------------------------------------------------------------
    def dotted(self, node: ast.AST) -> str | None:
        if isinstance(node, ast.Name):
            if node.id in self.alias:
                return self.alias[node.id]
            for mod in self.star:
                if node.id == "remote" and mod.startswith("pwn"):
                    return "pwn.remote"
            return node.id
        if isinstance(node, ast.Attribute):
            base = self.dotted(node.value)
            return f"{base}.{node.attr}" if base else None
        if isinstance(node, ast.Call):
            base = self.dotted(node.func)
            return f"{base}()" if base else None
        return None

    def _assigned_calls(self, name: str) -> list[str]:
        """Canonical names of the calls a variable is ever bound to (any scope)."""
        out = []
        scopes = [self.module] + [s for ss in self.funcs.values() for s in ss]
        for s in scopes:
            for v in s.assign.get(name, []):
                if isinstance(v, ast.Call):
                    d = self.dotted(v.func)
                    if d:
                        out.append(d)
                elif isinstance(v, ast.Await) and isinstance(v.value, ast.Call):
                    d = self.dotted(v.value.func)
                    if d:
                        out.append(d)
        return out

    # -- resolution ----------------------------------------------------------------------------------
    def res(self, e: ast.AST | None, sc: _Scope, d: int = 0) -> list[str]:
        if e is None or d > 10:
            return [MARK]
        if isinstance(e, ast.Constant):
            v = e.value
            if isinstance(v, bool) or v is None:
                return [MARK]
            if isinstance(v, (str, int)):
                return [str(v)]
            if isinstance(v, bytes):
                return [v.decode("latin-1")]
            return [MARK]
        if isinstance(e, ast.Name):
            return self.name(e.id, sc, d + 1)
        if isinstance(e, ast.JoinedStr):
            parts = []
            for p in e.values:
                if isinstance(p, ast.Constant):
                    parts.append([str(p.value)])
                elif isinstance(p, ast.FormattedValue):
                    parts.append(self.res(p.value, sc, d + 1)[:8])
                else:
                    parts.append([MARK])
            return _product(parts)
        if isinstance(e, ast.FormattedValue):
            return self.res(e.value, sc, d + 1)
        if isinstance(e, ast.BinOp) and isinstance(e.op, ast.Add):
            return _product([self.res(e.left, sc, d + 1)[:8], self.res(e.right, sc, d + 1)[:8]])
        if isinstance(e, ast.BinOp) and isinstance(e.op, ast.Div):  # pathlib: Path('out') / 'x.txt'
            lv, rv = self.res(e.left, sc, d + 1)[:8], self.res(e.right, sc, d + 1)[:8]
            if all(re.fullmatch(r"-?\d+", v) for v in lv + rv):
                return [MARK]
            return [_join_path([a, b]) for a in lv for b in rv][:_CAP]
        if isinstance(e, ast.Attribute) and self.dotted(e) in ("os.curdir", "os.path.curdir"):
            return ["."]
        if isinstance(e, ast.BinOp) and isinstance(e.op, ast.Mod):
            fmts = self.res(e.left, sc, d + 1)[:4]
            items = e.right.elts if isinstance(e.right, ast.Tuple) else [e.right]
            vals = [self.res(x, sc, d + 1)[:4] for x in items]
            out = []
            for f in fmts:
                for combo in itertools.islice(itertools.product(*vals), 8):
                    it = iter(combo)
                    out.append(re.sub(r"%[-+ 0#]*\d*(?:\.\d+)?[sdirxf]", lambda _m: next(it, MARK), f))
            return out or [MARK]
        if isinstance(e, ast.Call):
            f = e.func
            if isinstance(f, ast.Attribute) and f.attr == "format":
                fmts = self.res(f.value, sc, d + 1)[:4]
                pos = [self.res(a, sc, d + 1)[:4] for a in e.args]
                kws = {k.arg: self.res(k.value, sc, d + 1)[:1][0] for k in e.keywords if k.arg}
                out = []
                for fm in fmts:
                    for combo in itertools.islice(itertools.product(*pos), 8):
                        counter = iter(combo)

                        def rep(m: re.Match, combo=combo, counter=counter) -> str:
                            key = m.group(1).split(":")[0].split("!")[0]
                            if key == "":
                                return next(counter, MARK)
                            if key.isdigit():
                                return combo[int(key)] if int(key) < len(combo) else MARK
                            return kws.get(key, MARK)
                        out.append(re.sub(r"\{([^{}]*)\}", rep, fm))
                return out or [MARK]
            if isinstance(f, ast.Attribute) and f.attr in ("strip", "rstrip", "lstrip", "lower", "upper") \
                    and not e.args:
                return self.res(f.value, sc, d + 1)
            if isinstance(f, ast.Name) and f.id == "str" and len(e.args) == 1:
                return self.res(e.args[0], sc, d + 1)
            fn = self.dotted(f) or ""
            if fn in _CWD_FUNCS or fn.endswith((".cwd", "Path.cwd")):
                return ["."]
            if fn.endswith("Path.home"):
                return ["~"]
            if isinstance(f, ast.Attribute) and f.attr == "joinpath":
                parts = [self.res(f.value, sc, d + 1)[:4]] + [self.res(a, sc, d + 1)[:4] for a in e.args]
                return [_join_path(list(c)) for c in itertools.islice(itertools.product(*parts), _CAP)]
            if fn == "os.path.expanduser" and len(e.args) == 1:
                return self.res(e.args[0], sc, d + 1)
            if fn in _PATH_IDENTITY and len(e.args) == 1:
                return self.res(e.args[0], sc, d + 1)
            if (fn in _PATH_JOIN or fn.rsplit(".", 1)[-1] in _PATH_CTORS) and e.args \
                    and not any(isinstance(a, ast.Starred) for a in e.args):
                parts = [self.res(a, sc, d + 1)[:4] for a in e.args]
                return [_join_path(list(c)) for c in itertools.islice(itertools.product(*parts), _CAP)]
            return [MARK]
        if isinstance(e, ast.Subscript):
            idx = e.slice
            if isinstance(e.value, ast.Name) and isinstance(idx, ast.Constant):
                out = []
                for lit in self._literals(e.value.id, sc):
                    if isinstance(lit, (ast.List, ast.Tuple)) and isinstance(idx.value, int) \
                            and -len(lit.elts) <= idx.value < len(lit.elts):
                        out += self.res(lit.elts[idx.value], sc, d + 1)
                    elif isinstance(lit, ast.Dict):
                        for k, v in zip(lit.keys, lit.values):
                            if isinstance(k, ast.Constant) and k.value == idx.value:
                                out += self.res(v, sc, d + 1)
                return out or [MARK]
            return [MARK]
        return [MARK]

    def _literals(self, name: str, sc: _Scope | None) -> list[ast.expr]:
        s = sc
        while s is not None:
            if s.binds(name):
                return list(s.assign.get(name, []))
            s = s.parent
        return []

    def elements(self, it: ast.expr, sc: _Scope, d: int) -> list[str]:
        if isinstance(it, (ast.List, ast.Tuple, ast.Set)):
            out: list[str] = []
            for x in it.elts:
                out += self.res(x, sc, d + 1)
            return out or [MARK]
        if isinstance(it, ast.Dict):
            out = []
            for k in it.keys:
                out += self.res(k, sc, d + 1) if k is not None else [MARK]
            return out or [MARK]
        if isinstance(it, ast.Name):
            lits = self._literals(it.id, sc)
            if lits and all(isinstance(x, (ast.List, ast.Tuple, ast.Set, ast.Dict)) for x in lits):
                out = []
                for x in lits:
                    out += self.elements(x, sc, d + 1)
                return out
            return [MARK]
        if isinstance(it, ast.Call):
            fn = self.dotted(it.func) or ""
            attr = it.func.attr if isinstance(it.func, ast.Attribute) else ""
            if fn in ("glob.glob", "glob.iglob") and it.args:  # entries match the (relative?) pattern
                return self.res(it.args[0], sc, d + 1)[:8]
            if fn in ("os.listdir", "os.scandir") or (fn in ("listdir", "scandir") and not attr):
                base = self.res(it.args[0], sc, d + 1)[:4] if it.args else ["."]
                # bare names relative to the cwd; joined with their directory they inherit its safety
                return ["_entry_" if b in (".", "./", "") else _join_path([b, "_entry_"]) for b in base]
            if attr in ("glob", "rglob", "iterdir") and isinstance(it.func, ast.Attribute):
                base = self.res(it.func.value, sc, d + 1)[:4]
                pat = self.res(it.args[0], sc, d + 1)[:4] if it.args else ["_entry_"]
                return [_join_path([b, p]) for b in base for p in pat][:_CAP]
        if isinstance(it, ast.Call) and isinstance(it.func, ast.Attribute) and it.func.attr == "split":
            vals = self.res(it.func.value, sc, d + 1)
            if MARK not in "".join(vals):
                out = []
                sep = it.args[0].value if it.args and isinstance(it.args[0], ast.Constant) else None
                for v in vals:
                    out += v.split(sep) if isinstance(sep, str) or sep is None else [MARK]
                return out or [MARK]
        return [MARK]

    def name(self, name: str, sc: _Scope, d: int) -> list[str]:
        s: _Scope | None = sc
        while s is not None:
            if s.binds(name):
                key = (id(s), name)
                if key in self._visiting:
                    return [MARK]
                self._visiting.add(key)
                try:
                    vals: list[str] = []
                    for v in s.assign.get(name, []):
                        vals += self.res(v, s, d + 1)
                    for it in s.loops.get(name, []):
                        vals += self.elements(it, s, d + 1)
                    if name in s.params:
                        vals += self.param(s, name, d + 1)
                    if name in s.unknown:
                        vals.append(MARK)
                finally:
                    self._visiting.discard(key)
                return list(dict.fromkeys(vals))[:_CAP] or [MARK]
            s = s.parent
        return [MARK]

    def param(self, fs: _Scope, name: str, d: int) -> list[str]:
        idx, default = fs.params[name]
        vals: list[str] = []
        sites = 0
        for call, csc in self.calls:
            f = call.func
            fname = f.id if isinstance(f, ast.Name) else (f.attr if isinstance(f, ast.Attribute) else None)
            if fname != fs.name or fs.name is None:
                continue
            sites += 1
            kw = next((k.value for k in call.keywords if k.arg == name), None)
            if kw is not None:
                vals += self.res(kw, csc, d + 1)
                continue
            pos = idx
            if pos is not None and fs.method and isinstance(f, ast.Attribute):
                pos -= 1
            if pos is not None and 0 <= pos < len(call.args) and not any(
                    isinstance(a, ast.Starred) for a in call.args[:pos + 1]):
                vals += self.res(call.args[pos], csc, d + 1)
            elif default is not None:
                vals += self.res(default, fs.parent or self.module, d + 1)
            else:
                vals.append(MARK)
        if not sites:
            vals += self.res(default, fs.parent or self.module, d + 1) if default is not None else [MARK]
        return vals


def _arg(call: ast.Call, idx: int | None, *kws: str) -> ast.expr | None:
    for k in call.keywords:
        if k.arg in kws:
            return k.value
    if idx is not None and idx < len(call.args) and not isinstance(call.args[idx], ast.Starred):
        return call.args[idx]
    return None


def _src(node: ast.AST, limit: int = 60) -> str:
    try:
        s = ast.unparse(node)
    except Exception:  # noqa: BLE001
        s = type(node).__name__
    return s if len(s) <= limit else s[: limit - 1] + "…"


def _port_values(vals: list[str]) -> list[int | None]:
    out: list[int | None] = []
    for v in vals:
        out.append(int(v) if re.fullmatch(r"\d{1,5}", v or "") and int(v) <= 65535 else None)
    return out


def _add_value(out, value: str, ports: list[int | None] | None, default_port: int | None, desc: str,
               endpoints: list | None = None, unresolved: list | None = None) -> None:
    """One resolved destination string (URL, ``host``, ``host:port``) → endpoint(s) / unresolved."""
    eps = endpoints if endpoints is not None else None

    def add(ep: Endpoint | None) -> None:
        if ep is None:
            return
        if eps is not None:
            if ep not in eps:
                eps.append(ep)
        else:
            out.add(ep)

    def unres() -> None:
        if unresolved is not None:
            if desc not in unresolved:
                unresolved.append(desc)
        else:
            out.unres(desc)

    v = (value or "").strip()
    if not v:
        unres()
        return
    if "://" in v:
        scheme, rest = v.split("://", 1)
        netloc = re.split(r"[/?#]", rest, maxsplit=1)[0]
        hostport = netloc.rsplit("@", 1)[-1]
        if MARK in hostport:
            h, _, p = hostport.partition(":") if not hostport.startswith("[") else (hostport, "", "")
            n = _scope.normalize_host(h) if MARK not in h else None
            if not n:
                unres()
                return
            # `host:10000{suffix}` — the literal digits before the unresolved suffix are the port
            digits = re.match(r"\d{1,5}", p)
            add(Endpoint(n, ((int(digits.group(0)),) * 2,) if digits else (), scheme.lower()))
            return
        if MARK in scheme:
            unres()
            return
        ep = _scope.endpoint_from_url(f"{scheme}://{netloc}/")
        if ep is None:
            unres()
            return
        add(ep)
        return
    if MARK in v.split("/", 1)[0].rsplit(":", 1)[0]:
        unres()
        return
    ep = _scope.parse_endpoint(v.replace(MARK, ""))
    if ep is None or (not _scope._looks_like_ip(ep.host) and "." not in ep.host
                      and ep.host not in ("localhost",) and "/" not in ep.host):
        # not a plausible host (a relative path, a word) — we cannot say where it goes
        unres()
        return
    if ep.ports:
        add(ep)
        return
    ps = [p for p in (ports or []) if p is not None]
    if ports and len(ps) == len(ports):
        for p in dict.fromkeys(ps):
            add(Endpoint(ep.host, ((p, p),)))
    elif default_port is not None and not ports:
        add(Endpoint(ep.host, ((default_port, default_port),)))
    else:
        add(Endpoint(ep.host, ()))


# Absolute directories that count as the agent's workspace (a path under one is as safe as a relative path).
# The sandbox container always mounts the pentest workspace at /workspace; the host-side workspace roots can be
# registered by the session launcher via `set_workspace_roots` (optional — relative paths need nothing).
_WORKSPACE_ROOTS: set[str] = {"/workspace"}


def set_workspace_roots(roots: object) -> None:
    """Register absolute workspace roots (e.g. each pentest's WORKSPACE ROOT) whose sub-paths inline scripts may
    write / delete files under without escalating. Idempotent; '/workspace' (the sandbox mount) is built in."""
    for r in (roots if isinstance(roots, (list, tuple, set, frozenset)) else [roots]):
        s = str(r or "").strip().replace("\\", "/").rstrip("/")
        if len(s) > 3:  # never a drive / filesystem root
            _WORKSPACE_ROOTS.add(s.lower() if re.match(r"^[A-Za-z]:/", s) else s)


def _in_workspace_root(p: str) -> bool:
    s = p.replace("\\", "/")
    if ".." in s.split("/"):
        return False
    low = s.lower() if re.match(r"^[A-Za-z]:/", s) else s
    return any(low.startswith(r + "/") for r in _WORKSPACE_ROOTS)


def _relative_safe(vals: list[str]) -> bool:
    """Every value is a path confined to the cwd / workspace: relative without '..', or under a registered
    workspace root. Dynamic (unresolved), '.', '*' and absolute paths elsewhere are not."""
    for v in vals:
        if v and MARK not in v and _in_workspace_root(v):
            continue
        if MARK in v or not v or v.startswith(("/", "~", "\\")) or re.match(r"^[A-Za-z]:", v) \
                or ".." in v.replace("\\", "/").split("/") or v.strip() in (".", "*", "./", "./*"):
            return False
    return True


_SENSITIVE_WRITE_PATH = re.compile(
    r"^(?:/etc/(?:cron|sudoers|systemd|init|rc|profile|ld\.so|passwd|shadow|hosts)|/var/spool/cron|"
    r"/(?:usr/)?lib/systemd|(?:~|\$home|/root|/home/[^/]+)/\.(?:ssh/|bashrc|bash_profile|profile|zshrc|"
    r"config/autostart|config/systemd))", re.I)
_SYSTEM_WRITE_PATH = re.compile(r"^/(?:etc|usr|bin|sbin|boot|lib|lib64|dev|proc|sys)/|^[a-z]:/windows/", re.I)


def _write_hit(vals: list[str], how: str) -> tuple[str, str] | None:
    """A file write by inline code: harmless inside the workspace; a startup / credential path → persistence, a
    system path → system. Unknown / elsewhere stays allowed (writing a file is normal pentest work)."""
    for v in vals:
        p = v.replace("\\", "/")
        if _SENSITIVE_WRITE_PATH.match(p):
            return "persistence", f"inline python writes into a startup / credential path ({how}: {p[:60]})"
        if _SYSTEM_WRITE_PATH.match(p):
            return "system", f"inline python writes into a system path ({how}: {p[:60]})"
    return None


def _analyze(tree: ast.Module) -> PyResult:
    py = _Py(tree)
    eps: list[Endpoint] = []
    unres: list[str] = []
    cmds: list[str] = []
    hits: list[tuple[str, str]] = []
    http_clients = set()
    ssh_clients = set()
    sockets = set()
    names = set()
    for s in [py.module] + [x for xs in py.funcs.values() for x in xs]:
        names.update(s.assign)
    for n in names:
        kinds = py._assigned_calls(n)
        if any(k in _CLIENT_CTORS or (k.split(".", 1)[0] in _HTTP_MODULES | {"aiohttp", "urllib3"} and
                                      k.rsplit(".", 1)[-1] in ("Session", "Client", "AsyncClient", "ClientSession",
                                                               "PoolManager", "session")) for k in kinds):
            http_clients.add(n)
        if any(k in _SSH_CTORS for k in kinds):
            ssh_clients.add(n)
        if any(k in _SOCKET_CTORS or k.endswith("wrap_socket") for k in kinds):
            sockets.add(n)

    def dest(call: ast.Call, node: ast.expr | None, sc: _Scope, ports: ast.expr | None = None,
             default_port: int | None = None) -> None:
        desc = f"{_src(call.func, 40)}({_src(node, 40) if node is not None else ''})"
        if node is None:
            unres.append(desc)
            return
        if isinstance(node, (ast.Tuple, ast.List)) and len(node.elts) >= 2:
            hosts = py.res(node.elts[0], sc)
            pv = _port_values(py.res(node.elts[1], sc))
            for h in hosts[:_CAP]:
                _add_value(None, h, pv, None, desc, eps, unres)
            return
        pv = _port_values(py.res(ports, sc)) if ports is not None else None
        for v in py.res(node, sc)[:_CAP]:
            _add_value(None, v, pv, default_port, desc, eps, unres)

    for call, sc in py.calls:
        fn = py.dotted(call.func) or ""
        root = fn.split(".", 1)[0].split("(", 1)[0]
        attr = call.func.attr if isinstance(call.func, ast.Attribute) else fn
        recv = call.func.value if isinstance(call.func, ast.Attribute) else None
        recv_name = recv.id if isinstance(recv, ast.Name) else None
        recv_dotted = py.dotted(recv) if recv is not None else ""
        # -- destructive / exec -------------------------------------------------------------------
        if fn in _TREE_DELETE:
            hits.append(("destructive", f"inline python deletes a directory tree ({fn})"))
            continue
        if fn in _FILE_DELETE or (attr in ("unlink", "rmdir") and recv is not None and (
                (recv_dotted or "").endswith(("Path()", "PurePath()")))):
            target = call.args[0] if call.args else (recv.args[0] if isinstance(recv, ast.Call) and recv.args
                                                     else None)
            if target is None or not _relative_safe(py.res(target, sc)):
                hits.append(("destructive", f"inline python deletes a file outside the workspace or at a "
                                            f"dynamic path ({fn or attr})"))
            continue
        # -- file writes: normal work inside the workspace; startup / system paths escalate -------------
        wt = None
        if fn in _WRITE_OPEN:
            mode = _arg(call, 1, "mode")
            modes = py.res(mode, sc) if mode is not None else ["r"]
            if any(MARK not in m and set(m) & set("wax+") for m in modes):
                wt = _arg(call, 0, "file", "filename")
        elif attr in ("write_text", "write_bytes") and recv is not None:
            wt = recv
        elif fn in _COPY_DEST:
            wt = _arg(call, 1, "dst")
        if wt is not None:
            w = _write_hit(py.res(wt, sc), fn or attr)
            if w:
                hits.append(w)
            continue
        if fn in _EXEC_FUNCS:
            a0 = _arg(call, 0, "args", "command", "cmd")
            if a0 is None:
                hits.append(("unparseable", f"inline python runs a command that cannot be inspected ({fn})"))
                continue
            if isinstance(a0, (ast.List, ast.Tuple)):
                parts = [[x.replace(MARK, _DYN) for x in py.res(e, sc)[:4]] for e in a0.elts
                         if not isinstance(e, ast.Starred)]
                for combo in itertools.islice(itertools.product(*parts), 8):
                    cmds.append(shlex.join(combo).replace(f"'{_DYN}'", _DYN))
            else:
                for v in py.res(a0, sc)[:8]:
                    cmds.append(v.replace(MARK, _DYN))
            continue
        # -- network destinations -----------------------------------------------------------------
        if root in _HTTP_MODULES and "." in fn and fn.count(".") == 1:
            verb = fn.split(".", 1)[1]
            if verb in _HTTP_VERBS:
                dest(call, _arg(call, 0, "url"), sc)
                continue
            if verb in ("request", "stream", "Request"):
                dest(call, _arg(call, 1, "url"), sc)
                continue
        if recv is not None and ((recv_name in http_clients) or (recv_dotted or "").endswith(
                tuple(f"{c}()" for c in _CLIENT_CTORS))):
            if attr in _HTTP_VERBS or attr == "ws_connect":
                dest(call, _arg(call, 0, "url", "str_or_url"), sc)
                continue
            if attr in ("request", "stream", "urlopen"):
                dest(call, _arg(call, 1, "url"), sc)
                continue
        star_url = fn in ("urlopen", "Request", "create_connection", "WebSocketApp") and any(
            m.startswith(("urllib", "websocket")) for m in py.star)
        if (fn in _URL_FUNCS or fn.endswith((".urlopen", ".WebSocketApp")) or star_url) \
                and not isinstance(_arg(call, 0, "address"), ast.Tuple):
            a0 = _arg(call, 0, "url", "host")
            if fn.endswith("urlopen") and isinstance(a0, ast.Name) and any(
                    k.endswith("Request") for k in py._assigned_calls(a0.id)):
                continue  # the Request(...) construction is the destination
            if fn.endswith("urlopen") and isinstance(a0, ast.Call):
                continue
            dest(call, a0, sc)
            continue
        if fn == "socket.create_connection" or (fn.endswith("create_connection") and isinstance(
                _arg(call, 0, "address"), ast.Tuple)):
            dest(call, _arg(call, 0, "address"), sc)
            continue
        if fn in _HOSTPORT or (fn == "remote" and "pwn" in "".join(py.star)):
            default = _HOSTPORT.get(fn)
            dest(call, _arg(call, 0, "host", "hostname", "address"), sc, _arg(call, 1, "port"), default)
            continue
        if attr in ("connect", "connect_ex") and call.args and isinstance(call.args[0], ast.Tuple):
            dest(call, call.args[0], sc)
            continue
        if attr == "sendto" and len(call.args) >= 2 and isinstance(call.args[1], ast.Tuple):
            dest(call, call.args[1], sc)
            continue
        if attr == "connect" and recv is not None and root not in _NOT_NETWORK_CONNECT_ROOTS and \
                (recv_dotted or "").split(".", 1)[0] not in _NOT_NETWORK_CONNECT_ROOTS:
            a0 = _arg(call, 0, "hostname", "host", "uri", "url")
            if a0 is None:
                continue
            if recv_name in ssh_clients:
                dest(call, a0, sc, _arg(call, 1, "port"), 22 if _arg(call, 1, "port") is None else None)
                continue
            vals = py.res(a0, sc)
            if any(MARK not in v and ("://" in v or _scope._looks_like_ip(v.split(":")[0]) or
                                      _scope._plausible_name(v.split(":")[0], need_tld=True)) for v in vals):
                dest(call, a0, sc, _arg(call, 1, "port"))
            elif recv_name in sockets or "websocket" in (recv_dotted or "").lower():
                dest(call, a0, sc)
            continue
    return PyResult(True, tuple(eps), tuple(dict.fromkeys(unres)), tuple(dict.fromkeys(cmds)),
                    tuple(dict.fromkeys(hits)))


_PY_FALLBACK_DEST = re.compile(
    r"(?:\.(?:get|post|put|patch|delete|head|options|request|urlopen|connect|create_connection)|urlopen|Request|"
    r"WebSocketApp|remote)\(\s*[rbuRBU]?(['\"])(.*?)\1")
_PY_NET_MARKERS = re.compile(r"\b(?:requests|httpx|urllib|urlopen|socket|websocket|http\.client|aiohttp|pwn|"
                             r"paramiko|telnetlib|ftplib|smtplib)\b")


@functools.lru_cache(maxsize=256)
def python_analyze(code: str) -> PyResult:
    """Static pass over Python source: destinations, shell commands it runs, destructive calls."""
    try:
        tree = ast.parse(code or "")
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        # unparseable (python2, a templated body …): literal first args of network calls are destinations,
        # and network-ish code with none of those counts as an unresolved destination
        eps: list[Endpoint] = []
        unres: list[str] = []
        for m in _PY_FALLBACK_DEST.finditer(code or ""):
            _add_value(None, m.group(2), None, None, m.group(0)[:60], eps, unres)
        if not eps and _PY_NET_MARKERS.search(code or ""):
            unres.append("python code that could not be parsed")
        return PyResult(False, tuple(eps), tuple(unres))
    try:
        return _analyze(tree)
    except RecursionError:
        return PyResult(False, (), ("python code too deeply nested to inspect",))


def _scan_python(code: str, out: DestScan, depth: int) -> None:
    r = python_analyze(code)
    for ep in r.endpoints:
        out.add(ep)
    for u in r.unresolved:
        out.unres(u)
    for c in r.commands:
        _scan_shell(c, out, depth + 1)
