"""File tools for the own-loop runtime, confined to the pentest workspace.

The Claude/Copilot SDKs ship their own Read/Grep/Glob/Edit; a raw OpenAI-compatible endpoint does not, so
sonata implements them. Every function here takes the workspace ROOT explicitly and refuses any path that
resolves outside it (`..`, absolute paths, symlinks pointing out) — the agent's file tools are for the
workspace; anything else goes through the (broker-gated) shell.

Every function returns a STRING meant for the model. Errors start with "ERROR:" (the adapter flags those
`is_error`) and say what to do next, because a weak model given a bare "not found" tends to retry the same
invented path forever.

Pure: no adapter imports.
"""

from __future__ import annotations

import difflib
import os
import re
from pathlib import Path

from .tool_output import is_binary

# Directories never worth searching when walking a tree (vendored / generated / VCS). Matched against path
# components BELOW the search base, so an explicit `path="outputs/work/…"` still searches inside outputs.
SKIP_DIRS = frozenset({".git", "node_modules", "__pycache__", ".venv", "venv", "outputs", "dist",
                       ".mypy_cache", ".pytest_cache", ".tox"})

READ_LINE_CAP = 2000       # chars per line before truncation (minified JS is one 2 MB line)
READ_CHAR_CAP = 60_000     # total chars per read_file call — same ceiling as the old whole-file read
READ_MAX_LIMIT = 2000      # max lines per call
GREP_LINE_CAP = 300        # chars of a matching line shown
GREP_FILE_CAP = 20_000_000  # skip files larger than this (logs/dumps — read them with offset instead)
_COUNT_CAP_FACTOR = 20     # after max_hits, keep counting up to max_hits*this to report "N more"


class WorkspaceError(Exception):
    """A path/argument problem with an actionable, model-facing message."""


def confine(root: str | os.PathLike, path: str | os.PathLike) -> Path:
    """Resolve `path` (relative to `root`, or absolute) and return it if it stays inside `root` — symlinks
    and `..` are resolved FIRST, so neither can smuggle a path out. Raises WorkspaceError otherwise."""
    r = Path(root).resolve()
    raw = str(path or ".").strip() or "."
    p = Path(raw)
    cand = p if p.is_absolute() else (r / p)
    try:
        rp = cand.resolve()
    except (OSError, RuntimeError) as exc:  # symlink loop etc.
        raise WorkspaceError(f"ERROR: cannot resolve path {raw}: {exc}") from exc
    if rp != r and r not in rp.parents:
        raise WorkspaceError(
            f"ERROR: path {raw} resolves outside the workspace ({rp}). File tools are confined to the "
            "workspace root — use a RELATIVE path like ./src/app.py (start with list_dir('.') or glob).")
    return rp


def _rel(root: Path, p: Path) -> str:
    try:
        return p.relative_to(root).as_posix() or "."
    except ValueError:
        return str(p)


def _not_found(raw: str) -> str:
    return (f"ERROR: file not found: {raw}. Do NOT invent absolute paths (e.g. /mnt/... or /app/...). Use "
            "list_dir('.') or glob('**/name*') from the workspace root to discover the real path, then use "
            "that RELATIVE path.")


# ---------------------------------------------------------------- read_file
def read_file(root: str | os.PathLike, path: str, offset: int = 1, limit: int = 400) -> str:
    """Numbered lines `  123\\t…` of `path`, from line `offset` (1-based), at most `limit` lines, with a
    `lines A–B of N` header and a `more: offset=B+1` hint when the file continues."""
    r = Path(root).resolve()
    try:
        p = confine(r, path)
    except WorkspaceError as exc:
        return str(exc)
    if not p.exists():
        return _not_found(path)
    if p.is_dir():
        return f"ERROR: {path} is a directory — use list_dir (or glob) to see its contents."
    try:
        data = p.read_bytes()
    except OSError as exc:
        return f"ERROR: could not read {path}: {type(exc).__name__}: {exc}"
    rel = _rel(r, p)
    if is_binary(data):
        return (f"[binary file {rel}: {len(data)} bytes, not shown — inspect it with run_shell "
                "(`file`, `xxd | head`, `strings | grep …`)]")
    text = data.decode("utf-8", errors="replace")
    lines = text.splitlines()
    n = len(lines)
    if n == 0:
        return f"{rel} — empty file (0 lines)"
    try:
        offset = int(offset or 1)
        limit = int(limit or 400)
    except (TypeError, ValueError):
        return "ERROR: offset and limit must be integers (offset is 1-based)."
    offset = max(1, offset)
    limit = max(1, min(limit, READ_MAX_LIMIT))
    if offset > n:
        return f"ERROR: offset {offset} is past the end of {rel} ({n} lines). Use offset between 1 and {n}."
    out: list[str] = []
    used = 0
    last = offset - 1
    for i in range(offset - 1, min(n, offset - 1 + limit)):
        line = lines[i]
        if len(line) > READ_LINE_CAP:
            line = line[:READ_LINE_CAP] + f" … [line truncated, {len(line)} chars total]"
        row = f"{i + 1:>6}\t{line}"
        if out and used + len(row) + 1 > READ_CHAR_CAP:
            break  # size budget reached — the "more" hint below tells the model where to continue
        out.append(row)
        used += len(row) + 1
        last = i + 1
    header = f"{rel} — lines {offset}–{last} of {n}"
    body = "\n".join(out)
    if last < n:
        return f"{header}\n{body}\n(more: offset={last + 1})"
    return f"{header}\n{body}"


# ---------------------------------------------------------------- glob
def _glob_to_regex(pattern: str) -> re.Pattern:
    """Translate a glob (`*`, `?`, `[..]`, `**`, `{a,b}`) to a full-match regex over posix paths."""
    i, out, depth = 0, [], 0
    pat = pattern
    while i < len(pat):
        c = pat[i]
        if pat.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
            continue
        if pat.startswith("**", i):
            out.append(".*")
            i += 2
            continue
        if c == "*":
            out.append("[^/]*")
        elif c == "?":
            out.append("[^/]")
        elif c == "[":
            j = pat.find("]", i + 1)
            if j == -1:
                out.append(re.escape(c))
            else:
                body = pat[i + 1:j].replace("\\", "\\\\")
                if body.startswith("!"):
                    body = "^" + body[1:]
                out.append(f"[{body}]")
                i = j
        elif c == "{":
            depth += 1
            out.append("(?:")
        elif c == "}" and depth:
            depth -= 1
            out.append(")")
        elif c == "," and depth:
            out.append("|")
        else:
            out.append(re.escape(c))
        i += 1
    out.append(")" * depth)
    return re.compile("".join(out) + r"\Z", re.S)


def _matcher(pattern: str):
    """A predicate over a posix relative path. A pattern without '/' matches the basename at ANY depth
    (what `*.py` means to a human); one with '/' matches the whole relative path."""
    pattern = pattern.strip()
    if pattern.startswith("./"):
        pattern = pattern[2:]
    rx = _glob_to_regex(pattern)
    if "/" in pattern:
        return lambda rel: bool(rx.match(rel))
    return lambda rel: bool(rx.match(rel.rsplit("/", 1)[-1]))


def _walk(base: Path):
    """Yield files under `base`, pruning SKIP_DIRS below it; never follows directory symlinks."""
    for dirpath, dirnames, filenames in os.walk(base):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for fn in sorted(filenames):
            yield Path(dirpath) / fn


def glob(root: str | os.PathLike, pattern: str, max_results: int = 200) -> str:
    """Workspace-relative paths of FILES matching `pattern` (e.g. `**/*.php`, `src/**/config*.{yml,json}`)."""
    pattern = str(pattern or "").strip()
    if not pattern:
        return "ERROR: empty pattern — e.g. '**/*.py' or 'src/*.js'."
    r = Path(root).resolve()
    if Path(pattern).is_absolute() or ".." in Path(pattern).parts:
        return "ERROR: glob patterns are relative to the workspace root (no absolute paths or '..')."
    try:
        match = _matcher(pattern)
    except re.error as exc:
        return f"ERROR: invalid glob pattern {pattern!r}: {exc}"
    max_results = max(1, int(max_results or 200))
    hits: list[str] = []
    extra = 0
    for f in _walk(r):
        rel = _rel(r, f)
        if match(rel):
            if len(hits) < max_results:
                hits.append(rel)
            else:
                extra += 1
    if not hits:
        return f"(no files match {pattern!r}; note {', '.join(sorted(SKIP_DIRS))} are skipped)"
    out = "\n".join(hits)
    if extra:
        out += f"\n[{extra} more matches not shown — narrow the pattern]"
    return out


# ---------------------------------------------------------------- grep
def grep(root: str | os.PathLike, pattern: str, path: str = ".", glob: str | None = None, context: int = 0,
         max_hits: int = 100, ignore_case: bool = False) -> str:
    """Regex search. `path` may be a FILE (searched alone) or a directory (walked, SKIP_DIRS pruned, binaries
    skipped). Output `rel:line: text` per match (context lines as `rel-line- text`, groups split by `--`);
    reports how many matches were not shown once `max_hits` is reached."""
    pattern = str(pattern or "")
    if not pattern:
        return "ERROR: empty pattern."
    try:
        rx = re.compile(pattern, re.I if ignore_case else 0)
    except re.error as exc:
        return (f"ERROR: invalid regex {pattern!r}: {exc}. This is a Python regex — escape special "
                "characters (\\( \\) \\[ \\. \\* \\? \\+ \\{) to match them literally.")
    r = Path(root).resolve()
    try:
        base = confine(r, path or ".")
    except WorkspaceError as exc:
        return str(exc)
    if not base.exists():
        return _not_found(path)
    try:
        context = max(0, min(int(context or 0), 10))
        max_hits = max(1, int(max_hits or 100))
    except (TypeError, ValueError):
        return "ERROR: context and max_hits must be integers."
    match_name = None
    if glob:
        try:
            match_name = _matcher(str(glob))
        except re.error as exc:
            return f"ERROR: invalid glob {glob!r}: {exc}"
    files = [base] if base.is_file() else _walk(base)
    out: list[str] = []
    hits = extra = skipped_bin = 0
    count_cap = max_hits * _COUNT_CAP_FACTOR
    for f in files:
        if hits + extra >= count_cap:
            break
        rel = _rel(r, f)
        if match_name is not None and base.is_dir() and not match_name(_rel(base, f)):
            continue
        try:
            if f.is_symlink():  # a file symlink pointing outside the workspace must not be read
                confine(r, f)
            if f.stat().st_size > GREP_FILE_CAP:
                skipped_bin += 1
                continue
            data = f.read_bytes()
        except (OSError, WorkspaceError):
            continue
        if is_binary(data):
            skipped_bin += 1
            continue
        lines = data.decode("utf-8", errors="replace").splitlines()
        last_shown = -1
        for i, line in enumerate(lines):
            if not rx.search(line):
                continue
            if hits >= max_hits:
                extra += 1
                if hits + extra >= count_cap:
                    break
                continue
            hits += 1
            lo, hi = max(0, i - context), min(len(lines), i + context + 1)
            start = max(lo, last_shown + 1)
            # `--` between non-contiguous context groups (and between files), like grep -C
            if context and out and (last_shown < 0 or start > last_shown + 1):
                out.append("--")
            for j in range(start, hi):
                sep = ":" if rx.search(lines[j]) else "-"
                txt = lines[j].strip() if not context else lines[j].rstrip()
                out.append(f"{rel}{sep}{j + 1}{sep} {txt[:GREP_LINE_CAP]}")
            last_shown = hi - 1
    if not out:
        note = f" ({skipped_bin} binary/oversized file(s) skipped)" if skipped_bin else ""
        return f"(no matches){note}"
    res = "\n".join(out)
    if extra:
        more = f"{extra}+" if hits + extra >= count_cap else str(extra)
        res += f"\n[{more} more matches not shown — narrow the pattern/path/glob]"
    if skipped_bin:
        res += f"\n[{skipped_bin} binary/oversized file(s) skipped]"
    return res


# ---------------------------------------------------------------- edit_file
def edit_file(root: str | os.PathLike, path: str, old: str, new: str, replace_all: bool = False) -> str:
    """Exact-string replace in an existing text file. Refuses when `old` is missing or (without
    replace_all) ambiguous, reporting the match count. Returns a small unified diff of the change.
    Line endings are preserved byte-for-byte (read/write with newline='')."""
    r = Path(root).resolve()
    try:
        p = confine(r, path)
    except WorkspaceError as exc:
        return str(exc)
    if not p.exists():
        return _not_found(path) + " (edit_file only edits EXISTING files — use write_file to create one.)"
    if p.is_dir():
        return f"ERROR: {path} is a directory."
    old = "" if old is None else str(old)
    new = "" if new is None else str(new)
    if not old:
        return "ERROR: old_string is empty — give the exact text to replace (copy it from read_file, without line numbers)."
    if old == new:
        return "ERROR: old_string and new_string are identical — nothing to change."
    try:
        raw = p.read_bytes()
    except OSError as exc:
        return f"ERROR: could not read {path}: {exc}"
    if is_binary(raw):
        return f"ERROR: {path} looks binary — edit_file only edits text files."
    with open(p, "r", encoding="utf-8", errors="surrogateescape", newline="") as fh:
        text = fh.read()
    n = text.count(old)
    rel = _rel(r, p)
    if n == 0:
        hint = ""
        if old.replace("\r\n", "\n") != old or "\r\n" in text:
            hint = " (the file uses CRLF line endings — whitespace must match exactly)"
        elif old.strip() and old.strip() in text:
            hint = " (a match exists with different surrounding whitespace — copy it exactly)"
        return (f"ERROR: old_string not found in {rel}{hint}. Re-read the file with read_file and copy the "
                "exact text (without the line-number prefix).")
    if n > 1 and not replace_all:
        return (f"ERROR: old_string matches {n} places in {rel} — include more surrounding lines to make it "
                "unique, or set replace_all=true to replace all of them.")
    updated = text.replace(old, new) if replace_all else text.replace(old, new, 1)
    with open(p, "w", encoding="utf-8", errors="surrogateescape", newline="") as fh:
        fh.write(updated)
    diff = "".join(difflib.unified_diff(
        text.splitlines(keepends=True), updated.splitlines(keepends=True),
        fromfile=f"a/{rel}", tofile=f"b/{rel}", n=2))
    if len(diff) > 4000:
        diff = diff[:4000] + "\n… (diff truncated)\n"
    k = n if replace_all else 1
    return f"edited {rel}: {k} replacement(s)\n{diff}"
