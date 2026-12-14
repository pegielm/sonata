"""workspace_tools: confined read_file/grep/glob/edit_file for the own-loop runtime."""

from __future__ import annotations

import os

import pytest

from app import workspace_tools as wt


@pytest.fixture()
def ws(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "app.py").write_text("\n".join(f"line {i}" for i in range(1, 1001)) + "\n", encoding="utf-8")
    (tmp_path / "src" / "util.js").write_text("const SECRET = 'x';\nfunction f() {}\n", encoding="utf-8")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "dep.js").write_text("const SECRET = 'vendored';\n", encoding="utf-8")
    (tmp_path / "blob.bin").write_bytes(b"\x00\x01SECRET\x00")
    (tmp_path / "outputs" / "work").mkdir(parents=True)
    (tmp_path / "outputs" / "work" / "note.txt").write_text("SECRET in outputs\n", encoding="utf-8")
    return tmp_path


# ---------------------------------------------------------------- confinement
def test_confine_refuses_escape(ws):
    with pytest.raises(wt.WorkspaceError) as e:
        wt.confine(ws, "../outside.txt")
    assert "outside the workspace" in str(e.value)
    with pytest.raises(wt.WorkspaceError):
        wt.confine(ws, str(ws.parent))  # absolute path outside
    assert wt.confine(ws, "src/../src/app.py") == (ws / "src" / "app.py").resolve()
    assert wt.confine(ws, str(ws / "src")) == (ws / "src").resolve()  # absolute inside is fine


def test_confine_refuses_symlink_escape(ws, tmp_path_factory):
    outside = tmp_path_factory.mktemp("outside")
    (outside / "secret.txt").write_text("nope", encoding="utf-8")
    link = ws / "link"
    try:
        os.symlink(outside, link, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks not permitted on this host")
    assert wt.read_file(ws, "link/secret.txt").startswith("ERROR: path link/secret.txt resolves outside")


# ---------------------------------------------------------------- read_file
def test_read_file_numbered_paged(ws):
    out = wt.read_file(ws, "src/app.py", offset=10, limit=5)
    lines = out.splitlines()
    assert lines[0] == "src/app.py — lines 10–14 of 1000"
    assert lines[1] == "    10\tline 10"
    assert lines[5] == "    14\tline 14"
    assert lines[-1] == "(more: offset=15)"


def test_read_file_end_has_no_more_hint(ws):
    out = wt.read_file(ws, "src/app.py", offset=998, limit=400)
    assert "lines 998–1000 of 1000" in out and "more:" not in out


def test_read_file_errors(ws):
    assert wt.read_file(ws, "nope.txt").startswith("ERROR: file not found")
    assert wt.read_file(ws, "src").startswith("ERROR: src is a directory")
    assert "past the end" in wt.read_file(ws, "src/app.py", offset=5000)
    assert wt.read_file(ws, "blob.bin").startswith("[binary file blob.bin")


def test_read_file_truncates_long_lines_and_caps_chars(ws):
    (ws / "min.js").write_text("a" * 5000 + "\nshort\n", encoding="utf-8")
    out = wt.read_file(ws, "min.js")
    assert "[line truncated, 5000 chars total]" in out and "short" in out
    (ws / "big.txt").write_text(("y" * 1900 + "\n") * 100, encoding="utf-8")
    out = wt.read_file(ws, "big.txt", limit=100)
    assert len(out) <= wt.READ_CHAR_CAP + 200
    assert "(more: offset=" in out  # the char budget, not the line limit, ended this page


# ---------------------------------------------------------------- grep
def test_grep_directory_skips_vendored_outputs_and_binaries(ws):
    out = wt.grep(ws, "SECRET", ".")
    assert "src/util.js:1:" in out
    assert "node_modules" not in out and "outputs" not in out.split("\n[")[0]
    assert "blob.bin:" not in out and "binary/oversized" in out


def test_grep_single_file_only_searches_that_file(ws):
    out = wt.grep(ws, "line 1\\b", "src/app.py")
    assert out.splitlines()[0] == "src/app.py:1: line 1"
    assert "util.js" not in wt.grep(ws, "SECRET", "src/app.py")


def test_grep_explicit_outputs_path_searches_outputs(ws):
    assert "outputs/work/note.txt:1:" in wt.grep(ws, "SECRET", "outputs/work")


def test_grep_cap_reports_more(ws):
    out = wt.grep(ws, "^line", "src/app.py", max_hits=100)
    assert len([l for l in out.splitlines() if l.startswith("src/app.py:")]) == 100
    assert "900 more matches not shown" in out
    # past max_hits * _COUNT_CAP_FACTOR counting stops — reported as a lower bound
    assert "190+ more matches not shown" in wt.grep(ws, "^line", "src/app.py", max_hits=10)


def test_grep_glob_context_and_case(ws):
    out = wt.grep(ws, "secret", ".", glob="*.js", ignore_case=True)
    assert "src/util.js:1:" in out and "app.py" not in out
    assert wt.grep(ws, "secret", ".", glob="*.js") == "(no matches)"
    ctx = wt.grep(ws, "^line 500$", "src/app.py", context=1)
    assert ctx.splitlines() == ["src/app.py-499- line 499", "src/app.py:500: line 500", "src/app.py-501- line 501"]


def test_grep_invalid_regex_is_actionable(ws):
    out = wt.grep(ws, "foo(", ".")
    assert out.startswith("ERROR: invalid regex") and "escape" in out


def test_grep_refuses_escape(ws):
    assert "outside the workspace" in wt.grep(ws, "x", "..")


# ---------------------------------------------------------------- glob
def test_glob_patterns(ws):
    assert wt.glob(ws, "*.py") == "src/app.py"
    assert wt.glob(ws, "src/*.{js,py}").splitlines() == ["src/app.py", "src/util.js"]
    assert wt.glob(ws, "**/*.js") == "src/util.js"  # node_modules skipped
    assert wt.glob(ws, "*.none").startswith("(no files match")
    assert wt.glob(ws, "../*").startswith("ERROR:")


def test_glob_cap(ws):
    for i in range(5):
        (ws / f"f{i}.txt").write_text("x", encoding="utf-8")
    out = wt.glob(ws, "f*.txt", max_results=2)
    assert out.splitlines()[:2] == ["f0.txt", "f1.txt"] and "3 more matches not shown" in out


# ---------------------------------------------------------------- edit_file
def test_edit_file_replace_and_diff(ws):
    p = ws / "outputs" / "work" / "poc.py"
    p.write_bytes(b"a = 1\r\nb = 2\r\n")
    out = wt.edit_file(ws, "outputs/work/poc.py", "b = 2", "b = 3")
    assert out.startswith("edited outputs/work/poc.py: 1 replacement(s)")
    assert "-b = 2" in out and "+b = 3" in out
    assert p.read_bytes() == b"a = 1\r\nb = 3\r\n"  # CRLF preserved


def test_edit_file_missing_and_ambiguous(ws):
    p = ws / "outputs" / "work" / "dup.txt"
    p.write_text("x\nx\n", encoding="utf-8")
    assert wt.edit_file(ws, "outputs/work/dup.txt", "zzz", "y").startswith("ERROR: old_string not found")
    amb = wt.edit_file(ws, "outputs/work/dup.txt", "x", "y")
    assert amb.startswith("ERROR: old_string matches 2 places")
    assert p.read_text(encoding="utf-8") == "x\nx\n"  # untouched on error
    assert "2 replacement(s)" in wt.edit_file(ws, "outputs/work/dup.txt", "x", "y", replace_all=True)
    assert p.read_text(encoding="utf-8") == "y\ny\n"


def test_edit_file_errors(ws):
    assert wt.edit_file(ws, "nope.txt", "a", "b").startswith("ERROR: file not found")
    assert wt.edit_file(ws, "src/util.js", "", "b").startswith("ERROR: old_string is empty")
    assert wt.edit_file(ws, "src/util.js", "f", "f").startswith("ERROR: old_string and new_string are identical")
    assert "outside the workspace" in wt.edit_file(ws, "../x", "a", "b")
    assert "binary" in wt.edit_file(ws, "blob.bin", "SECRET", "x")
