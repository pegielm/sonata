"""C3: the runtimes' native file tools are confined like the own-loop file tools."""

from __future__ import annotations

from pathlib import Path

import pytest

from app import file_guard, state
from app.claude_adapter import _escalation_reason, hard_deny_reason


@pytest.fixture()
def ws(tmp_path, monkeypatch):
    monkeypatch.setattr(state, "DATA_ROOT", tmp_path / "pentests")
    monkeypatch.setattr(state, "LEGACY_DATA_ROOT", tmp_path / "legacy")
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path / "home"))
    w = tmp_path / "pentests" / "p1"
    w.mkdir(parents=True)
    return w


def test_inside_workspace_is_allowed(ws):
    for tool, key in (("Write", "file_path"), ("Edit", "file_path"), ("Read", "file_path"),
                      ("NotebookEdit", "notebook_path"), ("Grep", "path")):
        assert file_guard.verdict(tool, {key: "outputs/notes.md"}, cwd=str(ws)) is None
        assert file_guard.verdict(tool, {key: str(ws / "src" / "a.py")}, cwd=str(ws)) is None


def test_outside_workspace_asks(ws, tmp_path):
    outside = Path(Path.cwd().anchor) / "sonata-nonexistent-dir"  # not the workspace, not the temp dir
    v = file_guard.verdict("Write", {"file_path": str(outside / "x.txt")}, cwd=str(ws))
    assert v and v[0] == "ask"
    v = file_guard.verdict("Read", {"file_path": str(outside / "y.txt")}, cwd=str(ws))
    assert v and v[0] == "ask"
    r = _escalation_reason("Write", {"file_path": str(outside / "x.txt")}, cwd=str(ws))
    assert r and "outside the pentest workspace" in r


def test_whitebox_working_dir_is_a_read_root_only(ws, tmp_path):
    src = tmp_path / "target-src"
    src.mkdir()
    pentest = {"id": "p1", "working_dir": str(src)}
    assert file_guard.verdict("Read", {"file_path": str(src / "app.py")}, cwd=str(ws), pentest=pentest) is None


@pytest.mark.parametrize("rel", [".ssh/authorized_keys", ".claude/.credentials.json", ".codex/auth.json",
                                 ".bashrc", ".zshrc", ".config/autostart/x.desktop", ".sonata/secret.key"])
def test_protected_home_paths_are_denied(ws, tmp_path, rel):
    target = str(tmp_path / "home" / rel)
    v = file_guard.verdict("Write", {"file_path": target}, cwd=str(ws))
    assert v and v[0] == "deny", rel
    assert hard_deny_reason("Write", {"file_path": target}, cwd=str(ws))


def test_secret_reads_denied(ws, tmp_path):
    for rel in (".ssh/id_rsa", ".claude/.credentials.json"):
        v = file_guard.verdict("Read", {"file_path": str(tmp_path / "home" / rel)}, cwd=str(ws))
        assert v and v[0] == "deny"
    from app import db

    v = file_guard.verdict("Read", {"file_path": str(Path(db.default_db_path()).parent / "app.db")}, cwd=str(ws))
    assert v and v[0] == "deny"


def test_source_tree_and_startup_writes_denied(ws, tmp_path, monkeypatch):
    repo = Path(file_guard.__file__).resolve().parents[2]
    v = file_guard.verdict("Edit", {"file_path": str(repo / "backend" / "app" / "auth.py")}, cwd=str(ws))
    assert v and v[0] == "deny"
    monkeypatch.setenv("APPDATA", str(tmp_path / "roaming"))
    startup = tmp_path / "roaming" / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup" / "x.bat"
    v = file_guard.verdict("Write", {"file_path": str(startup)}, cwd=str(ws))
    assert v and v[0] == "deny"


def test_workspace_root_is_carved_out_of_protected_trees(tmp_path, monkeypatch):
    """A workspace under ~/.sonata/pentests (the default root) is writable although ~/.sonata is protected."""
    home = tmp_path / "home"
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))
    monkeypatch.setattr(state, "DATA_ROOT", home / ".sonata" / "pentests")
    w = home / ".sonata" / "pentests" / "p2"
    w.mkdir(parents=True)
    assert file_guard.verdict("Write", {"file_path": "report.md"}, cwd=str(w)) is None
    v = file_guard.verdict("Write", {"file_path": str(home / ".sonata" / "other.txt")}, cwd=str(w))
    assert v and v[0] == "deny"


def test_non_file_tools_untouched(ws):
    assert file_guard.verdict("Bash", {"command": "ls"}, cwd=str(ws)) is None
    assert file_guard.verdict("mcp__hitl__record_data", {}, cwd=str(ws)) is None
