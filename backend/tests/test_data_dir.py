"""`SONATA_DATA_DIR` — one writable root for the SQLite store + the app-owned workspaces.

A source checkout keeps its historical layout (`<repo>/data/app.db`, `<repo>/.pentests/`). Containers and
packaged installs can't write next to the package (it lives in read-only site-packages), so the override
relocates both under a single directory. `PENTEST_DB` stays the most specific knob and always wins.

Both paths are bound at import time, so these tests exercise the resolver functions directly rather than
re-importing the modules.
"""

from __future__ import annotations

from pathlib import Path

from app import db, state

REPO = Path(db.__file__).resolve().parents[2]


def test_defaults_are_unchanged_without_the_override(monkeypatch):
    monkeypatch.delenv("SONATA_DATA_DIR", raising=False)
    monkeypatch.delenv("PENTEST_DB", raising=False)
    assert db.default_db_path() == REPO / "data" / "app.db"
    # workspaces live OUTSIDE the source tree by default (the legacy <repo>/.pentests is read-compatible)
    assert state.default_data_root() == Path.home() / ".sonata" / "pentests"
    assert state.legacy_data_root() == REPO / ".pentests"


def test_data_dir_relocates_db_and_workspaces(monkeypatch, tmp_path):
    monkeypatch.delenv("PENTEST_DB", raising=False)
    monkeypatch.setenv("SONATA_DATA_DIR", str(tmp_path))
    assert db.default_db_path() == tmp_path / "app.db"
    assert state.default_data_root() == tmp_path / "pentests"


def test_pentest_db_wins_over_data_dir(monkeypatch, tmp_path):
    explicit = tmp_path / "elsewhere" / "custom.db"
    monkeypatch.setenv("SONATA_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("PENTEST_DB", str(explicit))
    assert db.default_db_path() == explicit
    # the workspace root is independent of PENTEST_DB
    assert state.default_data_root() == tmp_path / "pentests"


def test_blank_values_fall_back_to_the_defaults(monkeypatch):
    monkeypatch.setenv("SONATA_DATA_DIR", "   ")
    monkeypatch.setenv("PENTEST_DB", "")
    assert db.default_db_path() == REPO / "data" / "app.db"
    assert state.default_data_root() == Path.home() / ".sonata" / "pentests"


def test_managed_dir_guard_follows_the_data_root(monkeypatch, tmp_path):
    """The destructive-cleanup guard must track wherever the workspaces actually live."""
    root = tmp_path / "pentests"
    monkeypatch.setattr(state, "DATA_ROOT", root)
    ws = Path(state._data_dir({"id": "p1"}))
    assert ws == root / "p1" and ws.is_dir()
    assert state._is_managed_dir(str(ws))
    assert not state._is_managed_dir(str(tmp_path / "users-own-dir"))


def test_default_cwd_is_never_the_source_tree(monkeypatch, tmp_path):
    monkeypatch.setenv("SONATA_DATA_DIR", str(tmp_path / "data"))
    cwd = Path(state.default_cwd())
    assert cwd == tmp_path / "data" / "pentests" / "_default" and cwd.is_dir()
    assert REPO not in cwd.parents and cwd != REPO


def test_legacy_workspace_is_still_used(monkeypatch, tmp_path):
    new_root, old_root = tmp_path / "new", tmp_path / "old"
    monkeypatch.setattr(state, "DATA_ROOT", new_root)
    monkeypatch.setattr(state, "LEGACY_DATA_ROOT", old_root)
    (old_root / "p-old").mkdir(parents=True)
    assert Path(state._data_dir({"id": "p-old"})) == old_root / "p-old"  # existing pentest keeps its files
    assert Path(state._data_dir({"id": "p-new"})) == new_root / "p-new"
    assert state._is_managed_dir(str(old_root / "p-old")) and state._is_managed_dir(str(new_root / "p-new"))
