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
    assert state.default_data_root() == REPO / ".pentests"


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
    assert state.default_data_root() == REPO / ".pentests"


def test_managed_dir_guard_follows_the_data_root(monkeypatch, tmp_path):
    """The destructive-cleanup guard must track wherever the workspaces actually live."""
    root = tmp_path / "pentests"
    monkeypatch.setattr(state, "DATA_ROOT", root)
    ws = Path(state._data_dir({"id": "p1"}))
    assert ws == root / "p1" and ws.is_dir()
    assert state._is_managed_dir(str(ws))
    assert not state._is_managed_dir(str(tmp_path / "users-own-dir"))


def test_default_cwd_is_repo_root_in_a_checkout():
    assert state.default_cwd() == str(REPO)


def test_default_cwd_falls_back_to_data_dir_off_checkout(monkeypatch, tmp_path):
    data = tmp_path / "data"
    monkeypatch.setenv("SONATA_DATA_DIR", str(data))
    monkeypatch.setattr(state, "__file__", str(tmp_path / "site-packages" / "app" / "state.py"))
    assert state.default_cwd() == str(data)
    assert data.is_dir()
