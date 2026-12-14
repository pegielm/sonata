"""Install/run contract — the things that break when sonata is installed as a package rather than run
from a checkout, and which a repo-local pytest run would otherwise never exercise.

Two historical bugs are pinned here:
  * `cli` computed the repo root as an unconditional `parents[2]`, which is a random site-packages
    directory once installed — `--frontend` / `test` then failed obscurely instead of saying why;
  * a StaticFiles mount at "/" is greedy, so mounting the built UI *before* the API routes would
    silently shadow every `/api/*` endpoint and the `/ws` websocket.
"""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from app import cli
from app.main import app, _ui_dir


# ---- repo discovery ------------------------------------------------------------------------------
def test_find_repo_locates_the_checkout_when_running_from_source():
    repo = cli.find_repo()
    assert repo is not None, "running from the source tree, so the repo must be found"
    assert (repo / "frontend" / "package.json").is_file()
    assert (repo / "backend" / "app").is_dir()


def test_find_repo_returns_none_when_markers_are_absent(monkeypatch, tmp_path):
    """Simulate an installed package: cli.py sitting in site-packages with no checkout around it."""
    fake = tmp_path / "site-packages" / "app" / "cli.py"
    fake.parent.mkdir(parents=True)
    fake.write_text("# installed copy")
    monkeypatch.setattr(cli, "__file__", str(fake))
    assert cli.find_repo() is None


def test_commands_needing_a_checkout_exit_with_a_clear_message(monkeypatch):
    monkeypatch.setattr(cli, "find_repo", lambda: None)
    for command in ("test", "--frontend"):
        try:
            cli._need_repo(command)
        except SystemExit as exc:
            assert "source checkout" in str(exc.code), exc.code
        else:  # pragma: no cover - the guard is the point
            raise AssertionError(f"{command} should have exited without a checkout")


# ---- the UI mount must not shadow the API --------------------------------------------------------
def test_api_routes_still_resolve_with_the_ui_mounted():
    c = TestClient(app)
    assert c.get("/api/pentests").status_code == 200


def test_openapi_still_lists_api_routes():
    # a greedy "/" mount registered too early would strip these from the schema.
    paths = app.openapi()["paths"]
    assert "/api/pentests" in paths


# ---- optional UI: absent is fine, present is served ----------------------------------------------
def test_ui_dir_honours_an_explicit_override(monkeypatch, tmp_path):
    (tmp_path / "index.html").write_text("<html>built ui</html>")
    monkeypatch.setenv("SONATA_UI_DIR", str(tmp_path))
    assert _ui_dir() == Path(tmp_path)


def test_ui_dir_ignores_an_override_without_an_index(monkeypatch, tmp_path):
    monkeypatch.setenv("SONATA_UI_DIR", str(tmp_path))  # empty dir, no index.html
    assert _ui_dir() is None


def test_backend_serves_without_a_built_ui(monkeypatch):
    """No frontend/dist → API-only, never a crash. This is the default after a bare `pip install`."""
    monkeypatch.setenv("SONATA_UI_DIR", "/nonexistent-ui-dir-for-test")
    assert _ui_dir() is None
    assert TestClient(app).get("/api/pentests").status_code == 200
