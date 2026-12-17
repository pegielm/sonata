"""P2: a headless run without --dir must work in a fresh, empty workspace under the data dir — never the process
cwd (which may hold a copy of the target's source a black-box run must not see)."""

from __future__ import annotations

import asyncio
import os
from pathlib import Path

from app import headless, state


def test_no_dir_uses_a_fresh_managed_workspace(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "services").mkdir()
    (tmp_path / "services" / "app.py").write_text("SECRET_SOURCE = 1\n", encoding="utf-8")
    seen = {}

    async def fake_launch(pentest, **kw):
        seen["wd"] = pentest.get("working_dir")
        seen["cwd"] = state._data_dir(pentest)
        return {"error": "stop here"}

    headless.set_launch_override(fake_launch)
    try:
        cfg = headless.EngageConfig(name="bb", mode="bugbounty", target="http://127.0.0.1:9",
                                    out=str(tmp_path / "out"), quiescence_seconds=0.2, force=True)
        asyncio.run(headless.run_engagement(cfg))
    finally:
        headless.set_launch_override(None)
    assert seen["wd"] is None
    cwd = Path(seen["cwd"]).resolve()
    assert Path(state.DATA_ROOT).resolve() in cwd.parents
    assert cwd != tmp_path.resolve() and tmp_path.resolve() not in cwd.parents
    assert not any(p.name == "app.py" for p in cwd.rglob("*"))


def test_relative_dir_is_resolved(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "src").mkdir()
    seen = {}

    async def fake_launch(pentest, **kw):
        seen["wd"] = pentest.get("working_dir")
        return {"error": "stop here"}

    headless.set_launch_override(fake_launch)
    try:
        cfg = headless.EngageConfig(name="wb", mode="pentest", working_dir="src", out=str(tmp_path / "out"),
                                    quiescence_seconds=0.2, force=True)
        asyncio.run(headless.run_engagement(cfg))
    finally:
        headless.set_launch_override(None)
    assert seen["wd"] == str((tmp_path / "src").resolve()) and os.path.isabs(seen["wd"])
