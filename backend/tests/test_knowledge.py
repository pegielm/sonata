"""The knowledge store is files (markdown + YAML frontmatter). These pin the pure helpers (slugging,
kind→section routing) and a frontmatter dump/load round-trip, plus a real write_data → read on a tmp dir."""

from __future__ import annotations

from app import knowledge
from app.knowledge import _dump, _load, _slug, kind_path, section_for_kind


# ---- slugging ------------------------------------------------------------------------------------
def test_slug_normalises():
    assert _slug("Hello, World! 42") == "hello-world-42"
    assert _slug("") == "item"                 # empty → stable fallback
    assert _slug("a" * 200).count("a") <= 60   # capped


# ---- kind routing --------------------------------------------------------------------------------
def test_kind_path_known_and_unknown():
    # a known data kind routes somewhere; an unknown kind falls back to the overview section (no crash).
    assert section_for_kind("component")        # non-empty section
    assert kind_path("totally-unknown-kind")[0] == "overview"


# ---- frontmatter dump/load round-trip ------------------------------------------------------------
def test_dump_load_roundtrip():
    meta = {"id": "x-1", "kind": "note", "title": "T", "tags": ["a", "b"]}
    text = _dump(meta, "the body\nsecond line")
    assert text.startswith("---\n")
    # write to a tmp file and parse it back
    import tempfile
    from pathlib import Path

    p = Path(tempfile.mkdtemp()) / "x-1.md"
    p.write_text(text, encoding="utf-8")
    loaded = _load(p)
    assert loaded is not None
    got_meta, got_body = loaded
    assert got_meta["id"] == "x-1" and got_meta["tags"] == ["a", "b"]
    assert "the body" in got_body


def test_load_malformed_returns_none(tmp_path):
    p = tmp_path / "bad.md"
    p.write_text("---\nnot: [closed\n", encoding="utf-8")  # unterminated frontmatter / bad yaml
    assert _load(p) is None


def test_load_no_frontmatter_returns_body_only(tmp_path):
    p = tmp_path / "plain.md"
    p.write_text("just body text", encoding="utf-8")
    meta, body = _load(p)
    assert meta == {} and body == "just body text"


# ---- write_data actually persists a well-formed file + preserves created_at on overwrite ---------
def test_write_data_persists_and_preserves_identity(tmp_path):
    store = knowledge.FileStore()
    base = str(tmp_path)
    first = store.write_data(base, kind="note", title="My Note", body="v1")
    assert first["id"] == "note-my-note"
    # overwrite same title → same id, created_at preserved
    second = store.write_data(base, kind="note", title="My Note", body="v2")
    assert second["id"] == first["id"]
    assert second["created_at"] == first["created_at"]


def test_ids_never_become_paths_outside_the_store(tmp_path):
    """C7: a finding / data id with path separators or `..` is never resolved to a file outside the store."""
    from app.knowledge import FileStore, safe_id

    base = tmp_path / "ws" / "outputs"
    base.mkdir(parents=True)
    victim = tmp_path / "ws" / "victim.md"
    victim.write_text("---\ntitle: victim\n---\nkeep me\n", encoding="utf-8")
    ks = FileStore()
    for bad in ("../victim", "..\\victim", "../../ws/victim", "/etc/passwd", "a/b", ".."):
        assert not safe_id(bad)
        assert ks.update_finding(str(base), bad, {"status": "validated"}) is None
        assert ks.delete_item(str(base), bad) is False
        assert ks.update_data(str(base), bad, {"body": "x"}) is None
    assert victim.read_text(encoding="utf-8").endswith("keep me\n")
    row = ks.write_data(str(base), kind="../../evil", title="t", body="b")  # kind is never a path fragment
    assert row["kind"] == "note" and (base / "overview" / "notes").is_dir()
    assert not list(tmp_path.glob("**/evil*"))


def test_databody_kind_is_constrained():
    import pytest
    from pydantic import ValidationError

    from app.schemas import DataBody

    assert DataBody(kind="Endpoint").kind == "endpoint"
    with pytest.raises(ValidationError):
        DataBody(kind="../../x")


def test_poc_links_stay_inside_the_workspace(tmp_path):
    """P4: the UI's vscode:// link target is never an agent-chosen path outside the workspace."""
    from app.knowledge import FileStore

    base = tmp_path / "ws" / "outputs"
    base.mkdir(parents=True)
    ks = FileStore()
    inside = ks._poc_abs(str(base), "outputs/validation/poc.py")
    assert inside and inside.endswith("poc.py")
    assert ks._poc_abs(str(base), str(tmp_path / "elsewhere" / "x.sh")) is None
    assert ks._poc_abs(str(base), "../../etc/passwd") is None
    assert ks._poc_abs(str(base), "") is None
