"""The knowledge store's parse cache: a hit skips the YAML parse, but any on-disk change — an external
edit, a delete, a store write — is always picked up."""

from __future__ import annotations

import os
import time
from pathlib import Path

import pytest

from app import knowledge as k
from app.knowledge import FileStore, _load


@pytest.fixture(autouse=True)
def _fresh_cache():
    k._CACHE.clear()
    yield
    k._CACHE.clear()


@pytest.fixture()
def parses(monkeypatch):
    """Count real (uncached) parses."""
    calls: list[str] = []
    real = k._parse

    def spy(path):
        calls.append(Path(path).name)
        return real(path)

    monkeypatch.setattr(k, "_parse", spy)
    return calls


def _age(path: Path, seconds: float = 60) -> None:
    """Backdate a file so it is outside the 'recently modified' window and therefore cacheable."""
    t = time.time() - seconds
    os.utime(path, (t, t))


def _age_all(base: Path) -> None:
    for p in base.rglob("*.md"):
        _age(p)


def _seed(base: Path) -> FileStore:
    s = FileStore()
    s.write_data(str(base), kind="component", title="Auth service", body="handles login", tags=["a"])
    s.write_data(str(base), kind="test_plan", title="Plan", body="step 1")
    s.write_finding(str(base), {"title": "SQLi in login", "severity": "high", "detail": "boom"})
    _age_all(base)
    return s


def test_repeat_lists_hit_the_cache(tmp_path, parses):
    s = _seed(tmp_path)
    first = (s.list_data(str(tmp_path)), s.list_findings(str(tmp_path)))
    n = len(parses)
    assert n == 3
    for _ in range(5):
        assert (s.list_data(str(tmp_path)), s.list_findings(str(tmp_path))) == first
        s.resolve_refs(str(tmp_path), ["Auth service"])
        s.digest(str(tmp_path), ["component", "finding"])
    assert len(parses) == n  # no re-parse


def test_cached_values_are_copies(tmp_path):
    s = _seed(tmp_path)
    rows = s.list_data(str(tmp_path))
    row = next(r for r in rows if r["kind"] == "component")
    row["tags"].append("mutated")
    row["title"] = "changed"
    p = Path(row["abs_path"])
    meta, _ = _load(p)
    meta["title"] = "changed too"
    meta["tags"].append("mutated too")
    again = next(r for r in s.list_data(str(tmp_path)) if r["kind"] == "component")
    assert again["title"] == "Auth service" and again["tags"] == ["a"]


def test_external_edit_is_picked_up(tmp_path, parses):
    s = _seed(tmp_path)
    row = next(r for r in s.list_data(str(tmp_path)) if r["kind"] == "component")
    p = Path(row["abs_path"])
    s.list_data(str(tmp_path))  # warm
    # a user saves the file in their editor (new content → new size/mtime), old enough to be cacheable
    p.write_text(p.read_text(encoding="utf-8").replace("handles login", "handles login AND sessions"),
                 encoding="utf-8")
    _age(p, 30)
    assert next(r for r in s.list_data(str(tmp_path)) if r["kind"] == "component")["body"] == "handles login AND sessions"
    assert s.get_data(str(tmp_path), row["id"])["body"] == "handles login AND sessions"


def test_same_size_edit_with_new_mtime_is_picked_up(tmp_path):
    s = _seed(tmp_path)
    row = next(r for r in s.list_data(str(tmp_path)) if r["kind"] == "component")
    p = Path(row["abs_path"])
    size = p.stat().st_size
    p.write_text(p.read_text(encoding="utf-8").replace("handles login", "HANDLES LOGIN"), encoding="utf-8")
    assert p.stat().st_size == size
    _age(p, 30)  # same size, different mtime than the cached (60 s old) entry
    assert next(r for r in s.list_data(str(tmp_path)) if r["kind"] == "component")["body"] == "HANDLES LOGIN"


def test_just_modified_file_is_never_served_stale(tmp_path, parses):
    """Inside the mtime-granularity window a same-size rewrite can't be told apart by stat, so a freshly
    modified file must not be cached at all."""
    p = tmp_path / "f.md"
    p.write_text("---\ntitle: aaa\n---\n\nbody\n", encoding="utf-8")
    st = p.stat()
    assert _load(p)[0]["title"] == "aaa"
    p.write_text("---\ntitle: bbb\n---\n\nbody\n", encoding="utf-8")
    os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns))  # identical (mtime_ns, size) to the first version
    assert _load(p)[0]["title"] == "bbb"
    assert len(parses) == 2 and str(p) not in k._CACHE


def test_external_delete_and_add_are_picked_up(tmp_path):
    s = _seed(tmp_path)
    rows = s.list_data(str(tmp_path))
    victim = next(r for r in rows if r["kind"] == "component")
    Path(victim["abs_path"]).unlink()  # deleted out-of-band
    assert victim["id"] not in [r["id"] for r in s.list_data(str(tmp_path))]
    assert s.get_data(str(tmp_path), victim["id"]) is None
    fp =Path(s.list_findings(str(tmp_path))[0]["abs_path"])
    fp.unlink()
    assert s.list_findings(str(tmp_path)) == []
    # and a file dropped in by hand appears
    (tmp_path / "overview" / "note-x.md").write_text("---\nid: note-x\nkind: note\ntitle: X\ncreated_at: '2020-01-01'\n---\n\nhi\n", encoding="utf-8")
    assert "note-x" in [r["id"] for r in s.list_data(str(tmp_path))]


def test_store_writes_and_deletes_invalidate(tmp_path):
    s = _seed(tmp_path)
    base = str(tmp_path)
    s.list_data(base), s.list_findings(base)  # warm
    comp = next(r for r in s.list_data(base) if r["kind"] == "component")
    assert comp["abs_path"] in k._CACHE
    s.update_data(base, comp["id"], {"body": "rewritten"})
    assert comp["abs_path"] not in k._CACHE  # explicit invalidation, not just an mtime change
    assert s.get_data(base, comp["id"])["body"] == "rewritten"
    s.write_data(base, kind="component", title="Auth service", body="overwritten")
    assert s.get_data(base, comp["id"])["body"] == "overwritten"
    f = s.list_findings(base)[0]
    s.update_finding(base, f["id"], {"severity": "LOW"})
    assert s.list_findings(base)[0]["severity"] == "low"
    comp_path = s.get_data(base, comp["id"])["abs_path"]
    _age(Path(comp_path))
    s.get_data(base, comp["id"])
    assert comp_path in k._CACHE
    assert s.delete_item(base, comp["id"]) is True
    assert comp_path not in k._CACHE
    assert comp["id"] not in [r["id"] for r in s.list_data(base)]
    assert s.delete_item(base, f["id"]) is True
    assert s.list_findings(base) == []


def test_malformed_file_still_skipped_and_recovers(tmp_path):
    s = _seed(tmp_path)
    bad = tmp_path / "overview" / "broken.md"
    bad.write_text("---\ntitle: [unclosed\n---\nbody\n", encoding="utf-8")
    _age(bad)
    n = len(s.list_data(str(tmp_path)))
    assert len(s.list_data(str(tmp_path))) == n  # cached "malformed" verdict, still skipped
    bad.write_text("---\nid: fixed\nkind: note\ntitle: fixed\ncreated_at: '2020-01-01'\n---\n\nok now\n", encoding="utf-8")
    assert "fixed" in [r["id"] for r in s.list_data(str(tmp_path))]


def test_cache_is_bounded(tmp_path, monkeypatch):
    monkeypatch.setattr(k, "_CACHE_MAX", 8)
    for i in range(30):
        p = tmp_path / f"n{i}.md"
        p.write_text(f"---\ntitle: t{i}\n---\n\nb\n", encoding="utf-8")
        _age(p)
        assert _load(p)[0]["title"] == f"t{i}"
    assert len(k._CACHE) == 8
    assert str(tmp_path / "n29.md") in k._CACHE and str(tmp_path / "n0.md") not in k._CACHE
