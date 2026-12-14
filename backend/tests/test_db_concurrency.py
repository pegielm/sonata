"""DocStore: one sqlite connection shared across threads — reads and writes must both be serialized."""

from __future__ import annotations

import threading

from app.db import DocStore


def test_wal_and_synchronous_normal(tmp_path):
    s = DocStore(tmp_path / "sub" / "t.db")
    assert s._conn.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal"
    assert s._conn.execute("PRAGMA synchronous").fetchone()[0] == 1  # NORMAL
    s._conn.close()


def test_api_unchanged(tmp_path):
    s = DocStore(tmp_path / "t.db")
    doc = {"id": "a", "n": 1}
    assert s.put("c", "a", doc) is doc
    assert s.get("c", "a") == doc and s.get("c", "zz") is None
    s.put("c", "a", {"id": "a", "n": 2})
    s.put("other", "a", {"x": 1})
    assert s.all("c") == [{"id": "a", "n": 2}] and s.all("empty") == []
    s.delete("c", "a")
    assert s.get("c", "a") is None and s.all("other") == [{"x": 1}]
    s._conn.close()
    assert DocStore(tmp_path / "t.db").all("other") == [{"x": 1}]  # durable across reopen


def test_concurrent_readers_and_writers(tmp_path):
    s = DocStore(tmp_path / "t.db")
    writers, per, readers = 4, 60, 4
    errors: list[BaseException] = []
    stop = threading.Event()
    start = threading.Barrier(writers + readers)

    def write(w: int) -> None:
        try:
            start.wait()
            for i in range(per):
                s.put("docs", f"{w}-{i}", {"w": w, "i": i, "pad": "x" * 200})
                if i % 7 == 0:
                    s.put("tmp", f"{w}-{i}", {"i": i})
                    s.delete("tmp", f"{w}-{i}")
        except BaseException as e:  # noqa: BLE001
            errors.append(e)

    def read() -> None:
        try:
            start.wait()
            while not stop.is_set():
                rows = s.all("docs")
                assert all(set(r) == {"w", "i", "pad"} for r in rows)  # never a half-written row
                got = s.get("docs", "0-0")
                assert got is None or got["i"] == 0
        except BaseException as e:  # noqa: BLE001
            errors.append(e)

    ws = [threading.Thread(target=write, args=(w,)) for w in range(writers)]
    rs = [threading.Thread(target=read) for _ in range(readers)]
    for t in ws + rs:
        t.start()
    for t in ws:
        t.join(60)
    stop.set()
    for t in rs:
        t.join(60)
    assert not errors, errors
    assert not any(t.is_alive() for t in ws + rs)
    assert len(s.all("docs")) == writers * per and s.all("tmp") == []
    s._conn.close()
