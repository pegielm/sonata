"""Internal persistence for the app's *structural* state.

The split: **user-facing pentest data lives in files** (the knowledge store, [knowledge.py](knowledge.py)) —
browsable/editable. **Everything else that just needs to survive a restart** — pentests, the per-pentest
agent roster, blueprints, provider connections, settings — lives here in **SQLite**, so the app comes back
exactly as it was left.

Deliberately a tiny **JSON document store** (stdlib `sqlite3`, one `docs(collection, id, data)` table): these
entities are small, mutate as whole objects, and aren't richly queried — a doc store is the least code with
full durability, and a normalized schema can replace it later without touching callers.
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
from pathlib import Path

from . import secret_store

def default_db_path() -> Path:
    """Where the doc store lives. Precedence: $PENTEST_DB (an explicit file — used by tests/harnesses to
    isolate from the real store) > $SONATA_DATA_DIR/app.db (one writable root for containers / packaged
    installs, shared with state.DATA_ROOT) > <repo>/data/app.db (the source-checkout default)."""
    explicit = (os.environ.get("PENTEST_DB") or "").strip()
    if explicit:
        return Path(explicit)
    data_dir = (os.environ.get("SONATA_DATA_DIR") or "").strip()
    if data_dir:
        return Path(data_dir).expanduser() / "app.db"
    return Path(__file__).resolve().parents[2] / "data" / "app.db"


_DB_PATH = default_db_path()


class DocStore:
    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        # One connection shared across threads (check_same_thread=False), so EVERY use — reads included —
        # is serialized by the lock: a cursor read racing a write/commit on the same connection is unsafe.
        self._conn = sqlite3.connect(str(path), check_same_thread=False)
        # WAL + synchronous=NORMAL: commits append to the log without an fsync each (durable across an app
        # crash; only an OS crash/power loss can lose the last commits — never corrupts). Best-effort: a
        # filesystem that can't do WAL just keeps the default journal.
        try:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=NORMAL")
        except sqlite3.Error:
            pass
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS docs "
            "(collection TEXT, id TEXT, data TEXT, PRIMARY KEY (collection, id))"
        )
        self._conn.commit()
        # Secrets at rest (secret_store.py): provider keys + MCP env/headers are sealed on write and opened on
        # read; the key-file backend keeps its key next to the DB. The DB file itself is owner-only (POSIX).
        secret_store.set_data_dir(path.parent, override=False)  # first store (the app's) wins
        if os.name != "nt":
            for suffix in ("", "-wal", "-shm"):
                try:
                    os.chmod(str(path) + suffix, 0o600)
                except OSError:
                    pass

    def put(self, collection: str, doc_id: str, doc: dict) -> dict:
        stored = secret_store.seal_doc(collection, doc_id, doc)
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO docs (collection, id, data) VALUES (?, ?, ?)",
                (collection, doc_id, json.dumps(stored)),
            )
            self._conn.commit()
        return doc

    def all(self, collection: str) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, data FROM docs WHERE collection = ?", (collection,)
            ).fetchall()
        out: list[dict] = []
        for (doc_id, data) in rows:
            try:
                out.append(self._open(collection, doc_id, json.loads(data)))
            except Exception:
                continue
        return out

    def get(self, collection: str, doc_id: str) -> dict | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT data FROM docs WHERE collection = ? AND id = ?", (collection, doc_id)
            ).fetchone()
        return self._open(collection, doc_id, json.loads(row[0])) if row else None

    def _open(self, collection: str, doc_id: str, doc: dict) -> dict:
        """Reveal sealed secrets; transparently re-save any legacy plaintext secret protected."""
        if not secret_store.is_secret_collection(collection) or not isinstance(doc, dict):
            return doc
        doc, migrate = secret_store.open_doc(collection, doc_id, doc)
        if migrate:
            self.put(collection, doc_id, doc)
        return doc

    def delete(self, collection: str, doc_id: str) -> None:
        secret_store.forget_doc(collection, doc_id)
        with self._lock:
            self._conn.execute(
                "DELETE FROM docs WHERE collection = ? AND id = ?", (collection, doc_id)
            )
            self._conn.commit()


db = DocStore(_DB_PATH)
