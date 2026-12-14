"""Secrets at rest (secret_store.py + the db.py persistence boundary): per-backend round-trip, tamper
detection, env: references, and transparent migration of legacy plaintext rows."""

from __future__ import annotations

import json

import pytest

from app import secret_store as ss
from app.db import DocStore


@pytest.fixture
def keyfile_dir(tmp_path):
    prev = ss._data_dir
    ss.set_data_dir(tmp_path)
    ss.reset_cache()
    yield tmp_path
    ss._data_dir = prev
    ss.reset_cache()


def _need(backend: str):
    if not ss.backend_available(backend):
        pytest.skip(f"secret backend '{backend}' not available on this machine")


@pytest.mark.parametrize("backend", ss.BACKENDS)
def test_round_trip(backend, keyfile_dir):
    _need(backend)
    for plain in ("sk-abc123", "ünïcødé ☃ secret", "x" * 4000):
        enc = ss.protect(plain, backend=backend)
        assert enc.startswith(f"enc:v1:{backend}:") and plain not in enc
        assert ss.reveal(enc) == plain
        assert ss.resolve(enc) == plain
    assert ss.protect("", backend=backend) == ""  # empty stays empty
    enc = ss.protect("v", backend=backend)
    assert ss.protect(enc, backend=backend) == enc  # never double-wraps


@pytest.mark.parametrize("backend", ss.BACKENDS)
def test_tamper_detected(backend, keyfile_dir):
    _need(backend)
    enc = ss.protect("sk-tamper-me", backend=backend)
    head, payload = enc.rsplit(":", 1)
    mid = len(payload) // 2
    flipped = payload[:mid] + ("A" if payload[mid] != "A" else "B") + payload[mid + 1:]
    with pytest.raises(ss.SecretError):
        ss.reveal(f"{head}:{flipped}")
    with pytest.raises(ss.SecretError):
        ss.reveal(f"{head}:")
    with pytest.raises(ss.SecretError):
        ss.reveal("enc:v1:nosuchbackend:abc")


def test_keyfile_created_owner_only(keyfile_dir):
    _need("keyfile")
    import os
    import sys

    p = keyfile_dir / "secret.key"
    assert not p.exists()  # probing availability must not create the key
    ss.protect("x", backend="keyfile")
    assert p.is_file()
    if sys.platform != "win32":
        assert (os.stat(p).st_mode & 0o777) == 0o600


def test_keyfile_wrong_key_fails(keyfile_dir, tmp_path_factory):
    _need("keyfile")
    enc = ss.protect("sk-1", backend="keyfile")
    ss.set_data_dir(tmp_path_factory.mktemp("otherkey"))
    ss.reset_cache()
    ss.protect("force-new-key", backend="keyfile")
    with pytest.raises(ss.SecretError):
        ss.reveal(enc)


def test_untagged_and_env_reference(monkeypatch):
    assert ss.reveal("plain-legacy") == "plain-legacy"
    assert ss.reveal("env:SOME_NAME") == "env:SOME_NAME"  # reveal never resolves; resolve does
    monkeypatch.setenv("SONATA_TEST_SECRET", "from-env")
    assert ss.resolve("env:SONATA_TEST_SECRET") == "from-env"
    monkeypatch.delenv("SONATA_TEST_SECRET")
    assert ss.resolve("env:SONATA_TEST_SECRET") == ""
    assert ss.protect("env:SONATA_TEST_SECRET") == "env:SONATA_TEST_SECRET"  # a reference is never sealed
    assert not ss.is_env_ref("env:bad name") and not ss.is_env_ref("env:")


# ---- persistence boundary (DocStore) ----
def _raw(store: DocStore, coll: str, doc_id: str) -> dict:
    row = store._conn.execute("SELECT data FROM docs WHERE collection=? AND id=?", (coll, doc_id)).fetchone()
    return json.loads(row[0])


@pytest.fixture
def store(tmp_path):
    return DocStore(tmp_path / "s.db")


def _need_active():
    if not ss.active_backend():
        pytest.skip("no secret backend active — values stay plaintext here")


def test_store_seals_provider_and_mcp(store):
    _need_active()
    prov = {"id": "p1", "name": "n", "kind": "openai", "api_key": "sk-PROVIDER"}
    store.put("providers", "p1", prov)
    assert prov["api_key"] == "sk-PROVIDER"  # caller's in-memory doc untouched
    raw = _raw(store, "providers", "p1")
    assert ss.is_protected(raw["api_key"]) and "sk-PROVIDER" not in json.dumps(raw)
    assert store.get("providers", "p1")["api_key"] == "sk-PROVIDER"
    assert store.all("providers")[0]["api_key"] == "sk-PROVIDER"

    mcp = {"id": "m1", "name": "ida", "env": {"TOKEN": "ENVSECRET"}, "headers": {"Authorization": "Bearer HDR"}}
    store.put("mcp_servers", "m1", mcp)
    raw = json.dumps(_raw(store, "mcp_servers", "m1"))
    assert "ENVSECRET" not in raw and "HDR" not in raw and '"TOKEN"' in raw  # names kept, values sealed
    got = store.get("mcp_servers", "m1")
    assert got["env"] == {"TOKEN": "ENVSECRET"} and got["headers"] == {"Authorization": "Bearer HDR"}
    # other collections are untouched
    store.put("presets", "x", {"id": "x", "api_key": "not-a-provider"})
    assert _raw(store, "presets", "x")["api_key"] == "not-a-provider"


def test_store_migrates_plaintext(store):
    _need_active()
    legacy = {"id": "p9", "name": "old", "kind": "deepseek", "api_key": "sk-LEGACY"}
    store._conn.execute("INSERT INTO docs VALUES (?,?,?)", ("providers", "p9", json.dumps(legacy)))
    store._conn.commit()
    docs = store.all("providers")
    assert docs[0]["api_key"] == "sk-LEGACY"  # in memory: plaintext
    raw = _raw(store, "providers", "p9")
    assert ss.is_protected(raw["api_key"]) and "sk-LEGACY" not in json.dumps(raw)  # re-saved protected
    assert store.get("providers", "p9")["api_key"] == "sk-LEGACY"


def test_store_env_reference_never_stores_secret(store, monkeypatch):
    monkeypatch.setenv("SONATA_TEST_PROVIDER_KEY", "sk-FROM-ENV")
    prov = {"id": "p2", "name": "n", "kind": "openai", "api_key": "env:SONATA_TEST_PROVIDER_KEY"}
    store.put("providers", "p2", prov)
    assert prov["api_key"] == "sk-FROM-ENV"  # resolved in memory for call sites
    assert _raw(store, "providers", "p2")["api_key"] == "env:SONATA_TEST_PROVIDER_KEY"
    prov["models"] = "a,b"
    store.put("providers", "p2", prov)  # an unrelated re-save keeps the reference, not the secret
    assert _raw(store, "providers", "p2")["api_key"] == "env:SONATA_TEST_PROVIDER_KEY"
    monkeypatch.setenv("SONATA_TEST_PROVIDER_KEY", "sk-ROTATED")
    assert store.get("providers", "p2")["api_key"] == "sk-ROTATED"  # resolved again on load
    assert "sk-FROM-ENV" not in json.dumps(_raw(store, "providers", "p2"))


def test_store_unreadable_secret_preserved(store):
    bad = {"id": "p3", "name": "n", "kind": "openai", "api_key": "enc:v1:dpapi:AAAAgarbage"}
    store._conn.execute("INSERT INTO docs VALUES (?,?,?)", ("providers", "p3", json.dumps(bad)))
    store._conn.commit()
    doc = store.get("providers", "p3")
    assert doc["api_key"] == ""  # unusable, not a crash
    doc["models"] = "m"
    store.put("providers", "p3", doc)  # re-save must not destroy the stored (maybe recoverable) value
    assert _raw(store, "providers", "p3")["api_key"] == "enc:v1:dpapi:AAAAgarbage"


def test_secret_db_file_not_world_readable(tmp_path):
    import os
    import sys

    if sys.platform == "win32":
        pytest.skip("POSIX permissions only")
    DocStore(tmp_path / "perm.db")
    assert (os.stat(tmp_path / "perm.db").st_mode & 0o077) == 0
