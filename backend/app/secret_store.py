"""Secrets at rest — provider API keys and MCP server env/headers in the SQLite doc store.

`protect(value)` turns a plaintext secret into a tagged, encrypted string; `reveal(stored)` turns it back.
The tagged format is ``enc:v1:<backend>:<payload>`` so a value says which backend can open it and an
untagged (legacy plaintext) value is recognisable — `reveal` returns it unchanged, which is what makes the
migration transparent (db.py re-saves such values protected the first time it loads them).

Backends, in order of preference (the first usable one protects NEW values; `reveal` opens any tag whose
backend is usable on this machine):

  * ``keyring``  — the optional `keyring` package, when importable AND backed by a real OS store. It holds
                   a random Fernet master key; values are Fernet tokens (AES-128-CBC + HMAC-SHA256).
  * ``dpapi``    — Windows DPAPI via ctypes (CryptProtectData, current-user scope). The blob carries its own
                   integrity check, so tampering makes CryptUnprotectData fail.
  * ``keyfile``  — a Fernet key in ``<data dir>/secret.key`` created 0600 (best effort on Windows, where
                   POSIX modes don't apply — the file inherits the per-user profile ACL).

All encryption is delegated to `cryptography` (Fernet) or the OS — there is NO homemade crypto here. If no
backend is usable (no keyring, not Windows, no `cryptography`), `protect` returns the value unchanged and
the doc store relies on the DB file's 0600 permissions; `status()` reports that.

References: a value ``env:NAME`` is a pointer, not a secret — it is stored as-is and `resolve()` reads the
environment variable NAME. `reveal` leaves it untouched (it is untagged); `resolve` is what callers use.

Override the backend choice with ``SONATA_SECRET_BACKEND=keyring|dpapi|keyfile|none``.
"""

from __future__ import annotations

import base64
import logging
import os
import re
import sys
import threading
from pathlib import Path

log = logging.getLogger("pentest.secrets")

PREFIX = "enc:v1:"
_ENV_RE = re.compile(r"^env:([A-Za-z_][A-Za-z0-9_]*)$")
_KEYRING_SERVICE = "sonata"
_KEYRING_USER = "secret-store-master-key"
_DPAPI_ENTROPY = b"sonata-secret-store-v1"

_lock = threading.Lock()
_data_dir: Path | None = None
_cache: dict[str, object] = {}  # backend name -> Fernet instance / True, plus "_active"


class SecretError(Exception):
    """A tagged value could not be opened: tampered/corrupt payload, or its backend is unavailable here."""


# ---- configuration ----
def set_data_dir(path: str | os.PathLike, override: bool = True) -> None:
    """Where the key-file backend keeps `secret.key` (db.py points this at the DB's directory). With
    override=False an already-configured directory is kept (a second, scratch DocStore must not move it)."""
    global _data_dir
    with _lock:
        if not override and _data_dir is not None:
            return
        _data_dir = Path(path)
        _cache.pop("keyfile", None)
        _cache.pop("_active", None)


def _key_file() -> Path:
    base = _data_dir or Path(os.environ.get("PENTEST_DB") or (Path(__file__).resolve().parents[2] / "data" / "app.db")).parent
    return base / "secret.key"


def reset_cache() -> None:
    """Forget cached backend probes/keys (tests; after changing SONATA_SECRET_BACKEND)."""
    with _lock:
        _cache.clear()


# ---- helpers ----
def _fernet_cls():
    try:
        from cryptography.fernet import Fernet  # noqa: PLC0415
        return Fernet
    except Exception:  # noqa: BLE001
        return None


def is_protected(value: object) -> bool:
    return isinstance(value, str) and value.startswith(PREFIX)


def env_ref_name(value: object) -> str | None:
    """`NAME` if value is a well-formed ``env:NAME`` reference, else None."""
    if not isinstance(value, str):
        return None
    m = _ENV_RE.match(value.strip())
    return m.group(1) if m else None


def is_env_ref(value: object) -> bool:
    return env_ref_name(value) is not None


# ---- backend: keyring + Fernet master key ----
def _keyring_fernet():
    if "keyring" in _cache:
        return _cache["keyring"] or None
    f = None
    try:
        Fernet = _fernet_cls()
        if Fernet is not None:
            import keyring  # noqa: PLC0415
            kr = keyring.get_keyring()
            mod = type(kr).__module__
            if "fail" not in mod and "null" not in mod and getattr(kr, "priority", 1) > 0:
                key = keyring.get_password(_KEYRING_SERVICE, _KEYRING_USER)
                if not key:
                    keyring.set_password(_KEYRING_SERVICE, _KEYRING_USER, Fernet.generate_key().decode())
                    key = keyring.get_password(_KEYRING_SERVICE, _KEYRING_USER)
                if key:
                    f = Fernet(key.encode())
    except Exception as exc:  # noqa: BLE001 — keyring missing/locked/headless: just not usable
        log.debug("keyring backend unavailable: %s", exc)
        f = None
    _cache["keyring"] = f or False
    return f


# ---- backend: Windows DPAPI ----
def _dpapi_ok() -> bool:
    if "dpapi" in _cache:
        return bool(_cache["dpapi"])
    ok = False
    if sys.platform == "win32":
        try:
            ok = _dpapi_unprotect(_dpapi_protect(b"probe")) == b"probe"
        except Exception as exc:  # noqa: BLE001
            log.debug("dpapi backend unavailable: %s", exc)
    _cache["dpapi"] = ok
    return ok


def _dpapi_call(fn_name: str, data: bytes) -> bytes:
    import ctypes  # noqa: PLC0415
    from ctypes import wintypes  # noqa: PLC0415

    class DATA_BLOB(ctypes.Structure):  # noqa: N801
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    def _blob(b: bytes):
        buf = ctypes.create_string_buffer(b, len(b))
        return DATA_BLOB(len(b), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char))), buf

    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    fn = getattr(crypt32, fn_name)
    fn.argtypes = [ctypes.POINTER(DATA_BLOB), ctypes.c_void_p, ctypes.POINTER(DATA_BLOB),
                   ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(DATA_BLOB)]
    fn.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p

    blob_in, _keep_in = _blob(data)
    entropy, _keep_ent = _blob(_DPAPI_ENTROPY)
    blob_out = DATA_BLOB()
    CRYPTPROTECT_UI_FORBIDDEN = 0x1
    if not fn(ctypes.byref(blob_in), None, ctypes.byref(entropy), None, None,
              CRYPTPROTECT_UI_FORBIDDEN, ctypes.byref(blob_out)):
        raise OSError(ctypes.get_last_error(), f"{fn_name} failed")
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        kernel32.LocalFree(ctypes.cast(blob_out.pbData, ctypes.c_void_p))


def _dpapi_protect(data: bytes) -> bytes:
    return _dpapi_call("CryptProtectData", data)


def _dpapi_unprotect(data: bytes) -> bytes:
    return _dpapi_call("CryptUnprotectData", data)


# ---- backend: key file + Fernet ----
def _keyfile_fernet(create: bool = True):
    if "keyfile" in _cache:
        return _cache["keyfile"] or None
    Fernet = _fernet_cls()
    f = None
    if Fernet is not None:
        path = _key_file()
        try:
            if not path.exists():
                if not create:
                    return None
                path.parent.mkdir(parents=True, exist_ok=True)
                key = Fernet.generate_key()
                try:
                    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
                except FileExistsError:
                    fd = None  # lost a creation race — read the winner's key below
                if fd is not None:
                    with os.fdopen(fd, "wb") as fh:
                        fh.write(key)
                    try:
                        os.chmod(str(path), 0o600)  # umask-proof on POSIX; read-only bit only on Windows
                    except OSError:
                        pass
            f = Fernet(path.read_bytes().strip())
        except Exception as exc:  # noqa: BLE001
            log.warning("key-file secret backend unavailable (%s): %s", path, exc)
            f = None
    _cache["keyfile"] = f or False
    return f


# ---- dispatch ----
BACKENDS = ("keyring", "dpapi", "keyfile")


def backend_available(name: str) -> bool:
    if name == "keyring":
        return _keyring_fernet() is not None
    if name == "dpapi":
        return _dpapi_ok()
    if name == "keyfile":
        # Usable whenever Fernet is importable; the key file itself is created lazily on first protect().
        return _fernet_cls() is not None
    return False


def active_backend() -> str | None:
    """The backend that protects new values (None → values stay plaintext)."""
    if "_active" in _cache:
        return _cache["_active"] or None  # type: ignore[return-value]
    forced = (os.environ.get("SONATA_SECRET_BACKEND") or "").strip().lower()
    chosen: str | None = None
    if forced == "none":
        chosen = None
    elif forced in BACKENDS:
        chosen = forced if backend_available(forced) else None
        if chosen is None:
            log.warning("SONATA_SECRET_BACKEND=%s is not usable here — secrets stay plaintext", forced)
    else:
        chosen = next((b for b in BACKENDS if backend_available(b)), None)
    _cache["_active"] = chosen or False
    return chosen


def status() -> dict:
    act = active_backend()
    return {"active": act or "plaintext", "available": [b for b in BACKENDS if backend_available(b)]}


def _encrypt(backend: str, data: bytes) -> str:
    if backend == "dpapi":
        return base64.urlsafe_b64encode(_dpapi_protect(data)).decode("ascii")
    f = _keyring_fernet() if backend == "keyring" else _keyfile_fernet()
    if f is None:
        raise SecretError(f"secret backend '{backend}' is not available")
    return f.encrypt(data).decode("ascii")  # type: ignore[attr-defined]


def _decrypt(backend: str, payload: str) -> bytes:
    if backend == "dpapi":
        if not _dpapi_ok():
            raise SecretError("dpapi backend is not available on this machine/user")
        try:
            return _dpapi_unprotect(base64.urlsafe_b64decode(payload.encode("ascii")))
        except Exception as exc:  # noqa: BLE001
            raise SecretError(f"dpapi could not open the value (tampered or another user's): {exc}") from None
    if backend == "keyring":
        f = _keyring_fernet()
    elif backend == "keyfile":
        f = _keyfile_fernet(create=False)
    else:
        raise SecretError(f"unknown secret backend '{backend}'")
    if f is None:
        raise SecretError(f"secret backend '{backend}' is not available")
    try:
        return f.decrypt(payload.encode("ascii"))  # type: ignore[attr-defined]
    except Exception:  # noqa: BLE001 — InvalidToken: wrong key or tampered
        raise SecretError(f"{backend}: value failed authentication (tampered or wrong key)") from None


def protect(value: str, backend: str | None = None) -> str:
    """Plaintext → ``enc:v1:<backend>:<payload>``. Empty values, already-protected values and ``env:``
    references pass through. With no usable backend the value is returned unchanged (plaintext)."""
    if not isinstance(value, str) or not value or is_protected(value) or is_env_ref(value):
        return value
    b = backend or active_backend()
    if not b:
        return value
    return f"{PREFIX}{b}:{_encrypt(b, value.encode('utf-8'))}"


def reveal(stored: str) -> str:
    """Tagged value → plaintext (raises SecretError if it can't be opened). Untagged values — legacy
    plaintext and ``env:`` references — are returned unchanged."""
    if not is_protected(stored):
        return stored
    rest = stored[len(PREFIX):]
    backend, sep, payload = rest.partition(":")
    if not sep or not payload:
        raise SecretError("malformed protected value")
    try:
        return _decrypt(backend, payload).decode("utf-8")
    except UnicodeDecodeError:
        raise SecretError("protected value decoded to invalid UTF-8") from None


def resolve(stored: str) -> str:
    """The value to USE: ``env:NAME`` → os.environ[NAME] ('' if unset), else `reveal(stored)`."""
    name = env_ref_name(stored)
    if name is not None:
        from . import envguard  # lazy: quarantined credentials live in its stash, not os.environ

        val = envguard.getenv(name)
        if val is None:
            log.warning("secret reference env:%s is not set in the environment", name)
            return ""
        return val
    return reveal(stored)


# ---- doc-level wrapping at the persistence boundary (used by db.DocStore) ----
# Which fields of which collections are secrets. In memory (PROVIDERS / MCP_SERVERS) they stay plaintext so
# no call site changes; only the JSON written to SQLite is sealed.
def _secret_paths(collection: str, doc: dict) -> list[tuple[str, ...]]:
    if collection == "providers":
        return [("api_key",)] if isinstance(doc.get("api_key"), str) else []
    if collection == "mcp_servers":
        out: list[tuple[str, ...]] = []
        for field in ("env", "headers"):
            d = doc.get(field)
            if isinstance(d, dict):
                out.extend((field, k) for k, v in d.items() if isinstance(v, str))
        return out
    if collection == "settings":
        paths: list[tuple[str, ...]] = []
        n = doc.get("notify")  # the notification webhook URL (notify.py) carries its token in the path
        if isinstance(n, dict) and isinstance(n.get("url"), str) and n["url"]:
            paths.append(("notify", "url"))
        r = doc.get("research")  # research API keys + the SearXNG URL (research.py)
        if isinstance(r, dict):
            for k in ("brave_api_key", "nvd_api_key", "searxng_url"):
                if isinstance(r.get(k), str) and r[k]:
                    paths.append(("research", k))
        c = doc.get("claude")  # the long-lived Claude token for Docker workers (claude_auth.py)
        if isinstance(c, dict) and isinstance(c.get("oauth_token"), str) and c["oauth_token"]:
            paths.append(("claude", "oauth_token"))
        return paths
    return []


def is_secret_collection(collection: str) -> bool:
    return collection in ("providers", "mcp_servers", "settings")


# (collection, doc_id, path) -> (in-memory value, stored value). Lets a re-save of an unchanged field write
# back exactly what was stored: an `env:` reference stays a reference (the resolved secret is never
# written), and a value we could NOT open (tampered / backend missing → '' in memory) is preserved rather
# than overwritten with ''. Also keeps ciphertext stable across unchanged re-saves.
_known: dict[tuple, tuple[str, str]] = {}


def _get(doc: dict, path: tuple[str, ...]):
    cur = doc
    for p in path[:-1]:
        cur = cur.get(p) or {}
    return cur.get(path[-1])


def _set(doc: dict, path: tuple[str, ...], value: str) -> None:
    cur = doc
    for p in path[:-1]:
        cur = cur[p]
    cur[path[-1]] = value


def _copy(doc: dict, paths) -> dict:
    out = dict(doc)
    for field in {p[0] for p in paths if len(p) > 1}:
        out[field] = dict(doc[field])
    return out


def seal_doc(collection: str, doc_id: str, doc: dict) -> dict:
    """The copy of `doc` to WRITE: secret fields protected. An ``env:NAME`` value in the caller's doc is
    stored as the reference and replaced IN PLACE in `doc` by its resolved value, so in-memory call sites
    see a usable secret immediately."""
    paths = _secret_paths(collection, doc)
    if not paths:
        return doc
    out = _copy(doc, paths)
    for path in paths:
        mem = _get(doc, path)
        key = (collection, doc_id, path)
        if is_env_ref(mem):
            stored = mem.strip()
            mem = resolve(stored)
            _set(doc, path, mem)
        elif key in _known and _known[key][0] == mem:
            stored = _known[key][1]
        else:
            stored = protect(mem)
        _known[key] = (mem, stored)
        _set(out, path, stored)
    return out


def open_doc(collection: str, doc_id: str, doc: dict) -> tuple[dict, bool]:
    """Decode a doc READ from the store (in place). Returns (doc, needs_migration) — True when a non-empty
    plaintext secret was found and a protecting backend is active (the caller re-saves it)."""
    migrate = False
    for path in _secret_paths(collection, doc):
        stored = _get(doc, path)
        key = (collection, doc_id, path)
        if is_protected(stored):
            try:
                mem = reveal(stored)
            except SecretError as exc:
                log.error("cannot open stored secret %s/%s/%s: %s — treating as unset", collection, doc_id,
                          ".".join(path), exc)
                mem = ""
        elif is_env_ref(stored):
            mem = resolve(stored)
        else:
            mem = stored
            if stored and active_backend():
                migrate = True
                _set(doc, path, mem)
                continue  # not recorded: the migration re-save protects it
        _known[key] = (mem, stored)
        _set(doc, path, mem)
    return doc, migrate


def forget_doc(collection: str, doc_id: str) -> None:
    for k in [k for k in _known if k[0] == collection and k[1] == doc_id]:
        _known.pop(k, None)
