"""Shared pytest setup for the backend unit tests.

Isolation is the whole game here: `db.py` reads `$PENTEST_DB` **at import time** and opens that SQLite
file immediately, so we MUST point it at a throwaway path BEFORE any `app.*` module is imported. conftest
is imported before every test module, so setting the env var at module top (not in a fixture) guarantees it.

These tests are fast, deterministic, and make NO model calls. The live/integration harnesses that need a
running backend + real agents live under ../testing and are run explicitly (see testing/README.md).
"""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

# Redirect the doc store to a temp db BEFORE importing app (db path is bound at import). Never touches
# the real data/app.db. Cleaned per-session by the OS temp dir; unlinked here for a clean slate each run.
_TMP_DB = Path(tempfile.gettempdir()) / "sonata_pytest" / "sonata_pytest.db"
_TMP_DB.parent.mkdir(parents=True, exist_ok=True)
_TMP_DB.unlink(missing_ok=True)
os.environ["PENTEST_DB"] = str(_TMP_DB)
# App-owned workspaces (state.DATA_ROOT) go to a throwaway dir too — never ~/.sonata or the source tree.
os.environ.setdefault("SONATA_DATA_DIR", str(Path(tempfile.gettempdir()) / "sonata_pytest_data"))

# No background /models fetches from unit tests (provider_models lazy pull); its own test calls it directly.
os.environ["SONATA_LAZY_MODELS"] = "0"

# The API always requires a credential (auth.py). Tests run with SONATA_TESTING=1 — which only lets the
# Starlette TestClient's `testserver` Host through the loopback Host guard — and every TestClient request
# carries `Authorization: Bearer <the live per-process token>` unless a test opts out by setting
# `client.sonata_noauth = True` (test_auth.py, which exercises the unauthenticated paths itself).
os.environ["SONATA_TESTING"] = "1"

import starlette.testclient as _stc  # noqa: E402

_orig_build_request = _stc.TestClient.build_request
_orig_ws_connect = _stc.TestClient.websocket_connect


def _with_token(client, headers):
    if getattr(client, "sonata_noauth", False):
        return dict(headers or {})
    from app import auth

    tok = auth.current_token()
    hdrs = dict(headers or {})
    if tok and not any(str(k).lower() in ("authorization", "cookie") for k in hdrs):
        hdrs["Authorization"] = f"Bearer {tok}"
    return hdrs


def _build_request(self, method, url, *args, **kwargs):  # every request / stream goes through here
    kwargs["headers"] = _with_token(self, kwargs.get("headers"))
    return _orig_build_request(self, method, url, *args, **kwargs)


def _websocket_connect(self, url, *args, **kwargs):
    kwargs["headers"] = _with_token(self, kwargs.get("headers"))
    return _orig_ws_connect(self, url, *args, **kwargs)


_stc.TestClient.build_request = _build_request
_stc.TestClient.websocket_connect = _websocket_connect
