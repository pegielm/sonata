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
_TMP_DB = Path(tempfile.gettempdir()) / "sonata_pytest.db"
_TMP_DB.unlink(missing_ok=True)
os.environ["PENTEST_DB"] = str(_TMP_DB)

# No background /models fetches from unit tests (provider_models lazy pull); its own test calls it directly.
os.environ["SONATA_LAZY_MODELS"] = "0"
