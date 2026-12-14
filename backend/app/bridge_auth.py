"""Per-session bearer tokens for the localhost pipeline-tool bridge (POST /api/session/{sid}/agent-tool).

The Codex / Cursor runtimes reach this platform's pipeline tools through a helper script (`run.py`) that
POSTs to the backend. Without a secret, ANY local process could post findings/flags as any live session.
Each adapter `issue()`s a fresh random token when it writes its helper, bakes it into the helper (sent as the
`X-Bridge-Token` header), and the endpoint `check()`s it in constant time.

Tokens live in memory only. Across a backend restart they are gone, but every resume path constructs a new
adapter whose `start()` rewrites the helper at the SAME path (`<tools_dir>/<sid>/run.py`) with a freshly
issued token — so the resumed agent's remembered helper path keeps working, and a token from a previous
process is never accepted.
"""

from __future__ import annotations

import hmac
import secrets

HEADER = "X-Bridge-Token"

_TOKENS: dict[str, str] = {}


def issue(sid: str) -> str:
    """Mint (or rotate) the token for `sid` and return it. Rotating invalidates any previous token."""
    tok = secrets.token_urlsafe(32)
    _TOKENS[sid] = tok
    return tok


def check(sid: str, token: str | None) -> bool:
    """True iff `token` is the current token for `sid` (constant-time compare; no token issued -> False)."""
    expected = _TOKENS.get(sid)
    if not expected or not token:
        return False
    return hmac.compare_digest(expected.encode("utf-8"), str(token).encode("utf-8"))


def revoke(sid: str) -> None:
    _TOKENS.pop(sid, None)
