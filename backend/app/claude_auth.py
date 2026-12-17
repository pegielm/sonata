"""How a Claude CLI worker inside the Docker sandbox authenticates.

Why this exists: the Claude CLI refreshes its OAuth login with a ROTATING refresh token. When the operator's
``~/.claude/.credentials.json`` was bind-mounted read-only into the container, the CLI inside refreshed the
login, could not write the new token back, and the operator's host login ended up with a refresh token that had
already been used ("OAuth session expired and could not be refreshed"). So sandboxed Claude workers no longer
get the login file. They authenticate with one of:

* a LONG-LIVED token from ``claude setup-token``, which the CLI reads from ``CLAUDE_CODE_OAUTH_TOKEN`` (verified
  in the bundled CLI 2.1.x: the variable is honoured and preferred over a stored login; the SDK's
  ``session_resume`` treats it as env-based auth too). Sources, first match wins:

  1. the process environment ``CLAUDE_CODE_OAUTH_TOKEN`` (quarantined by :mod:`envguard` at startup and
     returned only by ``envguard.runtime_auth("claude")``);
  2. the sonata secret store: Settings → Connections → "Claude long-lived token (for Docker workers)",
     ``SETTINGS["claude"]["oauth_token"]`` (sealed at rest by :mod:`secret_store`, write-only in the API);
  3. a file named by ``SONATA_CLAUDE_TOKEN_FILE`` (read at use time; a warning when it is group/world readable
     on POSIX).

* an API key / gateway credential (``ANTHROPIC_API_KEY``, ``ANTHROPIC_AUTH_TOKEN``, a claude gateway connection's
  key) or a cloud provider switch (``CLAUDE_CODE_USE_BEDROCK`` / ``CLAUDE_CODE_USE_VERTEX``). These win over the
  token (the CLI would prefer them anyway), and the token is then not sent into the container at all.

Without either, a sandboxed Claude worker is REFUSED with an actionable error. The old behaviour (read-only mount
of the login file) is only available as an explicit, documented-risky opt-in: ``SONATA_SANDBOX_CREDS_CLAUDE=mount``
(or an explicit list of files), used only when no token or API key is available.

The token value crosses into the container BY NAME only (``docker exec -e CLAUDE_CODE_OAUTH_TOKEN``, the value
in the docker client's environment): it never appears in docker argv, logs, events, transcripts or preflight
output. Host (non-sandbox) Claude runs are unchanged: they use the operator's normal login, and a token from the
secret store or file is never forced on them (a token the operator put in the process environment reaches the
host CLI as before, because that is the CLI's own documented behaviour for that variable).
"""

from __future__ import annotations

import logging
import os
import re
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

log = logging.getLogger("claude_auth")

TOKEN_ENV = "CLAUDE_CODE_OAUTH_TOKEN"
TOKEN_FILE_ENV = "SONATA_CLAUDE_TOKEN_FILE"
MOUNT_ENV = "SONATA_SANDBOX_CREDS_CLAUDE"
MOUNT_OPT_IN = "mount"
SETTINGS_KEY = "claude"
SETTINGS_FIELD = "oauth_token"
# Credentials the CLI prefers over CLAUDE_CODE_OAUTH_TOKEN (API key, gateway bearer) and cloud-provider switches.
API_KEY_VARS: tuple[str, ...] = ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN")
CLOUD_SWITCHES: tuple[str, ...] = ("CLAUDE_CODE_USE_BEDROCK", "CLAUDE_CODE_USE_VERTEX")
_MAX_TOKEN_LEN = 4096
_MIN_TOKEN_LEN = 16
_TOKEN_RE = re.compile(r"^[\x21-\x7e]+$")  # printable ASCII, no whitespace

FIX_HINT = ("run `claude setup-token` and add the token in Settings → Connections (\"Claude long-lived token "
            "(for Docker workers)\"), or set CLAUDE_CODE_OAUTH_TOKEN in sonata's environment")
REFUSAL = ("REFUSED: this Claude worker would run inside the Docker sandbox, but no long-lived Claude token or "
           "Anthropic API key is configured. Sonata no longer mounts your ~/.claude login into containers: the "
           "CLI there refreshes the login with a single-use refresh token it cannot write back, which logs you "
           "out on the host. Fix: " + FIX_HINT + ". (Risky alternative: SONATA_SANDBOX_CREDS_CLAUDE=mount "
           "restores the read-only login mount and may invalidate your host login.) Nothing was started.")


# ---------------------------------------------------------------------------------------------------------
# token sources
# ---------------------------------------------------------------------------------------------------------
def validate_token(value: str) -> str | None:
    """None when `value` looks like a usable token, else an operator-facing reason (never echoes the value)."""
    v = (value or "").strip()
    if not v:
        return "the token is empty"
    if len(v) < _MIN_TOKEN_LEN or len(v) > _MAX_TOKEN_LEN:
        return f"the token must be {_MIN_TOKEN_LEN}–{_MAX_TOKEN_LEN} characters"
    if not _TOKEN_RE.match(v):
        return "the token must be a single line with no spaces"
    return None


def _settings_block(settings: Mapping[str, Any] | None) -> dict:
    if settings is None:
        from .state import SETTINGS as settings  # noqa: N811 — lazy
        if SETTINGS_KEY not in settings:
            # headless `sonata engage` / `sonata preflight` never restore the settings doc into SETTINGS:
            # read the stored block directly (db.get opens sealed secrets)
            try:
                from .db import db
                doc = db.get("settings", "singleton") or {}
                blk = doc.get(SETTINGS_KEY)
                return dict(blk) if isinstance(blk, dict) else {}
            except Exception:  # noqa: BLE001 — no DB here
                return {}
    blk = (settings or {}).get(SETTINGS_KEY)
    return dict(blk) if isinstance(blk, dict) else {}


def stored_token(settings: Mapping[str, Any] | None = None) -> str:
    """The token kept in the secret store ('' when unset or unreadable). An ``env:NAME`` reference resolves."""
    raw = _settings_block(settings).get(SETTINGS_FIELD)
    if not isinstance(raw, str) or not raw.strip():
        return ""
    from . import secret_store

    try:
        return (secret_store.resolve(raw.strip()) or "").strip()
    except secret_store.SecretError:
        log.error("the stored Claude token could not be opened (tampered, or another user's key) — treating as "
                  "unset")
        return ""


def _file_path(environ: Mapping[str, str] | None) -> str:
    env = os.environ if environ is None else environ
    return str(env.get(TOKEN_FILE_ENV) or "").strip()


def file_warning(path: str) -> str:
    """'' or an operator-facing warning about the token file (missing, unreadable, too open)."""
    if not path:
        return ""
    p = Path(path).expanduser()
    try:
        st = p.stat()
    except OSError:
        return f"{TOKEN_FILE_ENV} points at a file that does not exist or cannot be read"
    if not stat.S_ISREG(st.st_mode):
        return f"{TOKEN_FILE_ENV} must point at a regular file"
    if os.name == "posix" and st.st_mode & 0o077:
        return (f"the token file ({TOKEN_FILE_ENV}) is readable by other users (mode "
                f"{stat.S_IMODE(st.st_mode):o}); run `chmod 600` on it")
    return ""


def file_token(environ: Mapping[str, str] | None = None) -> str:
    """The token read NOW from ``$SONATA_CLAUDE_TOKEN_FILE`` ('' when unset / unreadable / invalid)."""
    path = _file_path(environ)
    if not path:
        return ""
    warn = file_warning(path)
    if warn and "readable by other users" not in warn:
        log.warning("claude token file: %s", warn)
        return ""
    if warn:
        log.warning("claude token file: %s", warn)  # still used: the operator chose this file
    try:
        with open(Path(path).expanduser(), "r", encoding="utf-8") as fh:
            v = fh.read(_MAX_TOKEN_LEN + 2).strip()
    except (OSError, UnicodeDecodeError) as exc:
        log.warning("claude token file could not be read (%s)", type(exc).__name__)
        return ""
    if validate_token(v):
        log.warning("claude token file does not contain a usable token (%s)", validate_token(v))
        return ""
    return v


def token(*, settings: Mapping[str, Any] | None = None,
          environ: Mapping[str, str] | None = None) -> tuple[str, str]:
    """(token, source) — source is 'env' | 'settings' | 'file', or ('', '') when none is configured.
    `environ` overrides the process environment (tests); by default env lookups go through envguard (the
    quarantine stash)."""
    if environ is not None:
        v = str(environ.get(TOKEN_ENV) or "").strip()
    else:
        from . import envguard
        v = (envguard.getenv(TOKEN_ENV) or "").strip()
    if v:
        return v, "env"
    v = stored_token(settings)
    if v:
        return v, "settings"
    v = file_token(environ)
    if v:
        return v, "file"
    return "", ""


def _truthy(v: Any) -> bool:
    return str(v or "").strip().lower() not in ("", "0", "false", "no", "off")


def api_auth_in(env: Mapping[str, Any]) -> str:
    """The name of the API-key / gateway / cloud credential present in `env` ('' = none)."""
    for k in API_KEY_VARS:
        if str(env.get(k) or "").strip():
            return k
    for k in CLOUD_SWITCHES:
        if _truthy(env.get(k)):
            return k
    return ""


def mount_opt_in(environ: Mapping[str, str] | None = None) -> bool:
    """True when the operator explicitly asked for the (risky) read-only login-file mount:
    ``SONATA_SANDBOX_CREDS_CLAUDE=mount`` or an explicit file list (anything except '' / 'none')."""
    env = os.environ if environ is None else environ
    if str(env.get("SONATA_SANDBOX_CREDS", "")).strip().lower() == "none":
        return False
    v = env.get(MOUNT_ENV)
    if v is None:
        return False
    return v.strip().lower() not in ("", "none")


# ---------------------------------------------------------------------------------------------------------
# the sandbox decision
# ---------------------------------------------------------------------------------------------------------
@dataclass
class SandboxAuth:
    """How one sandboxed Claude worker authenticates. `mode`: 'api_key' | 'token' | 'mount' | 'none'.
    `token` is the value to hand the docker client (only in 'token' mode; never logged — repr hides it)."""

    mode: str
    source: str = ""          # token source ('env' | 'settings' | 'file') or the API-key variable name
    mount: bool = False       # mount the login file read-only (only the explicit opt-in)
    refusal: str | None = None
    token: str = field(default="", repr=False)

    def apply(self, env: Mapping[str, Any]) -> dict:
        """`env` for the docker client: the token added in 'token' mode, removed in every other mode (so it never
        crosses into the container unless it is the credential in use)."""
        out = {k: v for k, v in env.items() if k != TOKEN_ENV}
        if self.mode == "token" and self.token:
            out[TOKEN_ENV] = self.token
        return out


def sandbox_auth(env: Mapping[str, Any] | None = None, *, settings: Mapping[str, Any] | None = None,
                 environ: Mapping[str, str] | None = None) -> SandboxAuth:
    """Decide how a containerized Claude worker authenticates. `env`: the environment its CLI would get
    (runtime_auth + options.env — a gateway connection's key shows up here). API key > token > mount opt-in >
    refuse."""
    env = env or {}
    api = api_auth_in(env)
    if api:
        return SandboxAuth("api_key", source=api)
    tok, src = (str(env.get(TOKEN_ENV) or "").strip(), "env") if str(env.get(TOKEN_ENV) or "").strip() else ("", "")
    if not tok:
        tok, src = token(settings=settings, environ=environ)
    if tok:
        return SandboxAuth("token", source=src, token=tok)
    if mount_opt_in(environ):
        return SandboxAuth("mount", source="mount", mount=True)
    return SandboxAuth("none", refusal=REFUSAL)


def default_cli_env() -> dict:
    """What a Claude CLI would get with no per-seat connection: os.environ (quarantined) + runtime_auth."""
    from . import envguard
    return {**os.environ, **envguard.runtime_auth("claude")}


def status(*, settings: Mapping[str, Any] | None = None, environ: Mapping[str, str] | None = None) -> dict:
    """Public view (never the value): which credential a sandboxed Claude worker would use."""
    tok, src = token(settings=settings, environ=environ)
    env_for_api = dict(environ) if environ is not None else default_cli_env()
    return {
        "claude_token_set": bool(tok),
        "claude_token_source": src or None,
        "claude_token_stored": bool(stored_token(settings)),
        "claude_api_key_set": bool(api_auth_in(env_for_api)),
        "claude_token_file_warning": file_warning(_file_path(environ)) or None,
        "claude_mount_opt_in": mount_opt_in(environ),
    }


# ---------------------------------------------------------------------------------------------------------
# settings (SETTINGS["claude"]) — write-only secret
# ---------------------------------------------------------------------------------------------------------
def public_view(settings: Mapping[str, Any] | None = None) -> dict:
    """What GET /api/settings returns under ``claude``: only whether a token is stored (+ the effective source)."""
    st = status(settings=settings)
    return {"oauth_token_set": st["claude_token_stored"], "token_source": st["claude_token_source"],
            "api_key_set": st["claude_api_key_set"], "token_file_warning": st["claude_token_file_warning"]}


def merge_update(current: Mapping[str, Any] | None, patch: Mapping[str, Any]) -> dict:
    """Apply a settings PUT patch to the stored ``claude`` block. ``oauth_token`` absent/None keeps the stored
    value, "" removes it. Raises ValueError (the message never contains the value)."""
    out = dict(current or {})
    if "oauth_token" in patch and patch["oauth_token"] is not None:
        v = str(patch["oauth_token"]).strip()
        if v:
            why = validate_token(v)
            if why:
                raise ValueError(f"Claude long-lived token: {why}")
        out[SETTINGS_FIELD] = v
    return out
