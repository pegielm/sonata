"""Keep the backend's secrets out of every agent's environment.

Agent CLIs are spawned by SDKs that copy ``os.environ`` wholesale into the child (the Claude Agent SDK
overlays it under ``options.env``; the Codex SDK starts from ``os.environ.copy()``), and the shells those
CLIs run inherit it again. So at startup :func:`quarantine` MOVES every credential-looking variable
(``SCRUB_ENV_PATTERNS``: ``*_KEY``, ``*_TOKEN``, ``*_SECRET``, ``*PASSWORD*``, provider prefixes …, and
``SONATA_TOKEN``) out of ``os.environ`` into a private in-process stash:

  * code that needs one reads it with :func:`getenv` (``env:NAME`` secret references, the Anthropic model
    list, …);
  * a runtime that genuinely needs a key to authenticate gets exactly that key, explicitly, via
    :func:`runtime_auth` / :func:`runtime_env` — the Claude CLI its Anthropic credential, Codex its OpenAI
    key, Copilot its GitHub token, Cursor its API key — and nothing else;
  * ``SONATA_TOKEN`` (the API token) is never handed to any child.

Limits (documented in README): a variable present when the process STARTED is still visible in
``/proc/<pid>/environ`` on Linux to processes of the same user, and a runtime's own key is visible to the
shells that runtime spawns (Codex and the Claude CLI scrub their shells' environment; Cursor does not).
"""

from __future__ import annotations

import fnmatch
import os

# Environment variables NEVER handed to an agent's shell: provider/API credentials the backend itself holds.
# Matched case-insensitively with fnmatch; everything else (PATH, HOME, TEMP, proxies, locale, …) is kept.
SCRUB_ENV_PATTERNS: tuple[str, ...] = (
    "*_KEY", "*_TOKEN", "*_SECRET", "*PASSWORD*",
    "ANTHROPIC_*", "OPENAI_*", "DEEPSEEK_*", "GEMINI_*",
    "GITHUB_TOKEN", "GH_TOKEN", "AWS_*",
)

# The credential(s) each agent runtime may authenticate with — passed to THAT runtime only.
RUNTIME_KEYS: dict[str, tuple[str, ...]] = {
    # (plus the non-secret ANTHROPIC_* / OPENAI_* switches those CLIs read, which the patterns also catch)
    "claude": ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN", "ANTHROPIC_BASE_URL",
               "ANTHROPIC_MODEL", "ANTHROPIC_SMALL_FAST_MODEL", "ANTHROPIC_CUSTOM_HEADERS"),
    "codex": ("OPENAI_API_KEY", "CODEX_API_KEY", "OPENAI_BASE_URL", "OPENAI_ORG_ID", "OPENAI_PROJECT"),
    "copilot": ("COPILOT_GITHUB_TOKEN", "GH_TOKEN", "GITHUB_TOKEN"),
    "cursor": ("CURSOR_API_KEY",),
}
NEVER_FORWARD = frozenset({"SONATA_TOKEN"})

_STASH: dict[str, str] = {}


def is_sensitive(name: str) -> bool:
    n = name.upper()
    if n in NEVER_FORWARD:
        return True
    return any(fnmatch.fnmatchcase(n, p) for p in SCRUB_ENV_PATTERNS)


def scrub(env: dict[str, str] | None = None) -> dict[str, str]:
    """A COPY of `env` (default: os.environ) minus every sensitive variable."""
    src = dict(os.environ if env is None else env)
    return {k: v for k, v in src.items() if not is_sensitive(k)}


def quarantine() -> list[str]:
    """Move every sensitive variable from os.environ into the private stash. Idempotent; returns the names
    moved this call."""
    moved = []
    for k in list(os.environ):
        if is_sensitive(k):
            _STASH[k] = os.environ.pop(k)
            moved.append(k)
    return moved


def getenv(name: str, default: str | None = None) -> str | None:
    """os.environ first (a value set after quarantine), then the stash."""
    v = os.environ.get(name)
    if v is not None:
        return v
    return _STASH.get(name, default)


def stashed(name: str) -> str | None:
    return _STASH.get(name)


def runtime_auth(runtime: str) -> dict[str, str]:
    """The authentication variables `runtime` may use (only those that are set). Claude on Bedrock/Vertex
    additionally gets its cloud credentials (AWS_* when CLAUDE_CODE_USE_BEDROCK is set)."""
    names = list(RUNTIME_KEYS.get(runtime, ()))
    if runtime == "claude" and (getenv("CLAUDE_CODE_USE_BEDROCK") or "").strip() not in ("", "0"):
        names += sorted(k for k in {*os.environ, *_STASH} if k.upper().startswith("AWS_"))
    out = {}
    for n in names:
        if n in NEVER_FORWARD:
            continue
        v = getenv(n)
        if v:
            out[n] = v
    return out


def runtime_env(runtime: str) -> dict[str, str]:
    """A full child environment for `runtime`'s CLI: the scrubbed process env + that runtime's own key(s)."""
    return {**scrub(), **runtime_auth(runtime)}
