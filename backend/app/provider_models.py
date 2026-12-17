"""Model metadata pulled from an OpenAI-compatible provider's ``GET /models``.

Used by the connection Test button (main.test_provider) and by the LAZY pull: when an own-loop session starts
on a connection + model that has neither a manual context-window override nor an auto-pulled value, the
metadata is fetched once in the background (never blocking the launch), stored per model on the connection,
and applied to the running agent when it arrives. A failed (or uninformative) pull is remembered so it is
not retried on every launch — only after RETRY_AFTER seconds or when the operator presses Test.

Per-model record (``provider["model_meta"][model_id]``), every key optional — providers differ:
    {"context_window": int, "max_output_tokens": int,
     "effort": {"supported_levels": [str, …], "default_level": str}}
``provider["context_windows"]`` ({model_id: int}) is kept alongside for the context-window resolution.
"""

from __future__ import annotations

import asyncio
import logging
import os
import time
from typing import Any

log = logging.getLogger("provider_models")

RETRY_AFTER = 3600.0   # seconds before a failed lazy pull may be retried
PULL_TIMEOUT = 20.0

_FAILED: dict[str, float] = {}             # provider_id -> monotonic time of the last failed pull
_INFLIGHT: dict[str, asyncio.Task] = {}    # provider_id -> the one running pull


def _int(v: Any) -> int | None:
    return int(v) if isinstance(v, (int, float)) and not isinstance(v, bool) and v > 0 else None


def text_output(m: dict) -> bool | None:
    """Does this model answer in TEXT (so it can run an agent)? From the provider's own metadata where it gives
    any — OpenRouter: ``architecture.output_modalities`` (["image"], ["audio"] …) or ``architecture.modality``
    ("text->image"). None when the provider says nothing."""
    arch = m.get("architecture")
    if not isinstance(arch, dict):
        return None
    outs = arch.get("output_modalities")
    if isinstance(outs, list) and outs:
        return "text" in [str(x).lower() for x in outs]
    modality = str(arch.get("modality") or "")
    if "->" in modality:
        return "text" in modality.split("->", 1)[1].lower().split("+")
    return None


def parse_models(payload: Any) -> list[dict]:
    """``/models`` JSON → [{id, context_window?, max_output_tokens?, effort?: {supported_levels?,
    default_level?}}]. Accepts DeepSeek's field names plus a few common aliases, best-effort."""
    out: list[dict] = []
    for m in ((payload or {}).get("data") or []):
        if not isinstance(m, dict) or not m.get("id"):
            continue
        row: dict = {"id": m["id"]}
        row["context_window"] = _int(m.get("context_window") or m.get("context_length")
                                     or m.get("max_context_window"))
        mo = _int(m.get("max_output_tokens") or m.get("max_completion_tokens"))
        if mo:
            row["max_output_tokens"] = mo
        eff = m.get("effort")
        if isinstance(eff, dict):
            levels = eff.get("supported_levels")
            e: dict = {}
            if isinstance(levels, list) and levels:
                e["supported_levels"] = [str(x) for x in levels]
            if eff.get("default_level"):
                e["default_level"] = str(eff["default_level"])
            if e:
                row["effort"] = e
        tout = text_output(m)
        if tout is not None:
            row["text_output"] = tout
        out.append(row)
    return out


async def probe(base_url: str, api_key: str | None) -> list[dict]:
    """GET <base>/models — verifies the key AND returns the live models with their metadata."""
    import httpx

    headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}
    async with httpx.AsyncClient(timeout=15) as c:
        r = await c.get(base_url.rstrip("/") + "/models", headers=headers)
    r.raise_for_status()
    return parse_models(r.json())


def store(p: dict, probed: list[dict]) -> dict[str, int]:
    """Merge probed metadata into the connection record (never touches the MANUAL ``context_window``).
    Returns the per-model context windows found in this probe."""
    windows = {m["id"]: m["context_window"] for m in probed if m.get("context_window")}
    if windows:
        p["context_windows"] = {**(p.get("context_windows") or {}), **windows}
    meta = dict(p.get("model_meta") or {})
    for m in probed:
        row = {k: v for k, v in m.items() if k != "id" and v is not None}
        if row:
            meta[m["id"]] = {**(meta.get(m["id"]) or {}), **row}
    if meta:
        p["model_meta"] = meta
    return windows


def clear_failure(provider_id: str) -> None:
    _FAILED.pop(provider_id, None)


def enabled() -> bool:
    return os.environ.get("SONATA_LAZY_MODELS", "1") != "0"


def _needs_pull(p: dict, model: str | None) -> bool:
    manual = p.get("context_window")
    if isinstance(manual, (int, float)) and manual and int(manual) > 0:
        return False
    return not (p.get("context_windows") or {}).get((model or "").strip())


async def _pull(provider_id: str) -> None:
    from .db import db
    from .orchestration import _DEFAULT_BASE
    from .state import PROVIDERS

    p = PROVIDERS.get(provider_id)
    if p is None:
        return
    base = (p.get("base_url") or "").strip() or _DEFAULT_BASE.get(p.get("kind", ""), "")
    try:
        if not base:
            raise RuntimeError("connection has no base_url")
        probed = await asyncio.wait_for(probe(base, p.get("api_key")), timeout=PULL_TIMEOUT)
        if store(p, probed):
            db.put("providers", provider_id, p)
        else:
            _FAILED[provider_id] = time.monotonic()  # reachable but reports no window: don't re-ask each launch
    except Exception as exc:  # noqa: BLE001 — logged once per retry window, never raised into a launch
        _FAILED[provider_id] = time.monotonic()
        log.warning("lazy /models pull failed for connection %s (%s: %s) — using the built-in context "
                    "estimate; retried in %d min or on Test", provider_id, type(exc).__name__, exc,
                    int(RETRY_AFTER // 60))


async def _pull_and_apply(provider_id: str, model: str | None, agent: Any) -> None:
    from .state import PROVIDERS

    task = _INFLIGHT.get(provider_id)
    if task is None or task.done():
        task = _INFLIGHT[provider_id] = asyncio.ensure_future(_pull(provider_id))
    try:
        await asyncio.shield(task)
    finally:
        if _INFLIGHT.get(provider_id) is task and task.done():
            _INFLIGHT.pop(provider_id, None)
    p = PROVIDERS.get(provider_id) or {}
    cw = (p.get("context_windows") or {}).get((model or "").strip())
    if cw and agent is not None and getattr(agent, "_ctx_window", None) is None:
        agent._ctx_window = int(cw)  # _ctx_max() reads it: meter + auto-compact threshold update in place


def schedule_lazy_pull(provider_id: str | None, model: str | None, agent: Any = None) -> asyncio.Task | None:
    """Start a background pull when this connection+model has no window yet. Returns the task (or None when
    nothing was started: disabled, already known, or a recent failure is cached). Never blocks, never raises."""
    try:
        from .state import PROVIDERS

        if not enabled() or not provider_id:
            return None
        p = PROVIDERS.get(provider_id)
        if p is None or not _needs_pull(p, model):
            return None
        failed = _FAILED.get(provider_id)
        if failed is not None and time.monotonic() - failed < RETRY_AFTER:
            return None
        return asyncio.ensure_future(_pull_and_apply(provider_id, model, agent))
    except Exception:  # noqa: BLE001 — e.g. no running loop
        return None
