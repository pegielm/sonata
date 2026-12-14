"""Move a pentest's RUNTIME files when its outputs base changes (its ``working_dir`` was edited).

The transcript has a stable app-owned home (``transcripts.stable_base``) and never moves. Everything else an
engagement wrote under the OLD ``<workspace>/outputs`` — ``work/``, ``checkpoints/``, ``loot.json``, the
knowledge sections — is migrated to the NEW one so it stays visible. Nothing is ever overwritten: a file that
already exists at the destination is kept, and the incoming one is stored beside it with a ``.moved-N`` suffix
(logged). Best-effort: a failure is logged, never raised.
"""

from __future__ import annotations

import logging
import shutil
from pathlib import Path

log = logging.getLogger("pentest")

# Never migrated: the transcript (stable location; a legacy one keeps being read where it is).
_SKIP = {"transcript.jsonl"}


def _free_name(dst: Path) -> Path:
    n = 1
    while True:
        cand = dst.with_name(f"{dst.name}.moved-{n}")
        if not cand.exists():
            return cand
        n += 1


def _merge(src: Path, dst: Path, moved: list[str], kept_both: list[str]) -> None:
    if src.is_dir():
        dst.mkdir(parents=True, exist_ok=True)
        for child in list(src.iterdir()):
            _merge(child, dst / child.name, moved, kept_both)
        try:
            src.rmdir()
        except OSError:
            pass
        return
    if dst.exists():
        alt = _free_name(dst)
        shutil.move(str(src), str(alt))
        kept_both.append(str(alt))
        log.warning("relocate: %s already exists — kept both (incoming stored as %s)", dst, alt.name)
    else:
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(src), str(dst))
        moved.append(str(dst))


def relocate_outputs(old_base: str | None, new_base: str | None) -> dict:
    """Migrate runtime files from `old_base` to `new_base`. Returns {moved: [...], kept_both: [...]}."""
    out: dict = {"moved": [], "kept_both": []}
    if not old_base or not new_base:
        return out
    try:
        old, new = Path(old_base), Path(new_base)
        if not old.is_dir() or old.resolve() == new.resolve():
            return out
        for child in list(old.iterdir()):
            if child.name in _SKIP:
                continue
            _merge(child, new / child.name, out["moved"], out["kept_both"])
    except Exception:  # noqa: BLE001
        log.exception("relocate_outputs failed (%s -> %s)", old_base, new_base)
    return out


def apply_change(pentest: dict, mutate) -> dict:
    """Run `mutate()` (which edits the pentest dict in place) and, if that changed its outputs base, migrate
    the runtime files. Returns relocate_outputs' result."""
    from .state import _outputs_dir
    try:
        old = _outputs_dir(pentest)
    except Exception:  # noqa: BLE001
        old = None
    mutate()
    from .state import _is_managed_dir
    if not old or not _is_managed_dir(old):
        return {"moved": [], "kept_both": []}  # only an APP-OWNED base is migrated; a user's dir is left alone
    try:
        new = _outputs_dir(pentest)
    except Exception:  # noqa: BLE001
        new = None
    return relocate_outputs(old, new)
