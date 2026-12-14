"""The LOOT endpoints on their own APIRouter (one ``include_router`` line in main.py, before ``_mount_ui()``).

  GET    /api/pentests/{pid}/loot?reveal=false  → [{id, kind, title, value (redacted unless reveal),
         where_found, works_on, notes, source_session_id, source_role, created_at, used_by}]
  DELETE /api/pentests/{pid}/loot/{loot_id}      → {deleted: bool}

Values are REDACTED by default (first 4 chars + length); ``reveal=true`` returns the full value for the one
operator who explicitly asks. The engagement-wide loot store lives in loot.py.
"""

from __future__ import annotations

from fastapi import APIRouter, HTTPException

from . import loot as _loot
from .state import PENTESTS, _outputs_dir

router = APIRouter()


def _base(pid: str) -> str:
    p = PENTESTS.get(pid)
    if p is None:
        raise HTTPException(status_code=404, detail="pentest not found")
    return _outputs_dir(p)


@router.get("/api/pentests/{pid}/loot")
async def list_loot(pid: str, reveal: bool = False, kind: str | None = None) -> list[dict]:
    return _loot.list_loot(_base(pid), kind, reveal=reveal)


@router.delete("/api/pentests/{pid}/loot/{loot_id}")
async def delete_loot(pid: str, loot_id: str) -> dict:
    return {"deleted": _loot.delete(_base(pid), loot_id)}
