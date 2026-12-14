"""Cross-engagement lessons endpoints (``lessons``) on their own APIRouter — one ``include_router`` line in main.py.

  GET    /api/lessons          every stored lesson (newest first)
  PUT    /api/lessons/{id}     edit title / tags / body (re-sanitised)
  DELETE /api/lessons/{id}
"""

from __future__ import annotations

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from . import lessons

router = APIRouter()


class LessonPatch(BaseModel):
    title: str | None = None
    tags: list[str] | str | None = None
    body: str | None = None


@router.get("/api/lessons")
async def list_lessons() -> list[dict]:
    return lessons.list_lessons()


@router.put("/api/lessons/{lid}")
async def update_lesson(lid: str, body: LessonPatch) -> dict:
    row = lessons.update_lesson(lid, title=body.title, tags=body.tags, body=body.body)
    if row is None:
        raise HTTPException(status_code=404, detail="lesson not found")
    return row


@router.delete("/api/lessons/{lid}")
async def delete_lesson(lid: str) -> dict:
    if not lessons.delete_lesson(lid):
        raise HTTPException(status_code=404, detail="lesson not found")
    return {"ok": True}
