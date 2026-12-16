"""Traffic view - browse the recorded HTTP evidence of a pentest and replay a recorded request.

Every ``http_request`` / ``raw_http_request`` an agent makes is stored under
``<workspace>/outputs/evidence`` as an ``ev-…`` request/response pair plus a JSON meta file
(:mod:`app.http_tool`). These routes make that store visible to the operator:

  GET  /api/pentests/{pid}/traffic                 → {items: [summary…], total}  newest first
  GET  /api/pentests/{pid}/traffic/{eid}           → summary + request/response text + integrity check
  POST /api/pentests/{pid}/traffic/{eid}/replay    body {confirm?, headers?, use_cookie_jar?, cookie_jar_session?}
       → re-sends a recorded ``http_request`` exchange as the operator and records it as NEW evidence
         (``replay_of`` points at the original), with a short comparison against the original.

Replay rules: the pentest scope is enforced exactly like an agent request (out-of-scope is refused, never
widened); a state-changing method (anything but GET/HEAD/OPTIONS) needs ``confirm: true``; the pentest's noise
profile paces it; a docker sandbox with networking off refuses it. Header values that were redacted on disk
(Authorization, Cookie, …) are not re-sent unless the operator supplies them in ``headers``.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from . import http_tool
from . import pacing as _pacing
from . import scope as _scope
from .knowledge import knowledge
from .state import PENTESTS, _outputs_dir

router = APIRouter()

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
_REQUEST_TEXT_CAP = 64 * 1024
_RESPONSE_TEXT_CAP = 256 * 1024
_LIST_CAP = 2000
# Hop-by-hop / framing headers the HTTP client sets itself on a replay.
_SKIP_HEADERS = frozenset({"host", "content-length", "transfer-encoding", "connection"})

# Test seam: an httpx transport for replays (None = real network).
_transport: Any = None


class ReplayBody(BaseModel):
    confirm: bool = Field(default=False, description="Required to replay a state-changing method.")
    headers: dict[str, str] | None = Field(default=None, description="Header overrides (e.g. a fresh "
                                           "Authorization value; redacted values are not re-sent otherwise).")
    use_cookie_jar: str | None = Field(default=None, description="Opt in: send the cookies of this http_request "
                                       "cookie jar (by name). Off by default — a replay never uses a jar unless "
                                       "the operator asks.")
    cookie_jar_session: str | None = Field(default=None, description="The agent session that owns the jar "
                                           "(omit for a pentest-shared jar).")


def _pentest(pid: str) -> dict:
    p = PENTESTS.get(pid)
    if p is None:
        raise HTTPException(status_code=404, detail="pentest not found")
    return p


def evidence_dir(pentest: dict) -> str:
    return os.path.join(_outputs_dir(pentest), "evidence")


def _load_meta(d: Path, eid: str) -> dict | None:
    if not http_tool._EVIDENCE_ID_RE.match(eid or ""):  # also blocks path traversal through the id
        return None
    try:
        meta = json.loads((d / f"{eid}.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return meta if isinstance(meta, dict) and meta.get("evidence_id") == eid else None


def _evidence_file(d: Path, eid: str, meta: dict, which: str) -> Path | None:
    """The request/response file of evidence `eid`. The evidence JSON is in an agent-writable directory,
    so its `request_file` / `response_file` are NOT trusted as paths: only the canonical
    `<eid>.request.txt` / `<eid>.response.txt` inside the evidence dir is ever read."""
    canonical = f"{eid}.{which}.txt"
    name = meta.get(f"{which}_file")
    if which == "response" and not name:
        return None  # no response was recorded
    if name is not None and str(name) != canonical:
        return None
    p = d / canonical
    try:
        if p.resolve().parent != d.resolve():
            return None
    except (OSError, RuntimeError):
        return None
    return p


def _kind(meta: dict) -> str:
    tool = str(meta.get("tool") or "")
    if tool:
        return tool
    return "http_request" if meta.get("method") and meta.get("url") else "other"


def _finding_links(base: str) -> dict[str, list[str]]:
    """evidence id → ids of the findings that cite it (directly or in a validation / retest entry)."""
    out: dict[str, list[str]] = {}
    try:
        findings = knowledge.list_findings(base)
    except Exception:  # noqa: BLE001 — a broken findings dir must not break the traffic view
        return out

    def add(eid: Any, fid: str) -> None:
        if isinstance(eid, str) and eid.startswith("ev-") and fid not in out.setdefault(eid, []):
            out[eid].append(fid)

    for f in findings:
        fid = str(f.get("id") or "")
        add(f.get("evidence_id"), fid)
        for key in ("validations", "retest_history"):
            for h in f.get(key) or []:
                if isinstance(h, dict):
                    add(h.get("evidence_id"), fid)
    return out


def summarize(meta: dict, links: dict[str, list[str]] | None = None) -> dict:
    """The list-row view of one evidence meta (defensive: older / other-tool metas lack fields)."""
    eid = str(meta.get("evidence_id") or "")
    kind = _kind(meta)
    if kind == "raw_http_request":
        method = "RAW"
        url = f"{'https' if meta.get('tls') else 'http'}://{meta.get('host')}:{meta.get('port')}"
        status = meta.get("first_status")
    else:
        method = str(meta.get("final_method") or meta.get("method") or "")
        url = str(meta.get("final_url") or meta.get("url") or "")
        status = meta.get("status")
    return {
        "id": eid,
        "tool": kind,
        "method": method,
        "url": url,
        "status": status,
        "elapsed_ms": meta.get("elapsed_ms"),
        "started_at": meta.get("started_at"),
        "response_bytes": meta.get("response_body_bytes"),
        "truncated": bool(meta.get("truncated")),
        "refused": bool(meta.get("refused")),
        "reason": meta.get("refused_reason"),
        "error": meta.get("error"),
        "replay_of": meta.get("replay_of"),
        "findings": (links or {}).get(eid, []),
        "replayable": kind == "http_request" and bool(meta.get("request_file")) and not meta.get("refused"),
    }


def list_traffic(pentest: dict, limit: int = 500) -> dict:
    d = Path(evidence_dir(pentest))
    if not d.is_dir():
        return {"items": [], "total": 0}
    metas = []
    for p in d.glob("ev-*.json"):
        m = _load_meta(d, p.stem)
        if m is not None:
            metas.append(m)
    metas.sort(key=lambda m: (str(m.get("started_at") or ""), str(m.get("evidence_id"))), reverse=True)
    links = _finding_links(_outputs_dir(pentest))
    cap = max(1, min(int(limit or 500), _LIST_CAP))
    return {"items": [summarize(m, links) for m in metas[:cap]], "total": len(metas)}


def _read_text(path: Path, cap: int) -> tuple[str, bool]:
    try:
        raw = path.read_bytes()
    except OSError:
        return "", False
    return raw[:cap].decode("utf-8", "replace"), len(raw) > cap


def parse_request_file(raw: bytes) -> tuple[list[tuple[str, str]], bytes]:
    """(headers, body) of an http_tool request file (request line, ``Name: value`` lines, blank line, body)."""
    head, _sep, body = raw.partition(b"\n\n")
    lines = head.decode("utf-8", "replace").split("\n")[1:]  # drop the request line
    headers: list[tuple[str, str]] = []
    for ln in lines:
        name, sep, value = ln.partition(":")
        if sep and name.strip():
            headers.append((name.strip(), value.strip()))
    return headers, body


@router.get("/api/pentests/{pid}/traffic")
async def get_traffic(pid: str, limit: int = 500) -> dict:
    return list_traffic(_pentest(pid), limit)


@router.get("/api/pentests/{pid}/traffic/{eid}")
async def get_exchange(pid: str, eid: str) -> dict:
    pentest = _pentest(pid)
    d = Path(evidence_dir(pentest))
    meta = _load_meta(d, eid)
    if meta is None:
        raise HTTPException(status_code=404, detail="evidence not found")
    req_p = _evidence_file(d, eid, meta, "request")
    req, req_cut = _read_text(req_p, _REQUEST_TEXT_CAP) if req_p else ("", False)
    resp_p = _evidence_file(d, eid, meta, "response")
    resp_name = resp_p.name if resp_p else None
    resp, resp_cut = _read_text(resp_p, _RESPONSE_TEXT_CAP) if resp_p else ("", False)
    return {
        **summarize(meta, _finding_links(_outputs_dir(pentest))),
        "request": req,
        "request_cut": req_cut,
        "response": resp,
        "response_cut": resp_cut,
        "intact": http_tool.verify_evidence(str(d), eid) if resp_name else None,
        "redirects": meta.get("redirects") or [],
    }


@router.post("/api/pentests/{pid}/traffic/{eid}/replay")
async def replay_exchange(pid: str, eid: str, body: ReplayBody | None = None) -> dict:
    pentest = _pentest(pid)
    b = body or ReplayBody()
    d = Path(evidence_dir(pentest))
    meta = _load_meta(d, eid)
    if meta is None:
        raise HTTPException(status_code=404, detail="evidence not found")
    original = summarize(meta)
    if not original["replayable"]:
        raise HTTPException(status_code=409, detail="only a recorded http_request exchange can be replayed")
    method, url = original["method"].upper(), original["url"]
    if method not in SAFE_METHODS and not b.confirm:
        raise HTTPException(status_code=409, detail=f"{method} changes state on the target; confirm the replay")
    from . import sandbox as _sandbox  # lazy, like the agent tool

    refused = _sandbox.network_refusal(pentest, "http_request")
    if refused:
        raise HTTPException(status_code=409, detail=refused)
    req_p = _evidence_file(d, eid, meta, "request")
    if req_p is None:
        raise HTTPException(status_code=409, detail="request file is not this evidence's own request file")
    try:
        raw = req_p.read_bytes()
    except OSError as exc:
        raise HTTPException(status_code=409, detail=f"request file unreadable: {exc}") from exc
    recorded, req_body = parse_request_file(raw)
    overrides = {k.strip(): v for k, v in (b.headers or {}).items() if k.strip()}
    lower_over = {k.lower() for k in overrides}
    headers: dict[str, str] = {}
    dropped: list[str] = []
    for name, value in recorded:
        low = name.lower()
        if low in _SKIP_HEADERS or low in lower_over:
            continue
        if low in http_tool.REDACT_HEADERS:
            dropped.append(name)  # stored redacted ("abcd…") - re-sending it would be wrong
            continue
        headers[name] = value
    headers.update(overrides)
    sc = _scope.parse_scope(pentest.get("target_address"), pentest.get("scope"))
    jar = None
    if (b.use_cookie_jar or "").strip():
        from . import cookie_jar as _cj
        from .state import AGENT_META

        sid = (b.cookie_jar_session or "").strip() or None
        if sid and (AGENT_META.get(sid) or {}).get("pentest_id") != pid:
            raise HTTPException(status_code=404, detail="no such agent session in this pentest")
        jar = _cj.existing(b.use_cookie_jar.strip(), session_id=sid, pentest_id=pid)
        if jar is None:
            raise HTTPException(status_code=404, detail="no such cookie jar")
    async with _pacing.paced(pentest, url) as pace:
        res = await http_tool.http_request(method=method, url=url, headers=headers, body=req_body or None,
                                           follow_redirects=False, scope=sc, evidence_dir=str(d),
                                           verify_tls=False, transport=_transport, cookie_jar=jar)
        if pace.active:
            pace.observe(res.status, res.header("retry-after"))
    new_meta: dict | None = None
    if res.evidence_id:
        mp = d / f"{res.evidence_id}.json"
        try:
            new_meta = json.loads(mp.read_text(encoding="utf-8"))
            new_meta.update({"replay_of": eid, "replayed_by": "operator"})
            mp.write_text(json.dumps(new_meta, indent=2, sort_keys=True), encoding="utf-8")
        except (OSError, ValueError):
            new_meta = None
    replay = summarize(new_meta) if new_meta else {"id": None, "status": res.status, "refused": res.refused,
                                                     "reason": res.reason, "error": res.error}
    same_body = None
    if new_meta and meta.get("response_sha256") and new_meta.get("response_sha256"):
        same_body = meta["response_sha256"] == new_meta["response_sha256"]
    return {
        "original": original,
        "replay": replay,
        "refused": res.refused,
        "reason": res.reason,
        "error": res.error,
        "dropped_headers": dropped,
        "pacing_note": pace.note,
        "comparison": {
            "status_same": (res.status == original["status"]) if res.status is not None else None,
            "body_same": same_body,
            "size_delta": ((res.body_size - int(meta["response_body_bytes"]))
                           if res.status is not None and isinstance(meta.get("response_body_bytes"), int) else None),
        },
    }
