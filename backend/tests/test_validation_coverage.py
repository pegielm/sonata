"""Validation coverage (app/validation_coverage.py): every reported finding reaches a validator, and the ONE
reporter runs after validation settled — in the server pipeline (spawn callback + sweep) and headless.

Fake runtimes only (no model calls): agents are small asyncio tasks that publish the same bus events and write
the same knowledge store as real agents.
"""

from __future__ import annotations

import asyncio
import uuid

import pytest

from app import budget, headless, orchestration
from app import orchestrator as orch
from app import validation_coverage as vc
from app.headless import EngageConfig


@pytest.fixture(autouse=True)
def _fast(monkeypatch):
    monkeypatch.setattr(vc, "SWEEP_DELAY_S", 0.05)
    yield
    headless.set_launch_override(None)
    vc.reset()


# --------------------------------------------------------------------------------------------------
# Fake runtime: a researcher that reports three findings on two surfaces but hands only ONE to a validator
# (what the real runs did); validators validate exactly the finding ids they were given.
# --------------------------------------------------------------------------------------------------
class _Agent:
    kind = "agent"

    def __init__(self, sid, role, pentest):
        self.session_id, self.role, self.pentest_id = sid, role, pentest["id"]

    async def stop(self):
        pass

    async def interrupt(self):
        pass

    async def send(self, text):
        pass


class _Launcher:
    def __init__(self, *, researcher_spawns_validator=True):
        self.calls: list[dict] = []
        self.events: list[tuple] = []           # (role, sid, refs) in launch order
        self.validated_when_reporter: list[str] | None = None
        self.researcher_spawns_validator = researcher_spawns_validator

    async def __call__(self, pentest, *, role_key=None, name=None, parent_id=None, refs=None, context=None,
                       session_id=None, **kw):
        from app.live_agents import register
        from app.state import AGENT_META, bus

        sid = session_id or uuid.uuid4().hex[:10]
        ref_ids = [r for r in (refs or "").split(",") if r]
        self.calls.append({"role": role_key, "sid": sid, "parent": parent_id, "refs": ref_ids, "context": context})
        self.events.append((role_key, sid, ref_ids))
        register(_Agent(sid, role_key, pentest))
        AGENT_META[sid] = {"session_id": sid, "pentest_id": pentest["id"], "role": role_key, "parent_id": parent_id,
                           "handover_refs": ref_ids, "session_kind": "agent", "name": name or role_key}
        await bus.publish({"kind": "spawned", "session_id": sid, "pentest_id": pentest["id"],
                           "parent_id": parent_id, "role": role_key, "name": name or role_key,
                           "session_kind": "agent"})
        asyncio.create_task(self._run(pentest, sid, role_key, ref_ids))
        return {"id": sid, "name": name or role_key, "role": role_key}

    async def _run(self, pentest, sid, role, ref_ids):
        from app.knowledge import knowledge
        from app.state import _outputs_dir, bus

        base = _outputs_dir(pentest)
        await bus.publish({"kind": "status", "session_id": sid, "state": "running"})
        await asyncio.sleep(0.05)
        if role == "code-analysis":
            await self(pentest, role_key="vulnerability-researcher", name="r1", parent_id=sid)
        elif role == "vulnerability-researcher":
            rows = []
            for title, rck in (("ping injection", "ping:ping:cmdi"), ("read traversal", "read:read:lfi"),
                               ("ping second sink", "ping:ping:cmdi2")):
                row = knowledge.write_finding(base, {"title": title, "severity": "high", "detail": "d",
                                                     "location": "app.py:1", "root_cause_key": rck,
                                                     "source_session_id": sid, "source_role": role})
                rows.append(row)
                await bus.publish({"kind": "finding", "session_id": sid, "finding": row})
            if self.researcher_spawns_validator:  # what the spawn callback does for ONE finding
                orchestration._bump_validation(pentest["id"], [rows[0]["id"]])
                await self(pentest, role_key="validator", name="v-own", parent_id=sid, refs=rows[0]["id"])
        elif role == "validator":
            for fid in ref_ids:
                row = knowledge.update_finding(base, fid, {"status": "validated", "provenance": "confirmed",
                                                           "validated_by": sid})
                await bus.publish({"kind": "finding", "session_id": sid, "finding": row})
        elif role == "reporter":
            self.validated_when_reporter = sorted(
                f["id"] for f in knowledge.list_findings(base) if f.get("status") == "validated")
            knowledge.write_data(base, kind="report", title="Executive Summary", body="all", location="",
                                 tags=[], source_role="reporter")
        await bus.publish({"kind": "usage", "session_id": sid, "in_tokens": 10, "out_tokens": 1})
        await bus.publish({"kind": "status", "session_id": sid, "state": "idle"})


def _run(cfg):
    return asyncio.run(headless.run_engagement(cfg))


def test_headless_hands_every_finding_to_a_validator_and_reports_once_after(tmp_path):
    L = _Launcher()
    headless.set_launch_override(L)
    res = _run(EngageConfig(name="t", working_dir=str(tmp_path), out=str(tmp_path / "out"),
                            quiescence_seconds=0.4, approve="never"))
    assert res.reason == "completed"
    # every finding validated (before: 1 of 3)
    assert sorted(f["status"] for f in res.findings) == ["validated"] * 3
    validators = [c for c in L.calls if c["role"] == "validator"]
    covered = [fid for c in validators for fid in c["refs"]]
    assert sorted(covered) == sorted(f["id"] for f in res.findings)          # each finding exactly once
    sweep_v = [c for c in validators if c["context"] and "VALIDATION COVERAGE" in c["context"]]
    assert len(sweep_v) == 2                                                 # one per remaining surface
    assert all(c["parent"] == next(x["sid"] for x in L.calls if x["role"] == "vulnerability-researcher")
               for c in sweep_v)                                             # lineage: the author
    # ONE reporter, started only after every validation landed
    reporters = [c for c in L.calls if c["role"] == "reporter"]
    assert len(reporters) == 1
    assert L.validated_when_reporter == sorted(f["id"] for f in res.findings)
    assert res.summary["findings"]["unvalidated"] == 0


def test_supervised_pipeline_is_left_to_the_operator(tmp_path):
    pid = uuid.uuid4().hex[:12]
    p = {"id": pid, "mode": "pentest", "auto_proceed": False, "working_dir": str(tmp_path)}
    assert not vc.applies(p)
    assert vc.applies({**p, "auto_proceed": True})
    assert vc.applies({**p, "orchestrator_mode": True})
    assert not vc.applies({**p, "auto_proceed": True, "mode": "ctf"})


# --------------------------------------------------------------------------------------------------
# plan(): verdicts and exclusions (pure).
# --------------------------------------------------------------------------------------------------
def _pentest(tmp_path, **over):
    from app.state import PENTESTS
    pid = uuid.uuid4().hex[:12]
    PENTESTS[pid] = {"id": pid, "name": "t", "mode": "pentest", "auto_proceed": True, "agents": [],
                     "working_dir": str(tmp_path), **over}
    return PENTESTS[pid]


def _finding(p, title, *, src="author-1", rck="ping:ping:x", sev="high", **extra):
    from app.knowledge import knowledge
    from app.state import _outputs_dir
    n = len(knowledge.list_findings(_outputs_dir(p))) + 1
    return knowledge.write_finding(_outputs_dir(p), {"title": title, "severity": sev,
                                                     "detail": f"{title}: distinct detail {n}",
                                                     "location": f"mod{n}.py:{n}", "root_cause_key": rck,
                                                     "source_session_id": src, **extra})


def test_plan_excludes_validated_duplicates_and_attempted(tmp_path):
    p = _pentest(tmp_path)
    a = _finding(p, "open one")
    _finding(p, "already validated", status="validated")
    _finding(p, "a duplicate", duplicate_of=a["id"])
    b = _finding(p, "attempted before")
    orchestration._bump_validation(p["id"], [b["id"]])
    ids = [f["id"] for f in vc.candidates(p)]
    assert ids == [a["id"]]


def test_plan_waits_for_a_working_author_and_the_agent_cap(tmp_path, monkeypatch):
    p = _pentest(tmp_path)
    _finding(p, "f1", src="author-1")
    monkeypatch.setattr(vc, "_is_working", lambda sid: sid == "author-1")
    assert [b["verdict"] for b in vc.plan(p)] == ["wait"]          # its author may still hand it over itself
    assert [b["verdict"] for b in vc.plan(p, final=True)] == ["go"]  # end of run: nobody is running
    monkeypatch.setattr(vc, "_is_working", lambda sid: False)
    monkeypatch.setattr(budget, "admission_error",
                        lambda pen, role: "Active-agent limit (6) reached for this pentest")
    assert [b["verdict"] for b in vc.plan(p)] == ["wait"]          # transient: a slot frees later
    monkeypatch.setattr(budget, "spawn_block_reason", lambda pen: "The pentest budget is EXHAUSTED")
    assert [b["verdict"] for b in vc.plan(p)] == ["blocked"]       # hard: never validated by this path


def test_plan_batches_per_author_and_surface(tmp_path, monkeypatch):
    p = _pentest(tmp_path)
    monkeypatch.setattr(vc, "_is_working", lambda sid: False)
    _finding(p, "p1", src="r1", rck="ping:a:b")
    _finding(p, "p2", src="r1", rck="ping:c:d")
    _finding(p, "r1", src="r1", rck="read:a:b")
    _finding(p, "other author", src="r2", rck="ping:z:q")
    batches = vc.plan(p)
    assert sorted((b["source"], b["surface"], len(b["fids"])) for b in batches) == [
        ("r1", "ping", 2), ("r1", "read", 1), ("r2", "ping", 1)]


def test_wrapup_band_only_validates_critical_and_high(tmp_path, monkeypatch):
    p = _pentest(tmp_path)
    monkeypatch.setattr(vc, "_is_working", lambda sid: False)
    monkeypatch.setattr(budget, "in_wrapup_band", lambda pen: True)
    _finding(p, "low one", sev="low", rck="a:b:c")
    _finding(p, "crit one", sev="critical", rck="z:b:c")
    verdicts = {b["findings"][0]["title"]: b["verdict"] for b in vc.plan(p)}
    assert verdicts == {"low one": "blocked", "crit one": "go"}


def test_sweep_never_hands_a_finding_out_twice(tmp_path, monkeypatch):
    p = _pentest(tmp_path)
    _finding(p, "only one", src="")
    L = _Launcher()
    vc.register_launcher(p["id"], L)

    async def go():
        r1 = await vc.sweep(p)
        r2 = await vc.sweep(p)
        await asyncio.sleep(0.2)
        return r1, r2

    r1, r2 = asyncio.run(go())
    assert len(r1["spawned"]) == 1 and r2["spawned"] == []
    assert [c["role"] for c in L.calls] == ["validator"]


def test_sweep_in_orchestrator_mode_proposes_instead_of_launching(tmp_path, monkeypatch):
    p = _pentest(tmp_path, orchestrator_mode=True, auto_proceed=False)
    orch.reset()
    f = _finding(p, "needs a validator", src="")
    L = _Launcher()
    vc.register_launcher(p["id"], L)
    monkeypatch.setattr(orchestration, "schedule_proposal_timeout", lambda *a, **k: None)
    res = asyncio.run(vc.sweep(p))
    assert L.calls == [] and len(res["spawned"]) == 1 and res["spawned"][0].get("proposal_id")
    props = orch.pending_proposals(p["id"])
    assert len(props) == 1 and props[0]["spec"]["batch_finding_ids"] == [f["id"]]
    # the pending proposal covers the finding: no second proposal
    assert asyncio.run(vc.sweep(p))["spawned"] == []
    orch.reset()


# --------------------------------------------------------------------------------------------------
# Reporter once: the spawn callback defers the FIRST reporter while validation is unsettled.
# --------------------------------------------------------------------------------------------------
def test_first_reporter_is_deferred_until_validation_settles(tmp_path, monkeypatch):
    p = _pentest(tmp_path, agents=[{"role": "reporter", "runtime": "claude"}])
    _finding(p, "validated already", src="v1", status="validated")
    open_f = _finding(p, "still open", src="r-author", rck="read:x:y")
    L = _Launcher()
    vc.register_launcher(p["id"], L)
    monkeypatch.setattr(orchestration, "launch_agent", L)
    working = {"r-author"}
    real_working = vc._is_working
    monkeypatch.setattr(vc, "_is_working", lambda sid: sid in working or (sid != "r-author" and real_working(sid)))

    async def go():
        budget.ensure_started()  # the server's bus consumer: session states reach the accounting
        cb = orchestration.make_spawn_callback(p, "v1", 3, ["reporter", "validator"], None)
        first = await cb({"role": "reporter", "context": "finding A validated"})
        second = await cb({"role": "reporter", "context": "finding B validated"})
        assert first.get("deferred") and second.get("deferred")
        assert [c["role"] for c in L.calls] == []          # nothing launched while the author still works
        working.clear()                                    # the author went idle without handing it over
        r = await vc.sweep(p)                              # sweep: the open finding gets its validator
        assert [c["role"] for c in L.calls] == ["validator"] and not r["reporter"]
        await asyncio.sleep(0.3)                           # the fake validator validates it, goes idle
        r2 = await vc.sweep(p)                             # validation settled -> the reporter, once
        await asyncio.sleep(0.1)
        return r2

    r2 = asyncio.run(go())
    assert r2["reporter"] is True
    reps = [c for c in L.calls if c["role"] == "reporter"]
    assert len(reps) == 1
    assert "finding A validated" in reps[0]["context"] and "finding B validated" in reps[0]["context"]
    assert L.validated_when_reporter and open_f["id"] in L.validated_when_reporter


def test_reporter_not_deferred_when_validation_already_settled(tmp_path, monkeypatch):
    p = _pentest(tmp_path)
    _finding(p, "done", src="v1", status="validated")
    L = _Launcher()
    monkeypatch.setattr(orchestration, "launch_agent", L)
    monkeypatch.setattr(vc, "_is_working", lambda sid: False)

    async def go():
        cb = orchestration.make_spawn_callback(p, "v1", 3, ["reporter"], None)
        res = await cb({"role": "reporter", "context": "all done"})
        await asyncio.sleep(0.05)
        return res

    res = asyncio.run(go())
    assert not res.get("deferred") and [c["role"] for c in L.calls] == ["reporter"]


def test_refused_validator_spawn_says_the_platform_will_cover_it(tmp_path, monkeypatch):
    p = _pentest(tmp_path)
    monkeypatch.setattr(budget, "admission_error", lambda pen, role: "Active-agent limit (6) reached.")

    async def go():
        cb = orchestration.make_spawn_callback(p, "r1", 2, ["validator"], None)
        return await cb({"role": "validator", "context": "x"})

    res = asyncio.run(go())
    assert "validation coverage" in res["error"]
