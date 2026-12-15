"""Validators must not prove findings on a local copy of the target. Real runs: validators started the target's own
app (`python3 -m flask --app app run --port 5055`, a copied app.py) and were denied by scope 6+ times each, with a
bare "no operator present" message. Commands below are from those transcripts (paths shortened)."""

from __future__ import annotations

import asyncio

import pytest

from app import autonomy as au
from app import claude_adapter as ca
from app import command_policy as cp
from app import headless

PENTEST = {"id": "lc", "mode": "pentest", "target_address": "http://127.0.0.1:5001", "scope": "127.0.0.1:5001"}
LAUNCH = "nohup python3 -m flask --app app run --host 127.0.0.1 --port 5055 > server.log 2>&1 &"
LAUNCH_AND_CURL = ("(nohup python3 -m flask --app app run --host 127.0.0.1 --port 5055 > server.log 2>&1 &) ; "
                   "sleep 3; curl -s \"http://127.0.0.1:5055/login?username=alice\"")


@pytest.mark.parametrize("cmd", [LAUNCH, "python app.py", "cd copy && python3 ./app.py &", "flask run",
                                 "uvicorn main:app --port 8001", "npm start", "python manage.py runserver"])
def test_launches_are_recognized(cmd):
    assert cp.local_app_launch(cmd)


@pytest.mark.parametrize("cmd", ["python outputs/validation/sqli_poc.py", "python app.py --help",
                                 "grep flask run.txt", "curl -s http://127.0.0.1:5001/run",
                                 "python3 -c \"import sqlite3; print(1)\"", "cat app.py"])
def test_ordinary_commands_are_not_launches(cmd):
    assert not cp.local_app_launch(cmd)


def test_gate_clause_only_with_an_in_scope_target_and_not_in_ctf():
    r = ca._escalation_reason("Bash", {"command": LAUNCH}, pentest=PENTEST)
    assert r and "local copy of the target application" in r and "[rule:local-target-copy]" in r
    assert "local-target-copy" in cp.rule_ids_of(r)
    assert ca.local_copy_reason(LAUNCH, {**PENTEST, "mode": "ctf"}) is None
    assert ca.local_copy_reason(LAUNCH, {"id": "x", "mode": "pentest", "working_dir": "/src"}) is None
    assert ca.local_copy_reason("python outputs/validation/poc.py", PENTEST) is None


def test_autonomy_never_approves_a_local_copy_as_a_clean_command():
    v = au.classify_permission("Bash", {"command": LAUNCH}, ca._escalation_reason("Bash", {"command": LAUNCH},
                                                                               pentest=PENTEST), PENTEST)
    assert v.tier != "safe" and v.category == "local-target-copy"
    assert au.decide_permission(v, au.headless_policy("safe")).action == "deny"


def test_headless_denial_tells_the_agent_not_to_run_local_copies():
    from app.permissions import broker

    async def go(cmd, launched):
        rid, fut = broker.create("s1")
        reason = ca._escalation_reason("Bash", {"command": cmd}, pentest=PENTEST)
        await headless._resolve_gate({"kind": "permission_request", "request_id": rid, "session_id": "s1",
                                      "tool": "Bash", "input": {"command": cmd}, "reason": reason},
                                     "safe", lambda _m: None, PENTEST, launched_local_app=launched)
        return fut.result()

    res = asyncio.run(go(LAUNCH, False))
    assert res["allow"] is False and cp.LOCAL_COPY_HINT in res["message"]
    # the follow-up request to the copy's loopback port, after a launch: out of scope + the explicit hint
    curl = "curl -s \"http://127.0.0.1:5055/login?username=alice\""
    res = asyncio.run(go(curl, True))
    assert res["allow"] is False and "out-of-scope" in res["message"] and cp.LOCAL_COPY_HINT in res["message"]
    # the same denial without a prior launch: the reason, but no local-copy lecture (keep the noise low)
    res = asyncio.run(go(curl, False))
    assert res["allow"] is False and cp.LOCAL_COPY_HINT not in res["message"]
    assert res["message"].startswith("no operator present (--approve policy)")
