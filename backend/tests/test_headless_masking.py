"""P1: `sonata engage` outputs (report.md, findings.json, summary.json, transcript.jsonl) wrote raw loot — flag
markers and test-account passwords. They now go through the server export's masker (plus scope-text credentials;
flags are secrets outside CTF mode); --no-mask / --no-mask-transcript keep the raw files on request."""

from __future__ import annotations

import json
from pathlib import Path

from app import export as X
from app import headless, loot

SCOPE = ("In scope: 127.0.0.1:5101-5102. Test accounts: web alice / Fern-alice-2026 (customer); "
         "API eve / Fern-eve-2026. Out of scope: everything else.")
FLAG = "SONATA-LAB{stockroom-1234abcd}"
DBPASS = "Lab-Billing-Db-Pass-91"


def _setup(tmp_path: Path):
    base = tmp_path / "ws"
    base.mkdir()
    loot.record(str(base), kind="credential", title="billing db", value=DBPASS, username="billing_svc",
                where_found="config.py")
    loot.record(str(base), kind="flag", title="stockroom flag", value=FLAG, where_found="/sync")
    findings = [{"id": "f1", "title": "Hard-coded DB password", "severity": "high", "status": "validated",
                 "detail": f"config.py has password={DBPASS}; logged in as alice with Fern-alice-2026",
                 "evidence": {"snippet": f"flag {FLAG}"}}]
    data_rows = [{"kind": "report", "title": "Executive Summary",
                  "body": f"We captured {FLAG} and reused {DBPASS}. Alice's password Fern-alice-2026 worked."},
                 {"kind": "flag", "body": FLAG}]
    summary = {"name": "t", "mode": "pentest", "pentest_id": None, "flags": [FLAG], "errors": []}
    (base / "transcript.jsonl").write_text(
        json.dumps({"kind": "tool_result", "output": f"pw {DBPASS} flag {FLAG} acct Fern-eve-2026"}) + "\n"
        + "not json " + DBPASS + "\n", encoding="utf-8")
    return base, findings, data_rows, summary


def _all_text(out: Path) -> str:
    return "".join((out / n).read_text(encoding="utf-8") for n in ("report.md", "findings.json", "summary.json",
                                                                   "transcript.jsonl"))


def test_outputs_are_masked_by_default(tmp_path):
    base, findings, data_rows, summary = _setup(tmp_path)
    out = tmp_path / "out"
    headless._write_outputs(out, str(base), findings, data_rows, summary, mode="pentest", scope_text=SCOPE)
    text = _all_text(out)
    for secret in (FLAG, DBPASS, "Fern-alice-2026", "Fern-eve-2026"):
        assert secret not in text, secret
    assert "masked]" in (out / "report.md").read_text(encoding="utf-8")
    json.loads((out / "findings.json").read_text(encoding="utf-8"))  # still valid JSON
    for line in (out / "transcript.jsonl").read_text(encoding="utf-8").splitlines():
        if line.startswith("{"):
            json.loads(line)
    s = json.loads((out / "summary.json").read_text(encoding="utf-8"))
    assert s["masking"] == {"outputs": True, "transcript": True}


def test_raw_outputs_on_request(tmp_path):
    base, findings, data_rows, summary = _setup(tmp_path)
    out = tmp_path / "out"
    headless._write_outputs(out, str(base), findings, data_rows, summary, mode="pentest", scope_text=SCOPE,
                            mask=False)
    assert DBPASS in (out / "report.md").read_text(encoding="utf-8")
    out2 = tmp_path / "out2"
    headless._write_outputs(out2, str(base), findings, data_rows, summary, mode="pentest", scope_text=SCOPE,
                            mask_transcript=False)
    assert DBPASS not in (out2 / "report.md").read_text(encoding="utf-8")
    assert DBPASS in (out2 / "transcript.jsonl").read_text(encoding="utf-8")


def test_ctf_mode_keeps_flags_visible_but_masks_credentials(tmp_path):
    base, findings, data_rows, summary = _setup(tmp_path)
    out = tmp_path / "out"
    headless._write_outputs(out, str(base), findings, data_rows, {**summary, "mode": "ctf"}, mode="ctf",
                            scope_text=SCOPE)
    s = json.loads((out / "summary.json").read_text(encoding="utf-8"))
    assert s["flags"] == [FLAG]  # the flag IS the CTF deliverable
    assert DBPASS not in _all_text(out)


def test_cli_flags():
    ap = headless.build_arg_parser()
    a = ap.parse_args(["--name", "x"])
    cfg = headless.config_from_args(a)
    assert cfg.mask_outputs is True and cfg.mask_transcript is True
    cfg = headless.config_from_args(ap.parse_args(["--name", "x", "--no-mask", "--no-mask-transcript"]))
    assert cfg.mask_outputs is False and cfg.mask_transcript is False


def test_scope_secret_values():
    vals = X.scope_secret_values(SCOPE)
    assert vals == ["Fern-alice-2026", "Fern-eve-2026"]
    assert X.scope_secret_values("password: Winter2024! and http://bob:S3cret-pw@app.test/ admin:hunter22") == \
        ["Winter2024!", "S3cret-pw", "hunter22"]
    # host:port, CIDRs and prose are not secrets
    assert X.scope_secret_values("10.0.0.0/8 / 192.168.1.0/24, localhost:8080, api.test:443, the API key is "
                                 "not provided") == []
