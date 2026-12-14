"""The finding-provenance gate is the pentest analogue of the flag gate: a finding is 'validated' only when
the validator linked a non-empty evidence artifact with captured target output. These tests pin that
contract so a refactor near finding handling can't silently reopen the 'validated by inference' hole that
let the sample engagement ship fabricated infra findings. Pure logic, no I/O, no model calls."""

from __future__ import annotations

from app import finding_gate as fg

TARGET = "http://10.0.0.5:8080"
REAL_EVIDENCE = (
    "POST /api/service/hostname (Bearer <jwt>) against http://10.0.0.5:8080 → 200 OK\n"
    "Response: ng-121410-...-7s8gn (the pod hostname, not 403)"
)


# ---- HARD tier: 'validated' requires linked captured evidence -------------------------------------
def test_validated_without_evidence_is_downgraded_to_needs_info():
    status, prov, reason = fg.gate_validation("validated", evidence_text="", target_address=TARGET)
    assert status == fg.NEEDS_INFO
    assert prov == fg.PROV_MISSING
    assert "evidence" in reason.lower()


def test_validated_with_stub_evidence_is_downgraded():
    # a one-word "ok" is not captured output — below the floor.
    status, prov, _ = fg.gate_validation("validated", evidence_text="ok", target_address=TARGET)
    assert status == fg.NEEDS_INFO
    assert prov == fg.PROV_MISSING


def test_validated_with_real_target_evidence_passes_confirmed():
    status, prov, _ = fg.gate_validation("validated", evidence_text=REAL_EVIDENCE, target_address=TARGET)
    assert status == fg.VALIDATED
    assert prov == fg.PROV_CONFIRMED


# ---- SOFT tier: evidence present but not tied to the live target → surface, don't block ------------
def test_localhost_only_evidence_stays_validated_but_unconfirmed():
    local = "POST http://localhost:5000/api/auth/authenticate → 200, token decodes with 'randompassword'"
    status, prov, reason = fg.gate_validation("validated", evidence_text=local, target_address=TARGET)
    assert status == fg.VALIDATED          # not blocked — a staged/local proof is allowed...
    assert prov == fg.PROV_UNCONFIRMED     # ...but surfaced to the operator to confirm it holds on live
    assert "target" in reason.lower()


def test_no_known_target_means_evidence_alone_confirms():
    # when the pentest has no target_address, we can't do the soft check — evidence presence is enough.
    status, prov, _ = fg.gate_validation("validated", evidence_text=REAL_EVIDENCE, target_address=None)
    assert status == fg.VALIDATED
    assert prov == fg.PROV_CONFIRMED


# ---- WHITE-BOX tier: source-backed validation when a live PoC is genuinely infeasible --------------
def test_source_proof_with_citation_and_source_validates():
    status, prov, reason = fg.gate_validation(
        "validated", evidence_text="", target_address=TARGET,
        source_proof=True, citation="app/auth.py:42, app/db.py:88", source_available=True)
    assert status == fg.VALIDATED
    assert prov == fg.PROV_SOURCE
    assert "source" in reason.lower()


def test_source_proof_without_citation_is_downgraded():
    # no file:line citation → not a source proof, falls back to the HARD downgrade.
    status, prov, _ = fg.gate_validation(
        "validated", evidence_text="", target_address=TARGET,
        source_proof=True, citation="it is obviously exploitable", source_available=True)
    assert status == fg.NEEDS_INFO
    assert prov == fg.PROV_MISSING


def test_source_proof_without_source_available_is_downgraded():
    # black-box engagement (no source to cite) → the source path is unavailable.
    status, prov, _ = fg.gate_validation(
        "validated", evidence_text="", target_address=TARGET,
        source_proof=True, citation="app/auth.py:42", source_available=False)
    assert status == fg.NEEDS_INFO
    assert prov == fg.PROV_MISSING


def test_runtime_evidence_beats_source_proof():
    # a real target PoC always wins — provenance is 'confirmed', not 'source'.
    status, prov, _ = fg.gate_validation(
        "validated", evidence_text=REAL_EVIDENCE, target_address=TARGET,
        source_proof=True, citation="app/auth.py:42", source_available=True)
    assert status == fg.VALIDATED
    assert prov == fg.PROV_CONFIRMED


def test_downgrade_message_mentions_source_path_when_source_available():
    _, _, reason = fg.gate_validation(
        "validated", evidence_text="", target_address=TARGET, source_available=True)
    assert "source_proof" in reason


# ---- honest non-validated verdicts pass through untouched (no PoC required to DISPROVE) ------------
def test_refuted_passes_through_without_evidence():
    status, prov, reason = fg.gate_validation("refuted", evidence_text="", target_address=TARGET)
    assert status == fg.REFUTED
    assert prov == "" and reason == ""


def test_needs_info_and_open_pass_through():
    for s in ("needs-info", "open"):
        status, _, _ = fg.gate_validation(s, evidence_text="", target_address=TARGET)
        assert status == s


def test_unknown_status_normalizes_to_open():
    status, _, _ = fg.gate_validation("totally-bogus", evidence_text="", target_address=TARGET)
    assert status == fg.OPEN


# ---- target_hosts helper --------------------------------------------------------------------------
def test_target_hosts_extracts_host_and_hostport():
    hosts = fg.target_hosts("http://10.0.0.5:8080/api")
    assert "10.0.0.5" in hosts
    assert "10.0.0.5:8080" in hosts


def test_target_hosts_empty_when_no_target():
    assert fg.target_hosts("") == []
    assert fg.target_hosts(None) == []
