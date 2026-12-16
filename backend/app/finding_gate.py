"""Provenance gate for finding VALIDATION — the pentest analogue of `flag_gate` (the CTF moat).

The pipeline's whole point is: a researcher PROPOSES (report_finding → status 'open'), a validator DISPOSES.
This module is the ONE place that decides whether a validator's claim of `status='validated'` is backed by
real proof. The rule mirrors the flag gate: 'validated' counts ONLY when the vulnerable behaviour was
actually OBSERVED and CAPTURED — i.e. the validator linked an `evidence` row (record_data kind='evidence')
whose body holds real captured target output. Reading the code, an un-run PoC file, or a chain 'confirmed by
inference' is NOT a validation — it is exactly the researcher-noise the validator exists to filter out.

Why evidence, not "poc_path exists": a PoC *file* on disk proves nothing (in the sample engagement the
10 KB `k8s_sa_token_theft_poc.py` existed but the target was down and no token was ever captured). The
discriminator is captured OUTPUT, so the gate keys on a linked, non-empty evidence artifact.

Two tiers (HITL-first, like flag_gate's CANDIDATE — surface, don't silently reject):
  * HARD (enforced): 'validated' with NO linked non-empty evidence → downgraded to 'needs-info'.
    Deterministic and un-gameable-by-prose: the validator must have really recorded captured output.
  * SOFT (surfaced, not blocked): evidence exists but does not reference the live target host → stays
    'validated' but flagged provenance='unconfirmed' so the operator can confirm it wasn't a localhost-only
    proof (the classic "works on my local mock, the live secret/config differs" trap). We deliberately do
    NOT hard-match on 'localhost' / 'Connection refused' strings — that is an evasion arms race and would
    wrongly block the legitimately-staged-precondition proofs the validator role explicitly permits.

Kept dependency-free + standalone so it is trivially unit-testable and callable from the orchestration
finding callbacks regardless of runtime.
"""

from __future__ import annotations

import json
import re

# Finding statuses (must match the validate_finding tool enum + knowledge.py).
VALIDATED = "validated"
REFUTED = "refuted"
NEEDS_INFO = "needs-info"
OPEN = "open"
_STATUSES = {VALIDATED, REFUTED, NEEDS_INFO, OPEN}
FINDING_STATUSES = (OPEN, VALIDATED, REFUTED, NEEDS_INFO)  # canonical, ordered (tool enums / tests)

# WHY a finding is 'needs-info' — the reason decides the next move (ask the operator for setup vs. get a
# matching build vs. just more time), so the reporter can group unproven leads instead of one opaque pile.
NEEDS_INFO_REASONS = (
    "needs-setup",     # reproducible in principle; waiting on an account/device/fixture/env reset
    "not-in-env",      # the vulnerable code/feature/version isn't deployed in the test environment
    "not-accessible",  # the surface can't be reached from the tester's position
    "blocked-source",  # hinges on code nobody has seen
    "inconclusive",    # attempted; the signal was ambiguous
    "out-of-scope",    # proving it would exceed the scope / rules of engagement
    "other",
)

# Optional structured fields a reporter may attach to a finding (dedup key + filing bar). Never required.
FINDING_EXTRA_FIELDS = ("root_cause_key", "sink", "threat_actor", "boundary")


# JSON-schema property fragments for the OPTIONAL tool parameters, shared by the runtime adapters so the
# wording is identical everywhere. All optional — a weak model that omits them still succeeds.
FINDING_EXTRA_DESCRIPTIONS = {
    "root_cause_key": "optional dedup key 'component:function:bug-class' (e.g. auth:login_query:sqli)",
    "sink": "optional: the dangerous operation the input reaches (file:line or call)",
    "threat_actor": "optional: who can exploit this and what they already hold",
    "boundary": "optional: the trust boundary crossed, and in which direction",
}
VALIDATION_EXTRA_DESCRIPTIONS = {
    "needs_info_reason": "when status='needs-info': WHY it is unproven — " + " | ".join(NEEDS_INFO_REASONS),
    "next_step": "optional: the one concrete thing that would prove or refute it",
    # White-box source proof (source-backed validation). Lets a validator record a conclusively
    # source-proven vuln as 'validated' when a live PoC is genuinely blocked by the environment — instead of
    # dropping a real bug to 'needs-info'. Gated: only sticks with a file:line `citation` AND source present.
    "source_proof": "set true to validate by SOURCE ANALYSIS when a runtime PoC is genuinely infeasible: you "
                    "traced the exploitable path in the code (reachable sink + the control is absent or "
                    "bypassable on every route). Requires `citation`. A live PoC is still preferred whenever "
                    "the environment allows one.",
    "citation": "file:line references for a source-backed validation — the exploitable code block(s) (entry "
                "-> sink) AND the missing/bypassable control, comma-separated (e.g. app/auth.py:42, "
                "app/db.py:88). REQUIRED when source_proof=true.",
}
FINDING_EXTRA_SCHEMA = {k: {"type": "string", "description": v} for k, v in FINDING_EXTRA_DESCRIPTIONS.items()}
VALIDATION_EXTRA_SCHEMA = {
    "needs_info_reason": {"type": "string", "enum": list(NEEDS_INFO_REASONS),
                          "description": VALIDATION_EXTRA_DESCRIPTIONS["needs_info_reason"]},
    "next_step": {"type": "string", "description": VALIDATION_EXTRA_DESCRIPTIONS["next_step"]},
    "source_proof": {"type": "boolean", "description": VALIDATION_EXTRA_DESCRIPTIONS["source_proof"]},
    "citation": {"type": "string", "description": VALIDATION_EXTRA_DESCRIPTIONS["citation"]},
}


def coerce_needs_info_reason(value: object) -> str:
    """'' for blank; a canonical reason (case/underscore/space-insensitive); anything else → 'other'."""
    v = re.sub(r"[\s_]+", "-", str(value or "").strip().lower())
    if not v:
        return ""
    return v if v in NEEDS_INFO_REASONS else "other"


def extra_finding_fields(args: dict) -> dict:
    """The optional structured report_finding fields from a tool-call args dict (shared by every runtime
    adapter so the plumbing stays identical). Missing → ''."""
    return {k: str((args or {}).get(k) or "").strip() for k in FINDING_EXTRA_FIELDS}


# ---- FILING BAR for report_finding (noise filter) --------------------------------------------
# Agents sometimes file an INFO "finding" titled "…Testing Inconclusive (No Exploitable Vulnerabilities)"
# or a MEDIUM "Connection Reset / Potential DoS" that is just the server closing a connection. A finding
# must ASSERT a confirmed vulnerability; "nothing found / inconclusive / not vulnerable" belongs in a note.
_NOTHING_FOUND_RE = re.compile(
    r"(?i)\b(no (?:known |exploitable )?vulnerabilit|not (?:exploitable|vulnerable)|nothing (?:was )?found|"
    r"no (?:findings?|issues?|vulns?|exploit)|testing inconclusive|inconclusive(?:\s+(?:result|testing|finding))|"
    r"appears (?:secure|safe)|unable to (?:confirm|find|identify|exploit)|"
    r"could not (?:find|identify|confirm|exploit)|no exploitable (?:vuln|path|issue))\b")
_DOS_RE = re.compile(r"(?i)(potential|possible|likely)\s+(denial[- ]of[- ]service|dos|d\.o\.s)")
_RESET_RE = re.compile(r"(?i)connection (?:reset|closed|refused)|reset by peer|closed the connection")
_HIGHER_SEVERITIES = frozenset({"medium", "high", "critical"})


def reject_finding(title: str, detail: str, severity: str, *, impact: str = "", reproduction: str = "") -> str | None:
    """The filing bar for report_finding, shared by every runtime. Returns a helpful rejection message when a
    'finding' is noise (so the agent re-routes it to record_data kind='note'), else None:
      (a) a title/summary that says nothing was found / is inconclusive / not vulnerable is NOT a finding;
      (b) severity >= medium requires a stated impact AND a reproduction;
      (c) a 'potential DoS' justified only by a single connection reset is explicitly not a finding.
    Deliberately keyed on the TITLE + summary (where the run's noise lived), not the whole body, to avoid
    rejecting a real finding whose detail happens to mention a control it ruled out."""
    t = (title or "").strip()
    summary = f"{t}\n{(detail or '')[:300]}"
    if _NOTHING_FOUND_RE.search(t) or _NOTHING_FOUND_RE.search(summary):
        return ("Not filed as a finding: the title/summary says nothing exploitable was found / it is "
                "inconclusive / not vulnerable. A finding must ASSERT a CONFIRMED vulnerability. Record this "
                "as a note instead — record_data(kind='note') — or post a 'dead-end' with write_board; do not "
                "file an INFO placeholder.")
    if _DOS_RE.search(summary) and _RESET_RE.search(summary):
        return ("Not filed: a single connection reset / closed / refused connection is NOT a denial-of-service "
                "finding — servers close connections for many benign reasons. A DoS finding needs a "
                "demonstrated, repeatable resource exhaustion or outage. Record it as a note if worth tracking.")
    sev = (severity or "").strip().lower()
    if sev in _HIGHER_SEVERITIES and (not (impact or "").strip() or not (reproduction or "").strip()):
        return (f"Not filed: a {sev}-severity finding requires BOTH a stated `impact` (what an attacker gains) "
                "AND a `reproduction` (as 'Setup:' then 'Run:'). Add them, or lower the severity to match what "
                "you can actually show.")
    return None


def duplicate_note(row: dict) -> str:
    """Agent-facing suffix for a report_finding result when the store MERGED it into, or linked it to, an existing
    finding."""
    into = str((row or {}).get("merged_into") or "").strip()
    if into:
        where = {"endpoint": "the same endpoint", "location": "an overlapping file:line range",
                 "alias": "a title it was already merged under"}.get(str(row.get("merge_reason") or ""), "the same place")
        return (f" NOTE: '{row.get('merged_title') or ''}' is the SAME vulnerability as existing finding '{into}' "
                f"('{row.get('title')}': same bug class at {where}). Your report was MERGED into it (detail appended, "
                f"higher severity kept); its status is '{row.get('status') or 'open'}'. Use id '{into}' from now on, "
                "do NOT re-report it and do NOT spawn a separate validator for it.")
    dup = str((row or {}).get("duplicate_of") or "").strip()
    if not dup:
        return ""
    return (f" NOTE: recorded, but it shares a fingerprint/root-cause key with existing finding '{dup}' "
            "(duplicate_of set) — if it is the same bug do not re-report it; if distinct, say why in detail.")


def wants_source_proof(args: dict) -> bool:
    """Did the validate_finding call opt into source-backed validation? (accepts bool or 'true'/'1'/'yes')."""
    v = (args or {}).get("source_proof")
    if isinstance(v, bool):
        return v
    return str(v or "").strip().lower() in ("true", "1", "yes", "on")


def extra_validation_fields(args: dict) -> dict:
    """The optional validate_finding fields threaded from the tool call into the finding patch, shared by
    every runtime adapter. `needs_info_reason` / `next_step` / `citation`: blank → None (= leave).
    `source_proof` is a transient bool the gate reads (it is NOT persisted onto the finding)."""
    a = args or {}
    return {
        "needs_info_reason": coerce_needs_info_reason(a.get("needs_info_reason")) or None,
        "next_step": str(a.get("next_step") or "").strip() or None,
        "citation": str(a.get("citation") or "").strip() or None,
        "source_proof": wants_source_proof(a),
    }

# Provenance markers attached to the finding for the operator/reporter — NOT a status (status stays a clean
# validated/refuted/needs-info/open). Think of PROV_UNCONFIRMED as the flag gate's CANDIDATE for findings.
PROV_CONFIRMED = "confirmed"      # evidence present AND references the live target
PROV_UNCONFIRMED = "unconfirmed"  # evidence present but not tied to the target host → operator, confirm
PROV_MISSING = "missing"          # no captured evidence → could not be validated (downgraded)
PROV_SOURCE = "source"            # WHITE-BOX: proven by source analysis (cited code), no runtime PoC — a
                                  # real validation the operator should review against the live target

# The floor for an evidence body to count as "real captured output" rather than a one-word stub. A genuine
# captured request/response/command-output is comfortably above this; "ok" / "works" is not.
_MIN_EVIDENCE_CHARS = 24


def target_hosts(target_address: str | None) -> list[str]:
    """Bare host/IP tokens from a `target_address` like 'http://203.0.113.10:31814' or '10.0.0.5:8080' —
    used only for the SOFT provenance surface (is the proof tied to the live target?). Returns both the
    host and the host:port form so either appearing in the evidence counts."""
    t = (target_address or "").strip()
    if not t:
        return []
    t = re.sub(r"^\w+://", "", t)             # strip scheme
    hostport = t.split("/")[0].strip()        # drop any path
    host = hostport.split(":")[0].strip()     # drop port
    return [h for h in dict.fromkeys((hostport, host)) if h]  # ordered-unique, non-empty


_PORT_QUALIFIED = re.compile(r"^[\w.\-]+:\d{1,5}$")


def _port_qualified_token(tok: str) -> str | None:
    """A scope token that names ONE host:port target (a distinct app on a shared IP) → its host:port form,
    else None. Accepts 'host:8002', 'http://host:8003/path'. A bare host (= all ports) is NOT a target split."""
    s = re.sub(r"^\w+://", "", str(tok or "").strip()).split("/", 1)[0].strip().strip("[]")
    if not s or not _PORT_QUALIFIED.match(s):
        return None
    host = s.rsplit(":", 1)[0]
    return s if ("." in host or re.match(r"^\d+\.\d+\.\d+\.\d+$", host)) else None


_DEFAULT_PORTS = {"http": 80, "https": 443, "ws": 80, "wss": 443, "ftp": 21, "ssh": 22}
_PORT_LIST = re.compile(r"((?:\w+://)?[\w.\-]+):(\d{1,5}(?:\s*,\s*\d{1,5})+)(?![\d\w])")


def target_key(addr: str | None) -> tuple[str, int | None, bool]:
    """Normalise a target address → (lowercase host, port, explicit). Scheme/path/userinfo are stripped; a
    missing port is filled from the scheme (http→80, https→443) with explicit=False. ('', None, False) if empty."""
    s = str(addr or "").strip()
    if not s:
        return "", None, False
    m = re.match(r"^(\w+)://", s)
    scheme = m.group(1).lower() if m else ""
    s = re.sub(r"^\w+://", "", s).split("/", 1)[0].split("?", 1)[0].rsplit("@", 1)[-1].strip().strip("[]")
    host, _, port = s.partition(":")
    host = host.strip().lower()
    if port.isdigit():
        return host, int(port), True
    return host, _DEFAULT_PORTS.get(scheme), False


def target_key_str(addr: str | None) -> str:
    host, port, _ = target_key(addr)
    return f"{host}:{port}" if (host and port is not None) else host


def is_ip_host(host: str) -> bool:
    return bool(re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", host or ""))


def engagement_targets(pentest: dict | None) -> list[str]:
    """The full list of in-scope target ADDRESSES for a (possibly multi-target) engagement. Uses the
    explicit `targets` list when set; otherwise derives it from `target_address` plus any PORT-QUALIFIED scope
    entries (a shared lab IP running several apps on different ports is several targets). `target_address`
    is always first (backward compatible)."""
    p = pentest or {}
    out: list[str] = []

    seen: set[str] = set()

    def add(t: object) -> None:
        s = str(t or "").strip()
        k = target_key_str(s) or s
        if s and k not in seen:  # host:port-normalised de-dup; the first spelling (e.g. the URL) is kept
            seen.add(k)
            out.append(s)

    add(p.get("target_address"))
    explicit = p.get("targets")
    if isinstance(explicit, list) and any(str(t or "").strip() for t in explicit):
        for t in explicit:
            add(t)
    else:
        scope = _PORT_LIST.sub(  # 'ip:8001,8002' → 'ip:8001 ip:8002'
            lambda m: " ".join(f"{m.group(1)}:{x.strip()}" for x in m.group(2).split(",")), str(p.get("scope") or ""))
        for tok in re.split(r"[\s,;]+", scope):
            pq = _port_qualified_token(tok)
            if pq:
                add(pq)
    return out


def engagement_target_hosts(targets: list[str] | None, finding_location: str | None = None) -> list[str]:
    """All acceptable host[:port] tokens for the SOFT provenance check in a MULTI-TARGET engagement:
    every in-scope target's host(s), plus the FINDING's own location host — so a correctly validated finding
    on app C is checked against app C's host, not only the primary target_address. Ordered-unique."""
    out: list[str] = []
    for addr in (targets or []):
        for h in target_hosts(addr):
            if h not in out:
                out.append(h)
    loc = re.sub(r"^[A-Z]+\s+", "", str(finding_location or "").strip())  # drop a 'POST '/'GET ' method prefix
    if "://" in loc or re.search(r"[\w.\-]+\.[A-Za-z0-9]+(?::\d+)?", loc) or re.match(r"\d+\.\d+\.\d+\.\d+", loc):
        for h in target_hosts(loc):
            if h and h not in out:
                out.append(h)
    return out


_HTTP_EVIDENCE_ID = re.compile(r"^ev-\d{8}T")  # http_tool evidence ids (ev-<UTC stamp>-<hash>)


def is_http_evidence_id(evidence_id: str | None) -> bool:
    """True when the id names an `http_request` evidence record (vs. an older record_data evidence row)."""
    return bool(_HTTP_EVIDENCE_ID.match((evidence_id or "").strip()))


def http_evidence(evidence_dir: str, evidence_id: str) -> tuple[str, str]:
    """Load + verify an `http_request` evidence record → (evidence_text, error). `error` is non-empty when the
    record is missing or fails its hash check (then the text is ''). The text is the requested URL plus the
    stored response, so the SOFT target-host check below works on it like on a prose evidence row."""
    from pathlib import Path

    from . import http_tool  # lazy: keep this module import-light

    if not http_tool.verify_evidence(evidence_dir, evidence_id):
        return "", (f"Cannot mark 'validated': evidence_id '{evidence_id}' does not name an intact http_request "
                    "evidence record (missing, or its stored response fails the hash check). Re-run the request "
                    "with http_request and pass the evidence_id it returns, then re-validate.")
    try:
        d = Path(evidence_dir)
        meta = json.loads((d / f"{evidence_id}.json").read_text(encoding="utf-8"))
        resp = (d / f"{evidence_id}.response.txt").read_text(encoding="utf-8", errors="replace")
        return f"{meta.get('method', '')} {meta.get('url', '')}\n{resp[:20_000]}", ""
    except (OSError, ValueError):
        return "", f"Cannot mark 'validated': evidence record '{evidence_id}' could not be read."


def poc_exists(poc_path: str | None, outputs_dir: str | None) -> bool:
    """Does a finding's ``poc_path`` name an existing file? Agents pass it workspace-relative
    (``outputs/validation/x.py``) or outputs-relative (``validation/x.py``) or absolute; ``outputs_dir`` is
    ``<workspace>/outputs``. A blank path → False."""
    from pathlib import Path

    poc = str(poc_path or "").strip().strip("`'\"")
    if not poc or not str(outputs_dir or "").strip():
        return False
    try:
        p = Path(poc)
        if p.is_absolute():
            return p.is_file()
        base = Path(str(outputs_dir))
        rel = poc[len("outputs/"):] if poc.replace("\\", "/").startswith("outputs/") else poc
        return (base / rel).is_file() or (base.parent / poc).is_file() or (base / poc).is_file()
    except (OSError, ValueError):
        return False


def poc_problem(poc_path: str | None, outputs_dir: str | None) -> str:
    """'' when there is no PoC path (or nothing to check it against) or it exists, else the agent-facing reason."""
    poc = str(poc_path or "").strip()
    if not poc or not str(outputs_dir or "").strip() or poc_exists(poc, outputs_dir):
        return ""
    return (f"Cannot mark 'validated': poc_path '{poc}' does not exist (paths are workspace-relative, e.g. "
            "outputs/validation/poc_x.py). Save the PoC you actually ran at that path — or pass the right path, "
            "or omit poc_path when the proof needs no code — then re-validate.")


# ---- IMPACT gate: 'validated' must show the CLAIMED impact, not just a request --------------------------------
# A real run marked an MFA brute-force finding 'validated' from 5 wrong codes — that shows the code is checked, not
# that it can be brute-forced. For the brute-force / missing-rate-limit class the evidence (or reproduction) must
# show VOLUME without limiting (>= BRUTE_MIN_ATTEMPTS attempts, none throttled) or an actual SUCCESSFUL guess /
# bypass; otherwise the verdict is 'needs-info' with what would prove it.
BRUTE_MIN_ATTEMPTS = 20
_BRUTE_CWES = frozenset({"cwe-307", "cwe-799", "cwe-770", "cwe-1216"})
_BRUTE_TEXT = re.compile(r"(?i)brute[- ]?forc|rate[- ]?limit|throttl|lock[- ]?out|attempt limit|unlimited (?:login|attempt|"
                         r"guess)|no limit on (?:login|attempt)|enumerat\w* (?:otp|code|pin)")
_ATTEMPT_COUNT = re.compile(r"(?i)(\d[\d,]*)\s*(?:(?:consecutive|sequential|failed|wrong|invalid|incorrect|bad|"
                            r"guess(?:ed)?|different|random|unique|distinct|mfa|otp|login)\s+){0,3}(?:attempts?|"
                            r"requests?|tries|guesses|codes|logins?|otps?|pins?|passwords)\b")
_BRUTE_SUCCESS = re.compile(r"(?i)\b(?:found|recovered|cracked|guessed|brute[- ]?forced|hit)\s+(?:the\s+|a\s+|valid\s+|"
                            r"correct\s+)*(?:code|otp|pin|password|token|credential)s?\b|\bbypass(?:ed)?\b|"
                            r"correct (?:code|otp|pin) (?:was|is)\b|login succeeded|authenticated as\b")
_LIMIT_SEEN = re.compile(r"(?i)\b429\b|too many (?:requests|attempts)|locked out|account locked|retry-after|"
                         r"rate limit(?:ed| exceeded)")


def _limit_seen(text: str) -> bool:
    """Throttling / lockout in the evidence — not when negated ('no 429', 'without lockout', 'never locked')."""
    for m in _LIMIT_SEEN.finditer(text):
        before = text[max(0, m.start() - 16):m.start()].lower()
        if not re.search(r"\b(?:no|not|without|never|zero|nor)\b[\w\s,/-]*$", before):
            return True
    return False


def brute_force_class(finding: dict | None) -> bool:
    """Is this finding a brute-force / missing rate-limit claim (by CWE, or by its title)?"""
    f = finding or {}
    from . import fingerprint as _fp

    if _fp.normalize_cwe(f.get("cwe")) in _BRUTE_CWES:
        return True
    return bool(_BRUTE_TEXT.search(str(f.get("title") or "")))


def impact_problem(finding: dict | None, evidence_text: str, reproduction: str = "") -> str:
    """Why a 'validated' verdict does not show the finding's claimed impact ('' = fine). Today: the brute-force /
    rate-limit class (see BRUTE_MIN_ATTEMPTS)."""
    if not brute_force_class(finding):
        return ""
    text = f"{evidence_text or ''}\n{reproduction or ''}"
    if _BRUTE_SUCCESS.search(text):
        return ""
    counts = [int(m.group(1).replace(",", "")) for m in _ATTEMPT_COUNT.finditer(text)
              if m.group(1).replace(",", "").isdigit()]
    most = max(counts) if counts else 0
    limited = _limit_seen(text)
    if most >= BRUTE_MIN_ATTEMPTS and not limited:
        return ""
    seen = f" (the evidence shows at most {most} attempt{'s' if most != 1 else ''})" if most else ""
    limited = " and shows throttling / lockout (429, Retry-After, locked)" if limited else ""
    return (f"Cannot mark this brute-force / rate-limit finding 'validated'{seen}{limited}: a handful of wrong "
            f"codes proves the check exists, not that it can be brute-forced. Show at least {BRUTE_MIN_ATTEMPTS} "
            "consecutive attempts with no throttling or lockout (status of each, timing) — or an actual successful "
            "guess / bypass — in the evidence or reproduction; otherwise record 'needs-info' with that as the next "
            "step.")


def gate_validation(
    desired_status: str,
    *,
    evidence_text: str = "",
    target_address: str | None = None,
    evidence_error: str = "",
    target_hosts_override: list[str] | None = None,
    source_proof: bool = False,
    citation: str = "",
    source_available: bool = False,
    source_dir: str | None = None,
    evidence_id: str = "",
    poc_path: str = "",
    outputs_dir: str | None = None,
    finding: dict | None = None,
    reproduction: str = "",
) -> tuple[str, str, str]:
    """Classify a validator's requested status → (status, provenance, reason).

    Only 'validated' is gated — 'refuted' / 'needs-info' / 'open' are HONEST verdicts and pass through
    untouched (disproving something needs no captured PoC). For a requested 'validated':
      * evidence present + target referenced         → (validated, confirmed, ok)
      * evidence present, target host not referenced → (validated, unconfirmed, why)   [SOFT surface]
      * no runtime evidence, but a SOURCE PROOF       → (validated, source, note)        [WHITE-BOX]
        (source_proof=true + a file:line citation + source available in the engagement)
      * no runtime evidence and no source proof       → (needs-info, missing, why)       [HARD downgrade]
    Runtime evidence always wins over a source proof (a live PoC is the strongest signal). The source path
    exists so a conclusively code-proven vuln whose live PoC is blocked by the environment is recorded as a
    (source-provenance) validation the operator can confirm — not silently dropped to 'needs-info'.
    When ``source_dir`` is given, EVERY cited file:line must resolve to an existing line of a file under it
    (no path traversal out of it — see `verify_citations`). An ``evidence_id`` that was supplied but failed
    verification (``evidence_error``, or no usable evidence text behind it) never falls through to the source
    path: a broken runtime proof is not upgraded to a source proof.
    A ``poc_path`` that is given but does not exist (checked when ``outputs_dir`` — ``<workspace>/outputs`` — is
    passed) is the same HARD downgrade: a validated finding must not cite a PoC file nobody can open.
    ``finding`` (the existing finding: title / cwe) + ``reproduction``: the IMPACT gate (`impact_problem`) — a
    runtime 'validated' of the brute-force / rate-limit class must show volume or a successful guess, else it is
    the same downgrade to 'needs-info'.
    `reason` is a human/agent-readable message to surface (empty for a clean pass-through).
    """
    d = (desired_status or OPEN).strip().lower()
    if d not in _STATUSES:
        d = OPEN
    if d != VALIDATED:
        return d, "", ""
    if source_dir is not None:
        source_available = bool(str(source_dir).strip())

    if evidence_error:  # a cited http_request evidence record is missing/tampered → same HARD downgrade
        return NEEDS_INFO, PROV_MISSING, evidence_error
    bad_poc = poc_problem(poc_path, outputs_dir)
    if bad_poc:
        return NEEDS_INFO, PROV_MISSING, bad_poc

    ev = (evidence_text or "").strip()
    if len(ev) < _MIN_EVIDENCE_CHARS:
        if (evidence_id or "").strip():
            return NEEDS_INFO, PROV_MISSING, (
                f"Cannot mark 'validated': evidence_id '{evidence_id.strip()}' does not resolve to captured target "
                "output (missing, empty or a stub). Fix the evidence (re-run the request / record the real "
                "output) and re-validate — a failed runtime proof is not accepted as a source proof; to "
                "validate by source analysis instead, omit evidence_id.")
        # WHITE-BOX source-backed validation: no runtime output, but the validator traced the exploit in the
        # source and cited it. Keep the moat: only sticks with source present AND a real file:line citation
        # that resolves inside the engagement's source tree.
        if source_proof and source_available and has_citation(citation):
            bad = verify_citations(citation, source_dir)[1] if source_dir is not None else []
            if bad:
                return NEEDS_INFO, PROV_MISSING, (
                    "Cannot mark 'validated' by source analysis: the citation does not resolve inside the "
                    f"engagement's source ({'; '.join(bad[:5])}). Cite file:line locations that exist in the "
                    "source tree (paths relative to it), then re-validate.")
            return VALIDATED, PROV_SOURCE, (
                "Validated by SOURCE ANALYSIS (no runtime PoC): exploitable path proven in code at "
                f"{citation.strip()}. Operator: confirm against the live target when the environment allows."
            )
        source_hint = (
            " If a live PoC is genuinely blocked by the environment (a precondition you cannot stage) but the "
            "exploitable path is PROVEN in the source — reachable sink and the control absent or bypassable on "
            "every route — set source_proof=true with a file:line `citation` of the vulnerable code to record "
            "a source-backed validation instead of dropping it."
        ) if source_available else ""
        return NEEDS_INFO, PROV_MISSING, (
            "Cannot mark 'validated': no linked evidence with captured target output. Record the REAL output "
            "that shows the vulnerable behaviour (record_data kind='evidence') and pass its id as "
            "evidence_id, then re-validate. An un-run PoC file, or a chain 'confirmed by inference', is not a "
            "runtime validation — otherwise use 'needs-info' and state exactly what would prove it." + source_hint
        )

    imp = impact_problem(finding, ev, reproduction)
    if imp:
        return NEEDS_INFO, PROV_MISSING, imp

    # Multi-target: accept evidence that references ANY in-scope target host (or the finding's own
    # location host), not only the single primary target_address.
    hosts = target_hosts_override if target_hosts_override is not None else target_hosts(target_address)
    if hosts and not any(h in ev for h in hosts):
        return VALIDATED, PROV_UNCONFIRMED, (
            f"Evidence attached, but it does not reference the live target ({', '.join(hosts)}). Confirm this "
            "proof came from the target itself, not a local mock — a local secret/config can differ from live."
        )

    return VALIDATED, PROV_CONFIRMED, "Evidence with captured target output attached — validated."


def gate_message(requested_status: str, row: dict) -> str:
    """A short agent-facing message reflecting what the gate did to a validate_finding call, so a weak model
    learns WHY its 'validated' didn't stick and how to fix it (link real captured evidence). Shared by every
    runtime adapter so the wording (and the moat) stays identical across claude/openai/copilot/codex/cursor."""
    req = (requested_status or "").strip().lower()
    got = (row.get("status") or "").strip().lower()
    title = row.get("title", "finding")
    reason = (row.get("gate_reason") or "").strip()
    if req == VALIDATED and got != VALIDATED:
        return f"⚠ '{title}' was NOT validated — recorded as '{got}'. {reason}"
    if (row.get("provenance") or "") == PROV_UNCONFIRMED and reason:
        return f"Marked '{title}' as {got}, but provenance is UNCONFIRMED — {reason}"
    return f"Marked finding '{title}' as {got}."


# ---- SKEPTIC stage gate (source-only refutation, between researcher and validator) ----------------------
# A cheap, read-only skeptic tries to REFUTE each candidate from source. Two hard rules live HERE (not in the
# prompt): it may never refute a high/critical finding (that needs a validator on the target — a skeptic
# false-negative there would silently drop the most important bugs), and 'refuted' needs a file:line citation
# of the control that blocks the sink. A blocked refutation is downgraded to 'doubtful' (still validated).
SKEPTIC_SURVIVES = "survives"
SKEPTIC_DOUBTFUL = "doubtful"
SKEPTIC_REFUTED = "refuted"
SKEPTIC_VERDICTS = (SKEPTIC_SURVIVES, SKEPTIC_DOUBTFUL, SKEPTIC_REFUTED)
SKEPTIC_UNREFUTABLE_SEVERITIES = frozenset({"critical", "high"})
# file:line (optionally :col or -end), e.g. src/auth/mw.py:42, app\\views.py:10-14, Login.java:88:5
# (a file extension or a path separator is required, so a bare 'host:8080' is not a citation)
_CITATION = re.compile(r"[\w\-./\\]*(?:\.[A-Za-z]\w{0,7}|[/\\][\w\-.]+):\d+")


def has_citation(citation: str | None) -> bool:
    """True when `citation` names at least one file:line location."""
    return bool(_CITATION.search(citation or ""))


_CITATION_PARTS = re.compile(r"([\w\-./\\]*(?:\.[A-Za-z]\w{0,7}|[/\\][\w\-.]+)):(\d+)(?:-(\d+))?")
_SUFFIX_SCAN_CAP = 50_000  # files walked when a citation is relative to a sub-directory of the source tree


def verify_citations(citation: str | None, source_dir: str | None) -> tuple[list[str], list[str]]:
    """Resolve every file:line(-end) in ``citation`` against ``source_dir`` → (resolved, problems).

    A cited path must stay INSIDE the source dir after resolution (``..`` / absolute paths / symlinks out of it
    are refused) and name a regular file whose line(s) exist. A path that does not exist at the root is also
    tried as a suffix of a file under it (``app/db.py`` → ``<src>/backend/app/db.py``) when exactly one file
    matches. Never raises."""
    from pathlib import Path

    resolved: list[str] = []
    problems: list[str] = []
    try:
        root = Path(str(source_dir or "")).resolve()
    except (OSError, RuntimeError, ValueError):
        return [], ["the engagement source directory cannot be resolved"]
    if not str(source_dir or "").strip() or not root.is_dir():
        return [], ["no engagement source directory to resolve citations against"]
    index: list[Path] | None = None
    for m in _CITATION_PARTS.finditer(citation or ""):
        rel, start, end = m.group(1), int(m.group(2)), int(m.group(3) or m.group(2))
        label = m.group(0)
        relp = rel.replace("\\", "/").strip()
        try:
            cand = (root / relp).resolve() if not Path(relp).is_absolute() else Path(relp).resolve()
        except (OSError, RuntimeError, ValueError):
            problems.append(f"{label}: unreadable path")
            continue
        if not cand.is_relative_to(root):
            problems.append(f"{label}: outside the engagement source directory")
            continue
        if not cand.is_file():
            if Path(relp).is_absolute() or ".." in Path(relp).parts:
                problems.append(f"{label}: no such file")
                continue
            if index is None:
                index = []
                try:
                    for n, p in enumerate(root.rglob("*")):
                        if n >= _SUFFIX_SCAN_CAP:
                            break
                        if p.is_file():
                            index.append(p)
                except OSError:
                    pass
            suffix = "/" + relp.lstrip("./")
            hits = [p for p in index if p.as_posix().endswith(suffix)]
            hits = [p for p in hits if p.resolve().is_relative_to(root)]
            if len(hits) != 1:
                problems.append(f"{label}: {'no such file' if not hits else 'ambiguous path'} in the source")
                continue
            cand = hits[0].resolve()
        try:
            with open(cand, "rb") as fh:
                n_lines = sum(1 for _ in fh)
        except OSError:
            problems.append(f"{label}: unreadable file")
            continue
        if start < 1 or end < start or end > n_lines:
            problems.append(f"{label}: line out of range (file has {n_lines} lines)")
            continue
        resolved.append(f"{cand.relative_to(root).as_posix()}:{start}" + (f"-{end}" if end != start else ""))
    if not resolved and not problems:
        problems.append("no file:line location in the citation")
    return resolved, problems


def gate_skeptic(verdict: str, *, severity: str, reason: str, citation: str = "") -> tuple[str, str]:
    """Classify a skeptic's verdict → (verdict, gate_reason). verdict '' means REJECTED (nothing recorded):
    a verdict without a reason is not a verdict. Otherwise:
      * unknown verdict                         → doubtful
      * refuted on a high/critical finding      → doubtful  (a skeptic can never drop a high/critical)
      * refuted without a file:line citation    → doubtful
    gate_reason is '' for a clean pass-through, else the agent/operator-facing explanation."""
    if not (reason or "").strip():
        return "", ("skeptic_verdict REJECTED: `reason` is required — say what you checked and why the "
                    "finding survives / is doubtful / is refuted.")
    v = re.sub(r"[\s_]+", "-", (verdict or "").strip().lower())
    if v not in SKEPTIC_VERDICTS:
        return SKEPTIC_DOUBTFUL, f"unknown verdict '{verdict}' recorded as 'doubtful'."
    if v != SKEPTIC_REFUTED:
        return v, ""
    sev = (severity or "").strip().lower()
    if sev in SKEPTIC_UNREFUTABLE_SEVERITIES:
        return SKEPTIC_DOUBTFUL, (f"a skeptic cannot refute a {sev} finding — recorded as 'doubtful'; a validator "
                                  "must disprove it on the target.")
    if not has_citation(citation):
        return SKEPTIC_DOUBTFUL, ("'refuted' needs a citation (file:line of the control that blocks the sink on "
                                  "every route) — none given, recorded as 'doubtful'.")
    return SKEPTIC_REFUTED, ""


# ---- RETEST gate (re-run a validated finding's reproduction against the CURRENT target) -----------------
RETEST_FIXED = "fixed"
RETEST_STILL_VULNERABLE = "still-vulnerable"
RETEST_INCONCLUSIVE = "inconclusive"
RETEST_VERDICTS = (RETEST_FIXED, RETEST_STILL_VULNERABLE, RETEST_INCONCLUSIVE)
_URL_PATH = re.compile(r"(?i)(?:https?://[^/\s]+)?(/[\w\-./%~]+)")


def retest_targets(finding: dict, target_address: str | None) -> list[str]:
    """Tokens a real re-run of this finding's reproduction must touch: the live target host(s) plus, when the
    finding's location is a URL / route, its path (e.g. '/api/login'). Empty → nothing to tie evidence to."""
    out = list(target_hosts(target_address))
    loc = str((finding or {}).get("location") or "").strip()
    m = _URL_PATH.search(loc) if ("://" in loc or loc.startswith("/") or re.match(r"(?i)^[A-Z]+\s+/", loc)) else None
    if m and len(m.group(1)) > 1:
        out.append(m.group(1))
    return [t for t in dict.fromkeys(out) if t]


def gate_retest(
    verdict: str,
    *,
    evidence_text: str = "",
    evidence_error: str = "",
    exec_output: str = "",
    targets: list[str] | None = None,
) -> tuple[str, str]:
    """Classify a retest verdict → (verdict, gate_reason). Only 'fixed' is gated (a false 'fixed' closes a real
    bug): it needs proof the reproduction was actually EXECUTED against the target — a linked evidence record
    (an intact http_request evidence_id, or an evidence row with captured output) that references the
    reproduction target when one is known, OR this session's real execution output containing that target.
    Otherwise → 'inconclusive' with the reason. 'still-vulnerable' / 'inconclusive' pass through."""
    v = re.sub(r"[\s_]+", "-", (verdict or "").strip().lower())
    if v not in RETEST_VERDICTS:
        return RETEST_INCONCLUSIVE, f"unknown verdict '{verdict}' recorded as 'inconclusive'."
    if v != RETEST_FIXED:
        return v, ""
    toks = [t for t in (targets or []) if t]
    ev = "" if evidence_error else (evidence_text or "").strip()
    if len(ev) >= _MIN_EVIDENCE_CHARS and (not toks or any(t in ev for t in toks)):
        return RETEST_FIXED, ""
    out = exec_output or ""
    if toks and any(t in out for t in toks):
        return RETEST_FIXED, ""
    why = evidence_error or ("no linked evidence of a real re-run" if len(ev) < _MIN_EVIDENCE_CHARS
                             else f"the evidence does not reference the reproduction target ({', '.join(toks)})")
    return RETEST_INCONCLUSIVE, (f"'fixed' not accepted — {why}. Re-run the reproduction (http_request returns an "
                                 "evidence_id; or record_data kind='evidence' with the captured output) and "
                                 "pass evidence_id, then report again.")
