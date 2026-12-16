"""P2: the loot API and exports leaked secrets through side fields (where_found / username / title), exported the
scope text (with test-account passwords) verbatim, and served mask_secrets=false on a plain query parameter."""

from __future__ import annotations

import uuid

from fastapi.testclient import TestClient

from app import export as X
from app import loot
from app.main import app
from app.state import PENTESTS, _outputs_dir

SECRET = "Lab-Billing-Db-Pass-91"
SCOPE = "Test accounts: web alice / Fern-alice-2026 (customer). In scope: 127.0.0.1:5101-5102."


def _pentest():
    pid = "lx-" + uuid.uuid4().hex[:8]
    p = {"id": pid, "name": "loot redaction", "scope": SCOPE, "agents": []}
    PENTESTS[pid] = p
    base = _outputs_dir(p)
    loot.record(base, kind="credential", title=f"db pass {SECRET}", value=SECRET,
                username=f"billing_svc:{SECRET}", where_found=f"config.py: DB_PASS={SECRET}",
                notes=f"works: psql -W {SECRET}")
    loot.record(base, kind="secret", title="api key", value="LABFAKEACCESSKEY0001",
                where_found=f"env dump next to {SECRET}")
    return p, base


def test_loot_api_masks_side_fields():
    p, _base = _pentest()
    try:
        c = TestClient(app)
        r = c.get(f"/api/pentests/{p['id']}/loot")
        assert r.status_code == 200
        assert SECRET not in r.text and "LABFAKEACCESSKEY0001" not in r.text
        assert "[value masked]" in r.text or "masked]" in r.text
        # reveal is the operator's explicit ask: the raw rows come back untouched
        rv = c.get(f"/api/pentests/{p['id']}/loot?reveal=true")
        assert SECRET in rv.text
    finally:
        PENTESTS.pop(p["id"], None)


def test_exports_mask_scope_text_and_loot_side_fields():
    p, base = _pentest()
    try:
        c = TestClient(app)
        for fmt in ("markdown", "html", "json"):
            r = c.get(f"/api/pentests/{p['id']}/export?format={fmt}")
            assert r.status_code == 200, fmt
            assert SECRET not in r.text, fmt
            assert "Fern-alice-2026" not in r.text, fmt  # the scope's test-account password
    finally:
        PENTESTS.pop(p["id"], None)


def test_unmasked_export_needs_explicit_confirmation():
    p, _base = _pentest()
    try:
        c = TestClient(app)
        r = c.get(f"/api/pentests/{p['id']}/export?format=markdown&mask_secrets=false")
        assert r.status_code == 400 and "confirm_unmasked" in r.text
        r = c.get(f"/api/pentests/{p['id']}/export?format=markdown&mask_secrets=false&confirm_unmasked=true")
        assert r.status_code == 200 and "Fern-alice-2026" in r.text  # the operator asked for the raw file
    finally:
        PENTESTS.pop(p["id"], None)


def test_loot_rows_mask_quoted_values():
    rows = [{"id": "L1", "kind": "credential", "title": f"pw {SECRET}", "value": SECRET,
             "where_found": f"config.py has {SECRET}", "works_on": "db"}]
    out = X.loot_rows(rows)
    assert SECRET not in str(out)
