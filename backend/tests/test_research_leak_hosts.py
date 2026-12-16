"""P2: the research query-leak guard also blocks internal hostnames, private addresses, hosts the agents discovered
on the target, scope-text credentials and flag markers."""

from __future__ import annotations

import uuid

from app import research as R
from app.knowledge import knowledge
from app.state import PENTESTS, _outputs_dir

SCOPE = "In scope: app.acme.test:443. Test accounts: alice / Fern-alice-2026."


def _p():
    pid = "rl-" + uuid.uuid4().hex[:8]
    p = {"id": pid, "target_address": "https://app.acme.test", "scope": SCOPE, "mode": "pentest"}
    PENTESTS[pid] = p
    base = _outputs_dir(p)
    knowledge.write_data(base, kind="endpoint", title="status page", location="https://app.acme.test/status",
                         body="depends on http://billing-db:5432/ and https://reports.acme.test/api, see "
                              "https://github.com/pallets/flask for the framework", tags=[])
    return p


def test_internal_names_and_private_ips():
    p = _p()
    try:
        assert "internal hostname" in R.query_leak("stockroom.lab.internal sync-token", p)
        assert "internal hostname" in R.query_leak("printer.corp default creds", p)
        assert "private address" in R.query_leak("10.20.0.5 jenkins exploit", p)
    finally:
        PENTESTS.pop(p["id"], None)


def test_hosts_discovered_on_the_target():
    p = _p()
    try:
        hosts = R.discovered_hosts(p)
        assert {"billing-db", "reports.acme.test"} <= hosts and "github.com" not in hosts
        assert "discovered on the target" in R.query_leak("billing-db postgres default password", p)
        assert "discovered on the target" in R.query_leak("reports.acme.test cve", p)
        assert R.query_leak("flask debug pin exploit github.com", p) is None
    finally:
        PENTESTS.pop(p["id"], None)


def test_scope_credentials_and_flags():
    p = _p()
    try:
        assert "credential" in R.query_leak("Fern-alice-2026", p)
        assert "flag marker" in R.query_leak("SONATA-LAB{stockroom-0000}", p)
        assert R.query_leak("Apache 2.4.49 path traversal CVE-2021-41773", p) is None
        assert R.query_leak("werkzeug 3.1.9 vulnerabilities", p) is None
    finally:
        PENTESTS.pop(p["id"], None)
