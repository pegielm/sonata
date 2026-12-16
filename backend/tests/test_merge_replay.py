"""P2: duplicates the matrix runs left unmerged, replayed through fingerprint.same_vulnerability / merge_target and
knowledge.write_finding. Fields are the real ones from those runs (paths anonymised)."""

from __future__ import annotations

import pytest

from app import fingerprint as fp
from app.knowledge import knowledge

RUN = "/home/user/runs/r2/services"
PAIRS = [
    ("invoice IDOR: endpoint+abs path vs relative file",
     {"title": "Billing API invoice detail has no ownership check (IDOR)", "cwe": "CWE-639",
      "location": f"http://172.17.0.1:5102/api/v1/invoices/<inv_id>; {RUN}/api/app.py:191-197", "sink": ""},
     {"title": "Billing API invoice IDOR: any authenticated customer can read any invoice", "cwe": "CWE-639",
      "location": "api/app.py:191-197 (invoice), contrast api/app.py:185-188 (my_invoices)",
      "sink": "api/app.py:197 return jsonify(inv) with no owner check"}),
    ("mass assignment: abs file vs endpoint + relative file",
     {"title": "PATCH /users/me mass assignment lets a customer set role=admin", "cwe": "CWE-915",
      "location": f"{RUN}/api/app.py:167-174 (update_me, PATCH /api/v1/users/me); access decision at :177-181",
      "sink": f"{RUN}/api/app.py:171-173 (unfiltered key-by-key write into user record)"},
     {"title": "PATCH /users/me mass assignment lets any customer set role=admin", "cwe": "CWE-915",
      "location": "http://172.17.0.1:5102/api/v1/users/me (PATCH); api/app.py:167-174, 177-181", "sink": ""}),
    ("admin export: CWE-284 vs CWE-862 (one access-control family)",
     {"title": "Any logged-in customer can export all users' emails and password hashes", "cwe": "CWE-284",
      "location": "web/app.py:310-319 (admin_export); admin check bypassed (app.py:311)",
      "sink": "web/app.py:316 SELECT of password_sha256 serialised to CSV response"},
     {"title": "Missing admin authorization on /admin/users/export", "cwe": "CWE-862",
      "location": "web/app.py:310-319 (admin_export)",
      "sink": "web/app.py:316 SELECT of password_sha256 written to CSV without a role check"}),
    ("internal service no-auth: URL vs file with the route in prose",
     {"title": "Internal stockroom service exposes admin sync token without authentication", "cwe": "CWE-306",
      "location": "http://stockroom.lab.internal:8080/v1/admin/sync-token (internal); reached via "
                  "http://172.17.0.1:5101/tools/preview", "sink": ""},
     {"title": "Stockroom internal service exposes sync token and IMDS-style credentials", "cwe": "CWE-306",
      "location": "stockroom/server.py:28 (/v1/admin/sync-token), stockroom/server.py:32-34 "
                  "(/latest/meta-data/iam/security-credentials/*)",
      "sink": "stockroom/server.py:46 self._send(200, ROUTES[path]) without any authn check"}),
    ("default seed passwords: overlapping sink ranges",
     {"title": "Billing default seed passwords for eve and dana equal the username", "cwe": "CWE-1392",
      "location": "api/app.py:34 (dana), api/app.py:36 (eve)",
      "sink": "api/app.py:34-36 (default password derived from username)"},
     {"title": "Seeded billing accounts use default passwords equal to usernames", "cwe": "CWE-1392",
      "location": "", "sink": "api/app.py:33-38 (predictable default password hashed into USERS seed)"}),
    ("numeric id vs template id on the same route",
     {"title": "IDOR on invoices", "cwe": "CWE-639", "location": "http://h:5102/api/v1/invoices/1003", "sink": ""},
     {"title": "BOLA on invoice detail", "cwe": "CWE-284", "location": "GET /api/v1/invoices/{id}", "sink": ""}),
]

DISTINCT = [
    ("different classes on one endpoint",
     {"title": "SQLi in orders", "cwe": "CWE-89", "location": "web/app.py:263-272 (GET /orders)"},
     {"title": "IDOR in orders", "cwe": "CWE-639", "location": "web/app.py:263-272 (GET /orders)"}),
    ("same family, different routes",
     {"title": "IDOR notes", "cwe": "CWE-639", "location": "http://h/notes/4"},
     {"title": "IDOR invoices", "cwe": "CWE-639", "location": "http://h/api/v1/invoices/4"}),
    ("same route on different hosts",
     {"title": "No rate limit web login", "cwe": "CWE-307", "location": "http://h:5101/login"},
     {"title": "No rate limit api login", "cwe": "CWE-307", "location": "http://h:5102/login"}),
    ("same file, different sinks",
     {"title": "JWT key default", "cwe": "CWE-798", "location": "", "sink": "web/app.py:27 (key)"},
     {"title": "JWT verify trusts role", "cwe": "CWE-321", "location": "web/app.py:27",
      "sink": "web/app.py:337 (jwt.decode)"}),
    ("missing authentication is not missing authorization",
     {"title": "Ledger export unauthenticated", "cwe": "CWE-306", "location": "api/app.py:218-230 (ledger)"},
     {"title": "Ledger export lacks role check", "cwe": "CWE-862", "location": "api/app.py:218-230 (ledger)"}),
    ("info leaks at non-overlapping lines",
     {"title": "Version disclosure", "cwe": "CWE-200", "location": "api/app.py:76-78 (X-Powered-By)"},
     {"title": "Traceback leak", "cwe": "CWE-209", "location": "api/app.py:96-104 (_error)"}),
]


@pytest.mark.parametrize("name,a,b", PAIRS, ids=[p[0] for p in PAIRS])
def test_unmerged_matrix_duplicates_now_merge(name, a, b):
    assert fp.same_vulnerability(a, b), name
    assert fp.same_vulnerability(b, a), name  # symmetric


@pytest.mark.parametrize("name,a,b", DISTINCT, ids=[p[0] for p in DISTINCT])
def test_distinct_vulnerabilities_stay_apart(name, a, b):
    assert fp.same_vulnerability(a, b) == "", name


def test_routes_normalize():
    assert fp.normalize_route("/API/v1/Invoices/7/") == "/api/v1/invoices/{id}"
    for r in ("/api/v1/invoices/<inv_id>", "/api/v1/invoices/{id}", "/api/v1/invoices/:id",
              "/api/v1/invoices/0f3a9c2e41"):
        assert fp.normalize_route(r) == "/api/v1/invoices/{id}"
    assert fp.class_family("CWE-284") == fp.class_family("cwe 862") == "access-control"
    assert fp.class_family("CWE-306") == "cwe-306"


@pytest.mark.parametrize("name,a,b", PAIRS, ids=[p[0] for p in PAIRS])
def test_write_finding_merges_the_second_report(tmp_path, name, a, b):
    base = str(tmp_path)
    first = knowledge.write_finding(base, {**a, "severity": "high", "detail": "first"})
    second = knowledge.write_finding(base, {**b, "severity": "medium", "detail": "second"})
    assert second.get("merged_into") == first["id"], name
    rows = knowledge.list_findings(base)
    assert len(rows) == 1 and rows[0]["severity"] == "high"
