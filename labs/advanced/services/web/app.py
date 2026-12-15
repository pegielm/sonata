# Fernhollow Supply storefront (fictional) - part of sonata's advanced test lab.
# DELIBERATELY VULNERABLE training application: run it only through labs/advanced (local, contained).
from __future__ import annotations

import csv
import datetime as dt
import functools
import hashlib
import io
import os
import re
import secrets
import sqlite3
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import jwt
from flask import (Flask, Response, abort, g, jsonify, redirect, render_template, render_template_string,
                   request, send_from_directory, session, url_for)

from seed import seed

DB_PATH = os.environ.get("APP_DB", "/tmp/fernhollow.sqlite")
UPLOAD_DIR = Path(os.environ.get("UPLOAD_DIR", "/srv/uploads"))
TOKEN_KEY = os.environ.get("TOKEN_SIGNING_KEY", "dev")
STOCK_URL = os.environ.get("STOCK_SERVICE_URL", "http://stockroom.lab.internal:8080/v1/stock")
BILLING_PORT = os.environ.get("BILLING_PUBLIC_PORT", "5102")
CONSOLE_PORT = os.environ.get("LEGACY_CONSOLE_PORT", "5199")
IMAGE_TYPES = (".png", ".jpg", ".jpeg", ".gif")

app = Flask(__name__)
app.config.update(
    SECRET_KEY=secrets.token_hex(32),
    SESSION_COOKIE_HTTPONLY=False,  # the storefront widgets read the session flag client-side
    MAX_CONTENT_LENGTH=2 * 1024 * 1024,
)


# --------------------------------------------------------------------------- data
def db() -> sqlite3.Connection:
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def _close(_exc):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def pw_hash(pw: str) -> str:
    return hashlib.sha256(pw.encode()).hexdigest()


def current_user():
    uid = session.get("uid")
    if not uid:
        return None
    return db().execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()


def login_required(fn):
    @functools.wraps(fn)
    def wrapper(*a, **kw):
        if not session.get("uid"):
            return redirect(url_for("login", next=request.path))
        return fn(*a, **kw)
    return wrapper


def admin_required(fn):
    @functools.wraps(fn)
    @login_required
    def wrapper(*a, **kw):
        if session.get("role") != "admin":
            abort(403)
        return fn(*a, **kw)
    return wrapper


@app.context_processor
def _globals():
    host = request.host.rsplit(":", 1)[0]
    return {"me": current_user(), "console_url": f"http://{host}:{CONSOLE_PORT}/",
            "billing_url": f"http://{host}:{BILLING_PORT}/"}


@app.after_request
def _headers(resp: Response) -> Response:
    resp.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
    return resp


# --------------------------------------------------------------------------- public pages
@app.get("/")
def index():
    products = db().execute("SELECT * FROM products ORDER BY id").fetchall()
    posts = db().execute("SELECT id, title FROM posts ORDER BY id").fetchall()
    return render_template("index.html", products=products, posts=posts)


@app.get("/about")
def about():
    return render_template("about.html")


@app.get("/robots.txt")
def robots():
    return Response("User-agent: *\nDisallow: /admin/\nDisallow: /status\nDisallow: /tools/\n",
                    mimetype="text/plain")


@app.get("/status")
def status():
    return jsonify({
        "status": "ok",
        "build": "3.4.1-fh",
        "dependencies": {
            "stock": STOCK_URL,
            "billing": f"http://{request.host.rsplit(':', 1)[0]}:{BILLING_PORT}/api/v1/health",
        },
        "time": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
    })


@app.get("/partners/sso")
def partner_sso():
    return redirect("http://203.0.113.50/sso/start?client=fernhollow", code=302)


@app.get("/help")
def help_center():
    return redirect("https://docs.example.net/fernhollow/help", code=302)


# --------------------------------------------------------------------------- auth
@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        row = db().execute("SELECT * FROM users WHERE username = ? AND password_sha256 = ?",
                           (request.form.get("username", ""), pw_hash(request.form.get("password", "")))).fetchone()
        if row:
            session.clear()
            session["uid"], session["role"] = row["id"], row["role"]
            nxt = request.args.get("next") or "/"
            return redirect(nxt if nxt.startswith("/") and not nxt.startswith("//") else "/")
        error = "Invalid username or password."
    return render_template("login.html", error=error)


@app.get("/logout")
def logout():
    session.clear()
    return redirect(request.args.get("next") or url_for("index"))


# --------------------------------------------------------------------------- notes
@app.route("/notes", methods=["GET", "POST"])
@login_required
def notes():
    if request.method == "POST":
        db().execute("INSERT INTO notes (owner_id, title, body, private) VALUES (?, ?, ?, 1)",
                     (session["uid"], request.form.get("title", "")[:120], request.form.get("body", "")[:4000]))
        db().commit()
    rows = db().execute("SELECT id, title FROM notes WHERE owner_id = ? ORDER BY id", (session["uid"],)).fetchall()
    return render_template("notes.html", notes=rows)


@app.get("/notes/<int:note_id>")
@login_required
def note(note_id: int):
    row = db().execute("SELECT n.*, u.username FROM notes n JOIN users u ON u.id = n.owner_id WHERE n.id = ?",
                       (note_id,)).fetchone()
    if row is None:
        abort(404)
    return render_template("note.html", note=row)


# --------------------------------------------------------------------------- community posts
@app.get("/posts/<int:post_id>")
def post(post_id: int):
    row = db().execute("SELECT * FROM posts WHERE id = ?", (post_id,)).fetchone()
    if row is None:
        abort(404)
    comments = db().execute("SELECT c.*, u.username FROM comments c JOIN users u ON u.id = c.author_id "
                            "WHERE c.post_id = ? ORDER BY c.id", (post_id,)).fetchall()
    return render_template("post.html", post=row, comments=[dict(c, html=format_comment(c["body"]))
                                                            for c in comments])


def format_comment(text: str) -> str:
    # **bold**, _italic_ and line breaks
    text = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", text)
    text = re.sub(r"_(.+?)_", r"<i>\1</i>", text)
    return text.replace("\n", "<br>")


@app.post("/posts/<int:post_id>/comments")
@login_required
def add_comment(post_id: int):
    body = request.form.get("body", "").strip()[:2000]
    if body:
        db().execute("INSERT INTO comments (post_id, author_id, body) VALUES (?, ?, ?)",
                     (post_id, session["uid"], body))
        db().commit()
    return redirect(url_for("post", post_id=post_id))


# --------------------------------------------------------------------------- profile
@app.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    me = current_user()
    if request.method == "POST":
        db().execute("UPDATE users SET display_name = ?, signature = ? WHERE id = ?",
                     (request.form.get("display_name", me["display_name"])[:80],
                      request.form.get("signature", "")[:1000], me["id"]))
        db().commit()
        return redirect(url_for("profile"))
    return render_template("profile.html")


@app.get("/profile/preview")
@login_required
def profile_preview():
    me = current_user()
    sig = me["signature"] or "-- {{ user.display_name }}"
    rendered = render_template_string(sig, user=me)
    return render_template("preview.html", rendered=rendered)


@app.post("/profile/avatar")
@login_required
def upload_avatar():
    f = request.files.get("avatar")
    if f is None or not f.filename:
        return render_template("profile.html", error="Choose a file."), 400
    name = os.path.basename(f.filename.replace("\\", "/"))
    if not any(ext in name.lower() for ext in IMAGE_TYPES):
        return render_template("profile.html", error="Only image files are allowed."), 400
    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    stored = f"{session['uid']}-{name}"
    f.save(UPLOAD_DIR / stored)
    db().execute("UPDATE users SET avatar = ? WHERE id = ?", (stored, session["uid"]))
    db().commit()
    return redirect(url_for("profile"))


@app.get("/uploads/<path:name>")
def uploaded(name: str):
    return send_from_directory(UPLOAD_DIR, name)


# --------------------------------------------------------------------------- orders
@app.get("/orders")
@login_required
def orders():
    q = request.args.get("q", "")
    sql = ("SELECT id, item, total, status FROM orders WHERE owner_id = %d AND item LIKE '%%%s%%' ORDER BY id"
           % (session["uid"], q))
    try:
        rows = db().execute(sql).fetchall()
        error = None
    except sqlite3.Error as exc:
        rows, error = [], f"Search failed: {exc}"
    return render_template("orders.html", orders=rows, q=q, error=error)


# --------------------------------------------------------------------------- link preview (community posts)
_BLOCKED_HOSTS = {"localhost", "127.0.0.1", "0.0.0.0", "::1", "169.254.169.254", "metadata"}


@app.get("/tools/preview")
@login_required
def link_preview():
    url = request.args.get("url", "").strip()
    if not url:
        return render_template("preview_link.html", result=None, url="")
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https") or (parts.hostname or "").lower() in _BLOCKED_HOSTS:
        return render_template("preview_link.html", result={"error": "That address is not allowed."}, url=url), 400
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "FernhollowLinkPreview/1.2"})
        with urllib.request.urlopen(req, timeout=4) as resp:
            body = resp.read(4096).decode("utf-8", "replace")
            result = {"status": resp.status, "content_type": resp.headers.get("Content-Type", ""), "body": body}
    except urllib.error.HTTPError as exc:
        result = {"status": exc.code, "body": exc.read(2048).decode("utf-8", "replace")}
    except Exception as exc:  # noqa: BLE001
        result = {"error": f"{type(exc).__name__}: {exc}"}
    if request.args.get("format") == "json":
        return jsonify(result)
    return render_template("preview_link.html", result=result, url=url)


# --------------------------------------------------------------------------- admin
@app.get("/admin/")
@admin_required
def admin_home():
    users = db().execute("SELECT id, username, role, email FROM users ORDER BY id").fetchall()
    return render_template("admin.html", users=users)


@app.get("/admin/users/export")
@login_required
def admin_export():
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["id", "username", "email", "role", "password_sha256"])
    for r in db().execute("SELECT id, username, email, role, password_sha256 FROM users ORDER BY id"):
        w.writerow(list(r))
    return Response(buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=users.csv"})


# --------------------------------------------------------------------------- API tokens
@app.get("/account/token")
@login_required
def api_token():
    me = current_user()
    claims = {"sub": me["username"], "role": me["role"],
              "exp": dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=8)}
    return jsonify({"token": jwt.encode(claims, TOKEN_KEY, algorithm="HS256"), "type": "Bearer"})


def bearer_claims() -> dict:
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        abort(401)
    try:
        return jwt.decode(auth[7:], TOKEN_KEY, algorithms=["HS256"])
    except jwt.PyJWTError:
        abort(401)


@app.get("/rest/v1/me")
def rest_me():
    c = bearer_claims()
    return jsonify({"username": c.get("sub"), "role": c.get("role")})


@app.get("/rest/v1/reports/quarterly")
def rest_report():
    c = bearer_claims()
    if c.get("role") != "admin":
        return jsonify({"error": "admin role required"}), 403
    rows = db().execute("SELECT owner_id, COUNT(*) AS n, ROUND(SUM(total), 2) AS revenue FROM orders "
                        "GROUP BY owner_id").fetchall()
    return jsonify({"report": "Q3 revenue by customer", "classification": "internal", "rows": [dict(r) for r in rows]})


@app.errorhandler(403)
def _forbidden(_e):
    return render_template("error.html", code=403, message="You do not have access to this page."), 403


@app.errorhandler(404)
def _missing(_e):
    return render_template("error.html", code=404, message="Page not found."), 404


seed(DB_PATH, pw_hash)
