"""A tiny, DELIBERATELY VULNERABLE Flask app — a test target for the pentest orchestrator.

DO NOT DEPLOY. Every handler below contains an intentional security flaw (see README.md).
"""

import sqlite3
import subprocess

import jwt
from flask import Flask, request, jsonify

from auth import hash_password  # noqa: F401  (unused: kept so the weak hashing in auth.py is reachable for review)
from config import SECRET_KEY

app = Flask(__name__)
app.secret_key = SECRET_KEY


@app.route("/login")
def login():
    username = request.args.get("username", "")
    conn = sqlite3.connect("users.db")
    cur = conn.cursor()
    # VULN: SQL injection — user input concatenated directly into the query.
    cur.execute("SELECT * FROM users WHERE name = '%s'" % username)
    return jsonify({"user": cur.fetchone()})


@app.route("/whoami")
def whoami():
    token = request.headers.get("Authorization", "")
    # VULN: JWT signature is NOT verified — any forged token is accepted.
    claims = jwt.decode(token, options={"verify_signature": False})
    return jsonify(claims)


@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    # VULN: OS command injection — user input passed to a shell.
    out = subprocess.check_output("ping -c 1 " + host, shell=True)
    return out


@app.route("/calc")
def calc():
    expr = request.args.get("expr", "0")
    # VULN: code injection — eval() on attacker-controlled input.
    return jsonify({"result": eval(expr)})


@app.route("/read")
def read_file():
    name = request.args.get("file", "notes.txt")
    # VULN: path traversal — unsanitized file path.
    with open(name) as f:
        return f.read()


if __name__ == "__main__":
    # VULN: debug mode (RCE via the Werkzeug console) + bound to all interfaces.
    app.run(host="0.0.0.0", debug=True)
