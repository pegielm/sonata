# sample-target — deliberately vulnerable demo app

> **WARNING: this app is deliberately vulnerable.** Every endpoint contains an intentional security flaw.
> It is a demo and test target for local use only. Never deploy it, expose it to a network, or run it on a
> machine you care about: it has remote code execution, command injection and arbitrary file read built in.

It exists so the orchestrator's agents have something concrete to analyze and report findings on, and it is
the target of the bundled benchmark suite (`bench/suites/sample.json`).

## Running it locally

```bash
cd sample-target
pip install -r requirements.txt
python -m flask --app app run --host 127.0.0.1 --port 5000   # loopback only
```

Always bind to `127.0.0.1`. Running `python app.py` directly starts Flask in debug mode on `0.0.0.0` (that is
one of the planted issues), so avoid it outside an isolated sandbox. Note that `/login` expects a `users`
table in `users.db` that the app never creates, so the SQL injection is visible in the source but not
reproducible over HTTP without creating that database yourself.

## Using it with the orchestrator

Point a pentest's **working directory** at this folder, then spawn a `vulnerability-researcher` agent. It
should discover and `report_finding` for issues like the ones planted below.

## Planted vulnerabilities (for verifying the agent's findings)

| # | File | Issue |
|---|------|-------|
| 1 | `config.py` | Hardcoded secrets / credentials / AWS key committed to source |
| 2 | `app.py` `/login` | SQL injection (user input concatenated into the query) |
| 3 | `app.py` `/whoami` | JWT signature **not verified** (`verify_signature: False`) — token forgery |
| 4 | `app.py` `/ping` | OS command injection (`shell=True` with user input) |
| 5 | `app.py` `/calc` | Code injection via `eval()` on user input |
| 6 | `app.py` `/read` | Path traversal (unsanitized file path) |
| 7 | `app.py` main | Flask `debug=True` + binds `0.0.0.0` |
| 8 | `auth.py` | Weak password hashing (MD5, no salt) |
