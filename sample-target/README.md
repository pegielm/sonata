# sample-target — deliberately vulnerable demo app

> **WARNING: this app is deliberately vulnerable.** Every endpoint contains an intentional security flaw.
> It is a demo and test target for local use only. Never deploy it or expose it to a network, and run it in
> its container (`make sample-target`), not directly on a machine you care about: it has remote code
> execution, command injection and arbitrary file read built in.

It exists so the orchestrator's agents have something concrete to analyze and report findings on, and it is
the target of the bundled benchmark suite (`bench/suites/sample.json`).

## Running it (contained — the default)

Run it in the hardened container, not on your machine. The app's command injection (`/ping`) and `eval`
(`/calc`) give whoever exploits it a shell as the user running it; in the container that is an unprivileged
user in a throwaway, read-only container instead of you.

```bash
make sample-target            # from the repo root; or: bash sample-target/container.sh up
make sample-target-status     # state + the URL / scope to use
make sample-target-down       # stop and remove it
```

`container.sh` builds [Dockerfile](Dockerfile) into the image `sonata-sample-target` and runs the
container `sonata-sample-target` with:

- user `10001` (no login shell, no home), `--cap-drop ALL`, `--security-opt no-new-privileges`
- `--read-only` root filesystem plus a 16 MB `noexec` tmpfs on `/tmp`; no volumes, no host mounts, no Docker
  socket; `--pids-limit 128`, `--memory 256m`
- `flask run` (no Werkzeug debugger, no reloader)
- the port published on `127.0.0.1:5000` only, and on a Linux Docker engine also on the `docker0` bridge
  gateway (usually `172.17.0.1:5000`) so agents in sonata's Docker sandbox can reach it. Neither address is
  reachable from your network. Override with `SAMPLE_TARGET_PORT=5001` or `SAMPLE_TARGET_SANDBOX_BIND=none|<ip>`.

The image seeds a small `users` table (two demo users, MD5 hashes), so the `/login` SQL injection is
reproducible over HTTP in the container.

Target and scope for a pentest:

| Agents run | Target | Scope |
|---|---|---|
| on the host (sandbox off) | `http://127.0.0.1:5000` | `127.0.0.1:5000` |
| in the Docker sandbox, Linux engine | `http://172.17.0.1:5000` | `172.17.0.1:5000` |
| in the Docker sandbox, Docker Desktop | `http://host.docker.internal:5000` | `host.docker.internal:5000` |

Docker Desktop on Windows without `make` / bash (PowerShell, from the repo root):

```powershell
docker build -t sonata-sample-target sample-target
docker run -d --name sonata-sample-target --user 10001:10001 --cap-drop ALL `
  --security-opt no-new-privileges --read-only --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m `
  --pids-limit 128 --memory 256m -p 127.0.0.1:5000:5000 sonata-sample-target
docker rm -f sonata-sample-target      # when you are done
```

## Running it directly (not recommended)

```bash
cd sample-target
pip install -r requirements.txt
python -m flask --app app run --host 127.0.0.1 --port 5000   # loopback only
```

**Warning:** this runs the app as YOU, on your machine. Exploiting `/ping` or `/calc` then gives the agents
(or anyone who can reach the port) a shell with your rights: your files, your credentials and, if you are in
the `docker` or `sudo` group, effectively root on the machine. Use it only inside a VM or another isolated
sandbox. Running `python app.py` directly is worse: it starts Flask in debug mode on `0.0.0.0` (that is one
of the planted issues). Run this way, `/login` expects a `users` table in `users.db` that the app never
creates, so the SQL injection is visible in the source but not reproducible over HTTP.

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
