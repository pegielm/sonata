#!/usr/bin/env bash
# Start sonata in the foreground (Ctrl-C stops it; ./stop.sh stops it from another terminal).
#
#   ./start.sh [PORT]            single process: API + the built UI on one port (default 8000)
#   ./start.sh --dev [PORT]      development: backend on PORT + Vite dev server (hot reload) on :5173
#   ./start.sh --host 0.0.0.0    bind wider than loopback (set SONATA_TOKEN first — see README, "Security model")
#   ./start.sh --open            also open the UI in your browser
#   SONATA_VENV=~/.venvs/sonata ./start.sh   use a virtualenv outside the checkout
#
# Without --dev, a missing frontend/dist means API only; run ./install.sh (or `npm run build`) to get the UI.
# Run ./install.sh once first.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PORT=8000
DEV=0
EXTRA=()

usage() { sed -n '2,10p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }

while [ $# -gt 0 ]; do
  case "$1" in
    --dev)      DEV=1 ;;
    --port)     [ $# -ge 2 ] || { echo "[!] --port needs a value" >&2; exit 64; }; PORT="$2"; shift ;;
    --port=*)   PORT="${1#--port=}" ;;
    --host)     [ $# -ge 2 ] || { echo "[!] --host needs a value" >&2; exit 64; }; EXTRA+=(--host "$2"); shift ;;
    --host=*)   EXTRA+=(--host "${1#--host=}") ;;
    --open)     EXTRA+=(--open) ;;
    -h|--help)  usage; exit 0 ;;
    *[!0-9]*|"") echo "[!] unknown argument: $1" >&2; usage >&2; exit 64 ;;
    *)          PORT="$1" ;;
  esac
  shift
done
case "$PORT" in *[!0-9]*|"") echo "[!] invalid port: $PORT" >&2; exit 64 ;; esac

SONATA=""
# $SONATA_VENV: a virtualenv outside the checkout (e.g. a Linux venv in WSL for a checkout on /mnt/c).
for cand in ${SONATA_VENV:+"$SONATA_VENV/bin/sonata"} "$ROOT/backend/.venv/bin/sonata" "$ROOT/backend/.venv/Scripts/sonata.exe"; do
  if [ -x "$cand" ]; then SONATA="$cand"; break; fi
done
if [ -z "$SONATA" ]; then
  echo "[!] sonata is not installed yet. Run  ./install.sh  first." >&2
  exit 1
fi

# One instance per checkout: the pid file is how stop.sh finds us.
PIDFILE="$ROOT/data/sonata.pid"
mkdir -p "$ROOT/data"
if [ -f "$PIDFILE" ]; then
  OLD_PID=""
  read -r OLD_PID _ < "$PIDFILE" || true
  case "$OLD_PID" in ""|*[!0-9]*) OLD_PID="" ;; esac
  if [ -n "$OLD_PID" ] && kill -0 "$OLD_PID" 2>/dev/null; then
    echo "[!] sonata is already running (pid $OLD_PID). Stop it with  ./stop.sh  first." >&2
    exit 1
  fi
  rm -f "$PIDFILE"   # stale: the process is gone
fi

ARGS=(--port "$PORT")
if [ "$DEV" = 1 ]; then
  ARGS+=(--frontend)
  echo "sonata (dev): backend http://127.0.0.1:$PORT + Vite http://localhost:5173  — open the Vite URL"
elif [ -f "$ROOT/frontend/dist/index.html" ]; then
  echo "sonata: http://127.0.0.1:$PORT  (API + built UI; use --dev for hot reload)"
else
  echo "sonata: http://127.0.0.1:$PORT  (API only — no frontend/dist; run ./install.sh or use --dev)"
fi
echo "Sign in with the URL sonata prints below (a per-run token). Ctrl-C stops it."

# One line, "PID PORT MODE" (same format as start.bat). `exec` keeps this shell's pid, so the file is
# accurate and Ctrl-C reaches sonata directly (which also shuts down the Vite child it started).
printf '%s %s %s\n' "$$" "$PORT" "$([ "$DEV" = 1 ] && echo dev || echo serve)" > "$PIDFILE"
exec "$SONATA" "${ARGS[@]}" ${EXTRA[@]+"${EXTRA[@]}"}
