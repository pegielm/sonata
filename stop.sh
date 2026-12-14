#!/usr/bin/env bash
# Stop sonata: the instance recorded in data/sonata.pid by start.sh, then — as a fallback for instances
# started another way (`sonata`, an IDE, …) — whatever still listens on the backend port / Vite's :5173.
#
#   ./stop.sh [PORT]     PORT defaults to the one recorded in the pid file, else 8000
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PIDFILE="$ROOT/data/sonata.pid"
PORT="${1:-}"
MODE=""
STOPPED=0

case "$PORT" in *[!0-9]*) echo "[!] invalid port: $PORT" >&2; exit 64 ;; esac

alive() { kill -0 "$1" 2>/dev/null; }

wait_gone() {  # pid, seconds
  local i=0
  while alive "$1" && [ "$i" -lt $(( $2 * 10 )) ]; do sleep 0.1; i=$((i + 1)); done
  ! alive "$1"
}

if [ -f "$PIDFILE" ]; then
  PID="" FILE_PORT=""
  read -r PID FILE_PORT MODE _ < "$PIDFILE" || true   # one line: "PID PORT MODE"
  [ -n "$PORT" ] || PORT="$FILE_PORT"
  case "$PID" in ""|*[!0-9]*) PID="" ;; esac
  if [ -n "$PID" ] && alive "$PID"; then
    echo "Stopping sonata (pid $PID) …"
    # SIGINT first: it is the Ctrl-C path, so sonata drains transcripts and stops its Vite child.
    kill -INT "$PID" 2>/dev/null || true
    if ! wait_gone "$PID" 8; then
      kill -TERM "$PID" 2>/dev/null || true
      if ! wait_gone "$PID" 4; then
        echo "  still alive — killing."
        kill -KILL "$PID" 2>/dev/null || true
      fi
    fi
    STOPPED=1
  fi
  rm -f "$PIDFILE"
fi
case "$PORT" in ""|*[!0-9]*) PORT=8000 ;; esac

port_pids() {
  if command -v lsof >/dev/null 2>&1; then
    lsof -ti "tcp:$1" -sTCP:LISTEN 2>/dev/null || true
  elif command -v fuser >/dev/null 2>&1; then
    fuser "$1/tcp" 2>/dev/null || true
  fi
}

kill_port() {  # port, label
  local pids
  pids="$(port_pids "$1" | tr '\n' ' ')"
  if [ -n "${pids// /}" ]; then
    echo "Stopping $2 on :$1 (pids: $pids) …"
    # shellcheck disable=SC2086 — word-splitting the pid list is the point
    kill $pids 2>/dev/null || true
    STOPPED=1
  fi
}

kill_port "$PORT" backend
# Vite: only ours to stop if we started it (dev mode) or nothing told us otherwise (no pid file).
if [ "$MODE" != "serve" ]; then kill_port 5173 "frontend (Vite)"; fi

if [ "$STOPPED" = 1 ]; then echo "Stopped."; else echo "sonata is not running."; fi
