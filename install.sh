#!/usr/bin/env bash
# sonata installer (Linux / macOS / Git Bash). Idempotent: re-run any time to update dependencies.
#
#   ./install.sh                 backend venv + editable install (with test extras) + frontend deps + UI build
#   ./install.sh --prod          runtime dependencies only (no pytest / dev extras)
#   ./install.sh --no-frontend   skip Node entirely (API only, or serve a UI built elsewhere)
#
# Exit codes: 0 ok · 1 an install step failed · 2 Python missing/too old · 3 Node missing/too old · 64 bad usage
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MIN_PY="3.11"
MIN_NODE=18
EXTRAS="[dev]"
FRONTEND=1

usage() { sed -n '2,8p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }

for arg in "$@"; do
  case "$arg" in
    --prod)        EXTRAS="" ;;
    --no-frontend) FRONTEND=0 ;;
    -h|--help)     usage; exit 0 ;;
    *)             echo "[!] unknown option: $arg" >&2; usage >&2; exit 64 ;;
  esac
done

step() { printf '\n==> %s\n' "$*"; }
fail() { echo "[!] $1" >&2; exit "${2:-1}"; }

# ---- prerequisites --------------------------------------------------------------------------------
PY=""
for cand in python3 python; do
  if command -v "$cand" >/dev/null 2>&1 &&
     "$cand" -c "import sys; sys.exit(0 if sys.version_info >= (${MIN_PY/./, }) else 1)" 2>/dev/null; then
    PY="$cand"
    break
  fi
done
[ -n "$PY" ] || fail "Python >= $MIN_PY not found on PATH (tried python3, python). Install it from https://www.python.org/downloads/ and re-run." 2
echo "Python  $("$PY" -c 'import platform; print(platform.python_version())')  ($(command -v "$PY"))"

if [ "$FRONTEND" = 1 ]; then
  command -v node >/dev/null 2>&1 || fail "Node.js >= $MIN_NODE not found on PATH. Install it from https://nodejs.org/ — or re-run with --no-frontend." 3
  command -v npm  >/dev/null 2>&1 || fail "npm not found on PATH (it ships with Node.js) — or re-run with --no-frontend." 3
  NODE_MAJOR="$(node -p 'process.versions.node.split(".")[0]')"
  [ "$NODE_MAJOR" -ge "$MIN_NODE" ] || fail "Node.js $(node -v) is too old; >= $MIN_NODE is required — or re-run with --no-frontend." 3
  echo "Node    $(node -v)  ($(command -v node))"
fi

# ---- backend --------------------------------------------------------------------------------------
step "Backend: virtualenv (backend/.venv)"
cd "$ROOT/backend"
venv_python() {  # POSIX layout first, then the Windows one (Git Bash)
  if   [ -x ".venv/bin/python" ];         then echo ".venv/bin/python"
  elif [ -x ".venv/Scripts/python.exe" ]; then echo ".venv/Scripts/python.exe"
  fi
}
VPY="$(venv_python)"
if [ -z "$VPY" ]; then
  "$PY" -m venv .venv || fail "could not create backend/.venv (on Debian/Ubuntu: apt install python3-venv)."
  VPY="$(venv_python)"
  echo "created backend/.venv"
else
  echo "reusing backend/.venv"
fi

step "Backend: pip install -e \".${EXTRAS}\"  (registers the \`sonata\` command)"
"$VPY" -m pip install --quiet --disable-pip-version-check --upgrade pip \
  || fail "could not upgrade pip inside backend/.venv."
"$VPY" -m pip install --quiet --disable-pip-version-check -e ".${EXTRAS}" \
  || fail "backend install failed (see the pip output above)."
SONATA="backend/$(dirname "$VPY")/sonata"
echo "installed: $SONATA"

# ---- frontend -------------------------------------------------------------------------------------
UI_BUILT=0
if [ "$FRONTEND" = 1 ]; then
  cd "$ROOT/frontend"
  if [ -f package-lock.json ]; then NPM_INSTALL="ci"; else NPM_INSTALL="install"; fi
  step "Frontend: npm $NPM_INSTALL"
  npm "$NPM_INSTALL" --no-audit --no-fund --loglevel=error || fail "npm $NPM_INSTALL failed."

  # Build the SPA so the backend serves the UI itself (single-process mode: one port, no Node at runtime).
  # Non-fatal: dev mode (Vite) works without a build.
  step "Frontend: npm run build  (-> frontend/dist)"
  if npm run build --silent; then
    UI_BUILT=1
  else
    echo "[!] frontend build failed — dev mode (./start.sh --dev) still works; single-process mode will not." >&2
  fi
fi

# ---- next steps -----------------------------------------------------------------------------------
cat <<EOF

Done. Next steps:
EOF
if [ "$UI_BUILT" = 1 ]; then
  echo "  ./start.sh                 run sonata (API + built UI)      -> http://127.0.0.1:8000"
fi
if [ "$FRONTEND" = 1 ]; then
  echo "  ./start.sh --dev           backend + Vite hot reload        -> http://localhost:5173"
else
  echo "  ./start.sh                 run the API only                 -> http://127.0.0.1:8000/docs"
fi
echo "  ./stop.sh                  stop it"
if [ -n "$EXTRAS" ]; then
  echo "  $SONATA test     run the backend test suite"
fi
echo "  $SONATA doctor   check runtimes, CLIs and configuration"
