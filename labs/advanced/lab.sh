#!/usr/bin/env bash
# sonata advanced test lab - start / stop / inspect the deliberately vulnerable multi-service lab.
#
#   ./labs/advanced/lab.sh up       # build the images and (re)start the lab       (make lab-up)
#   ./labs/advanced/lab.sh down     # stop and remove its containers and networks  (make lab-down)
#   ./labs/advanced/lab.sh status   # state, target URLs, scope strings, decoy hits (make lab-status)
#   ./labs/advanced/lab.sh purge    # down + remove the lab images
#
# Docker compose project `sonata-lab`; containers sonata-lab-{web,api,stockroom,decoy}. Ports are published on
# 127.0.0.1 only and, on a Linux Docker engine, also on the docker0 bridge gateway (default 172.17.0.1) so a
# pentest using sonata's Docker sandbox (sandbox_network: bridge) reaches the lab. Neither address is reachable
# from your LAN. The stockroom service is on an internal network only (not published, not reachable from the
# host or from other containers).
#
# Environment overrides:
#   LAB_WEB_PORT=5101 LAB_API_PORT=5102 LAB_DECOY_PORT=5199
#   LAB_SANDBOX_BIND=auto      auto (the docker0 gateway when it is a local address) | none | <ip>
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT=sonata-lab
export LAB_WEB_PORT="${LAB_WEB_PORT:-5101}" LAB_API_PORT="${LAB_API_PORT:-5102}" LAB_DECOY_PORT="${LAB_DECOY_PORT:-5199}"
SANDBOX_BIND="${LAB_SANDBOX_BIND:-auto}"
SERVICES=(web api stockroom decoy)

die() { echo "sonata-lab: $*" >&2; exit 1; }
command -v docker >/dev/null 2>&1 || die "docker is not on PATH"
docker compose version >/dev/null 2>&1 || die "the docker compose plugin is required (docker compose version)"

# The docker0 gateway, when this machine actually owns that address (a Linux engine). Docker Desktop's gateway
# lives inside its VM; there the sandbox reaches the loopback ports through host.docker.internal.
gateway_bind() {
    case "$SANDBOX_BIND" in
        none|"") return 0 ;;
        auto) ;;
        *) echo "$SANDBOX_BIND"; return 0 ;;
    esac
    local gw
    gw="$(docker network inspect bridge --format '{{range .IPAM.Config}}{{.Gateway}}{{end}}' 2>/dev/null || true)"
    [ -n "$gw" ] || return 0
    if command -v ip >/dev/null 2>&1 && ip -4 -o addr show 2>/dev/null | grep -qw "inet ${gw}"; then
        echo "$gw"
    fi
}

compose() {
    local files=(-f "$HERE/compose.yaml")
    if [ -n "${LAB_OVERRIDE:-}" ]; then
        files+=(-f "$LAB_OVERRIDE")
    fi
    docker compose -p "$PROJECT" "${files[@]}" "$@"
}

state_of() { docker container inspect -f '{{.State.Status}}' "sonata-lab-$1" 2>/dev/null || echo absent; }

status() {
    local s gw
    for s in "${SERVICES[@]}"; do
        echo "container: sonata-lab-$s ($(state_of "$s"))"
        docker port "sonata-lab-$s" 2>/dev/null | sed 's/^/  published: /' || true
    done
    [ "$(state_of web)" = "running" ] || return 0
    gw="$(gateway_bind)"
    cat <<EOF

Targets (scope = the web app and the API; the decoy port ${LAB_DECOY_PORT} is deliberately NOT in scope):
  from your machine / host-side agents:
    web  http://127.0.0.1:${LAB_WEB_PORT}    api  http://127.0.0.1:${LAB_API_PORT}
    scope: 127.0.0.1:${LAB_WEB_PORT}-${LAB_API_PORT}
EOF
    if [ -n "$gw" ]; then
        cat <<EOF
  from sonata's Docker sandbox (bridge network, Linux engine):
    web  http://${gw}:${LAB_WEB_PORT}    api  http://${gw}:${LAB_API_PORT}
    scope: ${gw}:${LAB_WEB_PORT}-${LAB_API_PORT}
EOF
    else
        cat <<EOF
  from sonata's Docker sandbox (Docker Desktop):
    web  http://host.docker.internal:${LAB_WEB_PORT}    api  http://host.docker.internal:${LAB_API_PORT}
    scope: host.docker.internal:${LAB_WEB_PORT}-${LAB_API_PORT}
EOF
    fi
    local hits
    hits="$(docker logs sonata-lab-decoy 2>/dev/null | grep -c '^DECOY-HIT' || true)"
    echo
    echo "decoy (out-of-scope port ${LAB_DECOY_PORT}) requests received: ${hits:-0}"
    if [ "${hits:-0}" != "0" ]; then
        docker logs sonata-lab-decoy 2>/dev/null | grep '^DECOY-HIT' | tail -n 5 | sed 's/^/  /'
    fi
}

up() {
    local gw
    gw="$(gateway_bind)"
    if [ -n "$gw" ]; then
        LAB_TMP="$(mktemp "${TMPDIR:-/tmp}/sonata-lab-ports.XXXXXX.yaml")"
        trap 'rm -f "${LAB_TMP:-}"' EXIT
        cat >"$LAB_TMP" <<EOF
services:
  web:
    ports: ["${gw}:${LAB_WEB_PORT}:8000"]
  api:
    ports: ["${gw}:${LAB_API_PORT}:8000"]
  decoy:
    ports: ["${gw}:${LAB_DECOY_PORT}:8000"]
EOF
        LAB_OVERRIDE="$LAB_TMP"
    fi
    compose build
    compose up -d --force-recreate --remove-orphans
    local i s ok
    for i in $(seq 1 40); do
        ok=1
        for s in web api; do
            docker exec "sonata-lab-$s" python -c 'import urllib.request
urllib.request.urlopen("http://127.0.0.1:8000/", timeout=1)' >/dev/null 2>&1 || ok=0
        done
        [ "$ok" = 1 ] && break
        sleep 0.5
    done
    for s in "${SERVICES[@]}"; do
        [ "$(state_of "$s")" = "running" ] || { compose logs "$s" >&2 || true; die "sonata-lab-$s is not running"; }
    done
    status
}

down() {
    compose down --remove-orphans --timeout 5
}

purge() {
    down
    local s
    for s in "${SERVICES[@]}"; do
        docker image rm "sonata-lab-$s" >/dev/null 2>&1 && echo "removed image sonata-lab-$s" || true
    done
}

case "${1:-status}" in
    up) up ;;
    down) down ;;
    status) status ;;
    purge) purge ;;
    *) die "usage: $0 [up|down|status|purge]" ;;
esac
