#!/usr/bin/env bash
# Run the deliberately vulnerable sample target in a hardened, throwaway container.
#
#   ./sample-target/container.sh up       # build the image and (re)start the container
#   ./sample-target/container.sh down     # stop and remove the container
#   ./sample-target/container.sh status   # state + the URLs to use
#
# (`make sample-target` / `make sample-target-down` call this.)
#
# The app has remote code execution built in. Inside this container a shell gained through it runs as an
# unprivileged user (uid 10001) with every capability dropped, no-new-privileges, a read-only root
# filesystem (plus a small noexec /tmp), no host mounts, no Docker socket, and pid/memory limits.
#
# Ports: published on 127.0.0.1 only (for sonata's host-side agents and your browser) and, on a Linux Docker
# engine, also on the docker0 bridge gateway (default 172.17.0.1) so a pentest using the Docker sandbox
# (sandbox_network: bridge) reaches it at http://<gateway>:<port>. Neither address is reachable from your LAN.
#
# Environment overrides:
#   SAMPLE_TARGET_PORT=5000           host port
#   SAMPLE_TARGET_SANDBOX_BIND=auto   auto (the docker0 gateway when it is a local address) | none | <ip>
#   SAMPLE_TARGET_IMAGE=sonata-sample-target
#   SAMPLE_TARGET_NAME=sonata-sample-target
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IMAGE="${SAMPLE_TARGET_IMAGE:-sonata-sample-target}"
NAME="${SAMPLE_TARGET_NAME:-sonata-sample-target}"
PORT="${SAMPLE_TARGET_PORT:-5000}"
SANDBOX_BIND="${SAMPLE_TARGET_SANDBOX_BIND:-auto}"

die() { echo "sample-target: $*" >&2; exit 1; }
command -v docker >/dev/null 2>&1 || die "docker is not on PATH"

# The docker0 gateway, when this machine actually owns that address (a Linux engine). Docker Desktop's
# gateway lives inside its VM; there the sandbox reaches the loopback port through host.docker.internal.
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

status() {
    local state
    state="$(docker container inspect -f '{{.State.Status}}' "$NAME" 2>/dev/null || echo absent)"
    echo "container: $NAME ($state)"
    if [ "$state" = "running" ]; then
        docker port "$NAME" 5000/tcp 2>/dev/null | sed 's/^/  published: /'
        local gw
        gw="$(gateway_bind)"
        echo "  from your machine / host-side agents:  http://127.0.0.1:${PORT}   (scope 127.0.0.1:${PORT})"
        if [ -n "$gw" ]; then
            echo "  from sonata's Docker sandbox (bridge): http://${gw}:${PORT}   (scope ${gw}:${PORT})"
        else
            echo "  from sonata's Docker sandbox (Docker Desktop): http://host.docker.internal:${PORT}"
        fi
    fi
}

up() {
    docker build -t "$IMAGE" "$HERE"
    if docker container inspect "$NAME" >/dev/null 2>&1; then
        docker rm -f "$NAME" >/dev/null
    fi
    local ports=(-p "127.0.0.1:${PORT}:5000")
    local gw
    gw="$(gateway_bind)"
    if [ -n "$gw" ]; then
        ports+=(-p "${gw}:${PORT}:5000")
    fi
    docker run -d --name "$NAME" \
        --label org.sonata.role=sample-target \
        --user 10001:10001 \
        --cap-drop ALL \
        --security-opt no-new-privileges \
        --read-only \
        --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m \
        --pids-limit 128 \
        --memory 256m \
        --restart no \
        "${ports[@]}" \
        "$IMAGE" >/dev/null
    # wait for the app to answer (a couple of seconds at most)
    local i
    # (any HTTP answer counts: / is a 404, which still means the server is up)
    local probe='import urllib.request, urllib.error
try:
    urllib.request.urlopen("http://127.0.0.1:5000/", timeout=1)
except urllib.error.HTTPError:
    pass'
    for i in $(seq 1 30); do
        [ "$(docker container inspect -f '{{.State.Running}}' "$NAME" 2>/dev/null)" = "true" ] || break
        docker exec "$NAME" python -c "$probe" >/dev/null 2>&1 && break
        sleep 0.5
    done
    [ "$(docker container inspect -f '{{.State.Running}}' "$NAME" 2>/dev/null)" = "true" ] \
        || { docker logs "$NAME" >&2 || true; die "the container exited - see the log above"; }
    status
}

down() {
    if docker container inspect "$NAME" >/dev/null 2>&1; then
        docker rm -f "$NAME" >/dev/null
        echo "removed container $NAME"
    else
        echo "container $NAME is not present"
    fi
}

case "${1:-up}" in
    up) up ;;
    down) down ;;
    status) status ;;
    *) die "usage: $0 [up|down|status]" ;;
esac
