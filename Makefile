# sonata — developer shortcuts (Linux / macOS / Git Bash). On Windows cmd use the .bat scripts directly.
#   make help

SHELL := /usr/bin/env bash
PORT  ?= 8000
IMAGE ?= sonata:local

# The venv's bin dir differs by platform (bin/ on POSIX, Scripts/ under Git Bash on Windows).
VENV_BIN := backend/.venv/$(if $(wildcard backend/.venv/Scripts),Scripts,bin)

.DEFAULT_GOAL := help
.PHONY: help install install-prod dev start stop build test test-backend test-frontend typecheck \
        docker-build docker-up docker-down sandbox-image worker-image sample-target sample-target-down \
        sample-target-status lab-up lab-down lab-status clean

help: ## list targets
	@grep -E '^[a-zA-Z_-]+:.*## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*## "} {printf "  %-15s %s\n", $$1, $$2}'

install: ## venv + backend (editable, with test extras) + frontend deps + UI build
	bash ./install.sh

install-prod: ## same, runtime dependencies only (no dev extras)
	bash ./install.sh --prod

dev: ## backend + Vite dev server with hot reload (PORT=8000)
	bash ./start.sh --dev $(PORT)

start: ## single process: API + built UI on one port (PORT=8000)
	bash ./start.sh $(PORT)

stop: ## stop the instance started by `make start` / `make dev`
	bash ./stop.sh

build: ## build the UI into frontend/dist (served by the backend)
	cd frontend && npm run build

test: test-backend test-frontend ## backend + frontend unit tests

test-backend: ## pytest (fast, no model calls)
	cd backend && ../$(VENV_BIN)/python -m pytest

test-frontend: ## vitest
	cd frontend && npm test

typecheck: ## TypeScript typecheck
	cd frontend && npm run typecheck

docker-build: ## build the container image (IMAGE=sonata:local)
	docker build -t $(IMAGE) .

docker-up: ## build + start with docker compose  -> http://127.0.0.1:8000
	docker compose up -d --build

docker-down: ## stop the compose stack (keeps the data volume)
	docker compose down

sandbox-image: ## build the pentest sandbox image (tools only) -> sonata-sandbox
	docker build --target tools -t sonata-sandbox docker/sandbox

worker-image: ## build the sandboxed-worker image (tools + agent CLIs) -> sonata-worker
	docker build --target worker -t sonata-worker docker/sandbox

sample-target: ## build + run the vulnerable demo app CONTAINED -> http://127.0.0.1:5000 (see sample-target/README.md)
	bash ./sample-target/container.sh up

sample-target-down: ## stop and remove the sample-target container
	bash ./sample-target/container.sh down

sample-target-status: ## state of the sample-target container + the URL/scope to use
	bash ./sample-target/container.sh status

lab-up: ## build + start the ADVANCED vulnerable lab (compose project sonata-lab, ports 5101/5102) - labs/advanced
	bash ./labs/advanced/lab.sh up

lab-down: ## stop and remove the advanced lab's containers and networks
	bash ./labs/advanced/lab.sh down

lab-status: ## advanced lab state + the target URLs / scope strings for host and Docker-sandbox runs
	bash ./labs/advanced/lab.sh status

clean: ## remove build output and caches (keeps the venv, node_modules and your data)
	rm -rf frontend/dist backend/build backend/.pytest_cache
	find backend -path backend/.venv -prune -o -name __pycache__ -type d -exec rm -rf {} +
