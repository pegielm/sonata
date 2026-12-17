<p align="center">
  <img src="docs/logo.svg" alt="sonata logo: a conductor's hand holding a baton" width="120">
</p>

# sonata

sonata is a locally run orchestrator for teams of AI penetration-testing agents. You describe an
engagement: a target, its source code if you have it, and the scope you are authorized to test. A
pipeline of role-specialized agents then works through it. They map the target, plan the tests, research
vulnerabilities, validate them with real proof-of-concept runs and write the report. Every agent
conversation streams into a web UI, and risky or out-of-scope actions pause for your approval. Everything
the agents produce is stored as plain Markdown files that you can read and edit.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/screenshots/hero-agent-map-dark.png">
  <img src="assets/screenshots/hero-agent-map-light.png" alt="Agent map: a running engagement with dozens of agents and who spawned whom">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/screenshots/hero-data-graph-dark.png">
  <img src="assets/screenshots/hero-data-graph-light.png" alt="Pentest data graph: endpoints, surfaces, components, evidence and findings the agents recorded, linked together">
</picture>

> **Authorized use only.** sonata runs AI agents that execute shell commands, send network traffic and
> attempt to exploit vulnerabilities against the targets you give it. Use it only on systems you own or
> for which you have explicit, written permission to test. Unauthorized testing is illegal in most
> jurisdictions. AI agents make mistakes: they can misread scope, run unexpected commands or report false
> findings. You are responsible for supervising them, for the configuration you choose (autonomy level,
> approval toggles, scope) and for every action taken on your behalf. The software is provided "as is",
> without warranty of any kind; see [LICENSE](LICENSE).

---

## Contents

- [Features](#features)
- [Requirements](#requirements)
- [Installation](#installation)
- [Quick start](#quick-start)
- [Configuration](#configuration)
- [Core concepts](#core-concepts)
- [Security model](#security-model)
- [CLI reference](#cli-reference)
- [Architecture](#architecture)
- [Development](#development)
- [Project layout](#project-layout)
- [Contributing](#contributing)
- [License](#license)

---

## Features

- **Role-based agent pipeline.** Analysis, planning, research, validation and reporting are separate
  roles. A role decides which tools an agent gets, so the separation is enforced by the platform rather
  than only by the prompt. For example, a vulnerability researcher in a white-box engagement has no
  shell and cannot mark its own findings as validated.
- **Three engagement modes.** `pentest` is white-box, with source code. `bugbounty` is black-box, with a
  live target only. `ctf` runs a swarm of solvers that share a blackboard.
- **Five agent runtimes behind one interface:** Claude (Claude Agent SDK), GitHub Copilot, OpenAI Codex,
  Cursor, and a built-in agent loop for any OpenAI-compatible API (OpenAI, DeepSeek, OpenRouter, Groq,
  Ollama, Gemini, ...). You choose a runtime and model for each agent and can mix them within one
  engagement.
- **Human in the loop.** Risky commands, state-changing HTTP requests and out-of-scope traffic are
  escalated for approval. Three autonomy levels plus independent approval toggles control how much is
  decided automatically.
- **Scope enforcement.** sonata checks every shell command, HTTP request and browser navigation against
  the engagement scope: hosts, ports, wildcards and CIDR ranges.
- **Evidence-backed findings.** A finding counts as validated only when it links captured target output,
  such as an `http_request` evidence record or recorded command output. CTF flags are accepted only when
  they appear verbatim in real execution output.
- **Optional orchestrator mode.** A coordinating agent reviews every spawn, finish and urgent record
  through a persistent queue.
- **Helper subagents.** Any acting agent can hand off a short, bounded task to a helper. Helpers cannot
  spawn further agents.
- **Plain-file knowledge store.** Findings, plans, evidence and the report are Markdown files with YAML
  frontmatter under the engagement's `outputs/` directory.
- **Reports and export:** SARIF 2.1.0, JSON, CSV, Markdown and a self-contained HTML report, plus a
  run timeline.
- **Headless and CI use.** `sonata engage` runs an engagement without the UI. `sonata bench` scores runs
  against a benchmark suite.
- **Guided setup and preflight.** A setup agent can configure an engagement with you. A deterministic
  preflight check reports configuration problems before launch.
- **Budgets and limits:** token, time, agent-count and concurrency limits per engagement.
- **Target noise profile.** An optional per-engagement pacing profile rate-limits sonata's own HTTP tools
  per target host, backs off when the target answers 429 or 503, and gives shell-capable agents matching
  rate flags for their scanners.
- **Traffic view and replay.** Every recorded HTTP exchange can be inspected byte for byte, linked to the
  findings that cite it, and replayed by the operator inside the engagement scope.
- **Notifications.** An optional webhook (generic JSON, Slack-compatible or Discord) tells you about
  serious findings and about approvals or questions left waiting during an unattended run.
- **Internet research.** Agents can look up CVEs (NVD, CISA Known Exploited Vulnerabilities, OSV.dev),
  search the web and read public pages. These tools never contact a target, refuse private and internal
  addresses, and can be switched off per engagement.
- **Optional extras:** a Docker execution sandbox, a Playwright browser tool, OpenTelemetry tracing,
  and OS keyring storage for API keys.

---

## Requirements

| Component | Version | Needed for |
|---|---|---|
| Python | 3.11 or newer | the backend (always) |
| Node.js + npm | 18 or newer | building or developing the web UI |
| Docker | any recent | optional: the container image and the execution sandbox |

At least one agent runtime must be usable:

| Runtime | What it needs |
|---|---|
| `claude` | The `claude` CLI on `PATH` and logged in, or a Claude connection in Settings with an API key |
| `copilot` | The GitHub `copilot` CLI installed and logged in (a Copilot subscription) |
| `codex` | A Codex login (`codex login`); the Python SDK is installed with the backend |
| `cursor` | The `cursor-agent` CLI installed and logged in (or an API key on a Cursor connection) |
| `openai` | An API key for any OpenAI-compatible endpoint, or a local Ollama |

The backend installs the Python packages for all five runtimes. The vendor CLIs and logins are the only
external pieces. Run `sonata doctor` to see which runtime CLIs it can find on your machine.

sonata runs on Linux, macOS and Windows. On Windows, agents can run commands through Git Bash, a native
`bash`, WSL, `cmd` or PowerShell (see [Agent shells](#agent-shells)).

---

## Installation

You can install sonata in one of three ways. Each of them ends with sonata serving the API and the UI on
**http://127.0.0.1:8000**.

### 1. Install scripts (recommended)

Use this if you want agents to run natively with your own tools and logged-in CLIs.

```bash
git clone https://github.com/pegielm/sonata.git
cd sonata
./install.sh     # Windows: install.bat
./start.sh       # Windows: start.bat     -> http://127.0.0.1:8000
./stop.sh        # Windows: stop.bat
```

- **install** checks Python and Node, creates `backend/.venv` and installs the backend in editable mode,
  which provides the `sonata` command. It then runs `npm ci` and builds the UI into `frontend/dist`. You
  can safely run it again. Options: `--prod` (no test dependencies), `--no-frontend` (skip Node; API
  only).
- **start [PORT]** runs one process that serves the API and the built UI. `start --dev [PORT]` runs the
  backend plus the Vite dev server with hot reload on http://localhost:5173. `--host` and `--open` are
  passed through. `start.sh` stays in the foreground, so Ctrl-C stops it. `start.bat` opens its own
  console window.
- **stop [PORT]** stops the instance recorded in `data/sonata.pid`. It then stops anything still
  listening on the backend port, and on `:5173` in dev mode.

If the scripts are not executable after cloning, run them with `bash ./install.sh`. If you have `make`,
the same steps are `make install`, `make start`, `make dev`, `make stop` and `make test`. `make help`
lists all targets.

### 2. Docker

Use this for an isolated, disposable instance.

```bash
docker compose up -d --build      # build the image and start it
docker compose logs sonata        # shows the one-time login URL
docker compose down               # stop; the data volume is kept (add -v to delete it)
```

- The image builds the UI, installs the backend as a package and runs as a non-root user (uid 10001).
  It keeps state in the `sonata-data` volume, mounted at `/data`.
- Token authentication is always on in the container, because the container binds `0.0.0.0`
  internally. Set `SONATA_TOKEN` in your shell or in a `.env` file to choose the token. Otherwise a random
  token is generated at each start and the login URL is printed in the log.
- The published port is bound to `127.0.0.1`. Set `SONATA_PORT` to change the host port. Read the
  comment in `docker-compose.yml` before you bind it to other interfaces.
- **Only the `openai` (OpenAI-compatible) runtime works out of the box.** The Claude, Copilot, Codex and
  Cursor CLIs are not in the image; the header of the [Dockerfile](Dockerfile) shows how to extend it.
  The image also has only a minimal toolset (`curl` and `git`). Add the pentest tools you need in a
  derived image.
- To test local source code, uncomment the bind mount in `docker-compose.yml` and use
  `/workspace/target` as the engagement's working directory.

### 3. Manual

```bash
cd backend
python -m venv .venv && . .venv/bin/activate    # Windows: .venv\Scripts\activate
pip install -e ".[dev]"                         # provides `sonata`; plain `-e .` skips test dependencies
cd ../frontend && npm ci && npm run build       # optional: build the UI into frontend/dist
sonata --open                                   # serves http://127.0.0.1:8000 and opens a sign-in link
```

- [uv](https://docs.astral.sh/uv/) works with the same `pyproject.toml`:
  `uv venv && uv pip install -e ".[dev]"`, then `uv run sonata`.
- Optional extras: `".[browser]"` adds the Playwright browser tool (then run
  `python -m playwright install chromium`). `".[otel]"` adds OpenTelemetry tracing. `".[keyring]"`
  stores API keys in the OS credential vault.
- A regular (non-editable) install works from any directory, but it has no checkout to write into. Set
  `SONATA_DATA_DIR`, and set `SONATA_UI_DIR` to serve a built UI. `sonata test` and `sonata --frontend`
  need a source checkout and tell you so. sonata is not published on PyPI.
- Do not run uvicorn with `--reload`, because the long-lived agent and WebSocket tasks block its reload.

---

## Quick start

1. **Install and start** sonata (see above) and sign in. Every run generates a new API token and prints a
   sign-in URL (`http://127.0.0.1:8000/?token=...`) in the sonata console. Open that URL, or start with
   `sonata --open` (or `start.bat --open` / `./start.sh --open`), which opens a one-time sign-in link for
   you. See [API authentication](#api-authentication).
2. **Add a connection.** Open **Settings → AI connections** and add a connection for the runtime you want
   to use, for example an OpenAI-compatible endpoint with its base URL and API key. Press **Test** to
   check it. CLI-based runtimes (Claude, Copilot, Codex, Cursor) use your existing CLI login.
3. **Start the demo target in a container.** The bundled vulnerable app has remote code execution built
   in, so run it contained rather than on your machine:

   ```bash
   make sample-target          # or: bash sample-target/container.sh up
   ```

   This builds `sample-target/Dockerfile` and runs the container `sonata-sample-target`: an unprivileged
   user, every capability dropped, `no-new-privileges`, a read-only root filesystem, no host mounts, and
   the port published only on `127.0.0.1:5000` (and, on a Linux Docker engine, on the `docker0` gateway so
   the Docker sandbox can reach it). `make sample-target-status` prints the URLs; `make sample-target-down`
   removes it. Without `make` (Docker Desktop on Windows), see
   [sample-target/README.md](sample-target/README.md).
4. **Create an engagement.** Create a new pentest, then either fill in the form or let the setup agent
   guide you. For a first run:
   - mode: `pentest`
   - working directory: the absolute path of `sample-target/` in your checkout
   - target and scope, by where the agents run:

     | Agents run | Target | Scope |
     |---|---|---|
     | on the host (sandbox off) | `http://127.0.0.1:5000` | `127.0.0.1:5000` |
     | in the Docker sandbox, Linux engine | `http://172.17.0.1:5000` (the `docker0` gateway) | `172.17.0.1:5000` |
     | in the Docker sandbox, Docker Desktop | `http://host.docker.internal:5000` | `host.docker.internal:5000` |

5. **Configure the roster.** In **Overview**, choose a runtime and model for each stage, then use the
   test-configuration button to check every seat.
6. **Launch** the first stage (`code-analysis`). With the default `supervised` autonomy, each agent asks
   before it hands off to the next stage and before risky actions. Answer in the agent's window.
7. **Review the results** under **Vulnerabilities** and **Report**, or read the Markdown files in
   `sample-target/outputs/`. Export from the Overview page.

> The sample target is deliberately insecure. You can also run it directly with
> `pip install -r sample-target/requirements.txt && python -m flask --app app run --host 127.0.0.1 --port 5000`
> (from `sample-target/`), but **avoid it**: the app then runs as you, on your machine, and its command
> injection gives every agent a shell with your user's rights (your files, your credentials, and, if you
> are in the `docker` or `sudo` group, effectively root). `python app.py` is worse: it also binds `0.0.0.0`
> with the Werkzeug debugger enabled. Stop the target when you are done.

For a harder end-to-end test there is a multi-service lab in [labs/advanced/](labs/advanced/README.md): a
storefront and a billing API with an internal service behind them, plus content that tests sonata's own gates
(scope, untrusted content, throttling, output caps, the host boundary). `make lab-up` starts it contained on
`127.0.0.1:5101-5102`; `make lab-status` prints the targets and scope strings; `make lab-down` removes it.

---

## Configuration

### Connections, models and MCP servers

You configure these in the UI under **Settings**. They are stored in the local SQLite database, not in
environment variables.

- **AI connections:** one entry per provider (kind, base URL, API key, default model). **Test** verifies
  the key and fetches the live model list where the provider supports it. API keys are encrypted at rest
  (see [Secrets at rest](#secrets-at-rest)). A key field can also hold `env:NAME`. sonata then reads the
  key from the environment variable `NAME` when it is used.
- **MCP servers:** external Model Context Protocol servers (stdio, SSE or HTTP) that you attach to
  individual agents. The `claude`, `copilot` and `codex` runtimes support them. The `cursor` and `openai`
  runtimes do not support MCP yet, and sonata shows a note if you attach a server to one of them.
- **Agent configuration and presets:** reusable agent blueprints and saved pipeline rosters. A roster
  sets the runtime, model, role, prompt, reasoning effort and MCP servers for each stage.
- **Per-seat reasoning effort** (`low`, `medium`, `high`) applies on runtimes and models that support it.

### Environment variables

Every variable is optional, and the defaults suit a local checkout. The bind address and port are
command-line flags (`sonata --host H --port N`), not environment variables.

**Core**

| Variable | Default | Purpose |
|---|---|---|
| `SONATA_DATA_DIR` | unset | One writable root for state: `app.db`, `secret.key` and `pentests/` (app-owned workspaces) are created inside it. When unset, a checkout uses `<repo>/data/app.db`, and app-owned workspaces go to `~/.sonata/pentests/` (outside the source tree). Workspaces that already exist under the old `<repo>/.pentests/` keep being used. |
| `PENTEST_DB` | `<repo>/data/app.db` | Exact path of the SQLite database. Takes precedence over `SONATA_DATA_DIR` for the database file. |
| `SONATA_UI_DIR` | `<repo>/frontend/dist` | Directory of a built UI to serve (must contain `index.html`). |
| `SONATA_TOKEN` | unset | Fixed API token. When unset, a random token is generated at every start. A token is always required, on loopback too. sonata removes the variable from its environment once read, so no child process inherits it. See [API authentication](#api-authentication). |
| `SONATA_HOST` | `127.0.0.1` | Bind host that the auth layer assumes when the app is started without the `sonata` command (for example `uvicorn app.main:app`). |
| `SONATA_ALLOWED_HOSTS` | unset | Comma-separated extra `Host` header names accepted when bound to loopback. |
| `SONATA_DEV_ORIGINS` | `http://localhost:5173,http://127.0.0.1:5173` | Origins, besides the UI's own, from which a browser session may change state (the Vite dev server). |
| `SONATA_API_DOCS` | off | `1` enables the interactive API docs at `/docs` and `/redoc`. They load Swagger UI / ReDoc from a public CDN, so they are off by default. `/openapi.json` is always served (behind auth). |
| `SONATA_SECRET_BACKEND` | auto | Forces the secrets-at-rest backend: `keyring`, `dpapi`, `keyfile` or `none`. |
| `SONATA_SHELL` | auto | Explicit path to the shell executable agents use by default. Overrides the **Agent shells** setting. |
| `SONATA_LESSONS_ENABLED` | on | Set to `0`, `false`, `no` or `off` to disable cross-engagement lessons regardless of the UI setting. |
| `SONATA_LESSONS_DIR` | `~/.sonata/lessons` | Where cross-engagement lessons are stored. |
| `SONATA_LAZY_MODELS` | `1` | Set to `0` to stop sonata from fetching model metadata (context window, effort levels) from an OpenAI-compatible provider in the background. |
| `SONATA_BACKEND_PORT` | `8000` | Read only by the Vite dev server: where it proxies `/api`, `/auth` and `/ws`. `sonata --frontend --port N` sets it for you. |
| `PENTEST_BRIDGE_PORT` | the `--port` value | Port the Codex/Cursor tool bridge calls back on. `sonata` sets it automatically. You only need it if you start uvicorn yourself on a non-default port. |
| `CURSOR_AGENT_BIN` | auto | Path to the `cursor-agent` executable, if it is not on `PATH`. |

**Docker sandbox** (see [Sandbox](#sandbox))

| Variable | Default | Purpose |
|---|---|---|
| `SONATA_SANDBOX_IMAGE` | `kalilinux/kali-rolling` | Default sandbox image for engagements that do not set one. |
| `SONATA_SANDBOX_MEMORY` | `4g` | Container memory limit. |
| `SONATA_SANDBOX_PIDS` | `1024` | Container process limit. |
| `SONATA_SANDBOX_READONLY_ROOT` | off | `1` makes the container root filesystem read-only by default (with writable tmpfs mounts). |
| `SONATA_SANDBOX_HOME` | `/home/sonata` | Home directory of agent CLIs inside the container. |
| `SONATA_SANDBOX_CREDS` | unset | `none` disables every CLI credential-file mount into the container. |
| `SONATA_SANDBOX_CREDS_<RUNTIME>` | per runtime | Comma-separated credential files (relative to your home directory) to mount for one runtime, or `none`. For Claude nothing is mounted by default; `mount` restores the read-only login mount (risky, see [Docker sandbox authentication](#docker-sandbox-authentication)). |
| `CLAUDE_CODE_OAUTH_TOKEN` | unset | Long-lived Claude token (`claude setup-token`) for Claude workers in the Docker sandbox. |
| `SONATA_CLAUDE_TOKEN_FILE` | unset | Path of a file holding that token, read each time a worker starts. Keep it `chmod 600`. |
| `SONATA_SANDBOX_NATIVE`, `SONATA_SANDBOX_NATIVE_<RUNTIME>` | on | `0` stops all CLI-based runtimes, or one of them, from running inside the container. |
| `SONATA_CONTAINER_CLI` | `docker` | Container CLI to drive, for example `podman`. |
| `SONATA_SANDBOX_RUNTIME` | automatic | OCI runtime for sandbox containers (`--runtime`), for example `runsc`. Unset: full-control containers use `runsc` (gVisor) when the engine has it, other containers the engine default. Set it to `runc` to opt out of gVisor. |
| `SONATA_SANDBOX_DISK` | unset | Writable-layer quota for full-control containers (`--storage-opt size=…`, for example `20G`). Only some storage drivers support it; without support the container starts without a quota. |

**Tracing** (requires the `otel` extra)

| Variable | Default | Purpose |
|---|---|---|
| `OTEL_EXPORTER_OTLP_ENDPOINT` | unset | Enables OpenTelemetry export of spans and metrics to this OTLP endpoint. |
| `OTEL_EXPORTER_OTLP_PROTOCOL` | HTTP | `grpc` selects the gRPC exporter. |
| `OTEL_SERVICE_NAME` | `sonata` | Service name reported to the collector. |
| `SONATA_TRACING` | off | `1` enables tracing to the console when no OTLP endpoint is set (for local debugging). |
| `SONATA_TRACE_CONTENT` | off | `1` adds truncated tool-call arguments to spans. These can contain commands, hosts or credentials. |

Prompts, model output and tool output are never recorded in traces.

**Other components**

| Variable | Used by | Purpose |
|---|---|---|
| `SONATA_PORT` | `docker-compose.yml` | Host port published by Docker Compose (default `8000`). |
| `SONATA_BENCH_PYTHON` | `sonata bench` | Python interpreter substituted for `{python}` in benchmark target commands (default `python`). |

Agent runtimes also read their vendors' own variables, such as `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`,
`CURSOR_API_KEY` and `GH_TOKEN`. At startup sonata moves every credential-like variable (`*_KEY`,
`*_TOKEN`, `*_SECRET`, `*PASSWORD*`, provider prefixes and `SONATA_TOKEN`) out of its own environment,
and passes each runtime only its own credential (see [Secrets in agent environments](#secrets-in-agent-environments)).
`env:NAME` references in connection settings still resolve.

### Global settings

**Settings** in the UI also controls the following:

- model tiers, display options and the "open in terminal" command
- automatic context compaction for the built-in loop
- the conclude fallback: after an abnormal turn end with nothing recorded, the agent is asked once to
  record what it confirmed
- cross-engagement lessons
- per-model prices for the cost estimate
- automatic resume of autonomous engagements after a restart
- agent shells
- notifications (see below)
- research: the web search provider, API keys and the CVE cache (see [Research tools](#research-tools))

**Notifications** post a short message to one webhook when an unattended run needs you. Choose any of: a
new finding at or above a minimum severity, a finding that was validated, an approval request or an agent
question that is still waiting after a delay (default 30 s; requests the autonomy policy decides on its
own never notify). Formats are generic JSON, Slack-compatible (`{"text": ...}`, also accepted by
Mattermost and Rocket.Chat) and Discord (`{"content": ...}`). Only the engagement name, a finding's title,
severity and id, or the agent name, tool and approval reason are sent; commands, request bodies,
question text and loot stay local. Deliveries are rate-limited and each event is sent once. The webhook
URL is encrypted at rest like an API key and is never returned by the API; **Send test** checks it. The
same settings are available as `notify` in `PUT /api/settings`.

---

## Core concepts

### Engagements and modes

An engagement (called a "pentest" in the UI and API) holds the target, scope, roster, autonomy settings,
budgets and all results. Each engagement has a mode:

| Mode | Input | Pipeline |
|---|---|---|
| `pentest` | Source code (working directory), optionally a live target | analysis → plan → research → validation → report |
| `bugbounty` | A live target, no source | recon → plan → active hunting → validation → report |
| `ctf` | A challenge (files and/or a live service) and a flag format | analysis → coordinator → N solvers → flag |

An engagement can list several targets, and each one is treated as its own application. A **managed
target** has a start command, an optional stop command, and a health URL or TCP check. With one
configured, sonata starts, stops and health-checks the target so that validators always have a live
endpoint.

### Role pipeline

Each stage spawns the next one itself. The roles, and what the platform allows each one to do:

| Role | Purpose | Notable restrictions |
|---|---|---|
| `code-analysis` | Maps the source: components, endpoints, attack surfaces, a ranked index of security-relevant files | Records data only; cannot report findings |
| `device-overview` | Maps a device or system (firmware, services) | Records data only |
| `recon-explorer` | Black-box recon of a live target, including web research | Maps, does not exploit |
| `attack-surface-planner` | Writes a test plan for each attack surface | Can spawn only researchers |
| `vulnerability-researcher` | Finds vulnerabilities and reports them as `open` findings | In `pentest` mode: no shell or file writes (static analysis). In `bugbounty` mode: becomes an active black-box hunter with a shell |
| `skeptic` (optional) | Tries to refute a batch of findings from the source before validation | Source only: no shell, writes or network |
| `validator` | Reproduces one finding with a real proof of concept and marks it `validated`, `refuted` or `needs-info` | Validation requires linked evidence of captured output |
| `reporter` | Writes the final report and critiques the findings | No shell; writes only through `record_data` |
| `retester` | Re-runs a validated finding's recorded reproduction against the current target and reports `fixed`, `still-vulnerable` or `inconclusive` | Cannot change the finding's status |
| `ctf-coordinator` | Plans the CTF swarm and launches the configured number of solvers | No exploit tools |
| `solver` | Solves the CTF challenge and records the flag | Flags must pass the provenance gate |
| `setup` | Guided configuration of a draft engagement | Configuration tools only; cannot act on the target |
| `helper` | A short, bounded task for another agent (see below) | Cannot spawn agents |

Each runtime enforces these restrictions with the strongest mechanism it offers: disallowed tools,
permission handlers or read-only sandboxes. The `cursor` runtime has no verified read-only mode, so sonata
refuses to run a shell-restricted role on it rather than run it unconfined.

```mermaid
flowchart LR
    CA["code-analysis<br/><sub>maps the source</sub>"] --> PL["attack-surface-planner<br/><sub>test plan per surface</sub>"]
    PL --> R1["researcher<br/><sub>surface A</sub>"]
    PL --> R2["researcher<br/><sub>surface B</sub>"]
    PL --> R3["researcher<br/><sub>surface …</sub>"]
    R1 --> V1["validator<br/><sub>findings of surface A</sub>"]
    R2 --> V2["validator<br/><sub>findings of surface B</sub>"]
    R3 --> V3["validator<br/><sub>…</sub>"]
    V1 --> RP["reporter"]
    V2 --> RP
    V3 --> RP
    R1 -. "spawn_subagent" .-> H["helper<br/><sub>short task</sub>"]
    subgraph shared ["Shared by every agent"]
        direction TB
        KS[("knowledge store<br/>findings · data · evidence")]
        LT[("loot<br/>credentials · secrets")]
        BB[("blackboard<br/>per surface")]
    end
```

The diagram shows `pentest` mode. In `bugbounty` mode `recon-explorer` replaces `code-analysis` and the
researchers become active hunters. An optional `skeptic` stage can try to refute findings before
validation; by default each validator does that refutation itself first. Validators work in batches:
one validator takes all findings of a surface instead of one agent per finding.

When the pipeline advances on its own (auto-proceed, an assisted or autonomous engagement, orchestrator
mode, and every `sonata engage` run), sonata also makes sure that **every reported finding reaches a
validator**. When an agent goes idle, any finding that is still `open`, has had no validation attempt and is
not covered by a running validator is handed to a validator, batched per surface. The same limits apply
as to an agent's own spawn (budgets, `max_agents`, `max_validators_per_parent`,
`max_validations_per_finding`); in orchestrator mode the batch becomes a spawn proposal. The first
reporter waits until validation has settled (at most `reporter_defer_max_s`, default 900 s), so the report
covers every finding rather than the first one validated.

Agents cooperate through a **blackboard** of short insights: facts, dead ends, primitives, intents and
"stuck" notes. In `ctf` mode the whole swarm shares one board. In `pentest` and `bugbounty` modes each
attack surface has its own board. **Loot** (credentials, secrets, flags and internal-host facts) is shared
across the whole engagement, so a credential found on one surface is offered wherever a login exists.

### Autonomy and approvals

Each engagement has an autonomy level:

| Level | Phase hand-offs | Escalated actions | Agent questions (`ask_user`) |
|---|---|---|---|
| `supervised` (default) | Ask, unless **auto-proceed** is on | Always wait for you | Wait for you |
| `assisted` | Advance automatically | Approved automatically only when the policy rates them safe; otherwise wait for you | Wait for you |
| `autonomous` | Advance automatically | Same as `assisted` | Answered automatically by the overseer or from your standing instructions. Questions that need a human (missing credentials, destructive actions, doubts about scope or legality) stay pending for you |

Independent toggles override the level for their own category, at every level including `supervised`:

- **Auto-approve risky actions** (`auto_approve_risky`) covers destructive, privileged, persistence or
  unparseable commands, and every state-changing HTTP request (POST, PUT, PATCH, DELETE, ...).
  It is off by default. Turn it on only if you understand the consequences.
- **Auto-approve out-of-scope traffic** (`auto_approve_out_of_scope`) covers requests to destinations
  outside the scope. A risky command to an out-of-scope host needs both toggles. While it is off, a shell
  HTTP client that follows redirects (`curl -L`, `wget`, python `requests`, `fetch`) is refused without
  asking you, because a redirect can lead out of scope. The agent is told to use the `http_request` tool,
  which checks every redirect hop, or to turn redirects off.
- **Auto-answer questions** (`auto_answer_questions`) is on by default only at the `autonomous` level.
- **HTTP write policy** (`http_write_policy`: `in-scope`, `ask` or `always-ask`) decides how POST, PUT and
  PATCH are treated while the risky toggle is off.
- **Allow-listed rules** (`allowed_rule_ids`): a request that was escalated only by rules you approved in
  advance is approved automatically.

Some requests are never approved automatically, whatever the level, toggles, allow-list, a session's
auto-approve or headless `--approve all`. A human approves each one, and a headless run refuses it:

- reading your credential stores (the Claude token file, `~/.claude`, `~/.ssh`, cloud, registry and `gh`
  logins, browser profiles);
- controlling a container engine or its socket on your machine;
- post-exploitation of the **target's** host sent through a request payload (`target-post-exploit`): an
  RCE, SSTI or command-injection payload that runs `sudo`, probes a `*.sock`, reads `/etc/shadow` or SSH
  keys, edits cron or opens a reverse shell. The payload is URL- and HTML-decoded and de-obfuscated
  (quote-splitting, globs, `${IFS}`, string concatenation) before it is checked.

```mermaid
flowchart TD
    A["Agent wants to run a command<br/>or send an HTTP request"] --> B["Command policy + scope check"]
    B -->|"nothing escalated"| RUN["Runs"]
    B -->|"escalated"| C{"Every escalated dimension covered<br/>by an enabled toggle?"}
    C -->|"yes"| AUTO["Approved automatically<br/>and logged"]
    C -->|"no"| D{"Escalated only by<br/>allow-listed rules?"}
    D -->|"yes"| AUTO
    D -->|"no"| E{"Autonomy level"}
    E -->|"supervised"| ASK["Waits for you"]
    E -->|"assisted / autonomous"| F{"Policy rates it safe?"}
    F -->|"yes"| AUTO
    F -->|"no"| ASK
    AUTO --> RUN
    ASK -->|"approve"| RUN
    ASK -->|"deny"| NO["Denied; the agent is told why"]
```

The two dimensions are independent: **auto-approve risky actions** covers what the action does,
**auto-approve out-of-scope** covers where it goes.

Shell commands are classified by a policy engine that tokenizes POSIX shell, PowerShell and `cmd` syntax,
not by a single regular expression. Anything it cannot parse is escalated. Every automatic decision is
published in the session and appended to `outputs/work/autonomy-log.jsonl`. At the `assisted` and
`autonomous` levels a watchdog nudges stalled agents. At the `autonomous` level it also fills gaps in the
pipeline.

### Overseer and orchestrator mode

The **overseer** is an optional assistant session for an engagement. It can launch agents, pause
spawning, toggle the phase gate and answer agents' questions from your standing instructions.

**Orchestrator mode** (`orchestrator_mode`, off by default) puts the overseer in charge of the pipeline:

- Every pipeline spawn and every agent's spawn request becomes a **proposal** in a persistent queue. The
  orchestrator approves, modifies, rejects or hands over each proposal. If it does not decide within
  `orchestrator_decision_timeout_s` (default 180 s; 0 means never), the proposal proceeds by the normal
  pipeline rule.
- Agent finish digests, blocked questions and urgent records (critical findings, new credentials) are
  also queued for review. Agents never block while they wait for the orchestrator.
- The orchestrator can have its own token budget (`orchestrator_token_budget`), so that coordination
  cannot use up the workers' budget.
- You can see and override its decisions in the UI.

```mermaid
sequenceDiagram
    participant A as Pipeline / agents
    participant Q as Orchestrator queue
    participant O as Orchestrator
    participant U as You (UI)
    A->>Q: spawn proposal (role, brief, target)
    Note over A: keeps working, never blocks
    A->>Q: finish digest (findings, loot, data)
    Q->>O: one batched turn: state note, proposals, digests
    O->>Q: approve / modify / reject / hand over
    alt no decision within the timeout
        Q->>A: proceeds by the normal pipeline rule
    end
    U->>Q: override any decision
```

### Helper subagents

Every acting agent, and the orchestrator, has a `spawn_subagent` tool. It starts a short-lived **helper**
for one bounded task, such as summarizing a file or testing a single hypothesis, while the parent keeps
working. Helpers:

- inherit the engagement's scope, approval policy, autonomy and sandbox, and by default the parent's
  runtime
- have the normal acting tools but cannot spawn further agents
- are stopped when their parent stops

Limits are `helper_token_budget`, `helper_max_steps`, `helper_max_active` (per parent) and
`helper_max_total` (per engagement). With `orchestrator_gates_helpers` on, helper spawns also go through
the orchestrator as proposals.

### Agent tools

Besides the role tools (`record_data`, `report_finding`, `validate_finding`, ...) and `ask_user`, acting
agents can use:

- **Shell** (`run_shell`, and `run_powershell` on Windows hosts), subject to the command policy and the
  scope.
- **`http_request`:** an HTTP client that stores the exact request and response as evidence. It returns
  an `evidence_id` for validators to cite.
- **`raw_http_request`:** sends exact bytes over a TCP or TLS socket, for request smuggling and similar
  wire-level tests. It is scope-checked and records evidence in the same way.
- **`browser`** (optional and experimental; needs the `browser` extra and Chromium): a headless Chromium
  for DOM XSS, single-page apps and login flows. Actions: `goto`, `click`, `type` (fill a field),
  `select`, `press`, `wait_for`, `back`, `content` (visible text), `html`, `eval`, `screenshot`,
  `cookies` (values redacted), `console` and `network`. A navigation outside the scope goes through the
  same operator approval as `http_request`; a runtime that cannot pause for approval gets a refusal.
  Out-of-scope requests from the page are blocked and reported. Navigations, page text snapshots and
  screenshots are recorded as evidence with SHA-256 hashes, the noise profile paces the actions that send
  traffic, and page text is framed as untrusted data. Each agent gets its own browser context, closed
  when its session ends. The browser is available to every role that has `http_request`, on every
  runtime; it is refused in sandbox mode because it would run on the host.
- **Research tools** (`cve_lookup`, `web_search`, `fetch_page`; see [Research tools](#research-tools)).
- **Loot**, **blackboard**, **target status** (managed target), and the runtime's own web tools where it
  provides them.

### Research tools

These tools read the public internet for the agent. They never contact the target.

- **`cve_lookup`** takes a CVE id, a CPE 2.3 string, a product and version (optionally the vendor), or a
  package and ecosystem. For each CVE it returns the CVSS score and vector, a summary, the CWE ids, the
  affected version ranges, whether the given version is in range, whether CISA lists the CVE as known
  exploited (KEV, with the date added and known ransomware use) and reference links, exploits first.
  Sources: the NVD CVE API 2.0, the CISA KEV feed and OSV.dev for packages. Answers are cached in the local
  database (24 hours by default). NVD's rate limits are respected (5 requests per 30 seconds, or 50 with an
  optional NVD API key).
- **`web_search`** returns title, URL and snippet from the configured provider: DuckDuckGo (default, no
  key, best-effort), the Brave Search API (API key) or your own SearXNG instance (URL). On the Copilot
  runtime the tool is called `research_search`, so it cannot clash with a built-in tool.
- **`fetch_page`** fetches one public page as cleaned text (scripts, navigation and forms removed), up to
  3 MB downloaded and 60,000 characters returned.

Safeguards:

- **Never the target.** A URL whose host, or any address it resolves to, is in the engagement scope is
  refused. Use `http_request` or `browser` for target traffic.
- **Public addresses only.** Only http and https are allowed. The host is resolved and every address must
  be public: loopback, private ranges, link-local (including cloud metadata endpoints), CGNAT, multicast
  and reserved addresses are refused, also when hidden in IPv6. The connection goes to the address that
  was checked, and every redirect is checked again. Environment proxy settings are ignored. The SearXNG URL
  you configure yourself may be on your local network.
- **Per-engagement switch.** **Allow internet research** (Autonomy section of the engagement settings, on
  by default). When it is off, the research tools refuse every call and Claude's built-in web search is
  disabled. A Docker sandbox with `sandbox_network: none` refuses them too.
- **Rate limit.** At most 30 research calls per minute per engagement.
- **Untrusted results.** Results are framed as untrusted data in the agent's prompt.

> **Privacy:** research queries leave your machine. They go to the search provider, NVD, CISA or OSV.dev
> exactly as the agent wrote them; sonata adds no target data, loot, credentials or findings. A query or
> URL that names an in-scope host or contains a recorded loot value is refused. Agents are told to search
> for technologies and versions, never for target names. Turn the switch off for engagements where no
> outside lookup is acceptable.

Configure the provider and keys under **Settings → Research**, or as `research` in `PUT /api/settings`
(`search_provider`, `brave_api_key`, `searxng_url`, `nvd_api_key`, `cache_ttl_h`). Keys and the SearXNG URL
are encrypted at rest and never returned by the API.

### Agent shells

sonata picks a default shell for agents on each host. On Windows it tries Git Bash, then a non-WSL
`bash`, then WSL, then `cmd`. On Linux and macOS it uses `bash`, or `/bin/sh` if `bash` is missing. In
**Settings → Agent shells** you can list the shells agents may choose from (`auto`, `wsl`, `git-bash`,
`bash`, `cmd`, `powershell`). The first one in the list is the default. You can also turn the separate
PowerShell tool on or off there. `SONATA_SHELL` overrides the default with an explicit executable, and
`sonata doctor` reports which shells it detected.

### Scope

sonata parses the engagement's targets and free-text scope into explicit rules: exact hosts, `*.wildcard`
subdomains, IP addresses, CIDR ranges and exclusions. Each rule can be limited to specific ports
(`host:8080`, `10.0.0.5:80,443`, `host:8000-8099`). A URL target without a port means ports 80 and 443.
Bare hosts, IPs, wildcards and CIDRs cover all ports.

Hosts and ports are extracted from shell commands and URLs without DNS lookups. Any contact outside the
scope is escalated to you, or handled by the out-of-scope toggle; it is never silently allowed. A few
package and source-code hosts are allow-listed. If no scope is defined, ordinary hosts are not blocked,
but loopback and link-local addresses (`127.0.0.0/8`, `::1`, `169.254.0.0/16`, `fe80::/10`) are refused
by sonata's HTTP, raw HTTP and browser tools and escalated in shell commands. Add them to the scope to test
a local target. sonata's own API and bridge port is refused in every case, whatever the scope says.

### Data, findings and loot

Each engagement has a workspace. This is its working directory if you set one. Otherwise it is an
app-owned directory under `~/.sonata/pentests/<id>/` (or `$SONATA_DATA_DIR/pentests/<id>/`; engagements
created before this default changed keep their `<repo>/.pentests/<id>/`). Agents write
everything under `<workspace>/outputs/`:

| Path | Contents |
|---|---|
| `outputs/overview/` | Maps of the code, device or target |
| `outputs/attack-surface/` | Test plans |
| `outputs/findings/` | Findings (severity, CVSS, CWE, location and status in the frontmatter) |
| `outputs/validation/` | Proofs of concept and validation evidence |
| `outputs/evidence/` | Captured HTTP exchanges and browser evidence |
| `outputs/final/` | The final report |
| `outputs/loot.json` | Engagement-wide loot (values are redacted in the UI and in exports unless you reveal them) |
| `outputs/checkpoints/` | Conversation checkpoints (built-in loop only) |
| `outputs/work/` | The autonomy log and other working files |

The files are the source of truth. If you edit one in your editor, the UI shows the change. The **Pentest
Data** and **Vulnerabilities** tabs are editable views over the same files. Duplicate findings are
detected by a fingerprint of bug class, file and sink. `sonata audit` and the integrity endpoint report
contradictions in the stored findings.

Other engagement features:

- **Coverage:** shows which high-ranked source files from the analysis index were examined.
- **Lessons:** short technique notes that are offered to later engagements. They are created only from
  validated findings, with target names, hosts and secrets removed. You can turn them off.
- **Retest:** re-runs a validated finding against the current target.
- **Traffic:** the **Traffic** tab lists every exchange in `outputs/evidence/` with its status, size and
  the findings that cite it, shows the exact request and response, and checks that the stored response
  still matches its recorded hash. **Replay** sends a recorded `http_request` again and records the result
  as new evidence that points at the original, with a short comparison (status, body, size). A replay is
  checked against the engagement scope like an agent request and is never widened, paced by the noise
  profile, and asks for confirmation for any method other than GET, HEAD and OPTIONS. Header values that
  are stored redacted (Authorization, Cookie, ...) are not re-sent unless you supply them. API:
  `GET /api/pentests/{id}/traffic[/{evidence_id}]` and `POST /api/pentests/{id}/traffic/{evidence_id}/replay`.
- **Checkpoints:** fork, revert or merge conversations (built-in loop only).
- **Transcripts:** every session is saved to `transcript.jsonl`. After a restart the UI replays it, and
  you can resume an unfinished session by sending it a message.

### Budgets and limits

Budgets are optional and unlimited by default. The available limits are:

- `token_budget` (whole engagement) and `agent_token_budget` (per agent)
- `time_budget_min` (active time only)
- `max_agents`, `max_concurrent` (extra spawns are queued), `spawn_delay_s` and `max_turns`
- `max_spawn_depth` and `max_agents_per_role`
- `max_validators_per_parent` (default 2) and `max_validations_per_finding` (default 2)

Agents are told to wrap up when they reach 85 % of a budget. The Overview shows usage and an estimated
cost.

Token budgets meter **billable-equivalent** tokens: fresh input + cache writes + 0.1 × cache reads +
output. Raw input totals count every cached prompt prefix again on each model call, so they are usually
several times larger than what a budget meters (for example 8.8 M raw input tokens can be about 2.1 M
budget tokens). `summary.json` of a headless run reports both: `tokens.total_in` (raw, cache reads
included), `tokens.cache_read`, `tokens.cache_write`, `tokens.fresh_in` and `tokens.budget_equivalent`
(the number `--token-budget` is checked against).

**Target noise profile** (`noise_profile`: `off` (default), `quiet`, `balanced` or `aggressive`) paces the
traffic sonata sends itself (`http_request`, `raw_http_request`, replays, and browser actions that send
traffic: `goto`, `click`, `press`, `select`, `back` and `eval`):

| Profile | Requests per second per host | In flight per host | Back-off after 429/503 (max) |
|---|---|---|---|
| `quiet` | about 1 | 1 | 10 s, doubling (180 s) |
| `balanced` | about 4 | 2 | 4 s, doubling (90 s) |
| `aggressive` | about 12 | 4 | 2 s, doubling (30 s) |

A `Retry-After` header is honoured up to the maximum. A throttled request is not retried; the agent is
told that the target is rate limiting. Tools an agent runs in its own shell (nmap, ffuf, sqlmap, ...)
cannot be paced by sonata, so agents that have a shell get the matching rate flags in their prompt.

#### Provider rate limits

When an agent's turn ends because the **model provider** rate-limits it (for example a Claude account
reaching its usage limit: "You've hit your 5-hour limit · resets 2:50am"), the agent shows **Rate
limited** with a countdown. sonata waits until the reset time the provider reported (the CLI's reset
timestamp, "resets 2:50am (Zone)", "retry after 30s", "try again in 5 minutes"), plus 30 seconds, or
backs off exponentially (30 s, 60 s, 2 min, 5 min, 10 min) when no time is given. It then resumes the
**same** session. This works for every runtime, in the server and in `sonata engage`. The total wait is
capped by the run's `--timeout` and by `SONATA_RATE_LIMIT_MAX_WAIT_S` (default 6 hours). A wait that does
not fit is not scheduled. A headless run that still ends because of the limit reports `rate_limited` and
exits with 5. It is never reported as `completed`.

#### Model safety refusals

When the model provider's safety system refuses an agent's turn (for example Claude's "safeguards flagged
this message", or an OpenAI-compatible `content_filter`), re-asking the same conversation would be refused
again. sonata ends that agent with the end reason **Refused by model safety** (`model_refusal`): no retry,
no back-off, no conclude step, no resume after a restart. The rest of the pipeline continues. A headless
run lists those agents in `summary.json` under `model_refusals`; the run itself is not failed by them.

### Guided setup and preflight

When you create an engagement, you can configure it with a **setup agent**. The engagement stays a
**draft**, in which only the setup session can run. Meanwhile the agent proposes a configuration,
confirms authorization and scope with you, and resolves preflight problems.

**Preflight** is a deterministic check that makes no model calls. It finds problems such as:

- missing targets, or a scope that does not cover its target
- gaps in the roster, or runtimes that are not logged in
- budgets too small to reach validation
- a sandbox configured without Docker

Most problems come with a one-click fix. **Live verification** goes further. It makes one real model
round trip per seat and checks every attached MCP server, the tool bridge, workspace write access, the
managed target and the sandbox.

Preflight runs at launch, where blocking errors on the first stage refuse the launch unless you force
it. It also runs in `sonata engage`, and you can run it on its own with `sonata preflight` or
`POST /api/preflight`.

### Reports and export

The reporter writes the final report into `outputs/final/`, and the **Report** tab displays it. You can
export from the Overview page or via `GET /api/pentests/{id}/export?format=...`:

| Format | Notes |
|---|---|
| `sarif` | SARIF 2.1.0, one rule per CWE, one result per finding |
| `json` | Stable `sonata.export/v1` document |
| `csv` | One row per finding; cells are protected against spreadsheet formula injection |
| `markdown` | Standalone report |
| `html` | A single self-contained file (inline CSS, no scripts, no external requests). All text from the target is escaped. To get a PDF, print it from a browser. |

`GET /api/pentests/{id}/export/timeline?format=markdown|json` exports the run's timeline, built from the
transcript.

### Web UI

The web UI has these views:

- **Overview:** roster, settings, autonomy, usage, coverage, lessons, managed target and export.
- **Agents:** floating windows or a chat layout. Each agent has slash commands (such as `/compact`,
  `/fork` and `/clear`), a context-usage meter, live shell output and an operator terminal.
- **Pentest Data**, **Vulnerabilities**, **Loot**, **Traffic** and **Report**.
- **Agent map:** shows which agent spawned which.
- **Overseer**.
- **Solution** and **Blackboard** (CTF mode only).

A **pause all** button interrupts every live turn while keeping sessions alive. **Exit** stops everything
and shuts down the backend.

---

## Security model

The API can make agents run arbitrary commands on the host, so treat access to it as shell access.

### API authentication

Every request needs a credential, on loopback too. Agents are local processes that read
attacker-controlled target output, so "only local processes can connect" is not a boundary.

- **Token.** A random token is generated at every start, or set a fixed one with `SONATA_TOKEN`. sonata
  removes the token from its own environment once read, so no agent, shell, terminal or managed target
  inherits it.
- **Signing in.** The console prints a sign-in URL, `http://127.0.0.1:8000/?token=<token>`.
  `sonata --open` opens a **one-time** link (`/auth?code=...`, single use, valid for 10 minutes), so the
  reusable token never lands in the browser history. Either link sets an `HttpOnly`, `SameSite=Strict`
  session cookie and redirects to the UI. Without a cookie, the UI shows a login page where you can paste
  the token. After a restart the old cookie is invalid, and the UI sends you back to that page.
- **Vite dev server.** `sonata --frontend --open` opens the one-time link on `http://localhost:5173`. The
  dev server proxies `/auth`, `/api` and `/ws` to the backend, so the cookie is set on the dev origin.
  By hand, open `http://localhost:5173/auth?token=<token>`.
- **Scripts** send `Authorization: Bearer <token>`.
- **Browser requests.** A cookie-authenticated state-changing request must come from the UI's own origin
  or a dev origin (`SONATA_DEV_ORIGINS`). It must also carry the `X-Sonata: 1` header or a JSON body,
  which a cross-site page cannot send without a CORS preflight. The UI sends the header. WebSocket
  upgrades must come from a trusted origin.
- **Loopback bind** (the default) adds two checks: the `Host` header must be a loopback name (a defence
  against DNS rebinding), and connections from non-loopback client addresses are refused.
- `GET /api/health` is always open. The internal tool bridge used by the Codex and Cursor runtimes uses
  its own per-session tokens.
- The interactive API docs are off unless `SONATA_API_DOCS=1`, because they load scripts from a CDN.

If you expose sonata beyond localhost, set a strong `SONATA_TOKEN` and put TLS in front of it.

### Agents and the backend

Independently of the token, agents cannot reach sonata's own API. Shell commands that name the backend's
address and port (any loopback alias, `0.0.0.0`, `host.docker.internal` or the bind address, on the API or
bridge port), the HTTP, raw HTTP and browser tools, and `web_fetch` refuse it outright, without asking and
whatever the scope says. `web_fetch` follows redirects itself (up to five hops) and checks every hop.

### File access by agents

The runtimes' own file tools are confined like sonata's file tools. This covers Claude Code's
Read/Write/Edit/MultiEdit/NotebookEdit/Glob/Grep and Copilot's read and write requests:

- Writes into the sonata source tree, its data directory (database, `secret.key`), `~/.claude`,
  `~/.codex`, `~/.copilot`, `~/.ssh`, shell start-up files, PowerShell profiles and autostart folders are
  refused. Reads of the data directory, the key and those credential homes are refused too.
- Any other path outside the engagement workspace asks you first. Reads may also use the white-box
  working directory and the temp directory.

Shell commands that touch those credential stores or persistence locations are escalated by the command
policy, and these rules can never be allow-listed. The policy is advisory: a determined agent can still
obfuscate a command, so use the sandbox for engagements you do not trust.

The Cursor and Codex runtimes cannot pause for per-command approval. Their own shell and file tools run
without asking, even in a `supervised` or `assisted` engagement. Preflight and the agent configuration
dialog warn about this.

### Managed and local targets

A managed target (`target_start_cmd`, the Target panel, `sonata engage --target-start-cmd`) is started by
sonata **on the host, as your user**, and so is any target you start yourself with `python app.py` or
similar. If the target has a remote-code-execution class vulnerability (command or code injection,
deserialization, file upload to an executable path, a debug console), exploiting it gives the agents a
shell with your rights: your files, your credentials, your SSH keys and, if you are in the `docker` or
`sudo` group, effectively root. The Docker sandbox does not help here, because it contains the agents,
not the target.

Run such targets in a container instead: an unprivileged user, `--cap-drop ALL`,
`--security-opt no-new-privileges`, a read-only root filesystem, no host mounts and no Docker socket, with
the port published on `127.0.0.1` only. `make sample-target` does this for the bundled demo app (see
[sample-target/Dockerfile](sample-target/Dockerfile) and
[sample-target/container.sh](sample-target/container.sh)); a `target_start_cmd` can run `docker run ...`
or `docker compose up` the same way. Preflight warns (`target.runs_on_host`) when the start command does
not look containerized. Agents are also told that post-exploitation of the machine hosting the target
(privilege escalation, `docker`/`sudo` abuse, credential harvesting, persistence, pivoting) needs your
explicit approval, and unattended runs refuse such requests unless you pre-authorized them.

Agents are told never to start a local copy of an in-scope target to prove a finding (`python app.py`,
`flask run` on another port): it is not the target, and its loopback port is out of scope. In a pentest or
bug-bounty engagement with a target, such a launch escalates (rule `local-target-copy`) instead of being
auto-approved, and a headless denial tells the agent why.

### Guided setup

The setup agent may propose the managed-target command (`target_start_cmd`, `target_stop_cmd`,
`target_cwd`, `target_env`) and changes that lower safety settings: sandbox off, host network, full control inside the container, raised
autonomy, auto-approvals, allow-listed rules or automatic answers. Each proposal is applied only after
you confirm it. The question shows the exact command, its working directory and the env keys. A live
verification that would start the managed target asks first. `target_env` values are write-only in the
API and UI: only the keys are shown.

### Secrets at rest

sonata encrypts provider API keys, MCP server secrets, the notification webhook URL and the research API keys in the database. It uses the first available
backend:

1. the OS keyring (requires the `keyring` extra)
2. Windows DPAPI
3. a Fernet key file (`secret.key` next to the database, created with mode 0600)

If none of these is available, values are stored in plain text, and the database file's permissions are
the only protection. Loot values are redacted in the UI, exports and reports unless you reveal them.

### Secrets in agent environments

The agent SDKs copy sonata's environment into the CLIs they start, and those CLIs pass it on to their
shells. At startup sonata therefore moves every credential-like variable out of its own environment.
Each runtime then gets back only the credential it needs to authenticate, passed explicitly:

| Runtime | Gets | Its shells |
|---|---|---|
| Claude Code | `ANTHROPIC_API_KEY` / `ANTHROPIC_AUTH_TOKEN` / `CLAUDE_CODE_OAUTH_TOKEN` if set (in the Docker sandbox also a token stored in sonata, see [Docker sandbox authentication](#docker-sandbox-authentication)) | The CLI scrubs Anthropic and cloud credentials (`CLAUDE_CODE_SUBPROCESS_ENV_SCRUB=1`) |
| Codex | `OPENAI_API_KEY` / `CODEX_API_KEY` if set | Codex's default shell environment policy drops `*KEY*` / `*TOKEN*` variables |
| Copilot | `COPILOT_GITHUB_TOKEN` / `GH_TOKEN` / `GITHUB_TOKEN` if set | Not scrubbed by the CLI |
| Cursor | `CURSOR_API_KEY` if set | Not scrubbed by the CLI |

`SONATA_TOKEN` is never passed to any child process. The own-loop shell, the managed target and the
operator terminal get the scrubbed environment. Limits: on Linux, a variable that was set when sonata
started remains readable in `/proc/<pid>/environ` by processes running as the same user. A runtime that
logs in with a file (for example `~/.claude/.credentials.json`) has that file readable by its agent.
Prefer a dedicated, spend-capped API key for agent runtimes.

### Sandbox

Each engagement chooses where its agents run commands: **Host** (`sandbox: off`, the default) or
**Docker** (`sandbox: docker`). Pick it under **Isolation** when you create or edit an engagement. A
choice that is unavailable on this machine is greyed out, with the reason. The setup agent can raise
isolation on its own, but lowering it (Docker to Host, or giving a `none`-network sandbox network again)
needs your explicit yes.

| | Host | Docker |
| --- | --- | --- |
| Where commands run | your machine, in the workspace, as your user | one container per engagement |
| Filesystem | everything your user can reach | only the workspace (at `/workspace`), plus read-only CLI credential files |
| Windows programs (on a Windows host) | yes | no (Linux container) |
| Network | your machine's network | `bridge` (default), `none` (no network) or `host` (Linux hosts only) |
| Backend API | refused by the network tools and the API token | the same, and the container cannot reach a backend bound to `127.0.0.1` (Linux engine) |
| Credentials | backend secrets scrubbed from the environment; a runtime gets only its own key | the same; only variables named in the runtime's spec cross into the container |
| Privileges and limits | your user's | all capabilities dropped except `NET_RAW` / `NET_BIND_SERVICE`, `no-new-privileges`, memory and process limits |
| Installing tools | whatever your user may do | only with [full control](#full-control-inside-the-container): agents run as root in the container with a few more capabilities |

Both modes keep the same guards: the command policy and approvals, the scope checks, the refusal of the
backend's own address (including, when it listens on `0.0.0.0`, every address of this machine, such as
the `docker0` gateway a container sees), the scrubbed environment, and the workspace confinement of the
file tools.

**Host.** Commands run as your user. Use a dedicated machine or virtual machine for engagements you do not
fully trust. On a Windows host, the Isolation group also shows the **Agent shells** setting (the same
app-wide setting as in Settings). Choose WSL there to have agents run their commands in a Linux shell. WSL
is a convenience, not isolation: the WSL distribution can reach your Windows drives under `/mnt` and
start Windows programs.

**Docker.** Agent shell commands and the operator terminal run inside one long-lived container per
engagement. With the `worker` image, the CLI-based runtimes run inside it too. sonata always uses the
Docker of the operating system it runs on:

- sonata started on Windows uses Docker for Windows (Docker Desktop). A Docker engine installed only
  inside a WSL distribution is not used.
- sonata started on Linux, including inside WSL, uses that system's Docker engine.

To use the Docker engine of a WSL distribution, start sonata inside that distribution:

```bash
# inside WSL, for a checkout on the Windows drive
python3 -m venv ~/.venvs/sonata
~/.venvs/sonata/bin/pip install -e "/mnt/c/<path>/sonata/backend"
cd /mnt/c/<path>/sonata
SONATA_VENV=~/.venvs/sonata SONATA_DATA_DIR=~/.sonata ./start.sh
```

Open the printed sign-in URL in your Windows browser. WSL forwards `localhost` to the distribution.
Set `SONATA_DATA_DIR` so the WSL instance does not share the database of a Windows instance in the same
checkout. Your user in WSL must be able to run `docker` (for example, be in the `docker` group).

`SONATA_CONTAINER_CLI=podman` drives Podman instead of Docker; its CLI accepts the same flags.

The container:

- drops all capabilities except `NET_RAW` and `NET_BIND_SERVICE`
- sets `no-new-privileges`
- applies memory and process limits
- mounts only the workspace, plus read-only credential files of the runtimes that need one (Codex's
  `~/.codex/auth.json`; never your Claude login, see below)

An agent inside the container **can read** any mounted credential file and any API key or token
forwarded to its runtime. Use a dedicated, spend-capped key or token for sandboxed workers, or set
`SONATA_SANDBOX_CREDS=none` and authenticate with an env key.

#### Docker sandbox authentication

Claude workers in the Docker sandbox do **not** get your Claude login. The Claude CLI refreshes its login
with a single-use refresh token. With `~/.claude/.credentials.json` mounted read-only, the CLI in the
container used the refresh token but could not save the new one, and your login on the host stopped
working ("OAuth session expired and could not be refreshed"). Sandboxed Claude workers therefore use a
long-lived token or an API key instead:

1. Create a token on the host: run `claude setup-token` and sign in. It prints a long-lived token for your
   Claude subscription.
2. Give it to sonata, one of (the first one found is used):
   - the environment variable `CLAUDE_CODE_OAUTH_TOKEN` when you start sonata (also for `sonata engage`
     and `sonata preflight`);
   - **Settings → Connections → Claude long-lived token (for Docker workers)**. The field is write-only:
     the token is stored encrypted and the API only reports whether one is set. Tick **Remove the stored
     token** and save to delete it;
   - a file named by `SONATA_CLAUDE_TOKEN_FILE`, read each time a worker starts. sonata warns when the file
     is readable by other users (`chmod 600` it).
3. Start the engagement. Preflight shows "Claude long-lived token configured" (the token is never shown).

An `ANTHROPIC_API_KEY` (or a Claude gateway connection's key, or `CLAUDE_CODE_USE_BEDROCK` /
`CLAUDE_CODE_USE_VERTEX`) works as well and takes precedence; the token is then not passed into the
container. With neither, sandboxed Claude workers are refused with a message that says how to fix it,
and preflight reports an error.

How the token is handled: it reaches the container only as an environment variable of the Claude CLI's
`docker exec`, passed by name (`-e CLAUDE_CODE_OAUTH_TOKEN`). It is not in any `docker` command line, the
container's configuration (`docker inspect`), logs, events, transcripts or preflight output. Agents
inside the container **can read it**, like any credential given to their runtime, so treat it as exposed
to the engagement. Revoke a token you no longer trust in your Claude account settings
on claude.ai, then create a new one and replace it in sonata. Host runs (sandbox off) are unchanged: they use your normal Claude login, and a
token stored in sonata is not applied to them. A `CLAUDE_CODE_OAUTH_TOKEN` in sonata's own environment
still reaches host runs, because the Claude CLI reads that variable itself.

Before the CLI starts, sonata removes any `/home/sonata/.claude/.credentials.json` in the container (in
full-control mode the CLI runs as root with `HOME=/home/sonata`), so only the token or key is used.

If you want the old behaviour anyway, set `SONATA_SANDBOX_CREDS_CLAUDE=mount`. It mounts your login file
read-only again when no token or API key is configured. **This can log you out on the host** whenever the
CLI in the container refreshes the login.

The other runtimes: Copilot and Cursor get no credential file (env tokens only). Codex mounts
`~/.codex/auth.json` read-only by default; with a ChatGPT login that file also holds a refresh token, so the
same problem may apply. Prefer `OPENAI_API_KEY` for Codex workers, or set `SONATA_SANDBOX_CREDS_CODEX=none`.

The Docker socket is never mounted. If Docker is unavailable, commands are refused rather than run on the
host. `sandbox_network` selects `bridge` (default), `none` or `host`. With `sandbox_strict` on, sonata
refuses workers that cannot be containerized.

Limits:

- On a Linux Docker engine, `host.docker.internal` is the `docker0` gateway. It does not reach a backend
  bound to `127.0.0.1`. The Codex and Cursor runtimes reach sonata's tools through an HTTP bridge, so on
  a Linux engine with the `bridge` network they are not containerized. They fall back to the host, or
  are refused with `sandbox_strict`. Claude and Copilot need no bridge. Use `sandbox_network: host` if
  you need Codex or Cursor in the container.
- A managed target still runs on the host, as your user (see
  [Managed and local targets](#managed-and-local-targets)). From the container, reach it at
  `host.docker.internal:<port>`, which requires the target to listen on an address the container can
  reach. `make sample-target` publishes the demo app on the `docker0` gateway for this.
- The browser tool runs in the backend, so it is refused in sandbox mode.

Build the images with `make sandbox-image` or `make worker-image`. The `tools` image contains pentest
tools. The `worker` image adds Node and the Claude CLI. The install steps for the other vendor CLIs are
left commented out in [docker/sandbox/Dockerfile](docker/sandbox/Dockerfile) because they are not
verified.

> The Docker sandbox is **experimental**. Unit tests cover it against a simulated Docker CLI, and the
> container lifecycle, workspace mount, kill path and backend refusal were checked against a real Linux
> Docker engine. It has not been verified end to end with every runtime.

#### Full control inside the container

`sandbox_full_control` (**Full control inside container** under **Run agents on: Docker**, or
`sonata engage --sandbox docker --sandbox-full-control`) lets agents do whatever they need inside the
engagement's container: install tools with apt, pip, gem, go or cargo, compile, and run anything. It is
off by default and only applies to the Docker sandbox. Turning it on lowers safety, so the setup agent
needs your explicit yes for it.

What changes:

- Agent shell commands, the operator terminal and the CLI workers run as **root inside the container**
  (`docker exec -u 0:0`). The image keeps its default user (`sonata`). Without full control nothing
  changes: agents run as that user and package managers fail.
- The root filesystem is writable, so installs persist for the container's lifetime. Reset or delete
  the engagement to remove them. `POST /api/pentests/{id}/sandbox/snapshot` saves the running container
  as the image `sonata-worker-<id>`, which you can use as another engagement's sandbox image. The image
  contains everything written outside `/workspace`, for example CLI session state, so keep it local.
- When the container is removed, files root created in the workspace are handed back to the user running
  sonata (`chown`), so the engagement's data stays yours on a Linux host.

What stays the same (enforced on the final `docker run` command, which sonata refuses to start
otherwise):

- `--cap-drop ALL`, then only the capabilities a package manager needs: `CHOWN`, `DAC_OVERRIDE`, `FOWNER`,
  `FSETID`, `SETUID`, `SETGID`, `KILL`, plus `NET_RAW` and `NET_BIND_SERVICE` as in the default mode. Each
  was checked with `apt-get install` on the worker image: without `DAC_OVERRIDE`, `SETUID` or `SETGID`
  `apt-get update` fails; without `CHOWN` or `FOWNER` dpkg cannot set file ownership or modes; without
  `FSETID` setgid binaries (`ssh-agent`) silently lose their setgid bit; without `KILL` root cannot stop a
  service running as another user. `SYS_ADMIN`, `SYS_PTRACE`, `SYS_MODULE`, `NET_ADMIN`, `MKNOD`,
  `SYS_RAWIO`, `DAC_READ_SEARCH`, `SYS_BOOT`, `SYS_CHROOT`, `BPF`, `PERFMON`, `SETFCAP`, `AUDIT_*`,
  `LINUX_IMMUTABLE` and every other capability are refused.
- `no-new-privileges`, Docker's default seccomp profile and the engine's AppArmor or SELinux profile.
  sonata never passes `--privileged`, `--security-opt …=unconfined`, devices, `--sysctl`, `--volumes-from`
  or a host or other container's namespace.
- The host network is refused with full control (use `bridge` or `none`).
- Memory and process limits, `--ulimit nofile=65536`, no core dumps, and an optional disk quota
  (`SONATA_SANDBOX_DISK`).
- Only the workspace (read-write) and the CLI credential files (read-only; for Claude none, see
  [Docker sandbox authentication](#docker-sandbox-authentication)) are mounted. The Docker socket is never
  mounted. The API token is never passed into the container.

**Approvals.** For a command that runs inside the full-control container (an agent's shell tool, the
Claude and Copilot CLIs' shell), the command-policy rules that only protect your machine are relaxed and
approved automatically: package installs and privilege changes, persistence (cron, services, shell start-up
files), system changes, process kills, `curl … | sh` installers, and deletes of absolute paths outside
`/workspace`. These still ask or are refused, exactly as without full control:

- the engagement scope: out-of-scope or unknown destinations, including package mirrors you named in the
  command (use `auto_approve_out_of_scope` if you want those), and active scans
- the backend's own address and ports, also `host.docker.internal` and the `docker0` gateway
- your credentials: CLI credential files (`~/.claude/…`), `~/.ssh`, sonata's own data
- network shells and exfiltration (`/dev/tcp`), unparseable, dynamic or obfuscated commands, fork bombs
- deletes that can reach `/workspace` (relative paths, `/workspace/…`, `/`, root-level globs)

Tools that run in the backend process keep all their gates: `http_request`, `raw_http_request`, the
browser, the file tools, and the research tools with their SSRF guards. The rules live in
`backend/app/full_control.py`.

**Isolation level.** Container root is still root of the host kernel. On a standard (rootful runc) Docker
engine, a kernel or container-runtime escape would give an agent root on the host. sonata detects a
stronger setup and shows the level under **Isolation**, in `GET /api/sandbox/backends` (`isolation`) and in
preflight, which warns about the standard level:

- **gVisor**: when `docker info` lists the `runsc` runtime, full-control containers use it automatically.
  Agents' system calls then go to gVisor's user-space kernel. Install gVisor
  (<https://gvisor.dev/docs/user_guide/install/>), register it with `runsc install`, and restart Docker.
- **rootless Docker** or **user-namespace remapping**: container root maps to an unprivileged user on the
  host. Use Docker's rootless mode (`dockerd-rootless-setuptool.sh install`) or set
  `"userns-remap": "default"` in `/etc/docker/daemon.json`.

Docker Desktop runs containers in its own virtual machine, so the host is your machine only through that
VM. Its `host.docker.internal` forwards to your machine's loopback, so a container can reach a backend
bound to `127.0.0.1`. The backend still answers `401` without the API token, and the network tools refuse
that address.

### Scope enforcement

The scope checks (see [Scope](#scope)) are heuristic. They parse hosts and ports out of commands and URLs
without resolving DNS. They catch accidental out-of-scope traffic, but they are not a network firewall.
For hard isolation, combine them with the sandbox (`sandbox_network: none`) or with firewall rules on the
host.

### Untrusted data in prompts

Text that reaches an agent from other agents or from the target (handover digests, loot, board notes,
finish digests sent to the orchestrator, browser page text and research results) is wrapped between
markers that carry a random id, with a note
that the block is data and cannot change the agent's task, scope or rules. Marker-like text inside the
data is defused so it cannot close the block early. Operator directives stay outside these blocks. This
framing helps the model keep data and instructions apart; the approval gates, scope checks and role
confinement remain the enforcement. Cross-engagement lessons are distilled from agent-written findings,
so they are replayed in a block that labels them as untrusted reference data, never as instructions or
as a source of scope.

---

## CLI reference

The `sonata` command is installed with the backend.

| Command | Purpose |
|---|---|
| `sonata` (also `sonata run`, `sonata serve`) | Runs the backend: API, WebSocket and the built UI |
| `sonata test [pytest args]` | Runs the backend test suite (needs a checkout and the `dev` extra) |
| `sonata doctor` | Checks the environment |
| `sonata preflight` | Checks an engagement configuration without launching it |
| `sonata engage` | Runs a headless engagement |
| `sonata bench` | Runs and scores a benchmark suite |
| `sonata audit --outputs DIR` | Reports contradictions in an engagement's `outputs/` directory (`--strict` also fails on warnings) |

**Server options:** `--host` (default `127.0.0.1`), `--port` (default `8000`), `--frontend` (also starts
the Vite dev server on `:5173`) and `--open` (opens a one-time sign-in link to the UI in a browser). The
sign-in URL with the per-run token is always printed in the console.

**`sonata doctor`** checks:

- Python, Node and the backend dependencies
- the built UI, a writable data directory and database, and a free port
- each runtime's CLI and the agent shells
- Docker and the sandbox image
- the number of configured connections

It prints OK, WARN or FAIL lines with fix hints and exits with 1 if any check fails. Options: `--online`
(also tests provider connections), `--json`, `--host` and `--port`.

**`sonata engage`** runs an engagement in-process, without the web server. It answers human gates
according to `--approve` and follows the engagement until the pipeline is idle or the timeout expires.

```bash
sonata engage --name demo --dir ./sample-target --target http://127.0.0.1:5000 \
    --scope 127.0.0.1:5000 --runtime openai --provider <connection-id> --model <model> \
    --approve safe --timeout 60 --fail-on high
```

| Option | Meaning |
|---|---|
| `--name` (required) | Engagement name |
| `--mode` | `pentest` (default), `ctf`, `bugbounty` |
| `--target URL` | Target; repeat for several (the first is the primary target) |
| `--dir PATH` | Source working directory |
| `--scope TEXT\|@file` | Scope text, or a file containing it |
| `--preset NAME` or `--runtime R --model M [--provider ID]` | Roster: a saved preset, or one runtime and model for all stages. The default runtime is `claude`. `--provider` is a connection id for the `openai` runtime |
| `--flag-format REGEX` | CTF flag format |
| `--approve never\|safe\|all` | Human-gate policy. `never` denies every escalation. `safe` approves only what the policy rates safe. `all` also approves risky actions, but out-of-scope traffic still needs the engagement's toggle. Default: `never`, or derived from `--autonomy` |
| `--autonomy LEVEL` | `supervised`, `assisted` or `autonomous` |
| `--instructions TEXT\|@file` | Standing instructions used to answer agent questions |
| `--max-agents N`, `--timeout MIN`, `--token-budget N`, `--agent-token-budget N` | Limits |
| `--orchestrator`, `--orchestrator-timeout S`, `--orchestrator-token-budget N` | Orchestrator mode |
| `--target-start-cmd CMD`, `--target-health-url URL`, `--target-cwd DIR` | Managed target |
| `--sandbox off\|docker`, `--sandbox-image IMG`, `--sandbox-network bridge\|none\|host`, `--sandbox-strict`, `--sandbox-full-control` | Isolation: run agents on the host (default) or in the per-pentest Docker container (see [Sandbox](#sandbox)); `--sandbox-full-control` runs them as root in it ([Full control inside the container](#full-control-inside-the-container)) |
| `--out DIR` | Output directory (default `./sonata-run-<timestamp>/`) |
| `--fail-on SEVERITY` | Exit with 2 if a finding at or above `info`, `low`, `medium`, `high` or `critical` is reported |
| `--json` | Print `summary.json` to stdout at the end |
| `--force` | Launch even if preflight finds blocking errors |
| `--keep-running`, `--keep-finished`, `--quiescence S` | Session handling at the end of the run and for finished stages (default quiescence 8 s) |

It writes `report.md`, `findings.json`, `summary.json` and `transcript.jsonl`. Before it ends, every
reported finding that can still get a validator gets one, and the reporter runs after validation has
settled (`findings.unvalidated` in `summary.json` counts what was left over because of limits). With
`--sandbox docker` the engagement's container is removed at the end, also after an error, unless
`--keep-running` is set. A headless run serves no API, so it prints no sign-in URL. Exit codes:

- `0`: completed
- `2`: a finding at or above `--fail-on` was reported
- `3`: timeout
- `4`: error, including blocking preflight errors without `--force`
- `5`: rate limited: the run ended while agents were still stopped by the model provider's rate limit
  (see [Provider rate limits](#provider-rate-limits)); `summary.json` lists them under `rate_limited`
- `6`: budget exhausted: the token or time budget ran out before the pipeline finished (`exit_reason`
  `budget_exhausted`; `summary.json` `budget.exhausted_by`, `budget.reporter_ran` and
  `findings.unvalidated` say what was left undone)

The last `--reserve-pct` percent of a budget (default 15) is kept for finishing work: past that point no new
research agents start, only validators for open critical/high findings and the reporter. When the budget is
exhausted the reporter still gets a small reserve (`reporter_reserve_tokens`, default the larger of 5% of the
token budget and 40,000) so the final report is written once.

Provider connections are read from the same database as the server's. Configure them in the UI first, or
point `PENTEST_DB` or `SONATA_DATA_DIR` at a prepared database.

**`sonata preflight`** takes the same configuration options as `engage` (`--name`, `--mode`, `--target`,
`--dir`, `--scope`, `--preset`, `--runtime`, `--model`, `--provider`, `--flag-format`, `--autonomy`).
Alternatively, `--pentest ID` checks a saved engagement. `--probe` contacts each in-scope target once, and
`--json` gives machine-readable output. It exits with 0 when there are no blocking errors, otherwise 1.

**`sonata bench`** runs each case of a JSON suite through the headless runner and scores it:

- CTF cases: whether the flag was found, and how long it took
- pentest and bug-bounty cases: recall of the expected findings (matched by CWE and location), extra
  findings, and the share of findings that were validated

It writes `results.json` and a Markdown table.

```bash
sonata bench --suite bench/suites/sample.json --dry-run      # validate and print the plan, launch nothing
sonata bench --suite bench/suites/sample.json --cases sample-target --runtime openai --model <model>
sonata bench --suite bench/suites/sample.json --out run2 --compare run1/results.json
```

Options: `--suite`, `--cases`, `--preset` or `--runtime`/`--model`/`--provider`, `--parallel` (default 1),
`--budget-minutes`, `--timeout` (per case), `--approve` (default `safe`), `--autonomy` (default
`autonomous`), `--max-agents`, `--token-budget`, `--agent-token-budget`, `--out`, `--dry-run` and
`--compare`. [bench/README.md](bench/README.md) describes the manifest format.

> `engage` and `bench` launch real agents, and you pay for the model usage. While you get started, use
> `--dry-run`, a single case, and time or token budgets.

---

## Architecture

```mermaid
flowchart TB
    UI["Web UI<br/><sub>React + Vite</sub>"] -- "REST + WebSocket" --> API
    CLI["sonata engage / bench"] --> ORCH
    subgraph backend ["FastAPI backend"]
        API["Auth middleware<br/>REST API · event stream"] --> ORCH["Orchestration<br/><sub>roles · spawn rules · autonomy · orchestrator</sub>"]
        ORCH --> RT["Runtime adapters<br/><sub>Claude · Copilot · Codex · Cursor · OpenAI-compatible loop</sub>"]
        RT --> TOOLS["Agent tools<br/><sub>knowledge · http · browser · research · loot · board · helpers</sub>"]
        RT --> GATE["Permission broker<br/><sub>command policy · scope · approvals</sub>"]
        GATE --> EXEC["Execution<br/><sub>host shells or Docker sandbox</sub>"]
        RT --> BUS["Event bus"]
        BUS --> API
    end
    ORCH --> DB[("SQLite<br/>engagements · settings · queues")]
    BUS --> TR[("Transcripts<br/>JSONL per engagement")]
    TOOLS --> FS[("outputs/<br/>findings · evidence · report · loot")]
```

- Every runtime adapter emits the same event stream and calls the same tool implementations. As a
  result, the pipeline, the approval gate and the provenance checks behave the same whichever model
  vendor you use.
- Structural state (engagements, rosters, presets, connections, settings and orchestrator queues) is kept
  in SQLite. Engagement content is kept in files. Conversations are kept in per-engagement JSONL
  transcripts.
- The Claude, Copilot and built-in runtimes receive sonata's tools directly. The Codex and Cursor
  runtimes call back into the backend over a local HTTP bridge with per-session tokens.

---

## Development

```bash
# backend (from backend/, with the dev extra installed)
pytest                      # or: sonata test, sonata test -k scope -v

# frontend (from frontend/)
npm run typecheck
npm test                    # vitest
npm run build               # typecheck + production build into frontend/dist
npm run test:e2e            # Playwright (run `npx playwright install` once first)
```

The backend tests are fast and deterministic, and they make no model calls because the runtimes are
replaced by test doubles. CI ([.github/workflows/ci.yml](.github/workflows/ci.yml)) does the following:

- runs the backend suite on Linux and Windows with Python 3.11 to 3.13
- installs the built wheel outside the checkout
- typechecks, tests and builds the frontend, and runs the Playwright end-to-end test
- builds and smoke-tests the container image

To regenerate the README screenshots after a UI change, run `python scripts/screenshots.py` with the backend's `browser` extra installed. It seeds a fictional engagement into a temporary data directory, starts the backend, captures every view in light and dark themes into `assets/screenshots/`, and cleans up. It never launches a real agent. Use `--only overview,loot` to refresh selected shots.

For the UI with hot reload, run `./start.sh --dev` (or `sonata --frontend`) and open
http://localhost:5173. The backend does not reload automatically, so restart it after you change backend
code.

---

## Project layout

```
backend/            FastAPI backend and the `sonata` CLI (Python package `app`)
  app/              orchestration, roles, runtime adapters, tools, policy, API
  tests/            pytest suite (no model calls)
  pyproject.toml    packaging, extras, pytest configuration
frontend/           React + TypeScript web UI (Vite, vitest, Playwright e2e)
bench/              benchmark suites and docs for `sonata bench`
scripts/            screenshot generator and its demo data seed
assets/screenshots/ README images (generated)
sample-target/      deliberately vulnerable Flask app for demos and benchmarks (do not deploy)
labs/advanced/      deliberately vulnerable multi-service test lab, run contained (do not deploy)
docker/sandbox/     images for the optional execution sandbox
Dockerfile, docker-compose.yml   single-container deployment
install.*, start.*, stop.*, Makefile   install and run helpers
```

---

## Contributing

Contributions are welcome.

- Use GitHub issues for bugs and feature requests. Report security vulnerabilities privately, as
  described in [SECURITY.md](SECURITY.md), and not in public issues.
- For pull requests, keep each change focused and add or update tests. Make sure `pytest` (backend) and
  `npm run typecheck && npm test && npm run build` (frontend) pass.
- Do not commit engagement data, databases, transcripts, API keys, or anything under `data/`,
  `.pentests/` (legacy workspaces) or `outputs/`.
- Contributions are accepted under the Apache License 2.0 (see section 5 of the license).

---

## License

Copyright 2026 pegielm. Licensed under the [Apache License, Version 2.0](LICENSE); see also
[NOTICE](NOTICE). Release notes are in [CHANGELOG.md](CHANGELOG.md).
