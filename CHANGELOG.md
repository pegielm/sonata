# Changelog

All notable changes to this project are documented in this file. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [0.1.0] - initial public release

First public release of sonata, a locally run orchestrator for AI penetration-testing agents.

- Role-based agent pipeline (analysis, planning, research, optional skeptic, validation, reporting,
  retest), with tool grants enforced per role on every runtime.
- Three engagement modes: `pentest` (white-box), `bugbounty` (black-box) and `ctf` (solver swarm with a
  shared blackboard and a flag provenance gate).
- Five agent runtimes behind one event and tool interface: Claude Agent SDK, GitHub Copilot, OpenAI
  Codex, Cursor, and a built-in loop for OpenAI-compatible APIs. External MCP servers are supported on
  the Claude, Copilot and Codex runtimes.
- Human-in-the-loop safety: a command policy engine (POSIX shell, PowerShell, cmd), port-aware scope
  enforcement, three autonomy levels, independent approval toggles and an autonomy audit log.
- Optional orchestrator mode (queued spawn proposals reviewed by a coordinating agent) and helper
  subagents for short, bounded tasks.
- Evidence-backed findings (`http_request`, `raw_http_request`, optional Playwright browser tool),
  deduplication, engagement-wide loot, coverage tracking, cross-engagement lessons and retesting.
- File-based knowledge store (Markdown + YAML frontmatter), SQLite structural state and durable JSONL
  transcripts with session resume.
- Export to SARIF 2.1.0, JSON, CSV, Markdown and self-contained HTML, plus a run timeline.
- Web UI (React) and a CLI: `sonata`, `doctor`, `preflight`, `engage`
  (headless), `bench`, `audit`, `test`.
- Guided setup agent, deterministic preflight checks and live verification.
- API authentication (loopback guard or token mode) and encrypted secrets at rest.
- Optional and experimental: Docker execution sandbox, OpenTelemetry tracing.
- Install scripts for Linux, macOS and Windows; a single-container Docker image.

[0.1.0]: https://github.com/pegielm/sonata/releases/tag/v0.1.0
