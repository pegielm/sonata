# Changelog

All notable changes to this project are documented in this file. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- **Agent isolation:** choose Host or Docker when creating a pentest (and `sonata engage --sandbox`). The
  Docker sandbox uses the engine of the OS sonata runs on; an opt-in full-control mode runs agents as root
  inside the disposable container without access to the host. Sandboxed Claude workers authenticate with a
  long-lived token set in Settings.
- **Internet research tools** for agents (`cve_lookup`, `web_search`, `fetch_page`) behind a per-pentest
  switch, with research settings and a privacy note. Internal and target hosts are blocked in queries.
- **Traffic view** of recorded HTTP evidence with operator replay, and named cookie jars so `http_request`
  can hold a login session.
- Operator notifications through a webhook; a per-pentest target noise profile.
- Browser tool: select and back actions, evidence hashes, pacing.
- An advanced multi-service vulnerable lab (`labs/advanced`) for end-to-end testing.
- Rate-limited agents back off for as long as the provider asks and resume on their own; such runs are
  never reported as completed.
- A budget reserve for validation and the report, and a clear end reason when the budget runs out.
- Duplicate findings are merged at report time (same bug class and location, CWE siblings, routes).
- Monochrome status dots (a shape per state) and a conductor-hand logo.

### Security

- The API token is required on loopback too; agent traffic to the backend itself is refused.
- Backend credentials stay out of agent environments; the runtimes' native file tools are confined to the
  workspace, and workspaces live outside the repository.
- The command policy gates container engines, credential stores, out-of-workspace file access, pipes to
  hidden destinations and host persistence.
- Post-exploitation payloads sent to the target's host (privilege escalation, container-socket probes,
  reverse shells, persistence), including disguised ones, need a human; headless runs deny them.
- Shell HTTP clients that follow redirects are refused with guidance unless out-of-scope traffic is
  auto-approved, since a redirect can leave the scope.
- Escalation requests are never auto-approved; agent- and target-derived prompt text and stored lessons
  are framed as untrusted data; secrets are masked in `sonata engage` outputs and loot exports.

### Fixed

- Usage purge on pentest delete; transcript writer across event loops; process-group kills in images whose
  `sh` is dash.
- Docker runs whose sandbox image has no agent CLI are blocked by preflight instead of failing at start.
- `sonata engage --provider` loads saved connections; a provider's speech, image or music model no longer
  becomes a connection's default model.
- A single request larger than a provider's per-minute token limit ends with a clear error instead of
  retrying; rate-limit notes show the provider's own message.
- Preflight no longer reports the primary target as a duplicate of itself.
- UI: the approvals drawer is no longer clipped, Escape closes the topmost dialog, budget-stopped agents are
  not shown as errors, the composer toolbar no longer overlaps, pausing an agent is noted in its
  transcript, and `index.html` is served uncached so updates load.
- The setup agent no longer claims readiness checks it did not run, and asks for test accounts.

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
