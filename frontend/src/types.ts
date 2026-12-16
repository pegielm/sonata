// Mirror of backend/app/events.py — the AgentEvent spine.

export type SessionStatus =
  | "running"
  | "waiting_user"
  | "idle"
  | "paused"
  | "done"
  | "error"
  | "stopped";

export interface AgentEvent {
  kind:
    | "assistant_text"
    | "thinking"
    | "tool_call"
    | "tool_result"
    | "permission_request"
    | "ask_user"
    | "status"
    | "error"
    | "done"
    | "finding"
    | "model"
    | "data"
    | "usage"
    | "spawned"
    | "handoff"
    | "checkpoint"
    | "op_exec_done" // an operator command-runner process finished (re-enable the terminal input)
    | "note" // a benign informational system line (e.g. "MCP not wired on this runtime")
    | "user_text" // a user-typed turn (persisted so the operator's side rebuilds on replay)
    | "setup_update" // the setup agent changed the draft pentest (`patch` + `reason`)
    | "message_held" // a message sent to a PAUSED session is queued until it is resumed (`message`)
    | "spawn_paused" // pentest-level: automatic spawning was paused / resumed (`pentest_id`, `spawn_paused`)
    // pentest-level orchestrator-mode events (see orchestrator.ts): they patch / refetch the snapshot
    | "orchestrator_queue"
    | "orchestrator_proposal"
    | "orchestrator_decision"
    | "orchestrator_state_note"
    | "pipeline_idle" // pentest-level: nothing has been running for `idle_s` seconds (`reason`)
    | "question_auto_answered" // an agent's question was answered for the operator (`question`, `answer`, `source`)
    | "auto_approved" // a tool call was approved by a rule without asking (`tool`, `rule`, `reason`)
    | "permission_resolved" // a pending approval was decided (`request_id`)
    | "resync"; // the client should refetch the transcript with ?since=<`since`>
  // why a session ended (on status / done / error events and session records)
  end_reason?: string | null;
  end_detail?: string | null;
  exit_code?: number | null; // "tool_result": the command's exit code
  truncated?: boolean; // "tool_result": the output was cut; `full_len` chars exist, fetch them via `full_ref`
  full_len?: number | null;
  full_ref?: string | null;
  rule_id?: string | null; // "permission_request" / "auto_approved": the policy rule that fired
  allowlistable?: boolean; // "permission_request": the backend would accept "always allow" for it
  rule?: string | null;
  created_at?: number | null;
  idle_s?: number | null; // "pipeline_idle"
  answer?: string | null; // "question_auto_answered"
  source?: string | null; // loot | standing | orchestrator
  category?: string | null;
  since?: number | null; // "resync"
  shell?: string | null; // "tool_call" / "permission_request": the shell the command runs in
  id?: string | null; // "permission_request": the request id (same value as `request_id`)
  session_id: string;
  spawn_paused?: boolean; // "spawn_paused": the new state
  reasoning_tokens?: number; // "usage": reasoning tokens, when the provider reports them
  reasoning_effort?: string | null; // "spawned": the session's reasoning effort, when set
  thinking?: boolean | null; // "spawned": the session's thinking switch, when set
  patch?: Record<string, unknown>; // "setup_update": the pentest fields the setup agent changed
  seq?: number; // monotonic server sequence — used to dedupe duplicate deliveries
  ts?: number; // server epoch seconds; stable across transcript replay
  session_kind?: SessionKind; // "spawned": the Session.kind to rebuild (agent | chat | overseer)
  finding?: Finding;
  entry?: DataEntry; // a knowledge-store row (kind: "data")
  checkpoint?: Checkpoint; // "checkpoint": a saved conversation snapshot header (own-loop runtime)
  model?: string;
  // "spawned" (an agent fanned out a child): the child's metadata
  role?: string | null;
  parent_id?: string | null;
  handover?: string | null;
  handover_refs?: string[]; // ids of the upstream data entries handed to this child
  feeders?: string[]; // (spawned reconcile) extra agents that fed data into this one (→ map data edges)
  from_id?: string | null; // "handoff": a data edge from this agent → session_id (e.g. validator → reporter)
  runtime?: string; // which agent runtime the child runs on (claude | copilot | openai)
  provider_id?: string | null; // for runtime=openai: which connection
  pentest_id?: string | null;
  // union-ish fields (present depending on kind)
  text?: string;
  delta?: boolean;
  call_id?: string;
  name?: string;
  input?: Record<string, unknown>;
  output?: string;
  is_error?: boolean;
  structured_output?: unknown;
  content_type?: string;
  server_name?: string;
  request_id?: string;
  tool?: string;
  reason?: string;
  question?: string;
  state?: SessionStatus;
  message?: string;
  context?: unknown;
  // "usage" (token meter)
  context_tokens?: number;
  context_max?: number;
  in_tokens?: number; // ALL prompt tokens (incl. cache reads + writes)
  out_tokens?: number;
  cache_read_tokens?: number; // subset of in_tokens (only when the runtime reports it)
  cache_write_tokens?: number; // subset of in_tokens (only when the runtime reports it)
  summary?: string;
}

/** One validation attempt of a finding (who, verdict, when, evidence). Field names are read defensively. */
export interface FindingValidation {
  by?: string | null;
  who?: string | null;
  session_id?: string | null;
  verdict?: string | null;
  at?: string | number | null;
  when?: string | number | null;
  evidence?: string | null;
  evidence_id?: string | null;
  notes?: string | null;
}

export interface Finding {
  id: string;
  created_at?: string | null;
  target?: string | null; // the in-scope target it belongs to, when recorded
  validations?: FindingValidation[] | null; // validation history, oldest first
  similar?: string[] | null; // ids of findings that may be duplicates of this one
  held_by?: string | null; // session id of the agent currently working on it
  pentest_id?: string | null;
  session_id?: string | null;
  source_role?: string | null;
  title: string;
  severity: string; // critical | high | medium | low | info
  location?: string | null;
  detail?: string | null;
  impact?: string | null;
  reproduction?: string | null; // "Setup:" then "Run:" — how to set up and run the PoC
  poc_path?: string | null; // workspace-relative path to the PoC code file (e.g. outputs/validation/x.py)
  poc_abs_path?: string | null; // absolute PoC path (for an open-in-editor link)
  mitigation?: string | null;
  cvss?: string | null;
  cwe?: string | null;
  status?: string | null;
  // optional structured dedup key + filing bar (backend/app/fingerprint.py); absent on older findings
  root_cause_key?: string | null; // convention: component:function:bug-class
  sink?: string | null; // the dangerous operation (e.g. file:line)
  threat_actor?: string | null;
  boundary?: string | null; // the trust boundary crossed
  fingerprint?: string | null; // server-computed, 16 hex chars ("" when not enough structure)
  duplicate_of?: string | null; // id of the existing finding this one collides with
  // needs-setup | not-in-env | not-accessible | blocked-source | inconclusive | out-of-scope | other
  needs_info_reason?: string | null;
  next_step?: string | null;
  // skeptic stage (backend/app/skeptic.py): survives | doubtful | refuted ("" = not assessed)
  skeptic_verdict?: string | null;
  skeptic_reason?: string | null;
  skeptic_citation?: string | null; // file:line of the blocking control (refuted)
  // retest (POST /api/pentests/{pid}/retest): fixed | still-vulnerable | inconclusive — never changes status
  retest_verdict?: string | null;
  retest_notes?: string | null;
  retest_at?: string | null;
  retest_history?: RetestEntry[] | null;
  path?: string | null; // on-disk file, relative to the pentest workspace (e.g. outputs/findings/…)
  abs_path?: string | null; // absolute path (for an open-in-editor link)
}

export interface RetestEntry {
  at: string;
  verdict: string; // as recorded (after the gate)
  requested?: string | null; // what the agent asked for (differs when 'fixed' was downgraded)
  notes?: string | null;
  evidence_id?: string | null;
  gate_reason?: string | null;
  session_id?: string | null;
}

// GET /api/pentests/{pid}/coverage (backend/app/coverage.py)
export interface CoverageFile {
  path: string;
  rank: number; // 1–5, 5 = most security-relevant
  why: string;
  touched_by: string[]; // ids of plan / surface / evidence rows and findings that mention it
}
export interface Coverage {
  files: CoverageFile[];
  gaps: CoverageFile[]; // rank ≥ threshold and untouched
  covered: number; // high-rank files touched
  total: number; // high-rank files
  threshold: number; // 4
  has_index: boolean;
  index_id?: string | null;
  // Per-target summary (black-box / multi-target engagements only).
  targets?: TargetCoverage[];
}

export interface TargetCoverage {
  target: string;
  surfaces: number;
  researchers: number;
  findings: number;
  validated: number;
  status: "untested" | "tested-no-findings" | "findings";
}

// Engagement-wide loot (GET /api/pentests/{pid}/loot?reveal=false). `value` is redacted
// ("abcd…[N chars]") unless reveal=true.
export type LootKind = "credential" | "secret" | "flag" | "host-fact";
export interface Loot {
  id: string;
  kind: LootKind;
  title: string;
  username?: string | null; // credentials: the account name, when the agent recorded one
  value: string;
  where_found: string;
  works_on: string;
  notes: string;
  source_session_id: string | null;
  source_role: string | null;
  created_at: string;
  updated_at?: string;
  /** Agents that actually used the value, and how. Replaces `used_by` (which listed every agent the value
   *  was merely shown to; the backend keeps those in `listed_by_legacy`, which the UI never shows). */
  uses?: Array<{ session_id?: string; how?: string | null; at?: string | number | null }> | null;
  /** Older backend only: session ids. Read only when `uses` is absent. */
  used_by?: Array<string | { session_id?: string; note?: string | null; at?: string | number | null }>;
  finding_id?: string | null; // the finding this was captured for, when the backend links one
  evidence_id?: string | null; // the evidence row (pentest data) that proves it, when linked
}

// A row in the per-pentest shared knowledge store (the "database"). See ADR-027.
// NB: the file on disk IS the data — this is a parsed view of it, not a separate copy.
export interface DataEntry {
  id: string;
  pentest_id?: string | null;
  kind: string; // overview | component | endpoint | surface | tech | test_plan | evidence | note …
  title: string;
  body?: string | null;
  data?: Record<string, unknown>; // structured columns (e.g. { location })
  tags?: string[];
  refs?: string[];
  source_session_id?: string | null;
  source_role?: string | null;
  status?: string | null;
  path?: string | null; // on-disk file, relative to the pentest workspace (e.g. outputs/overview/…)
  abs_path?: string | null; // absolute path (for an open-in-editor link)
  created_at?: string;
  updated_at?: string;
}

// A saved snapshot of an own-loop (OpenAI runtime) session's conversation — the list-view header. The heavy
// message history stays in the file on the server (read back only when you fork or revert to it).
export interface Checkpoint {
  id: string;
  session_id?: string;
  label?: string; // manual | pre-compact | …
  role?: string | null;
  model?: string | null;
  ts?: number; // epoch seconds
  msg_count?: number;
  ctx?: number;
  context_max?: number;
  preview?: string;
}

export interface UsageSnapshot {
  ctx: number;
  ctxMax?: number;
  in: number;
  out: number;
  source?: "provider" | "estimated";
  reasoning?: number; // reasoning tokens (a subset of `out`), when the provider reports them
}

export type LineTone =
  | "out" // assistant text (green)
  | "think" // thinking (dim)
  | "tool" // tool call (amber prompt)
  | "result" // tool result (dim)
  | "attention" // permission_request / ask_user (amber, glowing)
  | "error" // error (red)
  | "system" // status transitions / done (cyan)
  | "user"; // user-typed message (chat/overseer)

export type SessionKind = "agent" | "chat" | "overseer" | "setup";

/** One pending permission request of a session (a session can have several at once). */
export interface PendingApproval {
  id: string; // the permission request id
  tool?: string;
  input?: Record<string, unknown> | null;
  reason?: string;
  rule_id?: string | null; // the policy rule that asked for approval
  allowlistable?: boolean; // false: never pre-approvable (destructive / host-protected / scope rules)
  rule?: string | null; // its human-readable description
  created_at?: number | null; // epoch seconds
  shell?: string | null; // the shell the command would run in
}

// A pending human-in-the-loop request on a session (awaiting Approve/Deny or an answer).
export interface Pending {
  type: "permission" | "ask";
  request_id: string;
  tool?: string;
  reason?: string;
  question?: string;
}

// A request to spawn an agent attached to the working tree (never "out of the blue").
export interface SpawnPreset {
  parentId?: string | null; // attachment point (null = root / pentest)
  name?: string;
  role?: string;
  provider_id?: string;
  model?: string;
  runtime?: string; // claude | copilot
  system_prompt?: string;
  blueprint_id?: string;
  context?: string; // curated context/handover the agent receives
  mcp_ids?: string[]; // external MCP servers to attach to this agent (ADR-046)
  reasoning_effort?: string | null; // low|medium|high
}

export interface Line {
  id: number;
  tone: LineTone;
  text: string;
  eventKind?: AgentEvent["kind"];
  callId?: string;
  toolName?: string;
  input?: Record<string, unknown>;
  isError?: boolean;
  structuredOutput?: unknown;
  contentType?: string;
  serverName?: string;
  ts?: number;
  seq?: number; // server sequence of the event that produced the line (for paging older history)
  exitCode?: number | null; // tool result: the command's exit code
  shell?: string | null; // tool call: the shell the command runs in
  truncated?: { fullLen: number | null; ref: string | null }; // tool result: the output was cut server-side
  auto?: { question: string; answer: string; source: string; category: string }; // an auto-answered question
  count?: number; // coalesced lines (auto-approvals): how many events this line stands for
  context?: { id: string; type: "knowledge" | "finding"; title: string; body: string };
}

export type ViewId =
  | "agents"
  | "vulns"
  | "data"
  | "blackboard"
  | "loot"
  | "traffic"
  | "report"
  | "solution"
  | "tree"
  | "orchestrator"
  | "overseer"
  | "dashboard"
  | "settings";

export interface Provider {
  id: string;
  name: string;
  kind: string; // claude | openai | deepseek | gemini | ollama | openai-compatible
  base_url?: string | null;
  models?: string | null;
  context_window?: number | null; // the operator's MANUAL override of the context size (tokens); null = use auto
  context_windows?: Record<string, number> | null; // AUTO per-model windows pulled from the provider by Test
  reasoning_effort?: string | null; // default reasoning effort for this connection's own-loop models
  thinking?: boolean | null; // default thinking switch (null = the model's default)
  /** Per-model metadata pulled from the provider by Test. */
  model_meta?: Record<string, {
    context_window?: number | null;
    max_output_tokens?: number | null;
    effort?: { supported_levels?: string[] | null; default_level?: string | null } | null;
  }> | null;
  has_key?: boolean;
}

export interface TierConfig {
  provider_id?: string;
  model?: string;
}

// An external MCP server the operator configured (IDA Pro, Burp, …) — ADR-046. Secrets (env / auth
// headers) are stored server-side only; the UI sees only their KEY NAMES (env_keys / header_keys).
export interface McpServer {
  id: string;
  name: string;
  transport: "stdio" | "sse" | "http";
  command?: string;
  args?: string[];
  url?: string;
  env_keys?: string[]; // names of set env vars (values never leave the server)
  header_keys?: string[]; // names of set auth headers
  enabled: boolean;
  default_on: boolean; // attach to new agents by default
  note?: string;
}

// Result of testing an MCP server (connect + list_tools).
export interface McpTestResult {
  ok: boolean;
  tools: string[];
  detail: string;
}

export interface AppSettings {
  tier_count: number; // 2 or 3
  tiers: Record<string, TierConfig>; // heavy | standard | light
  auto_compact?: boolean; // own-loop runtime: auto-summarize near the context limit (default on)
  auto_compact_at?: number; // fraction of the context window that triggers it (0.5–0.95)
  terminal_cmd?: string; // "open in terminal" command; {dir} = workspace path (blank = auto-detect)
  conclude_fallback?: boolean; // after an abnormal turn end with nothing recorded, one "bank it" turn (default on)
  lessons_enabled?: boolean; // inject matching prior lessons at launch (default on)
  prices?: Record<string, ModelPrice>; // cost-estimate overrides, keyed by model prefix
  auto_resume_on_restart?: boolean; // resume autonomous pentests' sessions on backend startup (default off)
  powershell_tool?: boolean; // LEGACY (read only when agent_shells is absent): host PowerShell tool on / off
  /** Shells own-loop agents may run commands in, in order (first = default): wsl | git-bash | bash | cmd |
   *  powershell — or ["auto"] to let the backend choose from what is available. */
  agent_shells?: string[] | null;
  /** What the backend detected for each shell. */
  shells?: Array<{
    kind: string; available?: boolean; path?: string | null; python?: string | null;
    workspace_path_example?: string | null; note?: string | null;
  }> | null;
  shell_default?: string | null; // the shell in effect as the default (resolved by the backend)
  enabled_shells?: string[] | null; // the shells in effect (resolved: what "auto" expands to)
  notify?: NotifySettings | null; // operator webhook (backend/app/notify.py); the URL itself is never returned
  research?: ResearchSettings | null; // research tools (backend/app/research.py); keys are never returned
  claude?: ClaudeSettings | null; // Docker-worker auth (backend/app/claude_auth.py); the token is never returned
}

/** GET /api/settings `claude`: whether a long-lived token for Docker workers is stored (never the token). */
export interface ClaudeSettings {
  oauth_token_set: boolean; // a token is stored in sonata's secret store
  token_source?: "env" | "settings" | "file" | null; // where the token Docker workers would use comes from
  api_key_set?: boolean; // an Anthropic API key is configured instead
  token_file_warning?: string | null; // SONATA_CLAUDE_TOKEN_FILE missing / readable by other users
}

export type SearchProvider = "duckduckgo" | "brave" | "searxng";
export interface ResearchSettings {
  search_provider: SearchProvider;
  cache_ttl_h: number; // CVE lookups are cached locally this many hours (0 = no cache)
  brave_api_key_set: boolean;
  nvd_api_key_set: boolean;
  searxng_url_set: boolean;
  searxng_url_hint: string; // scheme://host/… of the stored SearXNG URL ("" when none)
}

export type NotifyEvent = "finding" | "validated" | "approval" | "question";
export type NotifyFormat = "json" | "slack" | "discord";
export interface NotifySettings {
  enabled: boolean;
  format: NotifyFormat;
  min_severity: "info" | "low" | "medium" | "high" | "critical";
  events: NotifyEvent[];
  delay_s: number; // an approval / question notifies only if still waiting after this many seconds
  url_set: boolean;
  url_hint: string; // scheme://host/… of the stored URL ("" when none)
}

// An agent runtime (the "provider": Claude Code | Copilot CLI | …) with its live-fetched model list.
export interface RuntimeDef {
  key: string; // claude | copilot | openai:<connectionId>
  label: string; // Claude Code | Copilot CLI | <connection name>
  models: string[]; // selectable model ids (fetched live from the provider)
  default: string; // what a blank model resolves to
  runtime?: string; // the backend runtime this maps to (claude | copilot | openai); defaults to key
  provider_id?: string; // for runtime=openai: which configured connection
  note?: string;
  capabilities?: {
    resume?: boolean;
    model_switch?: "live" | "next_turn" | "next_session" | false;
    usage?: boolean;
    compact?: boolean;
    mcp?: boolean;
  };
}

// A canonical role definition (from the backend) — used to show the built-in prompt when configuring.
export interface RoleDef {
  key: string;
  label: string;
  prompt: string;
  task: string;
  consumes?: string[];
  produces?: string[];
  spawns?: string[];
  tier?: string; // intended model tier: heavy | standard | light
}

// A saved PIPELINE preset — a named roster you can load into any pentest to start preconfigured.
export interface PipelinePreset {
  id: string;
  name: string;
  mode?: string | null;
  description?: string | null;
  agents: PentestAgent[];
}

export interface AgentBlueprint {
  id: string;
  name: string;
  role?: string | null;
  tier?: string | null;
  provider_id?: string | null;
  model?: string | null;
  runtime?: string | null; // claude | copilot
  system_prompt?: string | null;
  description?: string | null;
  mcp_ids?: string[] | null; // external MCP servers this agent gets (ADR-046)
  reasoning_effort?: string | null; // low|medium|high
}

// An agent assigned to a specific pentest (often copied from a blueprint).
export interface PentestAgent {
  id: string;
  name: string;
  role?: string | null;
  tier?: string | null;
  provider_id?: string | null;
  model?: string | null;
  runtime?: string | null; // agent runtime: claude (default) | copilot
  system_prompt?: string | null;
  blueprint_id?: string | null;
  mcp_ids?: string[] | null; // external MCP servers this step's agent gets (ADR-046) — e.g. solver → IDA/Burp
  reasoning_effort?: string | null; // low|medium|high — how hard this seat's model thinks
}

export interface Pentest {
  id: string;
  name: string;
  status?: "draft" | "active"; // guided setup: a draft is still being configured (absent = active)
  product?: string | null;
  objective?: string | null; // the concrete goal (e.g. capture the flags); proving a vuln is a step toward it
  target_type?: string | null;
  target_address?: string | null;
  // Multi-target: every in-scope application (target_address stays the primary). Empty = derived server-side.
  targets?: string[];
  // Per-turn step cap override for pipeline agents (null = per-role default).
  max_turns?: number | null;
  access_notes?: string | null;
  working_dir?: string | null;
  /** Epoch seconds the operator confirmed authorization and scope; the backend clears it when the targets,
   *  scope or working dir change. Read-only here: PUT /api/pentests/{id} does not accept it. */
  authorization_confirmed_at?: number | null;
  auto_proceed?: boolean;
  spawn_paused?: boolean;
  overseer_intercept?: boolean; // overseer answers agents' questions on the operator's behalf (default on)
  mode?: string; // "pentest" (default) | "ctf" (researcher → solver) | "bugbounty" (black-box, active hunter)
  scope?: string | null; // in-scope / out-of-scope assets + rules of engagement (injected into agents)
  depth?: string | null; // engagement depth: "standard" (default) | "quick" | "exhaustive"
  flag_format?: string | null; // CTF only: flag regex or "token" — drives the provenance gate
  flag_gate?: boolean; // CTF only: provenance gate on (default) / off
  skeptic?: boolean | null; // skeptic stage; null/absent = mode default (on for pentest, off otherwise)
  agents?: PentestAgent[];
  // Opt-in execution sandbox (backend/app/sandbox.py) — own-loop tools, operator terminal and native workers.
  sandbox?: "off" | "docker";
  sandbox_image?: string | null;
  sandbox_network?: "bridge" | "none" | "host";
  // Optional managed target (backend/app/target_manager.py).
  target_start_cmd?: string | null;
  target_stop_cmd?: string | null;
  target_cwd?: string | null;
  target_health_url?: string | null;
  target_health_tcp?: string | null;
  target_ready_timeout?: number | null;
  target_env?: Record<string, string> | null;
  // Budgets + pacing (backend/app/budget.py) — all optional, null = unlimited.
  max_agents?: number | null;
  max_spawn_depth?: number | null;
  max_concurrent?: number | null;
  spawn_delay_s?: number | null;
  token_budget?: number | null;
  agent_token_budget?: number | null;
  time_budget_min?: number | null;
  spawn_paused_reason?: string | null; // set when a budget auto-paused spawning
  // Autonomy + watchdog (absent on a backend without the autonomy feature — every read is guarded).
  autonomy?: AutonomyLevel | null;
  standing_instructions?: string | null;
  auto_approve_risky?: boolean | null;
  auto_approve_out_of_scope?: boolean | null; // auto-approve out-of-scope destinations (independent of risky)
  auto_answer_questions?: boolean | null; // answer agents' questions automatically; null = on at autonomous only
  http_write_policy?: "ask" | "in-scope" | "always-ask" | null; // assisted/autonomous POST/PUT/PATCH; null = "in-scope"
  watchdog?: boolean | null; // null = default
  gap_fill?: boolean | null;
  stall_timeout_s?: number | null;
  auto_launch_cap?: number | null; // max watchdog auto-launches (reporter / gap-fill); null = 6
  sandbox_strict?: boolean | null; // refuse to launch workers that cannot run in the container
  sandbox_readonly_root?: boolean | null; // read-only container root + tmpfs (null = server default, off)
  sandbox_full_control?: boolean | null; // Docker only: agents run as root in the container, may install tools
  allowed_rule_ids?: string[] | null; // approval rules the operator always allows in this pentest
  max_validators_per_parent?: number | null; // validators one researcher may start (default 2)
  max_validations_per_finding?: number | null; // validation attempts per finding (default 2)
  max_agents_per_role?: Record<string, number> | null; // optional cap of live agents per role
  noise_profile?: NoiseProfile | null; // target pacing for sonata's HTTP tools + shell rate flags (null = off)
  allow_internet_research?: boolean | null; // cve_lookup / web_search / fetch_page (public internet); null = on
  // Orchestrator mode (backend/app/orchestrator.py): a coordinating agent decides every spawn proposal.
  orchestrator_mode?: boolean | null;
  orchestrator_decision_timeout_s?: number | null; // seconds before an undecided proposal proceeds; 0 = never
  orchestrator_token_budget?: number | null;
  orchestrator_gates_helpers?: boolean | null; // helpers go through the orchestrator as proposals too
  // Helper sub-agents (role "helper", started by an agent for a tactical sub-task).
  helper_token_budget?: number | null;
  helper_max_steps?: number | null;
  helper_max_active?: number | null; // per parent
  helper_max_total?: number | null; // per pentest
}

export interface Session {
  id: string;
  name: string;
  role?: string | null; // canonical agent role (shown as a badge)
  kind?: SessionKind; // agent (tree) | chat | overseer
  live?: boolean; // a real, interactive Claude session (accepts follow-up input + stop)
  model?: string | null; // current model in use (resolved from the agent, or "" = login default)
  runtime?: string | null; // which agent runtime backs this session (claude | copilot | openai)
  providerId?: string | null; // for runtime=openai: which connection (for the provider·model label)
  pentestId: string | null;
  parentId?: string | null; // which agent spawned this one (for the map)
  handover?: string | null; // label for the data passed parent → child
  handoverRefs?: string[]; // ids of the upstream data entries handed to this child (map edge → data)
  feeders?: string[]; // OTHER agents that fed data into this one (e.g. every validator → the one reporter)
  pending?: Pending | null; // a HITL request awaiting the user
  pendingSeq?: number; // order it started waiting (the auto-focus interaction queue)
  status: SessionStatus;
  paused?: boolean; // legacy transcript compatibility; new UI uses status="paused"
  heldCount?: number; // messages queued while paused, delivered on resume (reset when it runs again)
  endReason?: string | null; // why it ended (see runInsights.ts); cleared when it runs again
  endDetail?: string | null;
  endedAt?: number | null; // epoch seconds of the event that carried the end reason
  approvals?: PendingApproval[]; // every pending permission request, oldest first
  autoAnswered?: number; // questions answered for the operator in this session
  /** Bumped whenever `lines` changes. `lines` is appended to IN PLACE (no per-frame copy), so components
   *  must depend on this, not on the array's identity. */
  linesRev?: number;
  trimmed?: number; // lines dropped from the front to keep memory bounded
  hasEarlier?: boolean; // older lines exist on the server and can be paged in
  historyOpen?: boolean; // the operator loaded older pages: do not trim while they are reading them
  historyBusy?: boolean; // an older page is being fetched
  reasoningEffort?: string | null; // per-session reasoning effort override (own-loop runtime)
  thinking?: boolean | null; // per-session thinking switch (own-loop runtime)
  opRunning?: boolean; // an operator command-runner process is running in this window's terminal
  lines: Line[];
  outOpen: boolean; // a streaming assistant line is currently open
  thinkOpen?: boolean; // a streaming "thinking" line is currently open (token-by-token reasoning)
  usage?: UsageSnapshot;
  checkpoints?: Checkpoint[]; // saved conversation snapshots (own-loop runtime) — pips on the timeline
  minimized: boolean;
  w?: number; // window width (px) — set by auto-tile / manual resize; falls back to the CSS default
  h?: number; // window height (px)
  closed?: boolean; // archived: removed from workspace/tray, history kept (the "closed agents" list)
  attention: boolean;
  x: number;
  y: number;
  z: number;
}

// One row of GET /api/pentests/{pid}/integrity (backend/app/audit.py `integrity`), most severe first.
export interface IntegrityRow {
  level: "error" | "warn" | "info" | (string & {});
  code: string; // validated-without-proof | poc-file-missing | duplicate-of-missing | needs-info-without-reason | duplicate-fingerprint-unlinked
  item: string; // a finding id, or "idA ~ idB" for a pair
  detail: string;
}

// GET /api/pentests/{pid}/target (backend/app/target_manager.py `status`) — the optional managed target.
export type TargetState = "stopped" | "starting" | "healthy" | "unhealthy" | "exited";
export interface TargetStatus {
  pentest_id: string;
  configured: boolean;
  managed: boolean;
  state: TargetState;
  exit_code: number | null;
  pid: number | null;
  started_at: number | null; // epoch seconds
  healthy_at: number | null; // epoch seconds
  health: {
    kind: "http" | "tcp" | "none";
    target: string | null;
    last_ok: boolean | null;
    last_error: string | null;
    checked_at: number | null;
  };
  config: {
    start_cmd: string | null;
    stop_cmd: string | null;
    cwd: string | null;
    health_url: string | null;
    health_tcp: string | null;
    ready_timeout: number;
    env_keys: string[]; // names only — values never leave the pentest record
  };
  log_path: string | null;
  log: string[];
}
/** Result of a target start / stop / restart: the fresh status, or a readable error (never throws). */
export type TargetResult = { ok: true; status: TargetStatus } | { ok: false; error: string };

/** GET /api/pentests/{pid}/usage — token totals, cost ESTIMATE (null = unknown model price), budget state. */
export type BudgetState = "ok" | "wrap-up" | "exhausted";
export interface PentestUsage {
  tokens: { in: number; out: number; total: number; cache_read?: number; cache_write?: number; budget_equivalent?: number; reasoning?: number };
  /** Totals per role; `orchestrator` and `helpers` are separate buckets. */
  by_role?: Record<string, UsageBucket> | null;
  orchestrator?: UsageBucket | null;
  helpers?: UsageBucket | null;
  cache_hit_ratio?: number | null; // 0–1
  burn_rate_usd_per_min?: number | null;
  cost_usd: number | null;
  cost_complete: boolean; // false when some agent's model has no known price
  budget: {
    token_budget: number | null;
    used_pct: number | null;
    time_budget_min: number | null;
    elapsed_min: number | null;
    /** ACTIVE minutes (time at least one agent was running/waiting) — what the time budget meters. */
    elapsed_active_min?: number | null;
    state: BudgetState;
    /** Which limit caused wrap-up / exhausted. */
    state_reason?: "tokens" | "time" | null;
  };
  concurrency: { running: number; queued: number; max_concurrent: number | null };
  /** Setup / chat / overseer sessions: reported here, never counted in `tokens` or the budgets. */
  assistants?: { in: number; out: number; cache_read?: number; cache_write?: number; cost_usd: number | null };
  agents: {
    session_id: string;
    name: string | null;
    role: string | null;
    model: string | null;
    runtime: string | null;
    in: number;
    out: number;
    cost_usd: number | null;
    state: BudgetState;
    end_reason?: string | null; // why the agent ended, when it has
  }[];
}

export interface UsageBucket {
  in?: number;
  out?: number;
  cache_read?: number;
  cache_write?: number;
  cost_usd?: number | null;
  agents?: number;
}

/** USD per 1M tokens for one model prefix (settings.prices). */
export interface ModelPrice {
  in: number;
  out: number;
}

// ---- Autonomy (GET /api/pentests/{pid}/autonomy, /autonomy-log) ----
export type AutonomyLevel = "supervised" | "assisted" | "autonomous";
export type AutonomyState = "idle" | "running" | "waiting-human" | "wrapping-up" | "complete";
export interface AutonomyPending {
  session_id: string;
  kind?: string | null;
  summary?: string | null;
  since?: number | string | null;
}
export type AutonomyCounter = "auto_approved" | "auto_answered" | "escalated" | "nudges" | "auto_launched";
export interface AutonomyStatus {
  level?: AutonomyLevel | null;
  watchdog?: boolean | null;
  standing_instructions?: string | null;
  auto_approve_risky?: boolean | null;
  auto_approve_out_of_scope?: boolean | null;
  auto_answer_questions?: boolean | null;
  counters?: Partial<Record<AutonomyCounter, number>> | null;
  pending_human?: AutonomyPending[] | null;
  idle_since?: number | string | null; // nothing has been running since (epoch seconds / ISO)
  idle_reason?: string | null;
  spawn_paused?: boolean | null;
  state?: AutonomyState | (string & {}) | null;
}
export interface AutonomyLogEntry {
  ts?: number | string | null;
  session?: string | null;
  kind?: string | null;
  decision?: string | null;
  reason?: string | null;
  by?: string | null;
  summary?: string | null;
  risky?: boolean | null; // an auto_approve_risky approval
  category?: string | null; // what kind of request it is (in-scope | http-write | destructive | …)
  false_positive_guard?: string | null; // for an approval: which rule cleared it (audit trail)
}

// ---- Isolation choices (GET /api/sandbox/backends) ----
export interface SandboxBackend {
  id: "off" | "docker";
  label: string;
  available: boolean;
  reason: string;
}
export type IsolationLevel = "gvisor" | "rootless" | "userns" | "standard" | "unknown";
export interface SandboxIsolation {
  level: IsolationLevel; // the engine's own level
  full_control_level: IsolationLevel; // what a full-control container gets (gVisor is picked automatically)
  label: string;
  runtime?: string; // the OCI runtime a full-control container uses ("" = engine default)
  runtimes?: string[];
  warning?: string; // set for the standard (rootful runc) level
}
export interface SandboxBackends {
  host_os: string; // "windows" | "linux" | "macos" | …: on Windows the Host choice offers the agent shells (WSL)
  container_cli?: string;
  backends: SandboxBackend[];
  isolation?: SandboxIsolation; // absent on an older backend
  // How sandboxed Claude workers authenticate (never the token itself); absent on an older backend.
  claude_token_set?: boolean;
  claude_api_key_set?: boolean;
  claude_token_source?: "env" | "settings" | "file" | null;
  claude_mount_opt_in?: boolean;
}

// ---- Sandbox status (GET /api/pentests/{pid}/sandbox) ----
export interface SandboxStatus {
  mode?: string | null;
  strict?: boolean | null;
  available?: boolean | null;
  reason?: string | null;
  container?: {
    name?: string | null;
    state?: string | null;
    image?: string | null;
    network?: string | null;
    started_at?: number | string | null;
  } | null;
  workers?: { session_id: string; runtime?: string | null; containerized?: boolean | null; note?: string | null }[] | null;
}

// ---- Cross-engagement lessons (GET /api/lessons; backend/app/lessons.py) ----
export interface Lesson {
  id: string;
  title?: string | null;
  tags?: string[] | null;
  cwe?: string | null;
  source_pentest?: string | null;
  source_finding?: string | null;
  evidence?: string | null;
  created_at?: string | null;
  uses?: number | null;
  last_used?: string | null;
  body?: string | null;
}

// ---- POST /api/pentests/{pid}/retest ----
export interface RetestResult {
  launched: { id: string; name?: string | null; role?: string | null; finding_id: string }[];
  skipped: { finding_id: string; reason: string }[];
}

/** Target pacing profile (backend/app/pacing.py). "off" sends at full speed. */
export type NoiseProfile = "off" | "quiet" | "balanced" | "aggressive";
