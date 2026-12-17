"""Pydantic request bodies for the REST API (extracted from main.py for readability).

These are pure data contracts — no app logic — so the FastAPI route signatures stay declarative and the
API surface is documented in one place. They are imported by main.py (and the OpenAPI schema is unchanged).
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field, field_validator


class PentestBody(BaseModel):
    # NOTE: every field carries a `description=` — the setup agent's prompt renders a compact field table from
    # these at build time (prompts.pentest_field_table), so keep them short and operator-facing.
    name: str = Field(description="Engagement name (operator-facing label).")
    product: str | None = Field(default=None, description="What is being tested (product / app name).")
    objective: str | None = Field(default=None, description="The concrete goal of the engagement (e.g. capture "
                                  "the flags, reach admin/RCE). Proving a vuln is a step toward it, not the finish.")
    target_type: str | None = Field(default=None, description="Kind of target (web, api, binary, …).")
    target_address: str | None = Field(default=None, description="Primary target URL or host:port.")
    # Multi-target engagements: all in-scope applications. `target_address` stays the primary/first
    # for backward compatibility; when `targets` is empty it is derived (scope.engagement_targets) from
    # target_address + port-qualified scope entries. The pipeline treats each as its own application.
    targets: list[str] = Field(default=[], description="All in-scope targets (URLs/hosts); each is tested "
                               "as its own application.")
    access_notes: str | None = Field(default=None, description="Credentials / access notes for the target.")
    working_dir: str | None = Field(default=None, description="Local source directory the agents analyse.")
    # Phase-transition policy (distinct from the per-tool sudo/destructive yolo in claude_adapter):
    # off (default) = an agent ASKS before spawning the next stage; on = it auto-proceeds.
    auto_proceed: bool = Field(default=False, description="Auto-advance pipeline stages without asking.")
    mode: str = Field(default="pentest", description="pentest (source→find→validate→report) | ctf | "
                      "bugbounty (black-box).")
    # Bug-bounty (and useful in any mode): in-scope / out-of-scope assets + rules of engagement.
    scope: str | None = Field(default=None, description="In/out-of-scope assets and rules of engagement "
                              "(the hard boundary for unattended runs).")
    depth: str | None = Field(default=None, description="standard (default) | quick (broad+shallow) | "
                              "exhaustive (narrow+deep).")
    flag_format: str | None = Field(default=None, description="CTF: flag regex (drives the provenance gate).")
    flag_gate: bool = Field(default=True, description="CTF: verify recorded flags against real output.")
    skeptic: bool | None = Field(default=None, description="Add a SEPARATE source-only refuter stage ("
                                 "opt-in; by default the refutation is folded into the validator's first step).")
    sandbox: Literal["off", "docker"] = Field(default="off", description="Execution isolation: off | docker.")
    sandbox_image: str | None = Field(default=None, description="Docker image for the sandbox.")
    sandbox_network: Literal["bridge", "none", "host"] = Field(default="bridge",
                                                               description="Sandbox network mode.")
    sandbox_strict: bool = Field(default=False, description="Refuse (not host-fallback) workers that can't be "
                                 "containerized.")
    sandbox_readonly_root: bool | None = Field(default=None, description="Read-only container root + tmpfs.")
    sandbox_full_control: bool = Field(default=False, description="Docker only, LOWERS safety: agents run as "
                                       "root inside the container and may install tools; in-container commands "
                                       "are auto-approved (scope / self-guard / host-credential gates stay).")
    target_start_cmd: str | None = Field(default=None, description="Managed target: foreground start command.")
    target_stop_cmd: str | None = Field(default=None, description="Managed target: stop command (optional).")
    target_cwd: str | None = Field(default=None, description="Working dir for the start command.")
    target_health_url: str | None = Field(default=None, description="Health URL (HTTP 200–499 = up).")
    target_health_tcp: str | None = Field(default=None, description="Health host:port (TCP connect = up).")
    target_ready_timeout: float | None = Field(default=None, description="Seconds to wait for health.")
    target_env: dict[str, str] | None = Field(default=None, description="Env vars for the start command.")
    # Budgets + pacing (app/budget.py). None everywhere = unlimited (unchanged behaviour).
    max_turns: int | None = Field(default=None, description="Per-turn step cap for pipeline agents.")
    max_agents: int | None = Field(default=None, description="Max live agents.")
    max_spawn_depth: int | None = Field(default=None, description="Max agent spawn depth — how many links a "
                                        "chain may grow (validator → validator …). None = platform default.")
    max_concurrent: int | None = Field(default=None, description="Agents running at once (extra queue).")
    spawn_delay_s: float | None = Field(default=None, description="Minimum gap between agent starts (s).")
    # Validator fan-out caps. Defaults keep sensible behaviour: at most 2 validators per parent
    # researcher, at most 2 validation attempts per finding (a 3rd needs an operator/orchestrator decision).
    # `max_agents_per_role` optionally caps LIVE agents of any role (e.g. {"validator": 4}).
    max_validators_per_parent: int = Field(default=2, description="Max validators one researcher may spawn.")
    max_validations_per_finding: int = Field(default=2, description="Max validation attempts per finding (a "
                                             "third needs an operator/orchestrator decision).")
    max_agents_per_role: dict[str, int] | None = Field(default=None, description="Optional per-role live-agent "
                                                       "cap, e.g. {'validator': 4}.")
    # Reporter runs ONCE after validators settle; a later change (retest/late validation) triggers a single
    # DEBOUNCED incremental update turn rather than one turn per validator.
    reporter_update_debounce_s: float | None = Field(default=20.0, description="Debounce window (s) for "
                                                     "incremental reporter updates after the first report.")
    token_budget: int | None = Field(default=None, description="Total in+out token budget for the run.")
    agent_token_budget: int | None = Field(default=None, description="Per-agent token budget.")
    time_budget_min: float | None = Field(default=None, description="Wall-clock budget (minutes).")
    reserve_pct: float | None = Field(default=None, description="Percent of the token/time budget kept for "
                                      "validators + the reporter (default 15): past (100-N)% no new research "
                                      "agents start.")
    reporter_reserve_tokens: int | None = Field(default=None, description="Tokens the reporter may still spend "
                                                "after the budget is exhausted, to write the final report "
                                                "(default max(5% of token_budget, 40000); 0 disables).")
    autonomy: Literal["supervised", "assisted", "autonomous"] | None = Field(
        default="supervised", description="supervised (asks) | assisted | autonomous (self-answers).")
    standing_instructions: str | None = Field(default=None, description="Operator guidance used to answer "
                                              "questions in autonomous mode.")
    auto_approve_risky: bool = Field(default=False, description="DANGER: auto-approve destructive/privileged "
                                     "requests.")
    auto_approve_out_of_scope: bool = Field(default=False, description="Auto-approve out-of-scope traffic "
                                            "(independent of auto_approve_risky).")
    # Approval allow-list: stable command/scope rule_ids the operator pre-approved. A request whose
    # ONLY escalation reasons are allow-listed rule ids is auto-approved (never ids in NEVER_ALLOWLIST).
    allowed_rule_ids: list[str] = Field(default=[], description="Pre-approved command/scope rule ids "
                                        "(auto-approve requests escalated ONLY for these).")
    auto_answer_questions: bool | None = Field(default=None, description="Answer agents' ask_user questions "
                                               "automatically (None = on at the autonomous level only).")
    noise_profile: Literal["off", "quiet", "balanced", "aggressive"] = Field(
        default="off", description="Target pacing: off | quiet | balanced | aggressive (rate limit + back-off "
        "for sonata's HTTP tools, rate flags in shell agents' prompts).")
    allow_internet_research: bool = Field(default=True, description="Let agents use the public-internet research "
                                          "tools (cve_lookup, web_search, fetch_page). Never contacts targets.")
    http_write_policy: Literal["ask", "in-scope", "always-ask"] | None = Field(
        default=None, description="Policy for POST/PUT/PATCH in assisted/autonomous.")
    watchdog: bool | None = Field(default=None, description="Nudge/auto-complete stalled stages (None = on "
                                  "for assisted/autonomous).")
    gap_fill: bool | None = Field(default=None, description="Fill pipeline gaps (None = on for autonomous).")
    stall_timeout_s: float | None = Field(default=None, description="Watchdog stall threshold (s).")
    auto_launch_cap: int | None = Field(default=None, description="Max watchdog auto-launches per run.")
    # Orchestrator mode (orchestrator.py). OFF by default → behaviour is byte-for-byte unchanged. ON → the
    # overseer session gains a queue + decides every spawn (as a proposal), reviews each agent's finish digest,
    # and controls the pipeline. Helper subagents (spawn_subagent) are never proposals unless
    # orchestrator_gates_helpers is set.
    orchestrator_mode: bool = Field(default=False, description="Route every spawn/finish/urgent record through "
                                    "the overseer as queued proposals (off = unchanged pipeline).")
    orchestrator_decision_timeout_s: float | None = Field(default=180.0, description="Seconds a spawn proposal "
                                                          "waits for the orchestrator before auto-proceeding "
                                                          "by the normal pipeline rule (0 = never proceed).")
    orchestrator_token_budget: int | None = Field(default=None, description="Separate token budget for the "
                                                  "orchestrator seat so coordination can't starve workers.")
    orchestrator_model: str | None = Field(default=None, description="Model of the orchestrator seat when the "
                                           "roster has no overseer seat (default: the roster's own model).")
    orchestrator_gates_helpers: bool = Field(default=False, description="Make spawn_subagent helpers go through "
                                             "the orchestrator as proposals too (default: helpers are tactical, "
                                             "not gated).")
    helper_token_budget: int | None = Field(default=None, description="Per-helper token budget (spawn_subagent). "
                                            "None = platform default.")
    helper_max_steps: int | None = Field(default=None, description="Per-helper step cap (spawn_subagent). None = "
                                         "platform default.")
    helper_max_active: int | None = Field(default=None, description="Max concurrent helper subagents per parent "
                                          "agent. None = platform default.")
    helper_max_total: int | None = Field(default=None, description="Max concurrent helper subagents per pentest. "
                                         "None = platform default.")
    # Engagement lifecycle (guided setup): "active" (default; launchable) or "draft" (configure-only — the
    # only thing launchable in a draft is its setup session; activate via POST /api/pentests/{id}/activate).
    status: Literal["draft", "active"] = Field(default="active", description="draft (configure-only) | active.")


class RosterBody(BaseModel):
    agents: list


class PresetBody(BaseModel):
    """A saved PIPELINE preset — a named roster (models + roles + prompts) you can load into any pentest to
    start a whole pipeline preconfigured (e.g. 'crypto-ctf')."""

    name: str
    mode: str | None = None  # pentest | ctf | bugbounty (informational — the roster is the payload)
    description: str | None = None
    agents: list = []


class BlueprintBody(BaseModel):
    name: str
    role: str | None = None
    tier: str | None = "heavy"
    provider_id: str | None = None
    model: str | None = None
    runtime: str | None = None  # claude | copilot | openai
    system_prompt: str | None = None
    description: str | None = None
    mcp_ids: list[str] | None = None  # external MCP servers this agent gets (per-agent)
    reasoning_effort: str | None = None  # low|medium|high — reasoning effort for this seat


class ProviderBody(BaseModel):
    name: str
    kind: str  # claude | openai | deepseek | gemini | ollama | openai-compatible
    base_url: str | None = None
    api_key: str | None = None
    models: str | None = None
    # Optional context-window override (tokens) for this connection's own-loop (OpenAI-compatible) models. When
    # set, it replaces the built-in per-model estimate used for the usage meter AND the auto-compact threshold
    # (we compact at ~80% of it). Leave unset to use the built-in default (e.g. deepseek-flash / -v4-pro = 1M).
    context_window: int | None = None
    # Per-connection DEFAULT reasoning effort for own-loop models: none|low|medium|high|max. A roster
    # seat's own effort overrides it; a live per-session change overrides that. None = send no effort by default.
    reasoning_effort: str | None = None
    # Per-connection thinking toggle for own-loop models: true | false | null (provider default). On DeepSeek
    # it is sent as thinking:{"type":"enabled"|"disabled"} and takes precedence over reasoning_effort.
    thinking: bool | None = None


class ContextWindowBody(BaseModel):
    context_window: int | None = None  # tokens; null/0 clears the override (fall back to the built-in estimate)


class McpServerBody(BaseModel):
    """An external MCP server the operator configures (IDA Pro, Burp, …). `id` set = edit in
    place. Secrets (env, headers) are stored server-side only (gitignored db), never returned to the UI."""
    id: str | None = None
    name: str
    transport: str = "stdio"  # stdio | sse | http
    command: str | None = None            # stdio
    args: list[str] | None = None         # stdio
    env: dict[str, str] | None = None     # stdio (may hold secrets)
    url: str | None = None                # sse | http
    headers: dict[str, str] | None = None  # sse | http (may hold auth)
    enabled: bool = True
    default_on: bool = False              # attach to new agents by default
    note: str | None = None


class SettingsBody(BaseModel):
    tier_count: int | None = None
    tiers: dict | None = None
    # Own-loop runtime: auto-summarize a session at a turn boundary once its context fill crosses the
    # threshold (a checkpoint is saved first, so the compaction is revertable). on by default.
    auto_compact: bool | None = None
    auto_compact_at: float | None = None  # fraction of the model's context window (0.5–0.95)
    # "open in terminal" command for the operator's OS. {dir} is substituted with the workspace path; if it has
    # no {dir}, the path is appended. Blank = auto-detect (Windows Terminal / cmd / gnome-terminal / …).
    terminal_cmd: str | None = None
    # conclude fallback (conclude.py): after an abnormal turn end with nothing recorded, ask the agent once
    # to bank what it confirmed. on by default.
    conclude_fallback: bool | None = None
    # cross-engagement lessons (lessons.py): inject matching prior lessons at launch. on by default.
    lessons_enabled: bool | None = None
    # cost-estimate overrides (budget.py): {model_prefix: {"in": usd_per_1M, "out": usd_per_1M}}
    prices: dict[str, dict[str, float]] | None = None
    # autonomy.py: on startup, resume the resumable sessions of AUTONOMOUS pentests. off by default.
    auto_resume_on_restart: bool | None = None
    # openai_adapter: offer the separate run_powershell tool on a Windows host (withheld in the Docker/Linux
    # sandbox regardless). Re-checked at execution time, not only when the tool list is built. on by default.
    powershell_tool: bool | None = None
    # operator_shell: shells the agent run_shell tool may use, ordered (first = default). "auto" = the host's
    # resolved shell (+ PowerShell when powershell_tool is on).
    agent_shells: list[str] | None = None
    # notify.py: operator webhook {enabled, url, format, min_severity, events, delay_s}. A missing / null url
    # keeps the stored one, "" clears it. Validated in notify.merge_update (422 on a bad value).
    notify: dict | None = None
    # research.py: {search_provider, brave_api_key, searxng_url, nvd_api_key, cache_ttl_h}. A missing / null key
    # or URL keeps the stored one, "" clears it. Validated in research.merge_update (422 on a bad value).
    research: dict | None = None
    # claude_auth.py: {oauth_token} — the long-lived `claude setup-token` token for Docker workers. Write-only:
    # a missing / null token keeps the stored one, "" removes it. Validated in claude_auth.merge_update.
    claude: dict | None = None

    @field_validator("agent_shells")
    @classmethod
    def _valid_shells(cls, v: list[str] | None) -> list[str] | None:
        if v is None:
            return v
        ok = {"auto", "wsl", "git-bash", "bash", "cmd", "powershell"}
        out: list[str] = []
        for x in v:
            k = str(x).strip().lower()
            if k not in ok:
                raise ValueError(f"unknown shell '{x}' (allowed: {', '.join(sorted(ok))})")
            if k not in out:
                out.append(k)
        return out


class ClaudeAgentBody(BaseModel):
    pentest_id: str | None = None
    name: str | None = None
    role: str | None = None
    system_prompt: str | None = None
    model: str | None = None
    runtime: str = "claude"  # claude (Claude SDK) | copilot (GitHub Copilot SDK) | openai (OpenAI-compatible)
    provider_id: str | None = None  # for runtime=openai: which connection (base_url+key+model)
    task: str | None = None
    cwd: str | None = None
    parent_id: str | None = None
    handover: str | None = None
    mcp_ids: list[str] | None = None  # external MCP servers to attach to this agent (per-agent)
    reasoning_effort: str | None = None  # low|medium|high — reasoning effort
    force: bool = False  # bypass the first-stage preflight refusal (launch despite errors)


class DecisionBody(BaseModel):
    allow: bool | None = None
    message: str | None = None
    answer: str | None = None


class FindingPatch(BaseModel):
    title: str | None = None
    severity: str | None = None
    location: str | None = None
    detail: str | None = None
    impact: str | None = None
    reproduction: str | None = None
    mitigation: str | None = None
    cvss: str | None = None
    cwe: str | None = None
    status: str | None = None
    # Optional structured dedup key + filing bar (see fingerprint.py). `fingerprint` itself is computed
    # server-side and is deliberately NOT patchable.
    root_cause_key: str | None = None   # convention: component:function:bug-class
    sink: str | None = None             # the dangerous operation (e.g. file:line)
    threat_actor: str | None = None
    boundary: str | None = None         # the trust boundary crossed
    duplicate_of: str | None = None     # id of the finding this one duplicates ("" clears)
    # Reasoned needs-info: finding_gate.NEEDS_INFO_REASONS (unknown values coerce to "other").
    needs_info_reason: str | None = None
    next_step: str | None = None
    # Skeptic verdict (survives | doubtful | refuted) — normally written by the skeptic_verdict tool; an
    # operator may correct it here. The retest trail is tool-written only (retest_verdict).
    skeptic_verdict: str | None = None
    skeptic_reason: str | None = None
    skeptic_citation: str | None = None


class RetestBody(BaseModel):
    """POST /api/pentests/{pid}/retest — None/empty = every finding with status 'validated'."""

    finding_ids: list[str] | None = None


class PauseBody(BaseModel):
    on: bool = False


class DataBody(BaseModel):
    kind: str = "note"
    title: str = "untitled"
    body: str = ""
    location: str | None = None
    tags: list[str] | None = None
    status: str | None = None

    @field_validator("kind")
    @classmethod
    def _known_kind(cls, v: str) -> str:
        from .roles import DATA_KINDS  # lazy: roles imports a lot

        k = (v or "note").strip().lower()
        if k not in DATA_KINDS:
            raise ValueError(f"unknown data kind {v!r} (one of: {', '.join(DATA_KINDS)})")
        return k


class AssistantBody(BaseModel):
    pentest_id: str | None = None
    kind: str = "chat"  # chat | overseer
    model: str | None = None
    runtime: str = "claude"  # claude | copilot | openai
    provider_id: str | None = None  # for runtime=openai
    mcp_ids: list[str] | None = None  # external MCP servers to attach (per-agent)


class SessionMessageBody(BaseModel):
    text: str
    context: dict | None = None
    interrupt: bool = False


class SessionIdsBody(BaseModel):
    """A deliberately-scoped lifecycle operation. The UI must name every session it wants to affect."""

    session_ids: list[str]


class StopSelectedBody(BaseModel):
    """POST /api/sessions/stop-selected. `cascade` (default true) also stops every agent the named sessions
    spawned (their whole subtree); false stops exactly the named ones."""

    session_ids: list[str]
    cascade: bool = True


class StopAllBody(BaseModel):
    """POST /api/stop-all (body optional). Managed targets are the thing under test and stay up unless
    `stop_targets` is true."""

    stop_targets: bool = False


class AnnounceBody(BaseModel):
    """POST /api/pentests/{pid}/announce. With `session_ids`: deliver to exactly those sessions, nothing is
    pinned. Without: pin a global OPERATOR DIRECTIVE note on the board and deliver to every live session."""

    text: str
    session_ids: list[str] | None = None


class OrchestratorDecideBody(BaseModel):
    """POST /api/pentests/{pid}/orchestrator/proposals/{proposal_id}/decide — operator decide/override."""

    decision: str  # approve | modify | reject | handover | auto_proceed
    reason: str | None = None  # required for reject
    role: str | None = None    # modify: new role
    brief: str | None = None   # modify: new brief/context
    target: str | None = None  # modify: new target/surface
    model: str | None = None   # modify: new model
    handover_to: str | None = None  # handover: the live session to deliver the brief to


class OrchestratorSettingsBody(BaseModel):
    """POST /api/pentests/{pid}/orchestrator/settings — toggle the mode / timeout on a running pentest.
    Turning the mode off flushes pending proposals through the normal pipeline rule."""

    orchestrator_mode: bool | None = None
    orchestrator_decision_timeout_s: float | None = None


class ModelBody(BaseModel):
    model: str | None = None


class ReasoningBody(BaseModel):
    # Per-session live override of reasoning effort: none|low|medium|high|max, or null to clear back
    # to the seat/connection default. Only affects own-loop (OpenAI-compatible) sessions.
    reasoning_effort: str | None = None
    # true | false | null (default). A field that is ABSENT from the request is left unchanged; an explicit
    # null clears it. Same rule for reasoning_effort.
    thinking: bool | None = None


class AutoBody(BaseModel):
    on: bool = False


class AllowRuleBody(BaseModel):
    """POST /api/pentests/{pid}/autonomy/allow-rule — add (allow=true) or remove (allow=false) a command/scope
    rule id from the pentest's allow-list."""

    rule_id: str
    allow: bool = True


class CommandBody(BaseModel):
    cmd: str
    arg: str | None = None


class RevertBody(BaseModel):
    checkpoint_id: str


class MergeBody(BaseModel):
    session_ids: list[str]
    role: str | None = None  # the merged agent's target role (defaults to the first source's role)
    model: str | None = None
    provider_id: str | None = None


class ActivateBody(BaseModel):
    """POST /api/pentests/{pid}/activate — flip a draft to active (and optionally launch the first stage).
    Runs preflight first and refuses on errors unless `force`; `verify` defaults to True when `launch`."""

    force: bool = False
    confirm_authorization: bool = False  # record the operator's authorization confirmation now
    launch: bool = False
    verify: bool | None = None  # None → defaults to True when launch is True


class SetupStartBody(BaseModel):
    """POST /api/pentests/setup — create a DRAFT engagement and start a guided setup session, OR (when
    `pentest_id` names an existing draft) attach/start a setup session on it (resume / 'Start setup agent')."""

    pentest_id: str | None = None
    mode: str = "pentest"
    name: str | None = None
    runtime: str | None = None  # None → first AVAILABLE runtime (preferring claude)
    model: str | None = None
    provider_id: str | None = None
    seed_text: str | None = None  # becomes the first operator message to the setup agent


class PreflightApplyBody(BaseModel):
    """POST /api/pentests/{pid}/preflight/apply — apply one check's suggested fix.patch."""

    check_id: str
