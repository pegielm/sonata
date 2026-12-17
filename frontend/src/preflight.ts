// Guided setup + preflight: the wire types of the preflight endpoints and the pure helpers behind the Checks
// list, the readiness footer, the "changed by setup agent" highlight and its undo stack. No React, no fetch.

export type PreflightLevel = "error" | "warn" | "info" | "ok";
export type PreflightArea =
  | "targets"
  | "scope"
  | "workspace"
  | "pipeline"
  | "runtimes"
  | "limits"
  | "autonomy"
  | "isolation"
  | "target-lifecycle"
  | "access";

export interface PreflightFix {
  label: string;
  patch: Record<string, unknown>;
}

export interface PreflightCheck {
  id: string;
  level: PreflightLevel | (string & {});
  area: PreflightArea | (string & {});
  title: string;
  detail: string;
  field: string | null;
  fix: PreflightFix | null;
}

export interface PreflightSummary {
  errors: number;
  warnings: number;
  infos: number;
  ready: boolean;
  // Live verification (absent on a backend without it — every read is guarded).
  verified?: boolean; // a full live verification passed recently
  verified_at?: number | string | null; // epoch seconds or an ISO timestamp
  authorization_prompt?: string; // GET /api/pentests/{id}/preflight: the sentence the operator confirms
  authorization_confirmed_at?: number | null;
}

export interface PreflightResult {
  checks: PreflightCheck[];
  summary: PreflightSummary;
}

// ---------------------------------------------------------------------------------------------------------
// Grouping + sorting
// ---------------------------------------------------------------------------------------------------------

export const AREA_ORDER: string[] = [
  "targets", "scope", "access", "workspace", "pipeline", "runtimes", "limits", "autonomy", "isolation", "target-lifecycle",
];
export const AREA_LABEL: Record<string, string> = {
  targets: "Targets",
  scope: "Scope",
  access: "Access",
  workspace: "Workspace",
  pipeline: "Pipeline",
  runtimes: "Model connections",
  limits: "Limits",
  autonomy: "Autonomy",
  isolation: "Isolation",
  "target-lifecycle": "Managed target",
};
/** The areas a live verification run adds rows to (shown as busy while it runs). */
export const VERIFY_AREAS: string[] = ["runtimes", "pipeline", "target-lifecycle", "isolation", "workspace"];

const LEVEL_RANK: Record<string, number> = { error: 0, warn: 1, info: 2, ok: 3 };
export const levelRank = (level: string): number => LEVEL_RANK[level] ?? 2;

export function areaLabel(area: string): string {
  if (AREA_LABEL[area]) return AREA_LABEL[area];
  const text = area.replace(/[-_]+/g, " ").trim();
  return text ? text[0].toUpperCase() + text.slice(1) : "Other";
}

export interface CheckGroup {
  area: string;
  label: string;
  checks: PreflightCheck[]; // most severe first, original order within a level
  counts: Record<PreflightLevel, number>;
  worst: PreflightLevel;
}

const normLevel = (level: string): PreflightLevel =>
  level === "error" || level === "warn" || level === "ok" ? level : "info";

/** Group checks by area. Groups with errors come first, then warnings, then the fixed area order; inside a
 *  group the most severe rows lead. */
export function groupChecks(checks: PreflightCheck[]): CheckGroup[] {
  const byArea = new Map<string, PreflightCheck[]>();
  for (const check of checks) {
    const area = check.area || "other";
    (byArea.get(area) ?? byArea.set(area, []).get(area)!).push(check);
  }
  const areaRank = (area: string) => {
    const i = AREA_ORDER.indexOf(area);
    return i < 0 ? AREA_ORDER.length : i;
  };
  const groups: CheckGroup[] = [...byArea.entries()].map(([area, rows]) => {
    const counts: Record<PreflightLevel, number> = { error: 0, warn: 0, info: 0, ok: 0 };
    rows.forEach((row) => counts[normLevel(row.level)]++);
    const sorted = rows
      .map((row, index) => ({ row, index }))
      .sort((a, b) => levelRank(a.row.level) - levelRank(b.row.level) || a.index - b.index)
      .map(({ row }) => row);
    const worst: PreflightLevel = counts.error ? "error" : counts.warn ? "warn" : counts.info ? "info" : "ok";
    return { area, label: areaLabel(area), checks: sorted, counts, worst };
  });
  return groups.sort(
    (a, b) => levelRank(a.worst) - levelRank(b.worst) || areaRank(a.area) - areaRank(b.area) || a.area.localeCompare(b.area),
  );
}

/** Count the levels of a check list (used when a response carries checks but no summary, e.g. a 409). */
export function summarizeChecks(checks: PreflightCheck[]): PreflightSummary {
  let errors = 0, warnings = 0, infos = 0;
  for (const check of checks) {
    if (check.level === "error") errors++;
    else if (check.level === "warn") warnings++;
    else if (check.level !== "ok") infos++;
  }
  return { errors, warnings, infos, ready: errors === 0 };
}

const isObject = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);

/** Read `{checks, summary}` out of a response body. null when the body is not a preflight result. */
export function parsePreflight(body: unknown): PreflightResult | null {
  if (!isObject(body) || !Array.isArray(body.checks)) return null;
  const checks = body.checks.filter(
    (row): row is PreflightCheck => isObject(row) && typeof row.id === "string" && typeof row.title === "string",
  ).map((row) => ({
    ...row,
    level: typeof row.level === "string" ? row.level : "info",
    area: typeof row.area === "string" ? row.area : "other",
    detail: typeof row.detail === "string" ? row.detail : "",
    field: typeof row.field === "string" && row.field ? row.field : null,
    fix: isObject(row.fix) && typeof row.fix.label === "string" ? (row.fix as PreflightFix) : null,
  }));
  const counted = summarizeChecks(checks);
  const raw = isObject(body.summary) ? body.summary : {};
  const num = (key: string, fallback: number) => (typeof raw[key] === "number" ? (raw[key] as number) : fallback);
  const summary: PreflightSummary = {
    errors: num("errors", counted.errors),
    warnings: num("warnings", counted.warnings),
    infos: num("infos", counted.infos),
    ready: typeof raw.ready === "boolean" ? raw.ready : counted.ready,
  };
  if (typeof raw.verified === "boolean") summary.verified = raw.verified;
  if (typeof raw.verified_at === "number" || typeof raw.verified_at === "string" || raw.verified_at === null) {
    summary.verified_at = raw.verified_at as number | string | null;
  }
  if (typeof raw.authorization_prompt === "string") summary.authorization_prompt = raw.authorization_prompt;
  if (typeof raw.authorization_confirmed_at === "number" || raw.authorization_confirmed_at === null) {
    summary.authorization_confirmed_at = raw.authorization_confirmed_at as number | null;
  }
  return { checks, summary };
}

// ---------------------------------------------------------------------------------------------------------
// Authorization confirmation (the footer's start flow)
// ---------------------------------------------------------------------------------------------------------

/** The sentence the operator confirms; the backend's own text when it sent one, else built locally. */
export function authorizationSentence(
  p: { targets?: string[] | null; target_address?: string | null; working_dir?: string | null; scope?: string | null },
  fromBackend?: string | null,
): string {
  if (fromBackend) return fromBackend;
  const targets = (p.targets?.length ? p.targets : p.target_address ? [p.target_address] : []).filter(Boolean);
  const what: string[] = [];
  if (targets.length) what.push(`target(s) ${targets.join(", ")}`);
  if ((p.working_dir ?? "").trim()) what.push(`source in ${p.working_dir}`);
  const scope = (p.scope ?? "").trim();
  return `Confirm you are AUTHORIZED to test: ${what.join("; ") || "(nothing configured yet)"}, within this scope: ${scope ? scope.slice(0, 600) : "(no scope text set)"}. (yes/no)`;
}

/** A draft without a recorded confirmation must be confirmed before it can start. */
export const needsAuthorization = (p: { authorization_confirmed_at?: number | null }): boolean => !p.authorization_confirmed_at;

/** The primary footer button's label for the current phase. */
export function startButtonLabel(phase: string | null, needsAuth: boolean): string {
  if (phase === "verifying") return "Verifying connections…";
  if (phase === "starting") return "Starting…";
  return needsAuth ? "Confirm authorization and start" : "Start engagement";
}

// ---------------------------------------------------------------------------------------------------------
// Readiness + verification text
// ---------------------------------------------------------------------------------------------------------

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

export type ReadinessTone = "danger" | "warning" | "success" | "neutral";

/** The footer's one-line state: "3 errors to resolve" · "Ready — 2 warnings accepted?" · "Ready". */
export function readinessText(summary: PreflightSummary | null | undefined): { text: string; tone: ReadinessTone } {
  if (!summary) return { text: "Checks have not run", tone: "neutral" };
  if (summary.errors > 0) return { text: `${plural(summary.errors, "error")} to resolve`, tone: "danger" };
  if (summary.warnings > 0) return { text: `Ready — ${plural(summary.warnings, "warning")} accepted?`, tone: "warning" };
  return { text: "Ready", tone: "success" };
}

/** "N errors · N warnings" chips for a header. Zero counts are left out; nothing left = all passed. */
export function summaryChips(summary: PreflightSummary): { text: string; tone: ReadinessTone }[] {
  const chips: { text: string; tone: ReadinessTone }[] = [];
  if (summary.errors > 0) chips.push({ text: plural(summary.errors, "error"), tone: "danger" });
  if (summary.warnings > 0) chips.push({ text: plural(summary.warnings, "warning"), tone: "warning" });
  if (!chips.length) chips.push({ text: "All checks passed", tone: "success" });
  return chips;
}

/** "Verified 2 min ago" / "Not verified". null when the backend does not report verification at all. */
export function verifiedLabel(summary: PreflightSummary | null | undefined, now = Date.now()): { text: string; verified: boolean } | null {
  if (!summary || typeof summary.verified !== "boolean") return null;
  if (!summary.verified) return { text: "Not verified", verified: false };
  const raw = summary.verified_at;
  const at = typeof raw === "number" ? (raw > 1e11 ? raw / 1000 : raw) : typeof raw === "string" ? Date.parse(raw) / 1000 : NaN;
  if (!Number.isFinite(at)) return { text: "Verified", verified: true };
  const s = Math.max(0, Math.floor(now / 1000 - at));
  const ago = s < 60 ? "just now" : s < 3600 ? `${Math.floor(s / 60)} min ago` : s < 86400 ? `${Math.floor(s / 3600)} h ago` : `${Math.floor(s / 86400)} d ago`;
  return { text: `Verified ${ago}`, verified: true };
}

// ---------------------------------------------------------------------------------------------------------
// Live verification per pipeline seat
// ---------------------------------------------------------------------------------------------------------

export type SeatVerification = "ok" | "failed" | "unverified";

/** Is this a row produced by live verification? The backend prefixes those ids with "verify." (e.g.
 *  "verify.runtime:claude:default", "verify.mcp:burp", "verify.target"). */
export const isLiveCheck = (check: PreflightCheck): boolean => /^(live|verify|verified)([:._/-]|$)/i.test(check.id);

/** The verification state of one seat, read from the live row of its runtime + model
 *  ("verify.runtime:<runtime>:<model|default>"), falling back to live rows that mention its model.
 *  "unverified" until a verification run has produced live rows. */
export function seatVerification(
  result: PreflightResult | null | undefined,
  seat: { runtime?: string | null; provider_id?: string | null; model?: string | null },
): SeatVerification {
  if (!result) return "unverified";
  const live = result.checks.filter((c) => isLiveCheck(c) && (c.area === "runtimes" || c.area === "pipeline"));
  if (!live.length) return "unverified";
  const runtime = (seat.runtime || "claude").toLowerCase();
  const model = (seat.model || "").toLowerCase();
  const exactId = `verify.runtime:${runtime}:${model || "default"}`;
  let mine = live.filter((c) => c.id.toLowerCase() === exactId);
  if (!mine.length && model) {
    mine = live.filter((c) => `${c.id} ${c.title} ${c.detail} ${c.field ?? ""}`.toLowerCase().includes(model));
  }
  if (mine.some((c) => c.level === "error")) return "failed";
  if (mine.length) return "ok";
  // No row names this seat: only claim it when the whole verification passed.
  return result.summary.verified === true ? "ok" : "unverified";
}

// ---------------------------------------------------------------------------------------------------------
// Summary groups: which group of the Summary tab a pentest field / check belongs to
// ---------------------------------------------------------------------------------------------------------

export type SummaryGroup =
  | "engagement" | "targets" | "scope" | "workspace" | "pipeline" | "autonomy" | "limits" | "isolation" | "target";

const FIELD_GROUP: Record<string, SummaryGroup> = {
  name: "engagement", mode: "engagement", product: "engagement", objective: "engagement", depth: "engagement", flag_format: "engagement",
  flag_gate: "engagement",
  targets: "targets", target_address: "targets", target_type: "targets", access_notes: "targets",
  scope: "scope",
  working_dir: "workspace",
  agents: "pipeline", skeptic: "pipeline", gap_fill: "pipeline",
  autonomy: "autonomy", standing_instructions: "autonomy", auto_approve_risky: "autonomy",
  auto_approve_out_of_scope: "autonomy", auto_answer_questions: "autonomy",
  http_write_policy: "autonomy", allow_internet_research: "autonomy", watchdog: "autonomy", stall_timeout_s: "autonomy",
  auto_launch_cap: "autonomy", auto_proceed: "autonomy",
  orchestrator_mode: "autonomy", orchestrator_decision_timeout_s: "autonomy", orchestrator_token_budget: "autonomy",
  orchestrator_gates_helpers: "autonomy",
  helper_token_budget: "limits", helper_max_steps: "limits", helper_max_active: "limits", helper_max_total: "limits",
  max_agents: "limits", max_spawn_depth: "limits", max_concurrent: "limits", spawn_delay_s: "limits", token_budget: "limits",
  agent_token_budget: "limits", time_budget_min: "limits", max_turns: "limits", noise_profile: "limits",
  sandbox: "isolation", sandbox_image: "isolation", sandbox_network: "isolation", sandbox_strict: "isolation",
  sandbox_readonly_root: "isolation", sandbox_full_control: "isolation",
  target_start_cmd: "target", target_stop_cmd: "target", target_cwd: "target", target_health_url: "target",
  target_health_tcp: "target", target_ready_timeout: "target", target_env: "target",
};
const AREA_GROUP: Record<string, SummaryGroup> = {
  targets: "targets", scope: "scope", access: "targets", workspace: "workspace", pipeline: "pipeline",
  runtimes: "pipeline", limits: "limits", autonomy: "autonomy", isolation: "isolation", "target-lifecycle": "target",
};

/** The Summary group for a pentest field name ("agents[2].model" and "agents.0.model" both → pipeline). */
export function fieldGroup(field: string | null | undefined): SummaryGroup | null {
  if (!field) return null;
  const root = field.split(/[.[]/, 1)[0];
  return FIELD_GROUP[root] ?? null;
}

/** The Summary group a check concerns: its field when known, else its area. */
export function checkGroup(check: Pick<PreflightCheck, "field" | "area">): SummaryGroup | null {
  return fieldGroup(check.field) ?? AREA_GROUP[check.area] ?? null;
}

// ---------------------------------------------------------------------------------------------------------
// Setup-agent patches: highlight diff + undo stack
// ---------------------------------------------------------------------------------------------------------

const same = (a: unknown, b: unknown) => JSON.stringify(a ?? null) === JSON.stringify(b ?? null);

/** What a patch really changes against the current record: the changed field names and their previous
 *  values (null = the field was unset). Keys whose value is already current are dropped. */
export function patchDiff(
  before: Record<string, unknown> | null | undefined,
  patch: Record<string, unknown> | null | undefined,
): { fields: string[]; previous: Record<string, unknown> } {
  const fields: string[] = [];
  const previous: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(patch ?? {})) {
    if (key === "id") continue;
    const old = before ? before[key] : undefined;
    if (same(old, value)) continue;
    fields.push(key);
    previous[key] = old === undefined ? null : old;
  }
  return { fields, previous };
}

export interface SetupChange {
  id: number;
  reason: string;
  fields: string[];
  previous: Record<string, unknown>; // the values to PUT back on undo
  at: number; // epoch ms
}

export const UNDO_LIMIT = 10;

/** Push a change, keeping only the most recent `limit`. An empty change (nothing differed) is not stored. */
export function pushChange(stack: SetupChange[], change: SetupChange, limit = UNDO_LIMIT): SetupChange[] {
  if (!change.fields.length) return stack;
  return [...stack, change].slice(-limit);
}

/** Take the most recent change off the stack. */
export function popChange(stack: SetupChange[]): { change: SetupChange | null; rest: SetupChange[] } {
  if (!stack.length) return { change: null, rest: stack };
  return { change: stack[stack.length - 1], rest: stack.slice(0, -1) };
}
