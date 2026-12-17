// Pure logic for the run-analysis features: why an agent ended, the dead-pipeline banner, usage by role,
// finding history, the approvals queue, transcript search, map / tray facets, report issues, loot usage.
// No React, no I/O. Every reader is defensive: the backend fields may be absent.

import type { Finding, Line, Loot, PentestUsage, Session } from "./types";

type Tone = "neutral" | "accent" | "success" | "warning" | "danger" | "info";

// ---------------------------------------------------------------------------------------------------------
// 1. End reason
// ---------------------------------------------------------------------------------------------------------

export type EndReason =
  | "completed" | "stopped" | "paused" | "rate_limit" | "overloaded" | "model_error" | "turn_cap" | "budget"
  | "give_up" | "model_refusal" | "error";

const END_REASON: Record<string, { label: string; tone: Tone; help: string }> = {
  completed: { label: "Completed", tone: "success", help: "The agent finished its task." },
  stopped: { label: "Stopped", tone: "neutral", help: "Stopped by the operator." },
  paused: { label: "Paused", tone: "warning", help: "Paused; it continues when resumed." },
  rate_limit: {
    label: "Rate limited",
    tone: "warning",
    help: "The provider rate-limited the model. Sonata resumes the agent automatically when the limit resets.",
  },
  overloaded: { label: "Provider overloaded", tone: "warning", help: "The provider was overloaded; it can be retried." },
  model_error: { label: "Model error", tone: "danger", help: "The model call failed." },
  turn_cap: { label: "Step limit reached", tone: "warning", help: "The agent used all the steps of its turn." },
  budget: { label: "Budget used up", tone: "warning", help: "A token or time budget stopped the agent. Raise the budget to let it continue." },
  give_up: { label: "Gave up", tone: "warning", help: "The agent concluded it could not make progress." },
  model_refusal: {
    label: "Refused by model safety",
    tone: "danger",
    help:
      "The model provider's safety system refused this agent's turn. Sonata ended the agent instead of retrying " +
      "(the same conversation would be refused again); the rest of the pipeline continued. Review the transcript " +
      "and re-run the stage on another model or with a narrower task if the work is still needed.",
  },
  error: { label: "Error", tone: "danger", help: "The agent ended on an error." },
};

/** The chip for a session's end reason; null when there is none (or the session is running again). */
export function endReasonMeta(s: Pick<Session, "endReason" | "endDetail" | "status">): { label: string; tone: Tone; help: string } | null {
  const reason = s.endReason;
  if (!reason || s.status === "running" || s.status === "waiting_user") return null;
  const meta = END_REASON[reason] ?? { label: reason.replace(/_/g, " "), tone: "neutral" as Tone, help: "" };
  const detail = (s.endDetail ?? "").trim();
  return { ...meta, help: [meta.help, detail].filter(Boolean).join(" ") };
}

/** Seconds to wait before a retry, read from an end detail ("retry-after: 30", "retry after 45s",
 *  "retry in 2 min", "Retry-After=120"). null when the detail names none. */
export function retryAfterSeconds(detail: string | null | undefined): number | null {
  const m = /retry[-_ ]?(?:after|in)\s*[:=]?\s*(\d+(?:\.\d+)?)\s*(ms|s|sec|secs|seconds?|m|min|mins|minutes?)?/i.exec(detail ?? "");
  if (!m) return null;
  const n = Number(m[1]);
  const unit = (m[2] ?? "s").toLowerCase();
  const seconds = unit === "ms" ? n / 1000 : unit.startsWith("m") ? n * 60 : n;
  return Number.isFinite(seconds) && seconds >= 0 ? seconds : null;
}

/** "Retry possible in 0:42" / "Retry possible now": the countdown from when the session ended. When the backend
 *  scheduled the resume itself (a rate-limit back-off: "retry after 3600s - auto-resume at 02:51 …") it reads
 *  "Auto-resume in 1:00:00" / "Resuming now". */
export function retryCountdown(detail: string | null | undefined, endedAt: number | null | undefined, now: number): string | null {
  const wait = retryAfterSeconds(detail);
  if (wait === null) return null;
  const auto = /auto-resume/i.test(detail ?? "");
  const left = Math.ceil((endedAt ?? now) + wait - now);
  if (left <= 0) return auto ? "Resuming now" : "Retry possible now";
  const h = Math.floor(left / 3600);
  const m = Math.floor((left % 3600) / 60);
  const s = String(left % 60).padStart(2, "0");
  const clock = h > 0 ? `${h}:${String(m).padStart(2, "0")}:${s}` : `${m}:${s}`;
  return `${auto ? "Auto-resume in" : "Retry possible in"} ${clock}`;
}

export interface PipelineIdle {
  since: number; // epoch seconds
  reason: string;
}

/** "No agents running for 12 min — every agent hit its step limit". null while something is running. */
export function pipelineIdleText(idle: PipelineIdle | null | undefined, running: number, now: number): string | null {
  if (!idle || running > 0) return null;
  const s = Math.max(0, Math.floor(now - idle.since));
  const dur = s < 90 ? `${s} s` : s < 5400 ? `${Math.round(s / 60)} min` : `${(s / 3600).toFixed(1)} h`;
  return `No agents running for ${dur}${idle.reason.trim() ? ` — ${idle.reason.trim()}` : ""}`;
}

/** The agent to open from the banner: the one that ended most recently for a reason that needs attention. */
export function stalledAgent(sessions: Session[]): Session | null {
  const needs = new Set(["rate_limit", "overloaded", "model_error", "turn_cap", "budget", "give_up", "model_refusal", "error"]);
  const stalled = sessions.filter((s) => !s.closed && (s.kind ?? "agent") === "agent" && (needs.has(s.endReason ?? "") || s.status === "error"));
  return stalled.sort((a, b) => (b.endedAt ?? 0) - (a.endedAt ?? 0))[0] ?? null;
}

// ---------------------------------------------------------------------------------------------------------
// 2. Usage by role
// ---------------------------------------------------------------------------------------------------------

export interface RoleUsage {
  role: string;
  in: number;
  out: number;
  cacheRead: number;
  cost: number | null;
  agents: number;
  tokens: number;
}

const num = (v: unknown): number => (typeof v === "number" && Number.isFinite(v) ? v : 0);

/** Cost / tokens per role, largest first (by cost when any role has one, else by tokens). Uses the served
 *  `by_role` (+ the `orchestrator` / `helpers` buckets) and falls back to summing the per-agent rows. */
export function usageByRole(usage: PentestUsage | null | undefined): RoleUsage[] {
  if (!usage) return [];
  const rows = new Map<string, RoleUsage>();
  const add = (role: string, b: Record<string, unknown>, agents?: number) => {
    const cur = rows.get(role) ?? { role, in: 0, out: 0, cacheRead: 0, cost: null, agents: 0, tokens: 0 };
    cur.in += num(b.in);
    cur.out += num(b.out);
    cur.cacheRead += num(b.cache_read);
    if (typeof b.cost_usd === "number") cur.cost = (cur.cost ?? 0) + b.cost_usd;
    cur.agents += agents ?? num(b.agents);
    cur.tokens = cur.in + cur.out;
    rows.set(role, cur);
  };
  if (usage.by_role && Object.keys(usage.by_role).length) {
    for (const [role, bucket] of Object.entries(usage.by_role)) if (bucket) add(role || "other", bucket as Record<string, unknown>);
  } else {
    for (const a of usage.agents) add(a.role || "other", a as unknown as Record<string, unknown>, 1);
  }
  for (const key of ["orchestrator", "helpers"] as const) {
    const bucket = usage[key];
    if (bucket && !rows.has(key === "helpers" ? "helper" : key)) add(key === "helpers" ? "helper" : key, bucket as Record<string, unknown>);
  }
  const byCost = [...rows.values()].some((r) => (r.cost ?? 0) > 0);
  return [...rows.values()]
    .filter((r) => r.tokens > 0 || (r.cost ?? 0) > 0)
    .sort((a, b) => (byCost ? (b.cost ?? 0) - (a.cost ?? 0) : 0) || b.tokens - a.tokens || a.role.localeCompare(b.role));
}

/** Cache-hit ratio 0–1: the served value, else cache reads over input tokens. null when unknown. */
export function cacheHitRatio(usage: PentestUsage | null | undefined): number | null {
  if (!usage) return null;
  if (typeof usage.cache_hit_ratio === "number") return Math.max(0, Math.min(1, usage.cache_hit_ratio));
  const read = usage.tokens.cache_read;
  return typeof read === "number" && usage.tokens.in > 0 ? Math.max(0, Math.min(1, read / usage.tokens.in)) : null;
}

export type AgentSort = "cost" | "tokens" | "role" | "status" | "name";
type AgentRow = PentestUsage["agents"][number];
const STATE_RANK: Record<string, number> = { exhausted: 0, "wrap-up": 1, ok: 2 };

/** The per-agent table: optionally one role only, sorted; ties fall back to tokens then name. */
export function sortAgentUsage(agents: AgentRow[], sort: AgentSort, descending = true, role: string | null = null): AgentRow[] {
  const dir = descending ? -1 : 1;
  const tokens = (a: AgentRow) => a.in + a.out;
  const name = (a: AgentRow) => a.name || a.session_id;
  const key: Record<AgentSort, (a: AgentRow, b: AgentRow) => number> = {
    cost: (a, b) => dir * ((a.cost_usd ?? -1) - (b.cost_usd ?? -1)),
    tokens: (a, b) => dir * (tokens(a) - tokens(b)),
    role: (a, b) => dir * (a.role ?? "").localeCompare(b.role ?? ""), // ascending = A→Z
    status: (a, b) => -dir * ((STATE_RANK[a.state] ?? 3) - (STATE_RANK[b.state] ?? 3)),
    name: (a, b) => dir * name(a).localeCompare(name(b)),
  };
  return agents
    .filter((a) => role === null || (a.role || "other") === role)
    .map((a, i) => ({ a, i }))
    .sort((x, y) => key[sort](x.a, y.a) || tokens(y.a) - tokens(x.a) || name(x.a).localeCompare(name(y.a)) || x.i - y.i)
    .map((x) => x.a);
}

// ---------------------------------------------------------------------------------------------------------
// 3. Findings: validation history, status timeline, grouping
// ---------------------------------------------------------------------------------------------------------

export interface TimelineStep {
  at: string | number | null;
  status: string; // open | needs-info | validated | refuted | …
  by: string | null;
  note: string;
}

/** A finding's status timeline: reported → each validation / retest in order. */
export function findingTimeline(f: Finding): TimelineStep[] {
  const steps: TimelineStep[] = [{ at: f.created_at ?? null, status: "open", by: f.source_role ?? null, note: "Reported" }];
  for (const v of f.validations ?? []) {
    steps.push({ at: v.at ?? v.when ?? null, status: (v.verdict || "needs-info").toLowerCase(), by: v.by ?? v.who ?? v.session_id ?? null, note: v.evidence ?? v.notes ?? "" });
  }
  for (const r of f.retest_history ?? []) steps.push({ at: r.at, status: `retest: ${r.verdict}`, by: r.session_id ?? null, note: r.notes ?? "" });
  const time = (s: TimelineStep) => (typeof s.at === "number" ? s.at * 1000 : s.at ? Date.parse(s.at) || 0 : 0);
  const sorted = steps.map((s, i) => ({ s, i })).sort((a, b) => (time(a.s) && time(b.s) ? time(a.s) - time(b.s) : 0) || a.i - b.i).map((x) => x.s);
  const last = sorted[sorted.length - 1];
  const current = (f.status || "open").toLowerCase();
  if (last.status !== current && !last.status.startsWith("retest")) sorted.push({ at: null, status: current, by: null, note: "Current status" });
  return sorted;
}

export type FindingGroupBy = "none" | "status" | "severity" | "target";
const SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"];
const STATUS_ORDER = ["validated", "open", "needs-info", "refuted", "duplicate"];

export const findingTarget = (f: Finding): string => {
  const explicit = (f.target ?? "").trim();
  if (explicit) return explicit;
  const m = /^[a-z][a-z0-9+.-]*:\/\/[^/\s]+/i.exec((f.location ?? "").trim());
  return m ? m[0] : "";
};

/** Group findings for the list. Groups come in a fixed, meaningful order; unknown values go last. */
export function groupFindings(findings: Finding[], by: FindingGroupBy): { key: string; label: string; findings: Finding[] }[] {
  if (by === "none") return [{ key: "all", label: "", findings }];
  const keyOf = (f: Finding) =>
    by === "status" ? (f.status || "open").toLowerCase() : by === "severity" ? (f.severity || "info").toLowerCase() : findingTarget(f);
  const order = by === "status" ? STATUS_ORDER : by === "severity" ? SEVERITY_ORDER : [];
  const groups = new Map<string, Finding[]>();
  for (const f of findings) groups.set(keyOf(f), [...(groups.get(keyOf(f)) ?? []), f]);
  const rank = (k: string) => (order.indexOf(k) < 0 ? order.length : order.indexOf(k));
  return [...groups]
    .sort((a, b) => rank(a[0]) - rank(b[0]) || (a[0] === "" ? 1 : b[0] === "" ? -1 : a[0].localeCompare(b[0])))
    .map(([key, list]) => ({ key, label: key ? key.charAt(0).toUpperCase() + key.slice(1) : by === "target" ? "No target recorded" : "Unknown", findings: list }));
}

// ---------------------------------------------------------------------------------------------------------
// 5. Approvals queue
// ---------------------------------------------------------------------------------------------------------

export interface Approval {
  id: string; // the permission request id
  sessionId: string;
  agent: string;
  role: string | null;
  tool: string;
  input: Record<string, unknown> | null;
  reason: string;
  ruleId: string | null;
  rule: string | null;
  createdAt: number | null; // epoch seconds
  allowlistable: boolean; // the backend accepts "always allow" for this rule (unknown → true)
  shell: string | null; // the shell the command would run in, when the request says
}

/** Every pending approval of a pentest, oldest first (the one that has waited longest on top). */
export function approvalQueue(sessions: Session[], pentestId: string | null): Approval[] {
  const out: Approval[] = [];
  for (const s of sessions) {
    if (s.pentestId !== pentestId || s.closed) continue;
    for (const a of s.approvals ?? []) {
      out.push({
        id: a.id, sessionId: s.id, agent: s.name, role: s.role ?? null, tool: a.tool || "tool", input: a.input ?? null,
        reason: a.reason ?? "", ruleId: a.rule_id ?? null, rule: a.rule ?? null, createdAt: a.created_at ?? null, shell: a.shell ?? null,
        allowlistable: a.allowlistable !== false,
      });
    }
  }
  return out
    .map((a, i) => ({ a, i }))
    .sort((x, y) => (x.a.createdAt ?? Infinity) - (y.a.createdAt ?? Infinity) || x.i - y.i)
    .map((x) => x.a);
}

/** The approvals the same rule fired for (for "approve all with this rule"). An approval without a rule id
 *  only matches itself. */
export const sameRule = (queue: Approval[], approval: Approval): Approval[] =>
  approval.ruleId ? queue.filter((a) => a.ruleId === approval.ruleId) : [approval];

/** The command / request an approval is about, as one string for the expanded view. */
export function approvalDetail(a: Pick<Approval, "input">): string {
  const input = a.input;
  if (!input) return "";
  const command = input.command ?? input.cmd;
  if (typeof command === "string" && Object.keys(input).length <= 2) return command;
  return JSON.stringify(input, null, 2);
}

export function waitLabel(createdAt: number | null, now: number): string {
  if (createdAt === null) return "";
  const s = Math.max(0, Math.floor(now - createdAt));
  if (s < 60) return `${s} s`;
  return s < 3600 ? `${Math.floor(s / 60)} min` : `${Math.floor(s / 3600)} h ${Math.floor((s % 3600) / 60)} min`;
}

// ---------------------------------------------------------------------------------------------------------
// 6. Transcript search and error navigation
// ---------------------------------------------------------------------------------------------------------

/** The ids of the lines that contain `query` (case-insensitive), in order. Searches the visible text, the
 *  tool name and — for tool calls — the command / arguments. An empty query matches nothing. */
export function searchLines(lines: Line[], query: string): number[] {
  const needle = query.trim().toLowerCase();
  if (!needle) return [];
  const out: number[] = [];
  for (const l of lines) {
    let hay = l.text;
    if (l.toolName) hay += `\n${l.toolName}`;
    if (l.tone === "tool" && l.input) hay += `\n${JSON.stringify(l.input)}`;
    if (hay.toLowerCase().includes(needle)) out.push(l.id);
  }
  return out;
}

export const isErrorLine = (l: Line): boolean =>
  l.tone === "error" || l.isError === true || (typeof l.exitCode === "number" && l.exitCode !== 0);

/** Step through a list of line ids: the next (or previous) one after `current`, wrapping around. With no
 *  current position "next" starts at the first and "previous" at the last. null when the list is empty. */
export function stepThrough(ids: number[], current: number | null, direction: 1 | -1): number | null {
  if (!ids.length) return null;
  const at = current === null ? -1 : ids.indexOf(current);
  if (at < 0) {
    if (current === null) return direction === 1 ? ids[0] : ids[ids.length - 1];
    // The current line is not a match (the query changed): go to the nearest one in that direction.
    const next = direction === 1 ? ids.find((id) => id > current) : [...ids].reverse().find((id) => id < current);
    return next ?? (direction === 1 ? ids[0] : ids[ids.length - 1]);
  }
  return ids[(at + direction + ids.length) % ids.length];
}

/** Drop the oldest lines once a session holds more than `cap` (+ `slack`, so trimming is not per line).
 *  Returns how many to remove from the front; 0 = leave it. */
export function trimCount(length: number, cap: number, slack = Math.ceil(cap / 10)): number {
  return length > cap + slack ? length - cap : 0;
}

// ---------------------------------------------------------------------------------------------------------
// 7. Map / tray at scale
// ---------------------------------------------------------------------------------------------------------

export interface AgentFacets {
  query: string;
  roles: ReadonlySet<string>; // empty = every role
  statuses: ReadonlySet<string>; // empty = every status
}
export const NO_FACETS: AgentFacets = { query: "", roles: new Set(), statuses: new Set() };

/** The status a session is filed under in the facets (a pending request counts as waiting). */
export const facetStatus = (s: Session): string => (s.closed ? "stopped" : s.pending || s.approvals?.length ? "waiting_user" : s.status);

export function matchesFacets(s: Session, f: AgentFacets): boolean {
  const q = f.query.trim().toLowerCase();
  if (q && !s.name.toLowerCase().includes(q) && !(s.role ?? "").toLowerCase().includes(q)) return false;
  if (f.roles.size && !f.roles.has(s.role || "agent")) return false;
  return !f.statuses.size || f.statuses.has(facetStatus(s));
}
export const facetsActive = (f: AgentFacets): boolean => !!f.query.trim() || f.roles.size > 0 || f.statuses.size > 0;

/** Count per role and per status, most frequent first — the facet chips and the summary line. */
export function facetCounts(sessions: Session[]): { roles: [string, number][]; statuses: [string, number][] } {
  const roles = new Map<string, number>();
  const statuses = new Map<string, number>();
  for (const s of sessions) {
    roles.set(s.role || "agent", (roles.get(s.role || "agent") ?? 0) + 1);
    statuses.set(facetStatus(s), (statuses.get(facetStatus(s)) ?? 0) + 1);
  }
  const sorted = (m: Map<string, number>) => [...m].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
  return { roles: sorted(roles), statuses: sorted(statuses) };
}

const FINISHED = new Set(["done", "stopped", "error"]);
const isFinished = (s: Session): boolean => !!s.closed || FINISHED.has(s.status);

/** Subtrees that are entirely finished, for "collapse finished": maps the id of each finished agent whose
 *  descendants are all finished too (and which has some) to the ids hidden under it. A finished subtree
 *  inside another is folded into the outermost one. */
export function finishedSubtrees(sessions: Session[]): Map<string, string[]> {
  const kids = new Map<string, Session[]>();
  const ids = new Set(sessions.map((s) => s.id));
  for (const s of sessions) if (s.parentId && ids.has(s.parentId)) kids.set(s.parentId, [...(kids.get(s.parentId) ?? []), s]);
  const allDone = new Map<string, boolean>();
  const below = (id: string, seen = new Set<string>()): string[] =>
    (kids.get(id) ?? []).flatMap((k) => (seen.has(k.id) ? [] : (seen.add(k.id), [k.id, ...below(k.id, seen)])));
  const done = (s: Session, seen = new Set<string>()): boolean => {
    if (allDone.has(s.id)) return allDone.get(s.id)!;
    if (seen.has(s.id)) return true;
    seen.add(s.id);
    const ok = isFinished(s) && (kids.get(s.id) ?? []).every((k) => done(k, seen));
    allDone.set(s.id, ok);
    return ok;
  };
  const byId = new Map(sessions.map((s) => [s.id, s]));
  const out = new Map<string, string[]>();
  for (const s of sessions) {
    if (!done(s) || !(kids.get(s.id) ?? []).length) continue;
    const parent = s.parentId ? byId.get(s.parentId) : undefined;
    if (parent && done(parent)) continue; // folded into an outer finished subtree
    out.set(s.id, below(s.id));
  }
  return out;
}

// ---------------------------------------------------------------------------------------------------------
// 8. Report issues  ·  9. Loot usage
// ---------------------------------------------------------------------------------------------------------

export interface ReportIssue {
  kind: "loot_value" | "missing_evidence" | "unlinked_finding" | (string & {});
  loot_id?: string | null;
  finding_id?: string | null;
  section?: string | null;
  detail?: string | null;
}
export const REPORT_ISSUE: Record<string, { label: string; tone: Tone; help: string }> = {
  loot_value: { label: "Secret in the report", tone: "danger", help: "A captured credential or secret appears in the report text." },
  missing_evidence: { label: "Missing evidence", tone: "warning", help: "A finding in the report has no evidence attached." },
  unlinked_finding: { label: "Unlinked finding", tone: "warning", help: "A validated finding is not referenced by the report." },
};
export const reportIssueMeta = (kind: string) => REPORT_ISSUE[kind] ?? { label: kind.replace(/_/g, " "), tone: "neutral" as Tone, help: "" };

/** Issues with the most serious kind first; within a kind, in the order served. */
export function orderReportIssues(issues: ReportIssue[]): ReportIssue[] {
  const rank = (k: string) => (k === "loot_value" ? 0 : k === "missing_evidence" ? 1 : k === "unlinked_finding" ? 2 : 3);
  return issues.map((issue, i) => ({ issue, i })).sort((a, b) => rank(a.issue.kind) - rank(b.issue.kind) || a.i - b.i).map((x) => x.issue);
}

export interface LootUse {
  sessionId: string;
  note: string;
  at: string | number | null;
}
/** Who actually used a loot value, and how: the backend's `uses` ({session_id, how, at}). `used_by` is read
 *  only for an older backend that has no `uses` at all — once `uses` (or `listed_by_legacy`) is present the
 *  old inflated list is never shown. */
export function lootUses(entry: Pick<Loot, "used_by" | "uses">): LootUse[] {
  const record = entry as unknown as Record<string, unknown>;
  const modern = Array.isArray(entry.uses) || "listed_by_legacy" in record;
  const out: LootUse[] = [];
  for (const u of ((modern ? entry.uses : entry.used_by) ?? []) as unknown[]) {
    if (typeof u === "string") out.push({ sessionId: u, note: "", at: null });
    else if (u && typeof u === "object") {
      const r = u as Record<string, unknown>;
      const id = r.session_id;
      if (typeof id === "string" && id) {
        const note = r.how ?? r.note;
        out.push({ sessionId: id, note: typeof note === "string" ? note : "", at: (r.at ?? null) as string | number | null });
      }
    }
  }
  return out;
}
