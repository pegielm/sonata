// Orchestrator mode: the snapshot the backend serves (GET /api/pentests/{pid}/orchestrator), how bus events
// patch it between fetches, and the pure presentation logic — ordering, the auto-proceed countdown, labels,
// which decisions deserve a toast. No React, no I/O.

export type ProposalStatus = "pending" | "approved" | "modified" | "rejected" | "handed_over" | "auto_proceeded";
export type ProposalDecision = "approve" | "modify" | "reject" | "handover" | "auto_proceed";

export interface Proposal {
  id: string;
  role: string;
  brief?: string | null;
  target?: string | null;
  requested_by?: string | null; // session id of the agent that asked (empty for a pipeline stage)
  reason?: string | null;
  created_at?: number | null; // epoch seconds
  status: ProposalStatus | (string & {});
  decided_by?: string | null; // orchestrator | operator | timeout
  decided_at?: number | null;
  decision?: ProposalDecision | (string & {}) | null;
  decision_reason?: string | null;
}

export type QueueKind = "operator_directive" | "spawn_proposal" | "agent_question" | "urgent_record" | "agent_finished";
export interface QueueItem {
  id: string;
  kind: QueueKind | (string & {});
  agent_id?: string | null;
  created_at?: number | null;
  summary?: string | null;
}

export interface DecisionEntry {
  proposal_id: string;
  role?: string | null;
  decision: ProposalDecision | (string & {});
  reason?: string | null;
  decided_by?: string | null;
  created_at?: number | null;
  decided_at?: number | null;
  requested_by?: string | null;
}

export type OrchestratorStatus = "idle" | "busy" | "paused" | "stopped" | "over_budget" | "absent";
export interface OrchestratorSnapshot {
  session_id: string | null;
  enabled: boolean;
  decision_timeout_s: number;
  gates_helpers?: boolean;
  queue: QueueItem[];
  proposals: Proposal[]; // pending only
  decisions: DecisionEntry[]; // most recent last, as served
  state_note: string;
  status?: OrchestratorStatus | (string & {}) | null;
  budget?: { used?: number | null; limit?: number | null } | null;
  held_stages?: string[] | null;
  skipped_stages?: string[] | null;
}

const isObject = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);

/** Validate + normalise a served snapshot. null when the body is not one. */
export function parseSnapshot(body: unknown): OrchestratorSnapshot | null {
  if (!isObject(body) || typeof body.enabled !== "boolean") return null;
  const list = <T>(v: unknown, ok: (x: Record<string, unknown>) => boolean): T[] =>
    Array.isArray(v) ? (v.filter((x) => isObject(x) && ok(x)) as unknown as T[]) : [];
  return {
    session_id: typeof body.session_id === "string" && body.session_id ? body.session_id : null,
    enabled: body.enabled,
    decision_timeout_s: typeof body.decision_timeout_s === "number" ? body.decision_timeout_s : 0,
    gates_helpers: body.gates_helpers === true,
    queue: list<QueueItem>(body.queue, (x) => typeof x.id === "string"),
    proposals: list<Proposal>(body.proposals, (x) => typeof x.id === "string"),
    decisions: list<DecisionEntry>(body.decisions, (x) => typeof x.proposal_id === "string"),
    state_note: typeof body.state_note === "string" ? body.state_note : "",
    status: typeof body.status === "string" ? body.status : null,
    budget: isObject(body.budget) ? (body.budget as OrchestratorSnapshot["budget"]) : null,
    held_stages: Array.isArray(body.held_stages) ? body.held_stages.filter((s): s is string => typeof s === "string") : null,
    skipped_stages: Array.isArray(body.skipped_stages) ? body.skipped_stages.filter((s): s is string => typeof s === "string") : null,
  };
}

// ---------------------------------------------------------------------------------------------------------
// Ordering
// ---------------------------------------------------------------------------------------------------------

/** Drain priority of the orchestrator's queue (lower first) — the backend's own order. */
export const QUEUE_PRIORITY: Record<string, number> = {
  operator_directive: 0, spawn_proposal: 1, agent_question: 1, urgent_record: 2, agent_finished: 3,
};
export const QUEUE_LABEL: Record<string, string> = {
  operator_directive: "Operator directive", spawn_proposal: "Spawn proposal", agent_question: "Agent question",
  urgent_record: "Urgent record", agent_finished: "Agent finished",
};
export const queueLabel = (kind: string): string => QUEUE_LABEL[kind] ?? kind.replace(/_/g, " ");

/** The queue in the order the orchestrator will work through it: by priority, oldest first within one. */
export function orderQueue(items: QueueItem[]): QueueItem[] {
  return items
    .map((item, index) => ({ item, index }))
    .sort((a, b) =>
      (QUEUE_PRIORITY[a.item.kind] ?? 9) - (QUEUE_PRIORITY[b.item.kind] ?? 9) ||
      (a.item.created_at ?? 0) - (b.item.created_at ?? 0) || a.index - b.index)
    .map((x) => x.item);
}

/** Pending proposals, the one that will auto-proceed soonest (the oldest) first. */
export function orderProposals(proposals: Proposal[]): Proposal[] {
  return proposals
    .filter((p) => p.status === "pending")
    .map((p, index) => ({ p, index }))
    .sort((a, b) => (a.p.created_at ?? 0) - (b.p.created_at ?? 0) || a.index - b.index)
    .map((x) => x.p);
}

/** Pending-proposal count per requesting session (for the badge on that agent's map node). */
export function pendingByRequester(proposals: Proposal[]): Map<string, number> {
  const out = new Map<string, number>();
  for (const p of proposals) {
    if (p.status === "pending" && p.requested_by) out.set(p.requested_by, (out.get(p.requested_by) ?? 0) + 1);
  }
  return out;
}

// ---------------------------------------------------------------------------------------------------------
// Auto-proceed countdown
// ---------------------------------------------------------------------------------------------------------

export interface Countdown {
  /** Seconds until the proposal proceeds without a decision; null = it never does (timeout 0). */
  remaining: number | null;
  due: boolean; // the timeout has passed — it proceeds on the backend's next check
  urgent: boolean; // less than a fifth of the timeout (or 30 s) is left
  label: string;
}

const clock = (seconds: number): string => {
  const s = Math.max(0, Math.ceil(seconds));
  const m = Math.floor(s / 60);
  return m >= 60 ? `${Math.floor(m / 60)} h ${m % 60} min` : `${m}:${String(s % 60).padStart(2, "0")}`;
};

/** The countdown of one pending proposal. `now` is epoch seconds. */
export function countdown(proposal: Pick<Proposal, "created_at">, timeoutS: number, now: number): Countdown {
  if (!(timeoutS > 0)) return { remaining: null, due: false, urgent: false, label: "Waits for a decision" };
  const created = typeof proposal.created_at === "number" ? proposal.created_at : now;
  const remaining = created + timeoutS - now;
  if (remaining <= 0) return { remaining: 0, due: true, urgent: true, label: "Proceeding now" };
  return {
    remaining,
    due: false,
    urgent: remaining <= Math.max(30, timeoutS / 5),
    label: `Proceeds in ${clock(remaining)}`,
  };
}

/** "45 s" / "3 min" / "2 h" since an epoch-seconds stamp. */
export function ageLabel(at: number | null | undefined, now: number): string {
  if (typeof at !== "number") return "";
  const s = Math.max(0, Math.floor(now - at));
  if (s < 60) return `${s} s`;
  if (s < 3600) return `${Math.floor(s / 60)} min`;
  return s < 86400 ? `${Math.floor(s / 3600)} h` : `${Math.floor(s / 86400)} d`;
}

// ---------------------------------------------------------------------------------------------------------
// Labels
// ---------------------------------------------------------------------------------------------------------

export type DecisionTone = "success" | "info" | "danger" | "warning" | "neutral";
const DECISION: Record<string, { label: string; tone: DecisionTone }> = {
  approve: { label: "Approved", tone: "success" },
  approved: { label: "Approved", tone: "success" },
  modify: { label: "Modified", tone: "info" },
  modified: { label: "Modified", tone: "info" },
  reject: { label: "Rejected", tone: "danger" },
  rejected: { label: "Rejected", tone: "danger" },
  handover: { label: "Handed over", tone: "info" },
  handed_over: { label: "Handed over", tone: "info" },
  auto_proceed: { label: "Auto-proceeded", tone: "warning" },
  auto_proceeded: { label: "Auto-proceeded", tone: "warning" },
  pending: { label: "Pending", tone: "neutral" },
};
export const decisionMeta = (decision: string | null | undefined): { label: string; tone: DecisionTone } =>
  DECISION[decision ?? ""] ?? { label: decision ? decision.replace(/_/g, " ") : "Unknown", tone: "neutral" };

export function decidedByLabel(by: string | null | undefined): string {
  if (by === "orchestrator") return "Orchestrator";
  if (by === "operator") return "You";
  if (by === "timeout") return "Timeout";
  return by || "Unknown";
}

const STATUS: Record<string, { label: string; tone: DecisionTone }> = {
  idle: { label: "Idle", tone: "neutral" },
  busy: { label: "Working", tone: "info" },
  paused: { label: "Paused", tone: "warning" },
  stopped: { label: "Stopped", tone: "danger" },
  over_budget: { label: "Over budget", tone: "danger" },
  absent: { label: "Not running", tone: "warning" },
};
/** The orchestrator's status badge. Without a served status it is derived from whether it has a session. */
export function statusMeta(snapshot: Pick<OrchestratorSnapshot, "status" | "session_id" | "queue">): { label: string; tone: DecisionTone } {
  const status = snapshot.status || (snapshot.session_id ? (snapshot.queue.length ? "busy" : "idle") : "absent");
  return STATUS[status] ?? { label: status.replace(/_/g, " "), tone: "neutral" };
}

/** "42% of 200K" style budget use; null when no limit is set or nothing is reported. */
export function budgetUse(budget: OrchestratorSnapshot["budget"]): { used: number; limit: number; pct: number } | null {
  const used = typeof budget?.used === "number" ? budget.used : null;
  const limit = typeof budget?.limit === "number" && budget.limit > 0 ? budget.limit : null;
  if (used === null || limit === null) return null;
  return { used, limit, pct: Math.round((used / limit) * 100) };
}

// ---------------------------------------------------------------------------------------------------------
// Patching the snapshot from bus events
// ---------------------------------------------------------------------------------------------------------

export type OrchestratorEvent =
  | { kind: "orchestrator_proposal"; proposal?: Proposal | null }
  | { kind: "orchestrator_decision"; proposal?: Proposal | null }
  | { kind: "orchestrator_queue"; item_kind?: string; agent_id?: string | null; queue_len?: number }
  | { kind: "orchestrator_state_note"; chars?: number };

const DECISIONS_KEPT = 50;

/** Apply one bus event to a snapshot. Returns the patched snapshot and whether a refetch is still needed —
 *  a proposal / decision event carries everything the UI shows, a queue or state-note event only says that
 *  something changed. The input is never mutated; an event that changes nothing returns the same object. */
export function patchSnapshot(
  snapshot: OrchestratorSnapshot,
  event: OrchestratorEvent,
): { snapshot: OrchestratorSnapshot; refetch: boolean } {
  if (event.kind === "orchestrator_proposal") {
    const p = event.proposal;
    if (!p || typeof p.id !== "string") return { snapshot, refetch: true };
    if (p.status !== "pending") return { snapshot, refetch: true };
    const known = snapshot.proposals.some((x) => x.id === p.id);
    const proposals = known ? snapshot.proposals.map((x) => (x.id === p.id ? p : x)) : [...snapshot.proposals, p];
    // The matching queue item is created with it; its id is not in the event, so the queue is refetched.
    return { snapshot: { ...snapshot, proposals }, refetch: true };
  }
  if (event.kind === "orchestrator_decision") {
    const p = event.proposal;
    if (!p || typeof p.id !== "string") return { snapshot, refetch: true };
    const proposals = snapshot.proposals.filter((x) => x.id !== p.id);
    const logged = snapshot.decisions.some((d) => d.proposal_id === p.id && d.decided_at === p.decided_at);
    const decisions = logged
      ? snapshot.decisions
      : [...snapshot.decisions, {
          proposal_id: p.id, role: p.role, decision: p.decision ?? p.status, reason: p.decision_reason ?? "",
          decided_by: p.decided_by ?? null, created_at: p.created_at ?? null, decided_at: p.decided_at ?? null,
          requested_by: p.requested_by ?? null,
        }].slice(-DECISIONS_KEPT);
    // A modified proposal's logged role may differ from the proposal's, and its queue item is gone: refetch.
    return { snapshot: { ...snapshot, proposals, decisions }, refetch: true };
  }
  return { snapshot, refetch: true };
}

// ---------------------------------------------------------------------------------------------------------
// Toasts for decisions the operator should notice
// ---------------------------------------------------------------------------------------------------------

/** The toast for a decision made by the orchestrator or the timeout that changes what the operator sees:
 *  a rejection, a handover, an auto-proceed on timeout. null for everything else (approvals are routine, and
 *  the operator's own decisions need no announcement). */
export function decisionToast(
  proposal: Proposal,
  nameOf: (sessionId: string) => string | null = () => null,
): { text: string; kind: "info" | "warn" } | null {
  if (proposal.decided_by === "operator") return null;
  const who = proposal.requested_by ? nameOf(proposal.requested_by) : null;
  const what = `${proposal.role}${who ? ` (requested by ${who})` : ""}`;
  const why = (proposal.decision_reason ?? "").trim();
  const reason = why ? `: ${why.length > 140 ? `${why.slice(0, 139)}…` : why}` : "";
  const decision = proposal.decision ?? proposal.status;
  if (decision === "reject" || decision === "rejected") return { text: `Orchestrator rejected ${what}${reason}`, kind: "warn" };
  if (decision === "handover" || decision === "handed_over") return { text: `Orchestrator handed ${what} over to an existing agent${reason}`, kind: "info" };
  if ((decision === "auto_proceed" || decision === "auto_proceeded") && proposal.decided_by === "timeout") {
    return { text: `${what} proceeded without a decision (timeout)`, kind: "warn" };
  }
  return null;
}

/** A sliding-window rate limiter: at most `max` passes per `windowMs`; the rest are counted, and the count
 *  is handed to the next pass so one toast can say "and N more". */
export function createRateLimiter(max: number, windowMs: number) {
  let stamps: number[] = [];
  let suppressed = 0;
  return {
    /** null = suppressed; otherwise how many were suppressed since the last pass. */
    pass(now: number): number | null {
      stamps = stamps.filter((t) => now - t < windowMs);
      if (stamps.length >= max) {
        suppressed++;
        return null;
      }
      stamps.push(now);
      const skipped = suppressed;
      suppressed = 0;
      return skipped;
    },
  };
}

// ---------------------------------------------------------------------------------------------------------
// Helpers (role: "helper") — tactical sub-agents attached to a parent
// ---------------------------------------------------------------------------------------------------------

export const HELPER_ROLE = "helper";
export const isHelper = (s: { role?: string | null }): boolean => s.role === HELPER_ROLE;

/** How many helper satellites a parent shows before they collapse into one "N helpers" node. */
export const HELPER_GROUP_AT = 4;

/** Split a parent's children for the map: ordinary children, helpers shown individually, and the helpers
 *  folded into a group. Helpers fold when there are at least `groupAt` of them and the parent is not
 *  expanded; a helper that needs the operator (pending) is always shown on its own. */
export function splitHelpers<T extends { id: string; role?: string | null; pending?: unknown }>(
  children: T[],
  expanded: boolean,
  groupAt = HELPER_GROUP_AT,
): { agents: T[]; helpers: T[]; grouped: T[] } {
  const agents = children.filter((c) => !isHelper(c));
  const helpers = children.filter(isHelper);
  if (expanded || helpers.length < groupAt) return { agents, helpers, grouped: [] };
  return { agents, helpers: helpers.filter((h) => !!h.pending), grouped: helpers.filter((h) => !h.pending) };
}
