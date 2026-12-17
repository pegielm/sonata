import { useSyncExternalStore } from "react";
import { store } from "./store";
import { confirmWithOption, toast } from "./toast";
import { activeDescendants, announceExpectation, announceOutcome, type AnnounceOutcome } from "./agentInfo";
import { parsePreflight, type PreflightCheck, type PreflightResult } from "./preflight";
import type {
  AgentBlueprint,
  AgentEvent,
  Checkpoint,
  DataEntry,
  Finding,
  Loot,
  McpServer,
  McpTestResult,
  Pentest,
  PentestAgent,
} from "./types";

let socket: WebSocket | null = null;

// ---- Durable transcript hydration (ADR-042) ----
// The live UI is a fold of the AgentEvent stream; on (re)connect / pentest-open we replay the PERSISTED
// transcript to rebuild it exactly. While a hydrate is in flight we BUFFER live WS frames, then flush them
// once the replay has advanced the dedup cursor — so merging "replayed history" with "new live" is gap-free
// (nothing lost in the fetch window) and never doubles a line (the cursor drops what the transcript covered).
let hydrating = true; // start buffering before the first frame — the active pentest is hydrated on load
let preBuffer: AgentEvent[] = [];
const hydrated = new Set<string>(); // pentests already replayed this page-session
const hydratingNow = new Set<string>(); // in-flight guard (no double-hydrating one pentest)

export function connectWS() {
  // Idempotent: avoid a second socket (e.g. React StrictMode double-mount),
  // which would otherwise duplicate every event into the terminals.
  if (socket && socket.readyState <= WebSocket.OPEN) return;
  const proto = location.protocol === "https:" ? "wss" : "ws";
  socket = new WebSocket(`${proto}://${location.host}/ws`);
  socket.onmessage = (e) => {
    try {
      // The server batches a burst of events into one frame (a JSON array); a lone event is still an object.
      const parsed = JSON.parse(e.data) as AgentEvent | AgentEvent[];
      const evs = Array.isArray(parsed) ? parsed : [parsed];
      if (hydrating) preBuffer.push(...evs); // hold live frames until the in-flight replay sets the cursor
      else store.applyEvents(evs);
    } catch {
      /* ignore malformed frames */
    }
  };
  socket.onopen = () => {
    // A (re)connect may have missed events during the drop. The transcript file has everything, so re-replay
    // the active pentest from it; other pentests re-hydrate when next opened.
    const pid = store.getActivePentestId();
    // A RE-connect of a pentest that is already on screen only needs what it missed: ask for the events
    // after the last one applied (`since`) instead of rebuilding everything from the full transcript.
    const resume = pid && hydrated.has(pid) && store.getLastSeq() > 0 ? pid : null;
    hydrated.clear();
    if (resume) {
      hydrated.add(resume);
      void catchUp(resume).then((ok) => {
        if (!ok) {
          hydrated.delete(resume);
          void hydratePentest(resume);
        }
      });
      return;
    }
    // If no pentest is active yet (the WS handshake can win the race against loadPentests), KEEP buffering —
    // do NOT release. Releasing here would let a mid-run agent's (non-spawned) events apply live and
    // auto-register its session under a null pentest, which the later hydrate can't reattribute. With no
    // pentest there are no agents and so no events, so a held buffer is harmless; App's [activeId] effect
    // runs hydratePentest the moment the list loads, which flushes the buffer onto the replayed session.
    if (pid) void hydratePentest(pid);
  };
  socket.onclose = () => {
    socket = null;
    setTimeout(connectWS, 1000); // auto-reconnect
  };
}

/** The transcript endpoint's answer: the old bare event array, or the paged object
 *  {events, first_seq, last_seq, has_more, sessions:{sid:{first_seq,last_seq,count}}}. */
export interface TranscriptPage {
  events: AgentEvent[];
  hasMore: boolean;
  sessions: Record<string, { first_seq?: number | null; last_seq?: number | null; count?: number | null }>;
  paged: boolean; // false = the old array shape (it has everything; there is nothing older to page)
}
export function parseTranscript(body: unknown): TranscriptPage | null {
  if (Array.isArray(body)) return { events: body as AgentEvent[], hasMore: false, sessions: {}, paged: false };
  if (!body || typeof body !== "object") return null;
  const b = body as Record<string, unknown>;
  if (!Array.isArray(b.events)) return null;
  return {
    events: b.events as AgentEvent[],
    hasMore: b.has_more === true,
    sessions: b.sessions && typeof b.sessions === "object" ? (b.sessions as TranscriptPage["sessions"]) : {},
    paged: true,
  };
}

async function fetchTranscript(pid: string, query = ""): Promise<TranscriptPage | null> {
  try {
    const res = await api(`/api/pentests/${pid}/transcript${query}`);
    return res.ok ? parseTranscript(await res.json()) : null;
  } catch {
    return null;
  }
}

/** Apply what the server recorded after the last event seen (reconnect / `resync`). The events go through
 *  the live path, so the seq gate drops anything already applied. false = not possible (no cursor, an old
 *  backend, or too much was missed) — the caller then does a full hydrate. */
export async function catchUp(pid: string, since = store.getLastSeq()): Promise<boolean> {
  if (!(since > 0)) return false;
  const page = await fetchTranscript(pid, `?since=${since}`);
  if (!page || !page.paged || page.hasMore) return false;
  const buffered = preBuffer;
  preBuffer = [];
  hydrating = false;
  store.applyEvents([...page.events, ...buffered].sort((a, b) => (a.seq ?? 0) - (b.seq ?? 0)));
  for (const [sid, meta] of Object.entries(page.sessions)) store.setHistoryMeta(sid, { firstSeq: meta.first_seq, count: meta.count });
  return true;
}

const HISTORY_PAGE = 300;
const TAIL_EVENTS = 300; // content events per session in the initial load
/** Page older lines of one session in front of what is loaded ("Load earlier"). Returns the number of
 *  lines added; 0 when there are none (or the backend cannot page). */
export async function loadEarlier(pid: string, sessionId: string): Promise<number> {
  const before = store.oldestSeq(sessionId);
  if (before === null) return 0;
  store.setHistoryBusy(sessionId, true);
  try {
    const page = await fetchTranscript(pid, `?session_id=${encodeURIComponent(sessionId)}&before=${before}&limit=${HISTORY_PAGE}`);
    if (!page || !page.paged) {
      store.prependHistory(sessionId, [], false);
      return 0;
    }
    const mine = page.events.filter((ev) => ev.session_id === sessionId);
    const first = page.sessions[sessionId]?.first_seq;
    const oldest = mine.reduce((m, ev) => (typeof ev.seq === "number" && ev.seq < m ? ev.seq : m), before);
    return store.prependHistory(sessionId, mine, page.hasMore || (typeof first === "number" && first < oldest));
  } finally {
    store.setHistoryBusy(sessionId, false);
  }
}

/** The full text of a tool output the server truncated in the transcript (`full_ref`). A ref that is a path
 *  or URL is fetched as it is; anything else is an id under the pentest's tool-output endpoint. */
export async function loadFullOutput(pid: string, ref: string): Promise<string | null> {
  const url = /^(\/|https?:)/.test(ref) ? ref : `/api/pentests/${encodeURIComponent(pid)}/tool-output/${encodeURIComponent(ref)}`;
  try {
    const res = await api(url);
    if (!res.ok) return null;
    const type = res.headers.get("content-type") ?? "";
    if (!type.includes("json")) return await res.text();
    const body = (await res.json()) as unknown;
    if (typeof body === "string") return body;
    const out = body && typeof body === "object" ? ((body as Record<string, unknown>).output ?? (body as Record<string, unknown>).text) : null;
    return typeof out === "string" ? out : null;
  } catch {
    return null;
  }
}

/** True once this pentest's transcript has been replayed this page-session (so App doesn't re-fetch on
 * every tab switch — only the first open, or after a reconnect clears the set). */
export function isHydrated(pid: string) {
  return hydrated.has(pid);
}

/** Replay a pentest's persisted transcript to rebuild its windows + lines exactly, then resume live. Used on
 * first load, on reconnect, and when switching to a not-yet-hydrated pentest. */
export async function hydratePentest(pid: string) {
  if (hydratingNow.has(pid)) return;
  hydratingNow.add(pid);
  hydrating = true; // buffer live frames during the fetch + rebuild
  let live: Array<Record<string, unknown>> = [];
  let resumable: Array<Record<string, unknown>> = [];
  // A bounded load: every session's lifecycle / meta events plus the last TAIL_EVENTS content events per
  // session; older lines are paged in on demand (loadEarlier). The backend answers `?limit=` with the paged
  // envelope; an older one ignores the parameter and returns the whole array — both are handled.
  const page = await fetchTranscript(pid, `?limit=${TAIL_EVENTS}`);
  const events: AgentEvent[] = page?.events ?? [];
  try {
    // ALL pentests' live sessions (each carries its own pentest_id) — fetched up front so the sync block
    // below stays await-free. Resumable = not live but continuable on its native runtime.
    const [lr, rr] = await Promise.all([api(`/api/sessions/live`), api(`/api/sessions/resumable`)]);
    if (lr.ok) live = (await lr.json()) as Array<Record<string, unknown>>;
    if (rr.ok) resumable = (await rr.json()) as Array<Record<string, unknown>>;
  } catch {
    /* ignore */
  }
  // Synchronous rebuild: NO await between clear and the flush below, so no buffered/live frame interleaves.
  store.clearPentestSessions(pid);
  // Bulk fold: mutate sessions in place + suppress per-event notifies (endReplay flushes one rebuild). A big
  // run is 100k+ events; a per-event copy+render froze the tab. Kept synchronous — no await inside.
  store.beginReplay();
  let maxSeq = 0;
  for (const ev of events) {
    store.applyEvent(ev, true); // replay: bypasses the dedup gate
    if (typeof ev.seq === "number" && ev.seq > maxSeq) maxSeq = ev.seq;
  }
  store.bumpLastSeq(maxSeq); // drop buffered live frames the transcript already covered; keep newer ones
  // Register EVERY live session (across ALL pentests) so a buffered/live event for a pentest we haven't
  // hydrated attributes to the RIGHT pentest (the row's own pentest_id) — not whatever pentest is active.
  // This is what stops a running pentest's agents from stranding under the demo after a refresh.
  for (const a of live) store.applyEvent({ kind: "spawned", ...a } as unknown as AgentEvent, true);
  store.endReplay(); // one rebuild + notify for the whole fold
  const buf = preBuffer;
  preBuffer = [];
  hydrating = false;
  store.applyEvents(buf);
  hydrated.add(pid);
  hydratingNow.delete(pid);
  for (const [sid, meta] of Object.entries(page?.sessions ?? {})) store.setHistoryMeta(sid, { firstSeq: meta.first_seq, count: meta.count });
  // Reconcile non-live sessions: resumable unfinished work becomes paused; terminal states stay truthful.
  const liveIds = new Set<string>(live.map((a) => String(a.session_id)));
  const resumableIds = new Set<string>(resumable.map((a) => String(a.session_id)));
  store.markEndedIfNotLive(pid, liveIds, resumableIds);
  await loadCheckpoints(pid); // timeline pips (checkpoint headers live in their own files, not the stream)
}

/** Fetch a pentest's checkpoints and distribute them onto their sessions' timelines. */
export async function loadCheckpoints(pentestId: string) {
  try {
    const res = await api(`/api/pentests/${pentestId}/checkpoints`);
    if (!res.ok) return;
    const list = (await res.json()) as Checkpoint[];
    const bySession = new Map<string, Checkpoint[]>();
    for (const c of list) {
      if (!c.session_id) continue;
      (bySession.get(c.session_id) ?? bySession.set(c.session_id, []).get(c.session_id)!).push(c);
    }
    for (const [sid, cps] of bySession) store.setCheckpoints(sid, cps);
  } catch {
    /* backend not up */
  }
}

/** Fork a NEW agent from a checkpoint's history (it appears via the backend's `spawned` event). */
export async function forkCheckpoint(pentestId: string, checkpointId: string) {
  await api(`/api/pentests/${pentestId}/checkpoints/${checkpointId}/fork`, { method: "POST" });
}

/** Continue a session on its native runtime in place (same window). Returns true if it resumed. */
export async function resumeSession(id: string): Promise<boolean> {
  try {
    const res = await api(`/api/sessions/${id}/resume`, { method: "POST" });
    const data = await res.json();
    return !data.error;
  } catch {
    return false;
  }
}

/** Revert a live own-loop session back to a checkpoint (only when idle — pause it first if running). */
export async function revertSession(sessionId: string, checkpointId: string): Promise<any> {
  try {
    const res = await api(`/api/sessions/${sessionId}/revert`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ checkpoint_id: checkpointId }),
    });
    return await res.json();
  } catch {
    return { ok: false, reason: "request failed" };
  }
}

/** Merge several live own-loop sessions into a new agent (summarize each → seed a target role). */
export async function mergeSessions(
  pentestId: string,
  sessionIds: string[],
  role?: string,
  model?: string,
  providerId?: string,
): Promise<any> {
  try {
    const res = await api(`/api/pentests/${pentestId}/merge`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ session_ids: sessionIds, role, model, provider_id: providerId }),
    });
    return await res.json();
  } catch {
    return { error: "request failed" };
  }
}

let pentestsLoading: Promise<void> | null = null;
/** Load the pentest list. Concurrent callers share one load (and its retries). */
export function loadPentests(retries = 6): Promise<void> {
  pentestsLoading ??= fetchPentests(retries).finally(() => {
    pentestsLoading = null;
  });
  return pentestsLoading;
}

async function fetchPentests(retries: number) {
  // Resilient: under a heavy cascade the single backend can be briefly slow, and on a fresh page load an
  // empty/failed fetch would otherwise show "no pentest" (looks like data loss). Retry with a per-attempt
  // timeout; only replace the list on a real success.
  for (let i = 0; i <= retries; i++) {
    try {
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), 8000);
      const res = await api("/api/pentests", { signal: ctrl.signal });
      clearTimeout(timer);
      if (!res.ok) throw new Error(String(res.status));
      store.setPentests(await res.json());
      return;
    } catch {
      if (i < retries) await new Promise((r) => setTimeout(r, 1000 + i * 600));
    }
  }
}

// Mirrors the backend `PentestBody` (backend/app/schemas.py). Add a field here AND to PENTEST_FIELDS below.
export interface PentestInput {
  name: string;
  product?: string;
  objective?: string; // the concrete goal (e.g. capture the flags); proving a vuln is a step toward it
  target_type?: string;
  target_address?: string;
  targets?: string[]; // every in-scope application (target_address stays the primary)
  max_turns?: number; // per-turn step cap for pipeline agents; absent = per-role default
  http_write_policy?: "ask" | "in-scope" | "always-ask"; // assisted/autonomous POST/PUT/PATCH; absent = "in-scope"
  noise_profile?: "off" | "quiet" | "balanced" | "aggressive"; // target pacing; absent = "off"
  allow_internet_research?: boolean; // public-internet research tools (never the target); absent = on
  auto_approve_out_of_scope?: boolean; // auto-approve out-of-scope destinations (independent of risky)
  auto_answer_questions?: boolean; // answer agents' questions automatically; absent = on at autonomous only
  access_notes?: string;
  working_dir?: string;
  mode?: string; // "pentest" (default) | "ctf" | "bugbounty"
  scope?: string;
  depth?: string; // "standard" (default, injects nothing) | "quick" | "exhaustive"
  flag_format?: string; // CTF only: flag regex or "token" — drives the provenance gate
  flag_gate?: boolean; // CTF only: provenance gate on (default) / off
  auto_proceed?: boolean;
  sandbox?: "off" | "docker";
  sandbox_image?: string;
  sandbox_network?: "bridge" | "none" | "host";
  sandbox_full_control?: boolean; // Docker only: agents run as root in the container (lowers safety)
  target_start_cmd?: string;
  target_stop_cmd?: string;
  target_cwd?: string;
  target_health_url?: string;
  target_health_tcp?: string;
  target_ready_timeout?: number;
  target_env?: Record<string, string>;
  skeptic?: boolean; // absent = the mode default
  max_agents?: number;
  max_spawn_depth?: number;
  max_concurrent?: number;
  spawn_delay_s?: number;
  token_budget?: number;
  agent_token_budget?: number;
  time_budget_min?: number;
  autonomy?: "supervised" | "assisted" | "autonomous";
  standing_instructions?: string;
  auto_approve_risky?: boolean;
  watchdog?: boolean; // absent = default
  gap_fill?: boolean;
  stall_timeout_s?: number;
  auto_launch_cap?: number;
  sandbox_strict?: boolean;
  max_validators_per_parent?: number;
  max_validations_per_finding?: number;
  max_agents_per_role?: Record<string, number>;
  orchestrator_mode?: boolean;
  orchestrator_decision_timeout_s?: number; // 0 = never proceed without a decision
  orchestrator_token_budget?: number;
  orchestrator_gates_helpers?: boolean;
  helper_token_budget?: number;
  helper_max_steps?: number;
  helper_max_active?: number;
  helper_max_total?: number;
  status?: "draft" | "active"; // guided setup: a draft stays a draft across saves (absent = active)
}

// Every field the PUT body carries. The two checks below fail the build if PentestInput gains a field that
// is not listed here (it would silently reset on save) or one the Pentest record does not have.
const PENTEST_FIELDS = [
  "name", "product", "objective", "target_type", "target_address", "targets", "max_turns", "access_notes", "working_dir", "mode",
  "scope", "depth", "flag_format", "flag_gate", "auto_proceed", "sandbox", "sandbox_image", "sandbox_network",
  "sandbox_full_control", "target_start_cmd", "target_stop_cmd", "target_cwd", "target_health_url", "target_health_tcp", "target_ready_timeout",
  "target_env", "skeptic", "max_agents", "max_spawn_depth", "max_concurrent", "spawn_delay_s", "token_budget", "agent_token_budget",
  "time_budget_min", "autonomy", "standing_instructions", "auto_approve_risky", "auto_approve_out_of_scope",
  "auto_answer_questions", "http_write_policy", "noise_profile", "allow_internet_research", "watchdog", "gap_fill", "stall_timeout_s", "auto_launch_cap",
  "sandbox_strict", "max_validators_per_parent", "max_validations_per_finding", "max_agents_per_role", "orchestrator_mode", "orchestrator_decision_timeout_s", "orchestrator_token_budget",
  "orchestrator_gates_helpers", "helper_token_budget", "helper_max_steps", "helper_max_active", "helper_max_total",
  "status",
] as const satisfies readonly (keyof PentestInput & keyof Pentest)[];
type MissingPentestField = Exclude<keyof PentestInput, (typeof PENTEST_FIELDS)[number]>;
const _allPentestFieldsListed: [MissingPentestField] extends [never] ? true : never = true;
void _allPentestFieldsListed;

/** A change set for one pentest. A key that is PRESENT with undefined / null clears that field; an absent key
 *  keeps the pentest's current value. */
export type PentestChanges = { [K in keyof PentestInput]?: PentestInput[K] | null };

/** The complete PUT body for a pentest: its current record with `changes` applied. `PUT /api/pentests/{id}`
 *  REPLACES the record, so every update must go through this — a field left out resets to its default. */
export function buildPentestPayload(current: Pentest, changes: PentestChanges = {}): PentestInput {
  const out: Record<string, unknown> = {};
  for (const key of PENTEST_FIELDS) {
    const value = Object.prototype.hasOwnProperty.call(changes, key) ? changes[key] : current[key];
    if (value !== undefined && value !== null) out[key] = value;
  }
  if (typeof out.name !== "string" || !out.name.trim()) out.name = current.name;
  return out as unknown as PentestInput;
}

export async function createPentest(input: PentestInput) {
  const res = await api("/api/pentests", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(input),
  });
  const data = await res.json();
  store.addPentest(data);
  return data;
}

/** Save changes to a pentest. Takes the CURRENT record (not just its id) so the full body can always be
 *  rebuilt — callers pass only what they change. */
export async function updatePentest(current: Pentest, changes: PentestChanges) {
  const res = await api(`/api/pentests/${current.id}`, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(buildPentestPayload(current, changes)),
  });
  const data = await res.json();
  store.upsertPentest(data);
  return data;
}

/** Reset a pentest to base: stop its agents + wipe all its data/findings/report on the server, then clear
 * the local runtime (sessions + findings + data). The pentest config + roster are kept. */
export async function resetPentest(id: string) {
  await api(`/api/pentests/${id}/reset`, { method: "POST" });
  store.clearPentestRuntime(id);
  hydrated.delete(id); // the transcript file was wiped — re-hydrate (to empty) next time it's opened
}

// ---- AI/LLM provider connections + settings ----

export async function loadProviders(fresh = true) {
  const body = await getJson("/api/providers", fresh);
  if (body !== null) store.setProviders(body as never);
}

export interface ProviderInput {
  name: string;
  kind: string;
  base_url?: string;
  api_key?: string;
  models?: string;
  context_window?: number | null;
}

export async function createProvider(input: ProviderInput) {
  const res = await api("/api/providers", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(input),
  });
  store.addProviderLocal(await res.json());
}

export async function deleteProvider(id: string) {
  await api(`/api/providers/${id}`, { method: "DELETE" });
  store.removeProviderLocal(id);
}

/** Verify a connection's key works + refresh its live model list. On success the dropdowns update. */
export async function testProvider(
  id: string,
): Promise<{ ok: boolean; detail: string; models?: string[]; context_window?: number | null; context_windows?: Record<string, number> }> {
  try {
    const res = await api(`/api/providers/${id}/test`, { method: "POST" });
    const data = await res.json();
    if (data.ok) {
      await loadProviders(); // pick up the refreshed models field
      await loadRuntimes(); // so agent provider/model dropdowns reflect the live list
    }
    return data;
  } catch {
    return { ok: false, detail: "request failed" };
  }
}

/** The readable reason of a refused request: FastAPI's `detail` (a string, or its validation-error list). */
async function refusal(res: Response): Promise<string> {
  const body = (await res.json().catch(() => null)) as { detail?: unknown } | null;
  const detail = body?.detail;
  if (typeof detail === "string" && detail) return detail;
  if (Array.isArray(detail)) {
    const first = detail.find((d) => d && typeof d === "object" && typeof (d as { msg?: unknown }).msg === "string") as { msg: string } | undefined;
    if (first) return first.msg;
  }
  return `Request failed (${res.status})`;
}

export type SaveResult = { ok: true } | { ok: false; error: string };

/** Manually set (or clear, with null) a connection's context-window override, then refresh the list. A value
 *  the backend rejects (422) comes back with its message, to be shown next to the field. */
export async function setProviderContextWindow(id: string, contextWindow: number | null): Promise<SaveResult> {
  try {
    const res = await api(`/api/providers/${id}/context-window`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ context_window: contextWindow }),
    });
    if (!res.ok) return { ok: false, error: await refusal(res) };
    await loadProviders();
    return { ok: true };
  } catch {
    return { ok: false, error: "The backend did not respond." };
  }
}

/** Set a connection's default thinking switch and / or reasoning effort. A field left out is unchanged;
 *  null clears it back to the model's default. */
export async function setProviderReasoning(
  id: string,
  patch: { reasoning_effort?: string | null; thinking?: boolean | null },
): Promise<SaveResult> {
  try {
    const res = await api(`/api/providers/${id}/reasoning`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(patch),
    });
    if (!res.ok) return { ok: false, error: await refusal(res) };
    await loadProviders();
    return { ok: true };
  } catch {
    return { ok: false, error: "The backend did not respond." };
  }
}

/** Per-session thinking switch / reasoning effort (own-loop sessions). A field left out is unchanged; null
 *  clears it. `applied` = it took effect on the live session now (otherwise it is saved for when the session
 *  is next restored). */
export async function setSessionReasoning(
  id: string,
  patch: { reasoning_effort?: string | null; thinking?: boolean | null },
): Promise<{ ok: true; applied: boolean } | { ok: false; error: string }> {
  try {
    const res = await api(`/api/sessions/${id}/reasoning`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(patch),
    });
    if (!res.ok) return { ok: false, error: await refusal(res) };
    const data = (await res.json().catch(() => null)) as { ok?: boolean; applied?: boolean; reasoning_effort?: string | null; thinking?: boolean | null } | null;
    if (!data?.ok) return { ok: false, error: "The session could not be updated." };
    store.setSessionReasoning(id, {
      ...("reasoning_effort" in patch ? { reasoningEffort: data.reasoning_effort ?? null } : {}),
      ...("thinking" in patch ? { thinking: typeof data.thinking === "boolean" ? data.thinking : null } : {}),
    });
    return { ok: true, applied: !!data.applied };
  } catch {
    return { ok: false, error: "The backend did not respond." };
  }
}

export async function loadSettings(fresh = true) {
  const body = await getJson("/api/settings", fresh);
  if (body !== null) store.setSettings(body as never);
}

export async function saveSettings(settings: {
  tier_count?: number;
  tiers?: Record<string, { provider_id?: string; model?: string }>;
  auto_compact?: boolean;
  auto_compact_at?: number;
  terminal_cmd?: string;
  conclude_fallback?: boolean;
  lessons_enabled?: boolean;
  prices?: Record<string, { in: number; out: number }>;
  auto_resume_on_restart?: boolean;
  powershell_tool?: boolean;
  agent_shells?: string[];
  notify?: NotifyPatch;
  research?: ResearchPatch;
  claude?: ClaudeTokenPatch;
}) {
  try {
    const res = await api("/api/settings", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(settings),
    });
    // An invalid value is refused (422): say why and keep what was stored, instead of storing the error body.
    if (!res.ok) {
      toast(`The setting was not saved: ${await refusal(res)}`, "error", 7000);
      return false;
    }
    store.setSettings(await res.json());
    return true;
  } catch {
    toast("The setting was not saved: the backend did not respond.", "error");
    return false;
  }
}

// ---- External MCP servers (ADR-046): configure once, attach per-agent ----

export async function loadMcpServers(fresh = true) {
  const body = await getJson("/api/mcp-servers", fresh);
  if (body !== null) store.setMcpServers(body as never);
}

export interface McpServerInput {
  id?: string; // set = edit in place
  name: string;
  transport: "stdio" | "sse" | "http";
  command?: string;
  args?: string[];
  env?: Record<string, string>;
  url?: string;
  headers?: Record<string, string>;
  enabled?: boolean;
  default_on?: boolean;
  note?: string;
}

export async function saveMcpServer(input: McpServerInput) {
  const res = await api("/api/mcp-servers", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(input),
  });
  if (res.ok) store.upsertMcpServerLocal((await res.json()) as McpServer);
}

export async function deleteMcpServer(id: string) {
  await api(`/api/mcp-servers/${id}`, { method: "DELETE" });
  store.removeMcpServerLocal(id);
}

/** Connect to a configured MCP server + list its tools (the "does IDA/Burp work?" preflight). */
export async function testMcpServer(id: string): Promise<McpTestResult> {
  try {
    const res = await api(`/api/mcp-servers/${id}/test`, { method: "POST" });
    return (await res.json()) as McpTestResult;
  } catch {
    return { ok: false, tools: [], detail: "request failed" };
  }
}

// ---- Agent blueprints (global reusable agent definitions) ----

export async function loadBlueprints(fresh = true) {
  const body = await getJson("/api/blueprints", fresh);
  if (body !== null) store.setBlueprints(body as never);
}

export async function loadRoles(fresh = true) {
  const body = await getJson("/api/roles", fresh);
  if (body !== null) store.setRoles(body as never);
}

export async function loadRuntimes(fresh = true) {
  const body = await getJson("/api/runtimes", fresh);
  if (body !== null) store.setRuntimes(body as never);
}

export async function saveBlueprint(b: Partial<AgentBlueprint> & { name: string }) {
  const isUpdate = !!b.id;
  const res = await api(isUpdate ? `/api/blueprints/${b.id}` : "/api/blueprints", {
    method: isUpdate ? "PUT" : "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(b),
  });
  store.upsertBlueprintLocal(await res.json());
}

export async function deleteBlueprint(id: string) {
  await api(`/api/blueprints/${id}`, { method: "DELETE" });
  store.removeBlueprintLocal(id);
}

// ---- Pipeline presets (a saved roster you can load into any pentest) ----

export async function loadPresets(fresh = true) {
  const body = await getJson("/api/presets", fresh);
  if (body !== null) store.setPresets(body as never);
}

export async function savePreset(input: { name: string; mode?: string | null; agents: PentestAgent[] }) {
  const res = await api("/api/presets", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(input),
  });
  if (res.ok) store.upsertPresetLocal(await res.json());
}

export async function updatePreset(
  id: string,
  input: { name: string; mode?: string | null; description?: string | null; agents: PentestAgent[] },
) {
  const res = await api(`/api/presets/${id}`, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(input),
  });
  if (res.ok) store.upsertPresetLocal(await res.json());
}

export async function deletePreset(id: string) {
  await api(`/api/presets/${id}`, { method: "DELETE" });
  store.removePresetLocal(id);
}

// ---- Per-pentest agent roster ----

export async function setRoster(pentestId: string, agents: PentestAgent[]) {
  const res = await api(`/api/pentests/${pentestId}/agents`, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ agents }),
  });
  store.setPentestAgents(pentestId, await res.json());
}

/** Launch a configured roster agent as a REAL live Claude agent (role + prompt + model + MCP servers). */
export async function spawnFromAgent(cfg: PentestAgent, force = false): Promise<SpawnResult> {
  return spawnClaude({
    force,
    name: cfg.name,
    role: cfg.role ?? undefined,
    system_prompt: cfg.system_prompt ?? undefined,
    model: cfg.model ?? undefined,
    runtime: cfg.runtime ?? undefined,
    provider_id: cfg.provider_id ?? undefined,
    mcp_ids: cfg.mcp_ids ?? undefined, // this step's configured MCP servers (ADR-046)
    reasoning_effort: cfg.reasoning_effort ?? undefined, // this step's reasoning effort
  });
}

// ---- Assistants: quick chat + overseer ----

async function createAssistant(
  kind: "chat" | "overseer",
  label: string,
  model?: string,
  runtime?: string,
  providerId?: string,
): Promise<string | null> {
  const pentestId = store.getActivePentestId();
  if (!pentestId) return null;
  const res = await api("/api/assistants", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ pentest_id: pentestId, kind, model, runtime: runtime || "claude", provider_id: providerId }),
  });
  const data = await res.json();
  store.addSession(data.id, label, pentestId, null, null, null, kind, true);
  store.setSessionModel(data.id, model ?? "");
  store.setSessionRuntime(data.id, runtime || "claude", providerId ?? null);
  return data.id;
}

/** Open the per-pentest overseer (one per pentest): focus if it exists, else create. It's a normal window in
 * the Agents tab now, so an agent it spawns appears right beside it. */
export async function openOverseer(model?: string, runtime?: string, providerId?: string) {
  const pentestId = store.getActivePentestId();
  const existing = store.findAssistant(pentestId, "overseer");
  store.setActiveView("agents");
  if (existing) {
    store.focus(existing);
    return;
  }
  const id = await createAssistant("overseer", "overseer", model, runtime, providerId);
  if (id) store.focus(id);
}

/** Spawn a quick LLM chat (multiple allowed). */
export async function openChat(model?: string, runtime?: string, providerId?: string) {
  await createAssistant("chat", "quick chat", model, runtime, providerId);
  store.setActiveView("agents");
}

/** Send a follow-up turn to any session. interrupt=true halts the current turn first. If the session is no
 * longer live (e.g. after a backend restart), CONTINUE it on its native runtime first (ADR-047) — so typing
 * in an "ended" window just works instead of silently dropping the message. */
export async function sendMessage(id: string, text: string, context?: unknown, interrupt = false): Promise<boolean> {
  const s = store.getSnapshot().find((x) => x.id === id);
  if (s?.status === "stopped") {
    store.note(id, "This session is stopped. Use Resume stopped session (in its settings or its menu) to continue it.");
    return false;
  }
  if (s && !s.live) {
    const ok = await resumeSession(id);
    if (!ok) {
      store.note(id, "This provider session could not be restored. Start a new agent instead.");
      return false;
    }
  }
  if (context && typeof context === "object" && "attachments" in context && Array.isArray(context.attachments)) {
    store.addContextLines(id, context.attachments);
  }
  store.addUserLine(id, text);
  store.setPaused(id, false);
  const res = await api(`/api/sessions/${id}/message`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ text, context, interrupt }),
  });
  const data = await res.json().catch(() => ({ ok: false }));
  if (!res.ok || !data.ok) {
    store.note(id, data.reason || "Message could not be delivered.");
    return false;
  }
  return true;
}

/** Stop / close a live session. */
export async function stopAgent(id: string) {
  await api(`/api/sessions/${id}/stop`, { method: "POST" });
}

/** Stop sessions. With `cascade` (the default) the agents each one spawned are stopped too. Returns the ids
 *  that were actually stopped and marks every one of them stopped in the store. Falls back to stopping each
 *  session individually when the backend has no stop-selected endpoint. */
export async function stopAgents(ids: string[], cascade = true): Promise<string[]> {
  let stopped: string[] | null = null;
  try {
    const res = await api("/api/sessions/stop-selected", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ session_ids: ids, cascade }),
    });
    if (res.ok) {
      const data = (await res.json().catch(() => null)) as { stopped?: unknown } | null;
      stopped = Array.isArray(data?.stopped) ? data.stopped.filter((x): x is string => typeof x === "string") : [];
    }
  } catch {
    /* fall through to the per-session path */
  }
  if (stopped === null) {
    const sessions = store.getSnapshot();
    const all = cascade ? [...new Set([...ids, ...ids.flatMap((id) => activeDescendants(sessions, id).map((s) => s.id))])] : ids;
    const done = await Promise.all(all.map((id) => stopAgent(id).then(() => id, () => null)));
    stopped = done.filter((id): id is string => id !== null);
  }
  for (const id of stopped) store.markStopped(id);
  return stopped;
}

/** Explicitly stop and archive a session (and, with `cascade`, stop the agents it spawned). Its transcript
 *  remains viewable, and the session can be brought back later with reviveAgents ("Resume stopped session").
 *  Returns every session id that was stopped. */
export async function closeSession(id: string, cascade = true): Promise<string[]> {
  let stopped: string[] = [];
  try {
    stopped = await stopAgents([id], cascade);
  } catch {
    /* offline / already gone — still archive locally */
  }
  store.closeSession(id);
  return stopped;
}

/** Stop (and archive) one agent after asking. When it has spawned agents that are still active the dialog
 *  says how many will be stopped with it and offers to stop only this one. `ask: "always"` confirms even an
 *  agent without descendants. Returns the stopped ids, or null when the operator cancelled. */
export async function stopSessionWithConfirm(
  id: string,
  ask: "always" | "descendants" = "descendants",
  archive = true, // false = stop it but leave it in the workspace
): Promise<string[] | null> {
  const sessions = store.getSnapshot();
  const session = sessions.find((s) => s.id === id);
  if (!session) return null;
  const spawned = activeDescendants(sessions, id);
  let cascade = true;
  if (spawned.length || ask === "always") {
    const n = spawned.length;
    const answer = await confirmWithOption({
      title: `Stop ${session.name}?`,
      message:
        `The agent is stopped${archive ? " and archived" : ""}; work in flight is lost. Its transcript is kept and it can be resumed later.` +
        (n ? ` This also stops ${n} spawned agent${n === 1 ? "" : "s"}: ${spawned.slice(0, 4).map((s) => s.name).join(", ")}${n > 4 ? ` and ${n - 4} more` : ""}.` : ""),
      confirmLabel: "Stop agent",
      danger: true,
      ...(n ? { option: { label: "Stop only this agent", hint: `Leave the ${n} spawned agent${n === 1 ? "" : "s"} running` } } : {}),
    });
    if (!answer.ok) return null;
    cascade = !answer.option;
  }
  const stopped = archive ? await closeSession(id, cascade) : await stopAgents([id], cascade);
  const others = stopped.filter((x) => x !== id).length;
  toast(`Stopped ${session.name}${others ? ` and ${others} spawned agent${others === 1 ? "" : "s"}` : ""}.`, "success");
  return stopped;
}

/** The ONE function that applies a spawn-pause change to the UI state — used by the operator toggle, the
 *  pause-all / stop-all / resume-all responses and (through the store) the backend's spawn_paused event. */
export function applySpawnPaused(pentestId: string, on: boolean, reason?: string | null) {
  store.setSpawnPaused(pentestId, on, reason);
}

export interface BulkLifecycleResult {
  ok: boolean; // false = the request itself failed (network / non-2xx)
  count: number; // sessions paused / stopped
  spawnPaused: string[]; // pentests whose automatic spawning the backend paused as part of this
  error?: string;
}

async function bulkLifecycle(path: "pause-all" | "stop-all", countKey: "paused" | "stopped"): Promise<BulkLifecycleResult> {
  try {
    const res = await api(`/api/${path}`, { method: "POST" });
    const data = (await res.json().catch(() => null)) as Record<string, unknown> | null;
    if (!res.ok || !data) return { ok: false, count: 0, spawnPaused: [], error: `Request failed (${res.status})` };
    const spawnPaused = Array.isArray(data.spawn_paused) ? data.spawn_paused.filter((x): x is string => typeof x === "string") : [];
    for (const pid of spawnPaused) applySpawnPaused(pid, true);
    const n = data[countKey];
    return { ok: true, count: typeof n === "number" ? n : 0, spawnPaused };
  } catch {
    return { ok: false, count: 0, spawnPaused: [], error: "The backend did not respond." };
  }
}

/** SAFETY: pause every live agent/chat while preserving provider resume handles. The backend also pauses
 *  automatic spawning on every affected pentest (returned as `spawnPaused` and applied to the store). */
export async function pauseAllAgents(): Promise<BulkLifecycleResult> {
  const result = await bulkLifecycle("pause-all", "paused");
  if (result.ok) {
    for (const s of store.getSnapshot()) if (s.live && !s.closed) store.setPaused(s.id, true); // reflect paused state
  }
  return result;
}

/** SAFETY: stop every live agent/chat (provider connections are cut; each can be revived individually later).
 *  Sessions flip to "stopped" through the backend's status events. Spawning is paused like pause-all. */
export async function stopAllAgents(): Promise<BulkLifecycleResult> {
  return bulkLifecycle("stop-all", "stopped");
}

/** Lift one pentest's freeze: resume every paused session it owns and re-enable spawning. `missing` = the
 *  backend has no resume-all endpoint. */
export async function resumeAllAgents(pentestId: string): Promise<{ ok: boolean; resumed: number; refused: number; error?: string; missing?: boolean }> {
  try {
    const res = await api(`/api/pentests/${encodeURIComponent(pentestId)}/resume-all`, { method: "POST" });
    if (res.status === 404 || res.status === 405) return { ok: false, resumed: 0, refused: 0, missing: true, error: "This backend cannot resume all agents yet." };
    const data = (await res.json().catch(() => null)) as { ok?: boolean; resumed?: unknown; spawn_paused?: unknown } | null;
    if (!res.ok || !data) return { ok: false, resumed: 0, refused: 0, error: `Request failed (${res.status})` };
    const results = data.resumed && typeof data.resumed === "object" ? (data.resumed as Record<string, LifecycleResult>) : {};
    let resumed = 0;
    let refused = 0;
    for (const [id, result] of Object.entries(results)) {
      if (result?.ok) {
        store.setPaused(id, false);
        resumed++;
      } else refused++;
    }
    if (typeof data.resumed === "number") resumed = data.resumed;
    applySpawnPaused(pentestId, data.spawn_paused === true);
    return { ok: data.ok !== false, resumed, refused };
  } catch {
    return { ok: false, resumed: 0, refused: 0, error: "The backend did not respond." };
  }
}

/** "3 agents paused; spawning paused" — the toast line for a pause-all / stop-all result. */
export function bulkLifecycleText(done: "paused" | "stopped", result: BulkLifecycleResult): string {
  const agents = `${result.count} agent${result.count === 1 ? "" : "s"} ${done}`;
  return result.spawnPaused.length ? `${agents}; spawning paused` : agents;
}

export type LifecycleResult = { ok: boolean; reason?: string };

/** Never throws: a network error or a non-2xx answer comes back as a refusal for every requested id, so the
 *  caller can always say what happened. */
async function selectedLifecycle(
  path: "pause-selected" | "resume-selected" | "revive-selected",
  ids: string[],
): Promise<Record<string, LifecycleResult>> {
  const failAll = (reason: string) => Object.fromEntries(ids.map((id) => [id, { ok: false, reason }]));
  if (!ids.length) return {};
  try {
    const res = await api(`/api/sessions/${path}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ session_ids: ids }),
    });
    const data = (await res.json().catch(() => null)) as { results?: unknown; detail?: unknown; spawn_paused?: unknown } | null;
    if (!res.ok) {
      return failAll(typeof data?.detail === "string" && data.detail ? data.detail : `Request failed (${res.status})`);
    }
    // resume / revive report the spawn-pause state of every pentest that owns one of the sessions.
    if (data?.spawn_paused && typeof data.spawn_paused === "object") {
      for (const [pid, on] of Object.entries(data.spawn_paused as Record<string, unknown>)) {
        if (typeof on === "boolean") applySpawnPaused(pid, on);
      }
    }
    const results = data && typeof data.results === "object" && data.results ? (data.results as Record<string, LifecycleResult>) : {};
    // An id the backend did not answer for counts as refused rather than silently succeeding.
    const out: Record<string, LifecycleResult> = {};
    for (const id of ids) out[id] = results[id] ?? { ok: false, reason: "no answer for this session" };
    return out;
  } catch {
    return failAll("The backend did not respond.");
  }
}

/** One toast-ready line for a batch of lifecycle results: what succeeded, and the backend's reason for each
 *  distinct refusal. `tone` is "error" when nothing succeeded, "warn" on a partial success. */
export function lifecycleSummary(
  verb: "Pause" | "Resume",
  results: Record<string, LifecycleResult>,
): { text: string; tone: "success" | "warn" | "error"; ok: number; failed: number } {
  const all = Object.values(results);
  const ok = all.filter((r) => r.ok).length;
  const failed = all.length - ok;
  const reasons = [...new Set(all.filter((r) => !r.ok).map((r) => (r.reason || "refused").trim()))];
  const noun = (n: number) => `${n} session${n === 1 ? "" : "s"}`;
  if (!all.length) return { text: `Nothing to ${verb.toLowerCase()}.`, tone: "warn", ok, failed };
  if (!failed) return { text: `${verb}d ${noun(ok)}.`, tone: "success", ok, failed };
  const why = reasons.slice(0, 2).join("; ") + (reasons.length > 2 ? "; …" : "");
  if (!ok) {
    return { text: `Could not ${verb.toLowerCase()} ${all.length === 1 ? "the session" : noun(failed)}: ${why}`, tone: "error", ok, failed };
  }
  return { text: `${verb}d ${noun(ok)}; ${failed} refused: ${why}`, tone: "warn", ok, failed };
}

export async function pauseAgents(ids: string[]) {
  const results = await selectedLifecycle("pause-selected", ids);
  for (const [id, result] of Object.entries(results)) if (result.ok) store.setPaused(id, true);
  return results;
}

export async function resumeAgents(ids: string[]) {
  const results = await selectedLifecycle("resume-selected", ids);
  for (const [id, result] of Object.entries(results)) if (result.ok) store.setPaused(id, false);
  return results;
}

/** Bring STOPPED sessions back: the backend un-closes each and continues it from its saved resume handle.
 *  A revived session that was archived in the UI is reopened — otherwise its events would be dropped. */
export async function reviveAgents(ids: string[]) {
  const results = await selectedLifecycle("revive-selected", ids);
  for (const [id, result] of Object.entries(results)) {
    if (result.ok) {
      if (store.getSnapshot().find((s) => s.id === id)?.closed) store.reopenSession(id);
      store.setPaused(id, false);
      store.setSessionStatus(id, "running");
    }
  }
  return results;
}

/** Broadcast an operator ANNOUNCEMENT to a pentest's agents — type an environment change (e.g. the target
 * moved to a new IP:port) ONCE instead of into every window. It (1) PINS the text as a global OPERATOR
 * DIRECTIVE on the shared board — un-channelled, so it reaches EVERY attack-surface's board and every
 * board-reading role (researcher / validator / solver — board.GATED_ROLES), including agents spawned later
 * and resumed ones re-reading the board; and (2) delivers it live to every currently-live agent of the
 * pentest (all roles, immediately). Paused sessions receive it from the shared board when individually
 * resumed. Returns the count of live agents messaged. */
export async function announceToAll(pentestId: string, text: string): Promise<number> {
  const body = text.trim();
  if (!body) return 0;
  // 1) pin a persistent, GLOBAL (no channel tag → all surfaces) board directive
  try {
    await createDataEntry(pentestId, {
      kind: "note",
      title: "OPERATOR DIRECTIVE: " + body.split("\n")[0].slice(0, 120),
      body,
      tags: [],
    });
  } catch {
    /* board pin is best-effort — the live broadcast below still informs current agents */
  }
  // 2) deliver live to every current agent of THIS pentest (any role)
  const live = store.getSnapshot().filter((s) => s.pentestId === pentestId && s.live && !s.closed);
  let n = 0;
  for (const s of live) {
    try {
      await sendMessage(s.id, "📢 OPERATOR ANNOUNCEMENT: " + body);
      n++;
    } catch {
      /* keep going — one failure shouldn't block the rest */
    }
  }
  return n;
}

export const ANNOUNCE_PREFIX = "📢 OPERATOR ANNOUNCEMENT: ";

export interface AnnounceResult {
  results: { id: string; name: string; outcome: AnnounceOutcome; reason?: string }[];
  pinned: boolean; // a board directive was pinned (announce-to-all only)
}

/** Announce through the backend: to every agent of the pentest (pinned to the board + sent live), or — with
 *  `sessionIds` — live to exactly those sessions and nothing pinned. Returns null when this backend has no
 *  announce endpoint (the caller then uses the client-side path). */
async function announceViaBackend(pentestId: string, text: string, sessionIds?: string[]): Promise<AnnounceResult | null> {
  let res: Response;
  try {
    res = await api(`/api/pentests/${encodeURIComponent(pentestId)}/announce`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(sessionIds ? { text, session_ids: sessionIds } : { text }),
    });
  } catch {
    return null;
  }
  if (res.status === 404 || res.status === 405) return null;
  const data = (await res.json().catch(() => null)) as { ok?: boolean; results?: unknown; pinned?: unknown } | null;
  const sessions = store.getSnapshot();
  const nameOf = (id: string) => sessions.find((s) => s.id === id)?.name ?? id.slice(0, 8);
  if (!res.ok || !data) {
    return { results: (sessionIds ?? []).map((id) => ({ id, name: nameOf(id), outcome: "failed" as const, reason: `request failed (${res.status})` })), pinned: false };
  }
  const raw = data.results && typeof data.results === "object" ? (data.results as Record<string, unknown>) : {};
  // A selected session the backend did not answer for did not get it.
  const ids = sessionIds ? [...new Set([...sessionIds, ...Object.keys(raw)])] : Object.keys(raw);
  const results = ids.map((id) => ({ id, name: nameOf(id), outcome: id in raw ? announceOutcome(raw[id]) : ("failed" as const) }));
  for (const r of results) if (r.outcome === "delivered" || r.outcome === "held") store.addUserLine(r.id, ANNOUNCE_PREFIX + text);
  return { results, pinned: data.pinned === true };
}

/** Announce to the whole pentest, or to the selected sessions only. Uses the backend's announce endpoint and
 *  falls back to the client-side paths (announceToAll / announceToSelected) on a backend without it. */
export async function announce(pentestId: string, text: string, recipients?: { id: string; name: string }[]): Promise<AnnounceResult> {
  const body = text.trim();
  if (!body) return { results: [], pinned: false };
  const viaBackend = await announceViaBackend(pentestId, body, recipients?.map((r) => r.id));
  if (viaBackend) return viaBackend;
  if (recipients) return { results: await announceToSelected(recipients, body), pinned: false };
  const live = store.getSnapshot().filter((s) => s.pentestId === pentestId && s.live && !s.closed);
  await announceToAll(pentestId, body);
  return { results: live.map((s) => ({ id: s.id, name: s.name, outcome: announceExpectation(s) })), pinned: true };
}

/** Announce to SELECTED sessions only: delivered live through the per-session message endpoint, one request
 * per recipient. Deliberately NO board note: a board directive is pentest-wide (or, at best, scoped to a
 * whole attack-surface channel), so it would reach agents that were not selected. A paused session holds
 * the message until it is resumed; a session that is not live is reported, never silently resumed. */
export async function announceToSelected(
  recipients: { id: string; name: string }[],
  text: string,
): Promise<{ id: string; name: string; outcome: AnnounceOutcome; reason?: string }[]> {
  const body = text.trim();
  if (!body) return [];
  const sessions = store.getSnapshot();
  return Promise.all(
    recipients.map(async ({ id, name }) => {
      const session = sessions.find((s) => s.id === id);
      const expected = session ? announceExpectation(session) : "not-live";
      if (expected === "not-live") return { id, name, outcome: "not-live" as const };
      try {
        const res = await api(`/api/sessions/${id}/message`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ text: ANNOUNCE_PREFIX + body }),
        });
        const data = (await res.json().catch(() => null)) as { ok?: boolean; reason?: string } | null;
        if (!res.ok || !data?.ok) {
          const reason = data?.reason || `request failed (${res.status})`;
          return { id, name, outcome: /not live/i.test(reason) ? ("not-live" as const) : ("failed" as const), reason };
        }
        store.addUserLine(id, ANNOUNCE_PREFIX + body);
        return { id, name, outcome: expected };
      } catch {
        return { id, name, outcome: "failed" as const, reason: "the backend did not respond" };
      }
    }),
  );
}

/** Stop all sessions + shut down the backend process cleanly. */
export async function exitApp(): Promise<void> {
  try {
    await api("/api/exit", { method: "POST" });
  } catch {
    /* the process may exit before the response returns — that's expected */
  }
}

/** Run a slash command on a live session (compact / fork / clear). Returns the backend result. */
export async function sessionCommand(id: string, cmd: string, arg?: string): Promise<any> {
  try {
    const res = await api(`/api/sessions/${id}/command`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ cmd, arg }),
    });
    return await res.json();
  } catch {
    return { ok: false, reason: "request failed" };
  }
}

/** Halt the current turn but keep the session alive (returns to idle). Marks it operator-paused so the UI
 * shows a clear "paused" state; sending a message (or a new turn starting) clears it. */
export async function interruptAgent(id: string) {
  const res = await api(`/api/sessions/${id}/interrupt`, { method: "POST" });
  if (res.ok) store.setPaused(id, true);
}

/** #9 — run an OPERATOR command in this window's terminal (agent workspace). Output streams back as events. */
export async function execCommand(id: string, command: string) {
  await api(`/api/sessions/${id}/exec`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ command }),
  });
}

/** #9 — stop the operator command running in this window mid-run (kills its process tree). */
export async function stopExecCommand(id: string) {
  await api(`/api/sessions/${id}/exec-stop`, { method: "POST" });
}

/** Open a REAL interactive terminal (Windows Terminal / cmd) in this agent's workspace — for top/vim/etc. */
export async function openInTerminal(id: string): Promise<{ ok: boolean; detail: string }> {
  try {
    const res = await api(`/api/sessions/${id}/open-terminal`, { method: "POST" });
    return await res.json();
  } catch {
    return { ok: false, detail: "request failed" };
  }
}

/** Change the model of a live session (applies to subsequent turns). */
export async function setAgentModel(id: string, model: string) {
  const res = await api(`/api/sessions/${id}/model`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ model: model || null }),
  });
  const data = await res.json().catch(() => ({ ok: false }));
  return !!data.ok;
}

/** Toggle per-session auto-approve of tool escalations (yolo). */
export async function setAutoApprove(id: string, on: boolean) {
  await api(`/api/sessions/${id}/auto`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ on }),
  });
}

// ---- Real Claude agents (claude-agent-sdk) + human-in-the-loop ----

export interface ClaudeSpawn {
  name: string;
  role?: string;
  system_prompt?: string;
  model?: string;
  runtime?: string; // claude (default) | copilot | openai
  provider_id?: string; // for runtime=openai: which connection
  task?: string;
  parentId?: string | null; // set = a child attached to an existing agent (creates a map edge)
  mcp_ids?: string[]; // external MCP servers to attach to this agent (ADR-046)
  reasoning_effort?: string; // low|medium|high
  force?: boolean; // launch although the preflight reports errors
}

/** Outcome of a launch. `blocked` = the backend refused with 409 and the preflight checks that failed (a
 *  draft pentest, or a first stage with preflight errors); retry with `force` to launch anyway. */
export type SpawnResult =
  | { ok: true }
  | { ok: false; blocked?: { detail: string; checks: PreflightCheck[] }; error?: string };

export async function spawnClaude(cfg: ClaudeSpawn): Promise<SpawnResult> {
  const pentestId = store.getActivePentestId();
  if (!pentestId) return { ok: false, error: "No pentest is selected." };
  const p = store.getActivePentest();
  const parentId = cfg.parentId ?? null;
  const res = await api(`/api/agents/claude${cfg.force ? "?force=true" : ""}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      pentest_id: pentestId,
      name: cfg.name,
      role: cfg.role,
      system_prompt: cfg.system_prompt,
      model: cfg.model,
      runtime: cfg.runtime || "claude",
      provider_id: cfg.provider_id,
      task: cfg.task,
      cwd: p?.working_dir || undefined,
      parent_id: parentId,
      mcp_ids: cfg.mcp_ids,
      reasoning_effort: cfg.reasoning_effort,
      ...(cfg.force ? { force: true } : {}),
    }),
  });
  const data = await res.json().catch(() => null);
  if (!res.ok || !data?.id) {
    const detail = typeof data?.detail === "string" && data.detail ? data.detail : `Launch failed (${res.status}).`;
    if (res.status === 409) {
      const parsed = parsePreflight(data);
      return { ok: false, blocked: { detail, checks: parsed?.checks ?? [] } };
    }
    return { ok: false, error: detail };
  }
  // A child (parent_id set) is created by the backend's `spawned` event (which also draws the map edge),
  // so we must NOT also add it here — that would duplicate the window. A root has no event: add it now.
  if (!parentId) {
    store.addSession(data.id, data.name, pentestId, null, null, cfg.role ?? null, "agent", true);
    store.setSessionModel(data.id, cfg.model ?? "");
    store.setSessionRuntime(data.id, cfg.runtime || "claude", cfg.provider_id);
  }
  return { ok: true };
}

export async function deletePentest(id: string) {
  await api(`/api/pentests/${id}`, { method: "DELETE" });
  store.removePentest(id);
}

/** Approve or deny one permission request. Returns whether the backend took the decision; the request then
 *  leaves its session's approval queue at once. */
export async function resolvePermission(requestId: string, allow: boolean, message?: string): Promise<boolean> {
  let ok = false;
  try {
    const res = await api(`/api/permissions/${requestId}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ allow, message }),
    });
    const data = (await res.json().catch(() => null)) as { ok?: boolean } | null;
    ok = res.ok && data?.ok !== false;
  } catch {
    ok = false;
  }
  if (ok) {
    const owner = store.getSnapshot().find((s) => s.pending?.request_id === requestId || (s.approvals ?? []).some((a) => a.id === requestId));
    if (owner) store.resolveApprovalLocal(owner.id, requestId);
  }
  return ok;
}

/** Always allow (or stop allowing) an approval rule for this pentest. Some rules cannot be allow-listed:
 *  the backend's refusal comes back as the error. */
export async function allowRule(pentestId: string, ruleId: string, allow: boolean): Promise<SaveResult> {
  try {
    const res = await api(pentestUrl(pentestId, "autonomy/allow-rule"), jsonPost({ rule_id: ruleId, allow }));
    const data = (await res.clone().json().catch(() => null)) as { ok?: boolean; reason?: string; allowed_rule_ids?: unknown } | null;
    if (!res.ok) return { ok: false, error: await refusal(res) };
    if (data?.ok === false) return { ok: false, error: data.reason || "This rule cannot be always allowed." };
    const current = store.getPentestSnapshot().list.find((p) => p.id === pentestId)?.allowed_rule_ids ?? [];
    const next = Array.isArray(data?.allowed_rule_ids)
      ? data.allowed_rule_ids.filter((x): x is string => typeof x === "string")
      : allow ? [...new Set([...current, ruleId])] : current.filter((id) => id !== ruleId);
    store.setPentestField(pentestId, "allowed_rule_ids", next);
    return { ok: true };
  } catch {
    return { ok: false, error: "The backend did not respond." };
  }
}

export async function answerAsk(requestId: string, answer: string) {
  await api(`/api/permissions/${requestId}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ answer }),
  });
}

export async function loadFindings(pentestId: string) {
  try {
    const res = await api(`/api/pentests/${pentestId}/findings`);
    store.setFindings(pentestId, await res.json());
  } catch {
    /* backend not up */
  }
}

/** Edit a finding (title/severity/detail/impact/reproduction/cvss/cwe/status). */
export async function updateFinding(pentestId: string, id: string, patch: Partial<Finding>) {
  const res = await api(`/api/pentests/${pentestId}/findings/${id}`, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(patch),
  });
  if (res.ok) store.updateFindingLocal(pentestId, await res.json());
}

export async function deleteFinding(pentestId: string, id: string) {
  await api(`/api/pentests/${pentestId}/findings/${id}`, { method: "DELETE" });
  store.removeFindingLocal(pentestId, id);
}

/** Operator-launched validator scoped to one finding (the "validate" button). */
export async function validateFinding(pentestId: string, fid: string) {
  const res = await api(`/api/pentests/${pentestId}/findings/${fid}/validate`, { method: "POST" });
  if (!res.ok) return;
  const data = await res.json();
  if (data.id) {
    store.addSession(data.id, data.name, pentestId, null, null, "validator", "agent", true);
    store.setActiveView("agents");
    store.focus(data.id);
  }
}

async function postToggle(url: string, on: boolean): Promise<boolean> {
  try {
    const res = await api(url, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ on }) });
    return res.ok;
  } catch {
    return false;
  }
}

/** Toggle automatic agent spawning for a pentest (pause = operator drives the pipeline). Optimistic; rolled
 *  back with a toast when the backend refuses or is unreachable. Returns whether it was applied. */
export async function pauseSpawning(pentestId: string, on: boolean): Promise<boolean> {
  const before = store.getPentestSnapshot().list.find((p) => p.id === pentestId);
  applySpawnPaused(pentestId, on, on ? null : undefined);
  if (await postToggle(`/api/pentests/${pentestId}/pause-spawning`, on)) return true;
  applySpawnPaused(pentestId, !!before?.spawn_paused, before?.spawn_paused_reason ?? null);
  toast(on ? "Could not pause spawning. Nothing was changed." : "Could not resume spawning. It is still paused.", "error");
  return false;
}

/** Toggle the phase gate (off = agents ask before each phase; on = hands-off auto-proceed). Optimistic with
 *  rollback + toast, like pauseSpawning. */
export async function setAutoProceed(pentestId: string, on: boolean): Promise<boolean> {
  const before = !!store.getPentestSnapshot().list.find((p) => p.id === pentestId)?.auto_proceed;
  store.setPentestField(pentestId, "auto_proceed", on); // optimistic
  if (await postToggle(`/api/pentests/${pentestId}/auto-proceed`, on)) return true;
  store.setPentestField(pentestId, "auto_proceed", before);
  toast(`Could not turn auto-proceed ${on ? "on" : "off"}. Nothing was changed.`, "error");
  return false;
}

/** Apply a small change set to a RUNNING pentest right away (the Overview's live controls): optimistic, then
 *  the same full-record PUT the settings form uses; on failure the changed fields are put back and a toast
 *  says so. `what` names the change for that toast ("the autonomy level"). */
export async function patchPentestLive(current: Pentest, changes: PentestChanges, what: string): Promise<boolean> {
  const previous: Record<string, unknown> = {};
  const record = current as unknown as Record<string, unknown>;
  for (const key of Object.keys(changes)) previous[key] = record[key];
  store.upsertPentest({ ...current, ...changes } as Pentest);
  let detail = "";
  try {
    const res = await api(`/api/pentests/${current.id}`, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(buildPentestPayload(current, changes)),
    });
    const data = (await res.json().catch(() => null)) as unknown;
    if (res.ok && isPentest(data)) {
      store.upsertPentest(data);
      return true;
    }
    detail = isObject(data) && typeof data.detail === "string" ? data.detail : `request failed (${res.status})`;
  } catch {
    detail = "the backend did not respond";
  }
  // Roll back only the fields this call changed, on top of whatever the record is now.
  const latest = store.getPentestSnapshot().list.find((p) => p.id === current.id);
  if (latest) store.upsertPentest({ ...latest, ...previous } as Pentest);
  toast(`Could not change ${what}: ${detail}. Nothing was changed.`, "error");
  return false;
}

export async function createFinding(pentestId: string, patch: Partial<Finding>) {
  const res = await api(`/api/pentests/${pentestId}/findings`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(patch),
  });
  if (res.ok) store.addFindingLocal(await res.json());
}

// ---- Pentest data (the shared knowledge store) ----

export async function loadData(pentestId: string) {
  try {
    const res = await api(`/api/pentests/${pentestId}/data`);
    store.setData(pentestId, await res.json());
  } catch {
    /* backend not up */
  }
}

/** Create a knowledge row. It is in the list at once (an optimistic row with a temporary id) and replaced by
 *  the stored row when the backend answers; on failure it is taken out again. Returns the stored row, or
 *  null when it could not be created. `onInsert` hears the id to show: the temporary one, then the real one. */
export async function createDataEntry(
  pentestId: string,
  entry: Partial<DataEntry> & { location?: string },
  onInsert?: (id: string) => void,
): Promise<DataEntry | null> {
  const tempId = `tmp-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`;
  const now = new Date().toISOString();
  store.upsertDataLocal({
    id: tempId, kind: entry.kind ?? "note", title: entry.title ?? "Untitled", body: entry.body ?? "",
    data: entry.location ? { location: entry.location } : {}, tags: entry.tags ?? [], source_role: "operator",
    created_at: now, updated_at: now,
  }, pentestId);
  onInsert?.(tempId);
  try {
    const res = await api(`/api/pentests/${pentestId}/data`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(entry),
    });
    const stored = res.ok ? ((await res.json().catch(() => null)) as DataEntry | null) : null;
    store.removeDataLocal(pentestId, tempId);
    if (!stored || typeof stored.id !== "string") return null;
    store.upsertDataLocal(stored, pentestId);
    onInsert?.(stored.id);
    return stored;
  } catch {
    store.removeDataLocal(pentestId, tempId);
    return null;
  }
}

export async function updateDataEntry(
  pentestId: string,
  id: string,
  patch: Partial<DataEntry> & { location?: string },
): Promise<DataEntry | null> {
  try {
    const res = await api(`/api/pentests/${pentestId}/data/${id}`, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(patch),
    });
    const stored = res.ok ? ((await res.json().catch(() => null)) as DataEntry | null) : null;
    if (!stored || typeof stored.id !== "string") return null;
    store.upsertDataLocal(stored, pentestId);
    return stored;
  } catch {
    return null;
  }
}

export async function deleteDataEntry(pentestId: string, id: string) {
  await api(`/api/pentests/${pentestId}/data/${id}`, { method: "DELETE" });
  store.removeDataLocal(pentestId, id);
}

// ---- Findings integrity check ----
import type { IntegrityRow } from "./types";
export type { IntegrityRow };

/** Run the mechanical integrity check over a pentest's findings. [] = clean (or the request failed). */
export async function loadIntegrity(pentestId: string): Promise<IntegrityRow[]> {
  try {
    const res = await api(`/api/pentests/${pentestId}/integrity`);
    if (!res.ok) return [];
    const rows = (await res.json()) as unknown;
    return Array.isArray(rows) ? (rows as IntegrityRow[]) : [];
  } catch {
    return [];
  }
}

// ---- Managed target (backend/app/target_manager.py) ----
import type { TargetResult, TargetStatus } from "./types";

const isTargetStatus = (v: unknown): v is TargetStatus =>
  !!v && typeof v === "object" && typeof (v as TargetStatus).state === "string";

/** Current target status + the last `lines` log lines. null = the request failed (backend down, 404…). */
export async function loadTarget(pentestId: string, lines = 100): Promise<TargetStatus | null> {
  try {
    const res = await api(`/api/pentests/${encodeURIComponent(pentestId)}/target?lines=${lines}`);
    if (!res.ok) return null;
    const body = (await res.json()) as unknown;
    return isTargetStatus(body) ? body : null;
  } catch {
    return null;
  }
}

async function targetAction(pentestId: string, action: "start" | "stop" | "restart"): Promise<TargetResult> {
  try {
    const res = await api(`/api/pentests/${encodeURIComponent(pentestId)}/target/${action}`, { method: "POST" });
    const body = (await res.json().catch(() => null)) as unknown;
    if (res.ok && isTargetStatus(body)) return { ok: true, status: body };
    const detail = body && typeof body === "object" ? (body as { detail?: unknown }).detail : null;
    return { ok: false, error: typeof detail === "string" && detail ? detail : `Request failed (${res.status})` };
  } catch {
    return { ok: false, error: "The backend did not respond." };
  }
}

export const startTarget = (pentestId: string) => targetAction(pentestId, "start");
export const stopTarget = (pentestId: string) => targetAction(pentestId, "stop");
export const restartTarget = (pentestId: string) => targetAction(pentestId, "restart");

import { asTrafficItem, type ReplayResult, type TrafficDetail, type TrafficItem } from "./traffic";
import type { NotifyPatch } from "./notifySettings";
import type { ResearchPatch } from "./researchSettings";
import type { ClaudeTokenPatch } from "./claudeToken";

// ---- Usage, coverage, autonomy, sandbox status, lessons, retest ----
import type {
  AutonomyLogEntry,
  AutonomyStatus,
  Coverage,
  Lesson,
  PentestUsage,
  RetestResult,
  SandboxStatus,
  SandboxBackends,
} from "./types";

const isObject = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);

// Several components need the same resource when a pentest opens (the shell's badge, the Overview's KPI and
// the Loot view all want the loot list, and so on). GETs are therefore shared per URL: callers that ask
// while a request is in flight — or within REUSE_MS of its answer — get that same answer. A caller that
// needs the state AFTER something changed (an event, a delete) passes `fresh` and always gets a new request.
const REUSE_MS = 1500;

/** Every request this module makes. Anything that is not a GET changes server state, so the shared GET
 *  answers are dropped when it starts AND when it finishes: a read made right after a create / update /
 *  delete can never be served from before it. */
function api(input: string, init?: RequestInit): Promise<Response> {
  const mutation = !!init?.method && init.method.toUpperCase() !== "GET";
  if (!mutation) return fetch(input, init).then(checkAuth);
  invalidateGets();
  return fetch(input, withCsrfHeader(init)).then(checkAuth).finally(invalidateGets);
}

/** The backend refuses a cookie-authenticated state change that lacks this header (a cross-site page cannot
 *  send a custom header without a CORS preflight the backend never grants). */
export function withCsrfHeader(init?: RequestInit): RequestInit {
  const headers = new Headers(init?.headers);
  headers.set("X-Sonata", "1");
  return { ...init, headers };
}

let signingIn = false;
/** A 401 from the API means the session cookie is missing or stale (the backend restarted with a new
 *  token): send the browser to the sign-in page once. */
function checkAuth(res: Response): Response {
  if (res.status === 401 && !signingIn && typeof window !== "undefined" && window.location?.assign) {
    signingIn = true;
    window.location.assign("/auth");
  }
  return res;
}
/** Forget every shared GET answer (exported for tests). */
export function invalidateGets() {
  sharedGets.clear();
}
const sharedGets = new Map<string, { promise: Promise<unknown | null>; settledAt: number | null }>();

/** GET a JSON body. null = the request failed or the endpoint does not exist (older backend) — never throws. */
async function getJson(url: string, fresh = false): Promise<unknown | null> {
  const known = sharedGets.get(url);
  if (!fresh && known && (known.settledAt === null || Date.now() - known.settledAt < REUSE_MS)) return known.promise;
  const entry: { promise: Promise<unknown | null>; settledAt: number | null } = { promise: Promise.resolve(null), settledAt: null };
  entry.promise = (async () => {
    try {
      const res = checkAuth(await fetch(url));
      if (!res.ok) return null;
      return (await res.json()) as unknown;
    } catch {
      return null;
    } finally {
      entry.settledAt = Date.now();
      // Drop the entry once it can no longer be reused, so the map never grows with stale URLs.
      setTimeout(() => {
        if (sharedGets.get(url) === entry) sharedGets.delete(url);
      }, REUSE_MS);
    }
  })();
  sharedGets.set(url, entry);
  return entry.promise;
}

const pentestUrl = (pentestId: string, path: string) => `/api/pentests/${encodeURIComponent(pentestId)}/${path}`;

async function errorDetail(res: Response): Promise<string> {
  const body = (await res.json().catch(() => null)) as unknown;
  const detail = isObject(body) ? body.detail : null;
  return typeof detail === "string" && detail ? detail : `Request failed (${res.status})`;
}

/** Token totals, cost estimate, budget state and per-agent rows. null = unavailable. */
export async function loadUsage(pentestId: string): Promise<PentestUsage | null> {
  const body = await getJson(pentestUrl(pentestId, "usage"));
  return isObject(body) && isObject(body.tokens) && Array.isArray(body.agents) ? (body as unknown as PentestUsage) : null;
}

/** File-index coverage. null = unavailable. */
export async function loadCoverage(pentestId: string): Promise<Coverage | null> {
  const body = await getJson(pentestUrl(pentestId, "coverage"));
  return isObject(body) && typeof body.has_index === "boolean" ? (body as unknown as Coverage) : null;
}

/** Live autonomy status (counters, state, who is waiting on the operator). null = endpoint unavailable. */
export async function loadAutonomy(pentestId: string): Promise<AutonomyStatus | null> {
  const body = await getJson(pentestUrl(pentestId, "autonomy"));
  if (!isObject(body)) return null;
  const status = body as AutonomyStatus;
  if ("idle_since" in status) notePipelineIdle(pentestId, status.idle_since, status.idle_reason);
  if (typeof status.spawn_paused === "boolean") applySpawnPaused(pentestId, status.spawn_paused);
  return status;
}

/** The most recent autonomy decisions. null = endpoint unavailable. */
export async function loadAutonomyLog(pentestId: string, limit = 50): Promise<AutonomyLogEntry[] | null> {
  const body = await getJson(pentestUrl(pentestId, `autonomy-log?limit=${limit}`));
  return Array.isArray(body) ? (body.filter(isObject) as AutonomyLogEntry[]) : null;
}

/** The isolation choices (Host / Docker) with availability + the backend's OS. null = endpoint unavailable. */
export async function loadSandboxBackends(fresh = true, reprobe = false): Promise<SandboxBackends | null> {
  const body = await getJson(`/api/sandbox/backends${reprobe ? "?refresh=true" : ""}`, fresh || reprobe);
  if (!isObject(body) || !Array.isArray((body as { backends?: unknown }).backends)) return null;
  return body as unknown as SandboxBackends;
}

/** Sandbox container + per-worker containment. null = endpoint unavailable. */
export async function loadSandbox(pentestId: string): Promise<SandboxStatus | null> {
  const body = await getJson(pentestUrl(pentestId, "sandbox"));
  return isObject(body) ? (body as SandboxStatus) : null;
}

/** Stop the pentest's sandbox container. */
export async function stopSandbox(pentestId: string): Promise<{ ok: boolean; error?: string }> {
  try {
    const res = await api(pentestUrl(pentestId, "sandbox/stop"), { method: "POST" });
    return res.ok ? { ok: true } : { ok: false, error: await errorDetail(res) };
  } catch {
    return { ok: false, error: "The backend did not respond." };
  }
}

/** Every stored lesson, newest first. null = unavailable. */
export async function loadLessons(): Promise<Lesson[] | null> {
  const body = await getJson("/api/lessons");
  if (!Array.isArray(body)) return null;
  return body.filter((row) => isObject(row) && typeof row.id === "string") as unknown as Lesson[];
}

/** Edit a lesson's title / tags / body. Returns the stored (re-sanitised) lesson, or null on failure. */
export async function updateLesson(
  id: string,
  patch: { title?: string; tags?: string[]; body?: string },
): Promise<Lesson | null> {
  try {
    const res = await api(`/api/lessons/${encodeURIComponent(id)}`, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(patch),
    });
    if (!res.ok) return null;
    const body = (await res.json()) as unknown;
    return isObject(body) && typeof body.id === "string" ? (body as unknown as Lesson) : null;
  } catch {
    return null;
  }
}

export async function deleteLesson(id: string): Promise<boolean> {
  try {
    const res = await api(`/api/lessons/${encodeURIComponent(id)}`, { method: "DELETE" });
    return res.ok;
  } catch {
    return false;
  }
}

/** Launch one retester per finding (no ids = every validated finding). The launched agents get windows. */
export async function retestFindings(
  pentestId: string,
  findingIds?: string[],
): Promise<{ ok: true; result: RetestResult } | { ok: false; error: string }> {
  try {
    const res = await api(pentestUrl(pentestId, "retest"), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(findingIds && findingIds.length ? { finding_ids: findingIds } : {}),
    });
    if (!res.ok) return { ok: false, error: await errorDetail(res) };
    const body = (await res.json().catch(() => null)) as unknown;
    if (!isObject(body)) return { ok: false, error: "Unexpected response from the backend." };
    const result: RetestResult = {
      launched: Array.isArray(body.launched) ? (body.launched.filter(isObject) as RetestResult["launched"]) : [],
      skipped: Array.isArray(body.skipped) ? (body.skipped.filter(isObject) as RetestResult["skipped"]) : [],
    };
    // A root agent has no `spawned` event — register its window here (addSession ignores a known id).
    for (const a of result.launched) {
      if (a.id) store.addSession(a.id, a.name || "retest", pentestId, null, null, a.role || "retester", "agent", true);
    }
    return { ok: true, result };
  } catch {
    return { ok: false, error: "The backend did not respond." };
  }
}

// ---- Engagement-wide loot (credentials / secrets / flags / host facts) ----
// A small per-pentest cache of the REDACTED loot list, with its own subscription (kept out of the global
// store on purpose). Full values are NEVER cached — reveal/copy fetch reveal=true at click time and the
// caller holds the plaintext only in local component state.

let lootByPentest: Record<string, Loot[]> = {};
const lootListeners = new Set<() => void>();
const subscribeLoot = (l: () => void) => {
  lootListeners.add(l);
  return () => lootListeners.delete(l);
};

const asLootRows = (body: unknown): Loot[] | null =>
  Array.isArray(body) ? (body.filter(isObject) as unknown as Loot[]) : null;

/** Fetch a pentest's loot (values redacted) and update the shared cache. Returns the rows, or null when the
 *  endpoint is unavailable (older backend / request failed) — the cache is left untouched. */
export async function loadLoot(pentestId: string, fresh = false): Promise<Loot[] | null> {
  const rows = asLootRows(await getJson(pentestUrl(pentestId, "loot?reveal=false"), fresh));
  if (rows) {
    lootByPentest = { ...lootByPentest, [pentestId]: rows };
    lootListeners.forEach((l) => l());
  }
  return rows;
}

/** Fetch the loot list with full (revealed) values — NOT cached. null when unavailable. */
export async function revealLoot(pentestId: string): Promise<Loot[] | null> {
  return asLootRows(await getJson(pentestUrl(pentestId, "loot?reveal=true"), true)); // plaintext is never shared or kept
}

/** Delete one loot entry, then refresh the cache. Returns true when it was removed. */
export async function deleteLoot(pentestId: string, lootId: string): Promise<boolean> {
  try {
    const res = await api(pentestUrl(pentestId, `loot/${encodeURIComponent(lootId)}`), { method: "DELETE" });
    const data = (await res.json().catch(() => null)) as { deleted?: boolean } | null;
    if (res.ok) await loadLoot(pentestId, true);
    return !!(res.ok && data?.deleted);
  } catch {
    return false;
  }
}

/** The redacted loot cache, keyed by pentest id. Updated by loadLoot. */
export function useLoot(): Record<string, Loot[]> {
  return useSyncExternalStore(subscribeLoot, () => lootByPentest, () => lootByPentest);
}

// ---- Guided setup + preflight ----
// Every call is guarded: an older backend (404), a refusal (409) or a dropped connection comes back as a
// value the caller can render, never as a thrown error.

const jsonPost = (body: unknown): RequestInit => ({
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify(body),
});

const isPentest = (v: unknown): v is Pentest => isObject(v) && typeof v.id === "string" && typeof v.name === "string";

/** Is `key` one of the fields the pentest PUT body carries? (Anything else — e.g. `agents` — has its own endpoint.) */
export function isPentestField(key: string): key is (typeof PENTEST_FIELDS)[number] {
  return (PENTEST_FIELDS as readonly string[]).includes(key);
}

/** Re-read one pentest record from the server (there is no single-record GET; the list is small). */
export async function refreshPentest(pentestId: string): Promise<Pentest | null> {
  const body = await getJson("/api/pentests", true);
  if (!Array.isArray(body)) return null;
  const found = body.find((p) => isPentest(p) && p.id === pentestId) as Pentest | undefined;
  if (found) store.upsertPentest(found);
  return found ?? null;
}

// The setup agent changed a draft: the store already merged the patch; reconcile with the stored record.
store.onSetupUpdate((u) => {
  void refreshPentest(u.pentestId);
});

// Why the setup agent could not start for a pentest (no runtime available) — shown by the checklist-only flow.
const setupBlocked = new Map<string, string>();
export const setupBlockedReason = (pentestId: string): string | null => setupBlocked.get(pentestId) ?? null;

export interface SetupInput {
  mode?: string;
  name?: string;
  runtime?: string;
  model?: string;
  provider_id?: string;
  seed_text?: string;
  pentest_id?: string; // attach a setup agent to an existing draft
}

export type SetupStart =
  | { ok: true; pentest: Pentest; sessionId: string }
  | { ok: false; status: number; error: string; pentest?: Pentest };

/** Create a draft pentest with a setup agent attached (or attach one to an existing draft). 409 = no runtime
 *  is available: the caller continues into the checklist-only flow with the returned / created draft. */
export async function startSetup(input: SetupInput): Promise<SetupStart> {
  let res: Response;
  try {
    res = await api("/api/pentests/setup", jsonPost(input));
  } catch {
    return { ok: false, status: 0, error: "The backend did not respond." };
  }
  const body = (await res.json().catch(() => null)) as unknown;
  const pentest = isObject(body) && isPentest(body.pentest) ? body.pentest : null;
  const session = isObject(body) && isObject(body.session) && typeof body.session.id === "string" ? body.session : null;
  if (res.ok && pentest && session) {
    setupBlocked.delete(pentest.id);
    if (store.getPentestSnapshot().list.some((p) => p.id === pentest.id)) store.upsertPentest(pentest);
    else store.addPentest(pentest);
    const sid = session.id as string;
    const name = typeof session.name === "string" && session.name ? session.name : "Setup agent";
    // Replay first (a brand-new pentest is hydrated the moment it becomes active, which rebuilds its sessions
    // from the transcript + live list), then make sure the setup session exists and is marked as one.
    await hydratePentest(pentest.id);
    store.addSession(sid, name, pentest.id, null, null, null, "setup", true);
    store.setSessionKind(sid, "setup");
    if (input.model) store.setSessionModel(sid, input.model);
    if (input.runtime) store.setSessionRuntime(sid, input.runtime, input.provider_id ?? null);
    return { ok: true, pentest, sessionId: sid };
  }
  const detail = isObject(body) && typeof body.detail === "string" && body.detail ? body.detail : `Request failed (${res.status})`;
  if (pentest) {
    setupBlocked.set(pentest.id, detail);
    if (store.getPentestSnapshot().list.some((p) => p.id === pentest.id)) store.upsertPentest(pentest);
    else store.addPentest(pentest);
  }
  return { ok: false, status: res.status, error: detail, pentest: pentest ?? undefined };
}

/** Record why the setup agent is unavailable for a pentest (drives the checklist-only explanation). */
export function noteSetupBlocked(pentestId: string, reason: string | null) {
  if (reason) setupBlocked.set(pentestId, reason);
  else setupBlocked.delete(pentestId);
}

/** Create a draft without a setup agent (the checklist-only flow). null when the backend refuses. */
export async function createDraftPentest(input: PentestInput, blockedReason?: string): Promise<Pentest | null> {
  try {
    const res = await api("/api/pentests", jsonPost({ ...input, status: "draft" }));
    const body = (await res.json().catch(() => null)) as unknown;
    if (!res.ok || !isPentest(body)) return null;
    if (blockedReason) setupBlocked.set(body.id, blockedReason);
    store.addPentest(body);
    return body;
  } catch {
    return null;
  }
}

export interface PreflightOptions {
  probe?: boolean; // send one request to each listed target
  verify?: boolean; // live round-trip per model connection, MCP servers, managed target, sandbox image
}

const preflightQuery = (o: PreflightOptions = {}) => `probe=${o.probe ? "true" : "false"}${o.verify ? "&verify=true" : ""}`;

/** The preflight checklist of a stored pentest. null = unavailable (older backend / request failed). */
export async function runPreflight(pentestId: string, options: PreflightOptions = {}): Promise<PreflightResult | null> {
  return parsePreflight(await getJson(pentestUrl(pentestId, `preflight?${preflightQuery(options)}`)));
}

/** The preflight checklist of an unsaved configuration (the manual create form). null = unavailable. */
export async function runPreflightDraft(draft: PentestInput, options: PreflightOptions = {}): Promise<PreflightResult | null> {
  try {
    const res = await api(`/api/preflight?${preflightQuery(options)}`, jsonPost(draft));
    if (!res.ok) return null;
    return parsePreflight(await res.json());
  } catch {
    return null;
  }
}

/** Apply one check's suggested fix. Returns the fresh checklist (the pentest record is updated in the store),
 *  or an error message. */
export async function applyPreflightFix(
  pentestId: string,
  checkId: string,
): Promise<{ ok: true; result: PreflightResult | null } | { ok: false; error: string }> {
  try {
    const res = await api(pentestUrl(pentestId, "preflight/apply"), jsonPost({ check_id: checkId }));
    if (!res.ok) return { ok: false, error: await errorDetail(res) };
    const body = (await res.json().catch(() => null)) as unknown;
    if (isObject(body) && isPentest(body.pentest)) store.upsertPentest(body.pentest);
    else await refreshPentest(pentestId);
    return { ok: true, result: parsePreflight(body) };
  } catch {
    return { ok: false, error: "The backend did not respond." };
  }
}

export type ActivateResult =
  | { ok: true; pentest: Pentest | null; result: PreflightResult | null; launched: boolean }
  | {
      ok: false; status: number; detail: string; checks: PreflightCheck[];
      needsAuthorization?: boolean; authorizationPrompt?: string;
    };

/** Turn a draft into an active engagement (and launch its first stage when `launch`). 409 = preflight errors
 *  or a failed live verification remain: `checks` lists them; pass `force` to start anyway. */
export async function activatePentest(
  pentestId: string,
  options: { force?: boolean; launch?: boolean; verify?: boolean; confirm_authorization?: boolean } = {},
): Promise<ActivateResult> {
  let res: Response;
  try {
    res = await api(pentestUrl(pentestId, "activate"), jsonPost(options));
  } catch {
    return { ok: false, status: 0, detail: "The backend did not respond.", checks: [] };
  }
  const body = (await res.json().catch(() => null)) as unknown;
  if (!res.ok) {
    const inner = isObject(body) && isObject(body.detail) ? body.detail : isObject(body) ? body : null;
    const raw = inner && typeof inner.detail === "string" && inner.detail ? inner.detail : null;
    const detail = raw ?? `Request failed (${res.status})`;
    const needs = !!inner && inner.needs_authorization === true;
    return {
      ok: false, status: res.status, detail, checks: parsePreflight(inner)?.checks ?? [],
      ...(needs ? { needsAuthorization: true } : {}),
      ...(needs && typeof inner?.authorization_prompt === "string" ? { authorizationPrompt: inner.authorization_prompt } : {}),
    };
  }
  const pentest = isObject(body) && isPentest(body.pentest) ? body.pentest : null;
  const launchedRaw = isObject(body) ? body.launched : null;
  const launched = Array.isArray(launchedRaw) ? launchedRaw.length > 0 : !!launchedRaw;
  if (pentest) store.upsertPentest(pentest);
  else await refreshPentest(pentestId);
  if (launched) {
    // Launched root agents have no `spawned` event — rebuild this pentest's sessions from the live list.
    hydrated.delete(pentestId);
    void hydratePentest(pentestId);
  }
  return { ok: true, pentest, result: parsePreflight(body), launched };
}

// ---- Orchestrator mode (backend/app/orchestrator.py) ----
// A per-pentest cache of the orchestrator snapshot with its own subscription. Bus events patch it at once
// and schedule one debounced refetch; views add a visibility-aware fallback poll that stays quiet while
// events are flowing (useOrchestrator).
import {
  createRateLimiter, decisionToast, parseSnapshot, patchSnapshot,
  type OrchestratorEvent, type OrchestratorSnapshot, type Proposal, type ProposalDecision,
} from "./orchestrator";

let orchestratorByPentest: Record<string, OrchestratorSnapshot> = {};
const orchestratorListeners = new Set<() => void>();
const orchestratorEventAt = new Map<string, number>(); // pentest id → ms of the last bus event
const orchestratorTimers = new Map<string, number>();
const ORCHESTRATOR_DEBOUNCE_MS = 350;
const decisionToasts = createRateLimiter(3, 20_000);

// Every proposal seen this page-session, by pentest and id. The snapshot only lists PENDING proposals and
// the decision log only a summary, so this is what lets the log's detail panel show the full brief.
const proposalsSeen = new Map<string, Map<string, Proposal>>();
function rememberProposals(pentestId: string, proposals: Proposal[]) {
  const seen = proposalsSeen.get(pentestId) ?? proposalsSeen.set(pentestId, new Map()).get(pentestId)!;
  for (const p of proposals) seen.set(p.id, { ...seen.get(p.id), ...p });
}
/** The full proposal behind a decision-log entry, when it was seen this page-session. */
export const proposalArchive = (pentestId: string, proposalId: string): Proposal | null =>
  proposalsSeen.get(pentestId)?.get(proposalId) ?? null;

function setOrchestrator(pentestId: string, snapshot: OrchestratorSnapshot) {
  rememberProposals(pentestId, snapshot.proposals);
  orchestratorByPentest = { ...orchestratorByPentest, [pentestId]: snapshot };
  orchestratorListeners.forEach((l) => l());
}

/** Fetch a pentest's orchestrator snapshot into the cache. null = unavailable (the cache is left as it is). */
export async function loadOrchestrator(pentestId: string, fresh = false): Promise<OrchestratorSnapshot | null> {
  const snapshot = parseSnapshot(await getJson(pentestUrl(pentestId, "orchestrator"), fresh));
  if (snapshot) setOrchestrator(pentestId, snapshot);
  return snapshot;
}

/** ms since the last orchestrator bus event of this pentest (Infinity when none arrived). */
export const orchestratorQuietFor = (pentestId: string, now = Date.now()): number =>
  now - (orchestratorEventAt.get(pentestId) ?? -Infinity);

store.onOrchestratorEvent((ev) => {
  const pid = ev.pentest_id;
  if (!pid) return;
  orchestratorEventAt.set(pid, Date.now());
  const event = ev as unknown as OrchestratorEvent;
  if ((event.kind === "orchestrator_proposal" || event.kind === "orchestrator_decision") && event.proposal?.id) {
    rememberProposals(pid, [event.proposal]);
  }
  const current = orchestratorByPentest[pid];
  if (current) {
    const { snapshot } = patchSnapshot(current, event);
    if (snapshot !== current) setOrchestrator(pid, snapshot);
  }
  // One refetch per burst reconciles what the events do not carry (queue items, the state note, status).
  const pending = orchestratorTimers.get(pid);
  if (pending !== undefined) window.clearTimeout(pending);
  orchestratorTimers.set(pid, window.setTimeout(() => {
    orchestratorTimers.delete(pid);
    void loadOrchestrator(pid, true); // after an event: never a shared, possibly older answer
  }, ORCHESTRATOR_DEBOUNCE_MS));
  // Decisions the operator should notice — only for the pentest on screen, and never a flood.
  if (event.kind === "orchestrator_decision" && event.proposal && pid === store.getActivePentestId()) {
    const sessions = store.getSnapshot();
    const note = decisionToast(event.proposal, (id) => sessions.find((s) => s.id === id)?.name ?? null);
    if (note) {
      const skipped = decisionToasts.pass(Date.now());
      if (skipped !== null) toast(skipped ? `${note.text} (and ${skipped} more orchestrator decision${skipped === 1 ? "" : "s"})` : note.text, note.kind, 7000);
    }
  }
});

/** The cached orchestrator snapshots, keyed by pentest id. */
export function useOrchestratorSnapshots(): Record<string, OrchestratorSnapshot> {
  return useSyncExternalStore(
    (l) => {
      orchestratorListeners.add(l);
      return () => orchestratorListeners.delete(l);
    },
    () => orchestratorByPentest,
    () => orchestratorByPentest,
  );
}

export interface DecideInput {
  decision: ProposalDecision;
  reason?: string;
  role?: string;
  brief?: string;
  target?: string;
  model?: string;
  handover_to?: string;
}

/** The operator decides (or overrides) a pending proposal. The refusal reason comes back for the form. */
export async function decideProposal(pentestId: string, proposalId: string, input: DecideInput): Promise<SaveResult> {
  try {
    const res = await api(pentestUrl(pentestId, `orchestrator/proposals/${encodeURIComponent(proposalId)}/decide`), jsonPost(input));
    if (!res.ok) return { ok: false, error: await refusal(res) };
    const data = (await res.json().catch(() => null)) as { ok?: boolean; error?: string } | null;
    void loadOrchestrator(pentestId, true);
    if (data && data.ok === false) return { ok: false, error: data.error || "The decision could not be carried out." };
    return { ok: true };
  } catch {
    return { ok: false, error: "The backend did not respond." };
  }
}

/** Turn orchestrator mode on / off (or change its decision timeout) on a running pentest. Turning it off
 *  flushes the pending proposals through the normal pipeline; `flushed` says how many. */
export async function setOrchestratorSettings(
  pentestId: string,
  patch: { orchestrator_mode?: boolean; orchestrator_decision_timeout_s?: number },
): Promise<{ ok: true; flushed: number } | { ok: false; error: string }> {
  try {
    const res = await api(pentestUrl(pentestId, "orchestrator/settings"), jsonPost(patch));
    if (!res.ok) return { ok: false, error: await refusal(res) };
    const data = (await res.json().catch(() => null)) as { orchestrator_mode?: unknown; orchestrator_decision_timeout_s?: unknown; flushed?: unknown } | null;
    if (typeof data?.orchestrator_mode === "boolean") store.setPentestField(pentestId, "orchestrator_mode", data.orchestrator_mode);
    if (typeof data?.orchestrator_decision_timeout_s === "number") {
      store.setPentestField(pentestId, "orchestrator_decision_timeout_s", data.orchestrator_decision_timeout_s);
    }
    void loadOrchestrator(pentestId, true);
    return { ok: true, flushed: Array.isArray(data?.flushed) ? data.flushed.length : 0 };
  } catch {
    return { ok: false, error: "The backend did not respond." };
  }
}

// ---- Dead-pipeline state (pipeline_idle events + the autonomy status' idle_since / idle_reason) ----
import type { PipelineIdle, ReportIssue } from "./runInsights";

let pipelineIdle: Record<string, PipelineIdle> = {};
const pipelineIdleListeners = new Set<() => void>();
function setPipelineIdle(pentestId: string, idle: PipelineIdle | null) {
  const cur = pipelineIdle[pentestId];
  if (!idle && !cur) return;
  if (idle && cur && cur.since === idle.since && cur.reason === idle.reason) return;
  const next = { ...pipelineIdle };
  if (idle) next[pentestId] = idle;
  else delete next[pentestId];
  pipelineIdle = next;
  pipelineIdleListeners.forEach((l) => l());
}

/** Record what an autonomy status says about the pipeline being idle (called by whoever polls it). */
export function notePipelineIdle(pentestId: string, since: number | string | null | undefined, reason: string | null | undefined) {
  const at = typeof since === "number" ? since : since ? Date.parse(since) / 1000 : NaN;
  setPipelineIdle(pentestId, Number.isFinite(at) && at > 0 ? { since: at, reason: reason ?? "" } : null);
}

store.onPentestEvent((ev) => {
  const pid = ev.pentest_id;
  if (!pid) return;
  if (ev.kind === "pipeline_idle") {
    const idleFor = typeof ev.idle_s === "number" ? ev.idle_s : 0;
    setPipelineIdle(pid, { since: (ev.ts ?? Date.now() / 1000) - idleFor, reason: ev.reason ?? "" });
  } else if (ev.kind === "resync" && pid === store.getActivePentestId()) {
    // The server could not deliver part of the stream: fetch what is missing, or rebuild if that fails.
    void catchUp(pid, typeof ev.since === "number" ? ev.since : store.getLastSeq()).then((ok) => {
      if (!ok) {
        hydrated.delete(pid);
        void hydratePentest(pid);
      }
    });
  }
});

/** Why and since when nothing is running, by pentest id (absent = not idle, or unknown). */
export function usePipelineIdle(): Record<string, PipelineIdle> {
  return useSyncExternalStore(
    (l) => {
      pipelineIdleListeners.add(l);
      return () => pipelineIdleListeners.delete(l);
    },
    () => pipelineIdle,
    () => pipelineIdle,
  );
}

/** The report's consistency check. null = unavailable (older backend / request failed). */
export async function loadReportCheck(pentestId: string): Promise<ReportIssue[] | null> {
  const body = await getJson(pentestUrl(pentestId, "report/check"));
  if (!isObject(body) || !Array.isArray(body.issues)) return null;
  return body.issues.filter((i) => isObject(i) && typeof i.kind === "string") as unknown as ReportIssue[];
}

// ---- Traffic: recorded HTTP evidence + operator replay (backend/app/traffic_api.py) ----

/** The pentest's recorded exchanges, newest first. null when the request failed. Not cached: the list grows
 *  while agents run, and the view polls it. */
export async function loadTraffic(pentestId: string): Promise<{ items: TrafficItem[]; total: number } | null> {
  const body = await getJson(pentestUrl(pentestId, "traffic"), true);
  if (!isObject(body) || !Array.isArray(body.items)) return null;
  const items = body.items.map(asTrafficItem).filter((x): x is TrafficItem => x !== null);
  return { items, total: typeof body.total === "number" ? body.total : items.length };
}

/** One exchange with its request / response text. null when it does not exist or the request failed. */
export async function loadExchange(pentestId: string, evidenceId: string): Promise<TrafficDetail | null> {
  const body = await getJson(pentestUrl(pentestId, `traffic/${encodeURIComponent(evidenceId)}`), true);
  const item = asTrafficItem(body);
  if (!item || !isObject(body)) return null;
  return {
    ...item,
    request: typeof body.request === "string" ? body.request : "",
    request_cut: body.request_cut === true,
    response: typeof body.response === "string" ? body.response : "",
    response_cut: body.response_cut === true,
    intact: typeof body.intact === "boolean" ? body.intact : null,
    redirects: Array.isArray(body.redirects) ? body.redirects.filter((x): x is string => typeof x === "string") : [],
  };
}

/** Replay a recorded exchange as the operator. Returns the result, or { failed } with the backend's reason. */
export async function replayExchange(
  pentestId: string,
  evidenceId: string,
  opts: { confirm?: boolean; headers?: Record<string, string> } = {},
): Promise<ReplayResult | { failed: string }> {
  try {
    const res = await api(pentestUrl(pentestId, `traffic/${encodeURIComponent(evidenceId)}/replay`), jsonPost({
      confirm: !!opts.confirm,
      ...(opts.headers && Object.keys(opts.headers).length ? { headers: opts.headers } : {}),
    }));
    const data = (await res.json().catch(() => null)) as unknown;
    if (!res.ok) {
      const detail = isObject(data) && typeof data.detail === "string" ? data.detail : `HTTP ${res.status}`;
      return { failed: detail };
    }
    return data as ReplayResult;
  } catch {
    return { failed: "The backend did not answer." };
  }
}

/** Send one test message to the configured notification webhook. */
export async function testNotification(): Promise<{ ok: boolean; status?: number; error?: string }> {
  try {
    const res = await api("/api/settings/notify/test", { method: "POST" });
    const data = (await res.json().catch(() => null)) as { ok?: boolean; status?: number; error?: string } | null;
    if (!res.ok || !data) return { ok: false, error: `HTTP ${res.status}` };
    return { ok: data.ok === true, status: data.status, error: data.error };
  } catch {
    return { ok: false, error: "the backend did not answer" };
  }
}
