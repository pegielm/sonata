// A tiny external store (useSyncExternalStore) holding all agent sessions.
// AgentEvents from the WS are folded into per-session terminal lines here.

import { useSyncExternalStore } from "react";
import { trimCount } from "./runInsights";
import type {
  AgentBlueprint,
  AgentEvent,
  AppSettings,
  Checkpoint,
  DataEntry,
  Finding,
  Line,
  McpServer,
  Pentest,
  PentestAgent,
  PipelinePreset,
  Provider,
  RoleDef,
  RuntimeDef,
  Session,
  SessionKind,
  SessionStatus,
  SpawnPreset,
  ViewId,
} from "./types";

const map = new Map<string, Session>();
let arr: Session[] = [];
let lineSeq = 1;
let zTop = 1;
// The DELIBERATELY-focused session (a chip click, a map click, or auto-focus surfacing a waiting agent) —
// set ONLY by focus(), never by a spawn. Chats mode reads this so a new agent spawning doesn't hijack the
// conversation you're reading when auto-focus is off. Distinct from "highest z" (which a spawn bumps).
let focusedId: string | null = null;
let spawnIdx = 0;
let lastSeq = 0; // highest server event seq applied — drops duplicates
let autoTile = localStorage.getItem("autoTile") === "1"; // auto-arrange windows into a grid on spawn
let autoFocus = localStorage.getItem("autoFocus") === "1"; // bring the agent needing a response into view
let hideThinking = localStorage.getItem("hideThinking") === "1"; // hide agents' reasoning lines in the terminal
let expandThinking = localStorage.getItem("expandThinking") === "1"; // auto-expand thinking blocks (no click to view)
let pendingCounter = 0; // order in which sessions started waiting (the interaction queue)
const listeners = new Set<() => void>();

// During a transcript REPLAY we fold thousands of events in one synchronous loop (see ws.hydratePentest).
// Doing a per-event React notify + copying each session's whole `lines` array on every event made the fold
// O(n²) — a large run (100k+ events) locked the tab solid ("looks crashed"). `replaying` switches the fold
// to bulk mode: mutate sessions IN PLACE (no per-event copy), suppress notifies, then endReplay() does ONE
// rebuild + notify. Live (non-replay) updates are unchanged.
let replaying = false;

// ---- frame-batched notifications for the event stream ----
// A streaming agent emits a token every few ms, and several agents stream at once. Notifying React per event
// re-rendered the whole shell (and copied the session's `lines`) hundreds of times a second. Stream-driven
// changes (everything inside applyEvent) are therefore coalesced:
//   · document VISIBLE → one notify per animation frame (rAF), however many WebSocket messages arrive in it;
//   · document HIDDEN (or no rAF) → a microtask at the end of the current task, because a hidden page pauses
//     rAF and throttles — even freezes — timers, and the stream must not sit un-rendered until the operator
//     does something that notifies synchronously.
// A timer backstops both paths (a visible but unfocused webview can pause rAF without reporting hidden).
// Changes the operator makes directly (typing into a controlled field, clicking) still notify synchronously,
// so controlled inputs never lag a frame behind their own keystrokes.
let streamDepth = 0; // >0 while folding a server event
let flushQueued = false;
const BACKSTOP_MS = 250;
function flushNotify() {
  if (!flushQueued) return;
  if (replaying) return; // endReplay() delivers the one notify for the whole bulk fold
  flushQueued = false;
  for (const l of listeners) l();
}
const documentVisible = () => typeof document === "undefined" || !document.hidden;
function queueFlush() {
  if (flushQueued) return;
  flushQueued = true;
  if (typeof requestAnimationFrame === "function" && documentVisible()) requestAnimationFrame(flushNotify);
  else queueMicrotask(flushNotify);
  setTimeout(flushNotify, BACKSTOP_MS);
}
function notify() {
  if (replaying) return; // endReplay() flushes a single notify when the bulk fold is done
  if (streamDepth > 0) return queueFlush();
  flushQueued = false; // a synchronous notify covers anything that was waiting for the frame
  for (const l of listeners) l();
}

// When the tab/pane regains visibility or focus, force a render: while it was hidden the browser may have
// frozen the page (no microtask, rAF or timer ran), so streamed events that arrived are folded into the
// snapshot but never painted. A forced notify on resume shows them immediately — no operator action needed.
// During a bulk replay it does nothing: sessions are mid-mutation and endReplay() notifies once at the end.
function forceFlush() {
  if (replaying) return;
  flushQueued = false;
  for (const l of listeners) l();
}
if (typeof document !== "undefined" && typeof document.addEventListener === "function") {
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden) forceFlush();
  });
  if (typeof window !== "undefined" && typeof window.addEventListener === "function") {
    window.addEventListener("focus", forceFlush);
    window.addEventListener("pageshow", forceFlush);
  }
}

// Pentests (the container agents live in) + which one is active + active view.
// Active pentest + view are PERSISTED (localStorage) so a refresh stays on the pentest/tab you were on,
// instead of snapping back to list[0] (the demo) — which also stranded the running pentest's live events
// under the wrong pentest (ADR-042).
const pentests = new Map<string, Pentest>();
let activePentestId: string | null = localStorage.getItem("activePentestId") || null;
let activeView: ViewId = (localStorage.getItem("activeView") as ViewId) || "dashboard";
let agentsLayout: "windowed" | "chats" =
  (localStorage.getItem("agentsLayout") as "windowed" | "chats") || "chats";
let dataFocus: string[] | null = null; // when set, Pentest Data shows only these entry ids (map edge → data)
let pentestSnap: {
  list: Pentest[];
  activeId: string | null;
  activeView: ViewId;
  agentsLayout: "windowed" | "chats";
  dataFocus: string[] | null;
} = {
  list: [],
  activeId: null,
  activeView: "dashboard",
  agentsLayout,
  dataFocus: null,
};

// AI/LLM provider connections + app settings (tier mapping) + agent blueprints.
let providers: Provider[] = [];
let appSettings: AppSettings = { tier_count: 2, tiers: {} };
let blueprints: AgentBlueprint[] = [];
let presets: PipelinePreset[] = [];
let roleDefs: RoleDef[] = [];
let runtimeDefs: RuntimeDef[] = [];
let mcpServers: McpServer[] = [];
let configSnap: {
  providers: Provider[];
  settings: AppSettings;
  blueprints: AgentBlueprint[];
  presets: PipelinePreset[];
  roles: RoleDef[];
  runtimes: RuntimeDef[];
  mcpServers: McpServer[];
} = { providers: [], settings: appSettings, blueprints: [], presets: [], roles: [], runtimes: [], mcpServers: [] };

// Spawn modal (attached spawning) request state.
let spawnReq: SpawnPreset | null = null;
let spawnSnap: { req: SpawnPreset | null } = { req: null };

// Findings (reported by agents), keyed by pentest id.
const findings = new Map<string, Finding[]>();
let findingsSnap: { byPentest: Record<string, Finding[]> } = { byPentest: {} };

function rebuildFindings() {
  findingsSnap = { byPentest: Object.fromEntries(findings) };
  notify();
}

function addFindingLocal(f: Finding) {
  // Upsert by id: a validator re-reports the SAME finding id with an updated status, so replace
  // (not skip) — otherwise validation results would never show. Also covers manual edits.
  const key = f.pentest_id || activePentestId || "_unscoped";
  const arr = findings.get(key) ?? [];
  const i = arr.findIndex((x) => x.id === f.id);
  findings.set(key, i >= 0 ? arr.map((x) => (x.id === f.id ? { ...x, ...f } : x)) : [...arr, f]);
  rebuildFindings();
}

// Knowledge-store rows (the "pentest data"), keyed by pentest id.
const dataEntries = new Map<string, DataEntry[]>();
let dataSnap: { byPentest: Record<string, DataEntry[]> } = { byPentest: {} };

function rebuildData() {
  dataSnap = { byPentest: Object.fromEntries(dataEntries) };
  notify();
}

/** Insert or replace (by id) a knowledge row — used by the WS event + edits. The backend's rows do not carry
 *  a pentest id, so the caller says which pentest the row belongs to; without one it would be filed under
 *  "_unscoped" and never shown. */
function upsertDataLocal(e: DataEntry, pentestId?: string | null) {
  const key = e.pentest_id || pentestId || "_unscoped";
  const arr = dataEntries.get(key) ?? [];
  const i = arr.findIndex((x) => x.id === e.id);
  dataEntries.set(key, i >= 0 ? arr.map((x) => (x.id === e.id ? e : x)) : [e, ...arr]);
  rebuildData();
}

// `arr` is rebuilt lazily on the next read rather than on every mutation, and `fresh` tracks sessions whose
// working copy was made since React last read the snapshot: until that read nobody else holds the copy, so
// further events in the same frame mutate it in place instead of re-copying `lines` per event.
let arrDirty = false;
const fresh = new Set<string>();
function rebuild() {
  arrDirty = true;
  notify();
}

function rebuildPentests() {
  // Persist nav state on every change so a refresh restores the same pentest + tab.
  localStorage.setItem("activePentestId", activePentestId ?? "");
  localStorage.setItem("activeView", activeView);
  pentestSnap = {
    list: [...pentests.values()],
    activeId: activePentestId,
    activeView,
    agentsLayout,
    dataFocus,
  };
  notify();
}

function rebuildConfig() {
  configSnap = {
    providers: [...providers],
    settings: appSettings,
    blueprints: [...blueprints],
    presets: [...presets],
    roles: roleDefs,
    runtimes: runtimeDefs,
    mcpServers: [...mcpServers],
  };
  notify();
}

// Guided setup: the setup agent changed a draft pentest. Listeners (ws.ts refetches the record; SetupView
// highlights + keeps an undo entry) get the patch together with the values it replaced.
export interface SetupUpdate {
  pentestId: string;
  sessionId: string;
  patch: Record<string, unknown>;
  previous: Record<string, unknown>; // the patched fields' values before the change (null = unset)
  reason: string;
}
const setupListeners = new Set<(u: SetupUpdate) => void>();
// Orchestrator-mode bus events are pentest-level: the store only routes them (ws.ts owns the snapshot).
const orchestratorListeners = new Set<(ev: AgentEvent) => void>();
// Other pentest-level events (pipeline_idle, resync): routed to ws.ts the same way.
const pentestEventListeners = new Set<(ev: AgentEvent) => void>();

// Lines kept per session. A long run produces tens of thousands; the conversation only ever renders the
// tail, and older pages are fetched from the server on demand (see prependHistory).
export const LINE_CAP = 4000;
let curSeq: number | undefined; // seq of the event being folded — stamped on the lines it produces

/** Mark `lines` changed and keep the session within its cap (unless the operator is reading history). */
function touched(s: Session) {
  s.linesRev = (s.linesRev ?? 0) + 1;
  if (s.historyOpen) return;
  const drop = trimCount(s.lines.length, LINE_CAP);
  if (drop) {
    s.lines.splice(0, drop);
    s.trimmed = (s.trimmed ?? 0) + drop;
    s.hasEarlier = true;
  }
}

function subscribe(l: () => void) {
  listeners.add(l);
  return () => listeners.delete(l);
}

function getSnapshot() {
  if (arrDirty) {
    arr = [...map.values()];
    arrDirty = false;
  }
  fresh.clear(); // the copies are now visible to React — the next mutation must make new ones
  return arr;
}

function getPentestSnapshot() {
  return pentestSnap;
}

function getConfigSnapshot() {
  return configSnap;
}

function getSpawnSnapshot() {
  return spawnSnap;
}

function getFindingsSnapshot() {
  return findingsSnap;
}

function getDataSnapshot() {
  return dataSnap;
}

/** Apply a mutation to a session. The session OBJECT is copied once per frame (so React sees a new
 *  identity), but its `lines` array is shared and appended to in place — a frame costs O(new lines), not
 *  O(transcript). Anything that renders lines depends on `linesRev`, which every line change bumps. */
function update(id: string, fn: (s: Session) => void) {
  const cur = map.get(id);
  if (!cur) return;
  if (replaying) {
    // Bulk replay: mutate in place — copying `lines` on every one of thousands of events is what made the
    // fold O(n²). No notify here; endReplay() gives every session a fresh identity + one rebuild afterward.
    fn(cur);
    return;
  }
  if (fresh.has(id)) {
    fn(cur); // already a private copy made this frame — no second copy needed
  } else {
    const draft: Session = { ...cur };
    fn(draft);
    map.set(id, draft);
    fresh.add(id);
  }
  rebuild();
}

/** Remove one request from a session's approval queue; `pending` moves on to the next one waiting. */
function dropApproval(s: Session, requestId: string) {
  if (!requestId) return;
  const left = (s.approvals ?? []).filter((a) => a.id !== requestId);
  if (left.length === (s.approvals ?? []).length && s.pending?.request_id !== requestId) return;
  s.approvals = left;
  if (s.pending?.type === "permission" && s.pending.request_id === requestId) {
    const next = left[0];
    s.pending = next ? { type: "permission", request_id: next.id, tool: next.tool, reason: next.reason } : null;
    if (!next) s.attention = false;
  }
}

function pushLine(
  s: Session,
  tone: Line["tone"],
  text: string,
  meta: Partial<Omit<Line, "id" | "tone" | "text">> = {},
) {
  s.outOpen = false;
  s.thinkOpen = false;
  s.lines.push({ id: lineSeq++, tone, text, ...(curSeq !== undefined ? { seq: curSeq } : {}), ...meta });
  touched(s);
}

/** Append streaming assistant text, honoring "\n" as line breaks. */
function appendOut(s: Session, text: string, ev?: AgentEvent) {
  s.thinkOpen = false; // assistant text closes any open thinking line
  if (!text.length) return;
  if (s.outOpen && s.lines.length && s.lines[s.lines.length - 1].tone === "out") {
    const last = s.lines[s.lines.length - 1];
    s.lines[s.lines.length - 1] = { ...last, text: last.text + text };
  } else {
    s.lines.push({ id: lineSeq++, tone: "out", text, eventKind: "assistant_text", ts: ev?.ts, seq: ev?.seq });
    s.outOpen = true;
  }
  touched(s);
}

/** Append streaming "thinking"/reasoning tokens into ONE line (so token-streamed reasoning doesn't become
 * one "… " line per token). Mirrors appendOut but for the "think" tone. */
function appendThink(s: Session, text: string, ev?: AgentEvent) {
  s.outOpen = false; // thinking closes any open assistant line
  const parts = text.split("\n");
  parts.forEach((part, i) => {
    if (i > 0) s.thinkOpen = false;
    if (!part.length) return;
    if (s.thinkOpen && s.lines.length) {
      const last = s.lines[s.lines.length - 1];
      s.lines[s.lines.length - 1] = { ...last, text: last.text + part };
    } else {
      s.lines.push({ id: lineSeq++, tone: "think", text: "… " + part, eventKind: "thinking", ts: ev?.ts, seq: ev?.seq });
      s.thinkOpen = true;
    }
  });
  touched(s);
}

export const store = {
  subscribe,
  getSnapshot,
  getPentestSnapshot,
  getConfigSnapshot,
  getSpawnSnapshot,
  getFindingsSnapshot,
  getDataSnapshot,

  // ---- bulk transcript replay (ws.hydratePentest) ----
  // Wrap the replay fold in beginReplay()/endReplay() so thousands of events fold in ONE pass with ONE
  // React notify, instead of a per-event copy+render (the O(n²) that froze the UI on a large transcript).
  beginReplay() {
    replaying = true;
  },
  endReplay() {
    replaying = false;
    // Sessions were mutated in place during the fold (same object + same `lines` array refs). Live updates
    // always hand components a fresh session AND a fresh `lines` array, so match that contract here (a
    // one-time slice per session — trivial) or a memoized window could skip the post-replay re-render.
    for (const [id, s] of map) map.set(id, { ...s, linesRev: (s.linesRev ?? 0) + 1 });
    rebuild();
    rebuildFindings();
    rebuildData();
  },

  setFindings(pentestId: string, list: Finding[]) {
    findings.set(pentestId, list);
    rebuildFindings();
  },

  updateFindingLocal(pentestId: string, f: Finding) {
    const arr = findings.get(pentestId) ?? [];
    findings.set(pentestId, arr.map((x) => (x.id === f.id ? f : x)));
    rebuildFindings();
  },

  removeFindingLocal(pentestId: string, id: string) {
    const arr = findings.get(pentestId) ?? [];
    findings.set(pentestId, arr.filter((x) => x.id !== id));
    rebuildFindings();
  },

  addFindingLocal(f: Finding) {
    addFindingLocal(f);
  },

  // ---- knowledge store (pentest data) ----
  setData(pentestId: string, list: DataEntry[]) {
    dataEntries.set(pentestId, list);
    rebuildData();
  },

  upsertDataLocal(e: DataEntry, pentestId?: string | null) {
    upsertDataLocal(e, pentestId);
  },

  removeDataLocal(pentestId: string, id: string) {
    const arr = dataEntries.get(pentestId) ?? [];
    dataEntries.set(pentestId, arr.filter((x) => x.id !== id));
    rebuildData();
  },

  // ---- attached-spawn modal ----
  openSpawn(preset: SpawnPreset = {}) {
    spawnReq = preset;
    spawnSnap = { req: spawnReq };
    notify();
  },
  closeSpawn() {
    spawnReq = null;
    spawnSnap = { req: null };
    notify();
  },

  // ---- assistants (chat / overseer) ----
  addUserLine(id: string, text: string) {
    update(id, (s) => pushLine(s, "user", `› ${text}`, { eventKind: "user_text", ts: Date.now() / 1000 }));
  },
  addContextLines(
    id: string,
    attachments: Array<{ id: string; type: "knowledge" | "finding"; title: string; body: string }>,
  ) {
    update(id, (s) => attachments.forEach((context) => pushLine(
      s,
      "system",
      `Attached ${context.type}: ${context.title}`,
      { context, ts: Date.now() / 1000 },
    )));
  },
  addContextLine(id: string, context: NonNullable<Line["context"]>) {
    update(id, (s) => pushLine(s, "system", `Attached context: ${context.title}`, {
      context,
      ts: Date.now() / 1000,
    }));
  },
  findAssistant(pentestId: string | null, kind: SessionKind): string | null {
    // Skip CLOSED (archived) sessions: an archived overseer stays stopped until the operator explicitly
    // revives it, so treating it as "the overseer" left openOverseer focusing a dead window and made it
    // impossible to start a second overseer after closing the first. Return only an open one; when the only
    // match is closed, callers (openOverseer) create a fresh assistant instead.
    for (const s of map.values()) {
      if (s.pentestId === pentestId && s.kind === kind && !s.closed) return s.id;
    }
    return null;
  },
  /** Compact snapshot of a pentest's tree agents — context for the overseer. */
  pentestStateSummary(pentestId: string | null) {
    const list = [...map.values()].filter(
      (s) => s.pentestId === pentestId && (s.kind ?? "agent") === "agent",
    );
    const counts: Record<string, number> = { running: 0, waiting_user: 0, done: 0, error: 0 };
    const agents = list.map((s) => {
      counts[s.status] = (counts[s.status] ?? 0) + 1;
      return { name: s.name, role: s.role ?? null, status: s.status, parent: s.parentId ?? null };
    });
    return { agents, counts };
  },

  // ---- pentests ----
  setPentests(list: Pentest[]) {
    pentests.clear();
    list.forEach((p) => pentests.set(p.id, p));
    // Keep the persisted active pentest if it still exists; otherwise fall back to the first.
    if (list.length && (!activePentestId || !list.some((p) => p.id === activePentestId))) {
      activePentestId = list[0].id;
    }
    rebuildPentests();
  },

  addPentest(p: Pentest) {
    pentests.set(p.id, p);
    activePentestId = p.id; // newly created becomes active
    activeView = "dashboard";
    rebuildPentests();
  },

  setActivePentest(id: string) {
    activePentestId = id;
    activeView = "dashboard";
    rebuildPentests();
  },

  /** Leave the active pentest without picking another (the welcome screen shows). */
  closeActivePentest() {
    activePentestId = null;
    activeView = "dashboard";
    rebuildPentests();
  },

  /** Subscribe to setup-agent changes of a draft pentest (live events only, never transcript replay). */
  onSetupUpdate(listener: (u: SetupUpdate) => void) {
    setupListeners.add(listener);
    return () => {
      setupListeners.delete(listener);
    };
  },

  /** Subscribe to orchestrator-mode events (live only, never transcript replay). */
  onOrchestratorEvent(listener: (ev: AgentEvent) => void) {
    orchestratorListeners.add(listener);
    return () => {
      orchestratorListeners.delete(listener);
    };
  },

  setActiveView(v: ViewId) {
    activeView = v;
    if (v !== "data") dataFocus = null; // navigating away clears a map-edge data focus
    rebuildPentests();
  },

  setAgentsLayout(v: "windowed" | "chats") {
    agentsLayout = v;
    localStorage.setItem("agentsLayout", v);
    rebuildPentests();
  },

  /** Jump to Pentest Data showing only the given entry ids (used by Map edge clicks). */
  focusData(ids: string[]) {
    dataFocus = ids.length ? ids : null;
    activeView = "data";
    rebuildPentests();
  },
  clearDataFocus() {
    dataFocus = null;
    rebuildPentests();
  },

  upsertPentest(p: Pentest) {
    pentests.set(p.id, p);
    rebuildPentests();
  },

  removePentest(id: string) {
    pentests.delete(id);
    if (activePentestId === id) {
      activePentestId = pentests.size ? [...pentests.keys()][0] : null;
      activeView = "dashboard";
    }
    rebuildPentests();
  },

  note(id: string, text: string) {
    update(id, (s) => pushLine(s, "system", text));
  },

  getActivePentestId() {
    return activePentestId;
  },

  getActivePentest(): Pentest | null {
    return activePentestId ? pentests.get(activePentestId) ?? null : null;
  },

  clearPending(id: string) {
    update(id, (s) => {
      s.pending = null;
    });
  },

  // ---- AI/LLM config ----
  setProviders(list: Provider[]) {
    providers = list;
    rebuildConfig();
  },

  addProviderLocal(p: Provider) {
    providers = [...providers, p];
    rebuildConfig();
  },

  removeProviderLocal(id: string) {
    providers = providers.filter((p) => p.id !== id);
    rebuildConfig();
  },

  setSettings(s: AppSettings) {
    appSettings = s;
    rebuildConfig();
  },

  setBlueprints(list: AgentBlueprint[]) {
    blueprints = list;
    rebuildConfig();
  },

  setRoles(list: RoleDef[]) {
    roleDefs = list;
    rebuildConfig();
  },

  setRuntimes(list: RuntimeDef[]) {
    runtimeDefs = list;
    rebuildConfig();
  },

  // ---- external MCP servers (ADR-046) ----
  setMcpServers(list: McpServer[]) {
    mcpServers = list;
    rebuildConfig();
  },
  upsertMcpServerLocal(m: McpServer) {
    const i = mcpServers.findIndex((x) => x.id === m.id);
    mcpServers = i >= 0 ? mcpServers.map((x) => (x.id === m.id ? m : x)) : [...mcpServers, m];
    rebuildConfig();
  },
  removeMcpServerLocal(id: string) {
    mcpServers = mcpServers.filter((m) => m.id !== id);
    rebuildConfig();
  },

  upsertBlueprintLocal(b: AgentBlueprint) {
    const i = blueprints.findIndex((x) => x.id === b.id);
    blueprints = i >= 0 ? blueprints.map((x) => (x.id === b.id ? b : x)) : [...blueprints, b];
    rebuildConfig();
  },

  removeBlueprintLocal(id: string) {
    blueprints = blueprints.filter((b) => b.id !== id);
    rebuildConfig();
  },

  // ---- pipeline presets ----
  setPresets(list: PipelinePreset[]) {
    presets = list;
    rebuildConfig();
  },
  upsertPresetLocal(p: PipelinePreset) {
    const i = presets.findIndex((x) => x.id === p.id);
    presets = i >= 0 ? presets.map((x) => (x.id === p.id ? p : x)) : [...presets, p];
    rebuildConfig();
  },
  removePresetLocal(id: string) {
    presets = presets.filter((p) => p.id !== id);
    rebuildConfig();
  },

  // ---- per-pentest roster ----
  setPentestAgents(pentestId: string, agents: PentestAgent[]) {
    const p = pentests.get(pentestId);
    if (!p) return;
    pentests.set(pentestId, { ...p, agents });
    rebuildPentests();
  },

  setPentestField(pentestId: string, key: keyof Pentest, value: unknown) {
    const p = pentests.get(pentestId);
    if (!p) return;
    pentests.set(pentestId, { ...p, [key]: value });
    rebuildPentests();
  },

  // ---- sessions ----
  addSession(
    id: string,
    name: string,
    pentestId: string | null = activePentestId,
    parentId: string | null = null,
    handover: string | null = null,
    role: string | null = null,
    kind: SessionKind = "agent",
    live = false,
  ) {
    if (map.has(id)) return;
    const i = spawnIdx++;
    const initialLines: Line[] = [{ id: lineSeq++, tone: "system", text: `Starting ${name}…` }];
    map.set(id, {
      id,
      name,
      role,
      kind,
      live,
      pentestId,
      parentId,
      handover,
      status: "running",
      lines: initialLines,
      outOpen: false,
      minimized: false,
      attention: false,
      x: 40 + (i % 5) * 38,
      y: 30 + (i % 5) * 34,
      z: ++zTop,
    });
    rebuild();
    // auto-tile: when on, re-grid open windows so a fresh spawn lands in free space (not a pile)
    if (autoTile && live && kind === "agent") setTimeout(() => store.tidy(), 40);
  },

  setAutoTile(on: boolean) {
    autoTile = on;
    localStorage.setItem("autoTile", on ? "1" : "0");
    if (on) this.tidy();
    rebuild();
  },
  autoTileOn() {
    return autoTile;
  },

  setAutoFocus(on: boolean) {
    autoFocus = on;
    localStorage.setItem("autoFocus", on ? "1" : "0");
    rebuild();
  },
  autoFocusOn() {
    return autoFocus;
  },
  setHideThinking(on: boolean) {
    hideThinking = on;
    localStorage.setItem("hideThinking", on ? "1" : "0");
    rebuild(); // new snapshot ref → open terminals re-render and drop/show thinking immediately
  },
  hideThinkingOn() {
    return hideThinking;
  },
  setExpandThinking(on: boolean) {
    expandThinking = on;
    localStorage.setItem("expandThinking", on ? "1" : "0");
    rebuild(); // new snapshot ref → open terminals re-render with thinking blocks opened/closed immediately
  },
  expandThinkingOn() {
    return expandThinking;
  },
  /** #7 — mark a session operator-paused (set on interrupt, cleared on resume/running) so the UI shows a
   * clear "paused" state instead of an ambiguous "idle". */
  setPaused(id: string, on: boolean) {
    update(id, (s) => {
      s.paused = on; // retained for old persisted snapshots
      if (on && s.status !== "stopped" && s.status !== "done") s.status = "paused";
      else if (!on && s.status === "paused") s.status = "idle";
    });
  },

  /** Optimistically set a session's status (e.g. reviving a stopped agent) before the WS confirms it. A
   *  session that is running or idle again is no longer archived: `closed` is cleared, otherwise foldEvent
   *  would drop every event of the revived run and it would work invisibly. */
  setSessionStatus(id: string, status: SessionStatus) {
    update(id, (s) => {
      s.status = status;
      if (status === "running" || status === "idle") {
        s.live = true;
        s.closed = false;
      }
    });
  },

  /** The ONE place a pentest's spawn-pause state changes locally (operator toggle, pause-all / stop-all /
   *  resume-all responses, and the backend's spawn_paused bus event). */
  setSpawnPaused(pentestId: string, on: boolean, reason?: string | null) {
    const p = pentests.get(pentestId);
    if (!p) return;
    const nextReason = on ? (reason === undefined ? p.spawn_paused_reason ?? null : reason) : null;
    if (!!p.spawn_paused === on && (p.spawn_paused_reason ?? null) === nextReason) return;
    pentests.set(pentestId, { ...p, spawn_paused: on, spawn_paused_reason: nextReason });
    rebuildPentests();
  },

  applyEvent(ev: AgentEvent, replay = false) {
    streamDepth++;
    try {
      this.foldEvent(ev, replay);
    } finally {
      streamDepth--;
    }
  },

  /** Apply a batch of live events (one WebSocket frame can carry many) with a single notify. */
  applyEvents(evs: AgentEvent[]) {
    streamDepth++;
    try {
      for (const ev of evs) this.foldEvent(ev, false);
    } finally {
      streamDepth--;
    }
  },

  foldEvent(ev: AgentEvent, replay = false) {
    // Drop duplicate deliveries (e.g. a second WS from a hot-reload). On REPLAY (rebuilding a pentest from
    // its persisted transcript) we bypass this gate: replayed events legitimately repeat seqs already seen,
    // and the caller advances lastSeq afterward (see ws.ts hydratePentest).
    if (!replay && typeof ev.seq === "number") {
      if (ev.seq <= lastSeq) return;
      lastSeq = ev.seq;
    }
    // An agent spawned a child (ADR-026): create its window WITH metadata (role + parent for the map
    // edge) before the generic auto-register below would add a bare one.
    if (ev.kind === "spawned") {
      if (!map.has(ev.session_id)) {
        this.addSession(
          ev.session_id,
          ev.name || ev.session_id.slice(0, 6),
          ev.pentest_id ?? activePentestId,
          ev.parent_id ?? null,
          ev.handover ?? null,
          ev.role ?? null,
          ev.session_kind ?? "agent", // chat/overseer rebuild as themselves, not as agent windows (replay)
          true,
        );
        update(ev.session_id, (s) => {
          s.handoverRefs = ev.handover_refs ?? [];
          if (ev.feeders) s.feeders = ev.feeders;
          if (ev.parent_id) pushLine(s, "system", `▌ spawned by parent agent`);
        });
      } else {
        // The session was already auto-registered by an earlier event (a status/data event that arrived
        // before this `spawned` — e.g. the reporter, fed by validators). Upgrade it with the canonical
        // name / parent / role / handover so it shows correctly AND lands on the agent map (otherwise it keeps its bare hash name and has no parent edge).
        update(ev.session_id, (s) => {
          if (ev.name) s.name = ev.name;
          if (ev.session_kind) s.kind = ev.session_kind;
          // Self-heal attribution: if this session was ever auto-registered under the wrong pentest (a
          // non-spawned event arrived before its registration), the authoritative pentest_id fixes it.
          if (ev.pentest_id) s.pentestId = ev.pentest_id;
          if (ev.parent_id) s.parentId = ev.parent_id;
          if (ev.role) s.role = ev.role;
          if (ev.handover) s.handover = ev.handover;
          if (ev.handover_refs) s.handoverRefs = ev.handover_refs;
          if (ev.feeders) s.feeders = ev.feeders; // restore data edges after a reconnect reconcile
          s.live = true;
        });
      }
      if (ev.model) this.setSessionModel(ev.session_id, ev.model);
      if (ev.runtime) this.setSessionRuntime(ev.session_id, ev.runtime, ev.provider_id ?? null);
      if (ev.reasoning_effort !== undefined || ev.thinking !== undefined) {
        this.setSessionReasoning(ev.session_id, {
          ...(ev.reasoning_effort !== undefined ? { reasoningEffort: ev.reasoning_effort || null } : {}),
          ...(ev.thinking !== undefined ? { thinking: ev.thinking } : {}),
        });
      }
      return;
    }
    // A data edge (e.g. each validator → the one reporter): record the source on the target's `feeders`,
    // which MapView draws as a dashed edge. (The spawn-parent edge is drawn from `parentId` separately.)
    if (ev.kind === "handoff") {
      if (ev.from_id && map.has(ev.session_id)) {
        update(ev.session_id, (s) => {
          s.feeders = Array.from(new Set([...(s.feeders ?? []), ev.from_id as string]));
        });
      }
      return;
    }
    // The setup agent changed the draft: merge the patch into the pentest record right away (ws.ts refetches
    // the authoritative record) and leave one quiet line in the setup conversation. Never auto-registers a
    // session, and on replay only the line is rebuilt.
    if (ev.kind === "setup_update") {
      const reason = (ev.reason ?? "").trim();
      if (map.has(ev.session_id)) {
        update(ev.session_id, (s) =>
          pushLine(s, "system", `Configuration updated${reason ? `: ${reason}` : ""}`, { eventKind: "setup_update", ts: ev.ts }),
        );
      }
      const pid = ev.pentest_id ?? map.get(ev.session_id)?.pentestId ?? null;
      const current = pid ? pentests.get(pid) : undefined;
      if (replay || !pid) return;
      const patch = ev.patch && typeof ev.patch === "object" ? { ...ev.patch } : {};
      delete patch.id;
      const previous: Record<string, unknown> = {};
      if (current) {
        const before = current as unknown as Record<string, unknown>;
        for (const key of Object.keys(patch)) previous[key] = before[key] === undefined ? null : before[key];
        pentests.set(pid, { ...current, ...patch } as Pentest);
        rebuildPentests();
      }
      const payload: SetupUpdate = { pentestId: pid, sessionId: ev.session_id, patch, previous, reason };
      for (const l of setupListeners) l(payload);
      return;
    }
    // Pentest-level bus event: spawning was paused / resumed (by anyone — pause-all, a budget, another tab).
    // It concerns no session, so it must never auto-register one.
    if (ev.kind === "orchestrator_queue" || ev.kind === "orchestrator_proposal" ||
        ev.kind === "orchestrator_decision" || ev.kind === "orchestrator_state_note") {
      if (!replay) for (const l of orchestratorListeners) l(ev);
      return;
    }
    if (ev.kind === "pipeline_idle" || ev.kind === "resync") {
      if (!replay) for (const l of pentestEventListeners) l(ev);
      return;
    }
    if (ev.kind === "spawn_paused") {
      if (!replay && ev.pentest_id && typeof ev.spawn_paused === "boolean") {
        this.setSpawnPaused(ev.pentest_id, ev.spawn_paused, ev.reason);
      }
      return;
    }
    if (!ev.session_id) return; // not a session event — nothing below applies
    // Auto-register sessions we haven't seen (e.g. after a reload).
    if (!map.has(ev.session_id)) {
      this.addSession(ev.session_id, ev.session_id.slice(0, 6), activePentestId);
    }
    // Ignore late events for an archived session (its run is over; don't reanimate it) — EXCEPT `checkpoint`:
    // an own-loop agent auto-saves a final checkpoint as it stops, which lands AFTER the UI marked the session
    // closed. That checkpoint MUST attach so it remains available for an explicit checkpoint fork.
    if (map.get(ev.session_id)?.closed && ev.kind !== "checkpoint") return;
    curSeq = typeof ev.seq === "number" ? ev.seq : undefined;
    update(ev.session_id, (s) => {
      // Why it ended travels on status / done / error events; running again clears it.
      if (ev.end_reason) {
        s.endReason = ev.end_reason;
        s.endDetail = ev.end_detail ?? null;
        s.endedAt = ev.ts ?? Date.now() / 1000;
      } else if (ev.kind === "status" && ev.state === "running") {
        s.endReason = null;
        s.endDetail = null;
        s.endedAt = null;
      }
      switch (ev.kind) {
        case "assistant_text":
          appendOut(s, ev.text ?? "", ev);
          break;
        case "thinking":
          appendThink(s, ev.text ?? "", ev);
          break;
        case "usage":
          s.usage = {
            ctx: ev.context_tokens ?? 0,
            ctxMax: ev.context_max ?? 0,
            in: ev.in_tokens ?? 0,
            out: ev.out_tokens ?? 0,
            source: ev.context_max ? "provider" : "estimated",
            ...(typeof ev.reasoning_tokens === "number" ? { reasoning: ev.reasoning_tokens } : {}),
          };
          break;
        case "tool_call": {
          const inp = (ev.input ?? {}) as Record<string, unknown>;
          // #10 — a file write / heredoc carries the whole file in a content/command/code string. JSON.stringify
          // would escape its REAL newlines to "\n" and cram it onto one line. Instead, when such a field spans
          // multiple lines, put the OTHER args in the header and render that field as its own body lines (split
          // on the real newline char). A literal backslash-n inside code is NOT a newline char, so it stays "\n"
          // — which is exactly the code-vs-text distinction the operator asked for.
          const bodyKey = ["content", "command", "cmd", "code", "new_string", "text"].find(
            (k) => typeof inp[k] === "string" && (inp[k] as string).includes("\n"),
          );
          if (ev.name === "operator") s.opRunning = true; // operator command-runner started
          if (bodyKey) {
            const scalars = Object.entries(inp)
              .filter(([k, v]) => k !== bodyKey && v !== null && typeof v !== "object")
              .map(([k, v]) => `${k}=${v}`)
              .join("  ");
            // The multi-line body itself is NOT copied into the transcript: the renderer shows it as a code
            // block straight from `input`. Copying it would show it twice and make the call look finished before its result arrives.
            const firstLine = (inp[bodyKey] as string).split("\n", 1)[0];
            pushLine(s, "tool", `❯ ${ev.name}  ${scalars || firstLine}`.trimEnd(), {
              eventKind: "tool_call", callId: ev.call_id, toolName: ev.name, input: inp, ts: ev.ts,
              serverName: ev.server_name, ...(ev.shell ? { shell: ev.shell } : {}),
            });
          } else {
            const cmd =
              (typeof inp.cmd === "string" ? inp.cmd : typeof inp.command === "string" ? inp.command : undefined) ??
              JSON.stringify(inp);
            pushLine(s, "tool", `❯ ${ev.name}  ${cmd}`, {
              eventKind: "tool_call", callId: ev.call_id, toolName: ev.name, input: inp, ts: ev.ts,
              serverName: ev.server_name, ...(ev.shell ? { shell: ev.shell } : {}),
            });
          }
          break;
        }
        case "tool_result":
          // ONE line per result event, holding the whole (multi-line) output. A Line per output row would make a 5,000-line dump cost 5,000 objects and DOM rows.
          pushLine(s, ev.is_error ? "error" : "result", ev.output ?? "", {
            eventKind: "tool_result", callId: ev.call_id, isError: ev.is_error, ts: ev.ts,
            structuredOutput: ev.structured_output ?? undefined, // the backend sends null for "none"
            ...(typeof ev.exit_code === "number" ? { exitCode: ev.exit_code } : {}),
            ...(ev.truncated ? { truncated: { fullLen: ev.full_len ?? null, ref: ev.full_ref ?? null } } : {}),
            contentType: ev.content_type,
            serverName: ev.server_name,
          });
          break;
        case "permission_request": {
          const cmd =
            (ev.input && ((ev.input.command as string) ?? (ev.input.cmd as string))) ?? "";
          pushLine(s, "attention", `⚠ ${ev.reason ?? "approval needed"} — ${ev.tool} ${cmd}`, {
            eventKind: "permission_request", toolName: ev.tool, input: ev.input, ts: ev.ts,
          });
          s.attention = true;
          s.pending = {
            type: "permission",
            request_id: ev.request_id ?? ev.id ?? "",
            tool: ev.tool,
            reason: ev.reason,
          };
          s.pendingSeq = ++pendingCounter;
          // A session can have several requests waiting: keep them all (oldest first) for the approvals queue.
          const requestId = ev.request_id ?? ev.id ?? "";
          if (requestId && !(s.approvals ?? []).some((a) => a.id === requestId)) {
            s.approvals = [...(s.approvals ?? []), {
              id: requestId, tool: ev.tool, input: ev.input ?? null, reason: ev.reason,
              rule_id: ev.rule_id ?? null, rule: ev.rule ?? null, created_at: ev.created_at ?? ev.ts ?? null,
              shell: ev.shell ?? null, allowlistable: ev.allowlistable,
            }];
          }
          break;
        }
        case "permission_resolved":
          dropApproval(s, ev.request_id ?? "");
          break;
        case "question_auto_answered":
          pushLine(s, "system", `Auto-answered: ${ev.question ?? ""}`, {
            eventKind: "question_auto_answered", ts: ev.ts,
            auto: { question: ev.question ?? "", answer: ev.answer ?? "", source: ev.source ?? "", category: ev.category ?? "" },
          });
          s.autoAnswered = (s.autoAnswered ?? 0) + 1;
          break;
        case "auto_approved": {
          // One quiet line per run of auto-approvals, not one per call.
          const last = s.lines[s.lines.length - 1];
          const what = `${ev.tool ?? "tool"}${ev.rule ? ` (${ev.rule})` : ""}`;
          if (last?.eventKind === "auto_approved") {
            const count = (last.count ?? 1) + 1;
            s.lines[s.lines.length - 1] = { ...last, count, text: `Auto-approved ${count} calls · latest: ${what}`, ts: ev.ts ?? last.ts };
            touched(s);
          } else {
            pushLine(s, "system", `Auto-approved ${what}`, { eventKind: "auto_approved", ts: ev.ts, count: 1 });
          }
          break;
        }
        case "ask_user":
          pushLine(s, "attention", `? ${ev.question ?? ""}`, { eventKind: "ask_user", ts: ev.ts });
          s.attention = true;
          s.pending = { type: "ask", request_id: ev.request_id ?? "", question: ev.question };
          s.pendingSeq = ++pendingCounter;
          break;
        case "status":
          // Terminal states win over adapters' generic finally→done event. Explicit user stop and provider
          // errors must not be relabelled as successful completion.
          if (ev.state && !(s.status === "stopped" && ev.state === "done") &&
              !(s.status === "error" && ev.state === "done")) s.status = ev.state;
          if (ev.state === "running" || ev.state === "idle" || ev.state === "done" || ev.state === "error") {
            s.pending = null; // resolved → no longer waiting
            if (ev.state !== "running") s.approvals = []; // while running, other requests may still be waiting
          }
          if (ev.state === "stopped") s.approvals = [];
          if (ev.state === "running" || ev.state === "idle" || ev.state === "paused" ||
              ev.state === "done" || ev.state === "error" || ev.state === "stopped") {
            s.outOpen = false;
            s.thinkOpen = false;
          }
          if (ev.state === "running" || ev.state === "idle" || ev.state === "done" ||
              ev.state === "error" || ev.state === "stopped") s.paused = false;
          if (ev.state === "done" || ev.state === "error") s.opRunning = false;
          // Held messages are delivered the moment it runs again (and dropped with a stopped session).
          if (ev.state === "running" || ev.state === "stopped" || ev.state === "done" || ev.state === "error") s.heldCount = 0;
          break;
        case "message_held":
          // A message sent while paused is queued, not lost: say so quietly in the transcript and count it.
          pushLine(s, "system", `⏸ Held until resume${ev.message ? ` — ${ev.message}` : ""}`, { eventKind: "message_held", ts: ev.ts });
          s.heldCount = (s.heldCount ?? 0) + 1;
          break;
        case "op_exec_done": // operator command-runner process finished → re-enable the input
          s.opRunning = false;
          break;
        case "note": // benign informational system line (e.g. MCP not wired on this runtime)
          pushLine(s, "system", `ⓘ ${ev.message ?? ""}`);
          break;
        case "error":
          pushLine(s, "error", `✖ ${ev.message ?? "error"}`);
          s.status = "error";
          break;
        case "done":
          pushLine(s, "system", `✓ ${ev.summary ?? "done"}`);
          break;
        case "finding":
          if (ev.finding) {
            addFindingLocal(ev.finding);
            pushLine(s, "attention", `⚑ finding [${ev.finding.severity}] ${ev.finding.title}`);
          }
          break;
        case "model":
          if (ev.model) s.model = ev.model;
          break;
        case "data":
          if (ev.entry) {
            upsertDataLocal(ev.entry, ev.pentest_id ?? s.pentestId);
            pushLine(s, "system", `▤ data [${ev.entry.kind}] ${ev.entry.title}`);
          }
          break;
        case "user_text":
          // Live, the operator's line is shown optimistically (addUserLine) the moment they send it, so
          // render this echoed/persisted turn only on REPLAY — otherwise it would double the line.
          if (replay) {
            const context = ev.context as { attachments?: Line["context"][] } | undefined;
            context?.attachments?.forEach((attachment) => {
              if (attachment) pushLine(s, "system", `Attached ${attachment.type}: ${attachment.title}`, {
                context: attachment,
                ts: ev.ts,
              });
            });
            pushLine(s, "user", `› ${ev.text ?? ""}`, { eventKind: "user_text", ts: ev.ts });
          }
          break;
        case "checkpoint":
          if (ev.checkpoint) {
            const list = s.checkpoints ?? [];
            if (!list.some((c) => c.id === ev.checkpoint!.id)) {
              s.checkpoints = [...list, ev.checkpoint];
              pushLine(s, "system", `◆ checkpoint [${ev.checkpoint.label ?? "saved"}]`);
            }
          }
          break;
      }
    });
    curSeq = undefined;
  },

  /** A permission request was decided here (Approve / Deny): take it out of the session's queue at once. */
  resolveApprovalLocal(sessionId: string, requestId: string) {
    update(sessionId, (s) => dropApproval(s, requestId));
  },

  /** The highest server event seq applied so far (the `since` cursor for a reconnect). */
  getLastSeq() {
    return lastSeq;
  },

  /** Subscribe to pentest-level bus events that are not about one session (pipeline_idle, resync). */
  onPentestEvent(listener: (ev: AgentEvent) => void) {
    pentestEventListeners.add(listener);
    return () => {
      pentestEventListeners.delete(listener);
    };
  },

  /** What the server holds for a session that is not loaded here (from the paged transcript's `sessions`). */
  setHistoryMeta(sessionId: string, meta: { firstSeq?: number | null; count?: number | null }) {
    const s = map.get(sessionId);
    if (!s) return;
    const oldest = s.lines.find((l) => typeof l.seq === "number")?.seq;
    const earlier = typeof meta.firstSeq === "number" && typeof oldest === "number" ? meta.firstSeq < oldest : !!s.hasEarlier;
    if (earlier !== !!s.hasEarlier) update(sessionId, (d) => { d.hasEarlier = earlier; });
  },
  setHistoryBusy(sessionId: string, busy: boolean) {
    update(sessionId, (d) => { d.historyBusy = busy; });
  },

  /** Seq of the oldest line a session holds (the `before` cursor for paging older history). */
  oldestSeq(sessionId: string): number | null {
    return map.get(sessionId)?.lines.find((l) => typeof l.seq === "number")?.seq ?? null;
  },

  /** Put an older page of a session's events in FRONT of its lines. The events are folded with the normal
   *  fold (on a scratch session), so an old page renders exactly like live output. While older pages are
   *  loaded the session is not trimmed; releaseHistory() drops them again. Returns the lines added. */
  prependHistory(sessionId: string, events: AgentEvent[], hasMore: boolean): number {
    const cur = map.get(sessionId);
    if (!cur) return 0;
    const before = cur.lines.find((l) => typeof l.seq === "number")?.seq ?? Infinity;
    const scratchId = `\u0000history:${sessionId}`;
    map.set(scratchId, { ...cur, id: scratchId, lines: [], outOpen: false, thinkOpen: false, historyOpen: true, closed: false, approvals: [], pending: null });
    const wasReplaying = replaying;
    replaying = true; // fold in place, no notifications, no dedup gate
    try {
      for (const ev of events) {
        if (typeof ev.seq === "number" && ev.seq >= before) continue; // already held
        if (ev.kind === "spawned" || ev.kind === "finding" || ev.kind === "data") continue; // not transcript lines
        this.foldEvent({ ...ev, session_id: scratchId }, true);
      }
    } finally {
      replaying = wasReplaying;
    }
    const older = map.get(scratchId)?.lines ?? [];
    map.delete(scratchId);
    update(sessionId, (s) => {
      if (older.length) s.lines.unshift(...older);
      s.historyOpen = true;
      s.hasEarlier = hasMore;
      s.trimmed = Math.max(0, (s.trimmed ?? 0) - older.length);
      s.linesRev = (s.linesRev ?? 0) + 1;
    });
    return older.length;
  },

  /** The operator is back at the live end of the conversation: older pages may be dropped again. */
  releaseHistory(sessionId: string) {
    const s = map.get(sessionId);
    if (!s?.historyOpen) return;
    update(sessionId, (d) => {
      d.historyOpen = false;
      touched(d);
    });
  },

  /** Replace a session's checkpoint list (REST hydration after a reconnect/late load). */
  setCheckpoints(sessionId: string, list: Checkpoint[]) {
    update(sessionId, (s) => {
      s.checkpoints = list;
    });
  },

  focus(id: string) {
    focusedId = id; // deliberate focus — chats mode pins to this (a spawn does NOT call focus, so it can't steal)
    update(id, (s) => {
      s.z = ++zTop;
      s.attention = false;
      s.minimized = false;
    });
  },

  getFocusedId() {
    return focusedId;
  },

  move(id: string, x: number, y: number) {
    update(id, (s) => {
      s.x = x;
      s.y = y;
    });
  },

  clearLines(id: string) {
    update(id, (s) => {
      s.lines = [{ id: lineSeq++, tone: "system", text: "▌ transcript cleared" }];
      s.linesRev = (s.linesRev ?? 0) + 1;
      s.trimmed = 0;
      s.hasEarlier = false;
      s.historyOpen = false;
      s.outOpen = false;
      s.thinkOpen = false;
    });
  },

  resize(id: string, w: number, h: number) {
    update(id, (s) => {
      s.w = Math.max(300, Math.round(w));
      s.h = Math.max(200, Math.round(h));
    });
  },

  minimize(id: string) {
    update(id, (s) => {
      s.minimized = true;
    });
  },

  removeSession(id: string) {
    if (focusedId === id) focusedId = null;
    map.delete(id);
    rebuild();
  },

  /** Reset a pentest's runtime locally after the backend wiped it: drop all its agent sessions (windows +
   * map) and clear its findings + knowledge data. The pentest config + roster are untouched. */
  clearPentestRuntime(pid: string) {
    for (const [id, s] of map) if (s.pentestId === pid) map.delete(id);
    findings.set(pid, []);
    dataEntries.set(pid, []);
    rebuild();
    rebuildFindings();
    rebuildData();
  },

  /** Drop just the SESSIONS of a pentest (not its findings/data), so a transcript replay can rebuild them
   * from scratch without duplicating lines. Used by hydratePentest before re-folding the event stream. */
  clearPentestSessions(pid: string) {
    let touched = false;
    for (const [id, s] of map)
      if (s.pentestId === pid) {
        map.delete(id);
        touched = true;
      }
    if (touched) rebuild();
  },

  /** Advance the dedup high-water mark (after a replay, so live events that the transcript already covered
   * are dropped and only newer ones apply). Never lowers it. */
  bumpLastSeq(n: number) {
    if (typeof n === "number" && n > lastSeq) lastSeq = n;
  },

  /** Reconcile non-live sessions after hydration. Unfinished sessions with a native resume handle become
   * paused; completed/error/stopped states remain truthful terminal states. */
  markEndedIfNotLive(pid: string, liveIds: Set<string>, resumableIds: Set<string> = new Set()) {
    for (const s of [...map.values()]) {
      if (s.pentestId !== pid || liveIds.has(s.id)) continue;
      if (s.status === "running" || s.status === "idle" || s.status === "waiting_user") {
        const resumable = resumableIds.has(s.id);
        update(s.id, (d) => {
          d.status = resumable ? "paused" : "error";
          d.live = false;
          d.pending = null;
          d.attention = false;
          pushLine(
            d,
            "system",
            resumable
              ? "Paused — the app restarted. Resume this session when you are ready."
              : "Session cannot continue because no native resume handle was saved.",
          );
        });
      }
    }
  },

  /** Archive a session: keep it (and its history) in the store but out of the workspace/tray.
   * One `closed` flag is the single source of truth — because the session stays in `map`, a late
   * `done`/`status` event can't auto-register a duplicate "shadow", and the transcript is preserved. */
  closeSession(id: string) {
    if (focusedId === id) focusedId = null; // let chats mode fall back to another conversation
    update(id, (s) => {
      s.closed = true;
      s.minimized = true;
      s.status = "stopped";
      s.attention = false;
      s.pending = null;
    });
  },

  /** A session the backend stopped (e.g. as a spawned child of one the operator stopped): stopped, but
   *  left in the workspace — unlike closeSession it is not archived. */
  markStopped(id: string) {
    update(id, (s) => {
      s.status = "stopped";
      s.pending = null;
      s.attention = false;
      s.heldCount = 0;
      s.opRunning = false;
    });
  },

  setSessionReasoning(id: string, patch: { reasoningEffort?: string | null; thinking?: boolean | null }) {
    update(id, (s) => {
      if ("reasoningEffort" in patch) s.reasoningEffort = patch.reasoningEffort ?? null;
      if ("thinking" in patch) s.thinking = patch.thinking ?? null;
    });
  },

  reopenSession(id: string) {
    update(id, (s) => {
      s.closed = false;
      s.minimized = false;
      s.z = ++zTop;
    });
  },

  setSessionRuntime(id: string, runtime: string | null, providerId?: string | null) {
    update(id, (s) => {
      s.runtime = runtime;
      if (providerId !== undefined) s.providerId = providerId;
    });
  },

  setSessionKind(id: string, kind: SessionKind) {
    if (map.get(id)?.kind === kind) return;
    update(id, (s) => {
      s.kind = kind;
    });
  },

  setSessionModel(id: string, model: string | null) {
    update(id, (s) => {
      s.model = model;
    });
  },

  toggle(id: string) {
    const s = map.get(id);
    if (!s) return;
    if (s.minimized) this.focus(id);
    else this.minimize(id);
  },

  rename(id: string, name: string) {
    update(id, (s) => {
      s.name = name;
    });
  },

  /** Auto-arrange all open (non-minimized) windows into a tidy grid. */
  tidy() {
    const wsEl = document.querySelector(".workspace") as HTMLElement | null;
    const W = wsEl ? wsEl.clientWidth : 1200;
    const H = wsEl ? wsEl.clientHeight : 800;
    const gap = 12;
    const activePid = activePentestId;
    const open = [...map.values()].filter(
      (s) => !s.minimized && !s.closed && s.kind !== "overseer" && s.pentestId === activePid,
    );
    const n = open.length;
    if (!n) return;
    // Choose a column count that fills the width (aim ~420px/col, min 1, at most n).
    const cols = Math.max(1, Math.min(n, Math.floor((W - gap) / (420 + gap)) || 1));
    const rows = Math.ceil(n / cols);
    const cellW = Math.floor((W - gap * (cols + 1)) / cols); // exact fill across the width
    const cellH = Math.max(300, Math.floor((H - gap * (rows + 1)) / rows));
    open.forEach((s, i) => {
      const r = Math.floor(i / cols);
      const c = i % cols;
      update(s.id, (d) => {
        d.x = gap + c * (cellW + gap);
        d.y = gap + r * (cellH + gap);
        d.w = cellW;
        d.h = cellH;
        d.z = ++zTop;
      });
    });
  },

  /** Minimize every finished/errored agent to the tray. */
  clearDone() {
    [...map.values()].forEach((s) => {
      if (s.status === "done" || s.status === "error") {
        update(s.id, (d) => {
          d.minimized = true;
        });
      }
    });
  },
};

export function useSessions(): Session[] {
  return useSyncExternalStore(store.subscribe, store.getSnapshot);
}

/** Display name of the agent/session by id (or null if we no longer track it, e.g. its window closed). */
export function agentName(sessionId: string | null | undefined): string | null {
  if (!sessionId) return null;
  return map.get(sessionId)?.name ?? null;
}

/** Attribution label for a data/board entry — the EXACT agent name (from source_session_id) + its role,
 * e.g. "solver-recon · solver"; falls back to just the role when the agent is no longer tracked. */
export function sourceLabel(e: { source_session_id?: string | null; source_role?: string | null }): string {
  const nm = agentName(e.source_session_id);
  const role = e.source_role ?? undefined;
  if (nm && nm !== role) return role ? `${nm} · ${role}` : nm;
  return role ?? "—";
}

export function usePentests(): {
  list: Pentest[];
  activeId: string | null;
  activeView: ViewId;
  agentsLayout: "windowed" | "chats";
  dataFocus: string[] | null;
} {
  return useSyncExternalStore(store.subscribe, store.getPentestSnapshot);
}

export function useConfig(): {
  providers: Provider[];
  settings: AppSettings;
  blueprints: AgentBlueprint[];
  presets: PipelinePreset[];
  roles: RoleDef[];
  runtimes: RuntimeDef[];
  mcpServers: McpServer[];
} {
  return useSyncExternalStore(store.subscribe, store.getConfigSnapshot);
}

export function useSpawn(): { req: SpawnPreset | null } {
  return useSyncExternalStore(store.subscribe, store.getSpawnSnapshot);
}

export function useFindings(): { byPentest: Record<string, Finding[]> } {
  return useSyncExternalStore(store.subscribe, store.getFindingsSnapshot);
}

export function useData(): { byPentest: Record<string, DataEntry[]> } {
  return useSyncExternalStore(store.subscribe, store.getDataSnapshot);
}
