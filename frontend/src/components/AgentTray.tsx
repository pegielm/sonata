import { useEffect, useState } from "react";
import type { Session } from "../types";
import { store, usePentests, useConfig } from "../store";
import {
  spawnFromAgent, openChat, openOverseer, interruptAgent, stopSessionWithConfirm, pauseAgents, resumeAgents, reviveAgents,
  lifecycleSummary,
} from "../ws";
import { heldLabel } from "../agentInfo";
import { isHelper } from "../orchestrator";
import { facetCounts } from "../runInsights";
import { EndReasonChip, PipelineIdleBanner } from "./RunBanners";
import { SpawnPausedNotice } from "./RunControls";
import { agentSelection, useAgentSelection } from "../selection";
import { runtimeAndProvider, modelsForKey, providerModelLabel, shortModel } from "../models";
import { MergeModal } from "./MergeModal";
import { useContextMenu, type MenuItem } from "./ContextMenu";
import { prompt, toast } from "../toast";
import { Icon } from "./icons";
import { Button, IconButton, SearchInput, type Tone } from "./ui/Primitives";

// Group order in the sidebar (pipeline order); unknown roles fall to the end.
const ROLE_ORDER = [
  "device-overview",
  "code-analysis",
  "attack-surface-planner",
  "vulnerability-researcher",
  "validator",
];
function roleRank(role: string): number {
  const i = ROLE_ORDER.indexOf(role);
  return i < 0 ? ROLE_ORDER.length : i;
}

// Alternate grouping: by live status (what's working / waiting / idle / done).
const STATUS_ORDER = ["running", "waiting_user", "paused", "idle", "done", "error", "stopped"];
const STATUS_LABEL: Record<string, string> = {
  running: "Working",
  waiting_user: "Waiting on you",
  idle: "Idle",
  paused: "Paused",
  done: "Done",
  error: "Error",
  stopped: "Stopped",
};
function statusRank(st: string): number {
  const i = STATUS_ORDER.indexOf(st);
  return i < 0 ? STATUS_ORDER.length : i;
}

/** "code-analysis" → "Code analysis". Role keys are identifiers; chrome shows them in sentence case. */
export function humanize(key: string): string {
  const text = key.replace(/[-_]+/g, " ").trim();
  return text ? text[0].toUpperCase() + text.slice(1) : key;
}

/** Human status for a session (a pending operator request wins over the raw status). */
export function sessionStatusLabel(s: Session): string {
  if (s.closed) return "Closed";
  if (s.pending) return "Needs your response";
  const held = s.status === "paused" ? heldLabel(s) : "";
  return (STATUS_LABEL[s.status] ?? humanize(s.status)) + (held ? ` · ${held}` : "");
}

/** Badge tone for a session's status. */
export function sessionStatusTone(s: Session): Tone {
  if (s.pending || s.status === "waiting_user") return "warning";
  if (s.status === "running") return "accent";
  if (s.status === "done") return "success";
  if (s.status === "error") return "danger";
  return "neutral";
}

function openRow(s: Session) {
  // Clicking a row takes you TO that agent's conversation (focus + Agents view). Closed agents reopen.
  if (s.closed) store.reopenSession(s.id);
  else store.focus(s.id);
  store.setActiveView("agents");
}

/** A synthetic "mouse event" anchored under a trigger button, so the shared context menu can be used as a
 *  dropdown (and opens in the right place for keyboard activation too). */
function anchorBelow(e: React.MouseEvent<HTMLElement>): React.MouseEvent {
  const rect = e.currentTarget.getBoundingClientRect();
  return {
    preventDefault: () => e.preventDefault(),
    stopPropagation: () => e.stopPropagation(),
    clientX: rect.left,
    clientY: rect.bottom + 4,
  } as unknown as React.MouseEvent;
}

function AgentRow({
  s,
  focused = false,
  selected = false,
  nested = false,
  onSelect,
  onMenu,
}: {
  s: Session;
  focused?: boolean;
  selected?: boolean;
  nested?: boolean; // a helper shown under the agent that started it
  onSelect?: (selected: boolean) => void;
  onMenu?: (e: React.MouseEvent, s: Session) => void;
}) {
  const needs = !!s.pending && !s.closed;
  const model = s.live ? shortModel(s.model) : "";
  const classes = [
    "ws-agent",
    needs && "needs",
    s.attention && !needs && "attn",
    s.minimized && "min",
    s.closed && "closed",
    focused && "focused",
    selected && "selected",
    nested && "nested",
  ].filter(Boolean).join(" ");
  return (
    <div
      className={classes}
      role="button"
      tabIndex={0}
      aria-current={focused ? "true" : undefined}
      onClick={() => openRow(s)}
      onContextMenu={(e) => onMenu?.(e, s)}
      onKeyDown={(e) => {
        if (e.target !== e.currentTarget) return;
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          openRow(s);
        }
      }}
      title={`${s.name}${s.closed ? " (closed, click to reopen)" : ""}${
        s.live ? ` · ${providerModelLabel(s.runtime, s.model, s.providerId)}` : ""
      }`}
    >
      <span className={`ws-agent-lead ${onSelect ? "selectable" : ""}`}>
        <span className={`dot ${s.status}`} />
        {onSelect && (
          <span
            className="ws-agent-check"
            role="checkbox"
            tabIndex={0}
            aria-checked={selected}
            aria-label={`Select ${s.name}`}
            onClick={(e) => { e.stopPropagation(); onSelect(!selected); }}
            onKeyDown={(e) => {
              if (e.key === " " || e.key === "Enter") {
                e.preventDefault();
                e.stopPropagation();
                onSelect(!selected);
              }
            }}
          >
            {selected && <Icon name="check" size={10} strokeWidth={2} />}
          </span>
        )}
      </span>
      <span className="ws-agent-copy">
        <span className="ws-agent-name">
          {s.name}
          {s.kind === "setup" && <span className="su-tray-tag">Setup</span>}
          {isHelper(s) && <span className="su-tray-tag" title="A short-lived sub-agent started by another agent for one sub-task">Helper</span>}
        </span>
        <span className="ws-agent-sub">
          <span className="ws-agent-status">{sessionStatusLabel(s)}</span>
          <EndReasonChip session={s} compact />
          {model && (
            <>
              <span aria-hidden> · </span>
              <span className="ws-agent-model">{model}</span>
            </>
          )}
        </span>
      </span>
      {!s.closed && (
        <button
          className="ws-agent-close"
          aria-label={`Close ${s.name}`}
          title="Stop and archive (history stays viewable)"
          onClick={(e) => {
            e.stopPropagation();
            void stopSessionWithConfirm(s.id); // asks when it has spawned agents that would stop with it
          }}
        >
          <Icon name="close" size={12} />
        </button>
      )}
    </div>
  );
}

export function AgentTray({
  sessions,
  width = 300,
  focusedId = null,
  onCollapse,
}: {
  sessions: Session[];
  width?: number;
  focusedId?: string | null;
  onCollapse?: () => void;
}) {
  const { activeId, list } = usePentests();
  const { runtimes } = useConfig();
  const activePentest = list.find((p) => p.id === activeId);
  const roster = activePentest?.agents ?? [];
  const [query, setQuery] = useState("");
  const [assistantOpen, setAssistantOpen] = useState(false);
  const [statusFacet, setStatusFacet] = useState<string | null>(null); // one status only (null = all)
  const [chatModel, setChatModel] = useState("");
  const [chatProviderKey, setChatProviderKey] = useState("claude");
  const chatModels = modelsForKey(chatProviderKey, runtimes);
  const [autoFocus, setAutoFocus] = useState(store.autoFocusOn());
  const [hideThinking, setHideThinking] = useState(store.hideThinkingOn());
  const [mergeOpen, setMergeOpen] = useState(false);
  const selectedIds = useAgentSelection(); // shared with the app bar's "Announce to selected"
  // Merge needs 2+ live own-loop sessions (Claude/Copilot context is SDK-owned and can't be merged).
  const mergeable = sessions.filter((s) => s.runtime === "openai" && s.live && !s.closed).length;
  useEffect(() => {
    // Archived (closed) sessions are off the tray; STOPPED ones stay selectable so they can be revived.
    agentSelection.retain(new Set(sessions.filter((s) => !s.closed).map((s) => s.id)));
  }, [sessions]);
  const selectedSessions = sessions.filter((s) => selectedIds.has(s.id));
  const selectedRunning = selectedSessions.filter((s) => s.status === "running").map((s) => s.id);
  const selectedPaused = selectedSessions.filter((s) => s.status === "paused").map((s) => s.id);
  const selectedStopped = selectedSessions.filter((s) => s.status === "stopped").map((s) => s.id);

  const toggleSelected = (id: string, on: boolean) => agentSelection.toggle(id, on);

  // One lifecycle request at a time: its controls are disabled while it is in flight (no double submit).
  const [lifecycleBusy, setLifecycleBusy] = useState<"pause" | "resume" | null>(null);
  async function runLifecycle(kind: "pause" | "resume", work: () => Promise<Record<string, { ok: boolean; reason?: string }>>) {
    if (lifecycleBusy) return;
    setLifecycleBusy(kind);
    try {
      const summary = lifecycleSummary(kind === "pause" ? "Pause" : "Resume", await work());
      toast(summary.text, summary.tone, summary.failed ? 7000 : undefined);
    } finally {
      setLifecycleBusy(null);
    }
  }
  const pauseSelected = () => runLifecycle("pause", () => pauseAgents(selectedRunning));
  // Paused sessions continue in place; STOPPED ones are un-closed and revived from their saved handle.
  const resumeSelected = () => runLifecycle("resume", async () => ({
    ...(selectedPaused.length ? await resumeAgents(selectedPaused) : {}),
    ...(selectedStopped.length ? await reviveAgents(selectedStopped) : {}),
  }));

  // Group agents by role (pipeline order) OR by live status — operator's choice, persisted.
  const [groupMode, setGroupMode] = useState<"role" | "status">(
    () => (localStorage.getItem("trayGroupMode") as "role" | "status") || "role",
  );
  function setGrouping(m: "role" | "status") {
    setGroupMode(m);
    localStorage.setItem("trayGroupMode", m);
  }

  const needle = query.trim().toLowerCase();
  const matches = (s: Session) =>
    !needle ||
    s.name.toLowerCase().includes(needle) ||
    (s.role ?? "").toLowerCase().includes(needle) ||
    humanize(s.role ?? "").toLowerCase().includes(needle);
  const facetStatusOf = (s: Session) => (s.pending ? "waiting_user" : s.status);

  const open = sessions.filter((s) => !s.closed);
  const allAgents = open.filter((s) => (s.kind ?? "agent") === "agent");
  const statusCounts = facetCounts(allAgents).statuses;
  const agents = allAgents.filter((s) => matches(s) && (statusFacet === null || facetStatusOf(s) === statusFacet));
  // Helpers nest under the agent that started them (when that agent is listed); the rest group as usual.
  const listed = new Set(agents.map((s) => s.id));
  const helpersOf = new Map<string, Session[]>();
  for (const s of agents) {
    if (isHelper(s) && s.parentId && listed.has(s.parentId)) helpersOf.set(s.parentId, [...(helpersOf.get(s.parentId) ?? []), s]);
  }
  const nestedIds = new Set([...helpersOf.values()].flat().map((s) => s.id));
  const groups = new Map<string, Session[]>();
  for (const s of agents) {
    if (nestedIds.has(s.id)) continue;
    const key = groupMode === "status" ? s.status : s.role || "agent";
    (groups.get(key) ?? groups.set(key, []).get(key)!).push(s);
  }
  const agentGroups = [...groups.entries()].sort((a, b) =>
    groupMode === "status" ? statusRank(a[0]) - statusRank(b[0]) : roleRank(a[0]) - roleRank(b[0]),
  );
  const groupLabel = (key: string) => (groupMode === "status" ? STATUS_LABEL[key] ?? humanize(key) : humanize(key));
  // The setup agent is an assistant too (never a pipeline agent): it stays reachable after the engagement starts.
  const assistants = open.filter((s) => (s.kind === "chat" || s.kind === "overseer" || s.kind === "setup") && matches(s));
  const closed = sessions.filter((s) => s.closed && matches(s));
  const [showClosed, setShowClosed] = useState(false);
  const { open: openMenu, menu } = useContextMenu();
  const nothingShown = agentGroups.length === 0 && assistants.length === 0 && closed.length === 0;

  function rowMenu(e: React.MouseEvent, s: Session) {
    const liveNow = s.live && s.status !== "done" && s.status !== "error";
    const items: MenuItem[] = [];
    if (s.closed) {
      items.push({ label: "Reopen", onClick: () => openRow(s) });
    } else {
      items.push({ label: "Open", onClick: () => openRow(s) });
      if (s.kind !== "overseer")
        items.push({
          label: s.minimized ? "Restore" : "Minimize",
          onClick: () => store.toggle(s.id),
        });
      items.push({ label: "Rename…", onClick: () => renameSession(s) });
    }
    if ((s.kind ?? "agent") === "agent")
      items.push({ label: "Spawn child agent…", onClick: () => store.openSpawn({ parentId: s.id }) });
    if (liveNow && s.status === "running")
      items.push({ label: "Pause (interrupt turn)", onClick: () => interruptAgent(s.id) });
    if (s.status === "paused")
      items.push({ label: "Resume", disabled: lifecycleBusy !== null, onClick: () => void runLifecycle("resume", () => resumeAgents([s.id])) });
    if (s.status === "stopped")
      items.push({
        label: "Resume (revive stopped)",
        disabled: lifecycleBusy !== null,
        onClick: () => void runLifecycle("resume", () => reviveAgents([s.id])),
      });
    if (!s.closed) {
      items.push({ separator: true, label: "" });
      items.push({
        label: "Close and archive",
        danger: true,
        onClick: () => void stopSessionWithConfirm(s.id),
      });
    }
    openMenu(e, items);
  }

  async function renameSession(s: Session) {
    const name = await prompt({ title: "Rename agent", value: s.name });
    if (name && name.trim()) store.rename(s.id, name.trim());
  }

  function openRosterMenu(e: React.MouseEvent<HTMLElement>) {
    const items: MenuItem[] = [
      { label: "Custom agent…", onClick: () => store.openSpawn({}) },
      { separator: true, label: "" },
      ...roster.map((a) => ({
        label: a.role ? `${humanize(a.role)} · ${a.name}` : a.name,
        onClick: () => { void spawnFromAgent(a); },
      })),
    ];
    openMenu(anchorBelow(e), items);
  }

  function openMoreMenu(e: React.MouseEvent<HTMLElement>) {
    const items: MenuItem[] = [
      {
        label: autoFocus ? "Turn off auto-focus" : "Auto-focus agents that need you",
        onClick: () => {
          const next = !autoFocus;
          setAutoFocus(next);
          store.setAutoFocus(next);
        },
      },
      {
        label: hideThinking ? "Show thinking" : "Hide thinking",
        onClick: () => {
          const next = !hideThinking;
          setHideThinking(next);
          store.setHideThinking(next);
        },
      },
      { label: "Minimize finished", onClick: () => store.clearDone() },
      { label: "Merge sessions…", disabled: mergeable < 2 || !activeId, onClick: () => setMergeOpen(true) },
      { separator: true, label: "" },
      {
        label: groupMode === "role" ? "Group by status" : "Group by role",
        onClick: () => setGrouping(groupMode === "role" ? "status" : "role"),
      },
    ];
    openMenu(anchorBelow(e), items);
  }

  function startAssistant(kind: "chat" | "overseer") {
    const { runtime, provider_id } = runtimeAndProvider(chatProviderKey, runtimes);
    if (kind === "chat") void openChat(chatModel || undefined, runtime, provider_id);
    else void openOverseer(chatModel || undefined, runtime, provider_id);
    setAssistantOpen(false);
  }

  const runtimeOptions = runtimes.length
    ? runtimes
    : [{ key: "claude", label: "Claude Code" }, { key: "copilot", label: "Copilot CLI" }];

  return (
    <aside className="tray ws-tray" style={{ flex: `0 0 ${width}px` }} aria-label="Agents">
      <div className="ws-tray-head">
        <span className="ws-tray-title">Agents</span>
        <span className="ws-count" title={`${open.length} open session${open.length === 1 ? "" : "s"}`}>{open.length}</span>
        <span className="ws-tray-spacer" />
        <div className={`ws-split ${roster.length > 0 ? "has-menu" : ""}`}>
          <Button
            variant="primary"
            size="sm"
            icon="plus"
            className="ws-new-agent"
            disabled={!activeId}
            aria-label="New agent"
            title={activeId ? "Spawn a new agent" : "Create a pentest first"}
            onClick={() => store.openSpawn({})}
          >
            <span className="ws-new-label">New agent</span>
          </Button>
          {roster.length > 0 && (
            <button
              className="ws-split-caret"
              disabled={!activeId}
              aria-haspopup="menu"
              aria-label="Spawn a configured agent"
              title="Spawn a configured agent"
              onClick={openRosterMenu}
            >
              <Icon name="chevron-down" size={12} />
            </button>
          )}
        </div>
        <IconButton
          className="ws-tray-icon"
          label="More agent actions"
          icon="dots"
          aria-haspopup="menu"
          onClick={openMoreMenu}
        />
        {onCollapse && (
          <IconButton className="ws-tray-icon" label="Collapse agents sidebar" icon="chevron-left" onClick={onCollapse} />
        )}
      </div>

      <SearchInput
        className="ws-tray-filter"
        value={query}
        onChange={(e) => setQuery(e.target.value)}
        onKeyDown={(e) => { if (e.key === "Escape") setQuery(""); }}
        placeholder="Filter by name or role"
        aria-label="Filter agents"
        spellCheck={false}
      />

      {selectedIds.size > 0 && (
        <div className="agent-selection-bar ws-selection-bar">
          <span>{selectedIds.size} selected</span>
          <button disabled={!selectedRunning.length || lifecycleBusy !== null} aria-busy={lifecycleBusy === "pause"} onClick={() => void pauseSelected()}>
            <Icon name="pause" size={11} /> {lifecycleBusy === "pause" ? "Pausing…" : "Pause"}
          </button>
          <button
            disabled={(!selectedPaused.length && !selectedStopped.length) || lifecycleBusy !== null}
            aria-busy={lifecycleBusy === "resume"}
            onClick={() => void resumeSelected()}
          >
            <Icon name="play" size={11} /> {lifecycleBusy === "resume" ? "Resuming…" : "Resume"}
          </button>
          <button onClick={() => agentSelection.clear()} aria-label="Clear agent selection" title="Clear selection"><Icon name="close" size={11} /></button>
        </div>
      )}

      {allAgents.length > 6 && (
        <div className="ws-facets" role="group" aria-label="Filter agents by status">
          {statusCounts.map(([status, n]) => (
            <button
              key={status}
              className={`ws-facet${statusFacet === status ? " on" : ""}`}
              aria-pressed={statusFacet === status}
              onClick={() => setStatusFacet((cur) => (cur === status ? null : status))}
              title={`${n} ${STATUS_LABEL[status] ?? status}`}
            >
              <span className={`dot ${status}`} aria-hidden /> {STATUS_LABEL[status] ?? status} <b>{n}</b>
            </button>
          ))}
        </div>
      )}

      <PipelineIdleBanner pentest={activePentest} sessions={sessions} compact />
      <SpawnPausedNotice
        pentest={activePentest}
        pausedAgents={sessions.filter((s) => !s.closed && s.status === "paused" && s.pentestId === activeId).length}
        compact
      />

      <div className="ws-tray-list">
        {nothingShown && (
          <div className="ws-tray-empty">
            {needle || statusFacet ? "No agents match the filter." : "No agents yet. Start one with New agent."}
          </div>
        )}
        {agentGroups.map(([key, members]) => (
          <div key={key} className="ws-group" role="group" aria-label={groupLabel(key)}>
            <div className="ws-group-label">
              <span className="ws-group-name">{groupLabel(key)}</span>
              <span className="ws-group-count">{members.length}</span>
            </div>
            {members.flatMap((s) => [s, ...(helpersOf.get(s.id) ?? [])]).map((s) => (
              <AgentRow
                key={s.id}
                s={s}
                nested={nestedIds.has(s.id)}
                focused={s.id === focusedId}
                selected={selectedIds.has(s.id)}
                onSelect={(on) => toggleSelected(s.id, on)}
                onMenu={rowMenu}
              />
            ))}
          </div>
        ))}

        {(assistants.length > 0 || (!!activeId && !needle)) && (
          <div className="ws-group" role="group" aria-label="Assistants">
            <div className="ws-group-label">
              <span className="ws-group-name">Assistants</span>
              {assistants.length > 0 && <span className="ws-group-count">{assistants.length}</span>}
              <button
                className="ws-group-action"
                disabled={!activeId}
                aria-expanded={assistantOpen}
                onClick={() => setAssistantOpen((value) => !value)}
                title="Start a quick chat or the overseer"
              >
                <Icon name={assistantOpen ? "chevron-up" : "plus"} size={12} /> Start
              </button>
            </div>
            {assistantOpen && (
              <div className="ws-assistant-start">
                <label>
                  <span>Provider</span>
                  <select
                    value={chatProviderKey}
                    onChange={(e) => {
                      setChatProviderKey(e.target.value);
                      if (chatModel && !modelsForKey(e.target.value, runtimes).includes(chatModel)) setChatModel("");
                    }}
                  >
                    {runtimeOptions.map((r) => (
                      <option key={r.key} value={r.key}>{r.label}</option>
                    ))}
                  </select>
                </label>
                <label>
                  <span>Model</span>
                  <select className="ws-mono" value={chatModel} onChange={(e) => setChatModel(e.target.value)}>
                    <option value="">Default</option>
                    {chatModels.map((m) => (
                      <option key={m} value={m}>{m}</option>
                    ))}
                  </select>
                </label>
                <div className="ws-assistant-actions">
                  <Button size="sm" icon="chat" onClick={() => startAssistant("chat")} title="Chat with read access to this pentest">
                    Quick chat
                  </Button>
                  <Button size="sm" icon="eye" onClick={() => startAssistant("overseer")} title="Monitoring assistant for this pentest">
                    Overseer
                  </Button>
                </div>
              </div>
            )}
            {assistants.map((s) => (
              <AgentRow key={s.id} s={s} focused={s.id === focusedId} onMenu={rowMenu} />
            ))}
          </div>
        )}

        {closed.length > 0 && (
          <div className="ws-group">
            <button className="ws-group-toggle" aria-expanded={showClosed} onClick={() => setShowClosed((v) => !v)}>
              <Icon name={showClosed ? "chevron-down" : "chevron-right"} size={12} />
              <span className="ws-group-name">Closed agents</span>
              <span className="ws-group-count">{closed.length}</span>
            </button>
            {showClosed && closed.map((s) => <AgentRow key={s.id} s={s} onMenu={rowMenu} />)}
          </div>
        )}
      </div>
      {mergeOpen && activeId && (
        <MergeModal sessions={sessions} pentestId={activeId} onClose={() => setMergeOpen(false)} />
      )}
      {menu}
    </aside>
  );
}
