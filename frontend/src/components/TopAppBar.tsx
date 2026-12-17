import { store, useSessions, usePentests } from "../store";
import { useState } from "react";
import { pauseAllAgents, stopAllAgents, resumeAllAgents, bulkLifecycleText, pauseSpawning, announce, exitApp } from "../ws";
import { toastResumeAll } from "./RunControls";
import { useAgentSelection } from "../selection";
import { announceExpectation, announceRecipients, announceSummary, recipientList } from "../agentInfo";
import { ThemeSwitcher } from "./ThemeSwitcher";
import { Icon } from "./icons";
import { toast, confirm, prompt } from "../toast";
import { Button, IconButton } from "./ui/Primitives";
import { useContextMenu, type MenuItem } from "./ContextMenu";
import { ApprovalsDrawer } from "./ApprovalsDrawer";
import { approvalQueue, pipelineIdleText } from "../runInsights";
import { usePipelineIdle } from "../ws";

export function TopAppBar({
  onOpenSearch,
  onToggleNav,
  navigationExpanded,
}: {
  onOpenSearch: () => void;
  onToggleNav: () => void;
  navigationExpanded: boolean;
}) {
  const sessions = useSessions();
  const { activeId, list, activeView } = usePentests();
  const active = list.find((pentest) => pentest.id === activeId);
  const viewLabel = {
    dashboard: "Overview",
    agents: "Agent workspace",
    data: active?.mode === "ctf" ? "Challenge data" : "Pentest data",
    blackboard: "Blackboard",
    vulns: "Vulnerabilities",
    loot: "Loot",
    traffic: "Traffic",
    report: "Report",
    solution: "Solution",
    tree: "Agent map",
    orchestrator: "Orchestrator",
    overseer: "Agent workspace",
    settings: "Overview",
  }[activeView];
  // Distinct numbers, so the header doesn't imply idle agents are "running":
  //  · running   = agents whose turn is ACTIVELY executing right now — the real activity count.
  //  · liveCount = every live session (running + idle + waiting) — context for the tooltip.
  //  · waiting   = sessions in the active pentest with a request pending on the operator (approvals/questions).
  const running = sessions.filter((s) => s.live && s.status === "running").length;
  const liveCount = sessions.filter((s) => s.live && !s.closed).length;
  const waitingSessions = sessions
    .filter((s) => s.pentestId === activeId && !s.closed && !!s.pending)
    .sort((a, b) => (a.pendingSeq ?? 0) - (b.pendingSeq ?? 0));
  const waiting = waitingSessions.length;
  // Announce is per-pentest (the target/env belongs to one pentest). Enabled when the active pentest has any
  // non-closed agents to inform.
  const canAnnounce = !!activeId && sessions.some((s) => s.pentestId === activeId && !s.closed);

  // With agents ticked in the workspace sidebar the announcement goes to those sessions only.
  const [approvalsOpen, setApprovalsOpen] = useState(false);
  const approvals = approvalQueue(sessions, activeId).length;
  const idleText = pipelineIdleText(usePipelineIdle()[activeId ?? ""], sessions.filter((s) => s.pentestId === activeId && !s.closed && s.status === "running").length, Date.now() / 1000);
  const selection = useAgentSelection();
  const recipients = announceRecipients(sessions, selection, activeId);
  const targeted = recipients.length > 0;

  async function onAnnounceSelected() {
    const held = recipients.filter((s) => announceExpectation(s) === "held").length;
    const notLive = recipients.filter((s) => announceExpectation(s) === "not-live").length;
    const caveats = [
      held ? `${held} paused: held until you resume ${held === 1 ? "it" : "them"}` : "",
      notLive ? `${notLive} not live: will not receive it` : "",
    ].filter(Boolean).join("; ");
    const text = await prompt({
      title: `Announce to ${recipients.length} selected agent${recipients.length === 1 ? "" : "s"}`,
      message:
        `Sent live to: ${recipientList(recipients)}.${caveats ? ` (${caveats}.)` : ""} ` +
        "Nothing is pinned to the shared board, so no other agent sees it. Clear the selection to announce to everyone.",
      placeholder: "Stop testing /checkout until I confirm the rate limit.",
      confirmLabel: `Announce to ${recipients.length}`,
    });
    if (!text || !text.trim()) return;
    const { results } = await announce(activeId!, text, recipients.map((s) => ({ id: s.id, name: s.name })));
    const summary = announceSummary(results);
    toast(summary.text, summary.tone, 7000);
  }

  async function onAnnounce() {
    if (!activeId) return;
    if (targeted) return onAnnounceSelected();
    const text = await prompt({
      title: "Announce to all agents",
      message:
        "Broadcast a change to this pentest's agents, for example a new target IP:port. It is pinned as an " +
        "operator directive on the shared board (every researcher and validator sees it, now and on resume) " +
        "and sent live to every running agent. Paused agents pick it up from the board when you resume them.",
      placeholder: "Target moved to 203.0.113.10:31900. Re-point all requests there.",
      confirmLabel: "Announce",
    });
    if (!text || !text.trim()) return;
    const { results, pinned } = await announce(activeId, text);
    const delivered = results.filter((r) => r.outcome === "delivered").length;
    const held = results.filter((r) => r.outcome === "held").length;
    const parts = [
      pinned ? "pinned to the board" : "",
      delivered ? `sent to ${delivered} live agent${delivered === 1 ? "" : "s"}` : "",
      held ? `held for ${held} paused agent${held === 1 ? "" : "s"} until resume` : "",
    ].filter(Boolean);
    toast(parts.length ? `Announced: ${parts.join(", ")}.` : "The announcement reached no agent.", parts.length ? "success" : "warn", 6000);
  }

  // One bulk action at a time: the buttons are disabled while a request is in flight (no double submit).
  const [bulkBusy, setBulkBusy] = useState<"pause" | "stop" | "spawn" | "resume" | null>(null);
  const pausedHere = sessions.filter((s) => s.pentestId === activeId && !s.closed && s.status === "paused").length;
  async function onResumeAll() {
    if (bulkBusy || !activeId) return;
    setBulkBusy("resume");
    try {
      toastResumeAll(await resumeAllAgents(activeId));
    } finally {
      setBulkBusy(null);
    }
  }
  async function onPauseAll() {
    if (bulkBusy) return;
    setBulkBusy("pause");
    try {
      const result = await pauseAllAgents();
      if (!result.ok) return toast(`Could not pause the agents: ${result.error ?? "request failed"}`, "error");
      toast(`${bulkLifecycleText("paused", result)}. Resume the ones you want from the Agent workspace.`, "success", 6000);
    } finally {
      setBulkBusy(null);
    }
  }
  async function onStopAll() {
    if (bulkBusy) return;
    const ok = await confirm({
      title: "Stop all agents?",
      message:
        `This stops every live agent and chat in every pentest (${liveCount} live session${liveCount === 1 ? "" : "s"}) and cuts ` +
        "their provider connections; work in flight is lost. Automatic spawning is paused so nothing restarts. " +
        "Transcripts are kept, and a stopped session can be resumed individually later. To keep sessions ready " +
        "to continue, use Pause all instead.",
      confirmLabel: "Stop all",
      danger: true,
    });
    if (!ok) return;
    setBulkBusy("stop");
    try {
      const result = await stopAllAgents();
      if (!result.ok) return toast(`Could not stop the agents: ${result.error ?? "request failed"}`, "error");
      toast(`${bulkLifecycleText("stopped", result)}.`, "success", 6000);
    } finally {
      setBulkBusy(null);
    }
  }
  async function onResumeSpawning() {
    if (bulkBusy || !activeId) return;
    setBulkBusy("spawn");
    try {
      if (await pauseSpawning(activeId, false)) toast("Spawning resumed.", "success");
    } finally {
      setBulkBusy(null);
    }
  }
  async function onExit() {
    const ok = await confirm({
      title: "Shut down backend?",
      message: "This pauses resumable sessions, flushes their transcripts, and shuts down the backend. Stopped sessions stay stopped until you resume them.",
      confirmLabel: "Shut down",
      danger: true,
    });
    if (!ok) return;
    await exitApp();
    toast("Backend is shutting down. You can close this tab.", "info", 8000);
  }

  function openActivity() {
    if (!activeId) return;
    if (waitingSessions.length) store.focus(waitingSessions[0].id);
    store.setActiveView("agents");
  }

  // Below a bar width where the labelled buttons no longer fit they collapse into one "More actions" menu
  // (see `@container appbar` in entries.css) — the bar never overflows.
  const { open: openMenu, menu } = useContextMenu();
  const announceLabel = targeted ? `Announce to selected (${recipients.length})` : "Announce";
  function openActions(e: React.MouseEvent<HTMLElement>) {
    const rect = e.currentTarget.getBoundingClientRect();
    const items: MenuItem[] = [
      { label: `${announceLabel}…`, disabled: !canAnnounce, onClick: () => void onAnnounce() },
      { separator: true, label: "" },
      { label: `Pause all${running > 0 ? ` (${running})` : ""}`, disabled: running === 0 || bulkBusy !== null, onClick: () => void onPauseAll() },
      {
        label: `Resume all${pausedHere > 0 ? ` (${pausedHere})` : ""}`,
        disabled: !activeId || (pausedHere === 0 && !active?.spawn_paused) || bulkBusy !== null,
        onClick: () => void onResumeAll(),
      },
      { label: "Stop all…", danger: true, disabled: liveCount === 0 || bulkBusy !== null, onClick: () => void onStopAll() },
    ];
    openMenu(
      { preventDefault: () => e.preventDefault(), stopPropagation: () => e.stopPropagation(), clientX: rect.right - 200, clientY: rect.bottom + 4 } as unknown as React.MouseEvent,
      items,
    );
  }

  const activityParts: string[] = [];
  if (running > 0) activityParts.push(`${running} running`);
  if (waiting > 0) activityParts.push(`${waiting} waiting on you`);
  const activityText = activityParts.length ? activityParts.join(" · ") : "Idle";
  const activityTitle = waiting > 0
    ? `${waiting} agent${waiting === 1 ? " needs" : "s need"} your response. Click to open the first one.`
    : running > 0
      ? `${running} agent turn${running === 1 ? "" : "s"} running, ${liveCount} live session${liveCount === 1 ? "" : "s"} in total. Click to open the Agent workspace.`
      : `No agent is running right now, ${liveCount} live session${liveCount === 1 ? "" : "s"} idle.`;

  return (
    <header className="appbar">
      <IconButton
        className="shell-menu-button"
        label={navigationExpanded ? "Collapse navigation" : "Expand navigation"}
        icon="menu"
        aria-expanded={navigationExpanded}
        onClick={onToggleNav}
      />
      <div className="appbar-context">
        <span className="appbar-context-name">{active?.name ?? "Pentest workspace"}</span>
        <Icon name="chevron-right" size={12} />
        <span>{active ? viewLabel : "Welcome"}</span>
      </div>
      <div className="appbar-right">
        <button className="appbar-search" onClick={onOpenSearch}>
          <Icon name="search" size={14} />
          <span>Search workspace</span>
          <kbd>Ctrl K</kbd>
        </button>
        <button
          className={`run-indicator ws-run ${running > 0 ? "on" : ""} ${waiting > 0 ? "waiting" : ""}`}
          onClick={openActivity}
          disabled={!activeId}
          title={activityTitle}
        >
          <span className="run-dot" aria-hidden />
          <span aria-live="polite">{activityText}</span>
        </button>
        {idleText && (
          <button className="ws-idle" onClick={() => store.setActiveView("dashboard")} title={`${idleText}. Open the Overview.`}>
            <Icon name="warning" size={12} />
            <span>Idle</span>
          </button>
        )}
        {(approvals > 0 || approvalsOpen) && active && (
          <button
            className="ws-approvals"
            onClick={() => setApprovalsOpen(true)}
            aria-haspopup="dialog"
            title={`${approvals} approval${approvals === 1 ? "" : "s"} waiting. Open the approvals queue.`}
          >
            <Icon name="shield" size={12} />
            <span>Approvals</span>
            <b>{approvals}</b>
          </button>
        )}
        {active?.spawn_paused && (
          <button
            className="ws-spawn-paused"
            onClick={onResumeSpawning}
            disabled={bulkBusy !== null}
            title={`Agents cannot start other agents in ${active.name}${active.spawn_paused_reason?.trim() ? ` (${active.spawn_paused_reason.trim()})` : ""}. Click to resume spawning.`}
          >
            <Icon name="pause" size={12} />
            <span>Spawning paused</span>
            <span className="ws-spawn-paused-action">{bulkBusy === "spawn" ? "Resuming…" : "Resume"}</span>
          </button>
        )}
        <Button
          variant="ghost"
          size="sm"
          icon="send"
          className="ws-appbar-action"
          onClick={onAnnounce}
          disabled={!canAnnounce}
          title={targeted
            ? `Send a message live to the ${recipients.length} selected agent${recipients.length === 1 ? "" : "s"} only: ${recipientList(recipients, 4)}. Nothing is pinned to the board.`
            : "Announce a change (for example a new target address) to every agent: pinned to the shared board and sent live"}
        >
          {announceLabel}
        </Button>
        <Button
          variant={running > 0 ? "danger" : "ghost"}
          size="sm"
          icon="pause"
          className="ws-appbar-action"
          onClick={onPauseAll}
          disabled={running === 0 || bulkBusy !== null}
          title={running > 0
            ? "Pause every running agent and chat now (interrupts in-flight turns) and pause spawning. Sessions stay resumable."
            : "Nothing is running"}
        >
          {bulkBusy === "pause" ? "Pausing…" : `Pause all${running > 0 ? ` (${running})` : ""}`}
        </Button>
        <Button
          variant="ghost"
          size="sm"
          icon="play"
          className="ws-appbar-action"
          onClick={onResumeAll}
          disabled={!activeId || (pausedHere === 0 && !active?.spawn_paused) || bulkBusy !== null}
          title={pausedHere > 0 || active?.spawn_paused
            ? `Resume every paused agent of ${active?.name ?? "this pentest"} and resume spawning`
            : "Nothing is paused in this pentest"}
        >
          {bulkBusy === "resume" ? "Resuming…" : `Resume all${pausedHere > 0 ? ` (${pausedHere})` : ""}`}
        </Button>
        <Button
          variant="ghost"
          size="sm"
          icon="stop"
          className="ws-appbar-action"
          onClick={onStopAll}
          disabled={liveCount === 0 || bulkBusy !== null}
          title={liveCount > 0
            ? "Stop every live agent and chat (asks first). Stopped sessions can be resumed individually later."
            : "No live sessions"}
        >
          {bulkBusy === "stop" ? "Stopping…" : "Stop all"}
        </Button>
        <IconButton
          className={`ws-appbar-more${running > 0 ? " attention" : ""}`}
          icon="dots"
          label="Agent actions: announce, pause all, resume all, stop all"
          title="Announce, Pause all, Resume all, Stop all"
          aria-haspopup="menu"
          onClick={openActions}
        />
        <span className="ws-appbar-divider" aria-hidden />
        <ThemeSwitcher />
        <button
          className="ui-icon-button ws-appbar-exit"
          onClick={onExit}
          aria-label="Shut down backend"
          title="Shut down backend"
        >
          <svg width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" aria-hidden>
            <path d="M8 2v6" />
            <path d="M4.6 4.4a5 5 0 1 0 6.8 0" />
          </svg>
        </button>
      </div>
      {menu}
      {approvalsOpen && active && <ApprovalsDrawer pentest={active} sessions={sessions} onClose={() => setApprovalsOpen(false)} />}
    </header>
  );
}
