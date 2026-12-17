import { lazy, Suspense, useEffect, useRef, useState } from "react";
import {
  connectWS,
  loadPentests,
  loadProviders,
  loadSettings,
  loadBlueprints,
  loadPresets,
  loadRoles,
  loadRuntimes,
  loadMcpServers,
  loadFindings,
  loadData,
  loadLoot,
  hydratePentest,
  isHydrated,
} from "./ws";
import { useSessions, usePentests, useSpawn, store } from "./store";
import { AppShell } from "./components/AppShell";
import { AgentsView } from "./components/AgentsView";
import { VulnsView } from "./components/VulnsView";
import { PentestDataView } from "./components/PentestDataView";
import { BlackboardView } from "./components/BlackboardView";
import { LootView } from "./components/LootView";
import { OrchestratorView } from "./components/OrchestratorView";
import { ReportView } from "./components/ReportView";
import { SolutionView } from "./components/SolutionView";
// Heavy views (MapView pulls in ReactFlow; DashboardView is large) are code-split so they don't weigh down
// the initial bundle — they load the first time you open their tab. See also DataGraphView (lazy in the
// data view), which keeps ReactFlow out of the main chunk too.
const MapView = lazy(() => import("./components/MapView").then((m) => ({ default: m.MapView })));
const TrafficView = lazy(() => import("./components/TrafficView").then((m) => ({ default: m.TrafficView })));
const DashboardView = lazy(() => import("./components/DashboardView").then((m) => ({ default: m.DashboardView })));
import { PentestModal } from "./components/PentestModal";
import { SetupView } from "./components/SetupView";
import { SettingsModal } from "./components/SettingsModal";
import { BlueprintsManager } from "./components/BlueprintsManager";
import { SpawnAgentModal } from "./components/SpawnAgentModal";
import { ErrorBoundary } from "./components/ErrorBoundary";
import { ToastHost } from "./components/ToastHost";

export default function App() {
  const sessions = useSessions();
  const { list, activeId, activeView } = usePentests();
  const { req: spawnReq } = useSpawn();
  const [showModal, setShowModal] = useState(false);
  const [showSettings, setShowSettings] = useState(false);
  const [showBlueprints, setShowBlueprints] = useState(false);

  const active = list.find((p) => p.id === activeId) ?? null;
  // CTF runs hide Vulnerabilities/Report (→ Solution); pentest runs hide Solution. Redirect a stale
  // activeView (e.g. left over from another pentest) to the right tab for this pentest's mode.
  const ctf = active?.mode === "ctf";
  // Guided setup: a draft pentest always opens the Setup screen, whatever tab was active.
  const draft = active?.status === "draft";
  const view =
    activeView === "overseer" // the overseer moved into the Agents tab (it's a normal window now)
      ? "agents"
      : activeView === "settings" // the per-pentest Settings tab moved into the Dashboard (collapsible section)
      ? "dashboard"
      : ctf && (activeView === "vulns" || activeView === "report")
        ? "solution"
        : !ctf && activeView === "solution"
          ? "vulns"
          : !ctf && activeView === "blackboard"
            ? "data"
            : activeView === "orchestrator" && !active?.orchestrator_mode // the tab only exists while the mode is on
              ? "dashboard"
              : activeView;

  useEffect(() => {
    loadPentests();
    loadProviders(false);
    loadSettings(false);
    loadBlueprints(false);
    loadPresets(false);
    loadRoles(false);
    loadRuntimes(false);
    loadMcpServers(false);
    connectWS();
  }, []);

  useEffect(() => {
    if (activeId && draft) {
      // A draft has no findings / data yet, but its setup conversation still needs replaying after a reload.
      if (!isHydrated(activeId)) void hydratePentest(activeId);
    } else if (activeId) {
      loadFindings(activeId);
      loadData(activeId);
      loadLoot(activeId);
      // Replay this pentest's persisted transcript the first time it's opened (and after a reconnect, which
      // clears the hydrated set) — rebuilds its agent windows + conversation, then resumes live (ADR-042).
      if (!isHydrated(activeId)) void hydratePentest(activeId);
    }
  }, [activeId, draft]);

  // Files can change out-of-band (the user edits a row in their editor, or an agent writes one),
  // so re-read from disk when the user opens the Pentest Data / Vulnerabilities tabs.
  useEffect(() => {
    if (!activeId || draft) return;
    if (view === "data" || view === "blackboard" || view === "report" || view === "solution") loadData(activeId);
    if (view === "vulns") loadFindings(activeId);
  }, [view, activeId, draft]);

  // Auto-focus: when a NEW agent reaches the front of the interaction queue (oldest waiting), bring it into
  // view — focus its window (windowed) / make it the active chat (chats), and switch to the Agents tab. A ref
  // guard means we surface each newly-waiting agent exactly once (no re-yanking while it keeps waiting).
  const waitingFront =
    sessions
      .filter((s) => s.pentestId === activeId && s.pending && !s.closed)
      .sort((a, b) => (a.pendingSeq ?? 0) - (b.pendingSeq ?? 0))[0]?.id ?? null;
  const autoFocus = store.autoFocusOn();
  const lastFocused = useRef<string | null>(null);
  useEffect(() => {
    if (!waitingFront) {
      lastFocused.current = null;
      return;
    }
    if (autoFocus && waitingFront !== lastFocused.current) {
      lastFocused.current = waitingFront;
      // Surface the waiting agent (front in windowed, active chat in chats) — but DON'T force the active
      // tab, so the operator is never "locked" onto the agents tab while a cascade cycles.
      store.focus(waitingFront);
    }
  }, [autoFocus, waitingFront]);

  const scopedAll = sessions.filter((s) => s.pentestId === activeId);
  // The setup agent is an assistant, never a pipeline agent: keep it out of the Overview counts and the map.
  const scoped = scopedAll.filter((s) => s.kind !== "setup");

  return (
    <AppShell
      onNewPentest={() => setShowModal(true)}
      onOpenBlueprints={() => setShowBlueprints(true)}
      onOpenSettings={() => setShowSettings(true)}
    >
      {active && draft ? (
        <div className="shell-view">
          <ErrorBoundary key={`setup-${active.id}`}>
            <SetupView key={active.id} pentest={active} sessions={scopedAll} onOpenSettings={() => setShowSettings(true)} />
          </ErrorBoundary>
        </div>
      ) : active ? (
        <div className="shell-view">
          <ErrorBoundary key={view}>
            <Suspense fallback={<div className="view-loading">Loading view…</div>}>
              {view === "agents" && <AgentsView sessions={scopedAll} />}
              {view === "data" && <PentestDataView />}
              {view === "blackboard" && <BlackboardView />}
              {view === "vulns" && <VulnsView />}
              {view === "loot" && <LootView />}
              {view === "traffic" && <TrafficView />}
              {view === "orchestrator" && <OrchestratorView />}
              {view === "report" && <ReportView />}
              {view === "solution" && <SolutionView />}
              {view === "tree" && <MapView sessions={scoped} pentestName={active.name} />}
              {view === "dashboard" && <DashboardView pentest={active} sessions={scoped} />}
            </Suspense>
          </ErrorBoundary>
        </div>
      ) : (
        <div className="shell-welcome">
          <div className="shell-welcome-card">
            <span className="shell-welcome-mark">S</span>
            <h1>Start a pentest workspace</h1>
            <p>Create an engagement to coordinate agents, review findings, and build the final report in one place.</p>
            <button onClick={() => setShowModal(true)}>Create pentest</button>
          </div>
        </div>
      )}

      {showModal && <PentestModal onClose={() => setShowModal(false)} />}
      {showSettings && <SettingsModal onClose={() => setShowSettings(false)} />}
      {showBlueprints && <BlueprintsManager onClose={() => setShowBlueprints(false)} />}
      {spawnReq && <SpawnAgentModal preset={spawnReq} onClose={() => store.closeSpawn()} />}
      <ToastHost />
    </AppShell>
  );
}
