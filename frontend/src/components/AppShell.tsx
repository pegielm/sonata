import { type ReactNode, useEffect, useState } from "react";
import { store, useFindings, usePentests, useSessions } from "../store";
import { useLoot, useOrchestratorSnapshots } from "../ws";
import { useOrchestratorSync } from "./OrchestratorView";
import type { ViewId } from "../types";
import { PentestMenu, type PentestActivity } from "./PentestMenu";
import { TopAppBar } from "./TopAppBar";
import { CommandPalette } from "./CommandPalette";
import { Icon, type IconName } from "./icons";
import { Badge } from "./ui/Primitives";
import { SonataLogo } from "./SonataLogo";

const NAV: Array<{ id: ViewId; label: string; icon: IconName; ctf?: "only" | "hide" }> = [
  { id: "dashboard", label: "Overview", icon: "home" },
  { id: "agents", label: "Agent workspace", icon: "agents" },
  { id: "data", label: "Pentest data", icon: "database" },
  { id: "blackboard", label: "Blackboard", icon: "document", ctf: "only" },
  { id: "vulns", label: "Vulnerabilities", icon: "shield", ctf: "hide" },
  { id: "loot", label: "Loot", icon: "folder" },
  { id: "traffic", label: "Traffic", icon: "terminal" },
  { id: "orchestrator", label: "Orchestrator", icon: "merge" }, // shown only while orchestrator mode is on
  { id: "report", label: "Report", icon: "document", ctf: "hide" },
  { id: "solution", label: "Solution", icon: "flag", ctf: "only" },
  { id: "tree", label: "Agent map", icon: "map" },
];

export function AppShell({
  children,
  onNewPentest,
  onOpenBlueprints,
  onOpenSettings,
}: {
  children: ReactNode;
  onNewPentest: () => void;
  onOpenBlueprints: () => void;
  onOpenSettings: () => void;
}) {
  const sessions = useSessions();
  const { list, activeId, activeView } = usePentests();
  const [navOpen, setNavOpen] = useState(false);
  const [sidebarCollapsed, setSidebarCollapsed] = useState(() => localStorage.getItem("sidebarCollapsed") === "1");
  const [mobile, setMobile] = useState(() => window.matchMedia("(max-width: 900px)").matches);
  const [searchOpen, setSearchOpen] = useState(false);
  const findings = useFindings();
  const lootByPentest = useLoot();
  const orchestrator = useOrchestratorSnapshots();
  const active = list.find((pentest) => pentest.id === activeId);
  const isCtf = active?.mode === "ctf";
  const isDraft = active?.status === "draft"; // guided setup: only the Setup screen exists until it starts
  const counts: Record<string, number> = {};
  // Per-pentest activity for the pentest list's status dot: waiting on you > working > idle (open sessions).
  const activity: Record<string, PentestActivity> = {};
  sessions.forEach((session) => {
    if (!session.pentestId || session.closed || session.kind === "setup") return;
    counts[session.pentestId] = (counts[session.pentestId] ?? 0) + 1;
    const cur = activity[session.pentestId];
    const next: PentestActivity = session.pending ? "waiting_user" : session.status === "running" ? "running" : "idle";
    if (cur !== "waiting_user" && (next !== "idle" || !cur)) activity[session.pentestId] = next;
  });
  const scoped = sessions.filter((session) => session.pentestId === activeId && !session.closed && session.kind !== "setup");
  const running = scoped.filter((session) => session.status === "running").length;
  const waitingSessions = scoped
    .filter((session) => !!session.pending)
    .sort((a, b) => (a.pendingSeq ?? 0) - (b.pendingSeq ?? 0));
  const waiting = waitingSessions.length;
  const findingCount = activeId ? findings.byPentest[activeId]?.length ?? 0 : 0;
  const lootCount = activeId ? lootByPentest[activeId]?.length ?? 0 : 0;
  useOrchestratorSync(active); // one loader for the view, this badge and the agent map
  const proposalCount = activeId && active?.orchestrator_mode ? orchestrator[activeId]?.proposals.length ?? 0 : 0;
  const activitySummary = running || waiting
    ? [running ? `${running} running` : "", waiting ? `${waiting} waiting on you` : ""].filter(Boolean).join(" · ")
    : scoped.length ? "No agents running" : "No agents yet";
  const openActivity = () => {
    if (waitingSessions.length) store.focus(waitingSessions[0].id);
    store.setActiveView("agents");
    setNavOpen(false);
  };

  useEffect(() => {
    const openSearch = (event: KeyboardEvent) => {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k") {
        event.preventDefault();
        setSearchOpen(true);
      }
    };
    window.addEventListener("keydown", openSearch);
    return () => window.removeEventListener("keydown", openSearch);
  }, []);
  useEffect(() => {
    const media = window.matchMedia("(max-width: 900px)");
    const update = () => setMobile(media.matches);
    media.addEventListener("change", update);
    return () => media.removeEventListener("change", update);
  }, []);

  const navigate = (view: ViewId) => {
    store.setActiveView(view);
    setNavOpen(false);
  };
  const toggleNavigation = () => {
    if (mobile) {
      setNavOpen((value) => !value);
      return;
    }
    setSidebarCollapsed((value) => {
      localStorage.setItem("sidebarCollapsed", value ? "0" : "1");
      return !value;
    });
  };

  return (
    <div className={`beautiful-shell ${sidebarCollapsed ? "sidebar-collapsed" : ""}`}>
      {navOpen && <button className="shell-nav-scrim" aria-label="Close navigation" onClick={() => setNavOpen(false)} />}
      <aside className={`shell-sidebar ${navOpen ? "open" : ""}`}>
        <div className="shell-brand">
          <span className="shell-brand-mark"><SonataLogo size={19} /></span>
          <span>Sonata</span>
          <Badge tone="accent">Pentest</Badge>
        </div>
        <div className="shell-pentest-picker">
          <span className="shell-eyebrow">Workspace</span>
          <PentestMenu counts={counts} activity={activity} onNew={onNewPentest} />
        </div>
        <nav className="shell-nav" aria-label="Pentest navigation">
          <span className="shell-eyebrow">Engagement</span>
          {active && isDraft && (
            <button className="shell-nav-item active" aria-current="page" onClick={() => setNavOpen(false)}>
              <Icon name="sliders" size={16} />
              <span>Setup</span>
            </button>
          )}
          {active ? NAV.filter((item) => (
            item.id === "orchestrator" ? !!active.orchestrator_mode : item.ctf === "only" ? isCtf : item.ctf === "hide" ? !isCtf : true
          )).map((item) => {
            const label = isCtf && item.id === "data" ? "Challenge data" : item.label;
            const attention = (item.id === "agents" && waiting > 0) || (item.id === "orchestrator" && proposalCount > 0);
            const count =
              item.id === "agents" ? (attention ? waiting : scoped.length) :
              item.id === "vulns" ? findingCount :
              item.id === "loot" ? lootCount :
              item.id === "orchestrator" ? proposalCount :
              undefined;
            const countTitle =
              item.id === "agents"
                ? attention
                  ? `${waiting} agent${waiting === 1 ? "" : "s"} waiting on you`
                  : `${scoped.length} open session${scoped.length === 1 ? "" : "s"}`
                : item.id === "vulns"
                  ? `${findingCount} finding${findingCount === 1 ? "" : "s"}`
                  : item.id === "loot"
                    ? `${lootCount} loot entr${lootCount === 1 ? "y" : "ies"}`
                    : item.id === "orchestrator"
                      ? `${proposalCount} proposal${proposalCount === 1 ? "" : "s"} waiting for a decision`
                      : undefined;
            if (isDraft) {
              return (
                <button
                  key={item.id}
                  className="shell-nav-item su-nav-disabled"
                  disabled
                  title="Available once the engagement has started. Finish the setup first."
                >
                  <Icon name={item.icon} size={16} />
                  <span>{label}</span>
                </button>
              );
            }
            return (
              <button
                key={item.id}
                className={`shell-nav-item ${activeView === item.id ? "active" : ""}`}
                aria-current={activeView === item.id ? "page" : undefined}
                onClick={() => navigate(item.id)}
              >
                <Icon name={item.icon} size={16} />
                <span>{label}</span>
                {typeof count === "number" && count > 0 && (
                  <span className={`shell-nav-count ${attention ? "waiting" : ""}`} title={countTitle} aria-label={countTitle}>
                    {count}
                  </span>
                )}
              </button>
            );
          }) : (
            <div className="shell-nav-empty">Create a pentest to unlock the workspace.</div>
          )}
        </nav>
        <div className="shell-sidebar-spacer" />
        {active && isDraft && (
          <p className="su-nav-note">This engagement is a draft. The other views open once it has started.</p>
        )}
        {active && !isDraft && (
          <button
            className={`shell-live-summary ws-live-summary ${waiting ? "waiting" : ""}`}
            onClick={openActivity}
            title={waiting ? "Open the first agent waiting on you" : "Open the Agent workspace"}
          >
            <div><span className={`shell-live-dot ${waiting ? "waiting" : running ? "running" : ""}`} /> Agent activity</div>
            <span>{activitySummary}</span>
          </button>
        )}
        <div className="shell-sidebar-actions">
          <button onClick={onOpenBlueprints}><Icon name="sliders" size={15} /> Blueprints</button>
          <button onClick={onOpenSettings}><Icon name="settings" size={15} /> Settings</button>
        </div>
      </aside>
      <div className="shell-content">
        <TopAppBar
          onOpenSearch={() => setSearchOpen(true)}
          onToggleNav={toggleNavigation}
          navigationExpanded={mobile ? navOpen : !sidebarCollapsed}
        />
        <main className="shell-main">{children}</main>
      </div>
      <CommandPalette open={searchOpen} onClose={() => setSearchOpen(false)} />
    </div>
  );
}
