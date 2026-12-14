import { useState } from "react";
import type { Session } from "../types";
import { store, useConfig, usePentests } from "../store";
import { AgentTray, humanize, sessionStatusLabel, sessionStatusTone } from "./AgentTray";
import { AgentInteraction } from "./AgentInteraction";
import { SessionSettings } from "./SessionSettings";
import { providerLabel, shortModel } from "../models";
import { stopSessionWithConfirm } from "../ws";
import { Icon } from "./icons";
import { Badge, Button, EmptyState } from "./ui/Primitives";

const TRAY_MIN = 240;
const TRAY_MAX = 560;
const TRAY_DEFAULT = 300;

/** The Agent workspace: the agents sidebar on the left is always present; the main arena shows a single
 *  docked conversation for the focused agent (pick it in the sidebar). */
export function AgentsView({ sessions }: { sessions: Session[] }) {
  const { runtimes } = useConfig();
  const { activeId } = usePentests();
  const [trayW, setTrayW] = useState(() => {
    const stored = Number(localStorage.getItem("trayWidth"));
    return stored ? Math.min(TRAY_MAX, Math.max(TRAY_MIN, stored)) : TRAY_DEFAULT;
  });
  const [trayCollapsed, setTrayCollapsed] = useState(() => localStorage.getItem("trayCollapsed") === "1");
  const [chSettings, setChSettings] = useState(false);

  function setCollapsed(v: boolean) {
    setTrayCollapsed(v);
    localStorage.setItem("trayCollapsed", v ? "1" : "0");
  }

  // the overseer lives here too (as a normal conversation), alongside the agents — so an agent it spawns
  // appears right next to it instead of on a separate tab you have to switch to.
  const focusable = sessions.filter((s) => !s.closed);
  const highestZ = focusable.length ? focusable.reduce((m, s) => (s.z > m.z ? s : m), focusable[0]) : null;
  // The arena pins to the DELIBERATELY-focused conversation (row click / map click / auto-focus) so a new
  // agent spawning doesn't hijack the chat you're reading. Falls back to highest-z when nothing is
  // explicitly focused.
  const explicitId = store.getFocusedId();
  const explicit = explicitId ? focusable.find((s) => s.id === explicitId) ?? null : null;
  const active = explicit ?? highestZ;
  const ended = active ? active.status === "done" || active.status === "error" : false;
  // One id drives both the docked conversation and the highlighted sidebar row.
  const focusedId = active?.id ?? null;
  const openCount = focusable.length;
  const waitingCount = focusable.filter((s) => !!s.pending).length;

  function startResize(e: React.PointerEvent) {
    e.preventDefault();
    const mainEl = (e.currentTarget as HTMLElement).closest(".main") as HTMLElement;
    const rect = mainEl.getBoundingClientRect();
    const move = (ev: PointerEvent) => {
      // sidebar is docked on the LEFT: width grows as the pointer moves right of the main's left edge
      const nw = Math.min(TRAY_MAX, Math.max(TRAY_MIN, ev.clientX - rect.left));
      setTrayW(nw);
      localStorage.setItem("trayWidth", String(nw));
    };
    const up = () => {
      window.removeEventListener("pointermove", move);
      window.removeEventListener("pointerup", up);
    };
    window.addEventListener("pointermove", move);
    window.addEventListener("pointerup", up);
  }

  return (
    <div className="main">
      {trayCollapsed ? (
        <button
          className={`tray-rail ws-rail ${waitingCount > 0 ? "waiting" : ""}`}
          onClick={() => setCollapsed(false)}
          title="Expand agents sidebar"
          aria-label={`Expand agents sidebar (${openCount} open${waitingCount ? `, ${waitingCount} waiting on you` : ""})`}
        >
          <Icon name="chevron-right" size={14} />
          <span className="ws-rail-label">Agents</span>
          <span className="ws-rail-count">{waitingCount > 0 ? waitingCount : openCount}</span>
        </button>
      ) : (
        <>
          <AgentTray
            sessions={sessions}
            width={trayW}
            focusedId={focusedId}
            onCollapse={() => setCollapsed(true)}
          />
          <div
            className="resizer-v"
            role="separator"
            aria-orientation="vertical"
            aria-label="Resize agents sidebar"
            onPointerDown={startResize}
            title="Drag to resize"
          />
        </>
      )}
      <div className="workspace">
        {active ? (
          <div className="chat-arena">
            <header className="ws-conv-head">
              <span className={`dot ${active.status}`} aria-hidden />
              <h2 className="ws-conv-name" title={active.name}>{active.name}</h2>
              <div className="ws-conv-meta">
                {active.role && <Badge title="Role">{humanize(active.role)}</Badge>}
                <Badge className="ws-mono" title={active.model || "Provider default model"}>{shortModel(active.model)}</Badge>
                <Badge title="Runtime">{providerLabel(active.runtime, active.providerId, runtimes)}</Badge>
              </div>
              <Badge className="ws-conv-status" tone={sessionStatusTone(active)} dot>
                {sessionStatusLabel(active)}
              </Badge>
              <div className="ws-conv-actions">
                <Button
                  variant="ghost"
                  size="sm"
                  icon="settings"
                  className={chSettings ? "on" : ""}
                  aria-pressed={chSettings}
                  aria-label="Settings"
                  onClick={() => setChSettings((o) => !o)}
                  title="Model, context, checkpoints, fork and revert"
                >
                  <span className="ws-action-label">Settings</span>
                </Button>
                {active.live && !ended && (
                  <Button
                    variant="ghost"
                    size="sm"
                    icon="stop"
                    className="ws-danger-hover"
                    aria-label="Stop"
                    onClick={() => void stopSessionWithConfirm(active.id, "descendants", false)}
                    title="Stop this agent"
                  >
                    <span className="ws-action-label">Stop</span>
                  </Button>
                )}
                <Button
                  variant="ghost"
                  size="sm"
                  icon="close"
                  className="ws-danger-hover"
                  aria-label="Close"
                  onClick={() => void stopSessionWithConfirm(active.id)} // stop + archive + mark handle closed
                  title="Stop and archive this agent (history stays viewable)"
                >
                  <span className="ws-action-label">Close</span>
                </Button>
              </div>
            </header>
            {chSettings && <SessionSettings s={active} onClose={() => setChSettings(false)} />}
            <AgentInteraction key={active.id} s={active} />
          </div>
        ) : (
          <div className="ws-conv-empty">
            <EmptyState
              icon="agents"
              title="No agent selected"
              description="Launch the pipeline from the overview or start a single agent. Its conversation opens here."
              action={
                <div className="ws-empty-actions">
                  <Button variant="primary" icon="home" onClick={() => store.setActiveView("dashboard")}>
                    Go to overview
                  </Button>
                  <Button icon="plus" disabled={!activeId} onClick={() => store.openSpawn({})}>
                    New agent
                  </Button>
                </div>
              }
            />
          </div>
        )}
      </div>
    </div>
  );
}
