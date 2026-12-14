import { useEffect, useMemo, useRef, useState } from "react";
import type { Pentest, PentestAgent, Session } from "../types";
import { store, useConfig, usePentests } from "../store";
import {
  activatePentest,
  closeSession,
  isPentestField,
  noteSetupBlocked,
  resumeSession,
  sendMessage,
  setRoster,
  setupBlockedReason,
  startSetup,
  updatePentest,
  type PentestChanges,
} from "../ws";
import {
  checkGroup,
  patchDiff,
  popChange,
  pushChange,
  authorizationSentence,
  needsAuthorization,
  readinessText,
  startButtonLabel,
  summarizeChecks,
  type PreflightCheck,
  type SetupChange,
  type SummaryGroup,
} from "../preflight";
import { confirm, toast } from "../toast";
import { AgentInteraction } from "./AgentInteraction";
import { AgentConfigModal, type AgentConfigValues } from "./AgentConfigModal";
import { sessionStatusLabel, sessionStatusTone } from "./AgentTray";
import { useContextMenu } from "./ContextMenu";
import { PentestSettingsView } from "./PentestSettingsView";
import { PreflightBlockDialog, PreflightChecks, usePreflight } from "./PreflightChecks";
import { SetupSummary } from "./SetupSummary";
import { Icon } from "./icons";
import { Badge, Button, IconButton, ModalHeader } from "./ui/Primitives";

const CHAT_MIN = 320;
const CHAT_MAX = 760;
const CHAT_DEFAULT = 460;
const HIGHLIGHT_MS = 4000;
const RECHECK_MS = 600;

export const SETUP_STARTERS = [
  "Black-box test of one web app",
  "Source-code review of a local project",
  "CTF challenge",
  "I have a scope document to paste",
];

const MODE_LABEL: Record<string, string> = { pentest: "Pentest", ctf: "CTF", bugbounty: "Bug bounty" };
const genId = () => Math.random().toString(36).slice(2, 10);
let changeSeq = 0;

type Phase = null | "verifying" | "starting" | "activating";

/** The Setup screen of a DRAFT pentest: the conversation with the setup agent on the left, the live
 *  configuration (summary + preflight checks) on the right, and the readiness / start bar at the bottom. */
export function SetupView({
  pentest,
  sessions,
  onOpenSettings,
}: {
  pentest: Pentest;
  sessions: Session[]; // every session of this pentest
  onOpenSettings: () => void; // Settings → Connections
}) {
  const { runtimes } = useConfig();
  const { list } = usePentests();
  const preflight = usePreflight(pentest.id);
  const { run } = preflight;
  const [tab, setTab] = useState<"summary" | "checks">("summary");
  const [changes, setChanges] = useState<SetupChange[]>([]);
  const [highlighted, setHighlighted] = useState<ReadonlySet<string>>(() => new Set());
  const [focus, setFocus] = useState<{ group: SummaryGroup; n: number } | null>(null);
  const [sheet, setSheet] = useState<{ group: SummaryGroup; n: number } | null>(null);
  const [editSeat, setEditSeat] = useState<Partial<AgentConfigValues> | null>(null);
  const [phase, setPhase] = useState<Phase>(null);
  const [block, setBlock] = useState<{ detail: string; checks: PreflightCheck[]; launch: boolean } | null>(null);
  const [agentBusy, setAgentBusy] = useState(false);
  const [blockedReason, setBlockedReason] = useState<string | null>(() => setupBlockedReason(pentest.id));
  const [undoing, setUndoing] = useState(false);
  const [chatW, setChatW] = useState(() => {
    const stored = Number(localStorage.getItem("setupChatWidth"));
    return stored ? Math.min(CHAT_MAX, Math.max(CHAT_MIN, stored)) : CHAT_DEFAULT;
  });
  const { open: openMenu, menu } = useContextMenu();
  const counter = useRef(0);
  const bump = () => ++counter.current;

  // ---- the setup session ----
  const setupSessions = sessions.filter((s) => s.kind === "setup" || s.role === "setup");
  const session = setupSessions.filter((s) => !s.closed).sort((a, b) => b.z - a.z)[0] ?? null;
  const closedSession = session ? null : setupSessions.find((s) => s.closed) ?? null;
  const transcriptEmpty = !!session && !session.lines.some((l) => l.tone === "user" || l.tone === "out");

  // ---- setup-agent changes: highlight + undo stack ----
  useEffect(() => {
    let timer = 0;
    const off = store.onSetupUpdate((u) => {
      if (u.pentestId !== pentest.id) return;
      const { fields, previous } = patchDiff(u.previous, u.patch);
      if (!fields.length) return;
      setChanges((stack) => pushChange(stack, { id: ++changeSeq, reason: u.reason, fields, previous, at: Date.now() }));
      setHighlighted(new Set(fields));
      window.clearTimeout(timer);
      timer = window.setTimeout(() => setHighlighted(new Set()), HIGHLIGHT_MS);
    });
    return () => {
      off();
      window.clearTimeout(timer);
    };
  }, [pentest.id]);

  // ---- checks: on mount, then (debounced) after every change to the draft — a manual edit or a setup update ----
  const signature = useMemo(() => JSON.stringify(pentest), [pentest]);
  const firstRun = useRef(true);
  useEffect(() => {
    const delay = firstRun.current ? 0 : RECHECK_MS;
    firstRun.current = false;
    const timer = window.setTimeout(() => void run(), delay);
    return () => window.clearTimeout(timer);
  }, [signature, run]);

  const lastChange = changes[changes.length - 1] ?? null;

  async function undoLast() {
    const { change, rest } = popChange(changes);
    if (!change || undoing) return;
    setUndoing(true);
    try {
      const fieldChanges: Record<string, unknown> = {};
      let roster: PentestAgent[] | null = null;
      for (const [key, value] of Object.entries(change.previous)) {
        if (key === "agents") roster = Array.isArray(value) ? (value as PentestAgent[]) : [];
        else if (isPentestField(key)) fieldChanges[key] = value;
      }
      if (Object.keys(fieldChanges).length) await updatePentest(pentest, fieldChanges as PentestChanges);
      if (roster) await setRoster(pentest.id, roster);
      setChanges(rest);
      setHighlighted(new Set());
      toast("Change undone.", "success");
    } catch {
      toast("The change could not be undone.", "error");
    } finally {
      setUndoing(false);
    }
  }

  // ---- setup agent lifecycle ----
  async function startAgent() {
    if (agentBusy) return;
    setAgentBusy(true);
    const res = await startSetup({ pentest_id: pentest.id, mode: pentest.mode, name: pentest.name });
    setAgentBusy(false);
    if (res.ok) {
      setBlockedReason(null);
      if (res.pentest.id !== pentest.id) toast("The setup agent opened a new draft.", "info");
      return;
    }
    if (res.status === 409) {
      noteSetupBlocked(pentest.id, res.error);
      setBlockedReason(res.error);
      toast(res.error, "warn", 7000);
    } else {
      toast(`The setup agent could not start: ${res.error}`, "error");
    }
  }

  async function resumeAgent(s: Session) {
    setAgentBusy(true);
    const ok = await resumeSession(s.id);
    setAgentBusy(false);
    if (!ok) toast("This setup session could not be resumed. Start a new setup agent instead.", "error");
  }

  // ---- seats (reuses the Overview's agent dialog) ----
  const roster: PentestAgent[] = pentest.agents ?? [];
  function saveSeat(v: AgentConfigValues) {
    const entry: PentestAgent = { ...v, id: v.id || genId() };
    const exists = roster.some((a) => a.id === entry.id);
    void setRoster(pentest.id, exists ? roster.map((a) => (a.id === entry.id ? entry : a)) : [...roster, entry]);
  }

  // ---- readiness + activation ----
  const result = preflight.result;
  const summary = result?.summary ?? null;
  const readiness = readinessText(summary);
  const errors = summary?.errors ?? 0;
  const busy = phase !== null;
  const needsAuth = needsAuthorization(pentest);

  async function confirmAuthorization(): Promise<boolean> {
    return confirm({
      title: "Confirm authorization",
      message: authorizationSentence(pentest, summary?.authorization_prompt),
      confirmLabel: "Yes, I am authorized",
    });
  }

  async function activate(options: { launch: boolean; force?: boolean; confirmed?: boolean }) {
    let confirmed = !!options.confirmed;
    if (!confirmed && needsAuth && !options.force) {
      if (!(await confirmAuthorization())) return;
      confirmed = true;
    }
    setBlock(null);
    setPhase(options.launch ? (options.force ? "starting" : "verifying") : "activating");
    const res = await activatePentest(pentest.id, {
      launch: options.launch,
      ...(options.force ? { force: true } : {}),
      ...(confirmed ? { confirm_authorization: true } : {}),
      // Live verification runs with a real start; a forced start and a plain activation skip it.
      verify: options.launch && !options.force,
    });
    if (res.ok) {
      setPhase("starting");
      toast(res.launched ? "Engagement started. The first stage is launching." : "Engagement activated.", "success");
      store.setActiveView(res.launched ? "agents" : "dashboard");
      // The record is now active, so this screen is replaced; release the buttons in case it was not updated.
      window.setTimeout(() => setPhase(null), 4000);
      return;
    }
    setPhase(null);
    if (res.status === 409 && res.needsAuthorization) {
      const ok = await confirm({
        title: "Confirm authorization",
        message: authorizationSentence(pentest, res.authorizationPrompt),
        confirmLabel: "Yes, I am authorized",
      });
      if (ok) await activate({ ...options, confirmed: true });
      return;
    }
    if (res.status === 409) {
      if (res.checks.length) preflight.show({ checks: res.checks, summary: summarizeChecks(res.checks) });
      setBlock({ detail: res.detail, checks: res.checks, launch: options.launch });
    } else {
      toast(`The engagement could not be started: ${res.detail}`, "error", 7000);
    }
  }

  async function startEngagement() {
    const warnings = (result?.checks ?? []).filter((c) => c.level === "warn");
    if (warnings.length) {
      const ok = await confirm({
        title: warnings.length === 1 ? "Start with 1 warning?" : `Start with ${warnings.length} warnings?`,
        message: `These warnings are not resolved:\n${warnings.map((w) => `• ${w.title}`).join("\n")}`,
        confirmLabel: "Start engagement",
      });
      if (!ok) return;
    }
    await activate({ launch: true });
  }

  async function startAnyway() {
    const ok = await confirm({
      title: "Start anyway?",
      message:
        `${errors > 0 ? `${errors} ${errors === 1 ? "error is" : "errors are"} not resolved. ` : ""}` +
        "The engagement starts without passing the checks or verifying the connections. Agents may fail to launch or work on an incomplete configuration.",
      confirmLabel: "Start anyway",
      danger: true,
    });
    if (ok) await activate({ launch: true, force: true });
  }

  function saveAndClose() {
    toast(`Draft “${pentest.name}” saved. Reopen it from the workspace menu.`, "success");
    const other = list.find((p) => p.id !== pentest.id && p.status !== "draft");
    if (other) store.setActivePentest(other.id);
    else store.closeActivePentest();
  }

  function openOverflow(e: React.MouseEvent<HTMLElement>) {
    const rect = e.currentTarget.getBoundingClientRect();
    const anchored = {
      preventDefault: () => e.preventDefault(),
      stopPropagation: () => e.stopPropagation(),
      clientX: rect.left,
      clientY: rect.top - 44,
    } as unknown as React.MouseEvent;
    openMenu(anchored, [{ label: "Start anyway (ignore errors)", danger: true, onClick: () => void startAnyway() }]);
  }

  function focusCheck(check: PreflightCheck) {
    const group = checkGroup(check);
    if (!group) return;
    setTab("summary");
    setFocus({ group, n: bump() });
  }

  function startResize(e: React.PointerEvent) {
    e.preventDefault();
    const panes = (e.currentTarget as HTMLElement).closest(".su-panes") as HTMLElement;
    const rect = panes.getBoundingClientRect();
    const move = (ev: PointerEvent) => {
      const width = Math.min(CHAT_MAX, Math.max(CHAT_MIN, ev.clientX - rect.left), rect.width - 320);
      setChatW(width);
      localStorage.setItem("setupChatWidth", String(Math.round(width)));
    };
    const up = () => {
      window.removeEventListener("pointermove", move);
      window.removeEventListener("pointerup", up);
    };
    window.addEventListener("pointermove", move);
    window.addEventListener("pointerup", up);
  }

  const noRuntime = !!blockedReason || runtimes.length === 0;
  const targets = (pentest.targets ?? []).filter((t) => t.trim()).length || (pentest.target_address ? 1 : 0);
  const startLabel = startButtonLabel(phase, needsAuth);

  return (
    <div className="su-view">
      <header className="su-head">
        <h1 className="su-title" title={pentest.name}>Set up {pentest.name}</h1>
        <Badge tone="warning">Draft</Badge>
        <Badge>{MODE_LABEL[pentest.mode ?? "pentest"] ?? pentest.mode}</Badge>
      </header>

      <div className="su-panes">
        {/* LEFT — the conversation with the setup agent (or the checklist-only explanation) */}
        <section className="su-chat" style={{ flexBasis: chatW }} aria-label="Setup agent">
          {session ? (
            <div className="chat-arena su-chat-arena">
              <header className="ws-conv-head">
                <span className={`dot ${session.status}`} aria-hidden />
                <h2 className="ws-conv-name" title={session.name}>Setup agent</h2>
                <Badge className="ws-conv-status" tone={sessionStatusTone(session)} dot>
                  {sessionStatusLabel(session)}
                </Badge>
                <div className="ws-conv-actions">
                  {!session.live && session.status !== "stopped" && (
                    <Button variant="ghost" size="sm" icon="play" disabled={agentBusy} onClick={() => void resumeAgent(session)} title="Continue this setup conversation">
                      Resume
                    </Button>
                  )}
                  {session.status === "stopped" && (
                    <Button variant="ghost" size="sm" icon="plus" disabled={agentBusy} onClick={() => void startAgent()}>
                      Start setup agent
                    </Button>
                  )}
                  <Button
                    variant="ghost"
                    size="sm"
                    icon="close"
                    className="ws-danger-hover"
                    aria-label="Close setup agent"
                    title="Stop the setup agent and continue with the checklist only"
                    onClick={() => void closeSession(session.id)}
                  >
                    <span className="ws-action-label">Close</span>
                  </Button>
                </div>
              </header>
              <AgentInteraction
                key={session.id}
                s={session}
                starter={
                  transcriptEmpty && session.status !== "stopped" ? (
                    <div className="su-starters" aria-label="Ways to start">
                      <span>Start with</span>
                      {SETUP_STARTERS.map((text) => (
                        <button key={text} type="button" onClick={() => void sendMessage(session.id, text)}>{text}</button>
                      ))}
                    </div>
                  ) : null
                }
              />
            </div>
          ) : (
            <div className="su-nochat">
              <span className="su-nochat-icon"><Icon name="chat" size={20} /></span>
              <h2>{noRuntime ? "No model connection is available" : closedSession ? "The setup agent is closed" : "No setup agent is running"}</h2>
              {noRuntime && (
                <p>
                  The setup agent needs a model to talk to.
                  {blockedReason ? ` ${blockedReason}` : " Add a connection, then start the setup agent."}
                </p>
              )}
              <p>
                You can finish the configuration yourself: edit the groups on the right, run the checks and start
                the engagement once they pass.
              </p>
              <div className="su-nochat-actions">
                {noRuntime ? (
                  <>
                    <Button variant="primary" icon="settings" onClick={onOpenSettings}>Add a model connection</Button>
                    <Button icon="chat" disabled={agentBusy} onClick={() => void startAgent()}>
                      {agentBusy ? "Starting…" : "Start setup agent"}
                    </Button>
                  </>
                ) : (
                  <>
                    <Button variant="primary" icon="chat" disabled={agentBusy} onClick={() => void startAgent()}>
                      {agentBusy ? "Starting…" : "Start setup agent"}
                    </Button>
                    <Button icon="settings" onClick={onOpenSettings}>Add a model connection</Button>
                  </>
                )}
                {closedSession && (
                  <Button variant="ghost" icon="eye" onClick={() => store.reopenSession(closedSession.id)} title="Show the closed conversation (read-only)">
                    Show conversation
                  </Button>
                )}
              </div>
            </div>
          )}
        </section>

        <div
          className="resizer-v su-resizer"
          role="separator"
          aria-orientation="vertical"
          aria-label="Resize the setup conversation"
          title="Drag to resize"
          onPointerDown={startResize}
        />

        {/* RIGHT — the live configuration */}
        <section className="su-config" aria-label="Configuration">
          <div className="su-config-head">
            <h2 className="su-config-title">Configuration</h2>
            <div className="su-tabs" role="tablist" aria-label="Configuration">
              <button role="tab" aria-selected={tab === "summary"} className={`su-tab${tab === "summary" ? " on" : ""}`} onClick={() => setTab("summary")}>
                Summary
              </button>
              <button role="tab" aria-selected={tab === "checks"} className={`su-tab${tab === "checks" ? " on" : ""}`} onClick={() => setTab("checks")}>
                Checks
                {summary && (errors > 0 || summary.warnings > 0) && (
                  <span className={`su-tab-count ${errors > 0 ? "err" : "warn"}`}>{errors > 0 ? errors : summary.warnings}</span>
                )}
              </button>
            </div>
          </div>

          {lastChange && (
            <p className="su-changed" role="status">
              <Icon name="sparkles" size={13} />
              <span className="su-changed-text">
                Changed by setup agent: {lastChange.reason || lastChange.fields.join(", ")}
                {changes.length > 1 && <span className="su-dim"> (+{changes.length - 1} earlier)</span>}
              </span>
              <Button size="sm" variant="ghost" disabled={undoing} onClick={() => void undoLast()} title="Put the previous values back">
                {undoing ? "Undoing…" : "Undo"}
              </Button>
            </p>
          )}

          <div className="su-config-body" role="tabpanel">
            {tab === "summary" ? (
              <SetupSummary
                pentest={pentest}
                highlighted={highlighted}
                focus={focus}
                verification={result}
                onEdit={(group) => setSheet({ group, n: bump() })}
                onEditSeat={(seat) => setEditSeat(seat)}
              />
            ) : (
              <PreflightChecks
                result={result}
                busy={preflight.busy}
                unavailable={preflight.unavailable}
                targets={targets}
                applyingId={preflight.applyingId}
                onRerun={() => void run()}
                onProbe={() => void run({ probe: true })}
                onVerify={() => void run({ verify: true })}
                onApplyFix={(check) => void preflight.applyFix(check)}
                onFocusField={focusCheck}
              />
            )}
          </div>
        </section>
      </div>

      <footer className="su-foot">
        <button
          type="button"
          className={`su-ready su-ready--${readiness.tone}`}
          onClick={() => setTab("checks")}
          title="Open the checks"
          aria-live="polite"
        >
          <span className="su-ready-dot" aria-hidden />
          {phase === "verifying" ? "Verifying connections…" : readiness.text}
        </button>
        <span className="su-foot-spacer" />
        <Button variant="ghost" disabled={busy} onClick={saveAndClose}>Save as draft and close</Button>
        <Button disabled={busy} onClick={() => void activate({ launch: false })} title="Make the engagement active without launching any agent">
          {phase === "activating" ? "Activating…" : "Activate without launching"}
        </Button>
        <Button
          variant="primary"
          icon={busy ? undefined : "play"}
          className={phase === "verifying" || phase === "starting" ? "su-busy" : undefined}
          disabled={busy || errors > 0}
          title={errors > 0 ? "Resolve the errors in the checks first" : "Verify the connections, then launch the first stage"}
          onClick={() => void startEngagement()}
        >
          {startLabel}
        </Button>
        <IconButton className="su-foot-more" icon="dots" label="More start options" aria-haspopup="menu" disabled={busy} onClick={openOverflow} />
      </footer>

      {sheet && (
        <div className="su-sheet-overlay" onMouseDown={() => setSheet(null)}>
          <aside className="su-sheet" role="dialog" aria-modal="true" aria-labelledby="su-sheet-title" onMouseDown={(e) => e.stopPropagation()}>
            <ModalHeader id="su-sheet-title" title="Edit configuration" onClose={() => setSheet(null)} />
            <div className="su-sheet-body">
              <PentestSettingsView key={sheet.n} pentest={pentest} variant="setup" focus={sheet} onSaved={() => setSheet(null)} />
            </div>
          </aside>
        </div>
      )}

      {editSeat && (
        <AgentConfigModal
          title={editSeat.id ? "Edit agent (this pentest)" : "Add agent to this pentest"}
          initial={editSeat}
          showDescription={false}
          onSave={saveSeat}
          onClose={() => setEditSeat(null)}
        />
      )}

      {block && (
        <PreflightBlockDialog
          title="The engagement was not started"
          detail={block.detail}
          checks={block.checks}
          forceLabel="Start anyway"
          busy={busy}
          onOpenChecks={() => {
            setBlock(null);
            setTab("checks");
          }}
          onRetry={() => void activate({ launch: block.launch })}
          onForce={() => void activate({ launch: block.launch, force: true })}
          onClose={() => setBlock(null)}
        />
      )}
      {menu}
    </div>
  );
}
