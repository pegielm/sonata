import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import type { Pentest, PentestUsage, Session } from "../types";
import { store, useData, useFindings } from "../store";
import {
  lifecycleSummary, loadUsage, pauseAgents, resumeAgents, reviveAgents, sendMessage, stopSessionWithConfirm, useLoot,
  type LifecycleResult,
} from "../ws";
import { effortLabel, thinkingLabel } from "../reasoning";
import {
  activityStats, agentActions, agentStatus, authoredBy, childrenOf, currentActivity, lastError, placePopover,
  spanLabel, type Placement,
} from "../agentInfo";
import { providerModelLabel } from "../models";
import { toast, useConfirm, usePrompt } from "../toast";
import { useVisibleInterval } from "../hooks/useVisibleInterval";
import { humanize } from "./AgentTray";
import { Icon } from "./icons";
import { Badge, Button, IconButton } from "./ui/Primitives";
import { MetaList } from "./ui/EntryList";
import { EndReasonChip } from "./RunBanners";
import { formatAgo, formatCost, formatTokens, toDate } from "./pipeline";

const BRIEF_CLAMP = 220; // characters of the task brief shown before "Show more"
const USAGE_POLL_MS = 10000;

/** Everything the app knows about one agent, in a popover anchored to its node on the agent map. It reads
 *  the live session from the store on every render, so it updates while it is open. `anchor` returns the
 *  node's current screen box (null once the node is gone); `moved` changes whenever the map pans or zooms. */
export function AgentPopover({
  session: s,
  sessions,
  pentest,
  anchor,
  bounds,
  moved,
  onJump,
  onClose,
}: {
  session: Session;
  sessions: Session[];
  pentest: Pentest | null;
  anchor: () => DOMRect | null;
  /** The visible area the popover may cover (the map's container); defaults to the window. */
  bounds?: () => DOMRect | null;
  moved: unknown;
  onJump: (id: string) => void;
  onClose: () => void;
}) {
  const ref = useRef<HTMLDivElement>(null);
  const [place, setPlace] = useState<Placement | null>(null);
  const [briefOpen, setBriefOpen] = useState(false);
  const [busy, setBusy] = useState<"pause" | "resume" | "stop" | "message" | null>(null);
  const [composing, setComposing] = useState(false);
  const [message, setMessage] = useState("");
  const [usage, setUsage] = useState<PentestUsage | null>(null);
  const { byPentest: findingsByPentest } = useFindings();
  const { byPentest: dataByPentest } = useData();
  const lootByPentest = useLoot();
  const dialogOpen = !!useConfirm() || !!usePrompt(); // a confirm on top owns Escape and outside clicks

  const pid = s.pentestId ?? "";
  const refreshUsage = useCallback(async () => {
    if (pid) setUsage(await loadUsage(pid));
  }, [pid]);
  useVisibleInterval(refreshUsage, pid ? USAGE_POLL_MS : null);

  // Position: beside the node, re-placed when the map moves, the window resizes or the content grows.
  const reposition = useCallback(() => {
    const el = ref.current;
    if (!el) return;
    const box = anchor();

    // Never outside the window, and never outside the map's own area (the app sidebar covers the rest).
    const area = bounds?.() ?? null;
    const left = Math.max(0, area?.left ?? 0);
    const top = Math.max(0, area?.top ?? 0);
    const viewport = {
      left,
      top,
      width: Math.min(window.innerWidth, area?.right ?? window.innerWidth) - left,
      height: Math.min(window.innerHeight, area?.bottom ?? window.innerHeight) - top,
    };
    // The popover never grows taller (or wider) than the area: its body scrolls instead. Set before measuring.
    el.style.maxHeight = `${Math.max(160, viewport.height - 16)}px`;
    el.style.maxWidth = `${Math.max(240, viewport.width - 16)}px`;
    const size = { width: el.offsetWidth, height: el.offsetHeight };
    // No node to anchor to: an anchor as large as the viewport has no free side, so the popover is centred.
    const next = placePopover(
      box ? { left: box.left, top: box.top, width: box.width, height: box.height } : { ...viewport },
      size,
      viewport,
    );
    setPlace((cur) => (cur && cur.left === next.left && cur.top === next.top && cur.side === next.side ? cur : next));
  }, [anchor, bounds]);
  useLayoutEffect(reposition, [reposition, moved, s.id, briefOpen, composing]);
  useEffect(() => {
    window.addEventListener("resize", reposition);
    const observer = typeof ResizeObserver === "function" && ref.current ? new ResizeObserver(reposition) : null;
    if (observer && ref.current) observer.observe(ref.current);
    return () => {
      window.removeEventListener("resize", reposition);
      observer?.disconnect();
    };
  }, [reposition]);

  // Focus moves into the popover once it is placed (and again when it switches to another agent).
  const placed = place !== null;
  useEffect(() => {
    if (placed) ref.current?.focus({ preventScroll: true });
  }, [s.id, placed]);
  useEffect(() => {
    setBriefOpen(false);
    setComposing(false);
    setMessage("");
  }, [s.id]);

  // Dismiss: Escape, or a pointer-down outside (capture phase — the map's pane swallows the event).
  useEffect(() => {
    if (dialogOpen) return;
    const onDown = (e: Event) => {
      const target = e.target as Element | null;
      if (ref.current && target instanceof Node && ref.current.contains(target)) return;
      if (target instanceof Element && target.closest(".react-flow__node, .ctx-menu")) return; // another node / a menu handles itself
      onClose();
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("pointerdown", onDown, true);
    document.addEventListener("keydown", onKey);
    return () => {
      window.removeEventListener("pointerdown", onDown, true);
      document.removeEventListener("keydown", onKey);
    };
  }, [onClose, dialogOpen]);

  const status = agentStatus(s, !!pentest?.spawn_paused);
  const actions = agentActions(s);
  const parent = s.parentId ? sessions.find((x) => x.id === s.parentId) ?? null : null;
  const children = childrenOf(sessions, s.id);
  const stats = activityStats(s.lines);
  const activity = currentActivity(s.lines);
  const error = lastError(s.lines);
  const authored = authoredBy(s.id, { findings: findingsByPentest[pid], data: dataByPentest[pid], loot: lootByPentest[pid] });
  const row = usage?.agents.find((a) => a.session_id === s.id) ?? null;
  const brief = (s.handover ?? "").trim();
  const briefLong = brief.length > BRIEF_CLAMP;
  const tokensIn = row?.in ?? s.usage?.in ?? 0;
  const tokensOut = row?.out ?? s.usage?.out ?? 0;
  const agentBudget = pentest?.agent_token_budget ?? null;
  const budgetPct = agentBudget ? Math.min(999, Math.round(((tokensIn + tokensOut) / agentBudget) * 100)) : null;
  const ctxPct = s.usage?.ctxMax ? Math.round((s.usage.ctx / s.usage.ctxMax) * 100) : null;
  const started = stats.startedAt ? toDate(stats.startedAt) : null;

  function openInWorkspace() {
    if (s.closed) store.reopenSession(s.id);
    else store.focus(s.id);
    store.setActiveView("agents");
  }
  async function lifecycle(kind: "pause" | "resume", verb: "Pause" | "Resume", work: () => Promise<Record<string, LifecycleResult>>) {
    if (busy) return;
    setBusy(kind);
    try {
      const summary = lifecycleSummary(verb, await work());
      toast(summary.failed ? summary.text : `${verb}d ${s.name}.`, summary.tone, summary.failed ? 7000 : undefined);
    } finally {
      setBusy(null);
    }
  }
  async function stop() {
    if (busy) return;
    setBusy("stop");
    try {
      await stopSessionWithConfirm(s.id, "always"); // says how many spawned agents stop with it
    } finally {
      setBusy(null);
    }
  }
  async function send() {
    const text = message.trim();
    if (!text || busy) return;
    const paused = s.status === "paused";
    setBusy("message");
    try {
      if (await sendMessage(s.id, text)) {
        setMessage("");
        setComposing(false);
        toast(paused ? `Message held: ${s.name} is paused and gets it on resume.` : `Message sent to ${s.name}.`, paused ? "warn" : "success");
      } else {
        toast(`The message could not be delivered to ${s.name}.`, "error");
      }
    } finally {
      setBusy(null);
    }
  }

  const agentLink = (a: Session) => (
    <button key={a.id} className="ov-link" title={`Show ${a.name}`} onClick={() => onJump(a.id)}>{a.name}</button>
  );
  const count = (n: number, label: string, onClick?: () => void) =>
    n > 0 && onClick ? (
      <button className="ap-count" onClick={onClick} title={`Open ${label.toLowerCase()}`}><b>{n}</b> {label}</button>
    ) : (
      <span className={`ap-count${n ? "" : " zero"}`}><b>{n}</b> {label}</span>
    );

  const centered = place?.side === "center";
  return createPortal(
    <>
      {centered && <div className="ap-backdrop" aria-hidden />}
      <div
        ref={ref}
        className={`ap${centered ? " ap--center" : ""}`}
        role="dialog"
        aria-modal={centered || undefined}
        aria-label={`Agent ${s.name}`}
        tabIndex={-1}
        style={{ left: place?.left ?? 0, top: place?.top ?? 0, visibility: place ? "visible" : "hidden" }}
      >
        <header className="ap-head">
          <div className="ap-ident">
            <h2 className="ap-name" title={s.name}>{s.name}</h2>
            <div className="ap-badges">
              <Badge tone={status.tone} dot={s.status === "running" && !s.closed}>{status.label}</Badge>
              <EndReasonChip session={s} />
              {s.role && <Badge>{humanize(s.role)}</Badge>}
              {s.kind && s.kind !== "agent" && (
                <Badge tone="info">{s.kind === "overseer" && pentest?.orchestrator_mode ? "Orchestrator" : humanize(s.kind)}</Badge>
              )}
            </div>
          </div>
          <IconButton className="ap-close" icon="close" label="Close" title="Close (Esc)" onClick={onClose} />
        </header>

        <div className="ap-body">
          {status.notes.map((note) => <p key={note} className="ap-note">{note}</p>)}
          {s.endDetail && s.status !== "running" && <p className="ap-note" title="Why it ended">{s.endDetail}</p>}
          {(s.approvals?.length ?? 0) > 1 && <p className="ap-note">{s.approvals!.length} approvals are waiting for this agent.</p>}

          {s.pending && !s.closed && (
            <div className="ap-callout ap-callout--warn">
              <Icon name="warning" size={13} />
              <div>
                <strong>{s.pending.type === "ask" ? "Question for you" : `Approval needed${s.pending.tool ? `: ${s.pending.tool}` : ""}`}</strong>
                <p>{s.pending.type === "ask" ? s.pending.question : s.pending.reason}</p>
                <button className="ov-link" onClick={openInWorkspace}>Answer in the workspace</button>
              </div>
            </div>
          )}

          {activity && (
            <div className="ap-activity">
              <span className="ap-k">{s.status === "running" && !s.closed ? "Doing now" : "Last activity"}</span>
              <p className={activity.kind === "tool" ? "mono" : undefined}>{activity.text}</p>
            </div>
          )}

          {error && (
            <div className="ap-callout ap-callout--err">
              <Icon name="warning" size={13} />
              <div>
                <strong>Last error{error.ts ? ` · ${formatAgo(error.ts)}` : ""}</strong>
                <p className="mono">{error.text}</p>
              </div>
            </div>
          )}

          <MetaList
            rows={[
              { label: "Runtime", value: providerModelLabel(s.runtime, s.model, s.providerId) },
              (s.reasoningEffort || typeof s.thinking === "boolean") && {
                label: "Reasoning",
                value: [
                  typeof s.thinking === "boolean" ? `Thinking ${thinkingLabel(s.thinking).toLowerCase()}` : "",
                  s.reasoningEffort ? `${effortLabel(s.reasoningEffort)} effort` : "",
                ].filter(Boolean).join(" · "),
              },
              s.role === "helper"
                ? { label: "Helper of", value: parent ? agentLink(parent) : <span className="el-dim">An agent that is no longer tracked</span> }
                : { label: "Parent", value: parent ? agentLink(parent) : <span className="el-dim">None (started from the pentest)</span> },
              { label: "Children", value: children.length ? <span className="el-inline-list">{children.map(agentLink)}</span> : <span className="el-dim">None</span> },
              started && { label: "Started", value: `${started.toLocaleString()} (${formatAgo(stats.startedAt)})` },
              { label: "Active span", value: spanLabel(stats.startedAt, stats.lastAt) },
              { label: "Steps", value: stats.toolCalls || stats.turns ? `${stats.toolCalls} tool call${stats.toolCalls === 1 ? "" : "s"} · ${stats.turns} turn${stats.turns === 1 ? "" : "s"}` : "" },
              (tokensIn > 0 || tokensOut > 0) && {
                label: "Tokens",
                value:
                  `${formatTokens(tokensIn)} in · ${formatTokens(tokensOut)} out` +
                  (s.usage?.reasoning ? ` (${formatTokens(s.usage.reasoning)} reasoning)` : "") +
                  (row && row.cost_usd !== null ? ` · about ${formatCost(row.cost_usd)}` : ""),
              },
              ctxPct !== null && { label: "Context", value: `${ctxPct}% of ${formatTokens(s.usage?.ctxMax)}` },
              budgetPct !== null && {
                label: "Budget",
                value: (
                  <span className={budgetPct >= 100 ? "ap-over" : undefined}>
                    {budgetPct}% of {formatTokens(agentBudget)} per agent{row && row.state !== "ok" ? ` · ${row.state}` : ""}
                  </span>
                ),
              },
            ]}
          />

          {brief && (
            <div className="ap-brief">
              <span className="ap-k">Task brief</span>
              <p>{briefOpen || !briefLong ? brief : `${brief.slice(0, BRIEF_CLAMP).trimEnd()}…`}</p>
              {briefLong && (
                <button className="ov-link" aria-expanded={briefOpen} onClick={() => setBriefOpen((v) => !v)}>
                  {briefOpen ? "Show less" : "Show more"}
                </button>
              )}
            </div>
          )}

          <div className="ap-counts" aria-label="Authored by this agent">
            {count(authored.findings.length, "Findings", () => store.setActiveView("vulns"))}
            {count(authored.data.length, "Data rows", () => store.focusData(authored.data.map((d) => d.id)))}
            {count(authored.loot.length, "Loot", () => store.setActiveView("loot"))}
          </div>
        </div>

        {composing && (
          <form className="ap-compose" onSubmit={(e) => { e.preventDefault(); void send(); }}>
            <textarea
              autoFocus
              rows={2}
              value={message}
              placeholder={s.status === "paused" ? "Held until the agent is resumed" : `Message ${s.name}`}
              aria-label={`Message ${s.name}`}
              onChange={(e) => setMessage(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); void send(); }
                if (e.key === "Escape") { e.stopPropagation(); setComposing(false); }
              }}
            />
            <Button size="sm" variant="primary" icon="send" type="submit" disabled={!message.trim() || busy !== null}>
              {busy === "message" ? "Sending…" : "Send"}
            </Button>
          </form>
        )}

        <footer className="ap-actions">
          <Button size="sm" variant="primary" onClick={openInWorkspace}>Open in workspace</Button>
          {s.kind === "overseer" && pentest?.orchestrator_mode && (
            <Button size="sm" icon="merge" onClick={() => store.setActiveView("orchestrator")} title="Proposals, queue, decision log and the engagement-state note">
              Orchestrator view
            </Button>
          )}
          {actions.message && (
            <Button size="sm" icon="chat" aria-pressed={composing} onClick={() => setComposing((v) => !v)}>Message</Button>
          )}
          {actions.pause && (
            <Button size="sm" icon="pause" disabled={busy !== null} onClick={() => void lifecycle("pause", "Pause", () => pauseAgents([s.id]))}>
              {busy === "pause" ? "Pausing…" : "Pause"}
            </Button>
          )}
          {actions.resume && (
            <Button size="sm" icon="play" disabled={busy !== null} onClick={() => void lifecycle("resume", "Resume", () => resumeAgents([s.id]))}>
              {busy === "resume" ? "Resuming…" : "Resume"}
            </Button>
          )}
          {actions.revive && (
            <Button size="sm" icon="play" disabled={busy !== null} onClick={() => void lifecycle("resume", "Resume", () => reviveAgents([s.id]))}
                    title="Bring this stopped agent back and continue from where it left off">
              {busy === "resume" ? "Reviving…" : "Revive"}
            </Button>
          )}
          {actions.stop && (
            <Button size="sm" variant="danger" icon="stop" disabled={busy !== null} onClick={() => void stop()}>
              {busy === "stop" ? "Stopping…" : "Stop"}
            </Button>
          )}
        </footer>
      </div>
    </>,
    document.body,
  );
}
