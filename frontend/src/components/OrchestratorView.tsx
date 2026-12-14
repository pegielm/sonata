import { useEffect, useId, useMemo, useRef, useState } from "react";
import type { Pentest, Session } from "../types";
import { store, usePentests, useSessions } from "../store";
import {
  decideProposal, loadOrchestrator, orchestratorQuietFor, proposalArchive, setOrchestratorSettings,
  useOrchestratorSnapshots, type DecideInput,
} from "../ws";
import {
  ageLabel, budgetUse, countdown, decidedByLabel, decisionMeta, orderProposals, orderQueue, queueLabel,
  statusMeta, type DecisionEntry, type Proposal,
} from "../orchestrator";
import { groupItems, reconcileSelection, type ListSelection } from "../entryList";
import { toast } from "../toast";
import { useVisibleInterval } from "../hooks/useVisibleInterval";
import { humanize } from "./AgentTray";
import { Icon } from "./icons";
import { Markdown } from "./Markdown";
import { Badge, Button, EmptyState, LoadingState } from "./ui/Primitives";
import { DetailSection, EntryDetail, EntryLayout, EntryList, MetaList, type EntryColumn } from "./ui/EntryList";
import { formatTokens, toDate } from "./pipeline";

const BRIEF_CLAMP = 260;
const FALLBACK_POLL_MS = 15000;
const stamp = (at: number | null | undefined): string => toDate(at ?? null)?.toLocaleString() ?? "";
const logId = (d: DecisionEntry) => `${d.proposal_id}:${d.decided_at ?? ""}`;

/** The pentest's orchestrator: what it is waiting to decide, what is queued for it, what it decided and the
 *  engagement-state note it keeps. The operator can decide any pending proposal in its place. */
export function OrchestratorView() {
  const { activeId, list } = usePentests();
  const sessions = useSessions();
  const pentest = list.find((p) => p.id === activeId) ?? null;
  const snapshot = useOrchestratorSnapshots()[activeId ?? ""];
  const [failed, setFailed] = useState(false);
  const [now, setNow] = useState(() => Date.now() / 1000);
  const [selection, setSelection] = useState<ListSelection>({ activeId: null, openId: null });
  const [enabling, setEnabling] = useState(false);
  const listRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!activeId) return;
    let cancelled = false;
    setFailed(false);
    void loadOrchestrator(activeId).then((s) => {
      if (!cancelled && !s) setFailed(true);
    });
    return () => {
      cancelled = true;
    };
  }, [activeId]);

  const pending = useMemo(() => orderProposals(snapshot?.proposals ?? []), [snapshot]);
  const queue = useMemo(() => orderQueue(snapshot?.queue ?? []), [snapshot]);
  const decisions = useMemo(() => [...(snapshot?.decisions ?? [])].reverse(), [snapshot]); // newest first
  // The countdowns tick once a second, and only while something is counting down.
  useVisibleInterval(() => setNow(Date.now() / 1000), pending.length ? 1000 : null);
  useEffect(() => {
    setSelection((sel) => reconcileSelection(decisions.map(logId), sel));
  }, [decisions]);

  const scoped = useMemo(() => sessions.filter((s) => s.pentestId === activeId), [sessions, activeId]);
  const nameOf = (id: string | null | undefined): string | null => (id ? scoped.find((s) => s.id === id)?.name ?? null : null);
  const requester = (id: string | null | undefined) => (id ? nameOf(id) ?? id.slice(0, 8) : "Pipeline");

  const columns = useMemo<EntryColumn<DecisionEntry>[]>(() => [
    {
      key: "decision", label: "Decision", track: "128px",
      render: (d) => <Badge tone={decisionMeta(d.decision).tone}>{decisionMeta(d.decision).label}</Badge>,
    },
    { key: "role", label: "Role", track: "minmax(0, 1fr)", className: "el-strong", render: (d) => <span className="el-clip">{d.role ? humanize(d.role) : "—"}</span> },
    { key: "by", label: "Decided by", track: "104px", minList: 520, render: (d) => decidedByLabel(d.decided_by) },
    {
      key: "reason", label: "Reason", track: "minmax(0, 2fr)", minList: 640, className: "el-dim",
      render: (d) => <span className="el-clip" title={d.reason || undefined}>{d.reason || "—"}</span>,
    },
    {
      key: "at", label: "When", track: "76px", className: "el-num",
      render: (d) => <span title={stamp(d.decided_at) || undefined}>{d.decided_at ? `${ageLabel(d.decided_at, now)} ago` : "—"}</span>,
    },
    // `now` only changes while proposals are pending; the log's relative times follow it then.
  ], [now]);

  if (!pentest || !activeId) return null;

  async function enable() {
    if (enabling || !activeId) return;
    setEnabling(true);
    try {
      const result = await setOrchestratorSettings(activeId, { orchestrator_mode: true });
      if (!result.ok) toast(`Could not turn orchestrator mode on: ${result.error}.`, "error");
    } finally {
      setEnabling(false);
    }
  }
  function openSession(id: string) {
    store.focus(id);
    store.setActiveView("agents");
  }

  if (!pentest.orchestrator_mode) {
    return (
      <div className="view-pad orc">
        <EmptyState
          icon="merge"
          title="Orchestrator mode is off"
          description="With it on, a coordinating agent decides every spawn (approve, change, reject or hand over), agents report to it when they finish, and it keeps a note of the engagement's state."
          action={<Button variant="primary" disabled={enabling} onClick={() => void enable()}>{enabling ? "Turning on…" : "Turn on orchestrator mode"}</Button>}
        />
      </div>
    );
  }
  if (!snapshot) {
    return (
      <div className="view-pad orc">
        {failed ? (
          <EmptyState
            icon="warning"
            title="The orchestrator could not be loaded"
            description="The backend did not answer. Nothing was changed."
            action={<Button icon="refresh" onClick={() => { setFailed(false); void loadOrchestrator(activeId).then((s) => { if (!s) setFailed(true); }); }}>Try again</Button>}
          />
        ) : (
          <div className="el-state"><LoadingState label="Loading the orchestrator" /></div>
        )}
      </div>
    );
  }

  const status = statusMeta(snapshot);
  const budget = budgetUse(snapshot.budget) ?? (pentest.orchestrator_token_budget && typeof snapshot.budget?.used === "number"
    ? { used: snapshot.budget.used, limit: pentest.orchestrator_token_budget, pct: Math.round((snapshot.budget.used / pentest.orchestrator_token_budget) * 100) }
    : null);
  const liveAgents = scoped.filter((s) => (s.kind ?? "agent") === "agent" && s.live && !s.closed && s.status !== "stopped" && s.status !== "done" && s.status !== "error");
  const openEntry = selection.openId ? decisions.find((d) => logId(d) === selection.openId) ?? null : null;
  const held = snapshot.held_stages ?? [];
  const skipped = snapshot.skipped_stages ?? [];

  return (
    <div className="view-pad orc">
      <header className="orc-head">
        <div className="orc-ident">
          <div className="ov-title-row">
            <h1 className="ov-title">Orchestrator</h1>
            <Badge tone={status.tone} dot={status.label === "Working"}>{status.label}</Badge>
          </div>
          <p className="ov-quiet">
            {snapshot.decision_timeout_s > 0
              ? `Decides every spawn proposal. A proposal it has not decided proceeds on its own after ${snapshot.decision_timeout_s} s.`
              : "Decides every spawn proposal. Nothing proceeds without a decision (no timeout)."}
            {snapshot.gates_helpers ? " Helpers need its approval too." : ""}
          </p>
        </div>
        <dl className="orc-stats">
          <div><dt>Pending</dt><dd>{pending.length}</dd></div>
          <div><dt>Queue</dt><dd>{queue.length}</dd></div>
          <div>
            <dt>Budget used</dt>
            <dd className={budget && budget.pct >= 100 ? "over" : undefined} title={budget ? `${budget.used.toLocaleString()} of ${budget.limit.toLocaleString()} tokens` : undefined}>
              {budget ? `${budget.pct}%` : typeof snapshot.budget?.used === "number" ? formatTokens(snapshot.budget.used) : "—"}
            </dd>
          </div>
        </dl>
        {snapshot.session_id ? (
          <Button size="sm" icon="chat" onClick={() => openSession(snapshot.session_id!)}>Open in workspace</Button>
        ) : (
          <span className="orc-absent" title="Proposals still proceed on the timeout while no orchestrator agent is running.">
            <Icon name="warning" size={13} /> No orchestrator session is running
          </span>
        )}
      </header>

      {(held.length > 0 || skipped.length > 0) && (
        <div className="orc-stages" role="status">
          {held.length > 0 && <span><b>Held stages:</b> {held.map(humanize).join(", ")}</span>}
          {skipped.length > 0 && <span><b>Skipped stages:</b> {skipped.map(humanize).join(", ")}</span>}
        </div>
      )}

      <section className="orc-section" aria-label="Pending proposals">
        <h2 className="ov-h2">Pending proposals {pending.length > 0 && <span className="ov-count">{pending.length}</span>}</h2>
        {pending.length === 0 ? (
          <p className="ov-quiet">Nothing is waiting for a decision.</p>
        ) : (
          <div className="orc-cards">
            {pending.map((p) => (
              <ProposalCard
                key={p.id}
                pentestId={activeId}
                proposal={p}
                timeoutS={snapshot.decision_timeout_s}
                now={now}
                requestedBy={requester(p.requested_by)}
                onOpenRequester={p.requested_by && nameOf(p.requested_by) ? () => openSession(p.requested_by!) : undefined}
                agents={liveAgents}
              />
            ))}
          </div>
        )}
      </section>

      <section className="orc-section" aria-label="Queue">
        <h2 className="ov-h2">Queue {queue.length > 0 && <span className="ov-count">{queue.length}</span>}</h2>
        {queue.length === 0 ? (
          <p className="ov-quiet">The orchestrator has nothing queued.</p>
        ) : (
          <ol className="orc-queue">
            {queue.map((item, i) => (
              <li key={item.id}>
                <span className="orc-queue-n" aria-hidden>{i + 1}</span>
                <Badge tone={item.kind === "operator_directive" ? "accent" : item.kind === "urgent_record" ? "warning" : "neutral"}>{queueLabel(item.kind)}</Badge>
                <span className="orc-queue-text" title={item.summary || undefined}>{item.summary || "—"}</span>
                <span className="orc-queue-meta">{[nameOf(item.agent_id), item.created_at ? `${ageLabel(item.created_at, now)} ago` : ""].filter(Boolean).join(" · ")}</span>
              </li>
            ))}
          </ol>
        )}
      </section>

      <section className="orc-section" aria-label="Decision log">
        <h2 className="ov-h2">Decision log {decisions.length > 0 && <span className="ov-count">{decisions.length}</span>}</h2>
        {decisions.length === 0 ? (
          <p className="ov-quiet">No decisions yet. Approvals, changes, rejections and timeouts are listed here.</p>
        ) : (
          <div className="orc-log">
            <EntryLayout
              list={
                <EntryList
                  items={groupItems(decisions, logId, null)}
                  columns={columns}
                  selection={selection}
                  onSelection={setSelection}
                  label="Orchestrator decisions"
                  listRef={listRef}
                />
              }
              detail={openEntry && (
                <DecisionDetail
                  entry={openEntry}
                  proposal={proposalArchive(activeId, openEntry.proposal_id)}
                  requestedBy={requester(openEntry.requested_by)}
                  onClose={() => { setSelection((s) => ({ ...s, openId: null })); listRef.current?.focus(); }}
                />
              )}
            />
          </div>
        )}
      </section>

      <section className="orc-section" aria-label="Engagement state">
        <h2 className="ov-h2">Engagement state</h2>
        {snapshot.state_note.trim() ? (
          <div className="orc-note el-md"><Markdown text={snapshot.state_note} /></div>
        ) : (
          <p className="ov-quiet">The orchestrator has not written its engagement-state note yet.</p>
        )}
        <p className="orc-note-foot">Read-only. The orchestrator rewrites this note as the engagement moves on.</p>
      </section>
    </div>
  );
}

type CardMode = null | "modify" | "reject" | "handover";

function ProposalCard({
  pentestId, proposal: p, timeoutS, now, requestedBy, onOpenRequester, agents,
}: {
  pentestId: string;
  proposal: Proposal;
  timeoutS: number;
  now: number;
  requestedBy: string;
  onOpenRequester?: () => void;
  agents: Session[];
}) {
  const uid = useId();
  const [mode, setMode] = useState<CardMode>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [expanded, setExpanded] = useState(false);
  const [role, setRole] = useState(p.role);
  const [brief, setBrief] = useState(p.brief ?? "");
  const [target, setTarget] = useState(p.target ?? "");
  const [model, setModel] = useState("");
  const [reason, setReason] = useState("");
  const [handoverTo, setHandoverTo] = useState("");
  const count = countdown(p, timeoutS, now);
  const text = (p.brief ?? "").trim();
  const long = text.length > BRIEF_CLAMP;

  async function decide(input: DecideInput, done: string) {
    if (busy) return;
    setBusy(true);
    setError(null);
    try {
      const result = await decideProposal(pentestId, p.id, input);
      if (!result.ok) return setError(result.error);
      toast(done, "success");
    } finally {
      setBusy(false);
    }
  }
  function open(next: CardMode) {
    setError(null);
    setMode((cur) => (cur === next ? null : next));
  }
  const what = humanize(p.role);

  return (
    <article className={`orc-card${count.urgent ? " urgent" : ""}`} aria-label={`Proposal: ${what}`}>
      <header className="orc-card-head">
        <div className="orc-card-title">
          <h3>{what}</h3>
          {p.target && <span className="orc-card-target mono" title={p.target}>{p.target}</span>}
        </div>
        <span className={`orc-countdown${count.urgent ? " urgent" : ""}`} title={`Proposed ${stamp(p.created_at)}`}>
          {count.label}
        </span>
      </header>
      <p className="orc-card-meta">
        Requested by{" "}
        {onOpenRequester ? <button className="ov-link" onClick={onOpenRequester}>{requestedBy}</button> : <b>{requestedBy}</b>}
        {p.created_at ? ` · ${ageLabel(p.created_at, now)} ago` : ""}
      </p>
      {p.reason?.trim() && <p className="orc-card-reason"><span className="ap-k">Why</span>{p.reason}</p>}
      {text && (
        <div className="orc-card-brief">
          <span className="ap-k">Brief</span>
          <p>{expanded || !long ? text : `${text.slice(0, BRIEF_CLAMP).trimEnd()}…`}</p>
          {long && <button className="ov-link" aria-expanded={expanded} onClick={() => setExpanded((v) => !v)}>{expanded ? "Show less" : "Show more"}</button>}
        </div>
      )}

      {mode === "modify" && (
        <form className="orc-form" onSubmit={(e) => { e.preventDefault(); void decide({ decision: "modify", role: role.trim() || undefined, brief, target, ...(model.trim() ? { model: model.trim() } : {}) }, `${what} approved with changes.`); }}>
          <label htmlFor={`${uid}-role`}>Role</label>
          <input id={`${uid}-role`} value={role} onChange={(e) => setRole(e.target.value)} />
          <label htmlFor={`${uid}-target`}>Target</label>
          <input id={`${uid}-target`} className="mono" value={target} onChange={(e) => setTarget(e.target.value)} />
          <label htmlFor={`${uid}-model`}>Model</label>
          <input id={`${uid}-model`} className="mono" value={model} placeholder="Unchanged" onChange={(e) => setModel(e.target.value)} />
          <label htmlFor={`${uid}-brief`}>Brief</label>
          <textarea id={`${uid}-brief`} rows={5} value={brief} onChange={(e) => setBrief(e.target.value)} />
          <span className="orc-form-foot">
            <Button size="sm" type="button" onClick={() => open(null)}>Cancel</Button>
            <Button size="sm" variant="primary" type="submit" disabled={busy || !role.trim()}>{busy ? "Saving…" : "Approve with changes"}</Button>
          </span>
        </form>
      )}
      {mode === "reject" && (
        <form className="orc-form" onSubmit={(e) => { e.preventDefault(); if (reason.trim()) void decide({ decision: "reject", reason: reason.trim() }, `${what} rejected.`); }}>
          <label htmlFor={`${uid}-reason`}>Reason</label>
          <textarea id={`${uid}-reason`} rows={2} autoFocus required value={reason} placeholder="Required. The requesting agent is told why." onChange={(e) => setReason(e.target.value)} />
          <span className="orc-form-foot">
            <Button size="sm" type="button" onClick={() => open(null)}>Cancel</Button>
            <Button size="sm" variant="danger" type="submit" disabled={busy || !reason.trim()}>{busy ? "Rejecting…" : "Reject"}</Button>
          </span>
        </form>
      )}
      {mode === "handover" && (
        <form className="orc-form" onSubmit={(e) => { e.preventDefault(); if (handoverTo) void decide({ decision: "handover", handover_to: handoverTo }, `${what} handed over to ${agents.find((a) => a.id === handoverTo)?.name ?? "the agent"}.`); }}>
          <label htmlFor={`${uid}-to`}>Hand over to</label>
          {agents.length ? (
            <select id={`${uid}-to`} value={handoverTo} onChange={(e) => setHandoverTo(e.target.value)}>
              <option value="">Pick a live agent…</option>
              {agents.map((a) => <option key={a.id} value={a.id}>{a.name}{a.role && a.role !== a.name ? ` · ${humanize(a.role)}` : ""}</option>)}
            </select>
          ) : (
            <span className="ov-quiet" id={`${uid}-to`}>No live agent can take it.</span>
          )}
          <span className="orc-form-foot">
            <Button size="sm" type="button" onClick={() => open(null)}>Cancel</Button>
            <Button size="sm" variant="primary" type="submit" disabled={busy || !handoverTo} title="The brief is delivered to that agent; no new agent is started">
              {busy ? "Handing over…" : "Hand over"}
            </Button>
          </span>
        </form>
      )}
      {error && <p className="orc-error" role="alert">{error}</p>}

      {mode === null && (
        <footer className="orc-card-actions">
          <Button size="sm" variant="primary" icon="check" disabled={busy} onClick={() => void decide({ decision: "approve" }, `${what} approved.`)}>Approve</Button>
          <Button size="sm" icon="edit" disabled={busy} onClick={() => open("modify")}>Modify</Button>
          <Button size="sm" disabled={busy} onClick={() => open("handover")} title="Give the brief to an agent that is already running">Hand over</Button>
          <Button size="sm" variant="danger" disabled={busy} onClick={() => open("reject")}>Reject</Button>
          <Button size="sm" variant="ghost" icon="play" disabled={busy} onClick={() => void decide({ decision: "auto_proceed", reason: "operator: proceed now" }, `${what} proceeds by the normal pipeline.`)}
                  title="Do not wait for a decision: let it proceed by the normal pipeline rule now">
            Proceed now
          </Button>
        </footer>
      )}
    </article>
  );
}

function DecisionDetail({
  entry, proposal, requestedBy, onClose,
}: {
  entry: DecisionEntry;
  proposal: Proposal | null;
  requestedBy: string;
  onClose: () => void;
}) {
  const meta = decisionMeta(entry.decision);
  return (
    <EntryDetail
      label="Decision details"
      title={entry.role ? humanize(entry.role) : "Proposal"}
      badges={<Badge tone={meta.tone}>{meta.label}</Badge>}
      onClose={onClose}
    >
      <DetailSection title="Decision">
        <MetaList
          rows={[
            { label: "Decided by", value: decidedByLabel(entry.decided_by) },
            { label: "Decided", value: stamp(entry.decided_at) },
            { label: "Reason", value: entry.reason ? <span className="el-pre-inline">{entry.reason}</span> : <span className="el-dim">None given</span> },
          ]}
        />
      </DetailSection>
      <DetailSection title="Proposal">
        <MetaList
          rows={[
            { label: "Role", value: proposal?.role && proposal.role !== entry.role ? `${humanize(proposal.role)} (proposed)` : entry.role ? humanize(entry.role) : "" },
            { label: "Target", value: proposal?.target, mono: true },
            { label: "Requested by", value: requestedBy },
            { label: "Proposed", value: stamp(entry.created_at) },
            { label: "Why", value: proposal?.reason ? <span className="el-pre-inline">{proposal.reason}</span> : "" },
            { label: "ID", value: entry.proposal_id, mono: true },
          ]}
        />
      </DetailSection>
      <DetailSection title="Brief">
        {proposal?.brief?.trim() ? (
          <p className="el-prose">{proposal.brief}</p>
        ) : (
          <p className="el-value-empty">
            {proposal ? "The proposal had no brief." : "The brief of this proposal is no longer available: it was decided before this page was opened."}
          </p>
        )}
      </DetailSection>
    </EntryDetail>
  );
}

/** Keep the active pentest's orchestrator snapshot fresh while the mode is on: one load, then a fallback
 *  poll that stays quiet while bus events are flowing (they patch the snapshot themselves). Mounted once,
 *  in the shell — the view, the nav badge and the map all read the same cache. */
export function useOrchestratorSync(pentest: Pentest | null | undefined) {
  const pid = pentest?.orchestrator_mode ? pentest.id : null;
  useEffect(() => {
    if (pid) void loadOrchestrator(pid);
  }, [pid]);
  useVisibleInterval(
    async () => {
      // Events patch the snapshot themselves; poll only when none arrived for a whole interval.
      if (pid && orchestratorQuietFor(pid) >= FALLBACK_POLL_MS) await loadOrchestrator(pid);
    },
    pid ? FALLBACK_POLL_MS : null,
    { immediate: false },
  );
}
