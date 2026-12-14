import { useCallback, useEffect, useId, useState, type ReactNode } from "react";
import type {
  AutonomyCounter,
  AutonomyLevel,
  AutonomyLogEntry,
  AutonomyStatus,
  Pentest,
  SandboxStatus,
  Session,
} from "../types";
import { loadAutonomy, loadAutonomyLog, loadSandbox, stopSandbox, patchPentestLive, type PentestChanges } from "../ws";
import { APPROVAL_COPY, APPROVAL_KEYS, approvalOn, autoAnswerLabel } from "../approvalCopy";
import { store } from "../store";
import { confirm, toast } from "../toast";
import { useVisibleInterval } from "../hooks/useVisibleInterval";
import { Icon } from "./icons";
import { Badge, Button, Segmented, type Tone } from "./ui/Primitives";
import { formatAgo, toDate } from "./pipeline";

export const AUTONOMY_LEVELS: { value: AutonomyLevel; label: string }[] = [
  { value: "supervised", label: "Supervised" },
  { value: "assisted", label: "Assisted" },
  { value: "autonomous", label: "Autonomous" },
];

export const AUTONOMY_HELP: Record<AutonomyLevel, string> = {
  supervised: "Agents ask before each stage and for risky actions.",
  assisted:
    "Stages advance automatically and safe commands are approved by policy. Risky actions and out-of-scope destinations still wait for you unless you turn on their auto-approve toggles.",
  autonomous:
    "As Assisted, and by default agents' questions are answered from your standing instructions. Risky actions and out-of-scope destinations still wait for you unless you turn on their auto-approve toggles.",
};

/** The autonomy level of a pentest; anything unrecognised reads as supervised (the safest). */
export function autonomyLevel(value: unknown): AutonomyLevel {
  return value === "assisted" || value === "autonomous" ? value : "supervised";
}

/** The change set for switching level. Stage auto-advance (`auto_proceed`) follows the level: off when
 *  supervised, on otherwise — the same thing the level's description promises. */
export function autonomyChanges(level: AutonomyLevel): PentestChanges {
  return { autonomy: level, auto_proceed: level !== "supervised" };
}

const STATE_BADGE: Record<string, { tone: Tone; label: string }> = {
  idle: { tone: "neutral", label: "Idle" },
  running: { tone: "accent", label: "Running" },
  "waiting-human": { tone: "warning", label: "Waiting for you" },
  "wrapping-up": { tone: "info", label: "Wrapping up" },
  complete: { tone: "success", label: "Complete" },
};

const COUNTERS: { key: AutonomyCounter; label: string; help: string }[] = [
  { key: "auto_approved", label: "Auto-approved", help: "Commands approved by policy without asking you" },
  { key: "auto_answered", label: "Auto-answered", help: "Agent questions answered from your standing instructions" },
  { key: "escalated", label: "Escalated", help: "Requests passed to you because policy could not decide" },
  { key: "nudges", label: "Nudges", help: "Stalled agents prompted to continue by the watchdog" },
  { key: "auto_launched", label: "Auto-launched", help: "Agents started automatically to advance the pipeline" },
];

const ACTIVE_POLL_MS = 5000;
const IDLE_POLL_MS = 30000;
const UNAVAILABLE_POLL_MS = 60000;
const LOG_LIMIT = 100;

type LogFilter = "all" | "approved" | "escalated";
const LOG_FILTERS: { value: LogFilter; label: string }[] = [
  { value: "all", label: "All" },
  { value: "approved", label: "Approved" },
  { value: "escalated", label: "Escalated" },
];
/** An entry's outcome bucket: escalations wait for the operator; everything else was decided automatically. */
function logOutcome(decision: string | null | undefined): "approved" | "escalated" | "other" {
  const d = (decision || "").toLowerCase();
  if (d === "escalated") return "escalated";
  if (d === "approved" || d === "answered") return "approved";
  return "other";
}

function logTime(ts: AutonomyLogEntry["ts"]): string {
  const d = toDate(ts);
  return d ? d.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit", second: "2-digit" }) : "";
}

/** Header control: autonomy level, standing instructions and — when the status endpoint answers — live
 *  counters, the run state and who is waiting on the operator. Every edit applies to the running pentest
 *  right away (optimistic, rolled back with a toast on failure). `children` (the run switches) render right
 *  under the level, so the whole cluster reads as one control group. Mount with `key={pentest.id}`. */
export function AutonomyControl({
  pentest,
  sessions,
  active,
  children,
}: {
  pentest: Pentest;
  sessions: Session[];
  active: boolean;
  children?: ReactNode;
}) {
  const pid = pentest.id;
  const level = autonomyLevel(pentest.autonomy);
  const [standing, setStanding] = useState(pentest.standing_instructions ?? "");
  const [status, setStatus] = useState<AutonomyStatus | null>(null);
  const [reachable, setReachable] = useState(true);
  const [logOpen, setLogOpen] = useState(false);
  const [log, setLog] = useState<AutonomyLogEntry[] | null>(null);
  const [logFilter, setLogFilter] = useState<LogFilter>("all");
  const [answersOpen, setAnswersOpen] = useState(false);
  const uid = useId();

  // Pick up a change made elsewhere (the settings form) unless the operator is typing here.
  const stored = pentest.standing_instructions ?? "";
  const [focused, setFocused] = useState(false);
  useEffect(() => {
    if (!focused) setStanding(stored);
  }, [stored, focused]);

  const refresh = useCallback(async () => {
    const [next, entries] = await Promise.all([loadAutonomy(pid), logOpen ? loadAutonomyLog(pid, LOG_LIMIT) : null]);
    setReachable(!!next);
    if (next) setStatus(next);
    if (logOpen) setLog(entries ? [...entries].reverse() : entries); // the API returns oldest first
  }, [pid, logOpen]);
  useVisibleInterval(refresh, !reachable ? UNAVAILABLE_POLL_MS : active ? ACTIVE_POLL_MS : IDLE_POLL_MS);
  useEffect(() => {
    if (logOpen) void refresh();
  }, [logOpen, refresh]);

  function setLevel(next: AutonomyLevel) {
    if (next !== level) void patchPentestLive(pentest, autonomyChanges(next), "the autonomy level");
  }
  function saveStanding() {
    setFocused(false);
    const text = standing.trim();
    if (text !== stored.trim()) void patchPentestLive(pentest, { standing_instructions: text || null }, "the standing instructions");
  }
  function openSession(id: string) {
    store.focus(id);
    store.setActiveView("agents");
  }

  const live = reachable ? status : null;
  const state = live?.state ? STATE_BADGE[live.state] ?? { tone: "neutral" as Tone, label: live.state } : null;
  const pending = live?.pending_human ?? [];
  const counters = live?.counters ?? null;
  const nameOf = (id: string) => sessions.find((s) => s.id === id)?.name;
  // Questions answered for the operator, newest first (only for sessions that have any — cheap otherwise).
  const autoAnswers = sessions
    .filter((s) => (s.autoAnswered ?? 0) > 0)
    .flatMap((session) => session.lines.filter((line) => line.auto).map((line) => ({ session, line })))
    .sort((a, b) => (b.line.ts ?? 0) - (a.line.ts ?? 0));
  // The live status knows the resolved value; until it answers, resolve the setting against the level.
  const answers = live?.auto_answer_questions ?? autoAnswerLabel(pentest.auto_answer_questions, level).on;

  return (
    <div className="au">
      <div className="au-head">
        <span className="au-label" id={`${uid}-label`}>Autonomy</span>
        {state && <Badge tone={state.tone} dot={live?.state === "running" || live?.state === "waiting-human"}>{state.label}</Badge>}
        {APPROVAL_KEYS.filter((key) => approvalOn(pentest, key)).map((key) => (
          <Badge key={key} tone="danger" title={APPROVAL_COPY[key].hint}>
            <Icon name="warning" size={11} /> {APPROVAL_COPY[key].badge}
          </Badge>
        ))}
        {answers && (
          <Badge tone="info" title="Agents' questions are answered automatically from your standing instructions (credentials, destructive and scope questions are still escalated to you). Change this in the pentest settings.">
            Questions auto-answered
          </Badge>
        )}
      </div>
      <Segmented<AutonomyLevel> label="Autonomy level" value={level} onChange={setLevel} options={AUTONOMY_LEVELS} />
      <p className="au-help" aria-live="polite">{AUTONOMY_HELP[level]}</p>
      {children}

      {level !== "supervised" && (
        <div className="au-field">
          <label htmlFor={`${uid}-standing`}>Standing instructions</label>
          <textarea
            id={`${uid}-standing`}
            rows={3}
            value={standing}
            placeholder={
              level === "autonomous"
                ? "What agents should assume when they would otherwise ask you"
                : "Guidance applied when policy decides on your behalf"
            }
            onFocus={() => setFocused(true)}
            onChange={(e) => setStanding(e.target.value)}
            onBlur={saveStanding}
          />
          <span className="au-hint">Saved when you leave the field.</span>
        </div>
      )}

      {pending.length > 0 && (
        <div className="au-pending">
          <div className="au-pending-title">Waiting for you ({pending.length})</div>
          <ul>
            {pending.map((p, i) => {
              const ago = formatAgo(p.since);
              return (
                <li key={`${p.session_id}:${i}`}>
                  <button type="button" className="ov-link" title="Open this agent" onClick={() => openSession(p.session_id)}>
                    {nameOf(p.session_id) ?? <span className="mono">{p.session_id.slice(0, 8)}</span>}
                  </button>
                  {p.kind && <Badge>{p.kind}</Badge>}
                  {p.summary && <span className="au-pending-text" title={p.summary}>{p.summary}</span>}
                  {ago && <span className="au-pending-ago">{ago}</span>}
                </li>
              );
            })}
          </ul>
        </div>
      )}

      {counters && (
        <dl className="au-counters">
          {COUNTERS.filter((c) => typeof counters[c.key] === "number").map((c) => (
            <div key={c.key} title={c.help}>
              <dt>{c.label}</dt>
              <dd>{counters[c.key]}</dd>
            </div>
          ))}
        </dl>
      )}

      {autoAnswers.length > 0 && (
        <div className="au-log">
          <button type="button" className="ov-link us-toggle" aria-expanded={answersOpen} onClick={() => setAnswersOpen((v) => !v)}>
            <Icon name={answersOpen ? "chevron-down" : "chevron-right"} size={12} />
            Auto-answered questions ({autoAnswers.length})
          </button>
          {answersOpen && (
            <ul className="au-log-list">
              {autoAnswers.slice(0, 50).map(({ session, line }) => (
                <li key={`${session.id}:${line.id}`}>
                  <span className="au-log-time">{logTime(line.ts ?? null)}</span>
                  <span className="au-log-main">
                    <button type="button" className="ov-link" title="Open this agent" onClick={() => openSession(session.id)}>{session.name}</button>
                    {line.auto!.source && <> · <span className="au-log-cat">{line.auto!.source}</span></>}
                    <span className="au-log-summary">{line.auto!.question}</span>
                    <span className="au-log-reason">{line.auto!.answer}</span>
                  </span>
                </li>
              ))}
            </ul>
          )}
        </div>
      )}

      {live && (
        <div className="au-log">
          <button
            type="button"
            className="ov-link us-toggle"
            aria-expanded={logOpen}
            aria-controls={`${uid}-log`}
            onClick={() => setLogOpen((v) => !v)}
          >
            <Icon name={logOpen ? "chevron-down" : "chevron-right"} size={12} />
            Recent decisions
          </button>
          {logOpen && (
            <div id={`${uid}-log`}>
              {log === null ? (
                <p className="au-hint">The decision log is unavailable.</p>
              ) : log.length === 0 ? (
                <p className="au-hint">No decisions recorded yet.</p>
              ) : (
                <>
                  <Segmented<LogFilter> label="Filter decisions" value={logFilter} onChange={setLogFilter} options={LOG_FILTERS} />
                  {(() => {
                    const rows = log.filter((e) =>
                      logFilter === "all" ? true : logOutcome(e.decision) === logFilter,
                    );
                    if (!rows.length) return <p className="au-hint">No {logFilter} decisions.</p>;
                    return (
                      <ul className="au-log-list">
                        {rows.map((e, i) => {
                          const outcome = logOutcome(e.decision);
                          return (
                            <li key={i}>
                              <span className="au-log-time">{logTime(e.ts)}</span>
                              <span className="au-log-main">
                                <b>{[e.kind, e.decision].filter(Boolean).join(" · ") || "Decision"}</b>
                                {e.category && <> · <span className="au-log-cat">{e.category}</span></>}
                                {e.session && <> · {nameOf(e.session) ?? <span className="mono">{e.session.slice(0, 8)}</span>}</>}
                                {e.by && <> · by {e.by}</>}
                                {e.risky && <> · <span className="au-log-risky">risky override</span></>}
                                {outcome === "approved" && e.false_positive_guard && (
                                  <span className="au-log-guard" title="The rule that allowed this">✓ {e.false_positive_guard}</span>
                                )}
                                {e.summary && <span className="au-log-summary">{e.summary}</span>}
                                {e.reason && <span className="au-log-reason">{e.reason}</span>}
                              </span>
                            </li>
                          );
                        })}
                      </ul>
                    );
                  })()}
                </>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  );
}

// ---------------------------------------------------------------------------------------------------------
// Sandbox status line (header) — shown under the "Sandboxed" badge when the status endpoint answers.
// ---------------------------------------------------------------------------------------------------------

const SANDBOX_POLL_MS = 10000;

/** The runtimes of workers that are NOT containerized, de-duplicated, in first-seen order. */
export function hostRuntimes(workers: SandboxStatus["workers"]): string[] {
  const out: string[] = [];
  for (const w of workers ?? []) {
    if (w.containerized !== false) continue;
    const rt = (w.runtime ?? "").trim() || "unknown runtime";
    if (!out.includes(rt)) out.push(rt);
  }
  return out;
}

/** Mount with `key={pentest.id}`. Renders nothing until the endpoint answers. */
export function SandboxLine({ pentest }: { pentest: Pentest }) {
  const pid = pentest.id;
  const [status, setStatus] = useState<SandboxStatus | null>(null);
  const [busy, setBusy] = useState(false);

  const refresh = useCallback(async () => {
    const next = await loadSandbox(pid);
    if (next) setStatus(next);
  }, [pid]);
  useVisibleInterval(refresh, status ? SANDBOX_POLL_MS : UNAVAILABLE_POLL_MS);

  if (!status) return null;

  const c = status.container ?? null;
  const cState = (c?.state ?? "").trim();
  const running = cState.toLowerCase() === "running";
  const onHost = hostRuntimes(status.workers);

  async function stop() {
    if (busy) return;
    const ok = await confirm({
      title: "Stop the sandbox container?",
      message: "Commands that are running inside the container are killed. A new container starts the next time one is needed.",
      confirmLabel: "Stop container",
      danger: true,
    });
    if (!ok) return;
    setBusy(true);
    const result = await stopSandbox(pid);
    setBusy(false);
    if (result.ok) toast("Sandbox container stopped", "success");
    else toast(`Could not stop the container: ${result.error ?? "unknown error"}`, "error");
    void refresh();
  }

  return (
    <div className="au-sandbox" role="status">
      <div className="au-sandbox-row">
        <span className="au-sandbox-k">Sandbox container</span>
        {status.available === false ? (
          <Badge tone="danger">Docker unavailable</Badge>
        ) : (
          <Badge tone={running ? "success" : "neutral"} dot={running}>
            {cState && cState.toLowerCase() !== "absent" ? cState[0].toUpperCase() + cState.slice(1) : "Not started"}
          </Badge>
        )}
        {c?.image && <span className="mono au-sandbox-v" title={c.image}>{c.image}</span>}
        {c?.network && <span className="au-sandbox-dim">{c.network} network</span>}
        {status.strict && (
          <Badge title="Workers that cannot run in the container are refused">Strict</Badge>
        )}
        {running && (
          <Button size="sm" variant="ghost" icon="stop" disabled={busy} onClick={stop}>
            {busy ? "Stopping…" : "Stop container"}
          </Button>
        )}
      </div>
      {status.available === false && status.reason && (
        <p className="au-sandbox-note au-sandbox-note--err"><Icon name="warning" size={13} /> {status.reason}</p>
      )}
      {onHost.length > 0 && (
        <p className="au-sandbox-note">
          <Icon name="warning" size={13} />
          <span>
            Runs on host: <span className="mono">{onHost.join(", ")}</span>. These agents are not inside the container.
          </span>
        </p>
      )}
    </div>
  );
}
