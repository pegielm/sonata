import { useId, useState } from "react";
import type { Pentest, Session } from "../types";
import { patchPentestLive, pauseSpawning, resumeAllAgents, setAutoProceed, setOrchestratorSettings, useOrchestratorSnapshots } from "../ws";
import { toast } from "../toast";
import { confirm } from "../toast";
import { APPROVAL_COPY, APPROVAL_KEYS, approvalOn, type ApprovalKey } from "../approvalCopy";
import { AutonomyControl } from "./AutonomyControl";
import { INTERNET_RESEARCH_HELP } from "./PentestPolicyFields";
import { PipelineIdleBanner } from "./RunBanners";
import { Icon } from "./icons";
import { Button } from "./ui/Primitives";

/** A real switch: a native checkbox with role="switch" (keyboard + screen-reader semantics), drawn as a
 *  track. `danger` tints the on state red — for settings that remove a safety check. */
export function Switch({
  checked,
  onChange,
  label,
  hint,
  title,
  danger = false,
  disabled = false,
}: {
  checked: boolean;
  onChange: (next: boolean) => void;
  label: string;
  hint: string;
  title?: string;
  danger?: boolean;
  disabled?: boolean;
}) {
  const hintId = useId();
  const classes = ["ov-switch", danger && "ov-switch--danger", danger && checked && "on", disabled && "busy"].filter(Boolean).join(" ");
  return (
    <label className={classes} title={title ?? hint}>
      <input
        type="checkbox"
        role="switch"
        checked={checked}
        disabled={disabled}
        aria-describedby={hintId}
        onChange={(e) => onChange(e.target.checked)}
      />
      <span className="ov-switch-track" aria-hidden />
      <span className="ov-switch-text">
        <span className="ov-switch-label">
          {danger && checked && <Icon name="warning" size={12} />}
          {label}
        </span>
        <span className="ov-switch-hint" id={hintId}>{hint}</span>
      </span>
    </label>
  );
}

/** "Spawning paused" made impossible to miss, with the one click that undoes it. Renders nothing while
 *  spawning is running. `compact` is the single-line form for narrow places (the agents sidebar). */
export function SpawnPausedNotice({
  pentest,
  pausedAgents = 0,
  compact = false,
}: {
  pentest: Pentest | null | undefined;
  /** Paused sessions of this pentest: with any, "Resume all agents" is offered next to "Resume spawning". */
  pausedAgents?: number;
  compact?: boolean;
}) {
  const [busy, setBusy] = useState<"spawn" | "all" | null>(null);
  if (!pentest?.spawn_paused) return null;
  const reason = pentest.spawn_paused_reason?.trim();
  async function resume() {
    if (busy || !pentest) return;
    setBusy("spawn");
    try {
      await pauseSpawning(pentest.id, false);
    } finally {
      setBusy(null);
    }
  }
  async function resumeAll() {
    if (busy || !pentest) return;
    setBusy("all");
    try {
      toastResumeAll(await resumeAllAgents(pentest.id));
    } finally {
      setBusy(null);
    }
  }
  return (
    <div className={`sp-notice${compact ? " sp-notice--compact" : ""}`} role="status">
      <Icon name="pause" size={14} />
      <div className="sp-notice-copy">
        <span className="sp-notice-title">Spawning paused</span>
        {!compact && (
          <span className="sp-notice-text">
            {reason
              ? `Paused automatically: ${reason}`
              : "Agents cannot start other agents, so the pipeline does not advance on its own."}
          </span>
        )}
      </div>
      <div className="sp-notice-actions">
        <Button size="sm" variant="secondary" icon="play" disabled={busy !== null} onClick={() => void resume()}
                title="Let agents start other agents again. Paused agents stay paused.">
          {busy === "spawn" ? "Resuming…" : "Resume spawning"}
        </Button>
        {pausedAgents > 0 && (
          <Button size="sm" variant="primary" disabled={busy !== null} onClick={() => void resumeAll()}
                  title={`Resume the ${pausedAgents} paused agent${pausedAgents === 1 ? "" : "s"} of this pentest and resume spawning`}>
            {busy === "all" ? "Resuming…" : compact ? `Resume all (${pausedAgents})` : `Resume all agents (${pausedAgents})`}
          </Button>
        )}
      </div>
    </div>
  );
}

/** The toast for a resume-all result (shared by the notice and the app bar). */
export function toastResumeAll(result: Awaited<ReturnType<typeof resumeAllAgents>>) {
  if (!result.ok) return toast(`Could not resume all agents: ${result.error ?? "request failed"}`, "error");
  const agents = `${result.resumed} agent${result.resumed === 1 ? "" : "s"} resumed`;
  toast(
    `${agents}; spawning resumed${result.refused ? `; ${result.refused} could not be resumed` : ""}.`,
    result.refused ? "warn" : "success",
    6000,
  );
}

/** The Overview's run-control cluster: autonomy level + live autonomy state, then the switches that steer a
 *  running pentest — stage auto-advance, spawning, and the two auto-approvals. Every control applies
 *  immediately; the pentest record in the store is the single source of truth (the settings form follows it). */
export function RunControls({ pentest, sessions, active }: { pentest: Pentest; sessions: Session[]; active: boolean }) {
  const [pending, setPending] = useState<ApprovalKey | null>(null);
  const [orchestratorBusy, setOrchestratorBusy] = useState(false);
  const proposals = useOrchestratorSnapshots()[pentest.id]?.proposals.length ?? 0;

  /** Turning the mode off sends every pending proposal through the normal pipeline — say so first. */
  async function setOrchestrator(next: boolean) {
    if (orchestratorBusy) return;
    setOrchestratorBusy(true);
    try {
      if (!next) {
        const ok = await confirm({
          title: "Turn orchestrator mode off?",
          message:
            (proposals
              ? `${proposals} pending proposal${proposals === 1 ? "" : "s"} will proceed by the normal pipeline. `
              : "Any pending proposals will proceed by the normal pipeline. ") +
            "After that, agents start other agents without asking the orchestrator.",
          confirmLabel: "Turn off",
        });
        if (!ok) return;
      }
      const result = await setOrchestratorSettings(pentest.id, { orchestrator_mode: next });
      if (!result.ok) return toast(`Could not turn orchestrator mode ${next ? "on" : "off"}: ${result.error}. Nothing was changed.`, "error");
      toast(
        next
          ? "Orchestrator mode is on. New spawns become proposals."
          : `Orchestrator mode is off${result.flushed ? `; ${result.flushed} proposal${result.flushed === 1 ? "" : "s"} proceeded` : ""}.`,
        "success",
      );
    } finally {
      setOrchestratorBusy(false);
    }
  }

  async function setApproval(key: ApprovalKey, next: boolean) {
    if (pending) return;
    const copy = APPROVAL_COPY[key];
    setPending(key);
    try {
      if (next) {
        const ok = await confirm({
          title: copy.confirmTitle,
          message: `${copy.confirmMessage} This applies to the running pentest immediately.`,
          confirmLabel: copy.confirmLabel,
          danger: true,
        });
        if (!ok) return;
      }
      await patchPentestLive(pentest, { [copy.field]: next }, copy.label.toLowerCase());
    } finally {
      setPending(null);
    }
  }

  return (
    <div className="ov-controls ov-run" role="group" aria-label="Run controls">
      <PipelineIdleBanner pentest={pentest} sessions={sessions} />
      <SpawnPausedNotice pentest={pentest} pausedAgents={sessions.filter((s) => !s.closed && s.status === "paused").length} />
      <AutonomyControl key={pentest.id} pentest={pentest} sessions={sessions} active={active}>
        <div className="ov-switches">
          <Switch
            label="Auto-proceed"
            hint="Agents start the next stage without asking you first."
            checked={!!pentest.auto_proceed}
            onChange={(v) => void setAutoProceed(pentest.id, v)}
          />
          <Switch
            label="Pause spawning"
            hint="Agents cannot start other agents; you drive the pipeline manually."
            checked={!!pentest.spawn_paused}
            onChange={(v) => void pauseSpawning(pentest.id, v)}
          />
          <Switch
            label="Orchestrator mode"
            hint="A coordinating agent decides every spawn; agents report to it."
            title="Every spawn becomes a proposal the orchestrator approves, changes, rejects or hands over. Undecided proposals proceed after the timeout."
            checked={!!pentest.orchestrator_mode}
            disabled={orchestratorBusy}
            onChange={(v) => void setOrchestrator(v)}
          />
          <Switch
            label="Allow internet research"
            hint="Agents may look up CVEs, search the web and read public pages. Never the target."
            title={INTERNET_RESEARCH_HELP}
            checked={pentest.allow_internet_research !== false}
            onChange={(v) => void patchPentestLive(pentest, { allow_internet_research: v }, "internet research")}
          />
          {APPROVAL_KEYS.map((key) => (
            <Switch
              key={key}
              danger
              label={APPROVAL_COPY[key].label}
              hint={APPROVAL_COPY[key].short}
              title={APPROVAL_COPY[key].hint}
              checked={approvalOn(pentest, key)}
              disabled={pending === key}
              onChange={(v) => void setApproval(key, v)}
            />
          ))}
        </div>
      </AutonomyControl>
    </div>
  );
}
