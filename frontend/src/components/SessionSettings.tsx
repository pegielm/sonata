import { useState } from "react";
import type { Session } from "../types";
import { store, useConfig } from "../store";
import {
  setAgentModel, setAutoApprove, sessionCommand, forkCheckpoint, revertSession, resumeAgents, reviveAgents,
  lifecycleSummary, setSessionReasoning,
} from "../ws";
import { THINKING_OPTIONS, effortLabel, effortLevels, thinkingFrom, thinkingValue, type Thinking } from "../reasoning";
import { toast } from "../toast";
import { keyFor, modelsForKey } from "../models";
import { Icon } from "./icons";
import { ContextUsage } from "./ContextUsage";

/** Consolidated per-session settings + conversation tools — model, auto-approve, compact/clear, and a
 * USABLE checkpoint list (fork / revert / a real preview, not a row of tiny dots). Opened from the settings
 * button on both the floating window topbar and the docked chat topbar, so the two behave identically. */
export function SessionSettings({ s, onClose }: { s: Session; onClose?: () => void }) {
  const { runtimes, providers } = useConfig();
  const [reasoningBusy, setReasoningBusy] = useState(false);
  const [auto, setAuto] = useState(false);
  const [resuming, setResuming] = useState(false); // a resume / revive request is in flight
  const stopped = s.status === "stopped";
  const ownLoop = s.runtime === "openai"; // only the own-loop runtime can snapshot/revert/fork (ADR-004)
  const cps = s.checkpoints ?? [];
  const runtimeKey = keyFor(s.runtime, s.providerId, runtimes);
  const runtimeDef = runtimes.find((runtime) => runtime.key === runtimeKey);

  async function changeModel(m: string) {
    const previous = s.model ?? "";
    store.setSessionModel(s.id, m);
    const ok = await setAgentModel(s.id, m);
    if (!ok) {
      store.setSessionModel(s.id, previous);
      store.note(s.id, "Model change failed for this connector.");
      return;
    }
    const timing = runtimeDef?.capabilities?.model_switch === "next_session"
      ? " (applies when this provider session is next restored)"
      : runtimeDef?.capabilities?.model_switch === "next_turn"
        ? " (applies on the next turn)"
        : "";
    store.note(s.id, `Model changed to ${m || "provider default"}${timing}.`);
  }
  /** Resume a paused session, or revive a stopped one. The button is disabled while the request is in
   *  flight; a refusal shows the backend's reason. */
  async function resume() {
    if (resuming) return;
    setResuming(true);
    try {
      const results = stopped ? await reviveAgents([s.id]) : await resumeAgents([s.id]);
      const summary = lifecycleSummary("Resume", results);
      if (summary.failed) {
        toast(summary.text, summary.tone);
        store.note(s.id, `Resume refused: ${results[s.id]?.reason ?? "no reason given"}`);
      } else {
        toast(`Resumed ${s.name}.`, "success");
      }
    } finally {
      setResuming(false);
    }
  }
  const provider = providers.find((p) => p.id === s.providerId) ?? null;
  /** Change this session's reasoning effort or thinking switch (own-loop runtime). */
  async function changeReasoning(patch: { reasoning_effort?: string | null; thinking?: boolean | null }, what: string) {
    if (reasoningBusy) return;
    setReasoningBusy(true);
    try {
      const result = await setSessionReasoning(s.id, patch); // a field left out is unchanged
      if (!result.ok) return toast(`Could not change ${what}: ${result.error}`, "error");
      store.note(s.id, `${what[0].toUpperCase()}${what.slice(1)} changed${result.applied ? " (applies on the next turn)" : " (applies when this session is next restored)"}.`);
    } finally {
      setReasoningBusy(false);
    }
  }
  function toggleAuto(on: boolean) {
    setAuto(on);
    setAutoApprove(s.id, on);
    store.note(s.id, `· auto-approve escalations: ${on ? "on (yolo)" : "off"}`);
  }
  async function cmd(c: string) {
    store.note(s.id, `· /${c}…`);
    const r = await sessionCommand(s.id, c);
    if (!r?.ok) store.note(s.id, `· /${c} not done: ${r?.reason ?? "?"}`);
    else if (c === "fork") store.note(s.id, "· forked → new agent (open it from the tray/map)");
  }

  return (
    <div className="term-settings sess-settings" onMouseDown={(e) => e.stopPropagation()}>
      {!stopped && (
        <>
          <ContextUsage session={s} />
          <div className="ts-row">
            <label>Model</label>
            <select value={s.model ?? ""} onChange={(e) => changeModel(e.target.value)}>
              <option value="">Provider default</option>
              {modelsForKey(runtimeKey, runtimes).map((m) => (
                <option key={m} value={m}>
                  {m}
                </option>
              ))}
            </select>
            {runtimeDef?.capabilities?.model_switch === "next_session" && (
              <small>Copilot fixes the model for a live provider session; this selection is used after pause/restart.</small>
            )}
          </div>
          {ownLoop && (
            <div className="ts-row ts-row--pair">
              <label htmlFor={`effort-${s.id}`}>Reasoning effort</label>
              <select
                id={`effort-${s.id}`}
                value={s.reasoningEffort ?? ""}
                disabled={reasoningBusy}
                onChange={(e) => void changeReasoning({ reasoning_effort: e.target.value || null }, "reasoning effort")}
              >
                <option value="">Default{provider?.reasoning_effort ? ` (${effortLabel(provider.reasoning_effort)})` : ""}</option>
                {effortLevels(provider, s.model, s.reasoningEffort).map((level) => (
                  <option key={level} value={level}>{effortLabel(level)}</option>
                ))}
              </select>
              <label htmlFor={`thinking-${s.id}`}>Thinking</label>
              <select
                id={`thinking-${s.id}`}
                value={thinkingFrom(s.thinking)}
                disabled={reasoningBusy}
                onChange={(e) => void changeReasoning({ thinking: thinkingValue(e.target.value as Thinking) }, "thinking")}
              >
                {THINKING_OPTIONS.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
              </select>
            </div>
          )}
          {s.live && (
            <label className="ts-check">
              <input type="checkbox" checked={auto} onChange={(e) => toggleAuto(e.target.checked)} />
              Auto-approve tool escalations
            </label>
          )}
          <div className="ts-actions">
            {s.status === "paused" && (
              <button className="sess-resume" disabled={resuming} aria-busy={resuming} onClick={() => void resume()}>
                <Icon name="play" size={12} /> {resuming ? "Resuming…" : "Resume"}
              </button>
            )}
            {ownLoop && (
              <button onClick={() => cmd("checkpoint")} title="Save a point you can revert to or fork from">
                <Icon name="flag" size={12} /> Save checkpoint
              </button>
            )}
            {ownLoop && s.status !== "running" && (
              <button onClick={() => cmd("compact")} title="Summarize history to free context">
                <Icon name="broom" size={12} /> Compact
              </button>
            )}
            {ownLoop && (
              <button onClick={() => cmd("fork")} title="Branch this conversation into a new agent">
                <Icon name="branch" size={12} /> Fork
              </button>
            )}
            <button onClick={() => { store.clearLines(s.id); sessionCommand(s.id, "clear"); }} title="Clear the transcript">
              <Icon name="trash" size={12} /> Clear transcript
            </button>
          </div>
        </>
      )}

      {stopped && (
        <div className="ts-actions">
          <button className="sess-resume" disabled={resuming} aria-busy={resuming} onClick={() => void resume()}
                  title="Bring this stopped agent back and continue its conversation from where it left off">
            <Icon name="play" size={12} /> {resuming ? "Resuming…" : "Resume stopped session"}
          </button>
        </div>
      )}

      {cps.length > 0 && (
        <div className="ckpt-list">
          <div className="ckpt-list-head">Checkpoints ({cps.length})</div>
          {cps.map((c) => (
            <div key={c.id} className="ckpt-row">
              <div className="ckpt-row-main">
                <span className={`ckpt-tag ${c.label === "pre-compact" ? "auto" : ""}`}>
                  {c.label ?? "checkpoint"}
                </span>
                <span className="ckpt-msgs">{c.msg_count ?? "?"} messages</span>
                {c.ts && <span className="ckpt-time">{new Date(c.ts * 1000).toLocaleTimeString()}</span>}
              </div>
              {c.preview && <div className="ckpt-preview">{c.preview}</div>}
              <div className="ckpt-row-actions">
                <button onClick={() => s.pentestId && forkCheckpoint(s.pentestId, c.id)} title="Start a new agent from this point">
                  Fork
                </button>
                {s.live && !stopped && (
                  <button onClick={() => revertSession(s.id, c.id)} title="Roll this session back to this point (pause first if running)">
                    Revert
                  </button>
                )}
              </div>
            </div>
          ))}
        </div>
      )}

      <div className="ts-info">
        <span>Session <code>{s.id}</code></span>
        <span>{s.kind ?? "agent"}{s.role ? ` · ${s.role}` : ""}</span>
        {onClose && (
          <button className="ws-settings-close" onClick={onClose}>
            <Icon name="chevron-up" size={12} /> Hide settings
          </button>
        )}
      </div>
    </div>
  );
}
