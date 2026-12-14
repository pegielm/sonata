import { useState } from "react";
import type { Pentest, Session } from "../types";
import { store } from "../store";
import { resumeAllAgents, usePipelineIdle } from "../ws";
import { endReasonMeta, pipelineIdleText, retryCountdown, stalledAgent } from "../runInsights";
import { useVisibleInterval } from "../hooks/useVisibleInterval";
import { toastResumeAll } from "./RunControls";
import { Icon } from "./icons";
import { Badge, Button } from "./ui/Primitives";

/** Why an agent ended ("Rate limited", "Step limit reached", …) as a chip, with a live retry countdown when
 *  the end detail names a retry-after. Renders nothing for a running agent or one without a reason. */
export function EndReasonChip({ session, compact = false }: { session: Session; compact?: boolean }) {
  const meta = endReasonMeta(session);
  const [now, setNow] = useState(() => Date.now() / 1000);
  const retry = meta ? retryCountdown(session.endDetail, session.endedAt, now) : null;
  useVisibleInterval(() => setNow(Date.now() / 1000), retry && retry !== "Retry possible now" ? 1000 : null, { immediate: false });
  if (!meta) return null;
  // "Completed" / "Stopped" / "Paused" only repeat the status in a compact row.
  if (compact && (session.endReason === "completed" || session.endReason === "stopped" || session.endReason === "paused")) return null;
  return (
    <span className="er-chip" title={[meta.help, retry].filter(Boolean).join(" ") || undefined}>
      <Badge tone={meta.tone}>{meta.label}</Badge>
      {retry && <span className="er-retry">{retry}</span>}
    </span>
  );
}

/** "No agents running for 12 min — <reason>", persistent until something runs again, with the two things
 *  the operator can do about it. Renders nothing while the pipeline is alive (or the backend says nothing). */
export function PipelineIdleBanner({ pentest, sessions, compact = false }: { pentest: Pentest | null | undefined; sessions: Session[]; compact?: boolean }) {
  const idle = usePipelineIdle()[pentest?.id ?? ""];
  const [now, setNow] = useState(() => Date.now() / 1000);
  const [busy, setBusy] = useState(false);
  const mine = sessions.filter((s) => s.pentestId === pentest?.id && !s.closed);
  const running = mine.filter((s) => s.status === "running").length;
  const text = pipelineIdleText(idle, running, now);
  useVisibleInterval(() => setNow(Date.now() / 1000), text ? 15000 : null, { immediate: false });
  if (!pentest || !text) return null;
  const paused = mine.filter((s) => s.status === "paused").length;
  const stalled = stalledAgent(mine);

  async function resumeAll() {
    if (busy || !pentest) return;
    setBusy(true);
    try {
      toastResumeAll(await resumeAllAgents(pentest.id));
    } finally {
      setBusy(false);
    }
  }
  return (
    <div className={`sp-notice pi-banner${compact ? " sp-notice--compact" : ""}`} role="status">
      <Icon name="warning" size={14} />
      <div className="sp-notice-copy">
        <span className="sp-notice-title">{compact ? "Nothing is running" : text}</span>
        {compact && <span className="sp-notice-text">{text}</span>}
      </div>
      <div className="sp-notice-actions">
        {stalled && (
          <Button size="sm" variant="secondary" onClick={() => { store.focus(stalled.id); store.setActiveView("agents"); }}
                  title={`Open ${stalled.name}, the agent that stopped most recently`}>
            Open {compact ? "agent" : stalled.name}
          </Button>
        )}
        {(paused > 0 || pentest.spawn_paused) && (
          <Button size="sm" variant="primary" disabled={busy} onClick={() => void resumeAll()}>
            {busy ? "Resuming…" : "Resume all"}
          </Button>
        )}
      </div>
    </div>
  );
}
