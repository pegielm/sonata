import { useState } from "react";
import type { Session } from "../types";
import { sessionCommand } from "../ws";
import { useConfig } from "../store";
import { Icon } from "./icons";

function tokens(value: number) {
  return value >= 1000 ? `${(value / 1000).toFixed(value >= 10_000 ? 0 : 1)}k` : value.toLocaleString();
}

export function ContextUsage({ session, compact = false }: { session: Session; compact?: boolean }) {
  const { settings } = useConfig();
  const [busy, setBusy] = useState(false);
  const usage = session.usage;
  const maximum = usage?.ctxMax || 0;
  const percent = usage && maximum > 0 ? Math.min(100, Math.max(0, Math.round((usage.ctx / maximum) * 100))) : null;
  const ownLoop = session.runtime === "openai";
  const canCompact = ownLoop && session.status !== "running" && session.status !== "stopped" && !busy;

  async function runCompact() {
    if (!canCompact) return;
    setBusy(true);
    try {
      await sessionCommand(session.id, "compact");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div
      className={`context-usage ${compact ? "compact" : ""} ${percent !== null && percent >= 80 ? "high" : ""}`}
      title={
        usage
          ? `Current context ${tokens(usage.ctx)}${maximum ? ` / ${tokens(maximum)}` : ""} tokens · cumulative input ${tokens(usage.in)} · output ${tokens(usage.out)}`
          : "This connector has not reported token usage yet."
      }
    >
      <span className="context-ring" style={{ "--context-fill": `${percent ?? 0}%` } as React.CSSProperties}>
        {percent !== null ? percent : "—"}
      </span>
      {!compact && (
        <span className="context-copy">
          <strong>{percent !== null ? `${percent}% context` : "Context unavailable"}</strong>
          <small>
            {usage ? `${tokens(usage.ctx)} tokens${maximum ? ` of ${tokens(maximum)}` : ""}` : "Waiting for provider usage"}
            {ownLoop && settings.auto_compact ? ` · auto compact at ${Math.round((settings.auto_compact_at ?? .8) * 100)}%` : ""}
          </small>
        </span>
      )}
      {ownLoop && !compact && (
        <button disabled={!canCompact} onClick={runCompact} title={session.status === "running" ? "Pause before compacting" : "Summarize history and free context"}>
          <Icon name="broom" size={11} /> {busy ? "Compacting…" : "Compact"}
        </button>
      )}
    </div>
  );
}
