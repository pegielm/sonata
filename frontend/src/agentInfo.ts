// Pure logic for the agent-map popup and for "announce to selected": everything the store already knows
// about one session, condensed; where an anchored popover goes; who an announcement reaches.

import type { DataEntry, Finding, Line, Loot, Session } from "./types";

// ---------------------------------------------------------------------------------------------------------
// One agent, summarised
// ---------------------------------------------------------------------------------------------------------

export type AgentTone = "neutral" | "accent" | "success" | "warning" | "danger" | "info";

/** The status line of the popup, with the nuances the bare status hides. */
export function agentStatus(s: Session, spawnPaused = false): { label: string; tone: AgentTone; notes: string[] } {
  const notes: string[] = [];
  let label: string;
  let tone: AgentTone = "neutral";
  if (s.closed) {
    label = "Closed";
    notes.push("Stopped and archived. It can be revived.");
  } else if (s.pending) {
    label = s.pending.type === "ask" ? "Waiting for your answer" : "Waiting for your approval";
    tone = "warning";
  } else {
    switch (s.status) {
      case "running": label = "Running"; tone = "accent"; break;
      case "waiting_user": label = "Waiting for you"; tone = "warning"; break;
      case "idle": label = "Idle"; tone = "info"; break;
      case "paused":
        label = "Paused";
        tone = "warning";
        notes.push(s.heldCount
          ? `${s.heldCount} message${s.heldCount === 1 ? " is" : "s are"} held and will be delivered when it is resumed.`
          : "Messages are held until it is resumed.");
        break;
      case "done": label = "Done"; tone = "success"; break;
      case "error": label = "Error"; tone = "danger"; break;
      case "stopped": label = "Stopped"; tone = "danger"; notes.push("It can be revived from its saved state."); break;
      default: label = s.status;
    }
  }
  if (!s.closed && !s.live && (s.status === "running" || s.status === "idle")) notes.push("Not connected to a live provider session.");
  if (spawnPaused && !s.closed && s.status !== "done" && s.status !== "stopped") notes.push("Spawning is paused: it cannot start other agents.");
  return { label, tone, notes };
}

const firstLine = (text: string, max = 180): string => {
  const line = text.replace(/\s+/g, " ").trim();
  return line.length > max ? `${line.slice(0, max - 1)}…` : line;
};

/** What the agent is doing / did last: its most recent tool call, else its last assistant text. */
export function currentActivity(lines: Line[]): { kind: "tool" | "text"; text: string; ts?: number } | null {
  for (let i = lines.length - 1; i >= 0; i--) {
    const l = lines[i];
    if (l.tone === "tool") return { kind: "tool", text: firstLine(l.text.replace(/^❯\s*/, "")), ts: l.ts };
    if (l.tone === "out" && l.text.trim()) return { kind: "text", text: firstLine(l.text), ts: l.ts };
  }
  return null;
}

/** The most recent error line (a failed tool result or a session error), one line. */
export function lastError(lines: Line[]): { text: string; ts?: number } | null {
  for (let i = lines.length - 1; i >= 0; i--) {
    const l = lines[i];
    if (l.tone === "error" && l.text.trim()) return { text: firstLine(l.text.replace(/^✖\s*/, ""), 240), ts: l.ts };
  }
  return null;
}

export interface AgentActivityStats {
  startedAt: number | null; // epoch seconds of the first timestamped line
  lastAt: number | null; // epoch seconds of the last timestamped line
  toolCalls: number; // steps: tool calls made
  turns: number; // operator / handover turns it was given (user lines), at least 1 once it has output
}

export function activityStats(lines: Line[]): AgentActivityStats {
  let startedAt: number | null = null;
  let lastAt: number | null = null;
  let toolCalls = 0;
  let userTurns = 0;
  let produced = false;
  for (const l of lines) {
    if (typeof l.ts === "number") {
      if (startedAt === null) startedAt = l.ts;
      lastAt = l.ts;
    }
    if (l.tone === "tool") toolCalls++;
    if (l.tone === "user") userTurns++;
    if (l.tone === "out" || l.tone === "tool") produced = true;
  }
  return { startedAt, lastAt, toolCalls, turns: produced ? Math.max(1, userTurns + 1) : userTurns };
}

/** "3 h 12 min" / "45 s" between two epoch-second stamps; "" when either is missing. */
export function spanLabel(from: number | null, to: number | null): string {
  if (from === null || to === null || to < from) return "";
  const s = Math.floor(to - from);
  if (s < 1) return ""; // a single event is not a span
  if (s < 60) return `${s} s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m} min`;
  const h = Math.floor(m / 60);
  return h < 24 ? `${h} h ${m % 60} min` : `${Math.floor(h / 24)} d ${h % 24} h`;
}

export interface AgentAuthored {
  findings: Finding[];
  data: DataEntry[];
  loot: Loot[];
}

/** What this session authored, from the lists the app already holds. */
export function authoredBy(sessionId: string, all: { findings?: Finding[]; data?: DataEntry[]; loot?: Loot[] }): AgentAuthored {
  return {
    findings: (all.findings ?? []).filter((f) => f.session_id === sessionId),
    data: (all.data ?? []).filter((d) => d.source_session_id === sessionId),
    loot: (all.loot ?? []).filter((l) => l.source_session_id === sessionId),
  };
}

export const childrenOf = (sessions: Session[], id: string): Session[] => sessions.filter((s) => s.parentId === id);

/** Every agent spawned (directly or indirectly) by `id` that a cascading stop would still stop: the ones
 *  that are not already stopped, finished or archived. */
export function activeDescendants(sessions: Session[], id: string): Session[] {
  const out: Session[] = [];
  const seen = new Set([id]);
  let frontier = [id];
  while (frontier.length) {
    const next: string[] = [];
    for (const s of sessions) {
      if (!s.parentId || !frontier.includes(s.parentId) || seen.has(s.id)) continue;
      seen.add(s.id);
      next.push(s.id);
      if (!s.closed && s.status !== "stopped" && s.status !== "done" && s.status !== "error") out.push(s);
    }
    frontier = next;
  }
  return out;
}

/** "2 messages held" — the queued-while-paused nuance, "" when nothing is held. */
export const heldLabel = (s: Pick<Session, "heldCount">): string =>
  s.heldCount ? `${s.heldCount} message${s.heldCount === 1 ? "" : "s"} held` : "";

/** Which lifecycle actions make sense for a session right now. */
export function agentActions(s: Session): { message: boolean; pause: boolean; resume: boolean; stop: boolean; revive: boolean } {
  const stopped = s.status === "stopped" || !!s.closed;
  return {
    message: !stopped,
    pause: !stopped && s.status === "running",
    resume: !stopped && s.status === "paused",
    stop: !s.closed && s.status !== "stopped",
    revive: stopped,
  };
}

// ---------------------------------------------------------------------------------------------------------
// Anchored popover placement
// ---------------------------------------------------------------------------------------------------------

export interface Box { left: number; top: number; width: number; height: number }
export interface Placement { left: number; top: number; side: "right" | "left" | "below" | "above" | "center" }

/** Where a popover of `size` goes next to `anchor`: to the right of the anchor, else left, else below, else
 *  above — the first side where it fits — and centred (a dialog) when none does. "Fits" means fully inside
 *  `bounds`, `margin` px from its edges. `bounds` is the VISIBLE area the popover may cover, in the same
 *  coordinates as the anchor: the map's container, not the window — a window-relative placement would put
 *  the popover under the app sidebar. Its `left` / `top` default to 0 (bounds = the whole viewport). */
export function placePopover(
  anchor: Box,
  size: { width: number; height: number },
  bounds: { left?: number; top?: number; width: number; height: number },
  gap = 12,
  margin = 8,
): Placement {
  const clamp = (v: number, lo: number, hi: number) => Math.max(lo, Math.min(hi, v));
  const minLeft = (bounds.left ?? 0) + margin;
  const minTop = (bounds.top ?? 0) + margin;
  const maxLeft = (bounds.left ?? 0) + bounds.width - size.width - margin;
  const maxTop = (bounds.top ?? 0) + bounds.height - size.height - margin;
  const center: Placement = {
    left: Math.max(minLeft, (bounds.left ?? 0) + (bounds.width - size.width) / 2),
    top: Math.max(minTop, (bounds.top ?? 0) + (bounds.height - size.height) / 2),
    side: "center",
  };
  if (maxLeft < minLeft || maxTop < minTop) return center; // the popover does not fit the area at all
  // An anchor that is itself outside the area (a node panned out of view) has no sensible side.
  const offScreen =
    anchor.left >= (bounds.left ?? 0) + bounds.width || anchor.top >= (bounds.top ?? 0) + bounds.height ||
    anchor.left + anchor.width <= (bounds.left ?? 0) || anchor.top + anchor.height <= (bounds.top ?? 0);
  if (offScreen) return center;
  const alignedTop = clamp(anchor.top, minTop, maxTop);
  const alignedLeft = clamp(anchor.left + anchor.width / 2 - size.width / 2, minLeft, maxLeft);
  const fitsX = (x: number) => x >= minLeft && x <= maxLeft;
  const fitsY = (y: number) => y >= minTop && y <= maxTop;
  const right = anchor.left + anchor.width + gap;
  if (fitsX(right)) return { left: right, top: alignedTop, side: "right" };
  const left = anchor.left - gap - size.width;
  if (fitsX(left)) return { left, top: alignedTop, side: "left" };
  const below = anchor.top + anchor.height + gap;
  if (fitsY(below)) return { left: alignedLeft, top: below, side: "below" };
  const above = anchor.top - gap - size.height;
  if (fitsY(above)) return { left: alignedLeft, top: above, side: "above" };
  return center;
}

// ---------------------------------------------------------------------------------------------------------
// Announce to selected
// ---------------------------------------------------------------------------------------------------------

export type AnnounceOutcome = "delivered" | "held" | "not-live" | "failed";

/** The backend's per-recipient result ("delivered" | "held" | "not_live") as an outcome. */
export function announceOutcome(raw: unknown): AnnounceOutcome {
  const v = String(raw ?? "").toLowerCase().replace(/_/g, "-");
  return v === "delivered" || v === "held" || v === "not-live" ? v : "failed";
}

/** What will happen to an announcement sent to this session, judged before sending: a paused session holds
 *  the message until it is resumed; a session that is not live (stopped, closed, ended) cannot receive it. */
export function announceExpectation(s: Session): "delivered" | "held" | "not-live" {
  if (s.closed || !s.live || s.status === "stopped" || s.status === "done" || s.status === "error") return "not-live";
  return s.status === "paused" ? "held" : "delivered";
}

/** The selected sessions of one pentest, in tray order, that an announcement is addressed to. */
export function announceRecipients(sessions: Session[], selected: Iterable<string>, pentestId: string | null): Session[] {
  const ids = new Set(selected);
  return sessions.filter((s) => ids.has(s.id) && s.pentestId === pentestId && !s.closed);
}

/** "code-analysis-1 (Code analysis), validator-2 (Validator) and 3 more" — who receives it, for the composer. */
export function recipientList(recipients: Session[], max = 6): string {
  const label = (s: Session) => (s.role && s.role !== s.name ? `${s.name} (${s.role})` : s.name);
  const shown = recipients.slice(0, max).map(label);
  const more = recipients.length - shown.length;
  return more > 0 ? `${shown.join(", ")} and ${more} more` : shown.join(", ");
}

/** The toast for a targeted announcement: counts per outcome, naming the sessions that did not get it live. */
export function announceSummary(
  results: { name: string; outcome: AnnounceOutcome }[],
): { text: string; tone: "success" | "warn" | "error" } {
  const of = (o: AnnounceOutcome) => results.filter((r) => r.outcome === o);
  const names = (list: { name: string }[]) => {
    const shown = list.slice(0, 3).map((r) => r.name).join(", ");
    return list.length > 3 ? `${shown} and ${list.length - 3} more` : shown;
  };
  const delivered = of("delivered");
  const held = of("held");
  const notLive = of("not-live");
  const failed = of("failed");
  const parts: string[] = [];
  if (delivered.length) parts.push(`delivered to ${delivered.length}`);
  if (held.length) parts.push(`held until resume for ${held.length} paused (${names(held)})`);
  if (notLive.length) parts.push(`${notLive.length} not live (${names(notLive)})`);
  if (failed.length) parts.push(`${failed.length} failed (${names(failed)})`);
  if (!results.length) return { text: "No agent was selected.", tone: "warn" };
  const text = `Announcement ${parts.join("; ")}.`;
  const reached = delivered.length + held.length;
  return { text, tone: reached === 0 ? "error" : reached === results.length && !held.length ? "success" : "warn" };
}
