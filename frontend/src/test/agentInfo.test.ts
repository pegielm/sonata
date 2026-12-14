import { describe, expect, it } from "vitest";
import type { Line, Session } from "../types";
import {
  activeDescendants, activityStats, agentActions, agentStatus, announceExpectation, announceOutcome, announceRecipients,
  announceSummary, authoredBy, childrenOf, currentActivity, heldLabel, lastError, placePopover, recipientList, spanLabel,
} from "../agentInfo";
import { agentSelection } from "../selection";

const session = (over: Partial<Session> & { id: string }): Session => ({
  name: over.id, pentestId: "p1", status: "running", live: true, lines: [], outOpen: false, minimized: false,
  attention: false, x: 0, y: 0, z: 0, ...over,
});
let n = 0;
const line = (tone: Line["tone"], text: string, ts?: number): Line => ({ id: ++n, tone, text, ts });

describe("agent status", () => {
  it("adds the nuance the bare status hides", () => {
    expect(agentStatus(session({ id: "a" }))).toEqual({ label: "Running", tone: "accent", notes: [] });
    const paused = agentStatus(session({ id: "a", status: "paused" }), true);
    expect(paused.label).toBe("Paused");
    expect(paused.notes).toEqual(["Messages are held until it is resumed.", "Spawning is paused: it cannot start other agents."]);
    expect(agentStatus(session({ id: "a", status: "stopped", closed: true })).label).toBe("Closed");
    expect(agentStatus(session({ id: "a", status: "stopped" }), true).notes).toEqual(["It can be revived from its saved state."]);
    const pending = agentStatus(session({ id: "a", status: "waiting_user", pending: { type: "permission", request_id: "r" } }));
    expect(pending).toMatchObject({ label: "Waiting for your approval", tone: "warning" });
    expect(agentStatus(session({ id: "a", status: "idle", live: false })).notes[0]).toMatch(/Not connected/);
  });
  it("counts held messages and the spawned agents a cascading stop would stop", () => {
    expect(heldLabel(session({ id: "a" }))).toBe("");
    expect(heldLabel(session({ id: "a", heldCount: 1 }))).toBe("1 message held");
    expect(agentStatus(session({ id: "a", status: "paused", heldCount: 2 })).notes[0]).toBe("2 messages are held and will be delivered when it is resumed.");
    const tree = [
      session({ id: "root" }),
      session({ id: "c1", parentId: "root" }),
      session({ id: "c2", parentId: "root", status: "done" }),
      session({ id: "g1", parentId: "c1", status: "paused" }),
      session({ id: "g2", parentId: "c2" }), // its parent is finished, but it is still running
      session({ id: "g3", parentId: "c1", status: "stopped", closed: true }),
      session({ id: "other" }),
    ];
    expect(activeDescendants(tree, "root").map((s) => s.id)).toEqual(["c1", "g1", "g2"]);
    expect(activeDescendants(tree, "c1").map((s) => s.id)).toEqual(["g1"]);
    expect(activeDescendants(tree, "other")).toEqual([]);
    // A malformed parent cycle terminates.
    const loop = [session({ id: "x", parentId: "y" }), session({ id: "y", parentId: "x" })];
    expect(activeDescendants(loop, "x").map((s) => s.id)).toEqual(["y"]);
  });
  it("reads the backend's per-recipient announce results", () => {
    expect(["delivered", "held", "not_live", "NOT_LIVE", "weird", undefined].map(announceOutcome)).toEqual(
      ["delivered", "held", "not-live", "not-live", "failed", "failed"],
    );
  });
  it("offers only the actions that apply", () => {
    expect(agentActions(session({ id: "a" }))).toEqual({ message: true, pause: true, resume: false, stop: true, revive: false });
    expect(agentActions(session({ id: "a", status: "paused" }))).toMatchObject({ pause: false, resume: true, revive: false });
    expect(agentActions(session({ id: "a", status: "stopped" }))).toEqual({ message: false, pause: false, resume: false, stop: false, revive: true });
    expect(agentActions(session({ id: "a", status: "stopped", closed: true }))).toMatchObject({ stop: false, revive: true });
    expect(agentActions(session({ id: "a", status: "idle" }))).toMatchObject({ pause: false, resume: false, stop: true });
  });
});

describe("activity", () => {
  const lines = [
    line("system", "Starting…"),
    line("out", "I will enumerate the API first.", 1000),
    line("tool", "❯ run_shell  curl -s https://api.test/health", 1060),
    line("result", "ok", 1061),
    line("error", "✖ connection reset\nby peer", 1100),
    line("user", "› try again", 1200),
    line("out", "Retrying   with\na longer timeout.", 4700),
  ];
  it("reads the last tool call or assistant line, and the last error", () => {
    expect(currentActivity(lines)).toEqual({ kind: "text", text: "Retrying with a longer timeout.", ts: 4700 });
    expect(currentActivity(lines.slice(0, 4))).toEqual({ kind: "tool", text: "run_shell curl -s https://api.test/health", ts: 1060 });
    expect(currentActivity([line("system", "x")])).toBeNull();
    expect(lastError(lines)).toEqual({ text: "connection reset by peer", ts: 1100 });
    expect(lastError(lines.slice(0, 4))).toBeNull();
    expect(currentActivity([line("out", "x".repeat(400))])!.text).toHaveLength(180);
  });
  it("counts steps and turns and measures the span", () => {
    expect(activityStats(lines)).toEqual({ startedAt: 1000, lastAt: 4700, toolCalls: 1, turns: 2 });
    expect(activityStats([])).toEqual({ startedAt: null, lastAt: null, toolCalls: 0, turns: 0 });
    expect(spanLabel(1000, 4700)).toBe("1 h 1 min");
    expect(spanLabel(0, 45)).toBe("45 s");
    expect(spanLabel(0, 600)).toBe("10 min");
    expect(spanLabel(0, 90000)).toBe("1 d 1 h");
    expect(spanLabel(null, 5)).toBe("");
  });
  it("finds what an agent authored and its children", () => {
    const authored = authoredBy("a", {
      findings: [{ id: "f1", session_id: "a", title: "x", severity: "high" }, { id: "f2", session_id: "b", title: "y", severity: "low" }],
      data: [{ id: "d1", kind: "note", title: "t", source_session_id: "a" }],
      loot: undefined,
    });
    expect([authored.findings.length, authored.data.length, authored.loot.length]).toEqual([1, 1, 0]);
    const all = [session({ id: "a" }), session({ id: "b", parentId: "a" }), session({ id: "c", parentId: "b" })];
    expect(childrenOf(all, "a").map((s) => s.id)).toEqual(["b"]);
  });
});

describe("popover placement", () => {
  const viewport = { width: 1200, height: 800 };
  const size = { width: 380, height: 500 };
  it("prefers the right of the node, then left, below, above", () => {
    expect(placePopover({ left: 300, top: 100, width: 216, height: 80 }, size, viewport)).toEqual({ left: 528, top: 100, side: "right" });
    expect(placePopover({ left: 900, top: 100, width: 216, height: 80 }, size, viewport)).toEqual({ left: 508, top: 100, side: "left" });
    // No room on either side (a narrow, tall window): below, horizontally centred on the node.
    const narrow = { width: 600, height: 1200 };
    expect(placePopover({ left: 200, top: 40, width: 216, height: 80 }, size, narrow)).toEqual({ left: 118, top: 132, side: "below" });
    expect(placePopover({ left: 200, top: 1000, width: 216, height: 80 }, size, narrow)).toEqual({ left: 118, top: 488, side: "above" });
  });
  it("never leaves the viewport and falls back to a centred dialog", () => {
    // A node near the bottom: placed to the right but pulled up so it stays on screen.
    expect(placePopover({ left: 300, top: 760, width: 216, height: 80 }, size, viewport)).toEqual({ left: 528, top: 292, side: "right" });
    // No side has room.
    expect(placePopover({ left: 200, top: 300, width: 216, height: 80 }, size, { width: 600, height: 700 }).side).toBe("center");
    // The popover is larger than the viewport.
    expect(placePopover({ left: 10, top: 10, width: 50, height: 50 }, size, { width: 360, height: 400 })).toEqual({ left: 8, top: 8, side: "center" });
    // The node itself is off screen (panned out of view): centred, never hanging off an edge.
    expect(placePopover({ left: 1500, top: 100, width: 216, height: 80 }, size, viewport).side).toBe("center");
    expect(placePopover({ left: 944, top: 300, width: 216, height: 80 }, size, { width: 800, height: 560 }).side).toBe("center");
    expect(placePopover({ left: -900, top: 100, width: 216, height: 80 }, size, viewport).side).toBe("center");
    // No anchor (an anchor as large as the viewport).
    expect(placePopover({ left: 0, top: 0, ...viewport }, size, viewport)).toEqual({ left: 410, top: 150, side: "center" });
  });
});

describe("popover placement inside a container", () => {
  // The map sits right of a 236px app sidebar and under a 56px app bar, in an 800x600 window.
  const area = { left: 236, top: 56, width: 564, height: 544 };
  const size = { width: 380, height: 420 };
  it("never places the popover under the sidebar", () => {
    // The leftmost node: no room to its right inside the map, and "left" would land under the sidebar.
    const leftmost = { left: 260, top: 300, width: 216, height: 80 };
    const placed = placePopover(leftmost, size, area);
    expect(placed.left).toBeGreaterThanOrEqual(area.left + 8);
    expect(placed.left + size.width).toBeLessThanOrEqual(area.left + area.width - 8);
    expect(placed.top).toBeGreaterThanOrEqual(area.top + 8);
    expect(placed.top + size.height).toBeLessThanOrEqual(area.top + area.height - 8);
    expect(placed.side).toBe("center"); // no side fits a 564px-wide map: the centred dialog
    expect(placed).toEqual({ left: 328, top: 118, side: "center" }); // centred in the MAP, not the window
    // The same node against the whole window would have gone left, to a negative offset in the map.
    expect(placePopover({ ...leftmost, left: 420 }, size, { width: 800, height: 600 })).toMatchObject({ side: "left", left: 28 });
  });
  it("uses a side when one fits inside the container", () => {
    const wide = { left: 236, top: 56, width: 1200, height: 800 };
    expect(placePopover({ left: 260, top: 300, width: 216, height: 80 }, size, wide)).toEqual({ left: 488, top: 300, side: "right" });
    // Far right of the container: left of the node, still clear of the sidebar.
    const placed = placePopover({ left: 1200, top: 300, width: 216, height: 80 }, size, wide);
    expect(placed).toEqual({ left: 808, top: 300, side: "left" });
    // A node near the container's top edge is pulled down to the container's top margin, not the window's.
    expect(placePopover({ left: 260, top: 40, width: 216, height: 80 }, size, wide).top).toBe(64);
    // A node hidden under the sidebar counts as off screen.
    expect(placePopover({ left: 0, top: 300, width: 216, height: 80 }, size, wide).side).toBe("center");
  });
});

describe("announce to selected", () => {
  const sessions = [
    session({ id: "a", name: "recon-1", role: "recon" }),
    session({ id: "b", name: "validator-2", role: "validator", status: "paused" }),
    session({ id: "c", name: "old", status: "stopped", live: false }),
    session({ id: "d", name: "archived", closed: true, status: "stopped" }),
    session({ id: "e", name: "other", pentestId: "p2" }),
    session({ id: "f", name: "solo" }),
  ];
  it("addresses only the selected, open sessions of the active pentest", () => {
    expect(announceRecipients(sessions, ["b", "a", "d", "e", "zzz"], "p1").map((s) => s.id)).toEqual(["a", "b"]);
    expect(announceRecipients(sessions, [], "p1")).toEqual([]); // empty selection → announce to all
    expect(recipientList(announceRecipients(sessions, ["a", "b", "f"], "p1"))).toBe("recon-1 (recon), validator-2 (validator), solo");
    expect(recipientList(announceRecipients(sessions, ["a", "b", "c", "f"], "p1"), 2)).toBe("recon-1 (recon), validator-2 (validator) and 2 more");
  });
  it("predicts delivery per recipient", () => {
    expect(sessions.slice(0, 4).map(announceExpectation)).toEqual(["delivered", "held", "not-live", "not-live"]);
    expect(announceExpectation(session({ id: "x", status: "done" }))).toBe("not-live");
    expect(announceExpectation(session({ id: "x", status: "idle" }))).toBe("delivered");
  });
  it("reports delivery per outcome", () => {
    expect(announceSummary([{ name: "a", outcome: "delivered" }, { name: "b", outcome: "delivered" }])).toEqual({ text: "Announcement delivered to 2.", tone: "success" });
    const mixed = announceSummary([{ name: "a", outcome: "delivered" }, { name: "b", outcome: "held" }, { name: "c", outcome: "not-live" }]);
    expect(mixed.text).toBe("Announcement delivered to 1; held until resume for 1 paused (b); 1 not live (c).");
    expect(mixed.tone).toBe("warn");
    expect(announceSummary([{ name: "c", outcome: "not-live" }, { name: "d", outcome: "failed" }]).tone).toBe("error");
    expect(announceSummary([]).tone).toBe("warn");
  });
  it("keeps one shared selection", () => {
    agentSelection.clear();
    agentSelection.toggle("a", true);
    agentSelection.toggle("b", true);
    const before = agentSelection.get();
    agentSelection.toggle("a", true); // no change → same set object (no re-render)
    expect(agentSelection.get()).toBe(before);
    agentSelection.retain(new Set(["b", "c"]));
    expect([...agentSelection.get()]).toEqual(["b"]);
    agentSelection.clear();
    expect(agentSelection.get().size).toBe(0);
  });
});
