import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { AgentEvent, Session } from "../types";
import { LINE_CAP, store } from "../store";

// The store is a module singleton with a monotonic event-seq gate, so every test uses its own session id and
// every event a fresh, increasing seq.
let seq = 10_000;
let sessionN = 0;
const newSessionId = () => `store-test-${++sessionN}-${Date.now()}`;
const ev = (session_id: string, kind: AgentEvent["kind"], rest: Record<string, unknown> = {}) =>
  ({ session_id, kind, seq: ++seq, ts: seq, ...rest }) as unknown as AgentEvent;
const session = (id: string): Session => {
  const found = store.getSnapshot().find((s) => s.id === id);
  if (!found) throw new Error(`session ${id} not in store`);
  return found;
};

afterEach(() => {
  vi.useRealTimers();
});

describe("store event fold", () => {
  it("folds a multi-line tool_result into exactly one result line", () => {
    const id = newSessionId();
    store.applyEvent(ev(id, "tool_call", { name: "run_shell", call_id: "c1", input: { command: "ls" } }));
    store.applyEvent(ev(id, "tool_result", { call_id: "c1", output: "one\ntwo\nthree" }));
    const results = session(id).lines.filter((l) => l.tone === "result");
    expect(results).toHaveLength(1);
    expect(results[0].text).toBe("one\ntwo\nthree");
    expect(results[0].callId).toBe("c1");

    store.applyEvent(ev(id, "tool_result", { call_id: "c1", output: "bad\nworse", is_error: true }));
    const errors = session(id).lines.filter((l) => l.tone === "error");
    expect(errors).toHaveLength(1);
    expect(errors[0].text).toBe("bad\nworse");
    expect(errors[0].isError).toBe(true);
  });

  it("folds a multi-line tool_call into exactly one tool line that keeps its input", () => {
    const id = newSessionId();
    const content = "print('a')\nprint('b')\nprint('c')";
    store.applyEvent(ev(id, "tool_call", { name: "write_file", call_id: "w1", input: { path: "proof.py", content } }));
    const lines = session(id).lines;
    const tools = lines.filter((l) => l.tone === "tool");
    expect(tools).toHaveLength(1);
    expect(lines.filter((l) => l.tone === "result" || l.tone === "error")).toHaveLength(0);
    expect(tools[0].text).toBe("❯ write_file  path=proof.py");
    expect(tools[0].toolName).toBe("write_file");
    expect(tools[0].callId).toBe("w1");
    expect(tools[0].input).toEqual({ path: "proof.py", content });

    // A multi-line command with no other scalar args puts the command's first line in the header.
    store.applyEvent(ev(id, "tool_call", { name: "run_shell", call_id: "w2", input: { command: "echo a\necho b" } }));
    const shell = session(id).lines.filter((l) => l.callId === "w2");
    expect(shell).toHaveLength(1);
    expect(shell[0].text).toBe("❯ run_shell  echo a");
  });

  it("batches stream notifications: one out line, at most one asynchronous notify", () => {
    // A direct action notifies synchronously and so clears any flush an earlier test left queued on real
    // timers — otherwise this batch would piggy-back on that one instead of arming its own (fake) timer.
    store.setAutoFocus(store.autoFocusOn());
    vi.useFakeTimers();
    const id = newSessionId();
    const listener = vi.fn();
    const unsubscribe = store.subscribe(listener);
    try {
      store.applyEvents([
        ev(id, "assistant_text", { text: "Hel" }),
        ev(id, "assistant_text", { text: "lo, " }),
        ev(id, "assistant_text", { text: "world" }),
      ]);
      // Nothing is delivered synchronously from the event stream…
      expect(listener).not.toHaveBeenCalled();
      // …but the data is already folded.
      const out = session(id).lines.filter((l) => l.tone === "out");
      expect(out).toHaveLength(1);
      expect(out[0].text).toBe("Hello, world");

      // Whichever of requestAnimationFrame / the timer backstop fires first delivers the single notify.
      vi.advanceTimersByTime(300);
      expect(listener).toHaveBeenCalledTimes(1);
      vi.advanceTimersByTime(300);
      expect(listener).toHaveBeenCalledTimes(1);
    } finally {
      unsubscribe();
    }
  });

  describe("frame batching", () => {
    let frames: FrameRequestCallback[] = [];
    const setHidden = (hidden: boolean) =>
      Object.defineProperty(document, "hidden", { configurable: true, get: () => hidden });
    const runFrame = () => {
      const due = frames;
      frames = [];
      due.forEach((cb) => cb(0));
    };
    beforeEach(() => {
      store.setAutoFocus(store.autoFocusOn()); // sync-notify to clear any flush a prior test left armed
      frames = [];
      vi.stubGlobal("requestAnimationFrame", (cb: FrameRequestCallback) => frames.push(cb));
    });
    afterEach(() => {
      vi.unstubAllGlobals();
      setHidden(false);
    });

    it("visible: several WebSocket messages in one frame cause ONE notify, on the animation frame", async () => {
      setHidden(false);
      const id = newSessionId();
      const listener = vi.fn();
      const unsubscribe = store.subscribe(listener);
      try {
        // Three separate messages (each its own task in the browser), with microtasks draining in between.
        store.applyEvents([ev(id, "assistant_text", { text: "a" })]);
        await Promise.resolve();
        store.applyEvents([ev(id, "assistant_text", { text: "b" })]);
        await Promise.resolve();
        store.applyEvents([ev(id, "assistant_text", { text: "c" })]);
        await Promise.resolve();
        // The end of a message's task must NOT notify — that is what defeated the batching.
        expect(listener).not.toHaveBeenCalled();
        expect(frames).toHaveLength(1); // one frame requested for the whole burst
        runFrame();
        expect(listener).toHaveBeenCalledTimes(1);
        expect(session(id).lines.filter((l) => l.tone === "out")[0].text).toBe("abc");
        // The next burst arms a new frame.
        store.applyEvents([ev(id, "assistant_text", { text: "d" })]);
        expect(frames).toHaveLength(1);
        runFrame();
        expect(listener).toHaveBeenCalledTimes(2);
      } finally {
        unsubscribe();
      }
    });

    it("hidden: flushes on a microtask — no rAF or timer needed", async () => {
      // Streamed agent output must not sit un-rendered while the tab/pane was hidden (rAF paused,
      // timers throttled/frozen) until an operator action forces a synchronous notify.
      setHidden(true);
      const id = newSessionId();
      const listener = vi.fn();
      const unsubscribe = store.subscribe(listener);
      try {
        store.applyEvents([ev(id, "assistant_text", { text: "live" })]);
        expect(listener).not.toHaveBeenCalled(); // not synchronous within the message's task…
        expect(frames).toHaveLength(0); // …and no frame is requested from a hidden page
        await Promise.resolve(); // the queued microtask runs when the task unwinds
        expect(listener).toHaveBeenCalledTimes(1);
        expect(session(id).lines.filter((l) => l.tone === "out")[0].text).toBe("live");
      } finally {
        unsubscribe();
      }
    });

    it("a focus / visibility flush is immediate, but waits for the end of a bulk replay", () => {
      setHidden(false);
      const id = newSessionId();
      store.applyEvent(ev(id, "assistant_text", { text: "before" }));
      runFrame();
      const listener = vi.fn();
      const unsubscribe = store.subscribe(listener);
      try {
        // Normal operation: regaining focus paints what is folded, right away.
        store.applyEvents([ev(id, "assistant_text", { text: " more" })]);
        window.dispatchEvent(new Event("focus"));
        expect(listener).toHaveBeenCalledTimes(1);
        runFrame(); // the frame that was armed finds nothing left to flush
        expect(listener).toHaveBeenCalledTimes(1);

        // During a replay sessions are mutated in place: no notify may escape until endReplay.
        listener.mockClear();
        store.beginReplay();
        store.applyEvent(ev(id, "assistant_text", { text: " replayed" }), true);
        window.dispatchEvent(new Event("focus"));
        window.dispatchEvent(new Event("pageshow"));
        document.dispatchEvent(new Event("visibilitychange"));
        runFrame();
        expect(listener).not.toHaveBeenCalled();
        store.endReplay();
        expect(listener).toHaveBeenCalled();
        expect(session(id).lines.filter((l) => l.tone === "out")[0].text).toBe("before more replayed");
      } finally {
        unsubscribe();
      }
    });
  });

  it("normalises a null structured_output to undefined when folding a tool result", () => {
    const id = newSessionId();
    store.applyEvent(ev(id, "tool_result", { call_id: "n1", output: "plain", structured_output: null }));
    store.applyEvent(ev(id, "tool_result", { call_id: "n2", output: "{}", structured_output: { rows: 1 } }));
    const [plain, structured] = session(id).lines.filter((l) => l.tone === "result");
    expect(plain.structuredOutput).toBeUndefined();
    expect(structured.structuredOutput).toEqual({ rows: 1 });
  });

  it("a revived session is reopened, so the events of its new run are folded", () => {
    const id = newSessionId();
    store.addSession(id, "researcher", "pt-revive", null, null, "vulnerability-researcher", "agent", true);
    store.closeSession(id);
    expect(session(id).closed).toBe(true);
    // While archived, late events are dropped (that part is intended).
    store.applyEvent(ev(id, "assistant_text", { text: "late" }));
    expect(session(id).lines.some((l) => l.text === "late")).toBe(false);

    // Reviving (the optimistic status the UI sets on a successful revive) must un-archive it…
    store.setSessionStatus(id, "running");
    expect(session(id).closed).toBe(false);
    expect(session(id).status).toBe("running");
    expect(session(id).live).toBe(true);
    // …so the revived run is visible.
    store.applyEvent(ev(id, "assistant_text", { text: "back at work" }));
    expect(session(id).lines.some((l) => l.text === "back at work")).toBe(true);
    store.applyEvent(ev(id, "status", { state: "idle" }));
    expect(session(id).status).toBe("idle");
  });

  it("applies spawn-pause changes through one function, including the bus event", () => {
    const pid = `pt-spawn-${Date.now()}`;
    store.upsertPentest({ id: pid, name: "spawn test" });
    const read = () => store.getPentestSnapshot().list.find((p) => p.id === pid)!;
    store.setSpawnPaused(pid, true, "token budget exhausted");
    expect(read().spawn_paused).toBe(true);
    expect(read().spawn_paused_reason).toBe("token budget exhausted");
    store.setSpawnPaused(pid, false);
    expect(read().spawn_paused).toBe(false);
    expect(read().spawn_paused_reason).toBeNull(); // resuming clears the reason

    // The backend's bus event takes the same path and never registers a phantom session.
    const before = store.getSnapshot().length;
    store.applyEvent({ kind: "spawn_paused", session_id: "", pentest_id: pid, spawn_paused: true, seq: ++seq } as unknown as AgentEvent);
    expect(read().spawn_paused).toBe(true);
    expect(store.getSnapshot().length).toBe(before);
    store.removePentest(pid);
  });

  it("shows a held message quietly, counts it, and clears the count when the session runs again", () => {
    const id = newSessionId();
    store.applyEvent(ev(id, "status", { state: "paused" }));
    store.applyEvent(ev(id, "message_held", { pentest_id: "p", message: "session is paused — your message is held" }));
    store.applyEvent(ev(id, "message_held", { pentest_id: "p" }));
    const held = session(id).lines.filter((l) => l.eventKind === "message_held");
    expect(held).toHaveLength(2);
    expect(held[0].tone).toBe("system"); // muted, not an error or an attention line
    expect(held[0].text).toMatch(/^⏸ Held until resume — session is paused/);
    expect(held[1].text).toBe("⏸ Held until resume");
    expect(session(id).heldCount).toBe(2);
    expect(session(id).status).toBe("paused");
    store.applyEvent(ev(id, "status", { state: "running" }));
    expect(session(id).heldCount).toBe(0);
  });

  it("keeps reasoning tokens from a usage event and session reasoning settings from a spawn", () => {
    const id = newSessionId();
    store.applyEvent(ev(id, "usage", { context_tokens: 10, context_max: 100, in_tokens: 50, out_tokens: 20, reasoning_tokens: 12 }));
    expect(session(id).usage).toMatchObject({ in: 50, out: 20, reasoning: 12 });
    store.applyEvent(ev(id, "usage", { context_tokens: 10, in_tokens: 60, out_tokens: 25 }));
    expect(session(id).usage?.reasoning).toBeUndefined();
    store.applyEvent(ev(id, "spawned", { name: "r", reasoning_effort: "high", thinking: false }));
    expect(session(id)).toMatchObject({ reasoningEffort: "high", thinking: false });
    store.markStopped(id);
    expect(session(id)).toMatchObject({ status: "stopped", pending: null });
    expect(session(id).closed).toBeFalsy(); // stopped, not archived
  });

  it("gives React a new session and a new lines revision after a stream update, without copying lines", () => {
    const id = newSessionId();
    store.applyEvent(ev(id, "assistant_text", { text: "a" }));
    const before = session(id);
    const revBefore = before.linesRev;
    store.applyEvent(ev(id, "assistant_text", { text: "b" }));
    const after = session(id);
    expect(after).not.toBe(before); // a new identity, so subscribers re-render…
    expect(after.linesRev).toBeGreaterThan(revBefore ?? 0); // …and anything rendering lines sees a change…
    expect(after.lines).toBe(before.lines); // …but the transcript itself is appended to in place, never copied
    expect(after.lines.filter((l) => l.tone === "out")[0].text).toBe("ab");
  });

  it("caps the lines kept per session and pages older ones back in on demand", () => {
    const id = newSessionId();
    const total = LINE_CAP + 1000;
    const events = Array.from({ length: total }, (_, i) => ev(id, "note", { message: `line ${i}` }));
    store.applyEvents(events);
    let s = session(id);
    expect(s.lines.length).toBeLessThanOrEqual(LINE_CAP + Math.ceil(LINE_CAP / 10));
    expect(s.lines.length).toBeGreaterThanOrEqual(LINE_CAP);
    expect(s.hasEarlier).toBe(true);
    expect(s.lines[s.lines.length - 1].text).toBe(`ⓘ line ${total - 1}`); // the tail is what is kept
    const oldest = store.oldestSeq(id)!;
    expect(oldest).toBeGreaterThan(events[0].seq!);

    // An older page is folded like live output and put in front; while it is open nothing is trimmed.
    const page = events.filter((e) => e.seq! < oldest).slice(-200);
    const keptBefore = s.lines.length;
    expect(store.prependHistory(id, [...page, events[events.length - 1]], true)).toBe(200); // an already-held event is skipped
    s = session(id);
    expect(s.lines.length).toBe(keptBefore + 200);
    expect(s.lines[0].text).toBe(`ⓘ ${page[0].message}`);
    expect(store.oldestSeq(id)).toBe(page[0].seq);
    store.applyEvents(Array.from({ length: 1000 }, (_, i) => ev(id, "note", { message: `late ${i}` })));
    expect(session(id).lines[0].text).toBe(`ⓘ ${page[0].message}`); // still there: the operator is reading history

    // Back at the live end: the session shrinks to its cap again.
    store.releaseHistory(id);
    s = session(id);
    expect(s.lines.length).toBe(LINE_CAP);
    expect(s.hasEarlier).toBe(true);
    expect(s.lines[s.lines.length - 1].text).toBe("ⓘ late 999");
  });

  it("records why a session ended and clears it when it runs again", () => {
    const id = newSessionId();
    store.applyEvent(ev(id, "status", { state: "idle", end_reason: "rate_limit", end_detail: "429 from provider, retry-after: 30" }));
    expect(session(id)).toMatchObject({ endReason: "rate_limit", endDetail: "429 from provider, retry-after: 30" });
    expect(session(id).endedAt).toBeGreaterThan(0);
    store.applyEvent(ev(id, "status", { state: "running" }));
    expect(session(id).endReason).toBeNull();
  });

  it("keeps every pending approval of a session and moves on as they are resolved", () => {
    const id = newSessionId();
    store.applyEvent(ev(id, "permission_request", { request_id: "r1", tool: "run_shell", reason: "destructive", rule_id: "destructive.rm", rule: "rm -rf", input: { command: "rm -rf /tmp/x" } }));
    store.applyEvent(ev(id, "permission_request", { request_id: "r2", tool: "http_request", reason: "out of scope", rule_id: "scope.host" }));
    store.applyEvent(ev(id, "permission_request", { request_id: "r2", tool: "http_request" })); // a redelivery does not double it
    expect(session(id).approvals?.map((a) => a.id)).toEqual(["r1", "r2"]);
    expect(session(id).approvals?.[0]).toMatchObject({ rule_id: "destructive.rm", rule: "rm -rf", input: { command: "rm -rf /tmp/x" } });
    expect(session(id).pending?.request_id).toBe("r2"); // the composer shows the latest, as before
    store.resolveApprovalLocal(id, "r2");
    expect(session(id).pending?.request_id).toBe("r1"); // …and falls back to the one still waiting
    store.applyEvent(ev(id, "permission_resolved", { request_id: "r1" }));
    expect(session(id).approvals).toEqual([]);
    expect(session(id).pending).toBeNull();
  });

  it("renders auto-answers as their own block and coalesces auto-approvals into one line", () => {
    const id = newSessionId();
    store.applyEvent(ev(id, "question_auto_answered", { question: "Which account?", answer: "Use svc-backup", source: "loot", category: "credentials" }));
    const auto = session(id).lines.find((l) => l.eventKind === "question_auto_answered")!;
    expect(auto.auto).toEqual({ question: "Which account?", answer: "Use svc-backup", source: "loot", category: "credentials" });
    expect(session(id).autoAnswered).toBe(1);
    for (const tool of ["run_shell", "http_request", "read_file"]) store.applyEvent(ev(id, "auto_approved", { tool, rule: "in scope" }));
    const approved = session(id).lines.filter((l) => l.eventKind === "auto_approved");
    expect(approved).toHaveLength(1);
    expect(approved[0]).toMatchObject({ count: 3, text: "Auto-approved 3 calls · latest: read_file (in scope)" });
    // Anything in between starts a new run.
    store.applyEvent(ev(id, "assistant_text", { text: "ok" }));
    store.applyEvent(ev(id, "auto_approved", { tool: "grep" }));
    expect(session(id).lines.filter((l) => l.eventKind === "auto_approved")).toHaveLength(2);
  });

  it("keeps the exit code and the truncation marker of a tool result", () => {
    const id = newSessionId();
    store.applyEvent(ev(id, "tool_result", { call_id: "x1", output: "boom", is_error: true, exit_code: 2, truncated: true, full_len: 90000, full_ref: "out-1" }));
    const line = session(id).lines.find((l) => l.callId === "x1")!;
    expect(line).toMatchObject({ exitCode: 2, isError: true, truncated: { fullLen: 90000, ref: "out-1" } });
  });

  it("routes pentest-level events without inventing a session", () => {
    const seen: string[] = [];
    const off = store.onPentestEvent((e) => seen.push(e.kind));
    const before = store.getSnapshot().length;
    store.applyEvent({ kind: "pipeline_idle", session_id: "", pentest_id: "p", idle_s: 600, reason: "all agents hit the step limit", seq: ++seq } as unknown as AgentEvent);
    store.applyEvent({ kind: "resync", session_id: "", pentest_id: "p", since: 5, seq: ++seq } as unknown as AgentEvent);
    off();
    expect(seen).toEqual(["pipeline_idle", "resync"]);
    expect(store.getSnapshot().length).toBe(before);
  });

  it("findAssistant skips a closed overseer so a second one can start", () => {
    const pid = `pt-${Date.now()}`;
    const first = newSessionId();
    store.addSession(first, "overseer", pid, null, null, null, "overseer", true);
    expect(store.findAssistant(pid, "overseer")).toBe(first);
    // Close it (archive/stop) — it must no longer count as "the overseer", so openOverseer creates a new one.
    store.closeSession(first);
    expect(store.findAssistant(pid, "overseer")).toBeNull();
    // A fresh overseer is found again.
    const second = newSessionId();
    store.addSession(second, "overseer", pid, null, null, null, "overseer", true);
    expect(store.findAssistant(pid, "overseer")).toBe(second);
  });

  it("notifies synchronously for a direct operator action", () => {
    const listener = vi.fn();
    const unsubscribe = store.subscribe(listener);
    const previous = store.autoFocusOn();
    try {
      store.setAutoFocus(true);
      expect(listener).toHaveBeenCalledTimes(1);
      expect(store.autoFocusOn()).toBe(true);
    } finally {
      unsubscribe();
      store.setAutoFocus(previous);
    }
  });
});
