import { afterEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, render } from "@testing-library/react";
import type { AgentEvent, DataEntry, Line, Session, SessionKind } from "../types";
import { store } from "../store";
import { createDataEntry, invalidateGets, loadLoot, updateDataEntry } from "../ws";
import { renderWindow, sentMessage, shouldAutoPage, TerminalBody } from "../components/TerminalBody";

// Regression tests for three rendering and state-update paths:
//  1. conversation output not rendering (the render window returned the in-place `lines` array itself);
//  2. the conversation scrolling up after a message was sent;
//  3. a new Pentest data row not appearing until a reload.

let seq = 9_000_000;
let n = 0;
const ev = (session_id: string, kind: AgentEvent["kind"], rest: Record<string, unknown> = {}) =>
  ({ session_id, kind, seq: ++seq, ts: seq, ...rest }) as unknown as AgentEvent;
const session = (id: string): Session => store.getSnapshot().find((s) => s.id === id)!;
const newSession = (kind: SessionKind) => {
  const id = `regress-${kind}-${++n}`;
  store.addSession(id, id, "p-regress", null, null, null, kind, true);
  return id;
};

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  invalidateGets();
});

describe("1. every append reaches the screen", () => {
  it("gives the renderer a new window (identity and length) after each append — short and long transcripts", () => {
    const lines: Line[] = [{ id: 1, tone: "out", text: "a" }];
    const first = renderWindow(lines, null);
    expect(first).not.toBe(lines); // never the in-place array itself
    lines.push({ id: 2, tone: "out", text: "b" }); // appended in place, like the store does
    const second = renderWindow(lines, null);
    expect(second).not.toBe(first);
    expect(second).toHaveLength(2);
    const long: Line[] = Array.from({ length: 700 }, (_, i) => ({ id: i + 1, tone: "out", text: `l${i}` }));
    expect(renderWindow(long, null, 600).map((l) => l.id)).toEqual(long.slice(-600).map((l) => l.id));
    expect(renderWindow(long, 100, 600)[0].id).toBe(1); // a window around an early line starts at the top
    expect(renderWindow(long, 350, 600).map((l) => l.id)).toContain(350);
    expect(renderWindow(long, 99999, 600)).toHaveLength(600); // unknown anchor → the tail
  });

  for (const kind of ["agent", "setup", "chat", "overseer"] as const) {
    it(`renders streamed output of a ${kind} session without any other interaction`, () => {
      const id = newSession(kind);
      const view = render(<TerminalBody s={session(id)} />);
      const before = session(id);
      act(() => {
        store.applyEvents([ev(id, "assistant_text", { text: "I changed the target to " }), ev(id, "assistant_text", { text: "https://shop.test" })]);
      });
      const after = session(id);
      // The selector output changes identity and revision, and the lines grew…
      expect(after).not.toBe(before);
      expect(after.linesRev).toBeGreaterThan(before.linesRev ?? 0);
      expect(after.lines.length).toBeGreaterThan(1);
      // …and a re-render with that snapshot shows the text (not only after "Next error").
      view.rerender(<TerminalBody s={after} />);
      expect(view.container.textContent).toContain("I changed the target to https://shop.test");
      act(() => {
        store.applyEvent(ev(id, "setup_update", { pentest_id: "p-regress", patch: {}, reason: "set the target" }));
        store.applyEvent(ev(id, "tool_call", { name: "run_shell", call_id: `c-${id}`, input: { command: "id" } }));
        store.applyEvent(ev(id, "tool_result", { call_id: `c-${id}`, output: "uid=0(root)" }));
      });
      view.rerender(<TerminalBody s={session(id)} />);
      expect(view.container.textContent).toContain("Configuration updated: set the target");
      expect(view.container.textContent).toContain("run_shell");
      expect(view.container.textContent).toContain("uid=0(root)");
    });
  }
});

describe("2. the conversation stays where it should", () => {
  it("returns to the live end when the operator sends a message, and only then", () => {
    const lines: Line[] = [{ id: 1, tone: "out", text: "hello" }];
    expect(sentMessage(lines, null)).toBeNull(); // agent output never forces a jump
    lines.push({ id: 2, tone: "user", text: "› do it" });
    expect(sentMessage(lines, null)).toBe(2);
    expect(sentMessage(lines, 2)).toBeNull(); // already handled: later renders do not jump again
    lines.push({ id: 3, tone: "out", text: "ok" });
    expect(sentMessage(lines, 2)).toBeNull();
    lines.push({ id: 4, tone: "user", text: "› again" });
    expect(sentMessage(lines, 2)).toBe(4);
  });

  it("pages older messages in only for a real scroll to the top of a long list", () => {
    const top = { scrollTop: 0, scrollHeight: 4000, clientHeight: 500, userScrolled: true, hasEarlier: true, busy: false };
    expect(shouldAutoPage(top)).toBe(true);
    expect(shouldAutoPage({ ...top, userScrolled: false })).toBe(false); // a programmatic scroll (pin to bottom, jump)
    expect(shouldAutoPage({ ...top, scrollHeight: 520 })).toBe(false); // a short list is always "at the top"
    expect(shouldAutoPage({ ...top, scrollHeight: 0, clientHeight: 0 })).toBe(false); // nothing rendered yet
    expect(shouldAutoPage({ ...top, hasEarlier: false })).toBe(false);
    expect(shouldAutoPage({ ...top, busy: true })).toBe(false);
    expect(shouldAutoPage({ ...top, scrollTop: 400 })).toBe(false);
  });

  it("pins to the bottom on send and keeps a scrolled-up reader in place on append", () => {
    const id = newSession("agent");
    act(() => store.applyEvents(Array.from({ length: 30 }, (_, i) => ev(id, "note", { message: `line ${i}` }))));
    const view = render(<TerminalBody s={session(id)} />);
    const body = view.container.querySelector(".term-body") as HTMLDivElement;
    // jsdom has no layout: give the scroller a size so scroll positions mean something.
    Object.defineProperty(body, "scrollHeight", { configurable: true, get: () => 3000 });
    Object.defineProperty(body, "clientHeight", { configurable: true, get: () => 400 });

    // The operator scrolled up to read.
    body.scrollTop = 1200;
    body.dispatchEvent(new Event("wheel", { bubbles: true }));
    body.dispatchEvent(new Event("scroll"));
    act(() => store.applyEvent(ev(id, "assistant_text", { text: "more output" })));
    view.rerender(<TerminalBody s={session(id)} />);
    expect(body.scrollTop).toBe(1200); // appended output does not move them

    // They send a message: the view goes to the live end, not to the top.
    act(() => store.addUserLine(id, "continue"));
    view.rerender(<TerminalBody s={session(id)} />);
    expect(body.scrollTop).toBe(3000);
    // …and stays pinned as the answer streams in.
    Object.defineProperty(body, "scrollHeight", { configurable: true, get: () => 3600 });
    act(() => store.applyEvent(ev(id, "assistant_text", { text: "on it" })));
    view.rerender(<TerminalBody s={session(id)} />);
    expect(body.scrollTop).toBe(3600);
  });
});

describe("3. a mutation shows at once", () => {
  const pid = "p-data-regress";
  const rows = () => store.getDataSnapshot().byPentest[pid] ?? [];
  const json = (body: unknown, ok = true) => ({ ok, status: ok ? 200 : 500, json: async () => body, headers: new Headers() }) as unknown as Response;

  it("files a row under the pentest it was written for, even though the backend's rows carry no pentest id", () => {
    store.setData(pid, []);
    store.upsertDataLocal({ id: "d1", kind: "note", title: "from the API" } as DataEntry, pid);
    expect(rows().map((r) => r.id)).toEqual(["d1"]);
    expect(store.getDataSnapshot().byPentest._unscoped ?? []).toEqual([]);
    // An agent's live "data" event takes the same path.
    const sid = newSession("agent");
    store.applyEvent(ev(sid, "data", { pentest_id: pid, entry: { id: "d2", kind: "endpoint", title: "POST /login" } }));
    expect(rows().map((r) => r.id).sort()).toEqual(["d1", "d2"]);
  });

  it("inserts a new row optimistically, then swaps in the stored one", async () => {
    store.setData(pid, []);
    let release!: (r: Response) => void;
    vi.stubGlobal("fetch", vi.fn(() => new Promise<Response>((resolve) => { release = resolve; })));
    const shown: string[] = [];
    const pending = createDataEntry(pid, { kind: "note", title: "New note", body: "text" }, (id) => shown.push(id));
    // Before the backend answers the row is already listed (and the view was told which one to select).
    expect(rows()).toHaveLength(1);
    expect(rows()[0]).toMatchObject({ title: "New note", kind: "note" });
    expect(shown).toEqual([rows()[0].id]);
    release(json({ id: "real-1", kind: "note", title: "New note", body: "text" }));
    const stored = await pending;
    expect(stored?.id).toBe("real-1");
    expect(rows().map((r) => r.id)).toEqual(["real-1"]); // no leftover temporary row, no duplicate
    expect(shown[1]).toBe("real-1");

    // An update lands on the same row (it is not filed under "_unscoped").
    vi.stubGlobal("fetch", vi.fn(async () => json({ id: "real-1", kind: "note", title: "Renamed" })));
    await updateDataEntry(pid, "real-1", { title: "Renamed" });
    expect(rows()).toHaveLength(1);
    expect(rows()[0].title).toBe("Renamed");
  });

  it("takes the optimistic row out again when the create fails", async () => {
    store.setData(pid, []);
    vi.stubGlobal("fetch", vi.fn(async () => json({ detail: "nope" }, false)));
    expect(await createDataEntry(pid, { kind: "note", title: "x" })).toBeNull();
    expect(rows()).toEqual([]);
    vi.stubGlobal("fetch", vi.fn(async () => { throw new Error("offline"); }));
    expect(await createDataEntry(pid, { kind: "note", title: "x" })).toBeNull();
    expect(rows()).toEqual([]);
  });

  it("never serves a shared GET from before a mutation", async () => {
    const calls: string[] = [];
    let loot = [{ id: "l1", kind: "flag", title: "one" }];
    vi.stubGlobal("fetch", vi.fn(async (url: string, init?: RequestInit) => {
      calls.push(`${init?.method ?? "GET"} ${url}`);
      if (init?.method === "POST") {
        loot = [...loot, { id: "l2", kind: "flag", title: "two" }];
        return json({ id: "x", kind: "note", title: "t" });
      }
      return json(loot);
    }));
    expect(await loadLoot(pid)).toHaveLength(1);
    expect(await loadLoot(pid)).toHaveLength(1);
    expect(calls.filter((c) => c.startsWith("GET"))).toHaveLength(1); // two readers, one request
    await createDataEntry(pid, { kind: "note", title: "t" }); // any mutation
    expect(await loadLoot(pid)).toHaveLength(2); // a read after it is a NEW request with the new state
    expect(calls.filter((c) => c.startsWith("GET"))).toHaveLength(2);
  });
});
