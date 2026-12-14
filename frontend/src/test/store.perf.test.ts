import { describe, expect, it } from "vitest";
import type { AgentEvent } from "../types";
import { store } from "../store";

// A timing check, not a micro-benchmark: a synthetic 15k-event run (10 agents, mixed text / tool calls /
// results) is (a) replayed in one go, the way hydration does, and (b) streamed live in frames, with React
// reading the snapshot between frames — the path that must not copy a session's whole `lines` array every
// frame. The numbers are printed; the assertions only guard against a regression to quadratic cost.

const AGENTS = 10;
const EVENTS = 15_000;
let seq = 5_000_000;

function fixture(prefix: string, agents = AGENTS): AgentEvent[] {
  const events: AgentEvent[] = [];
  for (let i = 0; i < EVENTS; i++) {
    const session_id = `${prefix}-${i % agents}`;
    const step = Math.floor(i / agents) % 4;
    const base = { session_id, seq: ++seq, ts: 1_700_000_000 + i };
    if (step === 0) events.push({ ...base, kind: "assistant_text", text: `Looking at endpoint ${i}.\n` });
    else if (step === 1) events.push({ ...base, kind: "tool_call", name: "run_shell", call_id: `c${i}`, input: { command: `curl -s https://t.test/${i}` } });
    else if (step === 2) events.push({ ...base, kind: "tool_result", call_id: `c${i - agents}`, output: `HTTP/1.1 200 OK\nline ${i}\n`.repeat(4) });
    else events.push({ ...base, kind: "thinking", text: `considering ${i}\n` });
  }
  return events;
}

const linesOf = (prefix: string) =>
  store.getSnapshot().filter((s) => s.id.startsWith(`${prefix}-`)).reduce((n, s) => n + s.lines.length, 0);

describe("store throughput (15k events, 10 agents)", () => {
  it("replays a transcript in one pass", () => {
    const events = fixture("perf-replay");
    const t0 = performance.now();
    store.beginReplay();
    for (const ev of events) store.applyEvent(ev, true);
    store.endReplay();
    const ms = performance.now() - t0;
    console.log(`[perf] replay of ${EVENTS} events: ${ms.toFixed(1)} ms, ${linesOf("perf-replay")} lines kept`);
    expect(linesOf("perf-replay")).toBeGreaterThan(0);
    expect(ms).toBeLessThan(3000);
  });

  for (const [label, prefix, agents] of [["10 agents", "perf-live", AGENTS], ["one long session", "perf-one", 1]] as const)
  it(`streams live in frames without paying for the whole transcript each frame (${label})`, () => {
    const events = fixture(prefix, agents);
    const FRAME = 50;
    const frameMs: number[] = [];
    const t0 = performance.now();
    for (let i = 0; i < events.length; i += FRAME) {
      const f0 = performance.now();
      store.applyEvents(events.slice(i, i + FRAME));
      store.getSnapshot(); // React reads the snapshot once per frame
      frameMs.push(performance.now() - f0);
    }
    const ms = performance.now() - t0;
    const tenth = Math.floor(frameMs.length / 10);
    const mean = (xs: number[]) => xs.reduce((a, b) => a + b, 0) / xs.length;
    const first = mean(frameMs.slice(0, tenth));
    const last = mean(frameMs.slice(-tenth));
    console.log(
      `[perf] live stream (${label}) of ${EVENTS} events in ${frameMs.length} frames: ${ms.toFixed(1)} ms total, ` +
      `${first.toFixed(3)} ms/frame at the start, ${last.toFixed(3)} ms/frame at the end (x${(last / first).toFixed(1)})`,
    );
    expect(ms).toBeLessThan(5000);
  });
});
