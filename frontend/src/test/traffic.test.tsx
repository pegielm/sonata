import { afterEach, describe, expect, it, vi } from "vitest";
import {
  asTrafficItem, filterTraffic, parseHeaderOverrides, replayNeedsConfirm, replaySummary, statusBucket, statusLabel,
  statusTone, type ReplayResult, type TrafficItem,
} from "../traffic";
import { loadExchange, loadTraffic, replayExchange } from "../ws";

const item = (over: Partial<TrafficItem> = {}): TrafficItem => ({
  id: "ev-1", tool: "http_request", method: "GET", url: "http://app.test/a", status: 200, elapsed_ms: 12,
  started_at: "2026-01-01T00:00:00+00:00", response_bytes: 5, truncated: false, refused: false, reason: null,
  error: null, replay_of: null, findings: [], replayable: true, ...over,
});

describe("asTrafficItem", () => {
  it("fills defaults for a sparse row and drops rows without an id", () => {
    expect(asTrafficItem({ id: "ev-9", method: "post" })).toMatchObject({
      id: "ev-9", method: "POST", tool: "other", status: null, findings: [], replayable: false, refused: false,
    });
    expect(asTrafficItem({ method: "GET" })).toBeNull();
    expect(asTrafficItem(null)).toBeNull();
    expect(asTrafficItem({ id: "x", findings: ["f1", 3, null] })?.findings).toEqual(["f1"]);
  });
});

describe("status helpers", () => {
  it("buckets status codes and failures", () => {
    expect(statusBucket(item({ status: 204 }))).toBe("2xx");
    expect(statusBucket(item({ status: 302 }))).toBe("3xx");
    expect(statusBucket(item({ status: 429 }))).toBe("4xx");
    expect(statusBucket(item({ status: 503 }))).toBe("5xx");
    expect(statusBucket(item({ status: null, refused: true }))).toBe("failed");
  });

  it("labels and tones", () => {
    expect(statusLabel(item({ status: 404 }))).toBe("404");
    expect(statusLabel(item({ status: null, refused: true }))).toBe("refused");
    expect(statusLabel(item({ status: null, error: "timeout" }))).toBe("error");
    expect(statusTone(item({ status: 200 }))).toBe("success");
    expect(statusTone(item({ status: 401 }))).toBe("warning");
    expect(statusTone(item({ status: null, error: "x" }))).toBe("danger");
  });
});

describe("filterTraffic", () => {
  const rows = [
    item({ id: "ev-a", status: 200, url: "http://app.test/login", findings: ["f1"] }),
    item({ id: "ev-b", status: 500, url: "http://app.test/api", method: "POST" }),
    item({ id: "ev-c", status: null, refused: true, url: "http://other.test/" }),
  ];
  const all = { status: "all" as const, query: "", linkedOnly: false };

  it("filters by status bucket", () => {
    expect(filterTraffic(rows, { ...all, status: "5xx" }).map((r) => r.id)).toEqual(["ev-b"]);
    expect(filterTraffic(rows, { ...all, status: "failed" }).map((r) => r.id)).toEqual(["ev-c"]);
  });

  it("searches method, url and id, case-insensitively", () => {
    expect(filterTraffic(rows, { ...all, query: "post" }).map((r) => r.id)).toEqual(["ev-b"]);
    expect(filterTraffic(rows, { ...all, query: "LOGIN" }).map((r) => r.id)).toEqual(["ev-a"]);
    expect(filterTraffic(rows, { ...all, query: "ev-c" }).map((r) => r.id)).toEqual(["ev-c"]);
  });

  it("keeps only evidence cited by a finding", () => {
    expect(filterTraffic(rows, { ...all, linkedOnly: true }).map((r) => r.id)).toEqual(["ev-a"]);
  });
});

describe("replay helpers", () => {
  it("asks before replaying a state-changing method", () => {
    expect(replayNeedsConfirm("GET")).toBe(false);
    expect(replayNeedsConfirm("head")).toBe(false);
    expect(replayNeedsConfirm("POST")).toBe(true);
    expect(replayNeedsConfirm("DELETE")).toBe(true);
  });

  it("parses header overrides", () => {
    expect(parseHeaderOverrides("Authorization: Bearer x\n\n Cookie : a=b; c=d ")).toEqual({
      headers: { Authorization: "Bearer x", Cookie: "a=b; c=d" }, error: null,
    });
    expect(parseHeaderOverrides("").headers).toEqual({});
    expect(parseHeaderOverrides("not a header").error).toMatch(/Name: value/);
    expect(parseHeaderOverrides(": empty name").error).toBeTruthy();
  });

  const base: ReplayResult = {
    original: item({ status: 200 }),
    replay: { id: "ev-2", status: 200 },
    refused: false, reason: null, error: null, dropped_headers: [], pacing_note: "",
    comparison: { status_same: true, body_same: true, size_delta: 0 },
  };

  it("summarises the comparison", () => {
    expect(replaySummary(base)).toBe("Same status (200). Identical response body.");
    expect(replaySummary({
      ...base, replay: { id: "ev-2", status: 401 }, dropped_headers: ["Cookie"],
      comparison: { status_same: false, body_same: false, size_delta: -12 },
    })).toBe("Status changed: 200 → 401. Response body differs (-12 bytes). Not re-sent (stored redacted): Cookie.");
    expect(replaySummary({ ...base, refused: true, reason: "host not in scope" })).toBe("Not sent: host not in scope.");
    expect(replaySummary({ ...base, replay: { id: null, status: null }, error: "timeout" })).toBe("Replay failed: timeout.");
  });
});

describe("traffic API client", () => {
  const json = (body: unknown, ok = true, status = 200) =>
    ({ ok, status, json: async () => body, headers: new Headers() }) as unknown as Response;
  afterEach(() => vi.unstubAllGlobals());

  it("loads and normalises the list", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => json({ items: [{ id: "ev-1", method: "get", status: 200 }, { nope: 1 }], total: 7 })));
    const res = await loadTraffic("p1");
    expect(res?.total).toBe(7);
    expect(res?.items.map((i) => i.id)).toEqual(["ev-1"]);
    vi.stubGlobal("fetch", vi.fn(async () => json({ detail: "x" }, false, 404)));
    expect(await loadTraffic("p1")).toBeNull();
  });

  it("loads one exchange", async () => {
    vi.stubGlobal("fetch", vi.fn(async (url: string) => {
      expect(url).toBe("/api/pentests/p1/traffic/ev-1");
      return json({ id: "ev-1", request: "GET / HTTP/1.1", response: "HTTP/1.1 200 OK", intact: true, redirects: ["http://a/"] });
    }));
    expect(await loadExchange("p1", "ev-1")).toMatchObject({ request: "GET / HTTP/1.1", intact: true, redirects: ["http://a/"] });
  });

  it("sends confirm + overrides and surfaces the backend's refusal", async () => {
    const bodies: unknown[] = [];
    vi.stubGlobal("fetch", vi.fn(async (_url: string, init?: RequestInit) => {
      bodies.push(JSON.parse(String(init?.body)));
      return json({ detail: "POST changes state on the target; confirm the replay" }, false, 409);
    }));
    const res = await replayExchange("p1", "ev-1", { confirm: false, headers: { Authorization: "Bearer y" } });
    expect(res).toEqual({ failed: "POST changes state on the target; confirm the replay" });
    expect(bodies[0]).toEqual({ confirm: false, headers: { Authorization: "Bearer y" } });
    await replayExchange("p1", "ev-1", { confirm: true });
    expect(bodies[1]).toEqual({ confirm: true }); // no empty headers object
  });
});

describe("TrafficView", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("lists recorded exchanges and opens one with its request and response", async () => {
    const { render, screen, fireEvent, waitFor } = await import("@testing-library/react");
    const { store } = await import("../store");
    const { TrafficView } = await import("../components/TrafficView");
    const json = (body: unknown) => ({ ok: true, status: 200, json: async () => body, headers: new Headers() }) as unknown as Response;
    vi.stubGlobal("fetch", vi.fn(async (url: string) => {
      if (url.endsWith("/traffic")) {
        return json({ items: [
          { id: "ev-1", tool: "http_request", method: "GET", url: "http://app.test/login", status: 200, replayable: true, findings: ["f1"] },
          { id: "ev-2", tool: "http_request", method: "POST", url: "http://app.test/api", status: 500, replayable: true, findings: [] },
        ], total: 2 });
      }
      if (url.endsWith("/traffic/ev-1")) {
        return json({ id: "ev-1", method: "GET", url: "http://app.test/login", status: 200, request: "GET /login HTTP/1.1",
          response: "HTTP/1.1 200 OK\n\nwelcome", intact: true, replayable: true, findings: ["f1"] });
      }
      return json([]);
    }));
    store.setPentests([{ id: "tp1", name: "traffic" } as never]);
    store.setActivePentest("tp1");
    render(<TrafficView />);
    await waitFor(() => expect(screen.getByText("2 exchanges")).toBeInTheDocument());
    fireEvent.click(screen.getByRole("button", { name: "5xx" }));
    await waitFor(() => expect(screen.getByText(/1 of 2 exchanges/)).toBeInTheDocument());
    fireEvent.click(screen.getByRole("button", { name: "All" }));
    fireEvent.click(screen.getByText("GET", { selector: "*" }));
    await waitFor(() => expect(screen.getByText(/welcome/)).toBeInTheDocument());
    expect(screen.getByText("Intact")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Replay" })).toBeEnabled();
  });
});
