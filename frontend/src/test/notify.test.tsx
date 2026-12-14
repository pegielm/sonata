import { afterEach, describe, expect, it, vi } from "vitest";
import {
  NOTIFY_EVENTS, delayError, missingUrl, notifyFormFrom, notifyPatch, webhookUrlError,
} from "../notifySettings";
import { saveSettings, testNotification } from "../ws";

describe("notify form", () => {
  it("defaults when nothing is stored", () => {
    const f = notifyFormFrom(null);
    expect(f).toMatchObject({ enabled: false, url: "", clearUrl: false, format: "json", minSeverity: "high", delay: "30" });
    expect(f.events).toEqual(NOTIFY_EVENTS.map((e) => e.value));
  });

  it("reads stored settings and drops unknown values", () => {
    const f = notifyFormFrom({
      enabled: true, format: "discord", min_severity: "medium", events: ["approval", "bogus" as never], delay_s: 5,
      url_set: true, url_hint: "https://h.test/…",
    });
    expect(f).toMatchObject({ enabled: true, format: "discord", minSeverity: "medium", events: ["approval"], delay: "5" });
    expect(notifyFormFrom({ format: "teams" as never, min_severity: "urgent" as never })).toMatchObject({ format: "json", minSeverity: "high" });
  });

  it("validates the webhook URL like the backend", () => {
    expect(webhookUrlError("")).toBeNull();
    expect(webhookUrlError("https://hooks.example.test/a/b")).toBeNull();
    expect(webhookUrlError("hooks.example.test")).toMatch(/full/);
    expect(webhookUrlError("ftp://x.test/")).toMatch(/http/);
    expect(webhookUrlError("https://u:p@x.test/")).toMatch(/credentials/);
  });

  it("validates the delay", () => {
    expect(delayError("0")).toBeNull();
    expect(delayError("30")).toBeNull();
    for (const bad of ["", "-1", "abc", "4000"]) expect(delayError(bad)).toBeTruthy();
  });

  it("builds the PUT patch: blank url keeps, clear removes, new url replaces", () => {
    const base = notifyFormFrom({ url_set: true });
    expect(notifyPatch(base)).not.toHaveProperty("url");
    expect(notifyPatch({ ...base, clearUrl: true })?.url).toBe("");
    expect(notifyPatch({ ...base, url: " https://h.test/x " })?.url).toBe("https://h.test/x");
    expect(notifyPatch({ ...base, url: "nope" })).toBeNull();
    expect(notifyPatch({ ...base, delay: "x" })).toBeNull();
    // events go out in a stable order whatever order they were ticked in
    expect(notifyPatch({ ...base, events: ["question", "finding"] })?.events).toEqual(["finding", "question"]);
  });

  it("warns when enabled without any URL", () => {
    const on = { ...notifyFormFrom(null), enabled: true };
    expect(missingUrl(on, null)).toBe(true);
    expect(missingUrl({ ...on, url: "https://h.test/" }, null)).toBe(false);
    expect(missingUrl(on, { url_set: true })).toBe(false);
    expect(missingUrl({ ...on, clearUrl: true }, { url_set: true })).toBe(true);
    expect(missingUrl({ ...on, enabled: false }, null)).toBe(false);
  });
});

describe("notify API client", () => {
  const json = (body: unknown, ok = true, status = 200) =>
    ({ ok, status, json: async () => body, headers: new Headers() }) as unknown as Response;
  afterEach(() => vi.unstubAllGlobals());

  it("saves the notify patch under settings", async () => {
    const sent: unknown[] = [];
    vi.stubGlobal("fetch", vi.fn(async (_url: string, init?: RequestInit) => {
      sent.push(JSON.parse(String(init?.body)));
      return json({ tier_count: 2, tiers: {}, notify: { enabled: true, url_set: true } });
    }));
    expect(await saveSettings({ notify: { enabled: true, url: "https://h.test/x" } })).toBe(true);
    expect(sent[0]).toEqual({ notify: { enabled: true, url: "https://h.test/x" } });
  });

  it("reports the test result", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => json({ ok: true, status: 204 })));
    expect(await testNotification()).toEqual({ ok: true, status: 204, error: undefined });
    vi.stubGlobal("fetch", vi.fn(async () => json({ ok: false, error: "ConnectError" })));
    expect(await testNotification()).toMatchObject({ ok: false, error: "ConnectError" });
    vi.stubGlobal("fetch", vi.fn(async () => { throw new Error("offline"); }));
    expect((await testNotification()).ok).toBe(false);
  });
});
