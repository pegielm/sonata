import { describe, expect, it } from "vitest";
import {
  appendTargetsToScope,
  cleanTargets,
  isValidTarget,
  missingScopeTargets,
  parseTargetList,
  targetToScopeEntry,
} from "../components/TargetsEditor";
import { lootKindCounts } from "../components/LootView";
import { policyFormFrom, policyFormPayload } from "../components/PentestPolicyFields";
import { formatAgo } from "../components/pipeline";
import type { Loot } from "../types";

describe("target list parse / clean / validate", () => {
  it("splits on newlines and commas, trimming, dropping blanks and repeats", () => {
    expect(parseTargetList("a.example.com\n b.example.com , a.example.com\n\n")).toEqual([
      "a.example.com",
      "b.example.com",
    ]);
  });
  it("cleanTargets keeps order and de-dupes non-empty rows", () => {
    expect(cleanTargets(["", " x ", "y", "x", "  "])).toEqual(["x", "y"]);
    expect(cleanTargets([""])).toEqual([]);
  });
  it("validates loosely: non-empty and no spaces", () => {
    expect(isValidTarget("app.example.com:8443")).toBe(true);
    expect(isValidTarget("https://x/y")).toBe(true);
    expect(isValidTarget("")).toBe(false);
    expect(isValidTarget("  ")).toBe(false);
    expect(isValidTarget("has space")).toBe(false);
  });
});

describe("scope-append suggestion", () => {
  it("reduces a target to its host[:port] scope entry", () => {
    expect(targetToScopeEntry("https://app.example.com:8443/login?x=1")).toBe("app.example.com:8443");
    expect(targetToScopeEntry("  host.internal  ")).toBe("host.internal");
    expect(targetToScopeEntry("http://10.0.0.1")).toBe("10.0.0.1");
  });
  it("lists only targets the scope does not already contain (case-insensitive)", () => {
    const scope = "In scope:\napp.example.com:8443\n";
    const targets = ["https://APP.example.com:8443", "https://api.example.com", "api.example.com"];
    expect(missingScopeTargets(scope, targets)).toEqual(["api.example.com"]);
  });
  it("appends missing entries as host:port lines, and is a no-op when nothing is missing", () => {
    const scope = "app.example.com:8443";
    expect(appendTargetsToScope(scope, ["https://app.example.com:8443", "https://api.example.com/x"]))
      .toBe("app.example.com:8443\napi.example.com");
    expect(appendTargetsToScope(scope, ["app.example.com:8443"])).toBe(scope);
    expect(appendTargetsToScope("", ["a.test", "b.test"])).toBe("a.test\nb.test");
  });
});

describe("loot kind counts", () => {
  it("counts per kind plus the total", () => {
    const rows = [
      { kind: "credential" }, { kind: "credential" }, { kind: "flag" }, { kind: "host-fact" },
    ] as Loot[];
    expect(lootKindCounts(rows)).toEqual({ credential: 2, secret: 0, flag: 1, "host-fact": 1, total: 4 });
    expect(lootKindCounts([])).toEqual({ credential: 0, secret: 0, flag: 0, "host-fact": 0, total: 0 });
  });
});

describe("relative time", () => {
  it("formats recent timestamps", () => {
    const now = Date.parse("2026-01-01T12:00:00Z");
    expect(formatAgo(now / 1000, now)).toBe("just now");
    expect(formatAgo(now / 1000 - 120, now)).toBe("2 min ago");
    expect(formatAgo(now / 1000 - 3 * 3600, now)).toBe("3 h ago");
    expect(formatAgo(now / 1000 - 2 * 86400, now)).toBe("2 d ago");
    expect(formatAgo(null, now)).toBe("");
  });
});

describe("policy form: new autonomy / limit fields", () => {
  it("reads and writes http_write_policy, max_turns and auto_approve_out_of_scope", () => {
    const form = policyFormFrom({
      http_write_policy: "always-ask",
      max_turns: 40,
      auto_approve_risky: true,
      auto_approve_out_of_scope: true,
    });
    expect(form.httpWritePolicy).toBe("always-ask");
    expect(form.maxTurns).toBe("40");
    expect(form.autoApproveOutOfScope).toBe(true);

    const payload = policyFormPayload(form, { autonomy: true, gapFill: true, strict: true }) as Record<string, unknown>;
    expect(payload.http_write_policy).toBe("always-ask");
    expect(payload.max_turns).toBe(40);
    expect(payload.auto_approve_out_of_scope).toBe(true);
  });
  it("persists out-of-scope auto-approval independently of the risky override", () => {
    const form = policyFormFrom({ auto_approve_risky: false, auto_approve_out_of_scope: true });
    const payload = policyFormPayload(form, { autonomy: true, gapFill: true, strict: true }) as Record<string, unknown>;
    expect(payload.auto_approve_out_of_scope).toBe(true); // decoupled: the two gates are independent
    expect(payload.auto_approve_risky).toBe(false);
  });
  it("defaults http_write_policy to in-scope and leaves max_turns unset when absent", () => {
    const form = policyFormFrom({});
    expect(form.httpWritePolicy).toBe("in-scope");
    expect(form.maxTurns).toBe("");
    const payload = policyFormPayload(form, { autonomy: true, gapFill: true, strict: true }) as Record<string, unknown>;
    expect(payload.http_write_policy).toBe("in-scope");
    expect(payload.max_turns).toBe(null);
  });
});
