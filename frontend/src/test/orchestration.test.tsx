import { describe, expect, it } from "vitest";
import {
  formatAgo,
  formatCost,
  formatMinutes,
  formatTokens,
  lineageSet,
  parseOptionalNumber,
  parsePriceRows,
  parseTags,
  pipelineStages,
  priceRows,
  skepticEnabled,
} from "../components/pipeline";
import {
  policyCapsFrom,
  policyFormFrom,
  policyFormPayload,
  validatePolicyForm,
} from "../components/PentestPolicyFields";
import { autonomyChanges, autonomyLevel, hostRuntimes } from "../components/AutonomyControl";
import { retestBadge, retestMessage, skepticBadge, skepticSummary } from "../components/VulnsView";
import type { Pentest } from "../types";
import { buildPentestPayload } from "../ws";

describe("formatTokens / formatCost / formatMinutes", () => {
  it("abbreviates token counts", () => {
    expect(formatTokens(0)).toBe("0");
    expect(formatTokens(950)).toBe("950");
    expect(formatTokens(1000)).toBe("1K");
    expect(formatTokens(12_340)).toBe("12.3K");
    expect(formatTokens(123_456)).toBe("123K");
    expect(formatTokens(999_950)).toBe("1M");
    expect(formatTokens(1_250_000)).toBe("1.25M");
    expect(formatTokens(3_400_000_000)).toBe("3.4B");
  });

  it("shows a dash for a missing count", () => {
    for (const bad of [null, undefined, NaN, -1]) expect(formatTokens(bad)).toBe("—");
  });

  it("formats a cost, and never invents one", () => {
    expect(formatCost(null)).toBe("—");
    expect(formatCost(undefined)).toBe("—");
    expect(formatCost(0)).toBe("$0.00");
    expect(formatCost(0.0042)).toBe("$0.0042");
    expect(formatCost(1.234)).toBe("$1.23");
    expect(formatCost(1234.5)).toBe("$1,234.50");
  });

  it("formats minutes and relative times", () => {
    expect(formatMinutes(45.9)).toBe("45 min");
    expect(formatMinutes(125)).toBe("2 h 05 min");
    expect(formatMinutes(null)).toBe("—");
    const now = Date.UTC(2026, 0, 1, 12, 0, 0);
    expect(formatAgo(now / 1000 - 30, now)).toBe("just now");
    expect(formatAgo(now / 1000 - 300, now)).toBe("5 min ago");
    expect(formatAgo(now - 3 * 3600_000, now)).toBe("3 h ago"); // epoch milliseconds
    expect(formatAgo(new Date(now - 2 * 86400_000).toISOString(), now)).toBe("2 d ago");
    expect(formatAgo("not a date", now)).toBe("");
    expect(formatAgo(null, now)).toBe("");
  });
});

describe("skeptic stage", () => {
  it("resolves the mode default and honours an explicit setting", () => {
    expect(skepticEnabled("pentest", null)).toBe(false); // optional: off unless turned on
    expect(skepticEnabled(undefined, undefined)).toBe(false);
    expect(skepticEnabled("pentest", true)).toBe(true);
    expect(skepticEnabled("pentest", false)).toBe(false);
    expect(skepticEnabled("bugbounty", null)).toBe(false);
    expect(skepticEnabled("bugbounty", true)).toBe(true);
    expect(skepticEnabled("ctf", true)).toBe(false);
    expect(skepticEnabled("ctf", null)).toBe(false);
  });

  it("places the skeptic between analysis and validation", () => {
    const keys = (p: Partial<Pentest>) => pipelineStages(p).map((s) => s.key);
    expect(keys({ mode: "pentest", skeptic: true })).toEqual(["recon", "planning", "analysis", "skeptic", "validation", "reporting"]);
    expect(keys({ mode: "pentest" })).toEqual(["recon", "planning", "analysis", "validation", "reporting"]); // optional: off by default
    expect(keys({ mode: "pentest", skeptic: false })).toEqual(["recon", "planning", "analysis", "validation", "reporting"]);
    expect(keys({ mode: "bugbounty" })).toEqual(["recon", "planning", "hunting", "validation", "reporting"]);
    expect(keys({ mode: "bugbounty", skeptic: true })).toEqual(["recon", "planning", "hunting", "skeptic", "validation", "reporting"]);
    expect(keys({ mode: "ctf", skeptic: true })).toEqual(["recon", "coordinate", "solve"]);
  });

  it("puts the retester in the validation stage", () => {
    for (const mode of ["pentest", "bugbounty"]) {
      const validation = pipelineStages({ mode }).find((s) => s.key === "validation");
      expect(validation?.roles).toEqual(["validator", "retester"]);
    }
  });
});

describe("parseOptionalNumber", () => {
  it("treats blank as unset", () => {
    expect(parseOptionalNumber("")).toEqual({});
    expect(parseOptionalNumber("   ")).toEqual({});
  });

  it("parses and applies the rule", () => {
    expect(parseOptionalNumber(" 12 ", { integer: true, min: 1 })).toEqual({ value: 12 });
    expect(parseOptionalNumber("0.5", { min: 0 })).toEqual({ value: 0.5 });
    expect(parseOptionalNumber("1.5", { integer: true }).error).toBeTruthy();
    expect(parseOptionalNumber("0", { integer: true, min: 1 }).error).toBeTruthy();
    expect(parseOptionalNumber("0", { exclusiveMin: 0 }).error).toBeTruthy();
    expect(parseOptionalNumber("11", { max: 10 }).error).toBeTruthy();
    for (const bad of ["abc", "1e3", "12px", "--1", "."]) expect(parseOptionalNumber(bad).error).toBeTruthy();
  });
});

describe("policy form", () => {
  const caps = { autonomy: true, gapFill: true, strict: true };

  it("validates the numeric fields", () => {
    const base = policyFormFrom();
    expect(validatePolicyForm(base)).toEqual({});
    expect(validatePolicyForm({ ...base, maxAgents: "0" }).maxAgents).toBeTruthy();
    expect(validatePolicyForm({ ...base, maxConcurrent: "2.5" }).maxConcurrent).toBeTruthy();
    expect(validatePolicyForm({ ...base, spawnDelay: "-1" }).spawnDelay).toBeTruthy();
    expect(validatePolicyForm({ ...base, spawnDelay: "0" })).toEqual({});
    expect(validatePolicyForm({ ...base, timeBudget: "0" }).timeBudget).toBeTruthy();
    expect(validatePolicyForm({ ...base, stallTimeout: "x" }).stallTimeout).toBeTruthy();
  });

  it("clears blank limits and maps Default to unset", () => {
    const payload = policyFormPayload({ ...policyFormFrom(), tokenBudget: "500000", skeptic: "off" }, caps);
    expect(payload).toMatchObject({
      max_agents: null,
      max_concurrent: null,
      spawn_delay_s: null,
      token_budget: 500000,
      agent_token_budget: null,
      time_budget_min: null,
      skeptic: false,
      gap_fill: null,
      autonomy: "supervised",
      auto_proceed: false,
      standing_instructions: null,
      watchdog: null,
      stall_timeout_s: null,
      auto_launch_cap: null,
      auto_approve_risky: false,
      sandbox_strict: false,
    });
  });

  it("round-trips a pentest", () => {
    const p: Partial<Pentest> = {
      max_agents: 6,
      spawn_delay_s: 1.5,
      skeptic: true,
      gap_fill: false,
      autonomy: "autonomous",
      standing_instructions: "Stay on staging.",
      watchdog: true,
      stall_timeout_s: 300,
      auto_approve_risky: true,
      sandbox_strict: true,
    };
    expect(policyFormPayload(policyFormFrom(p), caps)).toMatchObject({ ...p, auto_proceed: true, token_budget: null });
  });

  it("leaves out fields the backend does not have", () => {
    const none = { autonomy: false, gapFill: false, strict: false };
    // a pentest created before these fields existed still gets every control (missing = default)
    expect(policyCapsFrom([{ id: "p1", name: "old" }])).toEqual(caps);
    const payload = policyFormPayload(policyFormFrom(), none);
    for (const key of ["autonomy", "auto_proceed", "standing_instructions", "watchdog", "stall_timeout_s", "auto_approve_risky", "gap_fill", "sandbox_strict"]) {
      expect(payload).not.toHaveProperty(key);
    }
    expect(policyCapsFrom([{ id: "p1", name: "new", autonomy: "supervised", gap_fill: true, sandbox_strict: false }])).toEqual(caps);
    expect(policyCapsFrom([])).toEqual(caps);
  });

  it("carries the new fields through a pentest save, dropping cleared ones", () => {
    const current: Pentest = { id: "p1", name: "acme", skeptic: false, token_budget: 1000, autonomy: "assisted", max_agents: 4 };
    const body = buildPentestPayload(current, { token_budget: null, standing_instructions: "Be careful." });
    expect(body).toEqual({ name: "acme", skeptic: false, autonomy: "assisted", max_agents: 4, standing_instructions: "Be careful." });
  });
});

describe("autonomy helpers", () => {
  it("reads an unknown level as supervised", () => {
    expect(autonomyLevel("assisted")).toBe("assisted");
    expect(autonomyLevel("autonomous")).toBe("autonomous");
    for (const other of [undefined, null, "", "yolo"]) expect(autonomyLevel(other)).toBe("supervised");
  });

  it("keeps stage auto-advance in step with the level", () => {
    expect(autonomyChanges("supervised")).toEqual({ autonomy: "supervised", auto_proceed: false });
    expect(autonomyChanges("assisted")).toEqual({ autonomy: "assisted", auto_proceed: true });
    expect(autonomyChanges("autonomous")).toEqual({ autonomy: "autonomous", auto_proceed: true });
  });

  it("lists the runtimes that run on the host", () => {
    expect(
      hostRuntimes([
        { session_id: "a", runtime: "claude", containerized: false },
        { session_id: "b", runtime: "openai", containerized: true },
        { session_id: "c", runtime: "claude", containerized: false },
        { session_id: "d", runtime: "codex", containerized: false },
        { session_id: "e", runtime: "cursor" }, // unknown containment is not reported as "on host"
      ]),
    ).toEqual(["claude", "codex"]);
    expect(hostRuntimes(null)).toEqual([]);
  });
});

describe("lineageSet", () => {
  // root ─ recon ─ planner ─ researcher ─ validator-1 ┐
  //                        └ researcher-2 ─ validator-2 ┴(feeders)→ reporter (spawned by validator-1)
  const nodes = [
    { id: "recon", parentId: null },
    { id: "planner", parentId: "recon" },
    { id: "r1", parentId: "planner" },
    { id: "r2", parentId: "planner" },
    { id: "v1", parentId: "r1" },
    { id: "v2", parentId: "r2" },
    { id: "reporter", parentId: "v1", feeders: ["v1", "v2"] },
  ];
  const ids = (id: string) => [...lineageSet(nodes, id)].sort();

  it("includes ancestors and descendants but not siblings", () => {
    expect(ids("r1")).toEqual(["planner", "r1", "recon", "reporter", "v1"]);
    expect(ids("v2")).toEqual(["planner", "r2", "recon", "reporter", "v2"]);
  });

  it("follows feeders upstream", () => {
    expect(ids("reporter")).toEqual(["planner", "r1", "r2", "recon", "reporter", "v1", "v2"]);
  });

  it("covers the whole tree from the first agent", () => {
    expect(ids("recon")).toHaveLength(nodes.length);
  });

  it("handles unknown ids, missing parents and cycles", () => {
    expect(lineageSet(nodes, "nope").size).toBe(0);
    expect([...lineageSet([{ id: "a", parentId: "gone" }], "a")]).toEqual(["a"]);
    const loop = [
      { id: "a", parentId: "b" },
      { id: "b", parentId: "a" },
    ];
    expect([...lineageSet(loop, "a")].sort()).toEqual(["a", "b"]);
  });
});

describe("price table", () => {
  it("round-trips settings prices", () => {
    const prices = { "gpt-5": { in: 1.25, out: 10 }, "my-model": { in: 0, out: 0.5 } };
    expect(parsePriceRows(priceRows(prices))).toEqual({ prices });
    expect(priceRows(undefined)).toEqual([]);
  });

  it("skips blank rows and rejects incomplete or repeated ones", () => {
    expect(parsePriceRows([{ prefix: "", in: "", out: "" }])).toEqual({ prices: {} });
    expect(parsePriceRows([{ prefix: "", in: "1", out: "2" }]).error).toMatch(/Row 1/);
    expect(parsePriceRows([{ prefix: "m", in: "", out: "2" }]).error).toMatch(/Row 1/);
    expect(parsePriceRows([{ prefix: "m", in: "-1", out: "2" }]).error).toMatch(/Row 1/);
    expect(
      parsePriceRows([
        { prefix: "m", in: "1", out: "2" },
        { prefix: "M ", in: "1", out: "2" },
      ]).error,
    ).toMatch(/Row 2/);
  });

  it("parses tags", () => {
    expect(parseTags(" sqli, flask ,, sqli ,jwt")).toEqual(["sqli", "flask", "jwt"]);
    expect(parseTags("")).toEqual([]);
  });
});

describe("skeptic and retest display", () => {
  it("summarises the skeptic verdict", () => {
    expect(skepticSummary({ skeptic_verdict: "refuted", skeptic_reason: "Input is escaped", skeptic_citation: "src/db.py:42" })).toBe(
      "Skeptic: refuted — Input is escaped (src/db.py:42)",
    );
    expect(skepticSummary({ skeptic_verdict: "Survives" })).toBe("Skeptic: survives");
    expect(skepticSummary({ skeptic_verdict: "" })).toBe("");
    expect(skepticSummary({})).toBe("");
  });

  it("maps verdicts to badges", () => {
    expect(skepticBadge("doubtful")?.tone).toBe("warning");
    expect(skepticBadge("refuted")?.label).toBe("Refuted");
    expect(skepticBadge("")).toBeNull();
    expect(skepticBadge("something-else")).toBeNull();
    expect(retestBadge("fixed")).toEqual({ tone: "success", label: "Fixed" });
    expect(retestBadge("still-vulnerable")).toEqual({ tone: "danger", label: "Still vulnerable" });
    expect(retestBadge("inconclusive")).toEqual({ tone: "neutral", label: "Inconclusive" });
    expect(retestBadge(null)).toBeNull();
  });

  it("reports what was launched and why anything was skipped", () => {
    const launched = [{ id: "s1", finding_id: "f1" }, { id: "s2", finding_id: "f2" }];
    expect(retestMessage({ launched, skipped: [] })).toEqual({ message: "Launched 2 retests.", kind: "success" });
    const mixed = retestMessage(
      { launched: launched.slice(0, 1), skipped: [{ finding_id: "f3", reason: "agent limit (5) reached" }] },
      (id) => (id === "f3" ? "SQL injection" : undefined),
    );
    expect(mixed.kind).toBe("warn");
    expect(mixed.message).toBe("Launched 1 retest. Skipped 1: SQL injection — agent limit (5) reached.");
    expect(retestMessage({ launched: [], skipped: [{ finding_id: "x", reason: "not found" }] }).kind).toBe("error");
    expect(retestMessage({ launched: [], skipped: [] }).kind).toBe("info");
  });
});
