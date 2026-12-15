import { describe, expect, it } from "vitest";
import type { Finding, Line, PentestUsage, Session } from "../types";
import {
  approvalDetail, approvalQueue, cacheHitRatio, endReasonMeta, facetCounts, findingTarget, findingTimeline,
  finishedSubtrees, groupFindings, isErrorLine, lootUses, matchesFacets, orderReportIssues, pipelineIdleText,
  retryAfterSeconds, retryCountdown, sameRule, searchLines, sortAgentUsage, stalledAgent, stepThrough, trimCount,
  usageByRole, waitLabel,
} from "../runInsights";
import { setDefaultShell, shellInfos, shellSelection, shellsPayload, toggleShell } from "../shells";
import { parseTranscript } from "../ws";

const session = (over: Partial<Session> & { id: string }): Session => ({
  name: over.id, pentestId: "p1", status: "idle", live: true, lines: [], outOpen: false, minimized: false,
  attention: false, x: 0, y: 0, z: 0, ...over,
});

describe("end reason", () => {
  it("labels the reason and hides it for a running agent", () => {
    expect(endReasonMeta(session({ id: "a", endReason: "turn_cap" }))).toMatchObject({ label: "Step limit reached", tone: "warning" });
    expect(endReasonMeta(session({ id: "a", endReason: "rate_limit", endDetail: "429" }))!.help).toMatch(/429$/);
    expect(endReasonMeta(session({ id: "a", endReason: "brand_new" }))!.label).toBe("brand new");
    expect(endReasonMeta(session({ id: "a", endReason: "error", status: "running" }))).toBeNull();
    expect(endReasonMeta(session({ id: "a" }))).toBeNull();
  });
  it("labels a model safety refusal as terminal and surfaces it in the banner", () => {
    const meta = endReasonMeta(session({ id: "r", endReason: "model_refusal", endDetail: "safeguards flagged this message" }))!;
    expect(meta).toMatchObject({ label: "Refused by model safety", tone: "danger" });
    expect(meta.help).toMatch(/ended the agent instead of retrying/);
    expect(meta.help).toMatch(/safeguards flagged this message$/);
    expect(stalledAgent([session({ id: "r", endReason: "model_refusal", endedAt: 5 })])?.id).toBe("r");
  });
  it("reads a retry-after from the detail and counts it down", () => {
    expect(retryAfterSeconds("429 Too Many Requests, retry-after: 30")).toBe(30);
    expect(retryAfterSeconds("overloaded; retry in 2 min")).toBe(120);
    expect(retryAfterSeconds("Retry-After=1500ms")).toBe(1.5);
    expect(retryAfterSeconds("model error")).toBeNull();
    expect(retryCountdown("retry after 90s", 1000, 1010)).toBe("Retry possible in 1:20");
    expect(retryCountdown("retry after 90s", 1000, 1090)).toBe("Retry possible now");
    expect(retryCountdown("no hint", 1000, 1010)).toBeNull();
    // a backend-scheduled rate-limit resume (ratelimit.py) counts down as an auto-resume, hours included
    const d = "retry after 3690s - auto-resume at 02:51 (You've hit your 5-hour limit · resets 2:50am (Europe/Berlin))";
    expect(retryCountdown(d, 1000, 1000)).toBe("Auto-resume in 1:01:30");
    expect(retryCountdown(d, 1000, 5000)).toBe("Resuming now");
  });
  it("describes a dead pipeline and picks the agent to open", () => {
    expect(pipelineIdleText({ since: 1000, reason: "every agent hit its step limit" }, 0, 1720)).toBe("No agents running for 12 min — every agent hit its step limit");
    expect(pipelineIdleText({ since: 1000, reason: "" }, 0, 1045)).toBe("No agents running for 45 s");
    expect(pipelineIdleText({ since: 1000, reason: "x" }, 2, 1720)).toBeNull(); // something is running again
    expect(pipelineIdleText(undefined, 0, 1720)).toBeNull();
    const agents = [
      session({ id: "ok", endReason: "completed", endedAt: 900 }),
      session({ id: "old", endReason: "turn_cap", endedAt: 100 }),
      session({ id: "new", endReason: "rate_limit", endedAt: 500 }),
      session({ id: "chat", kind: "chat", endReason: "error", endedAt: 999 }),
    ];
    expect(stalledAgent(agents)?.id).toBe("new");
    expect(stalledAgent([agents[0]])).toBeNull();
  });
});

describe("usage", () => {
  const agent = (role: string, cost: number | null, tokens: number, state: "ok" | "wrap-up" | "exhausted" = "ok", name = role) =>
    ({ session_id: name, name, role, model: "m", runtime: "claude", in: tokens, out: 0, cost_usd: cost, state });
  const base: PentestUsage = {
    tokens: { in: 1000, out: 100, total: 1100, cache_read: 400 }, cost_usd: 1, cost_complete: true,
    budget: { token_budget: null, used_pct: null, time_budget_min: null, elapsed_min: null, state: "ok" },
    concurrency: { running: 0, queued: 0, max_concurrent: null },
    agents: [agent("validator", 0.2, 300), agent("researcher", 0.5, 500, "wrap-up", "r1"), agent("researcher", 0.1, 100, "ok", "r2"), agent("", null, 50, "exhausted", "x")],
  };
  it("sums by role from the agents, and prefers the served buckets", () => {
    expect(usageByRole(base).map((r) => [r.role, r.cost, r.agents])).toEqual([["researcher", 0.6, 2], ["validator", 0.2, 1], ["other", null, 1]]);
    const served = usageByRole({
      ...base,
      by_role: { validator: { in: 10, out: 5, cost_usd: 2, agents: 3 }, researcher: { in: 100, out: 50, cost_usd: 1, agents: 9 } },
      orchestrator: { in: 20, out: 20, cost_usd: 0.4 }, helpers: { in: 5, out: 5, cost_usd: 0.1, agents: 4 },
    });
    expect(served.map((r) => r.role)).toEqual(["validator", "researcher", "orchestrator", "helper"]);
    expect(served[0]).toMatchObject({ tokens: 15, agents: 3 });
    expect(usageByRole(null)).toEqual([]);
  });
  it("reads the cache-hit ratio and sorts / filters the agent table", () => {
    expect(cacheHitRatio(base)).toBe(0.4);
    expect(cacheHitRatio({ ...base, cache_hit_ratio: 0.9 })).toBe(0.9);
    expect(cacheHitRatio({ ...base, tokens: { in: 0, out: 0, total: 0 } })).toBeNull();
    const names = (rows: PentestUsage["agents"]) => rows.map((a) => a.name);
    expect(names(sortAgentUsage(base.agents, "cost"))).toEqual(["r1", "validator", "r2", "x"]); // unknown cost last
    expect(names(sortAgentUsage(base.agents, "tokens", false))).toEqual(["x", "r2", "validator", "r1"]);
    expect(names(sortAgentUsage(base.agents, "status"))).toEqual(["x", "r1", "validator", "r2"]);
    expect(names(sortAgentUsage(base.agents, "cost", true, "researcher"))).toEqual(["r1", "r2"]);
    expect(names(sortAgentUsage(base.agents, "role", false))[0]).toBe("x");
  });
});

describe("findings", () => {
  const f = (over: Partial<Finding> & { id: string }): Finding => ({ title: over.id, severity: "medium", ...over });
  it("builds the status timeline from validations and retests", () => {
    const steps = findingTimeline(f({
      id: "a", status: "validated", source_role: "researcher", created_at: "2026-11-01T10:00:00",
      validations: [
        { who: "validator-2", verdict: "validated", when: "2026-11-01T12:00:00", evidence: "PoC ran" },
        { by: "validator-1", verdict: "needs-info", at: "2026-11-01T11:00:00", notes: "no creds" },
      ],
    }));
    expect(steps.map((s) => s.status)).toEqual(["open", "needs-info", "validated"]);
    expect(steps[1]).toMatchObject({ by: "validator-1", note: "no creds" });
    // A status changed by hand (no validation recorded) still shows as the last step.
    expect(findingTimeline(f({ id: "b", status: "refuted" })).map((s) => s.status)).toEqual(["open", "refuted"]);
    expect(findingTimeline(f({ id: "c" })).map((s) => s.status)).toEqual(["open"]);
  });
  it("groups by status, severity and target in a meaningful order", () => {
    const list = [
      f({ id: "1", status: "open", severity: "low", location: "https://api.test/x" }),
      f({ id: "2", status: "validated", severity: "critical", target: "https://shop.test" }),
      f({ id: "3", status: "refuted", severity: "low", location: "src/a.ts:3" }),
      f({ id: "4", severity: "critical", location: "https://api.test/y" }),
    ];
    expect(groupFindings(list, "status").map((g) => [g.key, g.findings.length])).toEqual([["validated", 1], ["open", 2], ["refuted", 1]]);
    expect(groupFindings(list, "severity").map((g) => g.key)).toEqual(["critical", "low"]);
    expect(groupFindings(list, "target").map((g) => g.label)).toEqual(["Https://api.test", "Https://shop.test", "No target recorded"]);
    expect(groupFindings(list, "none")).toHaveLength(1);
    expect(findingTarget(list[2])).toBe("");
  });
});

describe("approvals queue", () => {
  const sessions = [
    session({ id: "a", name: "researcher", role: "researcher", approvals: [
      { id: "r2", tool: "run_shell", rule_id: "destructive", rule: "Destructive command", created_at: 200, input: { command: "rm -rf /tmp/x" } },
      { id: "r3", tool: "http_request", rule_id: "scope", created_at: 300, input: { method: "POST", url: "https://x.test" } },
    ] }),
    session({ id: "b", name: "validator", approvals: [{ id: "r1", tool: "run_shell", rule_id: "destructive", created_at: 100 }, { id: "r4", tool: "x" }] }),
    session({ id: "c", pentestId: "other", approvals: [{ id: "zz", created_at: 1 }] }),
    session({ id: "d", closed: true, approvals: [{ id: "closed", created_at: 1 }] }),
  ];
  it("lists the pentest's approvals oldest first", () => {
    const queue = approvalQueue(sessions, "p1");
    expect(queue.map((a) => a.id)).toEqual(["r1", "r2", "r3", "r4"]); // no timestamp → last
    expect(queue[1]).toMatchObject({ agent: "researcher", role: "researcher", rule: "Destructive command", ruleId: "destructive" });
    expect(sameRule(queue, queue[1]).map((a) => a.id)).toEqual(["r1", "r2"]);
    expect(sameRule(queue, queue[3]).map((a) => a.id)).toEqual(["r4"]); // no rule: only itself
    expect(approvalDetail(queue[1])).toBe("rm -rf /tmp/x");
    expect(approvalDetail(queue[2])).toContain('"url": "https://x.test"');
    expect(approvalDetail(queue[3])).toBe("");
    expect([waitLabel(100, 130), waitLabel(100, 400), waitLabel(100, 7400), waitLabel(null, 5)]).toEqual(["30 s", "5 min", "2 h 1 min", ""]);
  });
});

describe("transcript navigation", () => {
  const line = (id: number, over: Partial<Line>): Line => ({ id, tone: "out", text: "", ...over });
  const lines = [
    line(1, { text: "Scanning the login form" }),
    line(2, { tone: "tool", text: "❯ run_shell  curl", toolName: "run_shell", input: { command: "curl -s https://t.test/LOGIN" } }),
    line(3, { tone: "result", text: "HTTP/1.1 500", exitCode: 22 }),
    line(4, { tone: "error", text: "✖ connection reset" }),
    line(5, { tone: "result", text: "ok", exitCode: 0 }),
    line(6, { tone: "result", text: "boom", isError: true }),
  ];
  it("searches text, tool names and tool input, case-insensitively", () => {
    expect(searchLines(lines, "login")).toEqual([1, 2]);
    expect(searchLines(lines, "RUN_SHELL")).toEqual([2]);
    expect(searchLines(lines, "  ")).toEqual([]);
    expect(searchLines(lines, "nothing here")).toEqual([]);
  });
  it("finds errors by tone, flag or a non-zero exit code", () => {
    expect(lines.filter(isErrorLine).map((l) => l.id)).toEqual([3, 4, 6]);
  });
  it("steps through matches with wrap-around", () => {
    const ids = [3, 4, 6];
    expect(stepThrough(ids, null, 1)).toBe(3);
    expect(stepThrough(ids, null, -1)).toBe(6);
    expect(stepThrough(ids, 3, 1)).toBe(4);
    expect(stepThrough(ids, 6, 1)).toBe(3);
    expect(stepThrough(ids, 3, -1)).toBe(6);
    expect(stepThrough(ids, 5, 1)).toBe(6); // from a line that is not a match: the nearest in that direction
    expect(stepThrough(ids, 5, -1)).toBe(4);
    expect(stepThrough(ids, 9, 1)).toBe(3);
    expect(stepThrough([], 3, 1)).toBeNull();
  });
  it("trims in batches, not per line", () => {
    expect(trimCount(4000, 4000)).toBe(0);
    expect(trimCount(4400, 4000)).toBe(0);
    expect(trimCount(4401, 4000)).toBe(401);
    expect(trimCount(9000, 4000, 0)).toBe(5000);
  });
  it("reads both shapes of the transcript endpoint", () => {
    expect(parseTranscript([{ kind: "status", session_id: "a" }])).toMatchObject({ paged: false, hasMore: false, events: [{ kind: "status" }] });
    const page = parseTranscript({ events: [], first_seq: 5, last_seq: 9, has_more: true, sessions: { a: { first_seq: 1, last_seq: 9, count: 400 } } })!;
    expect(page).toMatchObject({ paged: true, hasMore: true, sessions: { a: { first_seq: 1, count: 400 } } });
    expect(parseTranscript({ detail: "not found" })).toBeNull();
    expect(parseTranscript(null)).toBeNull();
  });
});

describe("map and tray facets", () => {
  const tree = [
    session({ id: "recon", role: "recon", status: "done" }),
    session({ id: "plan", role: "planner", status: "done", parentId: "recon" }),
    session({ id: "r1", name: "sqli-researcher", role: "researcher", status: "done", parentId: "plan" }),
    session({ id: "v1", role: "validator", status: "stopped", parentId: "r1" }),
    session({ id: "r2", role: "researcher", status: "running", parentId: "plan" }),
    session({ id: "r3", role: "researcher", status: "error", parentId: "plan", pending: { type: "ask", request_id: "q" } }),
    session({ id: "lone", role: "researcher", status: "done" }),
  ];
  it("matches name, role and status facets", () => {
    const f = (over: object) => ({ query: "", roles: new Set<string>(), statuses: new Set<string>(), ...over });
    expect(tree.filter((s) => matchesFacets(s, f({ query: "SQLI" }))).map((s) => s.id)).toEqual(["r1"]);
    expect(tree.filter((s) => matchesFacets(s, f({ roles: new Set(["researcher"]), statuses: new Set(["done"]) }))).map((s) => s.id)).toEqual(["r1", "lone"]);
    expect(tree.filter((s) => matchesFacets(s, f({ statuses: new Set(["waiting_user"]) }))).map((s) => s.id)).toEqual(["r3"]); // pending counts as waiting
    const counts = facetCounts(tree);
    expect(counts.roles[0]).toEqual(["researcher", 4]);
    expect(Object.fromEntries(counts.statuses)).toMatchObject({ done: 4, running: 1, stopped: 1, waiting_user: 1 });
  });
  it("collapses only subtrees that are entirely finished, at their outermost root", () => {
    const folded = finishedSubtrees(tree);
    expect([...folded.keys()]).toEqual(["r1"]); // recon / plan still have a running descendant
    expect(folded.get("r1")).toEqual(["v1"]);
    const allDone = finishedSubtrees(tree.map((s) => (s.id === "r2" || s.id === "r3" ? { ...s, status: "done" as const, pending: null } : s)));
    expect([...allDone.keys()]).toEqual(["recon"]); // one fold at the top, not one per level
    expect(allDone.get("recon")!.sort()).toEqual(["plan", "r1", "r2", "r3", "v1"]);
    expect(finishedSubtrees([session({ id: "x", status: "done" })]).size).toBe(0); // nothing under it to fold
  });
});

describe("report issues and loot use", () => {
  it("puts leaked secrets first", () => {
    const issues = [{ kind: "unlinked_finding", finding_id: "f1" }, { kind: "loot_value", loot_id: "l1" }, { kind: "missing_evidence" }, { kind: "loot_value", loot_id: "l2" }];
    expect(orderReportIssues(issues).map((i) => i.kind + (i.loot_id ?? ""))).toEqual(["loot_valuel1", "loot_valuel2", "missing_evidence", "unlinked_finding"]);
  });
  it("shows only real uses once the backend reports them, never the legacy list", () => {
    const row = { uses: [{ session_id: "s2", how: "logged in to /admin", at: "2026-11-02T10:00:00" }], used_by: ["s1", "s3", "s4"], listed_by_legacy: ["s1", "s3", "s4"] };
    expect(lootUses(row as never)).toEqual([{ sessionId: "s2", note: "logged in to /admin", at: "2026-11-02T10:00:00" }]);
    expect(lootUses({ uses: [], used_by: ["s1"] } as never)).toEqual([]); // nobody used it: the old list stays hidden
    expect(lootUses({ listed_by_legacy: ["s1"], used_by: ["s1"] } as never)).toEqual([]);
  });
  it("reads used_by as ids or as records with a note", () => {
    expect(lootUses({ used_by: ["s1", { session_id: "s2", note: "logged in to /admin", at: "2026-11-02T10:00:00" }, { note: "no id" } as never] })).toEqual([
      { sessionId: "s1", note: "", at: null },
      { sessionId: "s2", note: "logged in to /admin", at: "2026-11-02T10:00:00" },
    ]);
  });
});

describe("agent shells", () => {
  const settings = (over: object) => ({ tier_count: 2, tiers: {}, ...over });
  const served = [
    { kind: "powershell", available: true, path: "C:/Windows/System32/WindowsPowerShell/v1.0/powershell.exe" },
    { kind: "wsl", available: false, note: "WSL is not installed" },
    { kind: "git-bash", available: true, python: "python3" },
    { kind: "cmd", available: true },
  ];
  const infos = shellInfos(settings({ shells: served }));
  it("lists the detected shells in the standard order with why one is unavailable", () => {
    expect(infos.map((i) => i.kind)).toEqual(["wsl", "git-bash", "cmd", "powershell"]);
    expect(infos[0]).toMatchObject({ available: false, reason: "WSL is not installed" });
    expect(shellInfos(settings({})).map((i) => i.kind)).toEqual(["wsl", "git-bash", "bash", "cmd", "powershell"]); // nothing reported: all selectable
  });
  it("reads the list, auto, and the legacy PowerShell switch", () => {
    expect(shellSelection(settings({ agent_shells: ["git-bash", "cmd"] }))).toEqual({ auto: false, enabled: ["git-bash", "cmd"] });
    expect(shellSelection(settings({ agent_shells: ["auto"] }))).toEqual({ auto: true, enabled: [] });
    expect(shellSelection(settings({}))).toEqual({ auto: true, enabled: [] });
    expect(shellSelection(settings({ powershell_tool: false, shells: served }), infos)).toEqual({ auto: false, enabled: ["git-bash", "cmd"] });
    expect(shellSelection(settings({ powershell_tool: false, agent_shells: ["powershell"] }))).toEqual({ auto: false, enabled: ["powershell"] }); // the list wins
  });
  it("toggles shells and moves the default to the front", () => {
    const auto = { auto: true, enabled: [] };
    expect(toggleShell(auto, "cmd", false, infos)).toEqual({ auto: false, enabled: ["git-bash", "powershell"] }); // leaving auto keeps the rest
    const picked = { auto: false, enabled: ["git-bash", "cmd"] };
    expect(toggleShell(picked, "powershell", true, infos).enabled).toEqual(["git-bash", "cmd", "powershell"]); // the default stays
    expect(toggleShell({ auto: false, enabled: ["cmd"] }, "cmd", false, infos)).toEqual({ auto: true, enabled: [] }); // none left → auto
    expect(setDefaultShell(picked, "cmd", infos).enabled).toEqual(["cmd", "git-bash"]);
    expect(setDefaultShell(auto, "powershell", infos).enabled).toEqual(["powershell", "git-bash", "cmd"]);
    expect(shellsPayload(auto)).toEqual(["auto"]);
    expect(shellsPayload(picked)).toEqual(["git-bash", "cmd"]);
  });
});
