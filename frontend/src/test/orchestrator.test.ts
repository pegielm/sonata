import { describe, expect, it } from "vitest";
import {
  ageLabel, budgetUse, countdown, createRateLimiter, decidedByLabel, decisionMeta, decisionToast, orderProposals,
  orderQueue, parseSnapshot, patchSnapshot, pendingByRequester, splitHelpers, statusMeta,
  type OrchestratorSnapshot, type Proposal,
} from "../orchestrator";
import {
  formatRoleCaps, parseRoleCaps, policyFormFrom, policyFormPayload, policyCapsFrom, validatePolicyForm,
} from "../components/PentestPolicyFields";

const proposal = (over: Partial<Proposal> & { id: string }): Proposal => ({
  role: "vulnerability-researcher", brief: "Test the checkout API", target: "https://api.test", requested_by: "s1",
  reason: "new surface", created_at: 1000, status: "pending", ...over,
});
const snapshot = (over: Partial<OrchestratorSnapshot> = {}): OrchestratorSnapshot => ({
  session_id: "orc", enabled: true, decision_timeout_s: 180, queue: [], proposals: [], decisions: [], state_note: "", ...over,
});

describe("snapshot", () => {
  it("accepts the served shape and rejects anything else", () => {
    expect(parseSnapshot(null)).toBeNull();
    expect(parseSnapshot({ detail: "pentest not found" })).toBeNull();
    const parsed = parseSnapshot({
      session_id: null, enabled: true, decision_timeout_s: 0, gates_helpers: true,
      queue: [{ id: "q1", kind: "agent_finished" }, "junk"], proposals: [proposal({ id: "p1" }), { role: "no id" }],
      decisions: [{ proposal_id: "p0", decision: "approve" }], state_note: "# State", status: "busy", budget: { used: 10, limit: 100 },
      held_stages: ["validator", 3],
    })!;
    expect(parsed.queue).toHaveLength(1);
    expect(parsed.proposals.map((p) => p.id)).toEqual(["p1"]);
    expect(parsed).toMatchObject({ session_id: null, decision_timeout_s: 0, gates_helpers: true, status: "busy", held_stages: ["validator"], skipped_stages: null });
  });
});

describe("ordering", () => {
  it("orders the queue by drain priority, oldest first within one", () => {
    const queue = [
      { id: "f1", kind: "agent_finished", created_at: 1 },
      { id: "u1", kind: "urgent_record", created_at: 5 },
      { id: "p2", kind: "spawn_proposal", created_at: 9 },
      { id: "q1", kind: "agent_question", created_at: 4 },
      { id: "d1", kind: "operator_directive", created_at: 20 },
      { id: "p1", kind: "spawn_proposal", created_at: 3 },
      { id: "x1", kind: "something_new", created_at: 0 },
    ];
    expect(orderQueue(queue).map((i) => i.id)).toEqual(["d1", "p1", "q1", "p2", "u1", "f1", "x1"]);
    expect(queue[0].id).toBe("f1"); // input untouched
  });
  it("orders pending proposals by who auto-proceeds soonest and counts them per requester", () => {
    const list = [
      proposal({ id: "b", created_at: 300 }), proposal({ id: "a", created_at: 100, requested_by: "s2" }),
      proposal({ id: "done", created_at: 50, status: "approved" }), proposal({ id: "c", created_at: 300, requested_by: "" }),
    ];
    expect(orderProposals(list).map((p) => p.id)).toEqual(["a", "b", "c"]);
    expect([...pendingByRequester(list)]).toEqual([["s1", 1], ["s2", 1]]); // decided and pipeline proposals are not counted
  });
});

describe("auto-proceed countdown", () => {
  it("counts down to created_at + timeout", () => {
    expect(countdown({ created_at: 1000 }, 180, 1000)).toMatchObject({ remaining: 180, due: false, urgent: false, label: "Proceeds in 3:00" });
    expect(countdown({ created_at: 1000 }, 180, 1055.2).label).toBe("Proceeds in 2:05");
    expect(countdown({ created_at: 1000 }, 180, 1151)).toMatchObject({ urgent: true, label: "Proceeds in 0:29" });
    expect(countdown({ created_at: 1000 }, 7200, 1000).label).toBe("Proceeds in 2 h 0 min");
  });
  it("is due at the deadline and never due with a zero timeout", () => {
    expect(countdown({ created_at: 1000 }, 180, 1180)).toEqual({ remaining: 0, due: true, urgent: true, label: "Proceeding now" });
    expect(countdown({ created_at: 1000 }, 180, 9999).due).toBe(true);
    expect(countdown({ created_at: 1000 }, 0, 9999)).toEqual({ remaining: null, due: false, urgent: false, label: "Waits for a decision" });
    expect(countdown({ created_at: null }, 60, 500).remaining).toBe(60); // no stamp: counted from now
  });
  it("labels ages", () => {
    expect([ageLabel(990, 1000), ageLabel(700, 1000), ageLabel(1000 - 7200, 1000), ageLabel(null, 1000)]).toEqual(["10 s", "5 min", "2 h", ""]);
  });
});

describe("patching the snapshot from events", () => {
  it("adds a new pending proposal and replaces a known one", () => {
    const base = snapshot({ proposals: [proposal({ id: "a" })] });
    const added = patchSnapshot(base, { kind: "orchestrator_proposal", proposal: proposal({ id: "b", created_at: 2000 }) });
    expect(added.snapshot.proposals.map((p) => p.id)).toEqual(["a", "b"]);
    expect(added.refetch).toBe(true); // the queue item that came with it is not in the event
    expect(base.proposals).toHaveLength(1); // never mutated
    const replaced = patchSnapshot(added.snapshot, { kind: "orchestrator_proposal", proposal: proposal({ id: "a", brief: "changed" }) });
    expect(replaced.snapshot.proposals.map((p) => p.brief)).toEqual(["changed", "Test the checkout API"]);
  });
  it("moves a decided proposal from pending to the decision log, once", () => {
    const base = snapshot({ proposals: [proposal({ id: "a" }), proposal({ id: "b" })] });
    const decided = proposal({ id: "a", status: "rejected", decision: "reject", decided_by: "orchestrator", decided_at: 1500, decision_reason: "duplicate of b" });
    const once = patchSnapshot(base, { kind: "orchestrator_decision", proposal: decided }).snapshot;
    expect(once.proposals.map((p) => p.id)).toEqual(["b"]);
    expect(once.decisions).toEqual([{
      proposal_id: "a", role: "vulnerability-researcher", decision: "reject", reason: "duplicate of b", decided_by: "orchestrator",
      created_at: 1000, decided_at: 1500, requested_by: "s1",
    }]);
    // The same event delivered again (a refetch already logged it) must not double the entry.
    const twice = patchSnapshot(once, { kind: "orchestrator_decision", proposal: decided }).snapshot;
    expect(twice.decisions).toHaveLength(1);
  });
  it("keeps the same object for events that only announce a change", () => {
    const base = snapshot();
    for (const event of [
      { kind: "orchestrator_queue", item_kind: "agent_finished", queue_len: 3 } as const,
      { kind: "orchestrator_state_note", chars: 900 } as const,
      { kind: "orchestrator_proposal", proposal: null } as const,
    ]) {
      const out = patchSnapshot(base, event);
      expect(out.snapshot).toBe(base);
      expect(out.refetch).toBe(true);
    }
  });
});

describe("labels", () => {
  it("names decisions, deciders, status and budget", () => {
    expect(decisionMeta("auto_proceed")).toEqual({ label: "Auto-proceeded", tone: "warning" });
    expect(decisionMeta("handed_over").label).toBe("Handed over");
    expect(decisionMeta("brand_new").label).toBe("brand new");
    expect(["orchestrator", "operator", "timeout", null].map(decidedByLabel)).toEqual(["Orchestrator", "You", "Timeout", "Unknown"]);
    expect(statusMeta(snapshot({ status: "over_budget" }))).toEqual({ label: "Over budget", tone: "danger" });
    expect(statusMeta(snapshot({ session_id: null })).label).toBe("Not running"); // derived when not served
    expect(statusMeta(snapshot({ queue: [{ id: "q", kind: "agent_finished" }] })).label).toBe("Working");
    expect(budgetUse({ used: 84000, limit: 200000 })).toEqual({ used: 84000, limit: 200000, pct: 42 });
    expect(budgetUse({ used: 10, limit: null })).toBeNull();
  });
});

describe("decision toasts", () => {
  const nameOf = (id: string) => (id === "s1" ? "researcher-1" : null);
  it("announces rejections, handovers and timeouts — not approvals or the operator's own decisions", () => {
    expect(decisionToast(proposal({ id: "a", decision: "reject", decided_by: "orchestrator", decision_reason: "out of scope" }), nameOf))
      .toEqual({ text: "Orchestrator rejected vulnerability-researcher (requested by researcher-1): out of scope", kind: "warn" });
    expect(decisionToast(proposal({ id: "a", decision: "handover", decided_by: "orchestrator" }), nameOf)?.kind).toBe("info");
    expect(decisionToast(proposal({ id: "a", decision: "auto_proceed", decided_by: "timeout", requested_by: "" }))?.text)
      .toBe("vulnerability-researcher proceeded without a decision (timeout)");
    expect(decisionToast(proposal({ id: "a", decision: "approve", decided_by: "orchestrator" }))).toBeNull();
    expect(decisionToast(proposal({ id: "a", decision: "modify", decided_by: "orchestrator" }))).toBeNull();
    expect(decisionToast(proposal({ id: "a", decision: "reject", decided_by: "operator", decision_reason: "no" }))).toBeNull();
    // Turning the mode off flushes proposals as the operator: no toast storm.
    expect(decisionToast(proposal({ id: "a", decision: "auto_proceed", decided_by: "operator" }))).toBeNull();
  });
  it("rate-limits and reports how many were suppressed", () => {
    const limiter = createRateLimiter(2, 1000);
    expect([limiter.pass(0), limiter.pass(10), limiter.pass(20), limiter.pass(30)]).toEqual([0, 0, null, null]);
    expect(limiter.pass(1005)).toBe(2); // the window moved on: this one passes and carries the two skipped
    expect(limiter.pass(1006)).toBeNull(); // still two inside the window (10 and 1005)
    expect(limiter.pass(1011)).toBe(1);
  });
});

describe("helpers on the map", () => {
  const kids = [
    { id: "v", role: "validator" }, { id: "h1", role: "helper" }, { id: "h2", role: "helper" },
    { id: "h3", role: "helper", pending: { type: "ask" } }, { id: "h4", role: "helper" },
  ];
  it("shows few helpers individually and folds many into a group", () => {
    const few = splitHelpers(kids.slice(0, 3), false);
    expect([few.agents.length, few.helpers.length, few.grouped.length]).toEqual([1, 2, 0]);
    const many = splitHelpers(kids, false);
    expect(many.agents.map((k) => k.id)).toEqual(["v"]);
    expect(many.grouped.map((k) => k.id)).toEqual(["h1", "h2", "h4"]);
    expect(many.helpers.map((k) => k.id)).toEqual(["h3"]); // one that needs the operator is never hidden
    expect(splitHelpers(kids, true).grouped).toEqual([]); // unfolded
  });
});

describe("validation limits in the policy form", () => {
  it("round-trips the per-role cap and keeps the backend default when a defaulted limit is blank", () => {
    expect(parseRoleCaps("validator=4, vulnerability-researcher: 6")).toEqual({ value: { validator: 4, "vulnerability-researcher": 6 }, error: null });
    expect(parseRoleCaps("  ")).toEqual({ value: null, error: null });
    expect(parseRoleCaps("validator=0").error).toMatch(/validator=0/);
    expect(parseRoleCaps("just words").error).toBeTruthy();
    expect(formatRoleCaps({ validator: 4, reporter: 1 })).toBe("validator=4, reporter=1");
    const form = policyFormFrom({ max_validators_per_parent: 3, max_agents_per_role: { validator: 4 } });
    expect(form).toMatchObject({ maxValidatorsPerParent: "3", maxValidationsPerFinding: "", maxAgentsPerRole: "validator=4" });
    const payload = policyFormPayload(form, policyCapsFrom()) as Record<string, unknown>;
    expect(payload).toMatchObject({ max_validators_per_parent: 3, max_agents_per_role: { validator: 4 } });
    expect("max_validations_per_finding" in payload).toBe(false); // blank: the default (2) stays
    expect(policyFormPayload(policyFormFrom({}), policyCapsFrom()).max_agents_per_role).toBeNull();
    expect(validatePolicyForm({ ...form, maxAgentsPerRole: "validator" }).maxAgentsPerRole).toBeTruthy();
  });
});

describe("orchestrator + helper settings in the policy form", () => {
  it("round-trips the fields and validates the numbers", () => {
    const form = policyFormFrom({
      orchestrator_mode: true, orchestrator_decision_timeout_s: 0, orchestrator_token_budget: 200000,
      orchestrator_gates_helpers: true, helper_max_active: 2, helper_max_total: 6, helper_max_steps: 20, helper_token_budget: 50000,
    });
    expect(form).toMatchObject({ orchestratorMode: true, orchestratorTimeout: "0", orchestratorBudget: "200000", helperMaxActive: "2" });
    expect(validatePolicyForm(form)).toEqual({});
    expect(policyFormPayload(form, policyCapsFrom())).toMatchObject({
      orchestrator_mode: true, orchestrator_decision_timeout_s: 0, orchestrator_token_budget: 200000,
      orchestrator_gates_helpers: true, helper_max_active: 2, helper_max_total: 6, helper_max_steps: 20, helper_token_budget: 50000,
    });
    // Blank = the backend default (null clears the field); 0 is a real timeout value, not "blank".
    const blank = policyFormPayload(policyFormFrom({}), policyCapsFrom());
    expect(blank).toMatchObject({ orchestrator_mode: false, orchestrator_decision_timeout_s: null, helper_max_active: null });
    const bad = validatePolicyForm({ ...form, orchestratorTimeout: "-5", helperMaxActive: "0", helperMaxSteps: "1.5" });
    expect(Object.keys(bad).sort()).toEqual(["helperMaxActive", "helperMaxSteps", "orchestratorTimeout"]);
  });
});
