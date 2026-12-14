import { describe, expect, it } from "vitest";
import { budgetBadge } from "../components/UsageCard";

describe("budgetBadge", () => {
  it("names the limit that caused exhaustion", () => {
    expect(budgetBadge("exhausted", "tokens", 2)?.label).toBe("Token budget exhausted");
    expect(budgetBadge("exhausted", "time", 1)?.label).toBe("Time budget exhausted");
    expect(budgetBadge("wrap-up", "time", 1)?.label).toBe("Wrapping up (time budget)");
    expect(budgetBadge("exhausted", null, 1)?.label).toBe("Budget exhausted");
  });
  it("is neutral for a used time budget when nothing is running", () => {
    const b = budgetBadge("exhausted", "time", 0);
    expect(b?.label).toBe("Time budget used");
    expect(b?.tone).toBe("neutral");
    expect(budgetBadge("exhausted", "tokens", 0)?.tone).toBe("danger");
    expect(budgetBadge("ok", null, 0)).toBeNull();
  });
});
