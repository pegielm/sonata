import { describe, expect, it } from "vitest";
import type { Finding } from "../types";
import {
  NEEDS_INFO_REASONS,
  integrityItemIds,
  integrityLevel,
  integrityMessage,
  integritySignature,
  needsInfoLabel,
} from "../components/VulnsView";

describe("needsInfoLabel", () => {
  it("maps every backend reason to a human label", () => {
    expect(needsInfoLabel("needs-setup")).toBe("Needs setup");
    expect(needsInfoLabel("not-in-env")).toBe("Not in environment");
    expect(needsInfoLabel("not-accessible")).toBe("Not accessible");
    expect(needsInfoLabel("blocked-source")).toBe("Blocked by missing source");
    expect(needsInfoLabel("inconclusive")).toBe("Inconclusive");
    expect(needsInfoLabel("out-of-scope")).toBe("Out of scope");
    expect(needsInfoLabel("other")).toBe("Other");
    for (const reason of NEEDS_INFO_REASONS) expect(needsInfoLabel(reason)).not.toBe(reason);
  });

  it("tolerates case and whitespace", () => {
    expect(needsInfoLabel("  Needs-Setup ")).toBe("Needs setup");
  });

  it("returns an empty label when there is no reason", () => {
    expect(needsInfoLabel("")).toBe("");
    expect(needsInfoLabel("   ")).toBe("");
    expect(needsInfoLabel(null)).toBe("");
    expect(needsInfoLabel(undefined)).toBe("");
  });

  it("shows an unknown reason as-is instead of hiding it", () => {
    expect(needsInfoLabel("waiting-on-vendor")).toBe("waiting-on-vendor");
  });
});

describe("integrityMessage", () => {
  it("has a readable sentence for every known code", () => {
    const codes = [
      "validated-without-proof",
      "poc-file-missing",
      "duplicate-of-missing",
      "needs-info-without-reason",
      "duplicate-fingerprint-unlinked",
    ];
    const messages = codes.map((code) => integrityMessage({ code, detail: "raw backend detail" }));
    for (const message of messages) {
      expect(message).not.toBe("raw backend detail");
      expect(message).toMatch(/^[A-Z].*\.$/);
    }
    expect(new Set(messages).size).toBe(codes.length);
  });

  it("falls back to the backend detail for an unknown code", () => {
    expect(integrityMessage({ code: "unreadable-store", detail: " could not read the findings directory " })).toBe(
      "could not read the findings directory",
    );
  });

  it("still says something when an unknown code has no detail", () => {
    expect(integrityMessage({ code: "brand-new", detail: "" })).toContain("brand-new");
    expect(integrityMessage({ code: "", detail: "" })).toContain("no code");
  });
});

describe("integrityItemIds", () => {
  it("returns a single id", () => {
    expect(integrityItemIds("f-1")).toEqual(["f-1"]);
  });

  it("splits a pair", () => {
    expect(integrityItemIds("f-1 ~ f-2")).toEqual(["f-1", "f-2"]);
    expect(integrityItemIds("f-1~f-2")).toEqual(["f-1", "f-2"]);
  });

  it("returns nothing for an empty item", () => {
    expect(integrityItemIds("")).toEqual([]);
    expect(integrityItemIds(null)).toEqual([]);
    expect(integrityItemIds(" ~ ")).toEqual([]);
  });
});

describe("integrityLevel", () => {
  it("maps error to danger and warn to warning", () => {
    expect(integrityLevel("error")).toEqual({ tone: "danger", label: "Error" });
    expect(integrityLevel("warn")).toEqual({ tone: "warning", label: "Warning" });
    expect(integrityLevel("info")).toEqual({ tone: "info", label: "Info" });
  });

  it("renders an unknown level neutrally", () => {
    expect(integrityLevel("fatal")).toEqual({ tone: "neutral", label: "Fatal" });
    expect(integrityLevel("")).toEqual({ tone: "neutral", label: "Note" });
    expect(integrityLevel(undefined)).toEqual({ tone: "neutral", label: "Note" });
  });
});

describe("integritySignature", () => {
  const finding = (patch: Partial<Finding>): Finding => ({ id: "f-1", title: "SQL injection", severity: "high", ...patch });

  it("ignores order and edits that cannot change the result", () => {
    const a = finding({ id: "f-1" });
    const b = finding({ id: "f-2" });
    expect(integritySignature([a, b])).toBe(integritySignature([b, a]));
    expect(integritySignature([a])).toBe(integritySignature([{ ...a, title: "Renamed", detail: "more" }]));
    expect(integritySignature([a])).toBe(integritySignature([{ ...a, status: "open" }]));
  });

  it("changes when findings are added or a status, link, or reason changes", () => {
    const a = finding({ id: "f-1" });
    const base = integritySignature([a]);
    expect(integritySignature([a, finding({ id: "f-2" })])).not.toBe(base);
    expect(integritySignature([{ ...a, status: "validated" }])).not.toBe(base);
    expect(integritySignature([{ ...a, duplicate_of: "f-9" }])).not.toBe(base);
    expect(integritySignature([{ ...a, needs_info_reason: "other" }])).not.toBe(base);
    expect(integritySignature([])).toBe("");
  });
});
