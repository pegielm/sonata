import { describe, expect, it } from "vitest";
import { exportUrl, timelineUrl } from "../components/ExportMenu";

describe("exportUrl", () => {
  it("carries only the format by default", () => {
    expect(exportUrl("abc123", "markdown")).toBe("/api/pentests/abc123/export?format=markdown");
    expect(exportUrl("abc123", "sarif", {})).toBe("/api/pentests/abc123/export?format=sarif");
  });

  it("adds filters only when they narrow the export", () => {
    const url = new URL(
      exportUrl("p1", "csv", { status: ["validated", "needs-info"], minSeverity: "high", includeUnvalidated: false }),
      "http://localhost",
    );
    expect(url.pathname).toBe("/api/pentests/p1/export");
    expect(Object.fromEntries(url.searchParams)).toEqual({
      format: "csv",
      status: "validated,needs-info",
      min_severity: "high",
      include_unvalidated: "false",
    });
    expect(exportUrl("p1", "json", { status: [], includeUnvalidated: true })).toBe("/api/pentests/p1/export?format=json");
  });

  it("asks for an inline response on the print path", () => {
    expect(exportUrl("p1", "html", { inline: true })).toBe("/api/pentests/p1/export?format=html&inline=true");
  });

  it("confirms an unmasked export explicitly", () => {
    expect(exportUrl("p1", "markdown", { maskSecrets: false })).toBe(
      "/api/pentests/p1/export?format=markdown&mask_secrets=false&confirm_unmasked=true",
    );
    expect(exportUrl("p1", "markdown", { maskSecrets: true })).toBe("/api/pentests/p1/export?format=markdown&mask_secrets=true");
  });

  it("escapes the pentest id", () => {
    expect(exportUrl("a/b?c", "html")).toBe("/api/pentests/a%2Fb%3Fc/export?format=html");
  });
});

describe("timelineUrl", () => {
  it("defaults to markdown", () => {
    expect(timelineUrl("p1")).toBe("/api/pentests/p1/export/timeline?format=markdown");
    expect(timelineUrl("p1", "json")).toBe("/api/pentests/p1/export/timeline?format=json");
  });
});
