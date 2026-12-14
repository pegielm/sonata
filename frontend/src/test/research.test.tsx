import { afterEach, describe, expect, it, vi } from "vitest";
import {
  SEARCH_PROVIDERS, cacheTtlError, providerWarning, researchFormFrom, researchPatch, searxngUrlError,
} from "../researchSettings";
import { policyFormFrom, policyFormPayload } from "../components/PentestPolicyFields";
import { baseToolName, toolSummary } from "../components/TerminalBody";
import { saveSettings } from "../ws";
import type { Line } from "../types";

describe("research settings form", () => {
  it("defaults when nothing is stored", () => {
    expect(researchFormFrom(null)).toMatchObject({ provider: "duckduckgo", braveKey: "", nvdKey: "", searxngUrl: "", cacheTtl: "24" });
    expect(SEARCH_PROVIDERS.map((p) => p.value)).toEqual(["duckduckgo", "brave", "searxng"]);
  });

  it("reads stored settings and ignores unknown providers", () => {
    expect(researchFormFrom({ search_provider: "brave", cache_ttl_h: 6, brave_api_key_set: true })).toMatchObject({ provider: "brave", cacheTtl: "6" });
    expect(researchFormFrom({ search_provider: "bing" as never }).provider).toBe("duckduckgo");
  });

  it("validates the SearXNG URL and the cache TTL like the backend", () => {
    expect(searxngUrlError("")).toBeNull();
    expect(searxngUrlError("http://localhost:8888")).toBeNull();
    expect(searxngUrlError("search.example")).toMatch(/full/);
    expect(searxngUrlError("localhost:8888")).toMatch(/http/); // parses as a "localhost:" scheme
    expect(searxngUrlError("ftp://x.test")).toMatch(/http/);
    expect(searxngUrlError("https://u:p@x.test/")).toMatch(/credentials/);
    expect(cacheTtlError("0")).toBeNull();
    for (const bad of ["", "-1", "x", "1000"]) expect(cacheTtlError(bad)).toBeTruthy();
  });

  it("builds the patch: blank secrets keep, clear removes, typed values replace", () => {
    const base = researchFormFrom({ search_provider: "brave", brave_api_key_set: true, nvd_api_key_set: true });
    expect(researchPatch(base)).toEqual({ search_provider: "brave", cache_ttl_h: 24 });
    expect(researchPatch({ ...base, nvdKey: " k2 " })).toMatchObject({ nvd_api_key: "k2" });
    expect(researchPatch({ ...base, clear: { ...base.clear, braveKey: true } })).toMatchObject({ brave_api_key: "" });
    expect(researchPatch({ ...base, searxngUrl: "nope" })).toBeNull();
    expect(researchPatch({ ...base, cacheTtl: "x" })).toBeNull();
  });

  it("warns when the provider lacks its key or URL", () => {
    const brave = { ...researchFormFrom(null), provider: "brave" as const };
    expect(providerWarning(brave, null)).toMatch(/API key/);
    expect(providerWarning(brave, { brave_api_key_set: true })).toBeNull();
    expect(providerWarning({ ...brave, braveKey: "k" }, null)).toBeNull();
    const sx = { ...researchFormFrom(null), provider: "searxng" as const };
    expect(providerWarning(sx, null)).toMatch(/URL/);
    expect(providerWarning(researchFormFrom(null), null)).toBeNull();
  });
});

describe("allow internet research policy toggle", () => {
  const caps = { autonomy: true, gapFill: true, strict: true };
  it("defaults to on and round-trips", () => {
    expect(policyFormFrom().allowInternetResearch).toBe(true);
    expect(policyFormFrom({ allow_internet_research: null }).allowInternetResearch).toBe(true);
    expect(policyFormPayload(policyFormFrom(), caps).allow_internet_research).toBe(true);
    const off = policyFormFrom({ allow_internet_research: false });
    expect(off.allowInternetResearch).toBe(false);
    expect(policyFormPayload(off, caps).allow_internet_research).toBe(false);
  });
});

describe("research + browser rows in the transcript", () => {
  const line = (toolName: string, input: Record<string, unknown>): Line => ({ id: 1, tone: "tool", text: `❯ ${toolName}`, toolName, input });
  it("strips MCP prefixes", () => {
    expect(baseToolName("mcp__hitl__cve_lookup")).toBe("cve_lookup");
    expect(baseToolName("browser")).toBe("browser");
  });
  it("labels research calls as internet traffic", () => {
    expect(toolSummary(line("mcp__hitl__cve_lookup", { vendor: "apache", product: "http_server", version: "2.4.49" })))
      .toBe("internet · CVEs for apache http_server 2.4.49");
    expect(toolSummary(line("cve_lookup", { cve_id: "CVE-2021-41773", kev_only: true }))).toBe("internet · CVEs for CVE-2021-41773 (known exploited only)");
    expect(toolSummary(line("web_search", { query: "nginx advisory" }))).toBe("internet · search nginx advisory");
    expect(toolSummary(line("research_search", { query: "q" }))).toBe("internet · search q");
    expect(toolSummary(line("fetch_page", { url: "https://example.org/a" }))).toBe("internet · fetch https://example.org/a");
  });
  it("shows the browser action with its subject", () => {
    expect(toolSummary(line("mcp__hitl__browser", { action: "goto", url: "http://app.test/" }))).toBe("goto http://app.test/");
    expect(toolSummary(line("browser", { action: "type", selector: "#q", text: "x" }))).toBe("type #q");
    expect(toolSummary(line("browser", { action: "console" }))).toBe("console");
  });
});

describe("research settings API client", () => {
  afterEach(() => vi.unstubAllGlobals());
  it("saves the research patch under settings", async () => {
    const sent: unknown[] = [];
    vi.stubGlobal("fetch", vi.fn(async (_url: string, init?: RequestInit) => {
      sent.push(JSON.parse(String(init?.body)));
      return { ok: true, status: 200, json: async () => ({ tier_count: 2, tiers: {}, research: { search_provider: "brave" } }), headers: new Headers() } as unknown as Response;
    }));
    expect(await saveSettings({ research: { search_provider: "brave", brave_api_key: "k" } })).toBe(true);
    expect(sent[0]).toEqual({ research: { search_provider: "brave", brave_api_key: "k" } });
  });
});
