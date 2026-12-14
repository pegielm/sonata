// Pure logic for the Research settings (backend/app/research.py). No React, no I/O.

import type { ResearchSettings, SearchProvider } from "./types";

export const SEARCH_PROVIDERS: { value: SearchProvider; label: string; hint: string }[] = [
  { value: "duckduckgo", label: "DuckDuckGo (no key)", hint: "Best-effort: scrapes DuckDuckGo's HTML results and may be rate-limited." },
  { value: "brave", label: "Brave Search API", hint: "Needs a Brave Search API key." },
  { value: "searxng", label: "SearXNG", hint: "Your own SearXNG instance, with JSON output enabled. It may run on your local network." },
];

/** Secret fields of the form: a NEW value typed by the operator ("" = keep the stored one). */
export type ResearchSecret = "braveKey" | "nvdKey" | "searxngUrl";

export interface ResearchForm {
  provider: SearchProvider;
  braveKey: string;
  nvdKey: string;
  searxngUrl: string;
  clear: Record<ResearchSecret, boolean>;
  cacheTtl: string; // hours
}

/** What PUT /api/settings accepts under `research` (a secret absent = keep, "" = clear). */
export interface ResearchPatch {
  search_provider?: SearchProvider;
  brave_api_key?: string;
  nvd_api_key?: string;
  searxng_url?: string;
  cache_ttl_h?: number;
}

const SECRET_FIELD: Record<ResearchSecret, keyof ResearchPatch> = {
  braveKey: "brave_api_key",
  nvdKey: "nvd_api_key",
  searxngUrl: "searxng_url",
};

export function researchFormFrom(r?: Partial<ResearchSettings> | null): ResearchForm {
  return {
    provider: SEARCH_PROVIDERS.some((p) => p.value === r?.search_provider) ? (r!.search_provider as SearchProvider) : "duckduckgo",
    braveKey: "",
    nvdKey: "",
    searxngUrl: "",
    clear: { braveKey: false, nvdKey: false, searxngUrl: false },
    cacheTtl: typeof r?.cache_ttl_h === "number" ? String(r.cache_ttl_h) : "24",
  };
}

/** null when the text is a usable SearXNG URL (or empty), else the reason. Mirrors the backend check. */
export function searxngUrlError(text: string): string | null {
  const t = text.trim();
  if (!t) return null;
  let u: URL;
  try {
    u = new URL(t);
  } catch {
    return "Enter a full http(s) URL, for example http://localhost:8888.";
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") return "Only http and https URLs are supported.";
  if (!u.hostname) return "The URL needs a host.";
  if (u.username || u.password) return "Put credentials in the path or query, not user:password@host.";
  return null;
}

export function cacheTtlError(text: string): string | null {
  const n = Number(text.trim());
  if (!text.trim() || !Number.isFinite(n) || n < 0 || n > 720) return "Between 0 and 720 hours.";
  return null;
}

/** The PUT payload for a valid form; null when the form has an error. */
export function researchPatch(f: ResearchForm): ResearchPatch | null {
  if (searxngUrlError(f.searxngUrl) || cacheTtlError(f.cacheTtl)) return null;
  const out: ResearchPatch = { search_provider: f.provider, cache_ttl_h: Number(f.cacheTtl.trim()) };
  const values: Record<ResearchSecret, string> = { braveKey: f.braveKey, nvdKey: f.nvdKey, searxngUrl: f.searxngUrl };
  for (const key of Object.keys(SECRET_FIELD) as ResearchSecret[]) {
    const field = SECRET_FIELD[key] as "brave_api_key" | "nvd_api_key" | "searxng_url";
    if (f.clear[key]) out[field] = "";
    else if (values[key].trim()) out[field] = values[key].trim();
  }
  return out;
}

/** A warning when the chosen provider cannot work with what is stored or entered (null = fine). */
export function providerWarning(f: ResearchForm, stored?: Partial<ResearchSettings> | null): string | null {
  if (f.provider === "brave" && (f.clear.braveKey || (!f.braveKey.trim() && !stored?.brave_api_key_set))) {
    return "Brave Search needs an API key, or every search will fail.";
  }
  if (f.provider === "searxng" && (f.clear.searxngUrl || (!f.searxngUrl.trim() && !stored?.searxng_url_set))) {
    return "SearXNG needs an instance URL, or every search will fail.";
  }
  return null;
}
