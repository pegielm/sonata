// Pure helpers shared by the Overview cards, the pentest settings and the agent map: the pipeline stage
// tables, the skeptic-stage rule, token / cost formatters, optional-number parsing and map lineage.

// ---------------------------------------------------------------------------------------------------------
// Pipeline stages
// ---------------------------------------------------------------------------------------------------------

// Which roles belong to each stage. Only stages with `launch` get a launch button — the others are spawned
// by upstream agents (you set them up on the Overview and verify before launching).
export type Stage = { key: string; label: string; hint: string; roles: string[]; launch: boolean };

const SKEPTIC_STAGE: Stage = {
  key: "skeptic",
  label: "Skeptic",
  hint: "Try to refute each candidate from the source",
  roles: ["skeptic"],
  launch: false,
};

const PENTEST_STAGES: Stage[] = [
  { key: "recon", label: "Recon", hint: "Understand the target", roles: ["device-overview", "code-analysis"], launch: true },
  { key: "planning", label: "Planning", hint: "Plan the attack surface", roles: ["attack-surface-planner"], launch: false },
  { key: "analysis", label: "Analysis", hint: "Find vulnerabilities", roles: ["vulnerability-researcher"], launch: false },
  { key: "validation", label: "Validation", hint: "Prove findings with PoCs", roles: ["validator", "retester"], launch: false },
  { key: "reporting", label: "Reporting", hint: "Final report and critique", roles: ["reporter"], launch: true },
];
// CTF mode: a collaborative SWARM. Recon maps the challenge → a coordinator DRIVES a swarm of identical
// solvers (each owns the whole challenge, explores independently, one shared blackboard) → flag
// (provenance-gated). No per-finding validation, no skeptic, no report.
const CTF_STAGES: Stage[] = [
  { key: "recon", label: "Recon", hint: "Understand the challenge", roles: ["device-overview", "code-analysis"], launch: true },
  { key: "coordinate", label: "Coordinate", hint: "Plan angles and drive the swarm", roles: ["ctf-coordinator"], launch: false },
  { key: "solve", label: "Solve", hint: "A swarm of solvers races for the flag", roles: ["solver"], launch: false },
];
// Bug bounty (black-box): stage 1 is a live recon-explorer (no source); the researcher is an active hunter.
const BB_STAGES: Stage[] = [
  { key: "recon", label: "Recon", hint: "Explore the live target and research it online", roles: ["recon-explorer"], launch: true },
  { key: "planning", label: "Planning", hint: "Plan the attack surface", roles: ["attack-surface-planner"], launch: false },
  { key: "hunting", label: "Hunting", hint: "Actively test the live target", roles: ["vulnerability-researcher"], launch: false },
  { key: "validation", label: "Validation", hint: "Confirm with clean PoCs", roles: ["validator", "retester"], launch: false },
  { key: "reporting", label: "Reporting", hint: "Submittable report", roles: ["reporter"], launch: true },
];

/** Is the separate skeptic stage on? Mirrors backend/app/skeptic.py `enabled`: never in CTF, and otherwise
 *  only when it was explicitly turned on (it is optional: unset means off). */
export function skepticEnabled(mode: string | null | undefined, skeptic: boolean | null | undefined): boolean {
  const m = (mode || "pentest").trim().toLowerCase();
  if (m !== "pentest" && m !== "bugbounty") return false;
  return skeptic === true;
}

/** The stages of a pentest's pipeline, with the skeptic stage placed just before validation when it is on. */
export function pipelineStages(p: { mode?: string | null; skeptic?: boolean | null }): Stage[] {
  if (p.mode === "ctf") return CTF_STAGES;
  const base = p.mode === "bugbounty" ? BB_STAGES : PENTEST_STAGES;
  if (!skepticEnabled(p.mode, p.skeptic)) return base;
  const at = base.findIndex((s) => s.key === "validation");
  return [...base.slice(0, at), SKEPTIC_STAGE, ...base.slice(at)];
}

// ---------------------------------------------------------------------------------------------------------
// Formatters
// ---------------------------------------------------------------------------------------------------------

export const DASH = "—";

/** "0" · "950" · "12.3K" · "1.25M" · "3.4B". "—" for a missing / invalid count. */
export function formatTokens(n: number | null | undefined): string {
  if (n === null || n === undefined || !Number.isFinite(n) || n < 0) return DASH;
  if (n < 1000) return String(Math.round(n));
  const units: [number, string][] = [[1e3, "K"], [1e6, "M"], [1e9, "B"]];
  const fixed = (v: number) => (v >= 100 ? v.toFixed(0) : v >= 10 ? v.toFixed(1) : v.toFixed(2));
  let i = n >= 1e9 ? 2 : n >= 1e6 ? 1 : 0;
  let text = fixed(n / units[i][0]);
  // 999,950 would round to "1000K" — hand it to the next unit instead.
  if (Number(text) >= 1000 && i < 2) text = fixed(n / units[++i][0]);
  return `${text.replace(/\.0+$|(\.\d*[1-9])0+$/, "$1")}${units[i][1]}`;
}

/** "$0.00" · "$0.0042" · "$1.23" · "$1,234.50". "—" when the cost is unknown (null). */
export function formatCost(usd: number | null | undefined): string {
  if (usd === null || usd === undefined || !Number.isFinite(usd) || usd < 0) return DASH;
  if (usd === 0) return "$0.00";
  if (usd < 0.01) return `$${usd.toFixed(4)}`;
  return `$${usd.toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
}

/** Whole minutes as "45 min" · "2 h 05 min". "—" when missing. */
export function formatMinutes(min: number | null | undefined): string {
  if (min === null || min === undefined || !Number.isFinite(min) || min < 0) return DASH;
  const m = Math.floor(min);
  if (m < 60) return `${m} min`;
  return `${Math.floor(m / 60)} h ${String(m % 60).padStart(2, "0")} min`;
}

/** Epoch seconds, epoch milliseconds or an ISO string → Date. null when it cannot be read. */
export function toDate(v: number | string | null | undefined): Date | null {
  if (v === null || v === undefined || v === "") return null;
  const numeric = typeof v === "number" ? v : /^\d+(\.\d+)?$/.test(v.trim()) ? Number(v) : NaN;
  const d = Number.isFinite(numeric) ? new Date(numeric > 1e11 ? numeric : numeric * 1000) : new Date(String(v));
  return Number.isNaN(d.getTime()) ? null : d;
}

/** A short local date ("12 Mar 2026"). The raw value when it is not a date; "" when missing. */
export function formatDate(v: number | string | null | undefined): string {
  const d = toDate(v);
  if (!d) return v === null || v === undefined ? "" : String(v);
  return d.toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
}

/** "just now" · "5 min ago" · "3 h ago" · "2 d ago". "" when the time cannot be read. */
export function formatAgo(v: number | string | null | undefined, now = Date.now()): string {
  const d = toDate(v);
  if (!d) return "";
  const s = Math.max(0, Math.floor((now - d.getTime()) / 1000));
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return `${Math.floor(s / 86400)} d ago`;
}

// ---------------------------------------------------------------------------------------------------------
// Optional numeric fields (blank = unlimited / backend default)
// ---------------------------------------------------------------------------------------------------------

export interface NumberRule {
  integer?: boolean;
  min?: number; // inclusive
  exclusiveMin?: number;
  max?: number; // inclusive
}

/** Parse an optional numeric field as typed. Blank → no value and no error. */
export function parseOptionalNumber(text: string, rule: NumberRule = {}): { value?: number; error?: string } {
  const raw = text.trim();
  if (!raw) return {};
  const n = /^[+-]?(\d+\.?\d*|\.\d+)$/.test(raw) ? Number(raw) : NaN;
  if (!Number.isFinite(n)) return { error: "Enter a number, or leave blank." };
  if (rule.integer && !Number.isInteger(n)) return { error: "Enter a whole number." };
  if (rule.min !== undefined && n < rule.min) return { error: `Enter ${rule.min} or more.` };
  if (rule.exclusiveMin !== undefined && n <= rule.exclusiveMin) return { error: `Enter a number above ${rule.exclusiveMin}.` };
  if (rule.max !== undefined && n > rule.max) return { error: `Enter ${rule.max} or less.` };
  return { value: n };
}

// ---------------------------------------------------------------------------------------------------------
// Agent-map lineage
// ---------------------------------------------------------------------------------------------------------

export interface LineageNode {
  id: string;
  parentId?: string | null;
  feeders?: string[] | null;
}

/** The ids on a node's lineage: itself, everything upstream of it (its parent chain plus the agents that fed
 *  data into any of those) and everything downstream (its children plus the agents it feeds). Siblings and
 *  the other branches of its ancestors are NOT included. An unknown id gives an empty set. */
export function lineageSet(nodes: LineageNode[], id: string): Set<string> {
  const known = new Set(nodes.map((n) => n.id));
  const out = new Set<string>();
  if (!known.has(id)) return out;
  const up = new Map<string, string[]>();
  const down = new Map<string, string[]>();
  for (const n of nodes) {
    const sources = [n.parentId, ...(n.feeders ?? [])].filter((s): s is string => !!s && known.has(s) && s !== n.id);
    up.set(n.id, sources);
    for (const s of sources) down.set(s, [...(down.get(s) ?? []), n.id]);
  }
  const walk = (edges: Map<string, string[]>) => {
    const seen = new Set<string>([id]);
    const stack = [id];
    while (stack.length) {
      for (const next of edges.get(stack.pop()!) ?? []) {
        if (seen.has(next)) continue;
        seen.add(next);
        stack.push(next);
      }
    }
    seen.forEach((x) => out.add(x));
  };
  walk(up);
  walk(down);
  return out;
}

// ---------------------------------------------------------------------------------------------------------
// Price table (settings.prices): model prefix → USD per 1M input / output tokens
// ---------------------------------------------------------------------------------------------------------

export interface PriceRow {
  prefix: string;
  in: string;
  out: string;
}

export function priceRows(prices: Record<string, { in?: number; out?: number }> | null | undefined): PriceRow[] {
  return Object.entries(prices ?? {}).map(([prefix, p]) => ({
    prefix,
    in: typeof p?.in === "number" ? String(p.in) : "",
    out: typeof p?.out === "number" ? String(p.out) : "",
  }));
}

/** Validate the edited rows. Fully blank rows are dropped; otherwise a row needs a prefix and two prices ≥ 0,
 *  and a prefix may appear once (compared case-insensitively, as the backend matches). */
export function parsePriceRows(rows: PriceRow[]): { prices?: Record<string, { in: number; out: number }>; error?: string } {
  const prices: Record<string, { in: number; out: number }> = {};
  const seen = new Set<string>();
  for (let i = 0; i < rows.length; i++) {
    const row = rows[i];
    const prefix = row.prefix.trim();
    if (!prefix && !row.in.trim() && !row.out.trim()) continue;
    if (!prefix) return { error: `Row ${i + 1}: enter a model prefix.` };
    if (seen.has(prefix.toLowerCase())) return { error: `Row ${i + 1}: ${prefix} is listed more than once.` };
    seen.add(prefix.toLowerCase());
    const input = parseOptionalNumber(row.in, { min: 0 });
    const output = parseOptionalNumber(row.out, { min: 0 });
    if (input.value === undefined || output.value === undefined) {
      return { error: `Row ${i + 1}: enter both prices as numbers of 0 or more.` };
    }
    prices[prefix] = { in: input.value, out: output.value };
  }
  return { prices };
}

/** "a, b ,c" → ["a", "b", "c"] (trimmed, blanks and repeats dropped). */
export function parseTags(text: string): string[] {
  const out: string[] = [];
  for (const raw of text.split(",")) {
    const tag = raw.trim();
    if (tag && !out.includes(tag)) out.push(tag);
  }
  return out;
}
