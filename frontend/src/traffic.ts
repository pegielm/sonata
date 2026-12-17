// Pure logic for the Traffic view: the recorded HTTP evidence of a pentest (backend/app/traffic_api.py).
// No React, no I/O. Every reader is defensive: older evidence lacks fields.

export interface TrafficItem {
  id: string;
  tool: string; // http_request | raw_http_request | other
  method: string;
  url: string;
  status: number | null;
  elapsed_ms: number | null;
  started_at: string | null;
  response_bytes: number | null;
  truncated: boolean;
  refused: boolean;
  reason: string | null;
  error: string | null;
  replay_of: string | null;
  findings: string[];
  replayable: boolean;
}

export interface TrafficDetail extends TrafficItem {
  request: string;
  request_cut: boolean;
  response: string;
  response_cut: boolean;
  intact: boolean | null; // stored response hash still matches (null = nothing stored)
  redirects: string[];
}

export interface ReplayResult {
  original: TrafficItem;
  replay: Omit<Partial<TrafficItem>, "id"> & { id: string | null };
  refused: boolean;
  reason: string | null;
  error: string | null;
  dropped_headers: string[];
  pacing_note: string;
  comparison: { status_same: boolean | null; body_same: boolean | null; size_delta: number | null };
}

export type StatusFilter = "all" | "2xx" | "3xx" | "4xx" | "5xx" | "failed";
export const STATUS_FILTERS: { value: StatusFilter; label: string }[] = [
  { value: "all", label: "All" },
  { value: "2xx", label: "2xx" },
  { value: "3xx", label: "3xx" },
  { value: "4xx", label: "4xx" },
  { value: "5xx", label: "5xx" },
  { value: "failed", label: "Failed" },
];

const str = (v: unknown): string => (typeof v === "string" ? v : "");
const numOrNull = (v: unknown): number | null => (typeof v === "number" && Number.isFinite(v) ? v : null);

/** Normalise one row from the API (unknown shape → a complete TrafficItem; null when it has no id). */
export function asTrafficItem(v: unknown): TrafficItem | null {
  if (!v || typeof v !== "object") return null;
  const o = v as Record<string, unknown>;
  const id = str(o.id);
  if (!id) return null;
  return {
    id,
    tool: str(o.tool) || "other",
    method: str(o.method).toUpperCase(),
    url: str(o.url),
    status: numOrNull(o.status),
    elapsed_ms: numOrNull(o.elapsed_ms),
    started_at: str(o.started_at) || null,
    response_bytes: numOrNull(o.response_bytes),
    truncated: o.truncated === true,
    refused: o.refused === true,
    reason: str(o.reason) || null,
    error: str(o.error) || null,
    replay_of: str(o.replay_of) || null,
    findings: Array.isArray(o.findings) ? o.findings.filter((x): x is string => typeof x === "string") : [],
    replayable: o.replayable === true,
  };
}

/** The status bucket of an exchange: "2xx" … "5xx", or "failed" when nothing came back (refused / error). */
export function statusBucket(item: Pick<TrafficItem, "status" | "refused" | "error">): Exclude<StatusFilter, "all"> | "1xx" {
  const s = item.status;
  if (s === null || s === undefined) return "failed";
  if (s >= 500) return "5xx";
  if (s >= 400) return "4xx";
  if (s >= 300) return "3xx";
  if (s >= 200) return "2xx";
  return "1xx";
}

export type Tone = "neutral" | "success" | "info" | "warning" | "danger";
export function statusTone(item: Pick<TrafficItem, "status" | "refused" | "error">): Tone {
  const b = statusBucket(item);
  return b === "2xx" ? "success" : b === "3xx" ? "info" : b === "4xx" ? "warning" : b === "5xx" || b === "failed" ? "danger" : "neutral";
}

/** The short status label: "200", "refused", "error". */
export function statusLabel(item: Pick<TrafficItem, "status" | "refused" | "error">): string {
  if (item.status !== null && item.status !== undefined) return String(item.status);
  return item.refused ? "refused" : item.error ? "error" : "—";
}

export interface TrafficQuery {
  status: StatusFilter;
  query: string;
  linkedOnly: boolean;
}

/** Filter by status bucket, a free-text search over method / URL / id, and "only evidence cited by a finding". */
export function filterTraffic(items: TrafficItem[], q: TrafficQuery): TrafficItem[] {
  const needle = q.query.trim().toLowerCase();
  return items.filter((it) => {
    if (q.status !== "all" && statusBucket(it) !== q.status) return false;
    if (q.linkedOnly && it.findings.length === 0) return false;
    if (!needle) return true;
    return `${it.method} ${it.url} ${it.id} ${it.status ?? ""}`.toLowerCase().includes(needle);
  });
}

/** Methods that do not change state on the target; anything else asks before a replay. */
export const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);
export function replayNeedsConfirm(method: string): boolean {
  return !SAFE_METHODS.has((method || "").toUpperCase());
}

/** Parse "Name: value" lines into header overrides. Blank lines are skipped; a line without a colon is an error. */
export function parseHeaderOverrides(text: string): { headers: Record<string, string>; error: string | null } {
  const headers: Record<string, string> = {};
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line) continue;
    const i = line.indexOf(":");
    if (i <= 0) return { headers: {}, error: `Not a header line: "${line.slice(0, 40)}". Use Name: value.` };
    headers[line.slice(0, i).trim()] = line.slice(i + 1).trim();
  }
  return { headers, error: null };
}

/** One sentence describing a replay outcome against the original exchange. */
export function replaySummary(r: ReplayResult): string {
  if (r.refused) return `Not sent: ${r.reason || "refused"}.`;
  if (r.error && (r.replay.status === null || r.replay.status === undefined)) return `Replay failed: ${r.error}.`;
  const parts: string[] = [];
  const before = statusLabel(r.original);
  const after = r.replay.status ?? null;
  if (r.comparison.status_same === true) parts.push(`Same status (${after}).`);
  else parts.push(`Status changed: ${before} → ${after ?? "none"}.`);
  if (r.comparison.body_same === true) parts.push("Identical response body.");
  else if (r.comparison.body_same === false) {
    const d = r.comparison.size_delta;
    parts.push(d === null || d === undefined ? "Response body differs." : `Response body differs (${d >= 0 ? "+" : ""}${d} bytes).`);
  }
  if (r.dropped_headers.length) parts.push(`Not re-sent (stored redacted): ${r.dropped_headers.join(", ")}.`);
  if (r.pacing_note) parts.push(r.pacing_note);
  return parts.join(" ");
}
