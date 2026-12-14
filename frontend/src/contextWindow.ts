// A model connection's context window: reading it from the provider record (a manual override plus the
// per-model windows the provider reports) and parsing what the operator types. All access to the record's
// context-window fields goes through readContextWindow.

import type { Provider } from "./types";

export const CONTEXT_WINDOW_MAX = 10_000_000;

export type ContextWindowSource = "manual" | "auto" | "default";

export interface ContextWindowInfo {
  manual: number | null; // the operator's override, when one is set
  auto: number | null; // what the provider reported: the smallest window across its models, when known
  autoByModel: { model: string; tokens: number }[]; // the auto-pulled window of each model, largest first
  effective: number | null; // what agents on this connection get: the override, else the reported value
  source: ContextWindowSource;
}

const positive = (v: unknown): number | null => (typeof v === "number" && Number.isFinite(v) && v > 0 ? v : null);

/** The context window of a connection, read from the provider record:
 *   · `context_window`  — the operator's MANUAL override (null = none);
 *   · `context_windows` — {model: tokens}, pulled automatically from the provider by Test.
 *  A manual override wins for every model of the connection; without one each model uses its own auto value
 *  (`auto` is the smallest, the safe figure to show for the connection as a whole). */
export function readContextWindow(provider: Provider): ContextWindowInfo {
  const autoByModel = Object.entries(provider.context_windows ?? {})
    .map(([model, tokens]) => ({ model, tokens: positive(tokens) }))
    .filter((row): row is { model: string; tokens: number } => row.tokens !== null)
    .sort((x, y) => y.tokens - x.tokens || x.model.localeCompare(y.model));
  const auto = autoByModel.length ? Math.min(...autoByModel.map((row) => row.tokens)) : null;
  const manual = positive(provider.context_window);
  const effective = manual ?? auto;
  return { manual, auto, autoByModel, effective, source: manual !== null ? "manual" : auto !== null ? "auto" : "default" };
}

/** "auto: 1,048,576 · deepseek-flash, deepseek-pro" — the auto-pulled windows, models with the same window
 *  grouped on one line. [] when the provider reported none. */
export function autoWindowLines(info: ContextWindowInfo): string[] {
  const groups = new Map<number, string[]>();
  for (const { model, tokens } of info.autoByModel) groups.set(tokens, [...(groups.get(tokens) ?? []), model]);
  return [...groups].map(([tokens, models]) => `auto: ${tokens.toLocaleString("en-US")} · ${models.join(", ")}`);
}

/** Parse a typed context-window size. Accepts plain integers with optional separators ("128000",
 *  "128,000", "128_000") and the shorthands "128k" / "1m" / "1.5m". Blank input is neither a value nor an
 *  error. Everything else — text, zero, negatives, fractions of a token, more than 10,000,000 — is an error. */
export function parseContextWindow(input: string): { value: number | null; error: string | null } {
  const text = input.trim().toLowerCase().replace(/[,_\s]/g, "");
  if (!text) return { value: null, error: null };
  const match = /^([+-]?\d+(?:\.\d+)?)([km]?)$/.exec(text);
  if (!match) return { value: null, error: 'Enter a whole number of tokens, such as 128000, "128k" or "1m".' };
  const scale = match[2] === "k" ? 1_000 : match[2] === "m" ? 1_000_000 : 1;
  // Round away float noise from the multiplication (1.2 × 1000 = 1199.9999…) before the integer check.
  const tokens = Math.round(Number(match[1]) * scale * 1e6) / 1e6;
  if (!Number.isFinite(tokens)) return { value: null, error: "Enter a whole number of tokens." };
  if (tokens <= 0) return { value: null, error: "The context window must be greater than zero." };
  if (!Number.isInteger(tokens)) return { value: null, error: "The context window must be a whole number of tokens." };
  if (tokens > CONTEXT_WINDOW_MAX) {
    return { value: null, error: `The largest supported context window is ${CONTEXT_WINDOW_MAX.toLocaleString("en-US")} tokens.` };
  }
  return { value: tokens, error: null };
}
