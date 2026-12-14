// Reasoning controls (thinking on/off + reasoning effort) for own-loop (OpenAI-compatible) connections and
// sessions. Pure: which kinds accept them, which effort levels a model supports, and the tri-state mapping.

import type { Provider } from "./types";

/** Connection kinds whose requests the backend builds itself — the only ones where a context-window
 *  override, a thinking switch or a reasoning effort can be applied. Claude / Copilot / Cursor / Codex
 *  runtimes manage these themselves. */
export const OWN_LOOP_KINDS = new Set([
  "openai", "deepseek", "ollama", "openai-compatible", "gemini", "antigravity", "openrouter", "groq", "together",
]);
export const acceptsReasoning = (kind: string | null | undefined): boolean => !!kind && OWN_LOOP_KINDS.has(kind);

/** Used when the backend has not reported the levels a model supports. */
export const EFFORT_FALLBACK = ["none", "low", "medium", "high", "max"];
/** Every level the backend accepts, weakest first — the display order for whatever a model supports. */
const EFFORT_ORDER = ["none", "minimal", "low", "medium", "high", "xhigh", "max"];

export const effortLabel = (level: string): string => (level ? level.charAt(0).toUpperCase() + level.slice(1) : "Default");

export type Thinking = "default" | "on" | "off";
export const THINKING_OPTIONS: { value: Thinking; label: string }[] = [
  { value: "default", label: "Default" },
  { value: "on", label: "On" },
  { value: "off", label: "Off" },
];
export const thinkingFrom = (v: boolean | null | undefined): Thinking => (v === true ? "on" : v === false ? "off" : "default");
export const thinkingValue = (t: Thinking): boolean | null => (t === "on" ? true : t === "off" ? false : null);
export const thinkingLabel = (v: boolean | null | undefined): string => (v === true ? "On" : v === false ? "Off" : "Default");

export interface ModelMeta {
  maxOutputTokens: number | null;
  effortLevels: string[] | null; // null = unknown
  effortDefault: string | null;
}

const strings = (v: unknown): string[] | null => {
  if (!Array.isArray(v)) return null;
  const out = v.filter((x): x is string => typeof x === "string" && !!x.trim()).map((x) => x.trim().toLowerCase());
  return out.length ? out : null;
};

/** What the backend knows about one model of a connection (`model_meta`; every field null when it knows
 *  nothing about the model). */
export function modelMeta(provider: Provider, model: string | null | undefined): ModelMeta {
  const entry = model ? provider.model_meta?.[model] : null;
  const max = entry?.max_output_tokens;
  const dflt = entry?.effort?.default_level;
  return {
    maxOutputTokens: typeof max === "number" && max > 0 ? max : null,
    effortLevels: strings(entry?.effort?.supported_levels),
    effortDefault: typeof dflt === "string" && dflt.trim() ? dflt.trim().toLowerCase() : null,
  };
}

/** The effort levels to offer. For one model: its supported levels when known. For a whole connection (no
 *  model): the union over its models, in fallback order — else the fallback list. `current` is always kept
 *  selectable so an existing value is never silently dropped from the control. */
export function effortLevels(provider: Provider | null | undefined, model?: string | null, current?: string | null): string[] {
  let levels: string[] | null = null;
  if (provider) {
    if (model) levels = modelMeta(provider, model).effortLevels;
    else {
      const all = Object.keys(provider.model_meta ?? {}).flatMap((m) => modelMeta(provider, m).effortLevels ?? []);
      if (all.length) {
        const known = EFFORT_ORDER.filter((l) => all.includes(l));
        levels = [...known, ...[...new Set(all)].filter((l) => !EFFORT_ORDER.includes(l))];
      }
    }
  }
  const out = levels ?? EFFORT_FALLBACK;
  const cur = (current ?? "").trim().toLowerCase();
  return cur && !out.includes(cur) ? [...out, cur] : out;
}
