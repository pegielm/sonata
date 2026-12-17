import type { RuntimeDef } from "./types";

// Known Claude model ids (fallback used only before /api/runtimes loads). Leaving the model blank
// uses your Claude login's default — the safest choice.
export const KNOWN_CLAUDE_MODELS = [
  "claude-opus-5-5",
  "claude-sonnet-5-5",
  "claude-haiku-5-5",
  "claude-opus-4-8",
  "claude-sonnet-4-6",
  "claude-haiku-4-5-20251001",
];

/** Compact display form for a model id (e.g. "claude-opus-4-8" → "opus-4-8", "claude-haiku-4.5" → "haiku-4.5"). */
export function shortModel(m?: string | null): string {
  if (!m) return "default";
  return m.replace(/^claude-/, "").replace(/-\d{8}$/, "");
}

/** The provider DROPDOWN key for a stored (runtime, provider_id) — e.g. ("openai","6b24") → "openai:6b24". */
export function keyFor(
  runtime: string | null | undefined,
  providerId: string | null | undefined,
  runtimes: RuntimeDef[],
): string {
  const rt = runtime || "claude";
  const d = runtimes.find(
    (r) => (r.runtime ?? r.key) === rt && (r.provider_id ?? undefined) === (providerId ?? undefined),
  );
  return d?.key ?? rt;
}

/** Split a dropdown key back into the backend {runtime, provider_id} to send on launch. */
export function runtimeAndProvider(
  key: string,
  runtimes: RuntimeDef[],
): { runtime: string; provider_id?: string } {
  const d = runtimes.find((r) => r.key === key);
  return { runtime: d?.runtime ?? d?.key ?? key, provider_id: d?.provider_id };
}

/** The selectable models for a provider dropdown key, falling back to the Claude set before load. */
export function modelsForKey(key: string | undefined, runtimes: RuntimeDef[]): string[] {
  const d = runtimes.find((r) => r.key === (key || "claude"));
  if (d) return d.models;
  return (key || "claude") === "claude" ? KNOWN_CLAUDE_MODELS : [];
}

/** The provider/connection display name (e.g. "Claude Code", "Copilot CLI", "DeepSeek"). */
export function providerLabel(
  runtime?: string | null,
  providerId?: string | null,
  runtimes?: RuntimeDef[],
): string {
  const rt = runtime || "claude";
  if (rt === "openai" && providerId && runtimes) {
    return runtimes.find((r) => r.provider_id === providerId)?.label ?? "OpenAI";
  }
  if (runtimes) {
    const d = runtimes.find((r) => (r.runtime ?? r.key) === rt && !r.provider_id);
    if (d) return d.label;
  }
  return rt === "copilot" ? "Copilot CLI" : rt === "claude" ? "Claude Code" : rt;
}

/** Short "provider · model" label for agent titles (e.g. "copilot · haiku-4.5", "deepseek · deepseek-chat"). */
export function providerModelLabel(
  runtime?: string | null,
  model?: string | null,
  providerId?: string | null,
  runtimes?: RuntimeDef[],
): string {
  let prov = runtime || "claude";
  if (prov === "openai" && providerId && runtimes) {
    prov = (runtimes.find((r) => r.provider_id === providerId)?.label ?? "openai").toLowerCase();
  }
  return `${prov} · ${shortModel(model)}`;
}
