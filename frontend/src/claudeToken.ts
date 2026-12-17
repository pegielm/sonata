// Pure logic for the Claude long-lived token used by Docker workers (backend/app/claude_auth.py). No React, no I/O.

import type { ClaudeSettings, PentestAgent, SandboxBackends } from "./types";

/** What PUT /api/settings accepts under `claude` (absent = keep the stored token, "" = remove it). */
export interface ClaudeTokenPatch {
  oauth_token?: string;
}

/** null when the text is empty or looks like a usable token, else the reason. Mirrors claude_auth.validate_token
 *  and never echoes the value. */
export function claudeTokenError(text: string): string | null {
  const t = text.trim();
  if (!t) return null;
  if (t.length < 16 || t.length > 4096) return "The token is 16 to 4096 characters long.";
  if (!/^[\x21-\x7e]+$/.test(t)) return "Paste the token as one line, without spaces.";
  return null;
}

/** The PUT payload: a new token, a removal, or null when there is nothing (valid) to save. */
export function claudeTokenPatch(value: string, remove: boolean): ClaudeTokenPatch | null {
  if (remove) return { oauth_token: "" };
  const t = value.trim();
  if (!t || claudeTokenError(t)) return null;
  return { oauth_token: t };
}

/** Does this roster put Claude seats to work? A seat without a runtime runs on Claude, and so does a pentest
 *  whose roster is not chosen yet. */
export function usesClaudeSeats(agents?: PentestAgent[] | null): boolean {
  if (!agents || agents.length === 0) return true;
  return agents.some((a) => !a.runtime || a.runtime.trim().toLowerCase() === "claude");
}

export type ClaudeDockerHint = { tone: "error" | "warn"; text: string };

/** The hint under Isolation → Docker when Claude workers cannot authenticate in the container (null = fine or
 *  unknown). `settings` is the live settings view, so a token saved a moment ago counts at once. */
export function claudeDockerHint(
  backends: SandboxBackends | null,
  settings: ClaudeSettings | null | undefined,
  claudeSeats: boolean,
): ClaudeDockerHint | null {
  if (!claudeSeats || !backends || backends.claude_token_set === undefined) return null;
  if (backends.claude_token_set || backends.claude_api_key_set || settings?.oauth_token_set || settings?.api_key_set) return null;
  if (backends.claude_mount_opt_in) {
    return {
      tone: "warn",
      text: "SONATA_SANDBOX_CREDS_CLAUDE mounts your Claude login into the container. The CLI there may refresh it and log you out on this machine. Prefer a long-lived token.",
    };
  }
  return {
    tone: "error",
    text: "Claude workers in Docker need a long-lived token. Run `claude setup-token` and add the token in Settings → Connections, or set CLAUDE_CODE_OAUTH_TOKEN. Without it they are refused.",
  };
}
