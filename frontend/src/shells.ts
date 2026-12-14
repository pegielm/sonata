// "Agent shells": which shells own-loop agents may run commands in, and which one is the default. Pure
// helpers over the settings record — `agent_shells` (ordered, first = default, or ["auto"]), falling back to
// the legacy `powershell_tool` boolean when the list is absent.

import type { AppSettings } from "./types";

export const SHELL_KINDS = ["wsl", "git-bash", "bash", "cmd", "powershell"] as const;
export const SHELL_LABEL: Record<string, string> = {
  wsl: "WSL", "git-bash": "Git Bash", bash: "Bash", cmd: "Command Prompt (cmd)", powershell: "Windows PowerShell",
};
export const shellLabel = (kind: string): string => SHELL_LABEL[kind] ?? kind;

export interface ShellInfo {
  kind: string;
  available: boolean;
  path: string | null;
  python: string | null;
  workspacePathExample: string | null;
  reason: string | null; // why it is unavailable, when the backend says
}

const text = (v: unknown): string | null => (typeof v === "string" && v.trim() ? v : null);

/** The shells the backend detected, in the standard order; kinds it did not report are listed as unknown
 *  (selectable, since nothing says they are missing). */
export function shellInfos(settings: AppSettings | null | undefined): ShellInfo[] {
  const served = Array.isArray(settings?.shells) ? settings!.shells! : [];
  const byKind = new Map<string, ShellInfo>();
  for (const raw of served) {
    if (!raw || typeof raw !== "object" || typeof raw.kind !== "string") continue;
    byKind.set(raw.kind, {
      kind: raw.kind,
      available: raw.available !== false,
      path: text(raw.path),
      python: text(raw.python),
      workspacePathExample: text(raw.workspace_path_example),
      reason: raw.available === false ? text(raw.note) ?? "Not found on this machine" : null,
    });
  }
  const kinds = [...SHELL_KINDS, ...[...byKind.keys()].filter((k) => !(SHELL_KINDS as readonly string[]).includes(k))];
  return kinds
    .filter((kind) => byKind.has(kind) || !served.length)
    .map((kind) => byKind.get(kind) ?? { kind, available: true, path: null, python: null, workspacePathExample: null, reason: null });
}

export interface ShellSelection {
  auto: boolean; // no explicit list: the backend picks from whatever is available
  enabled: string[]; // ordered; the first is the default
}

/** The current selection. Without `agent_shells` the legacy switch decides: auto, minus PowerShell when
 *  `powershell_tool` was turned off. */
export function shellSelection(settings: AppSettings | null | undefined, infos: ShellInfo[] = shellInfos(settings)): ShellSelection {
  const list = settings?.agent_shells;
  if (Array.isArray(list) && list.length && !(list.length === 1 && list[0] === "auto")) {
    return { auto: false, enabled: [...new Set(list.filter((k) => typeof k === "string" && k !== "auto"))] };
  }
  if (!Array.isArray(list) && settings?.powershell_tool === false) {
    return { auto: false, enabled: infos.filter((i) => i.available && i.kind !== "powershell").map((i) => i.kind) };
  }
  return { auto: true, enabled: [] };
}

/** The `agent_shells` value to save for a selection (an empty explicit list is not allowed: it means auto). */
export const shellsPayload = (sel: ShellSelection): string[] => (sel.auto || !sel.enabled.length ? ["auto"] : sel.enabled);

/** Tick or untick one shell. Leaving auto starts from the shells that are available, so unticking one in
 *  auto mode disables exactly that one. A newly ticked shell goes last (the default does not change). */
export function toggleShell(sel: ShellSelection, kind: string, on: boolean, infos: ShellInfo[]): ShellSelection {
  const base = sel.auto ? infos.filter((i) => i.available).map((i) => i.kind) : sel.enabled;
  const enabled = on ? (base.includes(kind) ? base : [...base, kind]) : base.filter((k) => k !== kind);
  return enabled.length ? { auto: false, enabled } : { auto: true, enabled: [] };
}

/** Make one shell the default: it moves to the front (and is enabled if it was not). */
export function setDefaultShell(sel: ShellSelection, kind: string, infos: ShellInfo[]): ShellSelection {
  const base = sel.auto ? infos.filter((i) => i.available).map((i) => i.kind) : sel.enabled;
  return { auto: false, enabled: [kind, ...base.filter((k) => k !== kind)] };
}
