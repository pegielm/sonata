// The ONE wording of the two auto-approve toggles. Every place that names them — the Overview's live
// controls, the pentest settings form, its confirm dialogs and collapsed summary, the setup summary and the
// header badges — reads from here, so they cannot drift apart again.
//
// The two are independent dimensions:
//   · auto_approve_risky        — WHAT the action does: destructive, privileged or otherwise risky.
//   · auto_approve_out_of_scope — WHERE it goes: a destination outside the scope list.
// An action that is both risky and out of scope is only auto-approved when both are on.

import type { AutonomyLevel, Pentest } from "./types";

export type ApprovalKey = "risky" | "outOfScope";

export interface ApprovalCopy {
  field: "auto_approve_risky" | "auto_approve_out_of_scope";
  label: string; // the toggle's own label
  noun: string; // what it is about, for a key/value row ("Risky actions")
  badge: string; // the on-state warning badge
  short: string; // one line under a compact switch
  hint: string; // the full explanation under the toggle / in a tooltip
  confirmTitle: string;
  confirmMessage: string;
  confirmLabel: string;
}

const BOTH = "An action that is both risky and out of scope needs both toggles.";

export const APPROVAL_COPY: Record<ApprovalKey, ApprovalCopy> = {
  risky: {
    field: "auto_approve_risky",
    label: "Auto-approve risky actions",
    noun: "Risky actions",
    badge: "Risky actions auto-approved",
    short: "Destructive and privileged actions run without asking you.",
    hint:
      "Destructive, privileged and other risky actions are approved without asking you. In-scope state-changing " +
      "HTTP requests are then never held, at any autonomy level and whatever the HTTP write policy says. " +
      "It does not cover destinations outside the scope: that is the out-of-scope toggle. " + BOTH,
    confirmTitle: "Auto-approve risky actions?",
    confirmMessage:
      "Destructive, privileged and other risky actions will be approved without asking you. Agents can then " +
      "delete data and run commands as an administrator, and in-scope state-changing HTTP requests (POST, PUT, " +
      "PATCH, DELETE) are never held, at any autonomy level and regardless of the HTTP write policy. This does " +
      "not approve destinations outside the " +
      "scope: an action that is both risky and out of scope still waits for you unless out-of-scope " +
      "auto-approval is on too.",
    confirmLabel: "Auto-approve risky actions",
  },
  outOfScope: {
    field: "auto_approve_out_of_scope",
    label: "Auto-approve out-of-scope",
    noun: "Out-of-scope destinations",
    badge: "Out-of-scope auto-approved",
    short: "Destinations outside the scope list are not held for you.",
    hint:
      "Actions whose destination is outside the scope list are approved without asking you. HTTP requests to " +
      "out-of-scope hosts are then never held, whatever the method, at any autonomy level and whatever the HTTP " +
      "write policy says. It does not cover risky actions. " + BOTH,
    confirmTitle: "Auto-approve out-of-scope destinations?",
    confirmMessage:
      "Actions whose destination is outside the scope list will be approved without asking you, so agents can " +
      "reach systems you did not authorise. HTTP requests to out-of-scope hosts are then never held, whatever " +
      "the method, at any autonomy level and regardless of the HTTP write policy. This does not approve risky actions: " +
      "an action that is both risky and out of scope still waits for you unless risky auto-approval is on too.",
    confirmLabel: "Auto-approve out-of-scope",
  },
};

export const APPROVAL_KEYS: ApprovalKey[] = ["risky", "outOfScope"];

/** What the HTTP write policy still governs given the two toggles: each toggle takes its own requests out of
 *  the policy's hands. null = the policy applies as usual. */
export function httpWritePolicyNote(state: Record<ApprovalKey, boolean>): string | null {
  if (state.risky && state.outOfScope) return "Not in effect: both auto-approve toggles are on, so no HTTP request is held. It applies only while a toggle is off.";
  if (state.risky) return "Overridden for in-scope requests by Auto-approve risky actions: it applies only while that toggle is off.";
  if (state.outOfScope) return "Out-of-scope requests are not held (Auto-approve out-of-scope is on); this policy still decides in-scope write requests.";
  return null;
}

/** Appended to a confirm message by the settings form, where the change is not applied until Save. */
export const APPROVAL_ON_SAVE = " This takes effect when you save.";

/** Is this auto-approval on for the pentest? */
export const approvalOn = (pentest: Partial<Pentest> | null | undefined, key: ApprovalKey): boolean =>
  !!pentest?.[APPROVAL_COPY[key].field];

/** The value shown for one toggle in a read-only summary. */
export const approvalValue = (on: boolean): string => (on ? "Auto-approved" : "Ask the operator");

/** "Risky actions auto-approved · Out-of-scope auto-approved" for a collapsed summary; [] when both are off. */
export function approvalSummary(state: Record<ApprovalKey, boolean>): string[] {
  return APPROVAL_KEYS.filter((key) => state[key]).map((key) => APPROVAL_COPY[key].badge);
}

/** How agents' questions are handled, with the "default" setting resolved against the autonomy level (the
 *  default is on at Autonomous only). */
export function autoAnswerLabel(
  setting: boolean | null | undefined,
  level: AutonomyLevel,
): { text: string; on: boolean; isDefault: boolean } {
  if (setting === true) return { text: "Auto-answered", on: true, isDefault: false };
  if (setting === false) return { text: "Ask the operator", on: false, isDefault: false };
  const on = level === "autonomous";
  return { text: on ? "Auto-answered (default at Autonomous)" : "Ask the operator (default below Autonomous)", on, isDefault: true };
}
