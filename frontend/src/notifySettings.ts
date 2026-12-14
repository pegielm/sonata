// Pure logic for the Notifications settings (backend/app/notify.py). No React, no I/O.

import type { NotifyEvent, NotifyFormat, NotifySettings } from "./types";

export const NOTIFY_EVENTS: { value: NotifyEvent; label: string; hint: string }[] = [
  { value: "finding", label: "New finding", hint: "A finding at or above the minimum severity is recorded." },
  { value: "validated", label: "Validated finding", hint: "Such a finding is confirmed by a validator." },
  { value: "approval", label: "Approval waiting", hint: "A request still waits for your approval after the delay." },
  { value: "question", label: "Question waiting", hint: "An agent question still waits for you after the delay." },
];
export const NOTIFY_FORMATS: { value: NotifyFormat; label: string }[] = [
  { value: "json", label: "Generic JSON" },
  { value: "slack", label: "Slack-compatible ({\"text\": …})" },
  { value: "discord", label: "Discord ({\"content\": …})" },
];
export const NOTIFY_SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;

export interface NotifyForm {
  enabled: boolean;
  url: string; // a NEW url typed by the operator ("" = keep the stored one)
  clearUrl: boolean;
  format: NotifyFormat;
  minSeverity: NotifySettings["min_severity"];
  events: NotifyEvent[];
  delay: string;
}

/** What PUT /api/settings accepts under `notify` (url absent = keep, "" = clear). */
export interface NotifyPatch {
  enabled?: boolean;
  url?: string;
  format?: NotifyFormat;
  min_severity?: NotifySettings["min_severity"];
  events?: NotifyEvent[];
  delay_s?: number;
}

const ALL_EVENTS = NOTIFY_EVENTS.map((e) => e.value);

export function notifyFormFrom(n?: Partial<NotifySettings> | null): NotifyForm {
  return {
    enabled: n?.enabled === true,
    url: "",
    clearUrl: false,
    format: NOTIFY_FORMATS.some((f) => f.value === n?.format) ? (n!.format as NotifyFormat) : "json",
    minSeverity: (NOTIFY_SEVERITIES as readonly string[]).includes(n?.min_severity ?? "") ? n!.min_severity! : "high",
    events: Array.isArray(n?.events) ? n!.events.filter((e) => ALL_EVENTS.includes(e)) : [...ALL_EVENTS],
    delay: typeof n?.delay_s === "number" ? String(n.delay_s) : "30",
  };
}

/** null when the text is a usable webhook URL (or empty), else the reason. Mirrors the backend check. */
export function webhookUrlError(text: string): string | null {
  const t = text.trim();
  if (!t) return null;
  let u: URL;
  try {
    u = new URL(t);
  } catch {
    return "Enter a full http(s) URL.";
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") return "Only http and https URLs are supported.";
  if (!u.hostname) return "The URL needs a host.";
  if (u.username || u.password) return "Put credentials in the path or query, not user:password@host.";
  return null;
}

export function delayError(text: string): string | null {
  const n = Number(text.trim());
  if (!text.trim() || !Number.isFinite(n) || n < 0 || n > 3600) return "Between 0 and 3600 seconds.";
  return null;
}

/** The PUT payload for a valid form; null when the form has an error. */
export function notifyPatch(f: NotifyForm): NotifyPatch | null {
  if (webhookUrlError(f.url) || delayError(f.delay)) return null;
  const out: NotifyPatch = {
    enabled: f.enabled,
    format: f.format,
    min_severity: f.minSeverity,
    events: ALL_EVENTS.filter((e) => f.events.includes(e)),
    delay_s: Number(f.delay.trim()),
  };
  if (f.clearUrl) out.url = "";
  else if (f.url.trim()) out.url = f.url.trim();
  return out;
}

/** True when turning notifications on would do nothing because no URL is stored or entered. */
export function missingUrl(f: NotifyForm, stored?: Partial<NotifySettings> | null): boolean {
  return f.enabled && (f.clearUrl || (!f.url.trim() && !stored?.url_set));
}
