// Theme system — a theme is a palette + shape set declared on [data-theme] in index.css.
// This module owns the selected theme id, persists it, applies it to <html>, and exposes a
// tiny external store so the switcher (and anything else) can react to changes.

import { useSyncExternalStore } from "react";

export interface ThemeDef {
  id: string;
  label: string;
  swatch: string[]; // [background, surface, accent] — for the switcher preview dots
}

export const THEMES: ThemeDef[] = [
  { id: "light", label: "Light", swatch: ["#f7f7f8", "#ffffff", "#6959cf"] },
  { id: "dark", label: "Dark", swatch: ["#111113", "#18181b", "#9b8ce8"] },
];

const STORAGE_KEY = "theme";
const DEFAULT_THEME = "light";

// The redesign has one responsive shell. Keep this tiny store for settings/backward compatibility.
export type UiMode = "beautiful";
const UI_KEY = "uiMode";
export const UI_MODES: { id: UiMode; label: string; theme: string }[] = [
  { id: "beautiful", label: "Beautiful UI", theme: "light" },
];
let uiMode: UiMode = "beautiful";

export function applyUiMode(m: UiMode = uiMode) {
  document.documentElement.setAttribute("data-ui", m);
}
export function getUiMode(): UiMode {
  return uiMode;
}
export function setUiMode(m: UiMode) {
  uiMode = m;
  localStorage.setItem(UI_KEY, m);
  applyUiMode(m);
  listeners.forEach((l) => l());
}
export function useUiMode(): UiMode {
  return useSyncExternalStore(subscribe, getUiMode);
}

export function getStoredTheme(): string {
  const t = localStorage.getItem(STORAGE_KEY);
  return t && THEMES.some((x) => x.id === t) ? t : DEFAULT_THEME;
}

let current = getStoredTheme();
const listeners = new Set<() => void>();

/** Apply the theme to the document root (also called once at boot from main.tsx). */
export function applyTheme(id: string) {
  document.documentElement.setAttribute("data-theme", id);
}

export function setTheme(id: string) {
  if (!THEMES.some((x) => x.id === id)) return;
  current = id;
  localStorage.setItem(STORAGE_KEY, id);
  applyTheme(id);
  listeners.forEach((l) => l());
}

function subscribe(l: () => void) {
  listeners.add(l);
  return () => listeners.delete(l);
}

function getSnapshot() {
  return current;
}

export function useTheme(): string {
  return useSyncExternalStore(subscribe, getSnapshot);
}

// ============================================================================
// Custom theme overrides — a thin layer on TOP of the selected preset. Each field, when set, is written as
// an inline CSS variable on <html> (inline style beats the [data-theme] attribute rules), so the preset
// still supplies everything the user didn't override. Persisted; reset clears the whole layer.
// ============================================================================
export interface ThemeOverrides {
  primary?: string; // button / action fill
  accent?: string; // secondary accent (links, rings)
  bg?: string; // app background
  surface?: string; // panels / cards
  text?: string; // main text color
  borderW?: number; // outline weight, px
  radius?: number; // corner radius base, px (drives the whole --r-* scale)
  font?: "mono" | "sans" | "system"; // UI chrome font
}

const OVR_KEY = "themeOverrides";
const FONTS: Record<NonNullable<ThemeOverrides["font"]>, string> = {
  mono: '"JetBrains Mono", "Cascadia Code", "SFMono-Regular", Consolas, monospace',
  sans: '"Inter", "Segoe UI", -apple-system, system-ui, sans-serif',
  system: '-apple-system, "Segoe UI", system-ui, Roboto, sans-serif',
};
// Every custom property this layer may set — cleared before each apply so unset fields fall back to preset.
const MANAGED = [
  "--primary",
  "--primary-hover",
  "--accent",
  "--bg",
  "--surface-2",
  "--surface-3",
  "--surface-hover",
  "--text",
  "--border-w",
  "--r-xs",
  "--r-sm",
  "--r-md",
  "--r-lg",
  "--r-xl",
  "--font-ui",
];

/** Shift a #rrggbb hex toward white (amt>0) or black (amt<0) by a 0–1 fraction. */
function shade(hex: string, amt: number): string {
  const m = /^#?([0-9a-f]{6})$/i.exec(hex.trim());
  if (!m) return hex;
  const n = parseInt(m[1], 16);
  const ch = [(n >> 16) & 255, (n >> 8) & 255, n & 255].map((c) =>
    Math.max(0, Math.min(255, Math.round(amt >= 0 ? c + (255 - c) * amt : c * (1 + amt)))),
  );
  return "#" + ch.map((c) => c.toString(16).padStart(2, "0")).join("");
}

let overrides: ThemeOverrides = getStoredOverrides();

export function getStoredOverrides(): ThemeOverrides {
  try {
    return JSON.parse(localStorage.getItem(OVR_KEY) || "{}") as ThemeOverrides;
  } catch {
    return {};
  }
}

export function applyOverrides(o: ThemeOverrides = overrides) {
  const s = document.documentElement.style;
  MANAGED.forEach((p) => s.removeProperty(p)); // clear first → unset fields fall back to the preset token
  if (o.primary) {
    s.setProperty("--primary", o.primary);
    s.setProperty("--primary-hover", shade(o.primary, 0.12));
  }
  if (o.accent) s.setProperty("--accent", o.accent);
  if (o.bg) s.setProperty("--bg", o.bg);
  if (o.surface) {
    s.setProperty("--surface-2", o.surface);
    s.setProperty("--surface-3", shade(o.surface, 0.06));
    s.setProperty("--surface-hover", shade(o.surface, 0.12));
  }
  if (o.text) s.setProperty("--text", o.text);
  if (typeof o.borderW === "number") s.setProperty("--border-w", `${o.borderW}px`);
  if (typeof o.radius === "number") {
    const r = o.radius;
    s.setProperty("--r-xs", `${Math.max(0, r - 4)}px`);
    s.setProperty("--r-sm", `${Math.max(0, r - 3)}px`);
    s.setProperty("--r-md", `${r}px`);
    s.setProperty("--r-lg", `${r + 2}px`);
    s.setProperty("--r-xl", `${r + 6}px`);
  }
  if (o.font) s.setProperty("--font-ui", FONTS[o.font]);
}

export function getOverrides(): ThemeOverrides {
  return overrides;
}

export function setOverrides(patch: Partial<ThemeOverrides>) {
  overrides = { ...overrides, ...patch };
  // strip empty values so they revert to the preset instead of persisting a blank
  (Object.keys(overrides) as (keyof ThemeOverrides)[]).forEach((k) => {
    const v = overrides[k];
    if (v === undefined || v === "" || v === null) delete overrides[k];
  });
  localStorage.setItem(OVR_KEY, JSON.stringify(overrides));
  applyOverrides();
  listeners.forEach((l) => l());
}

export function resetOverrides() {
  overrides = {};
  localStorage.removeItem(OVR_KEY);
  applyOverrides();
  listeners.forEach((l) => l());
}

export function useOverrides(): ThemeOverrides {
  return useSyncExternalStore(subscribe, getOverrides);
}

// ============================================================================
// Custom themes — a NAMED snapshot of {base preset + overrides}. Lets the operator build their own theme
// from scratch (pick a base, tweak, save) rather than only editing a preset in place. Stored on this browser.
// ============================================================================
export interface CustomTheme {
  id: string;
  label: string;
  base: string; // the preset it layers on
  overrides: ThemeOverrides;
}

const CUSTOM_KEY = "customThemes";
let customThemes: CustomTheme[] = loadCustomThemes();

function loadCustomThemes(): CustomTheme[] {
  try {
    return JSON.parse(localStorage.getItem(CUSTOM_KEY) || "[]") as CustomTheme[];
  } catch {
    return [];
  }
}
function persistCustom() {
  localStorage.setItem(CUSTOM_KEY, JSON.stringify(customThemes));
}

export function getCustomThemes(): CustomTheme[] {
  return customThemes;
}

/** Snapshot the CURRENT preset + overrides as a new named theme. */
export function saveCustomTheme(label: string): CustomTheme {
  const ct: CustomTheme = {
    id: "c_" + Date.now().toString(36),
    label: label.trim() || "My theme",
    base: current,
    overrides: { ...overrides },
  };
  customThemes = [...customThemes, ct];
  persistCustom();
  listeners.forEach((l) => l());
  return ct;
}

export function deleteCustomTheme(id: string) {
  customThemes = customThemes.filter((c) => c.id !== id);
  persistCustom();
  listeners.forEach((l) => l());
}

/** Apply a saved custom theme: switch to its base preset, then load its exact override layer. */
export function loadCustomTheme(ct: CustomTheme) {
  setTheme(ct.base); // sets data-theme + persists the preset
  overrides = { ...ct.overrides };
  localStorage.setItem(OVR_KEY, JSON.stringify(overrides));
  applyOverrides();
  listeners.forEach((l) => l());
}

export function useCustomThemes(): CustomTheme[] {
  return useSyncExternalStore(subscribe, getCustomThemes);
}
