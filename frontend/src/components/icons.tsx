// Crisp inline SVG icon set. One <Icon name=… /> component keeps every glyph consistent (stroke width,
// alignment, sizing) so we never fall back to unicode characters as pseudo-icons in the UI.
import type { CSSProperties } from "react";

export type IconName =
  | "minimize"
  | "restore"
  | "close"
  | "pause"
  | "play"
  | "stop"
  | "settings"
  | "branch"
  | "plus"
  | "check"
  | "chevron-down"
  | "chevron-right"
  | "chevron-left"
  | "chevron-up"
  | "grid"
  | "target"
  | "merge"
  | "broom"
  | "chat"
  | "eye"
  | "palette"
  | "copy"
  | "flag"
  | "refresh"
  | "trash"
  | "search"
  | "edit"
  | "send"
  | "warning"
  | "folder"
  | "sliders"
  | "windows"
  | "columns"
  | "document"
  | "terminal"
  | "dots"
  | "home"
  | "agents"
  | "database"
  | "shield"
  | "map"
  | "menu"
  | "moon"
  | "sun"
  | "sparkles";

const PATHS: Record<IconName, JSX.Element> = {
  minimize: <line x1="3.5" y1="12" x2="12.5" y2="12" />,
  terminal: (
    <>
      <rect x="2" y="3" width="12" height="10" rx="1.5" />
      <path d="M4.5 6.5 L6.5 8 L4.5 9.5" />
      <line x1="8" y1="9.7" x2="11" y2="9.7" />
    </>
  ),
  restore: <rect x="3.5" y="3.5" width="9" height="9" rx="1.5" />,
  close: (
    <>
      <line x1="4" y1="4" x2="12" y2="12" />
      <line x1="12" y1="4" x2="4" y2="12" />
    </>
  ),
  pause: (
    <>
      <line x1="6" y1="4" x2="6" y2="12" />
      <line x1="10" y1="4" x2="10" y2="12" />
    </>
  ),
  play: <path d="M5.5 4 L12 8 L5.5 12 Z" fill="currentColor" stroke="none" />,
  stop: <rect x="4.5" y="4.5" width="7" height="7" rx="1" fill="currentColor" stroke="none" />,
  // A proper cog (gear teeth around a hub), not the old sun/flower of thin radial spokes. Drawn on a
  // 24-unit grid and scaled into the shared 16 viewBox; stroke-width is pre-compensated so it matches the
  // 1.5 of every other icon after the 2/3 scale.
  settings: (
    <g transform="scale(0.6667)" strokeWidth={2.25}>
      <circle cx="12" cy="12" r="3.2" />
      <path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1 0 2.83 2 2 0 0 1-2.83 0l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-2 2 2 2 0 0 1-2-2v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83 0 2 2 0 0 1 0-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1-2-2 2 2 0 0 1 2-2h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 0-2.83 2 2 0 0 1 2.83 0l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 2-2 2 2 0 0 1 2 2v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 0 2 2 0 0 1 0 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 2 2 2 2 0 0 1-2 2h-.09a1.65 1.65 0 0 0-1.51 1z" />
    </g>
  ),
  branch: (
    <>
      <circle cx="4.5" cy="4" r="1.6" />
      <circle cx="11.5" cy="12" r="1.6" />
      <path d="M4.5 5.6v2.2a2.6 2.6 0 0 0 2.6 2.6h2.8" />
    </>
  ),
  plus: (
    <>
      <line x1="8" y1="3.5" x2="8" y2="12.5" />
      <line x1="3.5" y1="8" x2="12.5" y2="8" />
    </>
  ),
  check: <path d="M3.5 8.5 L6.5 11.5 L12.5 4.5" />,
  "chevron-down": <path d="M4 6 L8 10 L12 6" />,
  "chevron-right": <path d="M6 4 L10 8 L6 12" />,
  "chevron-left": <path d="M10 4 L6 8 L10 12" />,
  "chevron-up": <path d="M4 10 L8 6 L12 10" />,
  grid: (
    <>
      <rect x="3" y="3" width="4.5" height="4.5" rx="1" />
      <rect x="8.5" y="3" width="4.5" height="4.5" rx="1" />
      <rect x="3" y="8.5" width="4.5" height="4.5" rx="1" />
      <rect x="8.5" y="8.5" width="4.5" height="4.5" rx="1" />
    </>
  ),
  target: (
    <>
      <circle cx="8" cy="8" r="5" />
      <circle cx="8" cy="8" r="1.6" fill="currentColor" stroke="none" />
    </>
  ),
  merge: (
    <>
      <circle cx="4.5" cy="4" r="1.5" />
      <circle cx="4.5" cy="12" r="1.5" />
      <circle cx="11.5" cy="8" r="1.5" />
      <path d="M4.5 5.5v5M6 4.4c3 .4 4 1.6 4 3.6M6 11.6c3-.4 4-1.6 4-3.6" />
    </>
  ),
  broom: (
    <>
      <path d="M11 3.5 L7 7.5" />
      <path d="M4 12.5 L7.5 9 a1.5 1.5 0 0 1 2.1 0 l.4.4 a1.5 1.5 0 0 1 0 2.1 L6.5 15" transform="translate(0 -2)" />
      <path d="M3.5 12.5 L7 12.5" />
    </>
  ),
  chat: <path d="M2.5 4.5a1.5 1.5 0 0 1 1.5-1.5h8a1.5 1.5 0 0 1 1.5 1.5v5a1.5 1.5 0 0 1-1.5 1.5H6l-3 2.5V4.5Z" />,
  eye: (
    <>
      <path d="M1.5 8s2.5-4.5 6.5-4.5S14.5 8 14.5 8 12 12.5 8 12.5 1.5 8 1.5 8Z" />
      <circle cx="8" cy="8" r="1.8" />
    </>
  ),
  palette: (
    <>
      <path d="M8 2C4.4 2 1.5 4.7 1.5 8s2.9 6 6.5 6c1 0 1.6-.8 1.6-1.6 0-.4-.2-.8-.5-1.1-.3-.3-.4-.6-.4-1 0-.8.7-1.4 1.5-1.4h1c1.6 0 2.8-1.2 2.8-2.9C14 4.5 11.3 2 8 2Z" />
      <circle cx="5" cy="6.5" r=".9" fill="currentColor" stroke="none" />
      <circle cx="8" cy="5" r=".9" fill="currentColor" stroke="none" />
      <circle cx="11" cy="6.5" r=".9" fill="currentColor" stroke="none" />
    </>
  ),
  copy: (
    <>
      <rect x="5.5" y="5.5" width="8" height="8" rx="1.5" />
      <path d="M3.5 10.5h-.5A1.5 1.5 0 0 1 1.5 9V3A1.5 1.5 0 0 1 3 1.5h6A1.5 1.5 0 0 1 10.5 3v.5" />
    </>
  ),
  flag: (
    <>
      <path d="M4 14V2.5" />
      <path d="M4 3h7l-1.5 2.2L11 7.5H4" />
    </>
  ),
  refresh: (
    <>
      <path d="M13 8a5 5 0 1 1-1.5-3.6" />
      <path d="M13 2.5V5h-2.5" />
    </>
  ),
  trash: (
    <>
      <path d="M3.5 4.5h9" />
      <path d="M5 4.5V3.2A1 1 0 0 1 6 2.2h4a1 1 0 0 1 1 1v1.3" />
      <path d="M4.5 4.5 5 13a1 1 0 0 0 1 1h4a1 1 0 0 0 1-1l.5-8.5" />
    </>
  ),
  search: (
    <>
      <circle cx="7" cy="7" r="4" />
      <line x1="10" y1="10" x2="13.5" y2="13.5" />
    </>
  ),
  edit: (
    <>
      <path d="M11 2.5 13.5 5 6 12.5 3 13.5 4 10.5 11 2.5Z" />
    </>
  ),
  send: <path d="M2.5 13.5 13.5 8 2.5 2.5 4 8 2.5 13.5Z" />,
  warning: (
    <>
      <path d="M8 2.5 14.5 13.5H1.5L8 2.5Z" />
      <line x1="8" y1="6.5" x2="8" y2="9.5" />
      <circle cx="8" cy="11.5" r=".6" fill="currentColor" stroke="none" />
    </>
  ),
  folder: <path d="M1.5 4.5A1.5 1.5 0 0 1 3 3h3l1.5 1.5H13A1.5 1.5 0 0 1 14.5 6v5.5A1.5 1.5 0 0 1 13 13H3a1.5 1.5 0 0 1-1.5-1.5v-7Z" />,
  sliders: (
    <>
      <line x1="2.5" y1="5" x2="13.5" y2="5" />
      <line x1="2.5" y1="11" x2="13.5" y2="11" />
      <circle cx="6" cy="5" r="1.6" fill="var(--surface-2)" />
      <circle cx="10" cy="11" r="1.6" fill="var(--surface-2)" />
    </>
  ),
  windows: (
    <>
      <rect x="2.5" y="3" width="7" height="6" rx="1" />
      <rect x="6.5" y="7" width="7" height="6" rx="1" fill="var(--surface-2)" />
    </>
  ),
  columns: (
    <>
      <rect x="2.5" y="3" width="4.5" height="10" rx="1" />
      <rect x="9" y="3" width="4.5" height="10" rx="1" />
    </>
  ),
  document: (
    <>
      <path d="M4 2.5h5l3 3v8a0.5 0.5 0 0 1-.5.5h-7a0.5 0.5 0 0 1-.5-.5v-11a0.5 0.5 0 0 1 .5-.5z" />
      <path d="M9 2.5v3h3" />
      <line x1="5.5" y1="8.5" x2="10.5" y2="8.5" />
      <line x1="5.5" y1="11" x2="10.5" y2="11" />
    </>
  ),
  dots: (
    <>
      <circle cx="4" cy="8" r="1.1" fill="currentColor" stroke="none" />
      <circle cx="8" cy="8" r="1.1" fill="currentColor" stroke="none" />
      <circle cx="12" cy="8" r="1.1" fill="currentColor" stroke="none" />
    </>
  ),
  home: (
    <>
      <path d="M2.5 7.2 8 2.7l5.5 4.5v6.1H9.8V9.5H6.2v3.8H2.5V7.2Z" />
    </>
  ),
  agents: (
    <>
      <circle cx="6" cy="5.5" r="2.3" />
      <path d="M1.8 13c.4-2.5 1.8-3.8 4.2-3.8s3.8 1.3 4.2 3.8" />
      <path d="M10.2 4.2a2 2 0 0 1 0 3.8M11.1 9.5c1.8.3 2.8 1.5 3.1 3.5" />
    </>
  ),
  database: (
    <>
      <ellipse cx="8" cy="3.8" rx="5" ry="2.1" />
      <path d="M3 3.8v4.1C3 9.1 5.2 10 8 10s5-.9 5-2.1V3.8" />
      <path d="M3 7.9V12c0 1.2 2.2 2.1 5 2.1s5-.9 5-2.1V7.9" />
    </>
  ),
  shield: <path d="M8 1.8 13 3.6v3.8c0 3.1-1.9 5.6-5 6.8-3.1-1.2-5-3.7-5-6.8V3.6L8 1.8Z" />,
  map: (
    <>
      <circle cx="4" cy="4" r="1.7" />
      <circle cx="12" cy="5.5" r="1.7" />
      <circle cx="7.5" cy="12" r="1.7" />
      <path d="m5.5 4.5 4.8.7M5 5.4l1.7 5M11 7l-2.3 3.6" />
    </>
  ),
  menu: (
    <>
      <line x1="2.5" y1="4" x2="13.5" y2="4" />
      <line x1="2.5" y1="8" x2="13.5" y2="8" />
      <line x1="2.5" y1="12" x2="13.5" y2="12" />
    </>
  ),
  moon: <path d="M12.8 10.4A5.5 5.5 0 0 1 5.6 3.2 5.6 5.6 0 1 0 12.8 10.4Z" />,
  sun: (
    <>
      <circle cx="8" cy="8" r="2.6" />
      <path d="M8 1.5v2M8 12.5v2M1.5 8h2M12.5 8h2M3.4 3.4l1.4 1.4M11.2 11.2l1.4 1.4M12.6 3.4l-1.4 1.4M4.8 11.2l-1.4 1.4" />
    </>
  ),
  sparkles: (
    <>
      <path d="M6.2 2.2c.4 2.2 1.4 3.2 3.6 3.6-2.2.4-3.2 1.4-3.6 3.6-.4-2.2-1.4-3.2-3.6-3.6 2.2-.4 3.2-1.4 3.6-3.6Z" />
      <path d="M11.8 8.7c.2 1.4.9 2.1 2.3 2.3-1.4.2-2.1.9-2.3 2.3-.2-1.4-.9-2.1-2.3-2.3 1.4-.2 2.1-.9 2.3-2.3Z" />
    </>
  ),
};

export function Icon({
  name,
  size = 15,
  strokeWidth = 1.5,
  className,
  style,
}: {
  name: IconName;
  size?: number;
  strokeWidth?: number;
  className?: string;
  style?: CSSProperties;
}) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 16 16"
      fill="none"
      stroke="currentColor"
      strokeWidth={strokeWidth}
      strokeLinecap="round"
      strokeLinejoin="round"
      className={className}
      style={style}
      aria-hidden="true"
      focusable="false"
    >
      {PATHS[name]}
    </svg>
  );
}
