import { useCallback, useRef, useState } from "react";
import { toast } from "../toast";
import { ContextMenu, type MenuItem } from "./ContextMenu";
import { Icon } from "./icons";
import { Button } from "./ui/Primitives";

export type ExportFormat = "markdown" | "html" | "sarif" | "json" | "csv";

export interface ExportFilters {
  /** Finding statuses to keep, e.g. ["validated", "open"]. Empty / omitted = all. */
  status?: string[];
  minSeverity?: "low" | "medium" | "high" | "critical";
  /** false = validated findings only. */
  includeUnvalidated?: boolean;
  /** Serve for viewing in a tab instead of as a download (the print path). */
  inline?: boolean;
  /** Replace captured credentials / secrets with a placeholder in the exported file. Omitted = the server default. */
  maskSecrets?: boolean;
}

/** URL of the report / findings export. Nothing but the format and filters goes in the query string. */
export function exportUrl(pid: string, format: ExportFormat, filters: ExportFilters = {}): string {
  const q = new URLSearchParams({ format });
  if (filters.status?.length) q.set("status", filters.status.join(","));
  if (filters.minSeverity) q.set("min_severity", filters.minSeverity);
  if (filters.includeUnvalidated === false) q.set("include_unvalidated", "false");
  if (filters.inline) q.set("inline", "true");
  if (filters.maskSecrets !== undefined) q.set("mask_secrets", filters.maskSecrets ? "true" : "false");
  // An unmasked export needs an explicit confirmation server-side: unticking "mask secrets" is that choice.
  if (filters.maskSecrets === false) q.set("confirm_unmasked", "true");
  return `/api/pentests/${encodeURIComponent(pid)}/export?${q}`;
}

/** URL of the run timeline export. */
export function timelineUrl(pid: string, format: "markdown" | "json" = "markdown"): string {
  return `/api/pentests/${encodeURIComponent(pid)}/export/timeline?format=${format}`;
}

/** Start a download through a plain anchor: the browser makes the request itself (cookies ride along)
 *  and the server's Content-Disposition names the file — no fetch, no blob. */
function download(url: string) {
  const a = document.createElement("a");
  a.href = url;
  a.download = "";
  a.rel = "noopener";
  a.style.display = "none";
  document.body.appendChild(a);
  a.click();
  a.remove();
}

/** Open the print-ready HTML export in a new tab and ask THAT window to print. The exported file holds
 *  no script of its own, so the trigger has to come from here. */
function printReport(url: string) {
  const w = window.open(url, "_blank");
  if (!w) {
    toast("The browser blocked the new tab. Allow pop-ups for this page, or download the HTML and print it.", "error");
    return;
  }
  // Wait for the export itself to finish loading (the tab starts on about:blank), then print once.
  // Polled rather than a `load` listener: a listener put on the initial blank window does not survive
  // the navigation in every browser.
  let tries = 0;
  const timer = window.setInterval(() => {
    tries += 1;
    try {
      if (w.closed || tries > 150) return window.clearInterval(timer);
      if (w.location.href === "about:blank" || w.document.readyState !== "complete") return;
      window.clearInterval(timer);
      w.focus();
      w.print();
    } catch {
      window.clearInterval(timer); // not reachable any more — the page itself explains how to print
    }
  }, 100);
}

/** The "Export" button + menu shared by the Report and Vulnerabilities headers. */
export function ExportMenu({
  pid,
  filters: baseFilters,
  disabled,
  maskSecrets,
}: {
  pid: string;
  filters?: ExportFilters;
  disabled?: boolean;
  /** When given, every export asks the server to mask (true) or keep (false) captured secrets. */
  maskSecrets?: boolean;
}) {
  const filters: ExportFilters | undefined = maskSecrets === undefined ? baseFilters : { ...baseFilters, maskSecrets };
  const ref = useRef<HTMLSpanElement>(null);
  const [at, setAt] = useState<{ x: number; y: number } | null>(null);
  const closedAt = useRef(0);
  const close = useCallback(() => {
    closedAt.current = performance.now();
    setAt(null);
  }, []);

  function toggle() {
    // The menu closes itself on any outside pointer-down — including the one that starts this click —
    // so a click right after a close means "dismiss", not "open again".
    if (at || performance.now() - closedAt.current < 300) return setAt(null);
    const r = ref.current?.getBoundingClientRect();
    if (r) setAt({ x: r.left, y: r.bottom + 4 });
  }

  const items: MenuItem[] = [
    { label: "Markdown", onClick: () => download(exportUrl(pid, "markdown", filters)) },
    { label: "HTML (print-ready)", onClick: () => download(exportUrl(pid, "html", filters)) },
    { label: "Print / Save as PDF", onClick: () => printReport(exportUrl(pid, "html", { ...filters, inline: true })) },
    { label: "", separator: true },
    { label: "SARIF", onClick: () => download(exportUrl(pid, "sarif", filters)) },
    { label: "JSON", onClick: () => download(exportUrl(pid, "json", filters)) },
    { label: "CSV", onClick: () => download(exportUrl(pid, "csv", filters)) },
    { label: "", separator: true },
    { label: "Timeline", onClick: () => download(timelineUrl(pid)) },
  ];

  return (
    <span className="rep-export" ref={ref}>
      <Button
        variant="secondary"
        icon="document"
        className="rep-export-btn"
        disabled={disabled || !pid}
        aria-haspopup="menu"
        aria-expanded={at !== null}
        title="Download the report and findings in another format"
        onClick={toggle}
      >
        Export
        <Icon name="chevron-down" size={12} />
      </Button>
      {at && <ContextMenu x={at.x} y={at.y} items={items} onClose={close} />}
    </span>
  );
}
