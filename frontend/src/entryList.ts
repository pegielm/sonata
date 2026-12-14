// Pure logic behind the entry list + detail panel shared by Loot and Pentest data: truncation that keeps the
// head AND tail of long tokens visible, windowing for long lists, column fitting, keyboard selection, and
// the filter / sort / group pipeline. No React, no DOM — everything here is unit-tested.

// ---------------------------------------------------------------------------------------------------------
// Truncation
// ---------------------------------------------------------------------------------------------------------

/** Collapse a multi-line / tab-separated value onto one line for a table cell. Line breaks become " ⏎ " so
 *  it stays visible that the value has several lines. */
export function oneLine(text: string | null | undefined): string {
  return (text ?? "").replace(/\r\n?/g, "\n").trim().replace(/[ \t]*\n+[ \t]*/g, " ⏎ ").replace(/\s{2,}/g, " ");
}

/** Split a one-line value for CSS middle-ellipsis: the cell renders `head` (shrinks, ends in an ellipsis)
 *  followed by `tail` (never shrinks), so the visible cut adapts to the column width. A value that is too
 *  short to be worth splitting comes back with an empty tail. `maxHead` bounds the DOM text for
 *  multi-kilobyte values — the hidden middle is never needed in a cell. */
export function middleParts(text: string, tail = 8, maxHead = 160): { head: string; tail: string } {
  const chars = Array.from(text);
  if (chars.length <= tail * 3) return { head: text, tail: "" };
  const headChars = chars.slice(0, chars.length - tail);
  return {
    head: headChars.length > maxHead ? `${headChars.slice(0, maxHead).join("")}…` : headChars.join(""),
    tail: chars.slice(chars.length - tail).join(""),
  };
}

/** Does this look like one unbreakable token (JWT, hash, key, URL, path) rather than prose? Those are the
 *  values that get middle-ellipsis; prose reads better cut at the end. */
export function isTokenLike(text: string): boolean {
  const t = text.trim();
  if (t.length < 24) return false;
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(t)) return true; // URL
  if (/^-----BEGIN /.test(t)) return true; // PEM block
  const longestRun = t.split(/\s+/).reduce((n, part) => Math.max(n, part.length), 0);
  return longestRun >= 24 && longestRun / t.length > 0.6;
}

/** "1.2 kB" / "348 chars" — the size note shown next to a long value. */
export function sizeLabel(text: string): string {
  const n = Array.from(text).length;
  const lines = text.split("\n").length;
  const size = n >= 10_000 ? `${(n / 1000).toFixed(0)}k chars` : n >= 1000 ? `${(n / 1000).toFixed(1)}k chars` : `${n} char${n === 1 ? "" : "s"}`;
  return lines > 1 ? `${size} · ${lines} lines` : size;
}

// ---------------------------------------------------------------------------------------------------------
// Windowing (fixed row height)
// ---------------------------------------------------------------------------------------------------------

export interface WindowRange {
  start: number; // first rendered index
  end: number; // one past the last rendered index
  offset: number; // px the rendered block is pushed down
  total: number; // px height of the whole list
}

/** Which rows to render for a scroll position. Rows outside the viewport (plus `overscan` either side) are
 *  not in the DOM, so a list of thousands costs the same as a list of forty. */
export function windowRange(scrollTop: number, viewport: number, rowHeight: number, count: number, overscan = 8): WindowRange {
  const total = count * rowHeight;
  if (count <= 0 || rowHeight <= 0) return { start: 0, end: 0, offset: 0, total: 0 };
  const top = Math.max(0, Math.min(scrollTop, Math.max(0, total - viewport)));
  const first = Math.floor(top / rowHeight);
  const visible = Math.max(1, Math.ceil(viewport / rowHeight) + 1);
  const start = Math.max(0, first - overscan);
  const end = Math.min(count, first + visible + overscan);
  return { start, end, offset: start * rowHeight, total };
}

/** The scrollTop that brings row `index` fully into view; null when it already is (the list must not jump). */
export function scrollToReveal(index: number, scrollTop: number, viewport: number, rowHeight: number): number | null {
  if (index < 0 || viewport <= 0) return null;
  const top = index * rowHeight;
  const bottom = top + rowHeight;
  if (top < scrollTop) return top;
  if (bottom > scrollTop + viewport) return bottom - viewport;
  return null;
}

// ---------------------------------------------------------------------------------------------------------
// Columns
// ---------------------------------------------------------------------------------------------------------

export interface ColumnFit {
  key: string;
  /** A CSS grid track. Flexible tracks must use minmax(0, …) so a long value can never widen the table. */
  track: string;
  /** Hidden while the list is narrower than this many px (lowest-value columns go first). */
  minList?: number;
}

/** The columns that fit a list `width` px wide. Width 0 (not measured yet) shows every column. */
export function fitColumns<C extends ColumnFit>(columns: C[], width: number): C[] {
  if (!width) return columns;
  return columns.filter((c) => !c.minList || width >= c.minList);
}

export const gridTemplate = (columns: ColumnFit[]): string => columns.map((c) => c.track).join(" ");

// ---------------------------------------------------------------------------------------------------------
// Keyboard selection
// ---------------------------------------------------------------------------------------------------------

export interface ListSelection {
  activeId: string | null; // the keyboard cursor / highlighted row
  openId: string | null; // the row shown in the detail panel (null = panel closed)
}

/** What a key press does to the selection. Returns null when the key is not handled (so the caller leaves
 *  the event alone). Up/Down (and Home/End/PageUp/PageDown) move the cursor — and the open panel follows
 *  it; Enter opens the cursor's row; Escape closes the panel. `ids` are the rows in display order. */
export function selectionKey(key: string, ids: string[], sel: ListSelection, page = 10): ListSelection | null {
  if (key === "Escape") return sel.openId ? { ...sel, openId: null } : null;
  if (key === "Enter" || key === " ") {
    const id = sel.activeId && ids.includes(sel.activeId) ? sel.activeId : ids[0] ?? null;
    return id ? { activeId: id, openId: id } : null;
  }
  const step: Record<string, number> = { ArrowDown: 1, ArrowUp: -1, PageDown: page, PageUp: -page };
  if (!ids.length) return key in step || key === "Home" || key === "End" ? sel : null;
  let index: number;
  const current = sel.activeId ? ids.indexOf(sel.activeId) : -1;
  if (key === "Home") index = 0;
  else if (key === "End") index = ids.length - 1;
  else if (key in step) {
    // No cursor yet: Down starts at the first row, Up at the last.
    index = current < 0 ? (step[key] > 0 ? 0 : ids.length - 1) : current + step[key];
  } else return null;
  index = Math.max(0, Math.min(ids.length - 1, index));
  const id = ids[index];
  return { activeId: id, openId: sel.openId ? id : null };
}

/** Keep a selection valid after the rows change (filter, delete, live update): a row that is gone drops out
 *  of the cursor and closes the panel. Returns the same object when nothing changed. */
export function reconcileSelection(ids: string[], sel: ListSelection): ListSelection {
  const activeId = sel.activeId && ids.includes(sel.activeId) ? sel.activeId : null;
  const openId = sel.openId && ids.includes(sel.openId) ? sel.openId : null;
  return activeId === sel.activeId && openId === sel.openId ? sel : { activeId, openId };
}

// ---------------------------------------------------------------------------------------------------------
// Filter / sort / group
// ---------------------------------------------------------------------------------------------------------

/** Every whitespace-separated term must appear (case-insensitive) somewhere in the haystack fields. */
export function matchesQuery(query: string, fields: Array<string | null | undefined>): boolean {
  const terms = query.toLowerCase().split(/\s+/).filter(Boolean);
  if (!terms.length) return true;
  const haystack = fields.filter(Boolean).join("\n").toLowerCase();
  return terms.every((t) => haystack.includes(t));
}

/** Epoch ms of an ISO string / epoch number; 0 when missing or unparseable (sorts as oldest). */
export function timeOf(value: string | number | null | undefined): number {
  if (typeof value === "number") return value > 1e11 ? value : value * 1000;
  if (!value) return 0;
  const t = Date.parse(value);
  return Number.isFinite(t) ? t : 0;
}

/** A stable sort (ties keep their incoming order) that never mutates its input. */
export function stableSort<T>(rows: T[], compare: (a: T, b: T) => number): T[] {
  return rows
    .map((row, index) => ({ row, index }))
    .sort((a, b) => compare(a.row, b.row) || a.index - b.index)
    .map((x) => x.row);
}

export const compareText = (a: string | null | undefined, b: string | null | undefined): number =>
  (a ?? "").localeCompare(b ?? "", undefined, { numeric: true, sensitivity: "base" });

/** One line of the flattened list: a group header or an entry. Both have the same height, so a grouped
 *  list windows exactly like a flat one. */
export type ListItem<T> =
  | { type: "group"; key: string; label: string; count: number }
  | { type: "row"; key: string; row: T };

/** Flatten rows into list items, inserting a header whenever the group key changes. Rows must already be
 *  sorted so that a group's rows are adjacent. `groupOf` null = no grouping. */
export function groupItems<T>(
  rows: T[],
  idOf: (row: T) => string,
  groupOf: ((row: T) => string) | null,
  labelOf: (key: string) => string = (key) => key,
): ListItem<T>[] {
  if (!groupOf) return rows.map((row) => ({ type: "row", key: idOf(row), row }));
  const counts = new Map<string, number>();
  for (const row of rows) counts.set(groupOf(row), (counts.get(groupOf(row)) ?? 0) + 1);
  const out: ListItem<T>[] = [];
  let last: string | null = null;
  for (const row of rows) {
    const key = groupOf(row);
    if (key !== last) {
      out.push({ type: "group", key: `group:${key}`, label: labelOf(key), count: counts.get(key) ?? 0 });
      last = key;
    }
    out.push({ type: "row", key: idOf(row), row });
  }
  return out;
}

/** "42 of 318 entries" / "318 entries". */
export function countSummary(shown: number, total: number, noun = "entry", plural = "entries"): string {
  const word = total === 1 ? noun : plural;
  return shown === total ? `${total} ${word}` : `${shown} of ${total} ${word}`;
}
