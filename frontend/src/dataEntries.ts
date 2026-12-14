// Pure logic of the Pentest data view (the knowledge store): kind order + labels and the filter / sort /
// group pipeline.

import type { DataEntry } from "./types";
import { compareText, matchesQuery, stableSort, timeOf } from "./entryList";

// Display order for the kinds (the "tables" in the knowledge store).
export const DATA_KIND_ORDER = [
  "overview", "component", "endpoint", "surface", "tech", "test_plan", "credential", "scope", "evidence",
  "report", "note",
];

/** Kinds are stored as identifiers ("test_plan"); show them in Sentence case ("Test plan"). */
export function dataKindLabel(kind: string): string {
  const text = kind.replace(/_/g, " ").trim();
  return text ? text.charAt(0).toUpperCase() + text.slice(1) : "Other";
}

export function dataKindRank(kind: string): number {
  const i = DATA_KIND_ORDER.indexOf(kind);
  return i < 0 ? DATA_KIND_ORDER.length : i;
}

/** The kinds present in a list with their counts: the standard kinds in display order, then any others
 *  (e.g. "flag") alphabetically — so no row is ever unreachable through the chips. */
export function dataKindCounts(list: DataEntry[]): { kind: string; count: number }[] {
  const counts = new Map<string, number>();
  for (const entry of list) counts.set(entry.kind, (counts.get(entry.kind) ?? 0) + 1);
  return [...counts]
    .map(([kind, count]) => ({ kind, count }))
    .sort((a, b) => dataKindRank(a.kind) - dataKindRank(b.kind) || compareText(a.kind, b.kind));
}

// CTF: separate the challenge ANALYSIS (the map) from the SOLVING blackboard (live insights). Notes, flags
// and evidence are the blackboard; everything else describes the challenge.
const BLACKBOARD_KINDS = new Set(["note", "flag", "evidence"]);
export type DataSection = "analysis" | "blackboard";
export const dataSectionOf = (kind: string): DataSection => (BLACKBOARD_KINDS.has(kind) ? "blackboard" : "analysis");
export const DATA_SECTION_LABEL: Record<DataSection, string> = { analysis: "Challenge analysis", blackboard: "Blackboard" };

export const dataLocation = (entry: DataEntry): string => String(entry.data?.location ?? "").trim();
export const dataTime = (entry: DataEntry): number => timeOf(entry.updated_at || entry.created_at);

export interface DataFilter {
  kind: string; // "all" or a kind
  section: DataSection | "all";
  query: string;
}

export function filterData(list: DataEntry[], filter: DataFilter, sourceLabel: (entry: DataEntry) => string = () => ""): DataEntry[] {
  return list.filter(
    (entry) =>
      (filter.kind === "all" || entry.kind === filter.kind) &&
      (filter.section === "all" || dataSectionOf(entry.kind) === filter.section) &&
      matchesQuery(filter.query, [
        entry.title, entry.body, dataLocation(entry), (entry.tags ?? []).join(" "), dataKindLabel(entry.kind),
        entry.status, sourceLabel(entry), entry.path,
      ]),
  );
}

export type DataSort = "kind" | "section" | "newest" | "title" | "source";
export const DATA_SORTS: { value: DataSort; label: string; ctfOnly?: boolean }[] = [
  { value: "kind", label: "Group by kind" },
  { value: "section", label: "Analysis / blackboard", ctfOnly: true },
  { value: "newest", label: "Newest first" },
  { value: "title", label: "Title A–Z" },
  { value: "source", label: "Group by source" },
];

const byKindThenTitle = (a: DataEntry, b: DataEntry) =>
  dataKindRank(a.kind) - dataKindRank(b.kind) || compareText(a.kind, b.kind) || compareText(a.title, b.title);

export function sortData(list: DataEntry[], sort: DataSort, sourceLabel: (entry: DataEntry) => string = () => ""): DataEntry[] {
  switch (sort) {
    case "newest":
      return stableSort(list, (a, b) => dataTime(b) - dataTime(a));
    case "title":
      return stableSort(list, (a, b) => compareText(a.title, b.title));
    case "source":
      return stableSort(list, (a, b) => compareText(sourceLabel(a), sourceLabel(b)) || byKindThenTitle(a, b));
    case "section":
      return stableSort(list, (a, b) =>
        Number(dataSectionOf(a.kind) === "blackboard") - Number(dataSectionOf(b.kind) === "blackboard") || byKindThenTitle(a, b));
    default:
      return stableSort(list, byKindThenTitle);
  }
}

export function dataGroupOf(sort: DataSort, sourceLabel: (entry: DataEntry) => string): ((entry: DataEntry) => string) | null {
  if (sort === "kind") return (entry) => entry.kind;
  if (sort === "section") return (entry) => dataSectionOf(entry.kind);
  if (sort === "source") return (entry) => sourceLabel(entry);
  return null;
}
export function dataGroupLabel(sort: DataSort, key: string): string {
  if (sort === "kind") return dataKindLabel(key);
  if (sort === "section") return DATA_SECTION_LABEL[key as DataSection] ?? key;
  return key && key !== "—" ? key : "No source recorded";
}

/** The structured columns of a row other than `location` (which has its own field), as label/value text. */
export function dataExtraFields(entry: DataEntry): { label: string; value: string }[] {
  return Object.entries(entry.data ?? {})
    .filter(([key, value]) => key !== "location" && value !== null && value !== undefined && value !== "")
    .map(([key, value]) => ({
      label: dataKindLabel(key),
      value: typeof value === "object" ? JSON.stringify(value, null, 2) : String(value),
    }));
}
