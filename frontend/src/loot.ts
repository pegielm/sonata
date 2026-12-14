// Pure loot logic: kind metadata, counts, and the filter / sort / group pipeline of the Loot view.

import type { Loot, LootKind } from "./types";
import type { Tone } from "./components/ui/Primitives";
import { compareText, matchesQuery, stableSort, timeOf } from "./entryList";

export const KIND_META: Record<LootKind, { label: string; plural: string; tone: Tone }> = {
  credential: { label: "Credential", plural: "Credentials", tone: "warning" },
  secret: { label: "Secret", plural: "Secrets", tone: "danger" },
  flag: { label: "Flag", plural: "Flags", tone: "accent" },
  "host-fact": { label: "Host fact", plural: "Host facts", tone: "info" },
};
export const KIND_ORDER: LootKind[] = ["credential", "secret", "flag", "host-fact"];

/** Per-kind counts plus the total — pure, for the KPI and the filter chips. */
export function lootKindCounts(list: Loot[]): Record<LootKind, number> & { total: number } {
  const counts = { credential: 0, secret: 0, flag: 0, "host-fact": 0, total: 0 };
  for (const entry of list) {
    if (entry.kind in counts) counts[entry.kind] += 1;
    counts.total += 1;
  }
  return counts;
}

export const lootKindLabel = (kind: string): string => KIND_META[kind as LootKind]?.label ?? kind;
const kindRank = (kind: string): number => {
  const i = KIND_ORDER.indexOf(kind as LootKind);
  return i < 0 ? KIND_ORDER.length : i;
};

/** The account name of a loot entry: its `username` when the backend recorded one. For a credential
 *  without one the title stands in (agents put the account there before the field existed) — `fromTitle`
 *  says so, so the UI can show it as a fallback rather than as a recorded username. */
export function lootUsername(entry: Pick<Loot, "kind" | "title" | "username">): { text: string; fromTitle: boolean } | null {
  const username = (entry.username ?? "").trim();
  if (username) return { text: username, fromTitle: false };
  if (entry.kind === "credential" && entry.title.trim()) return { text: entry.title.trim(), fromTitle: true };
  return null;
}

/** The target a loot entry belongs to, for filtering and grouping ("" = none recorded). */
export const lootTarget = (entry: Pick<Loot, "works_on">): string => (entry.works_on ?? "").trim();
export const NO_TARGET = "No target recorded";

/** The distinct targets of a loot list with their counts, most entries first. */
export function lootTargets(list: Loot[]): { target: string; count: number }[] {
  const counts = new Map<string, number>();
  for (const entry of list) counts.set(lootTarget(entry), (counts.get(lootTarget(entry)) ?? 0) + 1);
  return [...counts]
    .map(([target, count]) => ({ target, count }))
    .sort((a, b) => b.count - a.count || compareText(a.target, b.target));
}

export type LootSort = "newest" | "oldest" | "kind" | "target" | "title";
export const LOOT_SORTS: { value: LootSort; label: string }[] = [
  { value: "newest", label: "Newest first" },
  { value: "oldest", label: "Oldest first" },
  { value: "kind", label: "Group by kind" },
  { value: "target", label: "Group by target" },
  { value: "title", label: "Title A–Z" },
];

export interface LootFilter {
  kind: LootKind | "all";
  target: string | null; // null = every target; "" = entries with no target
  query: string;
}

/** Filter by kind, target and free text. The search never looks at the value: the list only holds the
 *  redacted form, and a revealed secret must not be findable by typing parts of it into a search box. */
export function filterLoot(list: Loot[], filter: LootFilter, sourceName: (entry: Loot) => string | null = () => null): Loot[] {
  return list.filter(
    (entry) =>
      (filter.kind === "all" || entry.kind === filter.kind) &&
      (filter.target === null || lootTarget(entry) === filter.target) &&
      matchesQuery(filter.query, [
        entry.title, entry.username, entry.where_found, entry.works_on, entry.notes, entry.source_role,
        sourceName(entry), lootKindLabel(entry.kind),
      ]),
  );
}

const newest = (a: Loot, b: Loot) => timeOf(b.created_at) - timeOf(a.created_at);

export function sortLoot(list: Loot[], sort: LootSort): Loot[] {
  switch (sort) {
    case "oldest":
      return stableSort(list, (a, b) => timeOf(a.created_at) - timeOf(b.created_at));
    case "kind":
      return stableSort(list, (a, b) => kindRank(a.kind) - kindRank(b.kind) || newest(a, b));
    case "target":
      // Entries without a target go last.
      return stableSort(list, (a, b) => {
        const ta = lootTarget(a);
        const tb = lootTarget(b);
        return Number(!ta) - Number(!tb) || compareText(ta, tb) || newest(a, b);
      });
    case "title":
      return stableSort(list, (a, b) => compareText(a.title, b.title));
    default:
      return stableSort(list, newest);
  }
}

/** The grouping that goes with a sort (null = a flat list). */
export function lootGroupOf(sort: LootSort): ((entry: Loot) => string) | null {
  if (sort === "kind") return (entry) => entry.kind;
  if (sort === "target") return (entry) => lootTarget(entry);
  return null;
}
export function lootGroupLabel(sort: LootSort, key: string): string {
  if (sort === "kind") return KIND_META[key as LootKind]?.plural ?? key;
  return key || NO_TARGET;
}
