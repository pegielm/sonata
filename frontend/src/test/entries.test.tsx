import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { useState } from "react";
import type { DataEntry, Loot } from "../types";
import {
  countSummary, fitColumns, gridTemplate, groupItems, isTokenLike, matchesQuery, middleParts,
  oneLine, reconcileSelection, scrollToReveal, selectionKey, sizeLabel, stableSort, windowRange,
  type ListSelection,
} from "../entryList";
import { filterLoot, lootGroupLabel, lootGroupOf, lootTargets, lootUsername, sortLoot } from "../loot";
import { dataExtraFields, dataKindCounts, filterData, sortData } from "../dataEntries";
import { autoWindowLines, parseContextWindow, readContextWindow } from "../contextWindow";
import { acceptsReasoning, effortLevels, modelMeta, thinkingFrom, thinkingValue } from "../reasoning";
import { APPROVAL_COPY, approvalSummary, autoAnswerLabel, httpWritePolicyNote } from "../approvalCopy";
import { lifecycleSummary, bulkLifecycleText } from "../ws";
import { EntryDetail, EntryList, MiddleText, ValueBlock, type EntryColumn } from "../components/ui/EntryList";

afterEach(cleanup);

const JWT =
  "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9." + "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiYWRtaW4iOnRydWV9".repeat(40) + ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";

describe("truncation", () => {
  it("splits a value for CSS middle-ellipsis and bounds the DOM text of huge values", () => {
    expect(middleParts("abc")).toEqual({ head: "abc", tail: "" }); // too short to split
    const url = "https://app.example.test/api/v2/accounts/9f0c2f8e/sessions?token=abcdef0123456789";
    const parts = middleParts(url, 8);
    expect(parts.tail).toBe("23456789");
    expect(parts.head + parts.tail).toBe(url);
    const huge = middleParts(JWT, 10, 160);
    expect(huge.tail).toBe(JWT.slice(-10));
    expect(Array.from(huge.head).length).toBe(161); // 160 + the ellipsis that marks the cut
  });
  it("flattens multi-line values and recognises tokens", () => {
    expect(oneLine("uid=0(root)\r\n  gid=0(root)\n\ngroups=0(root)")).toBe("uid=0(root) ⏎ gid=0(root) ⏎ groups=0(root)");
    expect(oneLine(null)).toBe("");
    expect(isTokenLike(JWT)).toBe(true);
    expect(isTokenLike("https://app.example.test/a/very/long/path?x=1")).toBe(true);
    expect(isTokenLike("-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXk")).toBe(true);
    expect(isTokenLike("the admin password was found in the backup file")).toBe(false);
    expect(isTokenLike("hunter2")).toBe(false);
    expect(sizeLabel("abc")).toBe("3 chars");
    expect(sizeLabel("a\nb")).toBe("3 chars · 2 lines");
    expect(sizeLabel("x".repeat(2048))).toBe("2.0k chars");
  });
});

describe("windowing", () => {
  it("renders only the rows around the viewport", () => {
    const top = windowRange(0, 360, 36, 500, 5);
    expect(top).toEqual({ start: 0, end: 16, offset: 0, total: 18000 });
    const mid = windowRange(3600, 360, 36, 500, 5);
    expect(mid.start).toBe(95);
    expect(mid.end).toBe(116);
    expect(mid.offset).toBe(95 * 36);
    expect(mid.end - mid.start).toBeLessThan(30); // 500 rows, ~20 in the DOM
  });
  it("clamps past the end and handles an empty list", () => {
    const end = windowRange(999_999, 360, 36, 500, 5);
    expect(end.end).toBe(500);
    expect(end.start).toBeGreaterThan(470);
    expect(windowRange(100, 360, 36, 0)).toEqual({ start: 0, end: 0, offset: 0, total: 0 });
    expect(windowRange(0, 360, 36, 3).end).toBe(3);
  });
  it("scrolls only when the row is outside the viewport", () => {
    expect(scrollToReveal(2, 0, 360, 36)).toBeNull(); // visible: the list must not move
    expect(scrollToReveal(20, 0, 360, 36)).toBe(21 * 36 - 360); // below: align its bottom
    expect(scrollToReveal(3, 720, 360, 36)).toBe(108); // above: align its top
    expect(scrollToReveal(-1, 0, 360, 36)).toBeNull();
  });
  it("drops low-priority columns as the list narrows and never changes the track of the rest", () => {
    const cols = [
      { key: "kind", track: "88px" },
      { key: "title", track: "minmax(0, 1.3fr)" },
      { key: "where", track: "minmax(0, 1fr)", minList: 880 },
      { key: "found", track: "76px", minList: 640 },
    ];
    expect(fitColumns(cols, 1200).map((c) => c.key)).toEqual(["kind", "title", "where", "found"]);
    expect(fitColumns(cols, 700).map((c) => c.key)).toEqual(["kind", "title", "found"]);
    expect(fitColumns(cols, 400).map((c) => c.key)).toEqual(["kind", "title"]);
    expect(fitColumns(cols, 0)).toHaveLength(4); // not measured yet
    expect(gridTemplate(fitColumns(cols, 400))).toBe("88px minmax(0, 1.3fr)");
  });
});

describe("keyboard selection", () => {
  const ids = ["a", "b", "c", "d"];
  const none: ListSelection = { activeId: null, openId: null };
  it("moves the cursor with the arrows and clamps at the ends", () => {
    expect(selectionKey("ArrowDown", ids, none)).toEqual({ activeId: "a", openId: null });
    expect(selectionKey("ArrowUp", ids, none)).toEqual({ activeId: "d", openId: null });
    expect(selectionKey("ArrowDown", ids, { activeId: "b", openId: null })).toEqual({ activeId: "c", openId: null });
    expect(selectionKey("ArrowDown", ids, { activeId: "d", openId: null })).toEqual({ activeId: "d", openId: null });
    expect(selectionKey("ArrowUp", ids, { activeId: "a", openId: null })).toEqual({ activeId: "a", openId: null });
    expect(selectionKey("End", ids, none)?.activeId).toBe("d");
    expect(selectionKey("Home", ids, { activeId: "c", openId: null })?.activeId).toBe("a");
    expect(selectionKey("PageDown", ids, { activeId: "a", openId: null }, 2)?.activeId).toBe("c");
    expect(selectionKey("PageUp", ids, { activeId: "b", openId: null }, 10)?.activeId).toBe("a");
  });
  it("Enter opens the cursor row, and an open panel follows the cursor", () => {
    expect(selectionKey("Enter", ids, { activeId: "b", openId: null })).toEqual({ activeId: "b", openId: "b" });
    expect(selectionKey("Enter", ids, none)).toEqual({ activeId: "a", openId: "a" }); // no cursor: the first row
    expect(selectionKey("ArrowDown", ids, { activeId: "b", openId: "b" })).toEqual({ activeId: "c", openId: "c" });
  });
  it("Escape closes the panel and keeps the cursor; otherwise it is not handled", () => {
    expect(selectionKey("Escape", ids, { activeId: "b", openId: "b" })).toEqual({ activeId: "b", openId: null });
    expect(selectionKey("Escape", ids, { activeId: "b", openId: null })).toBeNull(); // let it bubble
    expect(selectionKey("x", ids, none)).toBeNull();
    expect(selectionKey("Enter", [], none)).toBeNull();
    expect(selectionKey("ArrowDown", [], none)).toBe(none);
  });
  it("drops rows that are gone from the selection", () => {
    const sel = { activeId: "b", openId: "b" };
    expect(reconcileSelection(ids, sel)).toBe(sel); // unchanged → same object (no re-render)
    expect(reconcileSelection(["a", "c"], sel)).toEqual({ activeId: null, openId: null });
    expect(reconcileSelection(["a", "b"], { activeId: "b", openId: "d" })).toEqual({ activeId: "b", openId: null });
  });
});

const loot = (over: Partial<Loot> & { id: string }): Loot => ({
  kind: "credential", title: "admin", value: "hunt…[7 chars]", where_found: "", works_on: "", notes: "",
  source_session_id: null, source_role: null, created_at: "2026-11-01T10:00:00", used_by: [], ...over,
});

describe("loot filter / sort / group", () => {
  const list = [
    loot({ id: "1", title: "admin panel login", username: "admin", works_on: "https://app.test", created_at: "2026-11-01T10:00:00" }),
    loot({ id: "2", kind: "secret", title: "JWT signing key", works_on: "https://api.test", where_found: "/opt/app/.env", created_at: "2026-11-03T10:00:00" }),
    loot({ id: "3", kind: "flag", title: "user flag", works_on: "", created_at: "2026-11-02T10:00:00" }),
    loot({ id: "4", title: "svc-backup", works_on: "https://app.test", notes: "Reused on the SMB share", created_at: "2026-11-04T10:00:00" }),
  ];
  it("filters by kind, target and text", () => {
    expect(filterLoot(list, { kind: "credential", target: null, query: "" }).map((e) => e.id)).toEqual(["1", "4"]);
    expect(filterLoot(list, { kind: "all", target: "https://app.test", query: "" }).map((e) => e.id)).toEqual(["1", "4"]);
    expect(filterLoot(list, { kind: "all", target: "", query: "" }).map((e) => e.id)).toEqual(["3"]); // no target
    expect(filterLoot(list, { kind: "all", target: null, query: "smb SHARE" }).map((e) => e.id)).toEqual(["4"]);
    expect(filterLoot(list, { kind: "all", target: null, query: ".env" }).map((e) => e.id)).toEqual(["2"]);
    expect(filterLoot(list, { kind: "all", target: null, query: "recon" }, (e) => (e.id === "3" ? "recon-1" : null)).map((e) => e.id)).toEqual(["3"]);
    expect(filterLoot(list, { kind: "secret", target: "https://app.test", query: "" })).toEqual([]);
  });
  it("never searches the value", () => {
    expect(filterLoot(list, { kind: "all", target: null, query: "hunt" })).toEqual([]);
  });
  it("sorts and groups", () => {
    expect(sortLoot(list, "newest").map((e) => e.id)).toEqual(["4", "2", "3", "1"]);
    expect(sortLoot(list, "oldest").map((e) => e.id)).toEqual(["1", "3", "2", "4"]);
    expect(sortLoot(list, "kind").map((e) => e.id)).toEqual(["4", "1", "2", "3"]);
    expect(sortLoot(list, "target").map((e) => e.id)).toEqual(["2", "4", "1", "3"]); // no target last
    expect(sortLoot(list, "title").map((e) => e.title)).toEqual(["admin panel login", "JWT signing key", "svc-backup", "user flag"]);
    expect(list.map((e) => e.id)).toEqual(["1", "2", "3", "4"]); // input untouched
    const items = groupItems(sortLoot(list, "kind"), (e) => e.id, lootGroupOf("kind"), (k) => lootGroupLabel("kind", k));
    expect(items.map((i) => (i.type === "group" ? `#${i.label}:${i.count}` : i.key))).toEqual(
      ["#Credentials:2", "4", "1", "#Secrets:1", "2", "#Flags:1", "3"],
    );
    expect(lootGroupOf("newest")).toBeNull();
    expect(lootGroupLabel("target", "")).toBe("No target recorded");
    expect(lootTargets(list)).toEqual([
      { target: "https://app.test", count: 2 }, { target: "", count: 1 }, { target: "https://api.test", count: 1 },
    ]);
  });
  it("uses the username when present and falls back to the title for credentials only", () => {
    expect(lootUsername(loot({ id: "u", username: " root " }))).toEqual({ text: "root", fromTitle: false });
    expect(lootUsername(loot({ id: "u", title: "svc-backup" }))).toEqual({ text: "svc-backup", fromTitle: true });
    expect(lootUsername(loot({ id: "u", kind: "flag", title: "user flag" }))).toBeNull();
  });
});

describe("data filter / sort", () => {
  const row = (over: Partial<DataEntry> & { id: string }): DataEntry => ({ kind: "note", title: "t", ...over });
  const rows = [
    row({ id: "n", kind: "note", title: "FACT: admin cookie is not HttpOnly", updated_at: "2026-11-02T00:00:00", tags: ["auth"] }),
    row({ id: "e", kind: "endpoint", title: "POST /api/login", data: { location: "src/routes/auth.ts:42", method: "POST" }, updated_at: "2026-11-03T00:00:00" }),
    row({ id: "o", kind: "overview", title: "Architecture", body: "Express app behind nginx", updated_at: "2026-11-01T00:00:00" }),
    row({ id: "f", kind: "flag", title: "flag{…}", updated_at: "2026-11-04T00:00:00" }),
  ];
  it("filters by kind, section and text across title, body, location and tags", () => {
    expect(filterData(rows, { kind: "endpoint", section: "all", query: "" }).map((e) => e.id)).toEqual(["e"]);
    expect(filterData(rows, { kind: "all", section: "blackboard", query: "" }).map((e) => e.id)).toEqual(["n", "f"]);
    expect(filterData(rows, { kind: "all", section: "all", query: "nginx" }).map((e) => e.id)).toEqual(["o"]);
    expect(filterData(rows, { kind: "all", section: "all", query: "auth.ts" }).map((e) => e.id)).toEqual(["e"]);
    expect(filterData(rows, { kind: "all", section: "all", query: "auth" }).map((e) => e.id)).toEqual(["n", "e"]);
  });
  it("sorts by kind order, recency and section; unknown kinds stay reachable", () => {
    expect(sortData(rows, "kind").map((e) => e.id)).toEqual(["o", "e", "n", "f"]);
    expect(sortData(rows, "newest").map((e) => e.id)).toEqual(["f", "e", "n", "o"]);
    expect(sortData(rows, "section").map((e) => e.id)).toEqual(["o", "e", "n", "f"]);
    expect(dataKindCounts(rows).map((k) => k.kind)).toEqual(["overview", "endpoint", "note", "flag"]);
    expect(dataExtraFields(rows[1])).toEqual([{ label: "Method", value: "POST" }]);
  });
});

describe("shared helpers", () => {
  it("matches every term, sorts stably, and summarises counts", () => {
    expect(matchesQuery("  ", ["x"])).toBe(true);
    expect(matchesQuery("foo bar", ["Foo", null, "BAR"])).toBe(true);
    expect(matchesQuery("foo baz", ["Foo", "bar"])).toBe(false);
    const rows = [{ k: 1, n: "a" }, { k: 0, n: "b" }, { k: 1, n: "c" }, { k: 0, n: "d" }];
    expect(stableSort(rows, (a, b) => a.k - b.k).map((r) => r.n)).toEqual(["b", "d", "a", "c"]);
    expect(countSummary(318, 318)).toBe("318 entries");
    expect(countSummary(42, 318)).toBe("42 of 318 entries");
    expect(countSummary(1, 1, "row", "rows")).toBe("1 row");
  });
});

describe("context window input", () => {
  it("accepts integers, separators and k / m shorthand", () => {
    expect(parseContextWindow("128000")).toEqual({ value: 128000, error: null });
    expect(parseContextWindow(" 128,000 ")).toEqual({ value: 128000, error: null });
    expect(parseContextWindow("128_000").value).toBe(128000);
    expect(parseContextWindow("128k").value).toBe(128000);
    expect(parseContextWindow("128K").value).toBe(128000);
    expect(parseContextWindow("1m").value).toBe(1_000_000);
    expect(parseContextWindow("1.5M").value).toBe(1_500_000);
    expect(parseContextWindow("1.2k").value).toBe(1200);
    expect(parseContextWindow("10m").value).toBe(10_000_000);
  });
  it("explains every rejected input instead of ignoring it", () => {
    expect(parseContextWindow("")).toEqual({ value: null, error: null }); // blank is not an error
    for (const bad of ["abc", "12abc", "k", "1kk", "1e6", "0", "0k", "-5", "-1k", "1.5", "0.0001k", "10000001", "11m"]) {
      const out = parseContextWindow(bad);
      expect(out.value, bad).toBeNull();
      expect(out.error, bad).toBeTruthy();
    }
    expect(parseContextWindow("0").error).toMatch(/greater than zero/);
    expect(parseContextWindow("1.5").error).toMatch(/whole number/);
    expect(parseContextWindow("11m").error).toMatch(/10,000,000/);
  });
  it("reads the manual override and the per-model auto windows through one function", () => {
    const base = { id: "p", name: "DeepSeek", kind: "deepseek" };
    expect(readContextWindow(base)).toEqual({ manual: null, auto: null, autoByModel: [], effective: null, source: "default" });
    expect(readContextWindow({ ...base, context_window: 64000 })).toMatchObject({ manual: 64000, auto: null, effective: 64000, source: "manual" });
    const auto = { ...base, context_window: null, context_windows: { "deepseek-flash": 1048576, "deepseek-pro": 1048576, "deepseek-lite": 64000, broken: 0 } };
    const info = readContextWindow(auto);
    expect(info).toMatchObject({ manual: null, auto: 64000, effective: 64000, source: "auto" });
    expect(info.autoByModel.map((r) => r.model)).toEqual(["deepseek-flash", "deepseek-pro", "deepseek-lite"]);
    expect(autoWindowLines(info)).toEqual(["auto: 1,048,576 · deepseek-flash, deepseek-pro", "auto: 64,000 · deepseek-lite"]);
    expect(readContextWindow({ ...auto, context_window: 200000 })).toMatchObject({ manual: 200000, auto: 64000, effective: 200000, source: "manual" });
    expect(autoWindowLines(readContextWindow(base))).toEqual([]);
  });
});

describe("reasoning controls", () => {
  const provider = {
    id: "p", name: "DeepSeek", kind: "deepseek",
    model_meta: {
      "deepseek-pro": { max_output_tokens: 65536, effort: { supported_levels: ["low", "high", "MAX"], default_level: "high" } },
      "deepseek-flash": { max_output_tokens: 8192, effort: { supported_levels: ["none", "low"] } },
      "deepseek-plain": {},
    },
  };
  it("limits effort to what the model supports and falls back to the standard list", () => {
    expect(effortLevels(provider as never, "deepseek-pro")).toEqual(["low", "high", "max"]);
    expect(effortLevels(provider as never, "deepseek-plain")).toEqual(["none", "low", "medium", "high", "max"]);
    expect(effortLevels(provider as never, "unknown-model")).toEqual(["none", "low", "medium", "high", "max"]);
    expect(effortLevels(null)).toEqual(["none", "low", "medium", "high", "max"]);
    // For the connection as a whole: the union over its models, in the standard order.
    expect(effortLevels(provider as never)).toEqual(["none", "low", "high", "max"]);
    // A value already set stays selectable even when the model does not list it.
    expect(effortLevels(provider as never, "deepseek-flash", "medium")).toEqual(["none", "low", "medium"]);
    expect(modelMeta(provider as never, "deepseek-pro")).toEqual({ maxOutputTokens: 65536, effortLevels: ["low", "high", "max"], effortDefault: "high" });
    expect(modelMeta(provider as never, null)).toEqual({ maxOutputTokens: null, effortLevels: null, effortDefault: null });
  });
  it("offers the controls only for own-loop connection kinds and maps the thinking tri-state", () => {
    expect(acceptsReasoning("deepseek")).toBe(true);
    expect(acceptsReasoning("openai-compatible")).toBe(true);
    expect(acceptsReasoning("claude")).toBe(false);
    expect(acceptsReasoning(null)).toBe(false);
    expect([true, false, null, undefined].map(thinkingFrom)).toEqual(["on", "off", "default", "default"]);
    expect((["on", "off", "default"] as const).map(thinkingValue)).toEqual([true, false, null]);
  });
});

describe("approval wording", () => {
  it("describes the two toggles as independent in every text", () => {
    const { risky, outOfScope } = APPROVAL_COPY;
    // The risky toggle must never again claim to cover out-of-scope destinations.
    expect(risky.confirmMessage).not.toMatch(/and out-of-scope actions will be approved/i);
    expect(risky.confirmMessage).toMatch(/does not approve destinations outside the scope/i);
    expect(risky.hint).toMatch(/both toggles/);
    expect(outOfScope.hint).toMatch(/both toggles/);
    expect(outOfScope.confirmMessage).toMatch(/never held, whatever the method, at any autonomy level and regardless of the HTTP write policy/);
    expect(risky.confirmMessage).toMatch(/in-scope state-changing HTTP requests .* are never held, at any autonomy level and regardless of the HTTP write policy/);
    expect(httpWritePolicyNote({ risky: false, outOfScope: false })).toBeNull();
    expect(httpWritePolicyNote({ risky: true, outOfScope: false })).toMatch(/only while that toggle is off/);
    expect(httpWritePolicyNote({ risky: false, outOfScope: true })).toMatch(/still decides in-scope/);
    expect(httpWritePolicyNote({ risky: true, outOfScope: true })).toMatch(/^Not in effect/);
    expect(outOfScope.confirmMessage).toMatch(/does not approve risky actions/i);
    expect(approvalSummary({ risky: false, outOfScope: false })).toEqual([]);
    expect(approvalSummary({ risky: true, outOfScope: true })).toEqual([risky.badge, outOfScope.badge]);
    expect(approvalSummary({ risky: false, outOfScope: true })).toEqual([outOfScope.badge]);
  });
  it("resolves the default question handling against the level", () => {
    expect(autoAnswerLabel(null, "autonomous")).toMatchObject({ on: true, isDefault: true });
    expect(autoAnswerLabel(undefined, "assisted")).toMatchObject({ on: false, isDefault: true });
    expect(autoAnswerLabel(null, "assisted").text).toBe("Ask the operator (default below Autonomous)");
    expect(autoAnswerLabel(true, "supervised")).toEqual({ text: "Auto-answered", on: true, isDefault: false });
    expect(autoAnswerLabel(false, "autonomous")).toEqual({ text: "Ask the operator", on: false, isDefault: false });
  });
});

describe("lifecycle feedback", () => {
  it("reports the backend's reason and an error tone when everything failed", () => {
    const all = lifecycleSummary("Resume", { a: { ok: false, reason: "no resume handle — this session cannot be continued" } });
    expect(all.tone).toBe("error");
    expect(all.text).toBe("Could not resume the session: no resume handle — this session cannot be continued");
    const mixed = lifecycleSummary("Resume", { a: { ok: true }, b: { ok: false, reason: "session is not live" }, c: { ok: false, reason: "session is not live" } });
    expect(mixed.tone).toBe("warn");
    expect(mixed.text).toBe("Resumed 1 session; 2 refused: session is not live");
    expect(lifecycleSummary("Pause", { a: { ok: true }, b: { ok: true } })).toMatchObject({ tone: "success", text: "Paused 2 sessions." });
    expect(lifecycleSummary("Pause", {}).tone).toBe("warn");
  });
  it("mentions the spawn pause that pause-all / stop-all cause", () => {
    expect(bulkLifecycleText("paused", { ok: true, count: 3, spawnPaused: ["p1"] })).toBe("3 agents paused; spawning paused");
    expect(bulkLifecycleText("stopped", { ok: true, count: 1, spawnPaused: [] })).toBe("1 agent stopped");
  });
});

// ---------------------------------------------------------------------------------------------------------
// The list component: keyboard, selection, windowing and the panel
// ---------------------------------------------------------------------------------------------------------

interface Row { id: string; title: string; value: string }
const COLUMNS: EntryColumn<Row>[] = [
  { key: "title", label: "Title", track: "minmax(0, 1fr)", render: (r) => r.title },
  { key: "value", label: "Value", track: "minmax(0, 2fr)", render: (r) => <MiddleText text={r.value} /> },
  { key: "act", label: "", ariaLabel: "Actions", track: "40px", render: (r) => <button onClick={(e) => e.stopPropagation()}>copy {r.id}</button> },
];

function Harness({ count }: { count: number }) {
  const rows: Row[] = Array.from({ length: count }, (_, i) => ({ id: `r${i}`, title: `Row ${i}`, value: JWT }));
  const [selection, setSelection] = useState<ListSelection>({ activeId: null, openId: null });
  return (
    <>
      <EntryList
        items={groupItems(rows, (r) => r.id, null)}
        columns={COLUMNS}
        selection={selection}
        onSelection={setSelection}
        label="Test rows"
      />
      <output data-testid="sel">{JSON.stringify(selection)}</output>
      {selection.openId && (
        <EntryDetail label="Details" title={selection.openId} onClose={() => setSelection((s) => ({ ...s, openId: null }))}>
          <ValueBlock value={JWT} />
        </EntryDetail>
      )}
    </>
  );
}
const sel = () => JSON.parse(screen.getByTestId("sel").textContent || "{}") as ListSelection;

describe("EntryList", () => {
  it("keeps a 500-row list out of the DOM except for the window", () => {
    render(<Harness count={500} />);
    const grid = screen.getByRole("grid", { name: "Test rows" });
    expect(grid.getAttribute("aria-rowcount")).toBe("501");
    const rendered = within(grid).getAllByRole("row").length - 1; // minus the header
    expect(rendered).toBeGreaterThan(5);
    expect(rendered).toBeLessThan(60);
    // The body still has the height of all 500 rows, so the scrollbar is honest.
    expect((grid.querySelector(".el-body") as HTMLElement).style.height).toBe(`${500 * 36}px`);
    // A multi-kilobyte value never reaches the DOM in full.
    expect(grid.textContent!.length).toBeLessThan(rendered * 400);
  });

  it("drives selection from the keyboard: arrows move, Enter opens, Escape closes", () => {
    render(<Harness count={20} />);
    const grid = screen.getByRole("grid", { name: "Test rows" });
    grid.focus();
    fireEvent.keyDown(grid, { key: "ArrowDown" });
    fireEvent.keyDown(grid, { key: "ArrowDown" });
    expect(sel()).toEqual({ activeId: "r1", openId: null });
    expect(screen.queryByRole("region", { name: "Details" })).toBeNull();
    fireEvent.keyDown(grid, { key: "Enter" });
    expect(sel()).toEqual({ activeId: "r1", openId: "r1" });
    expect(screen.getByRole("region", { name: "Details" })).toBeTruthy();
    expect(grid.getAttribute("aria-activedescendant")).toBe(within(grid).getByText("Row 1").closest("[role=row]")!.id);
    // With the panel open it follows the cursor.
    fireEvent.keyDown(grid, { key: "ArrowUp" });
    expect(sel()).toEqual({ activeId: "r0", openId: "r0" });
    fireEvent.keyDown(grid, { key: "Escape" });
    expect(sel()).toEqual({ activeId: "r0", openId: null });
    expect(screen.queryByRole("region", { name: "Details" })).toBeNull();
  });

  it("opens on a row click, but not when a control inside the row is used or text was drag-selected", () => {
    render(<Harness count={5} />);
    const grid = screen.getByRole("grid", { name: "Test rows" });
    fireEvent.click(within(grid).getByText("copy r2"));
    expect(sel().openId).toBeNull();
    // Keys pressed on a control inside a row are that control's, not the list's.
    fireEvent.keyDown(within(grid).getByText("copy r2"), { key: "Enter" });
    expect(sel().openId).toBeNull();

    const row = within(grid).getByText("Row 3").closest("[role=row]") as HTMLElement;
    const getSelection = vi.spyOn(window, "getSelection").mockReturnValue({
      isCollapsed: false, toString: () => "Row 3", anchorNode: row.firstChild,
    } as unknown as Selection);
    fireEvent.click(row);
    expect(sel().openId).toBeNull(); // a drag-select is not a click
    getSelection.mockRestore();
    fireEvent.click(row);
    expect(sel()).toEqual({ activeId: "r3", openId: "r3" });
  });

  it("closes the panel with Escape from inside it", () => {
    render(<Harness count={3} />);
    fireEvent.click(screen.getByText("Row 1"));
    const panel = screen.getByRole("region", { name: "Details" });
    fireEvent.keyDown(within(panel).getByRole("button", { name: "Close details" }), { key: "Escape" });
    expect(sel().openId).toBeNull();
  });
});

describe("ValueBlock", () => {
  it("copies a masked value without ever rendering it", async () => {
    const onCopy = vi.fn().mockResolvedValue(true);
    const onReveal = vi.fn();
    render(<ValueBlock value="hunt…[7 chars]" masked onCopy={onCopy} onReveal={onReveal} />);
    expect(screen.queryByText("hunter2")).toBeNull();
    expect(screen.queryByRole("button", { name: /Wrap/ })).toBeNull(); // nothing to wrap while masked
    fireEvent.click(screen.getByRole("button", { name: /Copy/ }));
    expect(onCopy).toHaveBeenCalledTimes(1);
    expect(await screen.findByText("Copied")).toBeTruthy();
    expect(onReveal).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: /Reveal/ }));
    expect(onReveal).toHaveBeenCalledTimes(1);
  });
  it("toggles wrapping of a revealed value", () => {
    const { container } = render(<ValueBlock value={`${JWT}\nsecond line`} onHide={() => {}} />);
    const pre = container.querySelector("pre")!;
    expect(pre.className).toContain("wrap");
    const toggle = screen.getByRole("button", { name: /Wrap on/ });
    expect(toggle.getAttribute("aria-pressed")).toBe("true");
    fireEvent.click(toggle);
    expect(pre.className).not.toContain("wrap");
    expect(screen.getByRole("button", { name: /Wrap off/ }).getAttribute("aria-pressed")).toBe("false");
    expect(pre.textContent).toBe(`${JWT}\nsecond line`); // the panel shows the whole value
  });
});
