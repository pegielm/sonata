import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { Loot, LootKind } from "../types";
import { store, useData, useFindings, usePentests, useSessions } from "../store";
import { deleteLoot, loadLoot, revealLoot, useLoot } from "../ws";
import { useVisibleInterval } from "../hooks/useVisibleInterval";
import { confirm, toast } from "../toast";
import {
  KIND_META, KIND_ORDER, LOOT_SORTS, type LootSort, filterLoot, lootGroupLabel, lootGroupOf, lootKindCounts,
  lootTargets, lootUsername, NO_TARGET, sortLoot,
} from "../loot";
import { lootUses } from "../runInsights";
import { countSummary, groupItems, isTokenLike, oneLine, reconcileSelection, type ListSelection } from "../entryList";
import { Badge, Button, EmptyState, IconButton, LoadingState, SearchInput } from "./ui/Primitives";
import {
  DetailSection, EntryDetail, EntryLayout, EntryList, MetaList, MiddleText, ValueBlock, type EntryColumn,
} from "./ui/EntryList";
import { formatAgo, toDate } from "./pipeline";

// Re-exported for the callers that imported the kind metadata from this view.
export { KIND_META, KIND_ORDER, lootKindCounts } from "../loot";

const ACTIVE_POLL_MS = 5000;
const IDLE_POLL_MS = 30000;
const ALL_TARGETS = "__all__";

const fullTime = (value: string | null | undefined): string => {
  const d = toDate(value);
  return d ? d.toLocaleString() : "";
};

/** The engagement-wide loot channel: captured credentials, secrets, flags and internal-host facts that are
 *  shared across attack surfaces. Values are redacted until the operator reveals them (never cached). */
export function LootView() {
  const { activeId } = usePentests();
  const sessions = useSessions();
  const lootByPentest = useLoot();
  const { byPentest: findingsByPentest } = useFindings();
  const { byPentest: dataByPentest } = useData();
  const pid = activeId;
  const cached = pid ? lootByPentest[pid] : undefined;
  const list = useMemo(() => cached ?? [], [cached]);

  const [kind, setKind] = useState<LootKind | "all">("all");
  const [target, setTarget] = useState<string | null>(null);
  const [query, setQuery] = useState("");
  const [sort, setSort] = useState<LootSort>("newest");
  const [selection, setSelection] = useState<ListSelection>({ activeId: null, openId: null });
  // Revealed plaintext lives ONLY here — cleared when the view unmounts, never in the store or localStorage.
  const [revealed, setRevealed] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false); // reveal-all in flight
  const [revealing, setRevealing] = useState<string | null>(null); // one entry's reveal in flight
  const [failed, setFailed] = useState(false); // the first load did not answer
  const listRef = useRef<HTMLDivElement>(null);

  const running = sessions.some((s) => s.pentestId === pid && !s.closed && s.status === "running");
  const refresh = useCallback(async () => {
    if (!pid) return;
    const rows = await loadLoot(pid);
    setFailed(rows === null);
  }, [pid]);
  useVisibleInterval(refresh, pid ? (running ? ACTIVE_POLL_MS : IDLE_POLL_MS) : null);
  // Another pentest: nothing revealed or selected carries over.
  useEffect(() => {
    setRevealed({});
    setSelection({ activeId: null, openId: null });
    setTarget(null);
    setFailed(false);
  }, [pid]);

  const nameOf = useCallback(
    (id: string | null | undefined) => (id ? sessions.find((s) => s.id === id)?.name ?? null : null),
    [sessions],
  );
  const counts = useMemo(() => lootKindCounts(list), [list]);
  const targets = useMemo(() => lootTargets(list), [list]);
  const rows = useMemo(
    () => sortLoot(filterLoot(list, { kind, target, query }, (e) => nameOf(e.source_session_id)), sort),
    [list, kind, target, query, sort, nameOf],
  );
  const items = useMemo(
    () => groupItems(rows, (e) => e.id, lootGroupOf(sort), (key) => lootGroupLabel(sort, key)),
    [rows, sort],
  );
  const hasUsernames = useMemo(() => list.some((e) => (e.username ?? "").trim()), [list]);
  const revealedCount = Object.keys(revealed).length;
  const narrowed = kind !== "all" || target !== null || query.trim().length > 0;

  // A row that left the list (deleted, filtered out) drops out of the selection and closes its panel.
  useEffect(() => {
    setSelection((sel) => reconcileSelection(rows.map((e) => e.id), sel));
  }, [rows]);
  // A target that no longer exists (its last entry was deleted) must not leave an invisible filter on.
  useEffect(() => {
    if (target !== null && !targets.some((t) => t.target === target)) setTarget(null);
  }, [target, targets]);

  function openAgent(id: string) {
    store.focus(id);
    store.setActiveView("agents");
  }

  async function fetchValue(id: string): Promise<string | null> {
    if (!pid) return null;
    const all = await revealLoot(pid);
    return all?.find((r) => r.id === id)?.value ?? null;
  }
  async function reveal(id: string) {
    if (revealing) return;
    setRevealing(id);
    try {
      const value = await fetchValue(id);
      if (value === null) toast("Could not fetch the value.", "error");
      else setRevealed((r) => ({ ...r, [id]: value }));
    } finally {
      setRevealing(null);
    }
  }
  function hide(id: string) {
    setRevealed((r) => {
      const next = { ...r };
      delete next[id];
      return next;
    });
  }
  /** Copy the full value WITHOUT revealing it: fetched at click time, written to the clipboard, dropped. */
  async function copyValue(id: string, quiet = false): Promise<boolean> {
    const value = id in revealed ? revealed[id] : await fetchValue(id);
    if (value === null) {
      toast("Could not fetch the value.", "error");
      return false;
    }
    try {
      await navigator.clipboard.writeText(value);
      if (!quiet) toast("Copied", "success");
      return true;
    } catch {
      toast("Could not copy to the clipboard.", "error");
      return false;
    }
  }
  async function revealAll() {
    if (!pid || busy) return;
    const ok = await confirm({
      title: "Reveal all values?",
      message: "Shows every captured credential, secret and flag in full on screen. Values stay visible until you hide them or leave this view.",
      confirmLabel: "Reveal all",
      danger: true,
    });
    if (!ok) return;
    setBusy(true);
    const all = await revealLoot(pid);
    setBusy(false);
    if (!all) return toast("Could not fetch the values.", "error");
    setRevealed(Object.fromEntries(all.map((r) => [r.id, r.value])));
  }
  async function remove(entry: Loot) {
    if (!pid) return;
    const ok = await confirm({
      title: "Delete this loot entry?",
      message: `"${entry.title}" is removed from the engagement and will no longer be offered to agents. This cannot be undone.`,
      confirmLabel: "Delete",
      danger: true,
    });
    if (!ok) return;
    const done = await deleteLoot(pid, entry.id);
    if (done) hide(entry.id);
    toast(done ? "Loot entry deleted." : "Could not delete the entry.", done ? "success" : "error");
  }
  function closeDetail() {
    setSelection((sel) => ({ ...sel, openId: null }));
    listRef.current?.focus();
  }
  function clearFilters() {
    setKind("all");
    setTarget(null);
    setQuery("");
  }

  const columns = useMemo<EntryColumn<Loot>[]>(() => {
    const cols: Array<EntryColumn<Loot> | null> = [
      {
        key: "kind", label: "Kind", track: "88px",
        render: (e) => <Badge tone={KIND_META[e.kind]?.tone ?? "neutral"}>{KIND_META[e.kind]?.label ?? e.kind}</Badge>,
      },
      {
        key: "title", label: "Title", track: "minmax(0, 1.3fr)", className: "el-strong",
        render: (e) => <span className="el-clip" title={e.title}>{e.title}</span>,
      },
      hasUsernames
        ? {
            key: "username", label: "Username", track: "minmax(0, 0.9fr)", minList: 720,
            render: (e) => {
              const user = lootUsername(e);
              if (!user) return <span className="el-dim">—</span>;
              return (
                <span
                  className={`el-clip mono${user.fromTitle ? " el-dim" : ""}`}
                  title={user.fromTitle ? `No username recorded; this is the title: ${user.text}` : user.text}
                >
                  {user.text}
                </span>
              );
            },
          }
        : null,
      {
        key: "value", label: "Value", track: "minmax(0, 1.5fr)", className: "mono",
        render: (e) => {
          if (!(e.id in revealed)) return <span className="el-clip el-masked" title="Hidden. Open the entry or use the eye to reveal it.">{e.value || "—"}</span>;
          const text = oneLine(revealed[e.id]);
          return isTokenLike(text) ? <MiddleText text={text} tail={10} /> : <span className="el-clip">{text || "—"}</span>;
        },
      },
      {
        key: "works_on", label: "Works on", track: "minmax(0, 1fr)", minList: 560,
        render: (e) => (e.works_on ? <MiddleText text={oneLine(e.works_on)} tail={12} title={e.works_on} /> : <span className="el-dim">—</span>),
      },
      {
        key: "where", label: "Where found", track: "minmax(0, 1fr)", minList: 880,
        render: (e) => (e.where_found ? <MiddleText text={oneLine(e.where_found)} tail={12} title={e.where_found} /> : <span className="el-dim">—</span>),
      },
      {
        key: "source", label: "Source", track: "minmax(0, 0.8fr)", minList: 1040,
        render: (e) => {
          const name = nameOf(e.source_session_id);
          return <span className={`el-clip${name ? "" : " el-dim"}`} title={name ?? e.source_role ?? undefined}>{name ?? e.source_role ?? "—"}</span>;
        },
      },
      {
        key: "found", label: "Found", track: "76px", minList: 640, className: "el-num",
        render: (e) => <span title={fullTime(e.created_at) || undefined}>{formatAgo(e.created_at) || "—"}</span>,
      },
      {
        key: "actions", label: "", ariaLabel: "Actions", track: "60px", className: "el-actions",
        render: (e) => {
          const open = e.id in revealed;
          return (
            <>
              <IconButton
                icon="eye"
                className={open ? "on" : undefined}
                label={open ? `Hide the value of ${e.title}` : `Reveal the value of ${e.title}`}
                title={open ? "Hide value" : "Reveal value"}
                aria-pressed={open}
                disabled={revealing === e.id}
                onClick={(ev) => { ev.stopPropagation(); if (open) hide(e.id); else void reveal(e.id); }}
              />
              <IconButton
                icon="copy"
                label={`Copy the value of ${e.title}`}
                title="Copy the full value (without revealing it)"
                onClick={(ev) => { ev.stopPropagation(); void copyValue(e.id); }}
              />
            </>
          );
        },
      },
    ];
    return cols.filter((c): c is EntryColumn<Loot> => c !== null);
    // reveal / hide / copyValue close over exactly these values.
  }, [hasUsernames, revealed, revealing, nameOf, pid]);

  const openEntry = selection.openId ? list.find((e) => e.id === selection.openId) ?? null : null;
  const chips: { key: LootKind | "all"; label: string; count: number }[] = [
    { key: "all", label: "All", count: counts.total },
    ...KIND_ORDER.filter((k) => counts[k] > 0 || kind === k).map((k) => ({ key: k, label: KIND_META[k].plural, count: counts[k] })),
  ];

  let body;
  if (cached === undefined && !failed) {
    body = <div className="el-state"><LoadingState label="Loading loot" /></div>;
  } else if (cached === undefined) {
    body = (
      <EmptyState
        icon="warning"
        title="Loot could not be loaded"
        description="The backend did not answer. Nothing was changed."
        action={<Button icon="refresh" onClick={() => { setFailed(false); void refresh(); }}>Try again</Button>}
      />
    );
  } else if (counts.total === 0) {
    body = (
      <EmptyState
        icon="folder"
        title="Nothing captured yet."
        description="Credentials, secrets, flags and internal-host facts that agents find appear here and are shared with agents working on other targets."
      />
    );
  } else {
    body = (
      <>
        <div className="el-toolbar">
          <div className="el-chips" role="group" aria-label="Filter loot by kind">
            {chips.map((chip) => (
              <button
                key={chip.key}
                className={`lt-chip${kind === chip.key ? " active" : ""}`}
                aria-pressed={kind === chip.key}
                onClick={() => setKind(chip.key)}
              >
                {chip.label} <span className="lt-chip-n">{chip.count}</span>
              </button>
            ))}
          </div>
          <div className="el-toolbar-end">
            {targets.length > 1 && (
              <select
                className="filter-sel el-select"
                aria-label="Filter by target"
                value={target === null ? ALL_TARGETS : target}
                onChange={(e) => setTarget(e.target.value === ALL_TARGETS ? null : e.target.value)}
              >
                <option value={ALL_TARGETS}>All targets</option>
                {targets.map((t) => (
                  <option key={t.target} value={t.target}>{(t.target || NO_TARGET).slice(0, 60)} ({t.count})</option>
                ))}
              </select>
            )}
            <select className="filter-sel el-select" aria-label="Sort loot" value={sort} onChange={(e) => setSort(e.target.value as LootSort)}>
              {LOOT_SORTS.map((s) => <option key={s.value} value={s.value}>{s.label}</option>)}
            </select>
            <SearchInput
              className="el-search"
              placeholder="Search loot"
              aria-label="Search loot"
              value={query}
              spellCheck={false}
              onChange={(e) => setQuery(e.target.value)}
              onKeyDown={(e) => { if (e.key === "Escape" && query) { e.stopPropagation(); setQuery(""); } }}
            />
          </div>
        </div>
        <p className="el-summary" role="status">
          {countSummary(rows.length, counts.total)}
          {revealedCount > 0 && <> · <span className="el-summary-warn">{revealedCount} revealed</span></>}
          {narrowed && <> · <button className="ov-link" onClick={clearFilters}>Clear filters</button></>}
        </p>
        {rows.length === 0 ? (
          <EmptyState
            icon="search"
            title="No matching loot"
            description="Nothing matches the current filter or search."
            action={<Button onClick={clearFilters}>Clear filters</Button>}
          />
        ) : (
          <EntryLayout
            list={
              <EntryList
                items={items}
                columns={columns}
                selection={selection}
                onSelection={setSelection}
                label="Loot entries"
                listRef={listRef}
              />
            }
            detail={openEntry && (
              <LootDetail
                key={openEntry.id}
                entry={openEntry}
                revealedValue={openEntry.id in revealed ? revealed[openEntry.id] : null}
                revealing={revealing === openEntry.id}
                sourceName={nameOf(openEntry.source_session_id)}
                usedBy={lootUses(openEntry).map((u) => ({ id: u.sessionId, name: nameOf(u.sessionId), note: u.note, at: u.at }))}
                finding={openEntry.finding_id ? (findingsByPentest[pid ?? ""] ?? []).find((f) => f.id === openEntry.finding_id) ?? null : null}
                evidence={openEntry.evidence_id ? (dataByPentest[pid ?? ""] ?? []).find((d) => d.id === openEntry.evidence_id) ?? null : null}
                onReveal={() => void reveal(openEntry.id)}
                onHide={() => hide(openEntry.id)}
                onCopy={() => copyValue(openEntry.id, true)}
                onOpenAgent={openAgent}
                onDelete={() => void remove(openEntry)}
                onClose={closeDetail}
              />
            )}
          />
        )}
      </>
    );
  }

  return (
    <div className="view-pad el-view lt">
      <header className="lt-head">
        <div className="lt-head-ident">
          <h1 className="ov-title">Loot</h1>
          <p className="ov-quiet">
            Credentials, secrets, flags and internal-host facts agents capture — shared across every target.
          </p>
        </div>
        {counts.total > 0 && (
          revealedCount > 0 ? (
            <Button size="sm" icon="eye" onClick={() => setRevealed({})}>Hide all</Button>
          ) : (
            <Button size="sm" variant="secondary" icon="eye" disabled={busy} onClick={revealAll}>
              {busy ? "Revealing…" : "Reveal all"}
            </Button>
          )
        )}
      </header>
      {body}
    </div>
  );
}

function LootDetail({
  entry, revealedValue, revealing, sourceName, usedBy, finding, evidence,
  onReveal, onHide, onCopy, onOpenAgent, onDelete, onClose,
}: {
  entry: Loot;
  revealedValue: string | null;
  revealing: boolean;
  sourceName: string | null;
  usedBy: { id: string; name: string | null; note: string; at: string | number | null }[];
  finding: { id: string; title: string } | null;
  evidence: { id: string; title: string } | null;
  onReveal: () => void;
  onHide: () => void;
  onCopy: () => Promise<boolean>;
  onOpenAgent: (id: string) => void;
  onDelete: () => void;
  onClose: () => void;
}) {
  const meta = KIND_META[entry.kind];
  const user = lootUsername(entry);
  const masked = revealedValue === null;
  const agentLink = (id: string, name: string | null) =>
    name ? (
      <button key={id} className="ov-link" title="Open this agent" onClick={() => onOpenAgent(id)}>{name}</button>
    ) : (
      <span key={id} className="mono el-dim" title="This agent is no longer tracked">{id.slice(0, 8)}</span>
    );
  const linked = entry.finding_id || entry.evidence_id;
  return (
    <EntryDetail
      label="Loot entry details"
      title={entry.title}
      badges={<Badge tone={meta?.tone ?? "neutral"}>{meta?.label ?? entry.kind}</Badge>}
      onClose={onClose}
      footer={<Button size="sm" variant="danger" icon="trash" onClick={onDelete}>Delete entry</Button>}
    >
      <DetailSection title="Value">
        <ValueBlock
          value={masked ? entry.value : revealedValue}
          masked={masked}
          maskNote="Hidden until you reveal it"
          busy={revealing}
          onReveal={onReveal}
          onHide={onHide}
          onCopy={onCopy}
        />
      </DetailSection>
      <DetailSection title="Details">
        <MetaList
          rows={[
            user && !user.fromTitle && { label: "Username", value: user.text, mono: true },
            { label: "Works on", value: entry.works_on, mono: true },
            { label: "Where found", value: entry.where_found, mono: true },
            {
              label: "Source",
              value: entry.source_session_id
                ? <>{agentLink(entry.source_session_id, sourceName)}{entry.source_role && entry.source_role !== sourceName ? <span className="el-dim"> · {entry.source_role}</span> : null}</>
                : entry.source_role,
            },
            { label: "Found", value: fullTime(entry.created_at) && `${fullTime(entry.created_at)} (${formatAgo(entry.created_at)})` },
            entry.updated_at && entry.updated_at !== entry.created_at && { label: "Updated", value: fullTime(entry.updated_at) },
            {
              label: "Used by",
              value: usedBy.length ? (
                <ul className="el-links">
                  {usedBy.map((u) => (
                    <li key={u.id} className="lt-use">
                      {agentLink(u.id, u.name)}
                      {u.note && <span className="lt-use-note" title={u.note}>{u.note}</span>}
                      {u.at && <span className="el-dim">{formatAgo(u.at)}</span>}
                    </li>
                  ))}
                </ul>
              ) : <span className="el-dim">No agent has used it yet</span>,
            },
            { label: "ID", value: entry.id, mono: true },
          ]}
        />
      </DetailSection>
      {entry.notes?.trim() && (
        <DetailSection title="Notes">
          <p className="el-prose">{entry.notes}</p>
        </DetailSection>
      )}
      {linked && (
        <DetailSection title="Linked">
          <MetaList
            rows={[
              entry.finding_id && {
                label: "Finding",
                value: (
                  <button className="ov-link" onClick={() => store.setActiveView("vulns")} title="Open the findings view">
                    {finding?.title ?? entry.finding_id}
                  </button>
                ),
              },
              entry.evidence_id && {
                label: "Evidence",
                value: (
                  <button className="ov-link" onClick={() => store.focusData([entry.evidence_id!])} title="Open this evidence in Pentest data">
                    {evidence?.title ?? entry.evidence_id}
                  </button>
                ),
              },
            ]}
          />
        </DetailSection>
      )}
    </EntryDetail>
  );
}
