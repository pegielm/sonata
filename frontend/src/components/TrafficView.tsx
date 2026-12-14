import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { store, useFindings, usePentests, useSessions } from "../store";
import { loadExchange, loadTraffic, replayExchange } from "../ws";
import { useVisibleInterval } from "../hooks/useVisibleInterval";
import { confirm, toast } from "../toast";
import {
  STATUS_FILTERS, filterTraffic, parseHeaderOverrides, replayNeedsConfirm, replaySummary, statusLabel, statusTone,
  type ReplayResult, type StatusFilter, type TrafficDetail, type TrafficItem,
} from "../traffic";
import { countSummary, groupItems, reconcileSelection, type ListSelection } from "../entryList";
import { Badge, Button, EmptyState, LoadingState, SearchInput } from "./ui/Primitives";
import {
  DetailSection, EntryDetail, EntryLayout, EntryList, MetaList, MiddleText, ValueBlock, type EntryColumn,
} from "./ui/EntryList";
import { formatAgo, toDate } from "./pipeline";

const ACTIVE_POLL_MS = 5000;
const IDLE_POLL_MS = 30000;

const fullTime = (value: string | null | undefined): string => {
  const d = toDate(value);
  return d ? d.toLocaleString() : "";
};

/** Every HTTP exchange agents recorded as evidence (http_request and raw_http_request), with
 *  the exact request and response, the findings that cite it, and an operator replay. */
export function TrafficView() {
  const { activeId: pid } = usePentests();
  const sessions = useSessions();
  const { byPentest: findingsByPentest } = useFindings();
  const [items, setItems] = useState<TrafficItem[] | null>(null);
  const [total, setTotal] = useState(0);
  const [failed, setFailed] = useState(false);
  const [status, setStatus] = useState<StatusFilter>("all");
  const [query, setQuery] = useState("");
  const [linkedOnly, setLinkedOnly] = useState(false);
  const [selection, setSelection] = useState<ListSelection>({ activeId: null, openId: null });
  const listRef = useRef<HTMLDivElement>(null);

  const running = sessions.some((s) => s.pentestId === pid && !s.closed && s.status === "running");
  const refresh = useCallback(async () => {
    if (!pid) return;
    const res = await loadTraffic(pid);
    if (res === null) {
      setFailed(true);
      return;
    }
    setFailed(false);
    setItems(res.items);
    setTotal(res.total);
  }, [pid]);
  useVisibleInterval(refresh, pid ? (running ? ACTIVE_POLL_MS : IDLE_POLL_MS) : null);
  useEffect(() => {
    setItems(null);
    setSelection({ activeId: null, openId: null });
    setFailed(false);
  }, [pid]);

  const rows = useMemo(() => filterTraffic(items ?? [], { status, query, linkedOnly }), [items, status, query, linkedOnly]);
  const listItems = useMemo(() => groupItems(rows, (r) => r.id, null), [rows]);
  useEffect(() => {
    setSelection((sel) => reconcileSelection(rows.map((r) => r.id), sel));
  }, [rows]);
  const findingTitle = useCallback(
    (fid: string) => (findingsByPentest[pid ?? ""] ?? []).find((f) => f.id === fid)?.title ?? fid,
    [findingsByPentest, pid],
  );
  const narrowed = status !== "all" || linkedOnly || query.trim().length > 0;

  const columns = useMemo<EntryColumn<TrafficItem>[]>(() => [
    {
      key: "status", label: "Status", track: "74px",
      render: (r) => <Badge tone={statusTone(r)}>{statusLabel(r)}</Badge>,
    },
    { key: "method", label: "Method", track: "64px", className: "mono", render: (r) => r.method || "—" },
    {
      key: "url", label: "URL", track: "minmax(0, 2fr)", className: "mono",
      render: (r) => <MiddleText text={r.url || "—"} tail={24} title={r.url} />,
    },
    {
      key: "size", label: "Size", track: "76px", minList: 640, className: "el-num",
      render: (r) => (r.response_bytes === null ? <span className="el-dim">—</span> : `${r.response_bytes}${r.truncated ? "+" : ""} B`),
    },
    {
      key: "time", label: "Time", track: "70px", minList: 760, className: "el-num",
      render: (r) => (r.elapsed_ms === null ? <span className="el-dim">—</span> : `${r.elapsed_ms} ms`),
    },
    {
      key: "links", label: "Findings", track: "80px", minList: 880,
      render: (r) => (r.findings.length ? <Badge tone="accent">{r.findings.length}</Badge> : r.replay_of ? <span className="el-dim">replay</span> : <span className="el-dim">—</span>),
    },
    {
      key: "when", label: "When", track: "76px", minList: 560, className: "el-num",
      render: (r) => <span title={fullTime(r.started_at) || undefined}>{formatAgo(r.started_at) || "—"}</span>,
    },
  ], []);

  const open = selection.openId ? rows.find((r) => r.id === selection.openId) ?? null : null;
  function closeDetail() {
    setSelection((sel) => ({ ...sel, openId: null }));
    listRef.current?.focus();
  }
  function clearFilters() {
    setStatus("all");
    setQuery("");
    setLinkedOnly(false);
  }

  let body;
  if (items === null && !failed) {
    body = <div className="el-state"><LoadingState label="Loading traffic" /></div>;
  } else if (items === null) {
    body = (
      <EmptyState
        icon="warning"
        title="Traffic could not be loaded"
        description="The backend did not answer. Nothing was changed."
        action={<Button icon="refresh" onClick={() => { setFailed(false); void refresh(); }}>Try again</Button>}
      />
    );
  } else if (items.length === 0) {
    body = (
      <EmptyState
        icon="terminal"
        title="No traffic recorded yet."
        description="Requests agents send with http_request or raw_http_request are recorded here, exactly as sent and received."
      />
    );
  } else {
    body = (
      <>
        <div className="el-toolbar">
          <div className="el-chips" role="group" aria-label="Filter traffic by status">
            {STATUS_FILTERS.map((f) => (
              <button key={f.value} className={`lt-chip${status === f.value ? " active" : ""}`} aria-pressed={status === f.value} onClick={() => setStatus(f.value)}>
                {f.label}
              </button>
            ))}
          </div>
          <div className="el-toolbar-end">
            <label className="check-row tf-linked">
              <input type="checkbox" checked={linkedOnly} onChange={(e) => setLinkedOnly(e.target.checked)} />
              <span>Cited by a finding</span>
            </label>
            <SearchInput
              className="el-search"
              placeholder="Search method, URL or id"
              aria-label="Search traffic"
              value={query}
              spellCheck={false}
              onChange={(e) => setQuery(e.target.value)}
              onKeyDown={(e) => { if (e.key === "Escape" && query) { e.stopPropagation(); setQuery(""); } }}
            />
          </div>
        </div>
        <p className="el-summary" role="status">
          {countSummary(rows.length, total, "exchange", "exchanges")}
          {total > items.length && <> · newest {items.length} shown</>}
          {narrowed && <> · <button className="ov-link" onClick={clearFilters}>Clear filters</button></>}
        </p>
        {rows.length === 0 ? (
          <EmptyState icon="search" title="No matching traffic" description="Nothing matches the current filter or search." action={<Button onClick={clearFilters}>Clear filters</Button>} />
        ) : (
          <EntryLayout
            list={<EntryList items={listItems} columns={columns} selection={selection} onSelection={setSelection} label="Recorded exchanges" listRef={listRef} />}
            detail={open && pid && (
              <ExchangeDetail
                key={open.id}
                pentestId={pid}
                item={open}
                findingTitle={findingTitle}
                onReplayed={(newId) => { void refresh().then(() => setSelection({ activeId: newId, openId: newId })); }}
                onClose={closeDetail}
              />
            )}
          />
        )}
      </>
    );
  }

  return (
    <div className="view-pad el-view tf">
      <header className="lt-head">
        <div className="lt-head-ident">
          <h1 className="ov-title">Traffic</h1>
          <p className="ov-quiet">
            Every HTTP exchange agents recorded as evidence, byte for byte. Sensitive header values are stored redacted.
          </p>
        </div>
        <Button size="sm" variant="secondary" icon="refresh" onClick={() => void refresh()}>Refresh</Button>
      </header>
      {body}
    </div>
  );
}

function ExchangeDetail({
  pentestId, item, findingTitle, onReplayed, onClose,
}: {
  pentestId: string;
  item: TrafficItem;
  findingTitle: (id: string) => string;
  onReplayed: (newId: string) => void;
  onClose: () => void;
}) {
  const [detail, setDetail] = useState<TrafficDetail | null>(null);
  const [loadFailed, setLoadFailed] = useState(false);
  const [overrides, setOverrides] = useState("");
  const [replaying, setReplaying] = useState(false);
  const [result, setResult] = useState<ReplayResult | null>(null);

  useEffect(() => {
    let live = true;
    void loadExchange(pentestId, item.id).then((d) => {
      if (!live) return;
      setDetail(d);
      setLoadFailed(d === null);
    });
    return () => { live = false; };
  }, [pentestId, item.id]);

  const parsed = parseHeaderOverrides(overrides);

  async function replay() {
    if (replaying || parsed.error) return;
    const needsConfirm = replayNeedsConfirm(item.method);
    const ok = await confirm({
      title: needsConfirm ? `Replay this ${item.method} request?` : "Replay this request?",
      message: needsConfirm
        ? `${item.method} can change state on the target. The request is sent again as recorded, inside the pentest scope, and recorded as new evidence.`
        : "The request is sent again as recorded, inside the pentest scope, and recorded as new evidence.",
      confirmLabel: "Replay",
      danger: needsConfirm,
    });
    if (!ok) return;
    setReplaying(true);
    const res = await replayExchange(pentestId, item.id, { confirm: needsConfirm, headers: parsed.headers });
    setReplaying(false);
    if ("failed" in res) {
      toast(`Replay not sent: ${res.failed}`, "error");
      return;
    }
    setResult(res);
    toast(res.refused ? "Replay refused." : "Replay recorded as new evidence.", res.refused ? "error" : "success");
    if (res.replay.id) onReplayed(res.replay.id);
  }

  const d = detail;
  return (
    <EntryDetail
      label="Exchange details"
      title={<span className="mono">{item.method} {item.url}</span>}
      badges={<>
        <Badge tone={statusTone(item)}>{statusLabel(item)}</Badge>
        {d?.intact === true && <Badge tone="success" title="The stored response still matches its recorded hash">Intact</Badge>}
        {d?.intact === false && <Badge tone="danger" title="The stored response no longer matches its recorded hash">Modified</Badge>}
      </>}
      onClose={onClose}
      footer={item.replayable ? (
        <Button size="sm" variant="primary" icon="refresh" disabled={replaying || !!parsed.error} onClick={() => void replay()}>
          {replaying ? "Replaying…" : "Replay"}
        </Button>
      ) : <span className="el-dim">Only http_request exchanges can be replayed.</span>}
    >
      {result && (
        <DetailSection title="Replay result">
          <p className="el-prose" role="status">{replaySummary(result)}</p>
        </DetailSection>
      )}
      <DetailSection title="Details">
        <MetaList rows={[
          { label: "Evidence id", value: item.id, mono: true },
          { label: "Tool", value: item.tool, mono: true },
          { label: "Sent", value: fullTime(item.started_at) && `${fullTime(item.started_at)} (${formatAgo(item.started_at)})` },
          item.elapsed_ms !== null && { label: "Duration", value: `${item.elapsed_ms} ms` },
          item.reason && { label: "Refused", value: item.reason },
          item.error && { label: "Error", value: item.error },
          item.replay_of && { label: "Replay of", value: item.replay_of, mono: true },
          d && d.redirects.length > 0 && { label: "Redirects", value: d.redirects.join(" → "), mono: true },
          item.findings.length > 0 && {
            label: "Cited by",
            value: (
              <ul className="el-links">
                {item.findings.map((fid) => (
                  <li key={fid}><button className="ov-link" onClick={() => store.setActiveView("vulns")} title="Open the findings view">{findingTitle(fid)}</button></li>
                ))}
              </ul>
            ),
          },
        ]} />
      </DetailSection>
      {loadFailed && <p className="el-dim">The request and response could not be loaded.</p>}
      {!d && !loadFailed && <LoadingState label="Loading exchange" />}
      {d && (
        <>
          <DetailSection title="Request">
            <ValueBlock value={d.request + (d.request_cut ? "\n[… cut for display]" : "")} emptyText="No request stored." />
          </DetailSection>
          <DetailSection title="Response">
            <ValueBlock value={d.response + (d.response_cut ? "\n[… cut for display]" : "")} emptyText="No response stored." />
          </DetailSection>
        </>
      )}
      {item.replayable && (
        <DetailSection title="Replay header overrides">
          <textarea
            className="ui-input tf-overrides"
            rows={3}
            spellCheck={false}
            placeholder={"Authorization: Bearer …\nCookie: session=…"}
            aria-label="Header overrides"
            aria-invalid={!!parsed.error}
            value={overrides}
            onChange={(e) => setOverrides(e.target.value)}
          />
          <span className="field-hint">
            {parsed.error ?? "Optional, one per line. Redacted values (Authorization, Cookie …) are not re-sent unless you give them here."}
          </span>
        </DetailSection>
      )}
    </EntryDetail>
  );
}
