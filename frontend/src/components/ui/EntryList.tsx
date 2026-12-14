import {
  type KeyboardEvent,
  type ReactNode,
  type RefObject,
  useCallback,
  useEffect,
  useId,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import {
  type ColumnFit,
  type ListItem,
  type ListSelection,
  fitColumns,
  gridTemplate,
  middleParts,
  scrollToReveal,
  selectionKey,
  sizeLabel,
  windowRange,
} from "../../entryList";
import { Icon, type IconName } from "../icons";
import { IconButton } from "./Primitives";

// The list + detail-panel pattern shared by Loot and Pentest data (and anything else that lists long,
// messy records): fixed-height rows that never grow or push the table wider, a windowed body so hundreds of
// rows stay cheap, and the full entry in a panel beside the list (below it when the area is narrow).

export const ROW_HEIGHT = 36;
const HEAD_HEIGHT = 32;
const FALLBACK_VIEWPORT = 640; // before the list is measured (and in tests, where layout is not computed)

export interface EntryColumn<T> extends ColumnFit {
  label: string; // column header ("" for an actions column — give `ariaLabel` then)
  ariaLabel?: string;
  className?: string;
  render: (row: T) => ReactNode;
}

/** A value cut in the MIDDLE to the width of its cell: the head shrinks with an ellipsis, the tail always
 *  shows. For tokens, hashes, keys, URLs and paths, where both ends identify the value. */
export function MiddleText({ text, tail = 8, title }: { text: string; tail?: number; title?: string }) {
  const parts = middleParts(text, tail);
  if (!parts.tail) return <span className="el-clip" title={title}>{text}</span>;
  return (
    <span className="el-mid" title={title}>
      <span className="el-mid-head">{parts.head}</span>
      <span className="el-mid-tail">{parts.tail}</span>
    </span>
  );
}

/** Measure an element's content box; { width: 0, height: 0 } until measured (and where layout is absent). */
function useSize(ref: RefObject<HTMLElement>) {
  const [size, setSize] = useState({ width: 0, height: 0 });
  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    const read = () => {
      const next = { width: el.clientWidth, height: el.clientHeight };
      setSize((cur) => (cur.width === next.width && cur.height === next.height ? cur : next));
    };
    read();
    if (typeof ResizeObserver !== "function") return;
    const observer = new ResizeObserver(read);
    observer.observe(el);
    return () => observer.disconnect();
  }, [ref]);
  return size;
}

export function EntryList<T>({
  items,
  columns,
  selection,
  onSelection,
  label,
  listRef,
  rowClassName,
  revealId,
}: {
  items: ListItem<T>[];
  columns: EntryColumn<T>[];
  selection: ListSelection;
  onSelection: (next: ListSelection) => void;
  label: string;
  /** The focusable list element — so the owner can return focus to it when the panel closes. */
  listRef?: RefObject<HTMLDivElement>;
  rowClassName?: (row: T) => string | undefined;
  /** Bring this row into view when it changes (a row that was just created, or opened from elsewhere).
   *  Ordinary mouse selection never scrolls the list. */
  revealId?: string | null;
}) {
  const ownRef = useRef<HTMLDivElement>(null);
  const scroller = listRef ?? ownRef;
  const uid = useId();
  const { width, height } = useSize(scroller);
  const [scrollTop, setScrollTop] = useState(0);
  const viewport = Math.max(ROW_HEIGHT, (height || FALLBACK_VIEWPORT) - HEAD_HEIGHT);
  const shown = useMemo(() => fitColumns(columns, width), [columns, width]);
  const template = gridTemplate(shown);
  const ids = useMemo(() => items.flatMap((item) => (item.type === "row" ? [item.key] : [])), [items]);
  const range = windowRange(scrollTop, viewport, ROW_HEIGHT, items.length);
  const rowId = (id: string) => `${uid}-row-${id}`;

  // A shorter list (a filter was applied) can leave the scroll position past the end: the browser clamps
  // it, and the state must follow.
  useEffect(() => {
    const el = scroller.current;
    if (el && el.scrollTop !== scrollTop) setScrollTop(el.scrollTop);
  }, [items.length, scroller, scrollTop]);

  // Keyboard moves bring the cursor row into view; mouse selection never scrolls the list.
  const revealNext = useRef(false);
  useEffect(() => {
    if (!revealNext.current) return;
    revealNext.current = false;
    const el = scroller.current;
    if (!el || !selection.activeId) return;
    const index = items.findIndex((item) => item.type === "row" && item.key === selection.activeId);
    const target = scrollToReveal(index, el.scrollTop, viewport, ROW_HEIGHT);
    if (target !== null) el.scrollTop = target;
  }, [selection.activeId, items, viewport, scroller]);

  // A row the owner asks to show (just created / opened from another view): scroll to it once it is listed.
  const revealed = useRef<string | null>(null);
  useEffect(() => {
    if (!revealId || revealed.current === revealId) return;
    const el = scroller.current;
    const index = items.findIndex((item) => item.type === "row" && item.key === revealId);
    if (!el || index < 0) return; // not listed yet: try again when the items change
    revealed.current = revealId;
    const target = scrollToReveal(index, el.scrollTop, viewport, ROW_HEIGHT);
    if (target !== null) el.scrollTop = target;
  }, [revealId, items, viewport, scroller]);

  const onKeyDown = useCallback(
    (e: KeyboardEvent<HTMLDivElement>) => {
      if (e.target !== e.currentTarget) return; // a button inside a row handles its own keys
      if (e.altKey || e.ctrlKey || e.metaKey) return;
      const next = selectionKey(e.key, ids, selection, Math.max(1, Math.floor(viewport / ROW_HEIGHT) - 1));
      if (!next) return;
      e.preventDefault();
      if (next === selection) return;
      revealNext.current = true;
      onSelection(next);
    },
    [ids, selection, viewport, onSelection],
  );

  function clickRow(id: string, rowEl: HTMLElement) {
    // A drag that selected text inside the row is a selection gesture, not a click on the row.
    const picked = typeof window.getSelection === "function" ? window.getSelection() : null;
    if (picked && !picked.isCollapsed && picked.toString().trim() && rowEl.contains(picked.anchorNode)) return;
    onSelection({ activeId: id, openId: id });
  }

  return (
    <div
      ref={scroller}
      className="el-list"
      role="grid"
      tabIndex={0}
      aria-label={label}
      aria-rowcount={ids.length + 1}
      aria-colcount={shown.length}
      aria-activedescendant={selection.activeId ? rowId(selection.activeId) : undefined}
      onKeyDown={onKeyDown}
      onScroll={(e) => setScrollTop(e.currentTarget.scrollTop)}
    >
      <div className="el-head" role="row" style={{ gridTemplateColumns: template, height: HEAD_HEIGHT }}>
        {shown.map((col) => (
          <span key={col.key} role="columnheader" className={`el-cell el-th ${col.className ?? ""}`} aria-label={col.ariaLabel}>
            {col.label}
          </span>
        ))}
      </div>
      <div className="el-body" role="rowgroup" style={{ height: range.total }}>
        <div className="el-window" style={{ transform: `translateY(${range.offset}px)` }}>
          {items.slice(range.start, range.end).map((item) => {
            if (item.type === "group") {
              return (
                <div key={item.key} className="el-group" role="row" style={{ height: ROW_HEIGHT }}>
                  <span role="gridcell" className="el-group-label">{item.label}</span>
                  <span className="el-group-count">{item.count}</span>
                </div>
              );
            }
            const active = item.key === selection.activeId;
            const open = item.key === selection.openId;
            return (
              <div
                key={item.key}
                id={rowId(item.key)}
                role="row"
                aria-selected={open}
                className={["el-row", active && "active", open && "open", rowClassName?.(item.row)].filter(Boolean).join(" ")}
                style={{ gridTemplateColumns: template, height: ROW_HEIGHT }}
                onClick={(e) => clickRow(item.key, e.currentTarget)}
              >
                {shown.map((col) => (
                  <span key={col.key} role="gridcell" className={`el-cell ${col.className ?? ""}`}>
                    {col.render(item.row)}
                  </span>
                ))}
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}

/** List on the left, detail panel on the right; the panel docks under the list when the area is narrow. */
export function EntryLayout({ list, detail }: { list: ReactNode; detail?: ReactNode }) {
  return (
    <div className="el-layout-wrap">
      <div className={`el-layout${detail ? " has-detail" : ""}`}>
        {list}
        {detail}
      </div>
    </div>
  );
}

/** The detail panel: a labelled region with its own scroll, a header (title + close) and an optional
 *  footer for actions. Escape anywhere inside closes it. */
export function EntryDetail({
  label,
  title,
  badges,
  onClose,
  onEscape,
  footer,
  children,
}: {
  label: string;
  title: ReactNode;
  badges?: ReactNode;
  onClose: () => void;
  /** What Escape does inside the panel; defaults to closing it. Pass a no-op while unsaved edits would be lost. */
  onEscape?: () => void;
  footer?: ReactNode;
  children: ReactNode;
}) {
  const titleId = useId();
  return (
    <aside
      className="el-detail"
      role="region"
      aria-label={label}
      aria-describedby={titleId}
      onKeyDown={(e) => {
        if (e.key !== "Escape" || e.defaultPrevented) return;
        e.preventDefault();
        e.stopPropagation();
        (onEscape ?? onClose)();
      }}
    >
      <header className="el-detail-head">
        <div className="el-detail-ident">
          {badges && <div className="el-detail-badges">{badges}</div>}
          <h2 className="el-detail-title" id={titleId}>{title}</h2>
        </div>
        <IconButton className="el-detail-close" icon="close" label="Close details" title="Close (Esc)" onClick={onClose} />
      </header>
      <div className="el-detail-body">{children}</div>
      {footer && <footer className="el-detail-foot">{footer}</footer>}
    </aside>
  );
}

/** A titled block inside the detail panel. */
export function DetailSection({ title, actions, children }: { title: string; actions?: ReactNode; children: ReactNode }) {
  return (
    <section className="el-section">
      <div className="el-section-head">
        <h3>{title}</h3>
        {actions && <span className="el-section-actions">{actions}</span>}
      </div>
      {children}
    </section>
  );
}

/** Key/value metadata. Rows whose value is empty are left out, so the panel only lists what is known. */
export interface MetaRow {
  label: string;
  value: ReactNode;
  mono?: boolean;
}
export function MetaList({ rows }: { rows: Array<MetaRow | null | undefined | false | ""> }) {
  const shown = rows.filter((row): row is MetaRow =>
    !!row && row.value !== null && row.value !== undefined && row.value !== "" && row.value !== false);
  if (!shown.length) return null;
  return (
    <dl className="el-meta">
      {shown.map((row) => (
        <div key={row.label}>
          <dt>{row.label}</dt>
          <dd className={row.mono ? "mono" : undefined}>{row.value}</dd>
        </div>
      ))}
    </dl>
  );
}

function TextAction({ icon, children, ...props }: React.ButtonHTMLAttributes<HTMLButtonElement> & { icon: IconName }) {
  return (
    <button type="button" className="el-action" {...props}>
      <Icon name={icon} size={12} /> {children}
    </button>
  );
}

/** A value of any length in a bounded, scrollable monospace block: wrap toggle, copy, and — for secrets —
 *  a mask that stays on until the operator reveals it. Copy works while masked (`onCopy` fetches the real
 *  value), so a secret can be used without ever being put on screen. */
export function ValueBlock({
  value,
  masked = false,
  maskNote,
  onReveal,
  onHide,
  onCopy,
  busy = false,
  emptyText = "No value recorded.",
}: {
  value: string;
  masked?: boolean;
  /** Shown under a masked value (e.g. "Hidden. 2,048 characters."). */
  maskNote?: string;
  onReveal?: () => void;
  onHide?: () => void;
  /** Copy the full value. Defaults to copying `value` (only when it is not masked). */
  onCopy?: () => Promise<boolean> | boolean;
  busy?: boolean;
  emptyText?: string;
}) {
  const [wrap, setWrap] = useState(true);
  const [copied, setCopied] = useState(false);
  const timer = useRef<number | null>(null);
  useEffect(() => () => {
    if (timer.current !== null) window.clearTimeout(timer.current);
  }, []);

  async function copy() {
    let ok = false;
    try {
      if (onCopy) ok = await onCopy();
      else if (!masked) {
        await navigator.clipboard.writeText(value);
        ok = true;
      }
    } catch {
      ok = false;
    }
    if (!ok) return;
    setCopied(true);
    if (timer.current !== null) window.clearTimeout(timer.current);
    timer.current = window.setTimeout(() => setCopied(false), 1400);
  }

  return (
    <div className={`el-value${masked ? " masked" : ""}`}>
      <div className="el-value-bar">
        <span className="el-value-note">{masked ? maskNote ?? "Hidden" : value ? sizeLabel(value) : ""}</span>
        {!masked && value && (
          <TextAction icon="columns" aria-pressed={wrap} onClick={() => setWrap((w) => !w)} title="Wrap long lines, or scroll them sideways">
            {wrap ? "Wrap on" : "Wrap off"}
          </TextAction>
        )}
        {masked && onReveal && (
          <TextAction icon="eye" disabled={busy} onClick={onReveal}>{busy ? "Revealing…" : "Reveal"}</TextAction>
        )}
        {!masked && onHide && <TextAction icon="eye" onClick={onHide}>Hide</TextAction>}
        {(onCopy || (!masked && value)) && (
          <TextAction icon={copied ? "check" : "copy"} onClick={() => void copy()} title={masked ? "Copy the full value without showing it" : "Copy the full value"}>
            {copied ? "Copied" : "Copy"}
          </TextAction>
        )}
      </div>
      {value ? (
        <pre className={`el-value-pre${wrap ? " wrap" : ""}`} tabIndex={0}>{value}</pre>
      ) : (
        <p className="el-value-empty">{emptyText}</p>
      )}
    </div>
  );
}
