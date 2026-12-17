import { memo, useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, type CSSProperties } from "react";
import { vscodeFileHref } from "../links";
import ReactFlow, {
  Background,
  Controls,
  Handle,
  Position,
  useEdgesState,
  useNodesState,
  type Edge,
  type Node,
  type NodeProps,
  type Viewport,
} from "reactflow";
import "reactflow/dist/style.css";
import type { Session } from "../types";
import { store, useData, useFindings, usePentests, useSessions } from "../store";
import { buildTree } from "../tree";
import { providerModelLabel } from "../models";
import { useTheme } from "../theme";
import { interruptAgent, stopSessionWithConfirm, useOrchestratorSnapshots } from "../ws";
import { HELPER_GROUP_AT, isHelper, pendingByRequester, splitHelpers, statusMeta } from "../orchestrator";
import { prompt } from "../toast";
import { useContextMenu, type MenuItem } from "./ContextMenu";
import { Icon } from "./icons";
import { Button, EmptyState, IconButton } from "./ui/Primitives";
import { lineageSet } from "./pipeline";
import { AgentPopover } from "./AgentPopover";
import { endReasonMeta, facetCounts, facetsActive, finishedSubtrees, matchesFacets, NO_FACETS, type AgentFacets } from "../runInsights";
import { humanize } from "./AgentTray";

// Status → theme token. These are CSS custom properties resolved against <html data-theme>, so the map
// re-tints itself when the theme changes — no hardcoded hex (which ignored every non-terminal theme).
const STATUS_VAR: Record<Session["status"], string> = {
  running: "var(--green)",
  waiting_user: "var(--amber)",
  idle: "var(--cyan)",
  paused: "var(--amber)",
  done: "var(--text-dim)",
  error: "var(--red)",
  stopped: "var(--red)",
};

const STATUS_LABEL: Record<Session["status"], string> = {
  running: "Running",
  waiting_user: "Waiting for you",
  idle: "Idle",
  paused: "Paused",
  done: "Done",
  error: "Error",
  stopped: "Stopped",
};

// ---- custom node: an agent "card" that speaks the same visual language as the tray chip ----
interface AgentNodeData {
  name: string;
  role: string | null;
  modelLabel: string;
  status: Session["status"];
  closed: boolean;
  focused: boolean;
  attention: boolean;
  accent: string; // the status color (a var() string)
  helper: boolean; // a tactical sub-agent: drawn as a smaller satellite of its parent
  proposals: number; // spawn proposals it requested that the orchestrator has not decided yet
  folded: number; // finished agents collapsed under this (finished) one
  endLabel: string; // why it ended, for the tooltip ("" = nothing to say)
}

/** What the map needs to know about orchestrator mode and helper grouping. */
interface MapExtras {
  hub: { sessionId: string | null; status: string; pending: number } | null; // null = orchestrator mode off
  proposalsBy: Map<string, number>;
  expandedHelpers: ReadonlySet<string>; // parents whose helper group is unfolded
  facets: AgentFacets; // agents that do not match are dimmed
  foldedUnder: ReadonlyMap<string, number>; // finished subtrees collapsed into their root: root id → hidden count
}
const NO_EXTRAS: MapExtras = { hub: null, proposalsBy: new Map(), expandedHelpers: new Set(), facets: NO_FACETS, foldedUnder: new Map() };
const GROUP_PREFIX = "helpers:"; // id of a parent's folded-helpers node: helpers:<parentId>

/** Re-render only when a field we actually paint changes — the reconcile hands us a fresh data object on
 *  every store tick (incl. each streaming token), but the visible fields rarely change, so this keeps big
 *  swarm maps from re-painting every node on every token. */
function nodeEq(a: NodeProps<AgentNodeData>, b: NodeProps<AgentNodeData>): boolean {
  const x = a.data;
  const y = b.data;
  return (
    x.name === y.name &&
    x.role === y.role &&
    x.modelLabel === y.modelLabel &&
    x.status === y.status &&
    x.closed === y.closed &&
    x.focused === y.focused &&
    x.attention === y.attention &&
    x.accent === y.accent &&
    x.helper === y.helper &&
    x.proposals === y.proposals &&
    x.folded === y.folded &&
    x.endLabel === y.endLabel
  );
}

const AgentMapNode = memo(function AgentMapNode({ data }: NodeProps<AgentNodeData>) {
  const { name, role, modelLabel, status, closed, focused, attention, accent, helper, proposals, folded, endLabel } = data;
  // One CSS variable drives the status dot, the border tint and the status text (see views.css).
  const tone = closed ? "var(--text-dim)" : accent;
  return (
    <div
      className={`map-node ${closed ? "closed" : ""} ${focused ? "focused" : ""} ${helper ? "map-node--helper" : ""}`}
      style={{ "--map-tone": tone } as CSSProperties}
      title={endLabel || undefined}
    >
      <Handle type="target" position={Position.Left} isConnectable={false} className="map-handle" />
      <div className="mn-top">
        <span className="mn-dot" aria-hidden />
        <span className="mn-name" title={name}>
          {name}
        </span>
        {proposals > 0 && (
          <span className="mn-proposals" title={`${proposals} spawn proposal${proposals === 1 ? "" : "s"} from this agent waiting for the orchestrator`}>
            {proposals}
          </span>
        )}
        {attention && (
          <span className="mn-attn" title="Waiting for you" aria-label="Waiting for you">
            !
          </span>
        )}
      </div>
      <div className="mn-sub">
        {helper ? <span className="mn-role">Helper</span> : role && <span className="mn-role">{role}</span>}
        {modelLabel && (
          <span className="mn-model" title={modelLabel}>
            {modelLabel}
          </span>
        )}
      </div>
      <div className="mn-status">
        {STATUS_LABEL[status] ?? status}
        {closed ? " · Closed" : ""}
        {endLabel && status !== "running" ? ` · ${endLabel.split(".")[0]}` : ""}
        {folded > 0 && <span className="mn-folded" title={`${folded} finished agent${folded === 1 ? "" : "s"} collapsed under this one`}>+{folded} done</span>}
      </div>
      <Handle type="source" position={Position.Right} isConnectable={false} className="map-handle" />
    </div>
  );
}, nodeEq);

const RootMapNode = memo(function RootMapNode({ data }: NodeProps<{ label: string; hub: MapExtras["hub"] }>) {
  const hub = data.hub;
  // Orchestrator mode: the root becomes the HUB every spawn goes through.
  if (hub) {
    return (
      <div className="map-node map-root map-hub" title="The orchestrator decides every spawn. Click for details.">
        <Handle type="source" position={Position.Right} isConnectable={false} className="map-handle" />
        <span className="mn-hub-icon" aria-hidden><Icon name="merge" size={14} /></span>
        <span className="mn-hub-copy">
          <span className="mn-root-label" title={data.label}>{data.label}</span>
          <span className="mn-hub-sub">Orchestrator · {hub.status}</span>
        </span>
        {hub.pending > 0 && (
          <span className="mn-proposals" title={`${hub.pending} proposal${hub.pending === 1 ? "" : "s"} waiting for a decision`}>{hub.pending}</span>
        )}
      </div>
    );
  }
  return (
    <div className="map-node map-root">
      <Handle type="source" position={Position.Right} isConnectable={false} className="map-handle" />
      <span className="mn-root-label" title={data.label}>{data.label}</span>
    </div>
  );
});

interface HelperGroupData { count: number; running: number; expanded: boolean }
/** A parent's helpers folded into one satellite; a click unfolds them (and folds them again). */
const HelperGroupNode = memo(function HelperGroupNode({ data }: NodeProps<HelperGroupData>) {
  return (
    <div className="map-node map-node--helper map-helper-group" title={data.expanded ? "Click to fold the helpers" : "Click to show each helper"}>
      <Handle type="target" position={Position.Left} isConnectable={false} className="map-handle" />
      <div className="mn-top">
        <Icon name={data.expanded ? "chevron-left" : "chevron-right"} size={12} />
        <span className="mn-name">{data.expanded ? "Fold helpers" : `${data.count} helpers`}</span>
      </div>
      <div className="mn-status">{data.running > 0 ? `${data.running} running` : "None running"}</div>
    </div>
  );
});

// Stable reference (ReactFlow warns + remounts if this identity changes each render).
const NODE_TYPES = { agent: AgentMapNode, root: RootMapNode, helperGroup: HelperGroupNode };

// Legend rows — kept in the same order agents move through their lifecycle. Colors come from STATUS_VAR
// so the legend and the node borders can never drift apart.
const LEGEND: { status: Session["status"]; label: string }[] = [
  { status: "running", label: "Running" },
  { status: "waiting_user", label: "Waiting" },
  { status: "idle", label: "Idle" },
  { status: "paused", label: "Paused" },
  { status: "done", label: "Done" },
  { status: "error", label: "Error" },
  { status: "stopped", label: "Stopped" },
];

// Layout metrics. Node cards have a fixed footprint (see `.map-node` in views.css) so the opening viewport
// can be computed without waiting for ReactFlow to measure anything.
const NODE_W = 216;
const NODE_H = 80;
const HELPER_H = 56; // helper satellites are smaller than agent cards (see `.map-node--helper`)
const ROOT_W = 176;
const ROOT_H = 40;
const COL = 360; // column pitch (depth) — leaves ~144px between cards so mid-edge labels land clear of nodes
const ROW = 104; // row pitch (tidy y units)
const ROOT_X = 24;
const COL1 = ROOT_X + ROOT_W + 96; // x of the first agent column
const Y0 = 24;

// Viewport rules: never open below MIN_READABLE zoom (a wide left-to-right tree would otherwise be fit down to a
// thumbnail) and never above 1. When the tree doesn't fit at a readable size it is anchored to the root
// instead of centred, so the start of the tree is always on screen and the rest is one pan away.
const MIN_READABLE = 0.8;
const VIEW_PAD = 32;
const LEGEND_INSET = 48; // the legend overlays the top edge of the canvas
const FIT_OPTIONS = { padding: 0.12, minZoom: MIN_READABLE, maxZoom: 1 };

function initialViewport(nodes: Node[], width: number, height: number): Viewport {
  if (!nodes.length || width < 80 || height < 80) return { x: 0, y: 0, zoom: 1 };
  let minX = Infinity;
  let minY = Infinity;
  let maxX = -Infinity;
  let maxY = -Infinity;
  for (const n of nodes) {
    const w = n.id === "root" ? ROOT_W : NODE_W;
    const h = n.id === "root" ? ROOT_H : NODE_H;
    minX = Math.min(minX, n.position.x);
    minY = Math.min(minY, n.position.y);
    maxX = Math.max(maxX, n.position.x + w);
    maxY = Math.max(maxY, n.position.y + h);
  }
  const bw = Math.max(1, maxX - minX);
  const bh = Math.max(1, maxY - minY);
  const availW = width - VIEW_PAD * 2;
  const availH = height - LEGEND_INSET - VIEW_PAD * 2;
  const zoom = Math.min(1, Math.max(MIN_READABLE, Math.min(availW / bw, availH / bh)));
  const root = nodes.find((n) => n.id === "root");
  const x = bw * zoom <= availW ? (width - bw * zoom) / 2 - minX * zoom : VIEW_PAD - minX * zoom;
  const cy = bh * zoom <= availH || !root ? (minY + maxY) / 2 : root.position.y + ROOT_H / 2;
  const y = LEGEND_INSET + (height - LEGEND_INSET) / 2 - cy * zoom;
  return { x, y, zoom };
}

const EDGE_LABEL = {
  labelStyle: { fill: "var(--text-dim)", fontSize: 11.5, fontFamily: "var(--font-ui)" },
  labelBgStyle: { fill: "var(--bg)" },
  labelBgPadding: [6, 3] as [number, number],
  labelBgBorderRadius: 4,
};

function build(
  allSessions: Session[],
  pentestName: string,
  focusedId: string | null,
  lineage: Set<string> | null = null, // when set, everything off this lineage is dimmed
  extras: MapExtras = NO_EXTRAS,
): { nodes: Node[]; edges: Edge[] } {
  const dim = (...ids: string[]) =>
    (lineage && ids.some((id) => id !== "root" && !id.startsWith(GROUP_PREFIX) && !lineage.has(id)) ? "map-dim" : undefined);
  // Helpers: a parent with many folds them into ONE satellite node (a helper waiting on the operator always
  // stays visible). The group node stands in the tree as a synthetic child of that parent.
  const helpersOf = new Map<string, Session[]>();
  for (const s of allSessions) {
    if (isHelper(s) && s.parentId && (s.kind ?? "agent") === "agent") helpersOf.set(s.parentId, [...(helpersOf.get(s.parentId) ?? []), s]);
  }
  const folded = new Set<string>();
  const groups = new Map<string, HelperGroupData>();
  const groupSessions: Session[] = [];
  for (const [parentId, helpers] of helpersOf) {
    if (helpers.length < HELPER_GROUP_AT) continue;
    const expanded = extras.expandedHelpers.has(parentId);
    splitHelpers(helpers, expanded).grouped.forEach((h) => folded.add(h.id));
    const id = GROUP_PREFIX + parentId;
    groups.set(id, { count: helpers.length, running: helpers.filter((h) => h.status === "running" && !h.closed).length, expanded });
    groupSessions.push({ ...helpers[0], id, name: `${helpers.length} helpers`, closed: false, feeders: [], pending: null });
  }
  // include closed agents (greyed) so a branch never vanishes / re-roots when one is archived
  const { nodes: tnodes } = buildTree([...allSessions.filter((s) => !folded.has(s.id)), ...groupSessions], { includeClosed: true });
  const ids = new Set(tnodes.map((t) => t.session.id));

  const nodes: Node[] = [];
  const edges: Edge[] = [];

  tnodes.forEach((t) => {
    const s = t.session;
    const group = groups.get(s.id);
    const satellite = !!group || isHelper(s);
    const position = { x: COL1 + (t.depth - 1) * COL, y: Y0 + t.y * ROW + (satellite ? (NODE_H - HELPER_H) / 2 : 0) };
    const src = s.parentId && ids.has(s.parentId) ? s.parentId : "root";
    if (satellite) {
      edges.push({
        id: `${src}->${s.id}`,
        source: src,
        target: s.id,
        className: dim(src, s.id),
        animated: !group && s.status === "running",
        style: { stroke: "var(--border-hover)", strokeDasharray: "2 4" },
      });
    }
    if (group) {
      nodes.push({ id: s.id, type: "helperGroup", className: dim(src), position, draggable: false, data: group });
      return;
    }
    nodes.push({
      id: s.id,
      type: "agent",
      className: dim(s.id) ?? (facetsActive(extras.facets) && !matchesFacets(s, extras.facets) ? "map-dim" : undefined),
      position,
      data: {
        name: s.name,
        role: s.role ?? null,
        modelLabel: providerModelLabel(s.runtime, s.model, s.providerId),
        status: s.status,
        closed: !!s.closed,
        focused: s.id === focusedId,
        attention: !!s.pending || s.attention,
        accent: STATUS_VAR[s.status],
        helper: isHelper(s),
        proposals: extras.proposalsBy.get(s.id) ?? 0,
        folded: extras.foldedUnder.get(s.id) ?? 0,
        endLabel: (() => {
          const end = endReasonMeta(s);
          return end ? `${end.label}. ${end.help}`.trim() : "";
        })(),
      } satisfies AgentNodeData,
    });
    if (satellite) return; // a helper's link to its parent is the thin dotted edge above
    edges.push({
      id: `${src}->${s.id}`,
      source: src,
      target: s.id,
      className: dim(src, s.id),
      // Compact label (the child's role); the full handover lives in the child window.
      // Clicking an edge opens the handover panel (and from there the Pentest data tab).
      label: s.role || "Spawned",
      animated: s.status === "running",
      style: { stroke: "var(--border-hover)", cursor: "pointer" },
      interactionWidth: 18,
      ...EDGE_LABEL,
    });
  });

  // Data-flow edges (dashed): extra agents that fed data into a node beyond its spawn parent — e.g. EVERY
  // validator → the one reporter. The spawn-parent edge is already drawn above, so skip it here.
  const parentOf = new Map(tnodes.map((t) => [t.session.id, t.session.parentId]));
  tnodes.forEach((t) => {
    const s = t.session;
    const spawnParent = s.parentId && ids.has(s.parentId) ? s.parentId : "root";
    for (const fid of s.feeders ?? []) {
      if (!ids.has(fid) || fid === spawnParent) continue;
      // Skip the report-BACK edge to one's own spawner (e.g. solver → the coordinator that spawned it): the
      // coordinator→solver spawn edge already connects that exact pair, so a reverse "data" edge lands on the
      // SAME path and its label overlaps the spawn label (the swarm map looked garbled). The spawn edge
      // already conveys the link. Genuine cross-links (validator → a reporter it didn't spawn) still draw.
      if (parentOf.get(fid) === s.id) continue;
      edges.push({
        id: `data:${fid}->${s.id}`,
        source: fid,
        target: s.id,
        className: dim(fid, s.id),
        label: "Data",
        animated: s.status === "running",
        style: { stroke: "var(--border-hover)", strokeDasharray: "4 3", cursor: "pointer" },
        interactionWidth: 14,
        ...EDGE_LABEL,
      });
    }
  });

  // pentest root, vertically centered on its top-level children
  const tops = tnodes.filter((t) => t.depth === 1);
  const rootY = tops.length
    ? (Math.min(...tops.map((t) => t.y)) + Math.max(...tops.map((t) => t.y))) / 2
    : 0;
  nodes.unshift({
    id: "root",
    type: "root",
    // the root card is shorter than an agent card — offset it so both share a centre line
    position: { x: ROOT_X, y: Y0 + rootY * ROW + (NODE_H - ROOT_H) / 2 },
    data: { label: pentestName, hub: extras.hub },
  });

  return { nodes, edges };
}

/** Resolve a CSS custom property to its computed value — for the few spots (Background dot color) where a
 *  `var(--x)` string can't be used. Re-reads when the theme changes. */
function useThemeColor(name: string): string {
  const theme = useTheme();
  return useMemo(
    () => getComputedStyle(document.documentElement).getPropertyValue(name).trim(),
    [theme, name],
  );
}

export function MapView({ sessions, pentestName }: { sessions: Session[]; pentestName: string }) {
  const { activeId, list: pentestList } = usePentests();
  const { byPentest: dataByPentest } = useData();
  const [info, setInfo] = useState<string | null>(null); // the node whose details popover is open
  const [moved, setMoved] = useState(0); // bumped when the map pans / zooms, so the popover follows its node
  const dragged = useRef(false); // the pointer moved a node since it went down: the release is not a click
  const dragFrom = useRef<{ x: number; y: number } | null>(null);
  const { byPentest: findingsByPentest } = useFindings();
  const [sel, setSel] = useState<string | null>(null); // the child id of the clicked edge / node menu
  const [lit, setLit] = useState<string | null>(null); // the node whose lineage is highlighted
  const { open: openMenu, menu } = useContextMenu();
  const bgDot = useThemeColor("--border-2");

  // Single source of focus for the map: the highest-z non-closed session — the SAME rule the tray and
  // floating windows use, so all three agree on which agent is "current".
  const focusedId = useMemo(() => {
    const openish = sessions.filter((s) => !s.closed);
    return openish.length ? openish.reduce((m, s) => (s.z > m.z ? s : m), openish[0]).id : null;
  }, [sessions]);

  // Lineage highlight: a click on a node keeps its ancestors (parent chain + feeders) and descendants lit
  // and dims the rest, until the pane (or the same node) is clicked.
  const lineage = useMemo(() => {
    if (!lit) return null;
    const set = lineageSet(sessions, lit);
    return set.size ? set : null;
  }, [sessions, lit]);

  // Orchestrator mode: the root is the hub, and agents show how many of their proposals are undecided.
  const activePentest = pentestList.find((p) => p.id === activeId) ?? null;
  const orchestrator = useOrchestratorSnapshots()[activeId ?? ""];
  const allSessions = useSessions(); // the orchestrator's own session is not a tree agent
  const [expandedHelpers, setExpandedHelpers] = useState<ReadonlySet<string>>(() => new Set());
  const hubOn = !!activePentest?.orchestrator_mode;
  const hubSession = orchestrator?.session_id ?? null;
  const hubStatus = orchestrator ? statusMeta(orchestrator).label : "Loading";
  const proposalKey = (orchestrator?.proposals ?? []).map((p) => `${p.id}:${p.requested_by ?? ""}`).join("|");
  // At scale: facets dim what does not match, and finished subtrees can be collapsed into their root.
  const [facets, setFacets] = useState<AgentFacets>(NO_FACETS);
  const [collapseDone, setCollapseDone] = useState(false);
  const treeAgents = useMemo(() => sessions.filter((s) => (s.kind ?? "agent") === "agent"), [sessions]);
  const counts = useMemo(() => facetCounts(treeAgents), [treeAgents]);
  const finished = useMemo(() => (collapseDone ? finishedSubtrees(treeAgents) : new Map<string, string[]>()), [collapseDone, treeAgents]);
  const shownSessions = useMemo(() => {
    if (!finished.size) return sessions;
    const hidden = new Set([...finished.values()].flat());
    return sessions.filter((s) => !hidden.has(s.id));
  }, [sessions, finished]);
  const foldedUnder = useMemo(() => new Map([...finished].map(([id, ids]) => [id, ids.length])), [finished]);
  const matching = facetsActive(facets) ? treeAgents.filter((s) => matchesFacets(s, facets)).length : treeAgents.length;

  const extras = useMemo<MapExtras>(() => ({
    hub: hubOn ? { sessionId: hubSession, status: hubStatus, pending: orchestrator?.proposals.length ?? 0 } : null,
    proposalsBy: hubOn ? pendingByRequester(orchestrator?.proposals ?? []) : new Map(),
    expandedHelpers,
    facets,
    foldedUnder,
    // eslint-disable-next-line react-hooks/exhaustive-deps -- proposalKey stands for the proposals list
  }), [hubOn, hubSession, hubStatus, proposalKey, expandedHelpers, facets, foldedUnder]);

  const desired = useMemo(
    () => build(shownSessions, pentestName, focusedId, lineage, extras),
    [shownSessions, pentestName, focusedId, lineage, extras],
  );

  // Controlled graph, seeded from the first build. MapView remounts on tab entry (App keys views), so
  // positioning the viewport once on mount is all we need.
  const [nodes, setNodes, onNodesChange] = useNodesState(desired.nodes);
  const [edges, setEdges, onEdgesChange] = useEdgesState(desired.edges);

  // Opening viewport, computed once from the container size (see initialViewport). ReactFlow mounts after
  // the measurement so `defaultViewport` is right on the first paint — no fit-then-jump.
  const wrapRef = useRef<HTMLDivElement>(null);
  const [viewport, setViewport] = useState<Viewport | null>(null);
  useLayoutEffect(() => {
    const box = wrapRef.current?.getBoundingClientRect();
    setViewport(initialViewport(desired.nodes, box?.width ?? 0, box?.height ?? 0));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Reconcile in place instead of replacing the graph every store tick (the old useMemo→fresh-nodes path
  // remounted every node on each streaming token → flicker, lost drag positions, and fitView jumps).
  // Update each node's data/style by id, PRESERVE its current position (so a manual drag sticks), add new
  // ids, drop gone ones. Positions derive from tree shape, so streaming tokens never move anything.
  useEffect(() => {
    setNodes((cur) => {
      const byId = new Map(cur.map((n) => [n.id, n]));
      return desired.nodes.map((dn) => {
        const ex = byId.get(dn.id);
        return ex ? { ...ex, data: dn.data, style: dn.style, className: dn.className, position: ex.position } : dn;
      });
    });
    setEdges(desired.edges);
  }, [desired, setNodes, setEdges]);

  // Resolve a handed-over ref id → the real knowledge entry / finding (title + on-disk file), so an edge
  // shows WHICH files (and the prompt) were passed agent→agent — not just opaque ids.
  const byId = useMemo(() => {
    const m = new Map<string, { title: string; path?: string | null; abs?: string | null; kind: string }>();
    for (const e of dataByPentest[activeId ?? ""] ?? [])
      m.set(e.id, { title: e.title, path: e.path, abs: e.abs_path, kind: e.kind });
    for (const f of findingsByPentest[activeId ?? ""] ?? [])
      m.set(f.id, { title: f.title, path: f.path, abs: f.abs_path, kind: "finding" });
    return m;
  }, [dataByPentest, findingsByPentest, activeId]);

  const infoSession = info ? sessions.find((s) => s.id === info) ?? allSessions.find((s) => s.id === info) ?? null : null;
  const closeInfo = useCallback(() => setInfo(null), []);
  const infoNode = info && info === hubSession ? "root" : info; // the orchestrator's popover hangs off the hub
  const infoAnchor = useCallback(
    () => (infoNode ? wrapRef.current?.querySelector<HTMLElement>(`.react-flow__node[data-id="${CSS.escape(infoNode)}"]`)?.getBoundingClientRect() ?? null : null),
    [infoNode],
  );
  const infoBounds = useCallback(() => wrapRef.current?.getBoundingClientRect() ?? null, []);
  /** Show another agent's details (a parent / child link in the popover) and light its lineage. */
  const jumpTo = useCallback((id: string) => {
    setInfo(id);
    setLit(id);
  }, []);

  const child = sel ? sessions.find((s) => s.id === sel) ?? null : null;
  const parent = child?.parentId ? sessions.find((s) => s.id === child.parentId) ?? null : null;
  const refs = child?.handoverRefs ?? [];

  function goTo(s: Session) {
    if (s.closed) store.reopenSession(s.id);
    else store.focus(s.id);
    store.setActiveView("agents");
  }

  // Right-click a node → the same actions as its tray chip (open/focus, rename, spawn child, pause, close),
  // plus a map-only "show handover / files" that opens the side panel.
  function nodeMenu(e: React.MouseEvent, node: Node) {
    if (node.id === "root") return;
    const s = sessions.find((x) => x.id === node.id);
    if (!s) return;
    const liveNow = s.live && s.status !== "done" && s.status !== "error";
    const items: MenuItem[] = [];
    items.push(
      lit === s.id
        ? { label: "Clear lineage highlight", onClick: () => setLit(null) }
        : { label: "Highlight lineage", onClick: () => setLit(s.id) },
    );
    if (s.closed) {
      items.push({ label: "Reopen", onClick: () => goTo(s) });
    } else {
      items.push({ label: "Open", onClick: () => goTo(s) });
      items.push({ label: "Show details", onClick: () => jumpTo(s.id) });
      items.push({
        label: "Rename…",
        onClick: async () => {
          const n = await prompt({ title: "Rename agent", value: s.name });
          if (n && n.trim()) store.rename(s.id, n.trim());
        },
      });
    }
    if ((s.kind ?? "agent") === "agent")
      items.push({ label: "Spawn child agent", onClick: () => store.openSpawn({ parentId: s.id }) });
    if (liveNow && s.status === "running")
      items.push({ label: "Pause", onClick: () => interruptAgent(s.id) });
    if (s.handover || refsFor(s).length > 0)
      items.push({ label: "Show handover and files", onClick: () => setSel(s.id) });
    if (!s.closed) {
      items.push({ separator: true, label: "" });
      items.push({ label: "Close agent", danger: true, onClick: () => void stopSessionWithConfirm(s.id) });
    }
    openMenu(e, items);
  }

  function refsFor(s: Session): string[] {
    return [...(s.handoverRefs ?? []), ...(s.feeders ?? [])];
  }

  // Right-click empty canvas → workspace-level actions.
  function paneMenu(e: React.MouseEvent) {
    openMenu(e, [
      { label: "Spawn agent", onClick: () => store.openSpawn({}) },
      {
        label: "Tidy layout",
        onClick: () => setNodes(build(shownSessions, pentestName, focusedId, lineage, extras).nodes), // drop manual drags → tree layout
      },
    ]);
  }

  const noAgents = sessions.length === 0;

  return (
    <div className="map-wrap" ref={wrapRef}>
      {viewport && (
        <ReactFlow
          nodes={nodes}
          edges={edges}
          nodeTypes={NODE_TYPES}
          onNodesChange={onNodesChange}
          onEdgesChange={onEdgesChange}
          defaultViewport={viewport}
          minZoom={0.3}
          maxZoom={1.5}
          nodesDraggable
          nodesConnectable={false}
          deleteKeyCode={null}
          proOptions={{ hideAttribution: false }}
          onNodeDragStart={(_e, n) => {
            dragged.current = false;
            dragFrom.current = { ...n.position };
          }}
          onNodeDrag={() => setMoved((n) => n + 1)} // an open popover follows a node that is being dragged
          onNodeDragStop={(_e, n) => {
            // A press that moved the node is a drag, and the click dispatched right after the release must
            // not open the popover. (A press with no real movement also reports a drag start/stop, so the
            // distance decides.) The flag is cleared after that click, so the next genuine one is not lost.
            const from = dragFrom.current;
            dragged.current = !!from && Math.hypot(n.position.x - from.x, n.position.y - from.y) > 3;
            window.setTimeout(() => {
              dragged.current = false;
            }, 0);
          }}
          onMove={() => setMoved((n) => n + 1)}
          onNodeClick={(_e, n) => {
            // The release that ends a drag is not a click.
            if (dragged.current) {
              dragged.current = false;
              return;
            }
            // Single click opens the agent's details and highlights its lineage (click it again, or the
            // background, to dismiss both); double-click still opens the agent in the workspace.
            if (n.id.startsWith(GROUP_PREFIX)) {
              // A folded-helpers node: unfold / fold that parent's helpers.
              const parentId = n.id.slice(GROUP_PREFIX.length);
              return setExpandedHelpers((cur) => {
                const next = new Set(cur);
                if (next.has(parentId)) next.delete(parentId);
                else next.add(parentId);
                return next;
              });
            }
            if (n.id === "root") {
              setLit(null);
              // In orchestrator mode the root is the hub: it opens the orchestrator's details.
              return setInfo(hubOn && hubSession && info !== hubSession ? hubSession : null);
            }
            const closing = info === n.id;
            setInfo(closing ? null : n.id);
            setLit(closing ? null : n.id);
          }}
          onNodeDoubleClick={(_e, n) => {
            if (n.id === "root") return;
            setInfo(null);
            const s = sessions.find((x) => x.id === n.id);
            if (s) goTo(s);
          }}
          zoomOnDoubleClick={false}
          onNodeContextMenu={nodeMenu}
          onPaneContextMenu={paneMenu}
          onEdgeClick={(_e, edge) => setSel(edge.target)}
          onPaneClick={() => {
            setSel(null);
            setLit(null);
            setInfo(null);
          }}
        >
          <Background color={bgDot} gap={24} />
          <Controls showInteractive={false} fitViewOptions={FIT_OPTIONS} />
        </ReactFlow>
      )}

      {treeAgents.length > 6 && (
        <div className="map-facets" role="search" aria-label="Filter the agent map">
          <input
            className="map-facet-search"
            value={facets.query}
            placeholder="Find an agent"
            aria-label="Find an agent by name or role"
            spellCheck={false}
            onChange={(e) => setFacets((f) => ({ ...f, query: e.target.value }))}
            onKeyDown={(e) => { if (e.key === "Escape") setFacets((f) => ({ ...f, query: "" })); }}
          />
          <select
            className="filter-sel"
            aria-label="Filter by role"
            value={[...facets.roles][0] ?? ""}
            onChange={(e) => setFacets((f) => ({ ...f, roles: new Set(e.target.value ? [e.target.value] : []) }))}
          >
            <option value="">All roles ({treeAgents.length})</option>
            {counts.roles.map(([role, n]) => <option key={role} value={role}>{humanize(role)} ({n})</option>)}
          </select>
          <select
            className="filter-sel"
            aria-label="Filter by status"
            value={[...facets.statuses][0] ?? ""}
            onChange={(e) => setFacets((f) => ({ ...f, statuses: new Set(e.target.value ? [e.target.value] : []) }))}
          >
            <option value="">All statuses</option>
            {counts.statuses.map(([status, n]) => <option key={status} value={status}>{STATUS_LABEL[status as Session["status"]] ?? status} ({n})</option>)}
          </select>
          <label className="map-facet-check" title="Fold every subtree whose agents have all finished into its top agent">
            <input type="checkbox" checked={collapseDone} onChange={(e) => setCollapseDone(e.target.checked)} />
            Collapse finished
          </label>
          {facetsActive(facets) && (
            <span className="map-facet-count" role="status">
              {matching} of {treeAgents.length} match · <button type="button" className="ov-link" onClick={() => setFacets(NO_FACETS)}>Clear</button>
            </span>
          )}
        </div>
      )}

      <div className="map-legend" role="group" aria-label="Agent status legend">
        {LEGEND.map((l) => (
          <span key={l.status} className="ml-item">
            <span className="ml-dot" style={{ background: STATUS_VAR[l.status] }} aria-hidden />
            {l.label}
          </span>
        ))}
      </div>

      {noAgents ? (
        <div className="map-empty">
          <EmptyState
            icon="map"
            title="No agents yet"
            description="Agents appear here as a tree once they are spawned, with the handovers between them."
            action={
              <Button variant="primary" icon="plus" onClick={() => store.openSpawn({})}>
                Spawn agent
              </Button>
            }
          />
        </div>
      ) : (
        <p className="map-caption">
          {lineage
            ? "Showing one agent’s lineage. Click the background to clear it."
            : "Click an agent for its details, double-click to open it, or click a connection to see its handover. Right-click for actions, drag to arrange."}
        </p>
      )}

      {child && (
        <aside className="map-handover" aria-label="Handover details">
          <div className="mh-head">
            <span className="mh-dir">
              {parent ? `${parent.role ?? parent.name}` : "Pentest"}{" "}
              <span className="mh-arrow" aria-hidden>→</span> {child.role ?? child.name}
            </span>
            <IconButton className="map-handover-close" label="Close" icon="close" onClick={() => setSel(null)} />
          </div>
          {child.handover && (
            <div className="mh-section">
              <div className="mh-k">Handover prompt</div>
              <div className="mh-context">{child.handover}</div>
            </div>
          )}
          <div className="mh-section">
            <div className="mh-k">Files passed ({refs.length})</div>
            {refs.length === 0 ? (
              <div className="mh-empty">No specific files referenced. The agent received the stage digest.</div>
            ) : (
              <ul className="mh-files">
                {refs.map((id) => {
                  const e = byId.get(id);
                  return (
                    <li key={id}>
                      {e?.abs ? (
                        <a className="mh-file mono" href={vscodeFileHref(e.abs) ?? undefined} title={e.abs}>
                          <Icon name="folder" size={12} /> {e.path || e.title}
                        </a>
                      ) : (
                        <span className="mh-file mono">{e?.path || e?.title || id}</span>
                      )}
                      {e && <span className="mh-kind">{e.kind.replace(/_/g, " ")}</span>}
                    </li>
                  );
                })}
              </ul>
            )}
          </div>
          {refs.length > 0 && (
            <Button className="map-handover-open" size="sm" icon="database" onClick={() => store.focusData(refs)}>
              Open in pentest data
            </Button>
          )}
        </aside>
      )}
      {infoSession && (
        <AgentPopover
          session={infoSession}
          sessions={sessions}
          pentest={activePentest}
          anchor={infoAnchor}
          bounds={infoBounds}
          moved={moved}
          onJump={jumpTo}
          onClose={closeInfo}
        />
      )}
      {menu}
    </div>
  );
}
