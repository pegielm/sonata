import { memo, useEffect, useMemo, useRef, useState } from "react";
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
} from "reactflow";
import "reactflow/dist/style.css";
import type { DataEntry } from "../types";
import { agentName } from "../store";
import { useTheme } from "../theme";
import { EmptyState } from "./ui/Primitives";

// An Obsidian-style graph of the knowledge store: each note is a node, colored by kind and sized by how
// connected it is; edges are explicit cross-references (entry.refs) plus shared-tag membership (tags render
// as their own small nodes, so notes cluster around the tags they share). Layout is force-directed but
// computed ONCE per structural change (never per frame or per streaming token) and warm-started from the
// last positions — so it never re-simulates while you drag or while data streams in.

// Categorical fills for the note kinds, built from theme tokens so the graph follows light/dark like the
// rest of the app. Related kinds share a hue family; mixes give the extra hues the palette lacks.
const KIND_COLOR: Record<string, string> = {
  overview: "var(--accent)",
  report: "var(--accent)",
  component: "var(--cyan)",
  tech: "var(--cyan)",
  endpoint: "var(--green)",
  surface: "var(--green)",
  test_plan: "var(--amber)",
  scope: "var(--amber)",
  credential: "var(--red)",
  evidence: "color-mix(in srgb, var(--accent) 50%, var(--red))",
  note: "var(--text-dim)",
  flag: "color-mix(in srgb, var(--amber) 55%, var(--green))",
};
const DEFAULT_COLOR = "var(--text-dim)";
const TAG_COLOR = "var(--border-hover)";
const SRC_COLOR = "color-mix(in srgb, var(--amber) 50%, var(--red))"; // agent/source nodes — warm, distinct from kind fills

/** Kinds are stored as identifiers ("test_plan"); show them in Sentence case ("Test plan"). */
function kindLabel(k: string): string {
  const text = k.replace(/_/g, " ").trim();
  return text ? text.charAt(0).toUpperCase() + text.slice(1) : "Other";
}

function kindColor(kind: string): string {
  return KIND_COLOR[kind] ?? DEFAULT_COLOR;
}

// ---- force-directed layout (Fruchterman–Reingold), bounded + warm-startable ----
interface Pt {
  x: number;
  y: number;
}

function forceLayout(
  ids: string[],
  links: { source: string; target: string }[],
  seed: Map<string, Pt>,
  gravity = 1,
): Map<string, Pt> {
  const n = ids.length;
  const pos = new Map<string, Pt>();
  if (!n) return pos;
  // Model (Obsidian-style): every node repels every other (but the repulsion is DISTANCE-SOFTENED so
  // disconnected nodes don't blast off to infinity), edges pull their endpoints together, and a CENTER
  // gravity pulls everything toward the middle. The slider drives that center gravity: higher = tighter,
  // lower = looser — which is what actually keeps unconnected components in frame.
  const repK = 62; // base spacing between nodes (px)
  const gc = 0.05 * gravity; // center-gravity strength
  const fixed = new Set<string>(); // seeded nodes anchor the layout so a NEW note settles around them
  ids.forEach((id, i) => {
    const s = seed.get(id);
    if (s) {
      pos.set(id, { x: s.x, y: s.y });
      fixed.add(id);
    } else {
      const a = (i / n) * Math.PI * 2;
      const r = repK * Math.sqrt(n) * 0.5; // start on a ring sized to the node count
      pos.set(id, { x: Math.cos(a) * r, y: Math.sin(a) * r });
    }
  });
  const edges = links.filter((e) => pos.has(e.source) && pos.has(e.target) && e.source !== e.target);
  if (fixed.size === n) return pos; // nothing new to place
  const movable = ids.filter((id) => !fixed.has(id));
  // Keep large knowledge graphs responsive. Full pairwise repulsion is useful for small graphs, but
  // O(n² × iterations) becomes visible above ~100 nodes; large graphs use a bounded deterministic
  // neighborhood and fewer iterations while edges + center gravity still produce stable clusters.
  const large = n > 100;
  const iters = large ? Math.min(150, 70 + movable.length) : Math.min(320, 130 + movable.length * 8);
  const repulsionSpan = large ? 32 : n;
  let temp = repK * 1.4;
  const cool = temp / (iters + 1);
  const disp = new Map<string, Pt>();
  for (let it = 0; it < iters; it++) {
    ids.forEach((id) => disp.set(id, { x: 0, y: 0 }));
    // repulsion — softened so it fades with distance (far/disconnected pairs barely push each other)
    for (let i = 0; i < n; i++) {
      const vi = pos.get(ids[i])!;
      for (let j = i + 1; j < Math.min(n, i + repulsionSpan); j++) {
        const vj = pos.get(ids[j])!;
        const dx = vi.x - vj.x || 0.01;
        const dy = vi.y - vj.y || 0.01;
        const dist = Math.hypot(dx, dy) || 0.01;
        const f = (repK * repK) / dist / (1 + dist / (5 * repK)); // 1/dist near, ~1/dist² far
        const fx = (dx / dist) * f;
        const fy = (dy / dist) * f;
        disp.get(ids[i])!.x += fx;
        disp.get(ids[i])!.y += fy;
        disp.get(ids[j])!.x -= fx;
        disp.get(ids[j])!.y -= fy;
      }
    }
    // attraction along edges
    for (const e of edges) {
      const vi = pos.get(e.source)!;
      const vj = pos.get(e.target)!;
      const dx = vi.x - vj.x;
      const dy = vi.y - vj.y;
      const dist = Math.hypot(dx, dy) || 0.01;
      const f = (dist * dist) / repK;
      const fx = (dx / dist) * f;
      const fy = (dy / dist) * f;
      disp.get(e.source)!.x -= fx;
      disp.get(e.source)!.y -= fy;
      disp.get(e.target)!.x += fx;
      disp.get(e.target)!.y += fy;
    }
    // center gravity + apply (only movable nodes move; anchors hold the existing arrangement)
    for (const id of movable) {
      const p = pos.get(id)!;
      const d = disp.get(id)!;
      d.x -= p.x * gc; // pull toward origin
      d.y -= p.y * gc;
      const dl = Math.hypot(d.x, d.y) || 0.01;
      p.x += (d.x / dl) * Math.min(dl, temp);
      p.y += (d.y / dl) * Math.min(dl, temp);
    }
    temp -= cool;
  }
  return pos;
}

// ---- custom nodes ----
interface NoteNodeData {
  label: string;
  kind: string;
  isTag: boolean;
  isSource: boolean;
  radius: number;
  color: string;
  dim: boolean; // faded because another node is hovered and this isn't a neighbor
  hl: boolean; // the hovered node itself
}

function noteEq(a: NodeProps<NoteNodeData>, b: NodeProps<NoteNodeData>): boolean {
  const x = a.data;
  const y = b.data;
  return (
    x.label === y.label &&
    x.kind === y.kind &&
    x.radius === y.radius &&
    x.color === y.color &&
    x.dim === y.dim &&
    x.hl === y.hl
  );
}

const NoteNode = memo(function NoteNode({ data }: NodeProps<NoteNodeData>) {
  const d = data.radius * 2;
  return (
    <div
      className={`gnode ${data.isTag ? "tag" : ""} ${data.isSource ? "source" : ""} ${data.dim ? "dim" : ""} ${data.hl ? "hl" : ""}`}
    >
      <Handle type="target" position={Position.Top} isConnectable={false} className="gnode-handle" />
      <span
        className="gnode-dot"
        style={{
          width: d,
          height: d,
          background: data.isTag ? "transparent" : data.color,
          borderColor: data.color,
        }}
      />
      <span className="gnode-label">{data.isTag ? `#${data.label}` : data.label}</span>
      <Handle type="source" position={Position.Bottom} isConnectable={false} className="gnode-handle" />
    </div>
  );
}, noteEq);

const NODE_TYPES = { note: NoteNode };

interface RawNode {
  id: string;
  entryId: string | null;
  isTag: boolean;
  isSource: boolean;
  kind: string;
  label: string;
  radius: number;
  color: string;
}

function buildModel(entries: DataEntry[], showTags: boolean, showSources: boolean) {
  const byId = new Map(entries.map((e) => [e.id, e]));
  const links: { source: string; target: string; variant: "ref" | "tag" | "src" }[] = [];
  const degree = new Map<string, number>();
  const bump = (id: string) => degree.set(id, (degree.get(id) ?? 0) + 1);

  // ref edges — explicit cross-references between notes
  for (const e of entries) {
    for (const r of e.refs ?? []) {
      if (byId.has(r) && r !== e.id) {
        links.push({ source: `e:${e.id}`, target: `e:${r}`, variant: "ref" });
        bump(`e:${e.id}`);
        bump(`e:${r}`);
      }
    }
  }

  // tag nodes + membership edges (only tags shared by ≥2 notes — singletons would just be dangling dust)
  const tagCount = new Map<string, number>();
  if (showTags) {
    for (const e of entries) for (const t of e.tags ?? []) tagCount.set(t, (tagCount.get(t) ?? 0) + 1);
  }
  const tags = showTags ? [...tagCount.entries()].filter(([, c]) => c >= 2).map(([t]) => t) : [];
  const tagSet = new Set(tags);
  if (showTags) {
    for (const e of entries)
      for (const t of e.tags ?? [])
        if (tagSet.has(t)) {
          links.push({ source: `e:${e.id}`, target: `t:${t}`, variant: "tag" });
          bump(`e:${e.id}`);
          bump(`t:${t}`);
        }
  }

  // source-agent nodes + edges — connect every note to the agent that created it (provenance clustering)
  const srcIds = new Set<string>();
  if (showSources) {
    for (const e of entries)
      if (e.source_session_id) {
        const sid = e.source_session_id;
        srcIds.add(sid);
        links.push({ source: `e:${e.id}`, target: `a:${sid}`, variant: "src" });
        bump(`e:${e.id}`);
        bump(`a:${sid}`);
      }
  }

  const rfNodes: RawNode[] = entries.map((e) => {
    const id = `e:${e.id}`;
    const deg = degree.get(id) ?? 0;
    return {
      id,
      entryId: e.id,
      isTag: false,
      isSource: false,
      kind: e.kind,
      label: e.title || "Untitled",
      radius: Math.min(15, 6 + deg * 1.6),
      color: kindColor(e.kind),
    };
  });
  const tagNodes: RawNode[] = tags.map((t) => {
    const id = `t:${t}`;
    const deg = degree.get(id) ?? 0;
    return { id, entryId: null, isTag: true, isSource: false, kind: "tag", label: t, radius: Math.min(13, 5 + deg), color: TAG_COLOR };
  });
  const srcNodes: RawNode[] = [...srcIds].map((sid) => {
    const id = `a:${sid}`;
    const deg = degree.get(id) ?? 0;
    return {
      id,
      entryId: null,
      isTag: false,
      isSource: true,
      kind: "agent",
      label: agentName(sid) ?? "Agent",
      radius: Math.min(16, 7 + deg),
      color: SRC_COLOR,
    };
  });

  const model = [...rfNodes, ...tagNodes, ...srcNodes];
  // structural signature — changes only when nodes/edges appear/disappear (NOT on title/body edits), so the
  // layout is recomputed only when the shape of the graph actually changes.
  const sig =
    model.map((m) => m.id).sort().join(",") +
    "|" +
    links.map((l) => `${l.source}>${l.target}`).sort().join(",");
  return {
    model,
    links,
    sig,
    kinds: [...new Set(entries.map((e) => e.kind))],
    hasTags: tags.length > 0,
    hasSources: srcIds.size > 0,
  };
}

export function DataGraphView({
  entries,
  onOpen,
}: {
  entries: DataEntry[];
  onOpen: (entryId: string) => void;
}) {
  const [showTags, setShowTags] = useState(true);
  const [showSources, setShowSources] = useState(true);
  const [hover, setHover] = useState<string | null>(null);
  const [gravity, setGravity] = useState(1); // center-gravity strength: higher = tighter, lower = looser
  const posRef = useRef<Map<string, Pt>>(new Map());
  // The canvas dots are an SVG fill attribute, where a var() string doesn't resolve — read the token.
  const theme = useTheme();
  const bgDot = useMemo(
    () => getComputedStyle(document.documentElement).getPropertyValue("--border-2").trim(),
    [theme],
  );
  const gravityRef = useRef(gravity);
  gravityRef.current = gravity; // read by the structural layout for placing NEW nodes at the current spacing

  const { model, links, sig, kinds, hasTags, hasSources } = useMemo(
    () => buildModel(entries, showTags, showSources),
    [entries, showTags, showSources],
  );

  // Force layout — keyed on the STRUCTURAL signature so it doesn't re-run on title edits, hovers, or streams.
  const laid = useMemo(
    () => forceLayout(model.map((m) => m.id), links, posRef.current, gravityRef.current),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [sig],
  );

  // adjacency for hover-highlight (neighbors stay bright, the rest dims)
  const adj = useMemo(() => {
    const m = new Map<string, Set<string>>();
    for (const l of links) {
      (m.get(l.source) ?? m.set(l.source, new Set()).get(l.source)!).add(l.target);
      (m.get(l.target) ?? m.set(l.target, new Set()).get(l.target)!).add(l.source);
    }
    return m;
  }, [links]);

  const desired = useMemo(() => {
    const nodes: Node[] = model.map((m) => ({
      id: m.id,
      type: "note",
      position: laid.get(m.id) ?? { x: 0, y: 0 },
      data: {
        label: m.label,
        kind: m.kind,
        isTag: m.isTag,
        isSource: m.isSource,
        radius: m.radius,
        color: m.color,
        dim: false,
        hl: false,
      } satisfies NoteNodeData,
    }));
    const edges: Edge[] = links.map((l, i) => ({
      id: `${l.variant}:${l.source}->${l.target}:${i}`,
      source: l.source,
      target: l.target,
      type: "straight",
      style: {
        stroke: l.variant === "tag" ? "var(--border-hover)" : l.variant === "src" ? SRC_COLOR : "var(--border-2)",
        strokeDasharray: l.variant === "tag" ? "3 3" : undefined,
        strokeWidth: 1,
        opacity: l.variant === "src" ? 0.45 : undefined, // provenance edges present but not shouting
      },
    }));
    return { nodes, edges };
  }, [model, links, laid]);

  const [nodes, setNodes, onNodesChange] = useNodesState(desired.nodes);
  const [edges, setEdges, onEdgesChange] = useEdgesState(desired.edges);

  // Reconcile like the agent map: update data by id, PRESERVE dragged positions, add new, drop gone. Also
  // cache positions into posRef so the next structural relayout warm-starts (anchors existing notes).
  useEffect(() => {
    setNodes((cur) => {
      const byId = new Map(cur.map((n) => [n.id, n]));
      const next = desired.nodes.map((dn) => {
        const ex = byId.get(dn.id);
        return ex ? { ...ex, data: dn.data, position: ex.position } : dn;
      });
      posRef.current = new Map(next.map((n) => [n.id, { x: n.position.x, y: n.position.y }]));
      return next;
    });
    setEdges(desired.edges);
  }, [desired, setNodes, setEdges]);

  // Gravity slider → re-space the WHOLE graph from a fresh sim (deliberately overrides manual drags, since
  // the user is asking to re-lay it out). Skips the first run so it doesn't fight the initial layout.
  const firstGravity = useRef(true);
  useEffect(() => {
    if (firstGravity.current) {
      firstGravity.current = false;
      return;
    }
    const fresh = forceLayout(model.map((m) => m.id), links, new Map(), gravity);
    posRef.current = fresh;
    setNodes((cur) => cur.map((n) => {
      const p = fresh.get(n.id);
      return p ? { ...n, position: { x: p.x, y: p.y } } : n;
    }));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [gravity]);

  // Layer hover-highlight on top of the positioned nodes without touching the reconcile/layout.
  const displayNodes = useMemo(() => {
    if (!hover) return nodes;
    const nbrs = adj.get(hover) ?? new Set<string>();
    return nodes.map((n) => {
      const hl = n.id === hover;
      const near = hl || nbrs.has(n.id);
      const data = n.data as NoteNodeData;
      if (data.dim === !near && data.hl === hl) return n; // unchanged → keep ref (skip re-render)
      return { ...n, data: { ...data, dim: !near, hl } };
    });
  }, [nodes, hover, adj]);
  const displayEdges = useMemo(() => {
    if (!hover) return edges;
    return edges.map((e) => {
      const on = e.source === hover || e.target === hover;
      return { ...e, style: { ...e.style, opacity: on ? 1 : 0.12 } };
    });
  }, [edges, hover]);

  if (entries.length === 0) {
    return <EmptyState icon="branch" title="No notes to graph yet" description="Rows in the knowledge store appear here as a linked graph." />;
  }

  return (
    <div className="graph-wrap">
      <ReactFlow
        nodes={displayNodes}
        edges={displayEdges}
        nodeTypes={NODE_TYPES}
        onNodesChange={onNodesChange}
        onEdgesChange={onEdgesChange}
        fitView
        fitViewOptions={{ padding: 0.15, maxZoom: 1.25 }}
        minZoom={0.2}
        maxZoom={2}
        nodesConnectable={false}
        deleteKeyCode={null}
        proOptions={{ hideAttribution: false }}
        onNodeMouseEnter={(_e, n) => setHover(n.id)}
        onNodeMouseLeave={() => setHover(null)}
        onNodeClick={(_e, n) => {
          const m = model.find((x) => x.id === n.id);
          if (m && !m.isTag && m.entryId) onOpen(m.entryId);
        }}
      >
        <Background color={bgDot} gap={24} />
        <Controls showInteractive={false} />
      </ReactFlow>

      <div className="graph-legend map-legend" role="group" aria-label="Graph legend">
        {kinds.map((k) => (
          <span key={k} className="ml-item">
            <span className="ml-dot" style={{ background: kindColor(k) }} aria-hidden />
            {kindLabel(k)}
          </span>
        ))}
        {hasSources && (
          <span className="ml-item">
            <span className="ml-dot" style={{ background: SRC_COLOR }} aria-hidden />
            Agent
          </span>
        )}
        {hasTags && (
          <span className="ml-item">
            <span className="ml-dot ml-dot--hollow" style={{ borderColor: TAG_COLOR }} aria-hidden />
            Tag
          </span>
        )}
      </div>
      <p className="map-caption">Click a note to edit it. Hover to trace its links, drag to arrange.</p>

      <div className="graph-controls">
        <label className="graph-gravity" title="Pull nodes closer together or spread them apart">
          <span>Gravity</span>
          <input
            type="range"
            min={0.3}
            max={3}
            step={0.1}
            value={gravity}
            onChange={(e) => setGravity(Number(e.target.value))}
          />
        </label>
        <label className="graph-tags-toggle" title="Show the agent that created each note, linked to it">
          <input type="checkbox" checked={showSources} onChange={(e) => setShowSources(e.target.checked)} />
          Show agents
        </label>
        <label className="graph-tags-toggle">
          <input type="checkbox" checked={showTags} onChange={(e) => setShowTags(e.target.checked)} />
          Show tags
        </label>
      </div>
    </div>
  );
}
