import type { Session } from "./types";

// One shared tree builder for the Agent Map (positions) and the folder-style tray (nesting).
// Each agent has a single parent (parentId), so this is a strict forest — a tidy layout where
// every parent is centered over its contiguous block of children has NO edge crossings.

export interface TreeNode {
  session: Session;
  depth: number; // 1 = top-level (child of the pentest root)
  y: number; // tidy vertical slot, in "row" units (leaves get sequential rows; parents are centered)
  children: TreeNode[];
}

export function buildTree(
  sessions: Session[],
  opts: { includeClosed?: boolean } = {},
): { roots: TreeNode[]; nodes: TreeNode[] } {
  const agents = sessions.filter(
    (s) => (s.kind ?? "agent") === "agent" && (opts.includeClosed || !s.closed),
  );
  const ids = new Set(agents.map((s) => s.id));
  const childrenOf = new Map<string, Session[]>();
  const roots: Session[] = [];
  for (const s of agents) {
    // An orphan (parent missing / closed-out / filtered) re-roots to the top so the tree stays valid.
    const p = s.parentId && ids.has(s.parentId) ? s.parentId : null;
    if (p) {
      const arr = childrenOf.get(p) ?? [];
      arr.push(s);
      childrenOf.set(p, arr);
    } else {
      roots.push(s);
    }
  }

  const nodes: TreeNode[] = [];
  let row = 0;
  function build(s: Session, depth: number): TreeNode {
    const kids = (childrenOf.get(s.id) ?? []).map((c) => build(c, depth + 1));
    const y = kids.length ? (kids[0].y + kids[kids.length - 1].y) / 2 : row++;
    const node: TreeNode = { session: s, depth, y, children: kids };
    nodes.push(node);
    return node;
  }
  const rootNodes = roots.map((r) => build(r, 1));
  return { roots: rootNodes, nodes };
}
