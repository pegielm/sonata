import { useMemo } from "react";
import type { DataEntry } from "../types";
import { usePentests, useData, sourceLabel } from "../store";
import { EmptyState } from "./ui/Primitives";
import { Icon, type IconName } from "./icons";

// The swarm's shared blackboard, rendered the way the agents see it (read_board grouping): solving
// INSIGHTS only — facts/primitives, dead-ends, what teammates are working on (intents), stuck, flags.
type Group = "directive" | "flag" | "intent" | "fact" | "deadend" | "stuck";

const GROUPS: { key: Group; label: string; hint: string; icon: IconName }[] = [
  { key: "flag", label: "Flags", hint: "Verify before trusting", icon: "flag" },
  { key: "directive", label: "Operator directives", hint: "Highest priority", icon: "send" },
  { key: "intent", label: "In progress", hint: "What teammates are on now — pick something else", icon: "play" },
  { key: "fact", label: "Verified facts & primitives", hint: "Build on these", icon: "check" },
  { key: "deadend", label: "Dead ends", hint: "Do not retry", icon: "close" },
  { key: "stuck", label: "Stuck", hint: "Needs help or a decision", icon: "warning" },
];

function groupOf(e: DataEntry): Group | null {
  if (e.kind === "flag") return "flag";
  if (e.kind !== "note") return null;
  const t = (e.title || "").toUpperCase();
  if (t.startsWith("OPERATOR DIRECTIVE")) return "directive";
  if (t.startsWith("INTENT:")) return "intent";
  if (t.startsWith("DEAD-END")) return "deadend";
  if (t.startsWith("FACT:") || t.startsWith("PRIMITIVE:")) return "fact";
  if (t.startsWith("STUCK")) return "stuck";
  return null;
}

function stripPrefix(title: string): string {
  return title.replace(/^(OPERATOR DIRECTIVE|INTENT|DEAD-END|FACT|PRIMITIVE|STUCK)\s*:?\s*/i, "");
}

export function BlackboardView() {
  const { activeId } = usePentests();
  const { byPentest } = useData();
  const rows = byPentest[activeId ?? ""] ?? [];
  const grouped = useMemo(() => {
    const g: Record<Group, DataEntry[]> = {
      directive: [], flag: [], intent: [], fact: [], deadend: [], stuck: [],
    };
    for (const e of rows) {
      const k = groupOf(e);
      if (k) g[k].push(e);
    }
    return g;
  }, [rows]);
  const total = Object.values(grouped).reduce((n, a) => n + a.length, 0);

  return (
    <div className="view-pad blackboard">
      <div className="data-bar vl-bar">
        <h1 className="vl-title">
          Blackboard
          {total > 0 && <span className="vl-count">{total} post{total === 1 ? "" : "s"}</span>}
        </h1>
      </div>
      <p className="ov-quiet ov-quiet--lead">
        Insights the swarm posts and reads in real time. A post alerts teammates, a dead end stops repeated
        work, and an intent keeps agents from overlapping.
      </p>
      {total === 0 ? (
        <EmptyState
          icon="document"
          title="The blackboard is empty"
          description="Facts, dead ends, intentions, and flags posted by solvers appear here live and are shared with the swarm."
        />
      ) : (
        GROUPS.map(({ key, label, hint, icon }) =>
          grouped[key].length > 0 ? (
            <div key={key} className={`bb-group bb-${key}`}>
              <div className="bb-group-head">
                <Icon name={icon} size={14} /> {label} <span className="bb-count">{grouped[key].length}</span>
                <span className="bb-hint">{hint}</span>
              </div>
              {grouped[key].map((e) => (
                <div key={e.id} className="bb-card">
                  <div className="bb-card-top">
                    <span className="bb-src" title={e.source_session_id ?? undefined}>{sourceLabel(e)}</span>
                    {e.created_at && (
                      <span className="bb-time">{e.created_at.replace("T", " ").slice(5, 16)}</span>
                    )}
                  </div>
                  <div className="bb-title">{key === "flag" ? e.title : stripPrefix(e.title)}</div>
                  {e.body && <div className="bb-body">{e.body}</div>}
                  {key === "flag" && (e.tags ?? []).length > 0 && (
                    <div className="bb-tags">
                      {(e.tags ?? []).map((t) => (
                        <span key={t} className="flag-badge">
                          {t}
                        </span>
                      ))}
                    </div>
                  )}
                </div>
              ))}
            </div>
          ) : null,
        )
      )}
    </div>
  );
}
