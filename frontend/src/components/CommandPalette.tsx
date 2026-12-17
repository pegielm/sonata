import { useEffect, useMemo, useRef, useState } from "react";
import { store, useData, useFindings, usePentests, useSessions } from "../store";
import type { ViewId } from "../types";
import { Icon, type IconName } from "./icons";
import { Badge, SearchInput } from "./ui/Primitives";

type CommandResult = {
  id: string;
  label: string;
  detail: string;
  group: "Navigate" | "Pentests" | "Agents" | "Findings" | "Knowledge";
  icon: IconName;
  tone?: "danger" | "warning" | "info" | "success" | "neutral";
  run: () => void;
};

const VIEWS: Array<{ id: ViewId; label: string; icon: IconName }> = [
  { id: "dashboard", label: "Dashboard", icon: "home" },
  { id: "agents", label: "Agents", icon: "agents" },
  { id: "data", label: "Pentest data", icon: "database" },
  { id: "vulns", label: "Vulnerabilities", icon: "shield" },
  { id: "loot", label: "Loot", icon: "folder" },
  { id: "traffic", label: "Traffic", icon: "terminal" },
  { id: "report", label: "Report", icon: "document" },
  { id: "tree", label: "Agent map", icon: "map" },
];

export function CommandPalette({ open, onClose }: { open: boolean; onClose: () => void }) {
  const sessions = useSessions();
  const { list, activeId } = usePentests();
  const { byPentest: findings } = useFindings();
  const { byPentest: data } = useData();
  const [query, setQuery] = useState("");
  const [activeIndex, setActiveIndex] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);

  const results = useMemo<CommandResult[]>(() => {
    const all: CommandResult[] = [];
    if (activeId) {
      VIEWS.forEach((view) => all.push({
        id: `view:${view.id}`,
        label: view.label,
        detail: "Open view",
        group: "Navigate",
        icon: view.icon,
        run: () => store.setActiveView(view.id),
      }));
    }
    list.forEach((pentest) => all.push({
      id: `pentest:${pentest.id}`,
      label: pentest.name,
      detail: pentest.target_address || pentest.product || pentest.mode || "Pentest",
      group: "Pentests",
      icon: "target",
      run: () => store.setActivePentest(pentest.id),
    }));
    sessions.filter((session) => !session.closed).forEach((session) => all.push({
      id: `agent:${session.id}`,
      label: session.name,
      detail: `${session.role || "agent"} · ${session.status}`,
      group: "Agents",
      icon: "agents",
      tone: session.status === "error" ? "danger" : session.status === "running" ? "success" : "neutral",
      run: () => {
        if (session.pentestId) store.setActivePentest(session.pentestId);
        store.setActiveView("agents");
        store.focus(session.id);
      },
    }));
    Object.entries(findings).forEach(([pentestId, rows]) => rows.forEach((finding) => all.push({
      id: `finding:${pentestId}:${finding.id}`,
      label: finding.title,
      detail: `${finding.severity || "unknown"} · ${finding.status || "reported"}`,
      group: "Findings",
      icon: "shield",
      tone: finding.severity === "critical" || finding.severity === "high" ? "danger" : "warning",
      run: () => {
        store.setActivePentest(pentestId);
        store.setActiveView("vulns");
      },
    })));
    Object.entries(data).forEach(([pentestId, rows]) => rows.forEach((entry) => all.push({
      id: `data:${pentestId}:${entry.id}`,
      label: entry.title,
      detail: `${entry.kind}${entry.source_role ? ` · ${entry.source_role}` : ""}`,
      group: "Knowledge",
      icon: "database",
      tone: "info",
      run: () => {
        store.setActivePentest(pentestId);
        store.focusData([entry.id]);
      },
    })));
    const needle = query.trim().toLowerCase();
    if (!needle) return all.slice(0, 18);
    return all
      .map((result) => ({
        result,
        score:
          result.label.toLowerCase().startsWith(needle) ? 0 :
          result.label.toLowerCase().includes(needle) ? 1 :
          result.detail.toLowerCase().includes(needle) ? 2 : 9,
      }))
      .filter((item) => item.score < 9)
      .sort((a, b) => a.score - b.score)
      .slice(0, 30)
      .map((item) => item.result);
  }, [activeId, data, findings, list, query, sessions]);

  useEffect(() => {
    if (!open) return;
    setQuery("");
    setActiveIndex(0);
    requestAnimationFrame(() => inputRef.current?.focus());
  }, [open]);

  useEffect(() => setActiveIndex(0), [query]);
  useEffect(() => {
    if (!open) return;
    const close = (event: KeyboardEvent) => {
      if (event.key === "Escape") onClose();
    };
    window.addEventListener("keydown", close);
    return () => window.removeEventListener("keydown", close);
  }, [onClose, open]);

  if (!open) return null;
  const select = (result: CommandResult | undefined) => {
    if (!result) return;
    result.run();
    onClose();
  };

  return (
    <div className="command-backdrop" role="presentation" onMouseDown={(event) => event.target === event.currentTarget && onClose()}>
      <div className="command-dialog" role="dialog" aria-modal="true" aria-label="Search workspace">
        <SearchInput
          ref={inputRef}
          className="command-search"
          value={query}
          placeholder="Search views, agents, findings, and knowledge…"
          onChange={(event) => setQuery(event.target.value)}
          onKeyDown={(event) => {
            if (event.key === "ArrowDown") {
              event.preventDefault();
              setActiveIndex((index) => Math.min(results.length - 1, index + 1));
            }
            if (event.key === "ArrowUp") {
              event.preventDefault();
              setActiveIndex((index) => Math.max(0, index - 1));
            }
            if (event.key === "Enter") select(results[activeIndex]);
          }}
        />
        <div className="command-results" role="listbox">
          {results.length === 0 ? (
            <div className="command-empty">
              <Icon name="search" size={20} />
              <span>No results for “{query}”</span>
            </div>
          ) : results.map((result, index) => (
            <button
              key={result.id}
              className={`command-result ${index === activeIndex ? "active" : ""}`}
              role="option"
              aria-selected={index === activeIndex}
              onMouseEnter={() => setActiveIndex(index)}
              onClick={() => select(result)}
            >
              <span className="command-result-icon"><Icon name={result.icon} size={15} /></span>
              <span className="command-result-copy">
                <span className="command-result-label">{result.label}</span>
                <span className="command-result-detail">{result.detail}</span>
              </span>
              <Badge tone={result.tone}>{result.group}</Badge>
            </button>
          ))}
        </div>
        <div className="command-footer">
          <span><kbd>↑</kbd><kbd>↓</kbd> Navigate</span>
          <span><kbd>Enter</kbd> Open</span>
          <span><kbd>Esc</kbd> Close</span>
        </div>
      </div>
    </div>
  );
}
