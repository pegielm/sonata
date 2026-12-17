import { Fragment, useEffect, useRef, useState } from "react";
import { vscodeFileHref } from "../links";
import { findingTarget, findingTimeline, groupFindings, type FindingGroupBy } from "../runInsights";
import type { Finding, IntegrityRow, RetestResult } from "../types";
import { store, usePentests, useFindings, useSessions, useData } from "../store";
import { confirm, toast, type ToastKind } from "../toast";
import {
  updateFinding,
  deleteFinding,
  createFinding,
  validateFinding,
  spawnClaude,
  loadIntegrity,
  retestFindings,
} from "../ws";
import { formatDate } from "./pipeline";
import { Markdown } from "./Markdown";
import { Icon } from "./icons";
import { ExportMenu } from "./ExportMenu";
import { DiffReview, RecommendationCard } from "./ui/AIPatterns";
import { Badge, Button, EmptyState, IconButton, SearchInput, type Tone } from "./ui/Primitives";

const SEV_ORDER: Record<string, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};
const SEVERITIES = ["critical", "high", "medium", "low", "info"];
const STATUSES = ["open", "validated", "refuted", "needs-info"];
// Display labels — the stored values stay as-is.
const STATUS_LABEL: Record<string, string> = {
  open: "Not validated",
  "needs-info": "Needs info",
  validated: "Validated",
  refuted: "Refuted",
};
const STATUS_TONE: Record<string, Tone> = {
  open: "neutral",
  "needs-info": "warning",
  validated: "success",
  refuted: "neutral",
};
const STATUS_HELP: Record<string, string> = {
  open: "Reported by an agent; no validator has proven or refuted it yet",
  "needs-info": "A validator could not reach a verdict and needs more information",
  validated: "A validator reproduced this finding",
  refuted: "Shown not to hold: a validator could not reproduce it, or the skeptic found the control that blocks it",
};
const cap = (s: string) => (s ? s[0].toUpperCase() + s.slice(1) : s);

// Why a validator could not reach a verdict (backend finding_gate.NEEDS_INFO_REASONS) → human label.
export const NEEDS_INFO_REASONS = [
  "needs-setup",
  "not-in-env",
  "not-accessible",
  "blocked-source",
  "inconclusive",
  "out-of-scope",
  "other",
];
const NEEDS_INFO_LABEL: Record<string, string> = {
  "needs-setup": "Needs setup",
  "not-in-env": "Not in environment",
  "not-accessible": "Not accessible",
  "blocked-source": "Blocked by missing source",
  inconclusive: "Inconclusive",
  "out-of-scope": "Out of scope",
  other: "Other",
};
/** Human label for a needs-info reason. "" when there is none; an unknown value is shown as-is. */
export function needsInfoLabel(reason?: string | null): string {
  const r = (reason ?? "").trim();
  if (!r) return "";
  return NEEDS_INFO_LABEL[r.toLowerCase()] ?? r;
}

const INTEGRITY_MESSAGE: Record<string, string> = {
  "validated-without-proof": "Marked as validated, but no evidence or proof-of-concept file backs it.",
  "poc-file-missing": "The proof-of-concept file this finding points to is missing on disk.",
  "duplicate-of-missing": "Marked as a duplicate of a finding that no longer exists.",
  "needs-info-without-reason": "Needs info, but no reason was recorded.",
  "duplicate-fingerprint-unlinked": "These findings share a fingerprint but are not linked as duplicates.",
};
/** One readable sentence for an integrity row. Unknown codes fall back to the backend's own detail text. */
export function integrityMessage(row: Pick<IntegrityRow, "code" | "detail">): string {
  return (
    INTEGRITY_MESSAGE[row.code] ??
    ((row.detail ?? "").trim() || `Unrecognised integrity problem (${row.code || "no code"}).`)
  );
}
/** The finding ids an integrity row is about: one id, or both sides of "idA ~ idB". */
export function integrityItemIds(item?: string | null): string[] {
  return (item ?? "")
    .split("~")
    .map((part) => part.trim())
    .filter(Boolean);
}
const INTEGRITY_LEVEL: Record<string, { tone: Tone; label: string }> = {
  error: { tone: "danger", label: "Error" },
  warn: { tone: "warning", label: "Warning" },
  info: { tone: "info", label: "Info" },
};
/** Badge tone + label for an integrity level (unknown levels render neutral with their own name). */
export function integrityLevel(level?: string | null): { tone: Tone; label: string } {
  const l = (level ?? "").trim().toLowerCase();
  return INTEGRITY_LEVEL[l] ?? { tone: "neutral", label: l ? cap(l) : "Note" };
}
/** Changes whenever a re-check is warranted: findings added/removed, or a status / link / reason edited. */
export function integritySignature(findings: Finding[]): string {
  return findings
    .map((f) => [f.id, f.status || "open", f.duplicate_of ?? "", f.needs_info_reason ?? ""].join(":"))
    .sort()
    .join("|");
}

// Skeptic stage verdicts (backend finding_gate) → a quiet badge. "" / unknown = not assessed.
const SKEPTIC_VERDICT: Record<string, { tone: Tone; label: string; help: string }> = {
  survives: { tone: "neutral", label: "Survives", help: "The skeptic could not refute this finding from the source" },
  doubtful: { tone: "warning", label: "Doubtful", help: "The skeptic has doubts; the validator is given its reason" },
  refuted: { tone: "neutral", label: "Refuted", help: "The skeptic found a control that blocks this finding" },
};
export function skepticBadge(verdict?: string | null): { tone: Tone; label: string; help: string } | null {
  return SKEPTIC_VERDICT[(verdict ?? "").trim().toLowerCase()] ?? null;
}
/** "Skeptic: refuted — <reason> (<citation>)". "" when the skeptic has not assessed the finding. */
export function skepticSummary(f: Pick<Finding, "skeptic_verdict" | "skeptic_reason" | "skeptic_citation">): string {
  const verdict = (f.skeptic_verdict ?? "").trim().toLowerCase();
  if (!verdict) return "";
  const reason = (f.skeptic_reason ?? "").trim();
  const citation = (f.skeptic_citation ?? "").trim();
  return `Skeptic: ${verdict}${reason ? ` — ${reason}` : ""}${citation ? ` (${citation})` : ""}`;
}

// Retest verdicts (POST …/retest → the retest_verdict tool). A retest never changes the status.
const RETEST_VERDICT: Record<string, { tone: Tone; label: string }> = {
  fixed: { tone: "success", label: "Fixed" },
  "still-vulnerable": { tone: "danger", label: "Still vulnerable" },
  inconclusive: { tone: "neutral", label: "Inconclusive" },
};
export function retestBadge(verdict?: string | null): { tone: Tone; label: string } | null {
  const v = (verdict ?? "").trim().toLowerCase();
  if (!v) return null;
  return RETEST_VERDICT[v] ?? { tone: "neutral", label: cap(v) };
}
/** One toast for a retest request: how many launched, and every skip with its reason. */
export function retestMessage(
  result: RetestResult,
  titleOf: (id: string) => string | undefined = () => undefined,
): { message: string; kind: ToastKind } {
  const launched = result.launched.length;
  const skipped = result.skipped.length;
  const parts: string[] = [];
  if (launched) parts.push(`Launched ${launched} ${launched === 1 ? "retest" : "retests"}.`);
  if (skipped) {
    const reasons = result.skipped.map((s) => `${titleOf(s.finding_id) || s.finding_id} — ${s.reason || "no reason given"}`);
    parts.push(`Skipped ${skipped}: ${reasons.join("; ")}.`);
  }
  if (!launched && !skipped) parts.push("Nothing to retest: no validated findings.");
  return { message: parts.join(" "), kind: skipped ? (launched ? "warn" : "error") : launched ? "success" : "info" };
}

// Pull the numeric base score off a CVSS vector the agent appended (e.g. "CVSS:3.1/… — 9.8" → "9.8").
// The "3.1" is the version at the START, so we take a trailing decimal, not any number.
function cvssScore(cvss?: string | null): string | null {
  if (!cvss) return null;
  const m = cvss.match(/(\d{1,2}(?:\.\d)?)\s*$/);
  return m ? m[1] : null;
}

function StatusBadge({ status }: { status?: string | null }) {
  const s = status || "open";
  return (
    <Badge className={`vl-status vl-status--${s}`} tone={STATUS_TONE[s] ?? "neutral"} title={STATUS_HELP[s]}>
      {STATUS_LABEL[s] ?? s}
    </Badge>
  );
}

interface Draft {
  title: string;
  severity: string;
  status: string;
  location: string;
  cvss: string;
  cwe: string;
  detail: string;
  impact: string;
  reproduction: string;
  mitigation: string;
  root_cause_key: string;
  sink: string;
  threat_actor: string;
  boundary: string;
  needs_info_reason: string;
  next_step: string;
}

const DIFF_LABELS: Partial<Record<keyof Draft, string>> = {
  detail: "Detail",
  reproduction: "Proof of concept",
  root_cause_key: "Root cause key",
  sink: "Sink",
  threat_actor: "Threat actor",
  boundary: "Boundary crossed",
  needs_info_reason: "Needs-info reason",
  next_step: "Next step",
};

function toDraft(f: Finding): Draft {
  return {
    title: f.title ?? "",
    severity: f.severity ?? "info",
    status: f.status ?? "open",
    location: f.location ?? "",
    cvss: f.cvss ?? "",
    cwe: f.cwe ?? "",
    detail: f.detail ?? "",
    impact: f.impact ?? "",
    reproduction: f.reproduction ?? "",
    mitigation: f.mitigation ?? "",
    root_cause_key: f.root_cause_key ?? "",
    sink: f.sink ?? "",
    threat_actor: f.threat_actor ?? "",
    boundary: f.boundary ?? "",
    needs_info_reason: f.needs_info_reason ?? "",
    next_step: f.next_step ?? "",
  };
}

export function VulnsView() {
  const { activeId } = usePentests();
  const { byPentest } = useFindings();
  const sessions = useSessions();
  const { byPentest: dataByPentest } = useData();
  const pid = activeId ?? "";
  const all = byPentest[pid] ?? [];

  const [openId, setOpenId] = useState<string | null>(null);
  const [editId, setEditId] = useState<string | null>(null);
  const [draft, setDraft] = useState<Draft | null>(null);
  const [adding, setAdding] = useState(false);
  const [q, setQ] = useState("");
  const [sevFilter, setSevFilter] = useState("all");
  const [statusFilter, setStatusFilter] = useState("all");
  const [sortBy, setSortBy] = useState<"severity" | "status" | "title">("severity");
  const [groupBy, setGroupBy] = useState<FindingGroupBy>("none");
  const [targetFilter, setTargetFilter] = useState("all");
  const [pendingDiff, setPendingDiff] = useState<{ finding: Finding; draft: Draft } | null>(null);
  const [integrity, setIntegrity] = useState<IntegrityRow[] | null>(null); // null = not checked yet
  const [integrityOpen, setIntegrityOpen] = useState(false);
  const [checking, setChecking] = useState(false);
  const [scrollTo, setScrollTo] = useState<string | null>(null);

  // Integrity check: at most one request in flight; a request made meanwhile re-runs once it lands.
  const pidRef = useRef(pid);
  pidRef.current = pid;
  const inFlight = useRef(false);
  const queued = useRef(false);
  async function runIntegrity() {
    if (inFlight.current) {
      queued.current = true;
      return;
    }
    inFlight.current = true;
    setChecking(true);
    try {
      do {
        queued.current = false;
        const forPid = pidRef.current;
        if (!forPid) break;
        const rows = await loadIntegrity(forPid);
        if (forPid === pidRef.current) setIntegrity(rows);
        else queued.current = true; // the pentest changed mid-request — check the new one
      } while (queued.current);
    } finally {
      inFlight.current = false;
      setChecking(false);
    }
  }
  const runIntegrityRef = useRef(runIntegrity);
  runIntegrityRef.current = runIntegrity;
  const signature = integritySignature(all);
  useEffect(() => {
    setIntegrity(null);
    setIntegrityOpen(false);
  }, [pid]);
  // On mount, and whenever findings are added/removed or a status changes (debounced).
  useEffect(() => {
    if (!pid) return;
    const timer = window.setTimeout(() => void runIntegrityRef.current(), 500);
    return () => window.clearTimeout(timer);
  }, [pid, signature]);
  useEffect(() => {
    if (!scrollTo) return;
    document.getElementById(`vl-item-${scrollTo}`)?.scrollIntoView?.({ block: "nearest", behavior: "smooth" });
    setScrollTo(null);
  }, [scrollTo]);

  const ql = q.trim().toLowerCase();
  const filtered = all.filter((f) => {
    if (sevFilter !== "all" && (f.severity ?? "info") !== sevFilter) return false;
    if (statusFilter !== "all" && (f.status || "open") !== statusFilter) return false;
    if (targetFilter !== "all" && findingTarget(f) !== targetFilter) return false;
    if (ql) {
      const hay = [f.title, f.detail, f.location, f.cwe, f.impact, f.reproduction]
        .filter(Boolean)
        .join(" ")
        .toLowerCase();
      if (!hay.includes(ql)) return false;
    }
    return true;
  });
  const sorted = [...filtered].sort((a, b) => {
    if (sortBy === "status") return (a.status || "open").localeCompare(b.status || "open");
    if (sortBy === "title") return (a.title || "").localeCompare(b.title || "");
    return (SEV_ORDER[a.severity] ?? 9) - (SEV_ORDER[b.severity] ?? 9); // severity (default)
  });
  // Grouping keeps the chosen sort inside each group and puts a header before each group's first finding.
  const groups = groupFindings(sorted, groupBy);
  const findings = groups.flatMap((g) => g.findings);
  const groupHead = new Map(groupBy === "none" ? [] : groups.map((g) => [g.findings[0]?.id, g] as const));
  const targetsSeen = [...new Set(all.map(findingTarget).filter(Boolean))].sort();
  const filtersActive = ql !== "" || sevFilter !== "all" || statusFilter !== "all" || targetFilter !== "all";
  function clearFilters() {
    setQ("");
    setSevFilter("all");
    setStatusFilter("all");
    setTargetFilter("all");
  }

  /** Expand a finding and bring it into view (clearing filters that would hide it). */
  function reveal(id: string) {
    if (!all.some((f) => f.id === id)) return;
    if (!filtered.some((f) => f.id === id)) clearFilters();
    setAdding(false);
    setEditId(null);
    setOpenId(id);
    setScrollTo(id);
  }
  const titleOf = (id: string) => all.find((f) => f.id === id)?.title;
  const problems = integrity?.length ?? 0;
  function checkIntegrity() {
    setIntegrityOpen(true);
    void runIntegrity();
  }

  function toggle(id: string) {
    setEditId(null);
    setOpenId((o) => (o === id ? null : id));
  }
  function startEdit(f: Finding) {
    setOpenId(f.id);
    setEditId(f.id);
    setDraft(toDraft(f));
  }
  function cancel() {
    setEditId(null);
    setDraft(null);
    setAdding(false);
    setPendingDiff(null);
  }
  function review(finding: Finding) {
    if (draft) setPendingDiff({ finding, draft: { ...draft } });
  }
  async function apply(id: string, accepted: Partial<Draft>) {
    await updateFinding(pid, id, { ...toDraft(pendingDiff!.finding), ...accepted });
    cancel();
  }
  async function saveNew() {
    if (!draft) return;
    await createFinding(pid, draft);
    cancel();
  }
  function beginAdd() {
    setAdding(true);
    setOpenId(null);
    setEditId(null);
    setDraft({
      title: "",
      severity: "medium",
      status: "open",
      location: "",
      cvss: "",
      cwe: "",
      detail: "",
      impact: "",
      reproduction: "",
      mitigation: "",
      root_cause_key: "",
      sink: "",
      threat_actor: "",
      boundary: "",
      needs_info_reason: "",
      next_step: "",
    });
  }
  // What is actually outstanding: findings without a verdict, most severe first.
  const unvalidated = all
    .filter((f) => (f.status || "open") === "open" || f.status === "needs-info")
    .sort((a, b) => (SEV_ORDER[a.severity] ?? 9) - (SEV_ORDER[b.severity] ?? 9));
  const next = unvalidated[0];
  const reporterRunning = sessions.some((session) => session.pentestId === pid && session.role === "reporter" && !session.closed);
  const hasReport = (dataByPentest[pid] ?? []).some((entry) => entry.kind === "report");
  const validatedCount = all.filter((f) => f.status === "validated").length;
  const [retesting, setRetesting] = useState(false);
  /** Launch retesters: one finding, or (no argument) every validated finding. */
  async function retest(only?: Finding) {
    if (retesting) return;
    if (!only) {
      const ok = await confirm({
        title: "Retest all validated findings?",
        message: `This launches one retester agent for each of the ${validatedCount} validated ${validatedCount === 1 ? "finding" : "findings"}, up to the pentest’s agent limit. Each re-runs the recorded reproduction against the current target.`,
        confirmLabel: validatedCount === 1 ? "Retest 1 finding" : `Retest ${validatedCount} findings`,
      });
      if (!ok) return;
    }
    setRetesting(true);
    const res = await retestFindings(pid, only ? [only.id] : undefined);
    setRetesting(false);
    if (!res.ok) {
      toast(`Retest failed: ${res.error}`, "error");
      return;
    }
    const { message, kind } = retestMessage(res.result, titleOf);
    toast(message, kind, res.result.skipped.length ? 9000 : undefined);
    if (only && res.result.launched[0]?.id) {
      store.setActiveView("agents");
      store.focus(res.result.launched[0].id);
    }
  }
  async function remove(f: Finding) {
    if (await confirm({ title: "Delete finding?", message: `“${f.title}” will be removed from this pentest.`, confirmLabel: "Delete", danger: true }))
      deleteFinding(pid, f.id);
  }

  return (
    <div className="view-pad vl">
      <div className="data-bar vl-bar">
        <h1 className="vl-title">
          Vulnerabilities
          <span className="vl-count">
            {filtersActive ? `${findings.length} of ${all.length}` : all.length}
          </span>
        </h1>
        {all.length > 0 && (
          <>
            <SearchInput
              className="filter-input"
              value={q}
              spellCheck={false}
              placeholder="Search findings…"
              aria-label="Search findings"
              onChange={(e) => setQ(e.target.value)}
            />
            <select className="filter-sel" value={sevFilter} onChange={(e) => setSevFilter(e.target.value)} aria-label="Filter by severity">
              <option value="all">All severities</option>
              {SEVERITIES.map((s) => (
                <option key={s} value={s}>
                  {cap(s)}
                </option>
              ))}
            </select>
            <select className="filter-sel" value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)} aria-label="Filter by status">
              <option value="all">All statuses</option>
              {STATUSES.map((s) => (
                <option key={s} value={s}>
                  {STATUS_LABEL[s]}
                </option>
              ))}
            </select>
            <select className="filter-sel" value={sortBy} onChange={(e) => setSortBy(e.target.value as typeof sortBy)} aria-label="Sort by">
              <option value="severity">Sort by severity</option>
              <option value="status">Sort by status</option>
              <option value="title">Sort by title</option>
            </select>
            {targetsSeen.length > 1 && (
              <select className="filter-sel" value={targetFilter} onChange={(e) => setTargetFilter(e.target.value)} aria-label="Filter by target">
                <option value="all">All targets</option>
                {targetsSeen.map((t) => <option key={t} value={t}>{t.length > 48 ? `${t.slice(0, 47)}…` : t}</option>)}
              </select>
            )}
            <select className="filter-sel" value={groupBy} onChange={(e) => setGroupBy(e.target.value as FindingGroupBy)} aria-label="Group findings">
              <option value="none">No grouping</option>
              <option value="status">Group by status</option>
              <option value="severity">Group by severity</option>
              <option value="target">Group by target</option>
            </select>
          </>
        )}
        <div className="bar-spacer" />
        {all.length > 0 && (
          <Button
            variant="ghost"
            icon="shield"
            className="vl-integrity-btn"
            aria-busy={checking}
            title="Check findings for missing proof, missing files, and unlinked duplicates"
            onClick={checkIntegrity}
          >
            Check integrity
            {problems > 0 && (
              <Badge
                className="vl-integrity-count"
                tone={integrity!.some((r) => r.level === "error") ? "danger" : "warning"}
                aria-label={`${problems} integrity ${problems === 1 ? "problem" : "problems"}`}
              >
                {problems}
              </Badge>
            )}
          </Button>
        )}
        {validatedCount > 0 && (
          <Button
            variant="ghost"
            icon="refresh"
            disabled={retesting}
            title="Re-run the recorded reproduction of every validated finding against the current target"
            onClick={() => retest()}
          >
            {retesting ? "Launching…" : "Retest all validated"}
          </Button>
        )}
        {all.length > 0 && <ExportMenu pid={pid} />}
        <Button variant="primary" icon="plus" onClick={beginAdd}>Add finding</Button>
      </div>

      {integrityOpen && all.length > 0 && (
        <section className="vl-integrity" aria-label="Integrity check" aria-live="polite">
          <div className="vl-integrity-head">
            <h2 className="vl-integrity-title">Integrity</h2>
            <span className="vl-integrity-state">
              {integrity === null || checking
                ? "Checking…"
                : problems === 0
                  ? ""
                  : `${problems} ${problems === 1 ? "problem" : "problems"}`}
            </span>
            <IconButton
              className="vl-integrity-close"
              label="Hide integrity results"
              icon="close"
              onClick={() => setIntegrityOpen(false)}
            />
          </div>
          {integrity !== null && problems === 0 && (
            <p className="vl-integrity-ok">
              <Icon name="check" size={14} /> No integrity problems found
            </p>
          )}
          {problems > 0 && (
            <ul className="vl-integrity-list">
              {integrity!.map((row, i) => {
                const lvl = integrityLevel(row.level);
                return (
                  <li key={`${row.code}:${row.item}:${i}`} className="vl-integrity-row">
                    <Badge tone={lvl.tone}>{lvl.label}</Badge>
                    <div className="vl-integrity-copy">
                      <span title={row.detail || undefined}>{integrityMessage(row)}</span>
                      <span className="vl-integrity-items">
                        {integrityItemIds(row.item).map((id) => {
                          const title = titleOf(id);
                          return title !== undefined ? (
                            <button key={id} className="vl-link" title="Show this finding" onClick={() => reveal(id)}>
                              {title || id}
                            </button>
                          ) : (
                            <span key={id} className="vl-integrity-id mono">{id}</span>
                          );
                        })}
                      </span>
                    </div>
                  </li>
                );
              })}
            </ul>
          )}
        </section>
      )}

      {next ? (
        <RecommendationCard
          title={unvalidated.length === 1 ? "1 finding is not validated yet" : `${unvalidated.length} findings are not validated yet`}
          description={`Validate next (most severe): ${next.title}`}
          tone="warning"
          icon="shield"
          primaryLabel="Validate next"
          onPrimary={() => validateFinding(pid, next.id)}
          secondaryLabel="Review"
          onSecondary={() => {
            setEditId(null);
            setOpenId(next.id);
          }}
        />
      ) : all.length > 0 && !reporterRunning && !hasReport ? (
        <RecommendationCard
          title="Every finding has a validation result"
          description="No report has been written yet. A reporter agent can assemble the evidence and mitigations into the final report."
          icon="document"
          primaryLabel="Launch reporter"
          onPrimary={() => spawnClaude({ role: "reporter", name: "reporter" })}
        />
      ) : null}

      {all.length > 0 && (
        <div className="sev-summary" role="group" aria-label="Findings by severity">
          {SEVERITIES.map((sv) => {
            const n = all.filter((f) => (f.severity ?? "info") === sv).length;
            return (
              <button
                key={sv}
                className={`sev-sum sev-${sv} ${sevFilter === sv ? "on" : ""} ${n === 0 ? "zero" : ""}`}
                aria-pressed={sevFilter === sv}
                onClick={() => setSevFilter(sevFilter === sv ? "all" : sv)}
                title={`${n} ${sv} — click to ${sevFilter === sv ? "clear the filter" : "filter"}`}
              >
                <span className="ss-n">{n}</span>
                <span className="ss-l">{sv}</span>
              </button>
            );
          })}
        </div>
      )}

      {adding && draft && (
        <div className="vl-form">
          <h2 className="vl-form-title">New finding</h2>
          <FindingEdit draft={draft} setDraft={setDraft} />
          <div className="dc-actions">
            <Button variant="primary" icon="plus" onClick={saveNew}>Add finding</Button>
            <Button variant="ghost" onClick={cancel}>Cancel</Button>
          </div>
        </div>
      )}

      {all.length === 0 && !adding && (
        <EmptyState
          icon="shield"
          title="No findings yet"
          description="Launch a vulnerability researcher or add a manual finding. Findings appear here with evidence, impact, CVSS, and validation state."
          action={<Button variant="primary" icon="plus" onClick={beginAdd}>Add finding</Button>}
        />
      )}

      {all.length > 0 && findings.length === 0 && !adding && (
        <EmptyState
          icon="search"
          title="No findings match your filters"
          action={<Button onClick={clearFilters}>Clear filters</Button>}
        />
      )}

      {findings.length > 0 && (
        <div className="vl-list">
          {findings.map((f) => {
            const isOpen = openId === f.id;
            const isEdit = editId === f.id;
            const sev = f.severity || "info";
            const dupId = (f.duplicate_of ?? "").trim();
            const dupTitle = dupId ? titleOf(dupId) : undefined;
            const needsInfo = f.status === "needs-info";
            const skeptic = skepticBadge(f.skeptic_verdict);
            const skepticText = skepticSummary(f);
            const retested = retestBadge(f.retest_verdict);
            const retestDate = f.retest_at ? formatDate(f.retest_at) : "";
            const history = [...(f.retest_history ?? [])].reverse(); // newest first
            const classification: Array<{ k: string; v: string; mono?: boolean; dim?: boolean }> = [
              { k: "Root cause key", v: f.root_cause_key ?? "", mono: true },
              { k: "Sink", v: f.sink ?? "", mono: true },
              { k: "Threat actor", v: f.threat_actor ?? "" },
              { k: "Boundary crossed", v: f.boundary ?? "" },
              { k: "Fingerprint", v: f.fingerprint ?? "", mono: true, dim: true },
            ].filter((row) => row.v.trim() !== "");
            const head = groupHead.get(f.id);
            const holder = f.held_by ? sessions.find((x) => x.id === f.held_by) ?? null : null;
            const similar = (f.similar ?? []).filter((id) => id !== f.id && id !== dupId);
            return (
              <Fragment key={f.id}>
              {head && (
                <h2 className="vl-group-head">
                  {head.label} <span className="vl-count">{head.findings.length}</span>
                </h2>
              )}
              <div id={`vl-item-${f.id}`} className={`vl-item ${isOpen ? "open" : ""}`}>
                <button className="vl-row" aria-expanded={isOpen} onClick={() => toggle(f.id)}>
                  <span className={`sev sev-${sev} vl-sev`}>{sev}</span>
                  <span className="vl-row-main">
                    <span className="vl-row-title" title={f.title}>{f.title}</span>
                    {dupId && (
                      <Badge className="vl-dup" tone="warning" title="This finding may duplicate another one">
                        Possible duplicate
                      </Badge>
                    )}
                    {similar.length > 0 && !dupId && (
                      <Badge className="vl-dup" title="Other findings look similar to this one">
                        {similar.length} similar
                      </Badge>
                    )}
                    {holder && !holder.closed && (
                      <Badge className="vl-quiet" tone="accent" title={`${holder.name} is working on this finding now`}>
                        Held by {holder.name}
                      </Badge>
                    )}
                    {skeptic && (
                      <Badge className="vl-quiet" tone={skeptic.tone} title={skepticText || skeptic.help}>
                        Skeptic: {skeptic.label.toLowerCase()}
                      </Badge>
                    )}
                    {retested && (
                      <Badge className="vl-quiet" tone={retested.tone} title="Latest retest verdict">
                        Retest: {retested.label.toLowerCase()}{retestDate ? ` · ${retestDate}` : ""}
                      </Badge>
                    )}
                  </span>
                  <span className="vl-row-cwe mono">{f.cwe ?? ""}</span>
                  <span className="vl-row-loc mono" title={f.location ?? undefined}>{f.location ?? ""}</span>
                  <StatusBadge status={f.status} />
                  <span className="vl-row-chev" aria-hidden><Icon name={isOpen ? "chevron-down" : "chevron-right"} size={14} /></span>
                </button>

                {isOpen && !isEdit && (
                  <div className="vl-body">
                    <div className="fb-meta">
                      {f.cvss && (
                        <span className="fb-chip" title={f.cvss}>
                          <span className="fb-k">CVSS</span>{" "}
                          <span className="mono">{cvssScore(f.cvss) ?? f.cvss}</span>
                          {cvssScore(f.cvss) && <span className="fb-vec mono"> {f.cvss}</span>}
                        </span>
                      )}
                      {f.cwe && (
                        <span className="fb-chip">
                          <span className="fb-k">CWE</span> <span className="mono">{f.cwe}</span>
                        </span>
                      )}
                      {f.location && (
                        <span className="fb-chip">
                          <span className="fb-k">Source</span> <span className="mono">{f.location}</span>
                        </span>
                      )}
                      <span className="fb-chip" title={STATUS_HELP[f.status || "open"]}>
                        <span className="fb-k">Status</span> {STATUS_LABEL[f.status || "open"] ?? f.status}
                      </span>
                    </div>
                    {dupId && (
                      <div className="vl-note vl-note--warning">
                        <span className="vl-note-text">
                          Possible duplicate of{" "}
                          {dupTitle !== undefined ? (
                            <button className="vl-link" title="Show that finding" onClick={() => reveal(dupId)}>
                              {dupTitle || dupId}
                            </button>
                          ) : (
                            <span className="mono">{dupId}</span>
                          )}
                        </span>
                        <Button
                          size="sm"
                          title="Clear the duplicate link on this finding"
                          onClick={() => updateFinding(pid, f.id, { duplicate_of: "" })}
                        >
                          Not a duplicate
                        </Button>
                      </div>
                    )}
                    {needsInfo && (
                      <dl className="vl-kv vl-needs">
                        <div>
                          <dt>Why it needs info</dt>
                          <dd className={f.needs_info_reason ? undefined : "dim"}>
                            {needsInfoLabel(f.needs_info_reason) || "No reason recorded"}
                          </dd>
                        </div>
                        {f.next_step?.trim() && (
                          <div>
                            <dt>Next step</dt>
                            <dd>{f.next_step}</dd>
                          </div>
                        )}
                      </dl>
                    )}
                    {skepticText && (
                      <p className="vl-verdict" title={skeptic?.help}>
                        <b>Skeptic: {(f.skeptic_verdict ?? "").trim().toLowerCase()}</b>
                        {f.skeptic_reason?.trim() ? ` — ${f.skeptic_reason.trim()}` : ""}
                        {f.skeptic_citation?.trim() && <> (<span className="mono">{f.skeptic_citation.trim()}</span>)</>}
                      </p>
                    )}
                    {retested && (
                      <p className="vl-verdict">
                        <b>Latest retest: {retested.label.toLowerCase()}</b>
                        {retestDate ? ` · ${retestDate}` : ""}
                        {f.retest_notes?.trim() ? ` — ${f.retest_notes.trim()}` : ""}
                      </p>
                    )}
                    {classification.length > 0 && (
                      <div className="fb-sec vl-class">
                        <div className="fb-k">Classification</div>
                        <dl className="vl-kv">
                          {classification.map((row) => (
                            <div key={row.k}>
                              <dt>{row.k}</dt>
                              <dd className={[row.mono && "mono", row.dim && "dim"].filter(Boolean).join(" ") || undefined}>
                                {row.v}
                              </dd>
                            </div>
                          ))}
                        </dl>
                      </div>
                    )}
                    {f.detail && <Section label="Detail" text={f.detail} />}
                    {f.impact && <Section label="Impact" text={f.impact} />}
                    {f.reproduction && <Section label="Proof of concept · setup and run" text={f.reproduction} />}
                    {f.poc_path && (
                      <div className="fb-sec">
                        <div className="fb-k">PoC code</div>
                        <div className="fb-text">
                          {f.poc_abs_path ? (
                            <a className="poc-link mono" href={vscodeFileHref(f.poc_abs_path) ?? undefined} title={f.poc_abs_path}>
                              <Icon name="folder" size={12} /> {f.poc_path}
                            </a>
                          ) : (
                            <span className="mono">{f.poc_path}</span>
                          )}
                        </div>
                      </div>
                    )}
                    {f.mitigation && <Section label="Mitigation" text={f.mitigation} />}
                    {similar.length > 0 && (
                      <div className="fb-sec">
                        <div className="fb-k">Possible duplicates</div>
                        <ul className="vl-similar">
                          {similar.map((id) => {
                            const other = all.find((x) => x.id === id);
                            return (
                              <li key={id}>
                                {other ? (
                                  <>
                                    <span className={`sev sev-${other.severity || "info"} vl-sev`}>{other.severity || "info"}</span>
                                    <button className="vl-link" title="Show that finding to compare" onClick={() => reveal(id)}>{other.title}</button>
                                    <StatusBadge status={other.status} />
                                    <span className="vl-history-dim mono" title="Where it was found">{other.location ?? ""}</span>
                                  </>
                                ) : (
                                  <span className="vl-history-dim mono" title="This finding is no longer in the pentest">{id}</span>
                                )}
                              </li>
                            );
                          })}
                        </ul>
                      </div>
                    )}
                    {((f.validations ?? []).length > 0 || holder) && (
                      <div className="fb-sec">
                        <div className="fb-k">Status timeline{holder ? ` · held by ${holder.name}` : ""}</div>
                        <ol className="vl-timeline">
                          {findingTimeline(f).map((step, i) => (
                            <li key={i} className={`vl-step vl-step--${step.status.replace(/[^a-z-]/g, "")}`}>
                              <span className="vl-step-dot" aria-hidden />
                              <StatusBadge status={step.status.startsWith("retest") ? "open" : step.status} />
                              {step.status.startsWith("retest") && <span className="vl-history-dim">{step.status}</span>}
                              <span className="vl-history-at">{step.at ? formatDate(step.at) : ""}</span>
                              <span className="vl-history-text">
                                {step.by && <b>{sessions.find((x) => x.id === step.by)?.name ?? step.by}</b>}
                                {step.by && step.note ? ": " : ""}{step.note}
                              </span>
                            </li>
                          ))}
                        </ol>
                      </div>
                    )}
                    {history.length > 0 && (
                      <div className="fb-sec">
                        <div className="fb-k">Retest history</div>
                        <ul className="vl-history">
                          {history.map((h, i) => {
                            const hv = retestBadge(h.verdict);
                            const requested = (h.requested ?? "").trim().toLowerCase();
                            const downgraded = requested && requested !== (h.verdict ?? "").trim().toLowerCase();
                            return (
                              <li key={`${h.at}:${i}`}>
                                <span className="vl-history-at">{formatDate(h.at) || "Undated"}</span>
                                {hv && <Badge tone={hv.tone}>{hv.label}</Badge>}
                                <span className="vl-history-text">
                                  {h.notes?.trim()}
                                  {downgraded && (
                                    <span className="vl-history-dim">
                                      {" "}The agent reported {retestBadge(requested)?.label.toLowerCase() ?? requested}
                                      {h.gate_reason?.trim() ? `; recorded differently because: ${h.gate_reason.trim()}` : "; the gate recorded a different verdict"}.
                                    </span>
                                  )}
                                  {h.evidence_id && (
                                    <span className="vl-history-dim"> Evidence <span className="mono">{h.evidence_id}</span></span>
                                  )}
                                </span>
                              </li>
                            );
                          })}
                        </ul>
                      </div>
                    )}
                    <div className="dc-actions vl-actions">
                      <Button
                        size="sm"
                        variant="primary"
                        icon="play"
                        title="Launch a validator agent to prove or refute this finding"
                        onClick={() => validateFinding(pid, f.id)}
                      >
                        Validate
                      </Button>
                      {f.status === "validated" && (
                        <Button
                          size="sm"
                          icon="refresh"
                          disabled={retesting}
                          title="Launch a retester to re-run the recorded reproduction against the current target"
                          onClick={() => retest(f)}
                        >
                          Retest
                        </Button>
                      )}
                      <Button size="sm" icon="edit" onClick={() => startEdit(f)}>Edit</Button>
                      <Button size="sm" variant="danger" icon="trash" onClick={() => remove(f)}>Delete</Button>
                      {f.source_role && <span className="vl-source">Reported by {f.source_role}</span>}
                    </div>
                  </div>
                )}

                {isOpen && isEdit && draft && (
                  <div className="vl-body">
                    {pendingDiff?.finding.id === f.id ? (
                      <DiffReview
                        before={toDraft(f)}
                        after={pendingDiff.draft}
                        labels={DIFF_LABELS}
                        onCancel={() => setPendingDiff(null)}
                        onApply={(accepted) => apply(f.id, accepted)}
                      />
                    ) : (
                      <>
                        <FindingEdit draft={draft} setDraft={setDraft} />
                        <div className="dc-actions">
                          <Button variant="primary" icon="edit" onClick={() => review(f)}>Review changes</Button>
                          <Button variant="ghost" onClick={cancel}>Cancel</Button>
                        </div>
                      </>
                    )}
                  </div>
                )}
              </div>
              </Fragment>
            );
          })}
        </div>
      )}
    </div>
  );
}

function Section({ label, text }: { label: string; text: string }) {
  return (
    <div className="fb-sec">
      <div className="fb-k">{label}</div>
      <div className="fb-text">
        <Markdown text={text} />
      </div>
    </div>
  );
}

function FindingEdit({ draft, setDraft }: { draft: Draft; setDraft: (d: Draft) => void }) {
  // Keep a stored value we do not recognise selectable instead of silently dropping it.
  const reasons =
    draft.needs_info_reason && !NEEDS_INFO_REASONS.includes(draft.needs_info_reason)
      ? [...NEEDS_INFO_REASONS, draft.needs_info_reason]
      : NEEDS_INFO_REASONS;
  return (
    <div className="ef-grid">
      <label>Title</label>
      <input value={draft.title} onChange={(e) => setDraft({ ...draft, title: e.target.value })} />
      <label>Severity</label>
      <select value={draft.severity} onChange={(e) => setDraft({ ...draft, severity: e.target.value })}>
        {SEVERITIES.map((s) => (
          <option key={s} value={s}>
            {cap(s)}
          </option>
        ))}
      </select>
      <label>Status</label>
      <select value={draft.status} onChange={(e) => setDraft({ ...draft, status: e.target.value })}>
        {STATUSES.map((s) => (
          <option key={s} value={s}>
            {STATUS_LABEL[s]}
          </option>
        ))}
      </select>
      <label>Location</label>
      <input value={draft.location} onChange={(e) => setDraft({ ...draft, location: e.target.value })} />
      <label>CVSS</label>
      <input
        value={draft.cvss}
        placeholder="CVSS:3.1/AV:N/…"
        onChange={(e) => setDraft({ ...draft, cvss: e.target.value })}
      />
      <label>CWE</label>
      <input
        value={draft.cwe}
        placeholder="CWE-89"
        onChange={(e) => setDraft({ ...draft, cwe: e.target.value })}
      />
      <label>Detail</label>
      <textarea value={draft.detail} rows={3} onChange={(e) => setDraft({ ...draft, detail: e.target.value })} />
      <label>Impact</label>
      <textarea value={draft.impact} rows={2} onChange={(e) => setDraft({ ...draft, impact: e.target.value })} />
      <label>Reproduction / PoC</label>
      <textarea
        value={draft.reproduction}
        rows={4}
        onChange={(e) => setDraft({ ...draft, reproduction: e.target.value })}
      />
      <label>Mitigation</label>
      <textarea
        value={draft.mitigation}
        rows={2}
        onChange={(e) => setDraft({ ...draft, mitigation: e.target.value })}
      />
      {draft.status === "needs-info" && (
        <>
          <label>Needs-info reason</label>
          <select
            value={draft.needs_info_reason}
            onChange={(e) => setDraft({ ...draft, needs_info_reason: e.target.value })}
          >
            <option value="">Not set</option>
            {reasons.map((r) => (
              <option key={r} value={r}>
                {needsInfoLabel(r)}
              </option>
            ))}
          </select>
          <label>Next step</label>
          <textarea
            value={draft.next_step}
            rows={2}
            placeholder="What would unblock a verdict"
            onChange={(e) => setDraft({ ...draft, next_step: e.target.value })}
          />
        </>
      )}
      <label>Root cause key</label>
      <input
        className="mono"
        value={draft.root_cause_key}
        spellCheck={false}
        placeholder="component:function:bug-class"
        onChange={(e) => setDraft({ ...draft, root_cause_key: e.target.value })}
      />
      <label>Sink</label>
      <input
        className="mono"
        value={draft.sink}
        spellCheck={false}
        placeholder="src/db.py:42"
        onChange={(e) => setDraft({ ...draft, sink: e.target.value })}
      />
      <label>Threat actor</label>
      <input
        value={draft.threat_actor}
        placeholder="Unauthenticated remote attacker"
        onChange={(e) => setDraft({ ...draft, threat_actor: e.target.value })}
      />
      <label>Boundary crossed</label>
      <input
        value={draft.boundary}
        placeholder="Network to application"
        onChange={(e) => setDraft({ ...draft, boundary: e.target.value })}
      />
    </div>
  );
}
