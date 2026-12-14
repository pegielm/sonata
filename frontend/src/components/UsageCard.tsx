import { useCallback, useId, useMemo, useState } from "react";
import type { BudgetState, PentestUsage } from "../types";
import { loadUsage } from "../ws";
import { useVisibleInterval } from "../hooks/useVisibleInterval";
import { shortModel } from "../models";
import { Icon } from "./icons";
import { Badge, type Tone } from "./ui/Primitives";
import { DASH, formatCost, formatMinutes, formatTokens } from "./pipeline";
import { cacheHitRatio, sortAgentUsage, usageByRole, type AgentSort } from "../runInsights";
import { humanize } from "./AgentTray";

const ACTIVE_POLL_MS = 5000;
const IDLE_POLL_MS = 30000;

const BUDGET_BADGE: Record<BudgetState, { tone: Tone; label: string; help: string } | null> = {
  ok: null,
  "wrap-up": { tone: "warning", label: "Wrapping up", help: "The budget is nearly used; agents are asked to finish and record what they have." },
  exhausted: { tone: "danger", label: "Budget exhausted", help: "The budget is used up; no further agent turns are started." },
};

/** The pentest-level badge: names the limit that caused it; a time limit with nothing running is neutral. */
export function budgetBadge(
  state: BudgetState,
  reason: "tokens" | "time" | null | undefined,
  running: number,
): { tone: Tone; label: string; help: string } | null {
  const base = BUDGET_BADGE[state] ?? null;
  if (!base) return null;
  if (reason === "time" && running === 0) {
    return { tone: "neutral", label: "Time budget used", help: "The active-time budget is used up; nothing is running." };
  }
  if (!reason) return base;
  const what = reason === "time" ? "Time" : "Token";
  return state === "exhausted"
    ? { ...base, label: `${what} budget exhausted` }
    : { ...base, label: `Wrapping up (${what.toLowerCase()} budget)` };
}

/** Percentage 0–100 for a bar, or null when it cannot be computed. */
function pct(used: number | null | undefined, limit: number | null | undefined): number | null {
  if (used === null || used === undefined || !limit || limit <= 0) return null;
  return Math.min(100, Math.max(0, (used / limit) * 100));
}

function BudgetBar({ label, text, value, state }: { label: string; text: string; value: number | null; state: BudgetState }) {
  return (
    <div className="us-budget">
      <div className="us-budget-row">
        <span className="us-budget-label">{label}</span>
        <span className="us-budget-text">{text}</span>
      </div>
      {value !== null && (
        <div
          className={`us-bar us-bar--${state}`}
          role="progressbar"
          aria-label={label}
          aria-valuemin={0}
          aria-valuemax={100}
          aria-valuenow={Math.round(value)}
        >
          <span style={{ width: `${value}%` }} />
        </div>
      )}
    </div>
  );
}

/** Mount with `key={pentestId}`. `active` = agents are running (faster polling). */
export function UsageCard({ pentestId, active }: { pentestId: string; active: boolean }) {
  const [usage, setUsage] = useState<PentestUsage | null | undefined>(undefined); // undefined = loading
  const [open, setOpen] = useState(false);
  const [sort, setSort] = useState<{ key: AgentSort; desc: boolean }>({ key: "cost", desc: true });
  const [roleFilter, setRoleFilter] = useState<string | null>(null);
  const tableId = useId();
  const byRole = useMemo(() => usageByRole(usage), [usage]);

  const refresh = useCallback(async () => {
    const next = await loadUsage(pentestId);
    setUsage((prev) => next ?? (prev === undefined ? null : prev)); // keep the last good reading on a blip
  }, [pentestId]);
  useVisibleInterval(refresh, active ? ACTIVE_POLL_MS : IDLE_POLL_MS);

  if (usage === null) return null; // the endpoint is unavailable — show nothing rather than a guess

  const tokens = usage?.tokens;
  const budget = usage?.budget;
  const state: BudgetState = budget?.state ?? "ok";
  const reason = budget?.state_reason ?? null;
  const conc = usage?.concurrency;
  const asst = usage?.assistants;
  const badge = budgetBadge(state, reason, conc?.running ?? 0);
  // each bar only turns warning/danger when ITS limit is the cause (unknown reason: both, as before)
  const tokenState: BudgetState = reason === "time" ? "ok" : state;
  const timeState: BudgetState = reason === "tokens" || (reason === "time" && (conc?.running ?? 0) === 0) ? "ok" : state;
  const timeUsed = budget?.elapsed_active_min ?? budget?.elapsed_min ?? null;
  const allAgents = usage?.agents ?? [];
  const agents = sortAgentUsage(allAgents, sort.key, sort.desc, roleFilter);
  const cacheHit = cacheHitRatio(usage);
  const burn = usage?.burn_rate_usd_per_min;
  const roleMax = Math.max(1, ...byRole.map((r) => (byRole.some((x) => (x.cost ?? 0) > 0) ? r.cost ?? 0 : r.tokens)));
  const roleByCost = byRole.some((r) => (r.cost ?? 0) > 0);
  const sortBy = (key: AgentSort) => setSort((cur) => (cur.key === key ? { key, desc: !cur.desc } : { key, desc: key === "cost" || key === "tokens" }));
  const th = (key: AgentSort, label: string, numeric = false) => (
    <th scope="col" className={numeric ? "num" : undefined} aria-sort={sort.key === key ? (sort.desc ? "descending" : "ascending") : "none"}>
      <button type="button" className="us-sort" onClick={() => sortBy(key)} title={`Sort by ${label.toLowerCase()}`}>
        {label}{sort.key === key && <Icon name={sort.desc ? "chevron-down" : "chevron-up"} size={10} />}
      </button>
    </th>
  );
  const tokenPct = budget?.token_budget ? budget.used_pct ?? pct(tokens?.total, budget.token_budget) : null;
  const timePct = budget?.time_budget_min ? pct(timeUsed ?? 0, budget.time_budget_min) : null;

  return (
    <div className={`ov-kpi us-card${open ? " us-card--open" : ""}`}>
      <div className="ov-kpi-head">
        <span className="ov-kpi-label"><Icon name="sliders" size={14} /> Usage</span>
        <span className="us-head-right">
          {badge && <Badge tone={badge.tone} title={badge.help}>{badge.label}</Badge>}
          <span className="ov-kpi-total" title={tokens ? `${tokens.total.toLocaleString()} tokens` : undefined}>
            {tokens ? formatTokens(tokens.total) : DASH}
          </span>
        </span>
      </div>
      <dl className="ov-stats us-stats">
        <div>
          <dt>Input tokens</dt>
          <dd title={tokens ? tokens.in.toLocaleString() : undefined}>{tokens ? formatTokens(tokens.in) : DASH}</dd>
        </div>
        <div>
          <dt>Output tokens</dt>
          <dd title={tokens ? tokens.out.toLocaleString() : undefined}>{tokens ? formatTokens(tokens.out) : DASH}</dd>
        </div>
        {!!tokens?.reasoning && (
          <div title="Reasoning tokens reported by the provider. They are part of the output tokens.">
            <dt>Reasoning</dt>
            <dd title={tokens.reasoning.toLocaleString()}>{formatTokens(tokens.reasoning)}</dd>
          </div>
        )}
        <div>
          <dt>Estimated cost</dt>
          <dd>{usage ? formatCost(usage.cost_usd) : DASH}</dd>
        </div>
      </dl>
      {(typeof burn === "number" || cacheHit !== null) && (
        <dl className="us-rates">
          {typeof burn === "number" && (
            <div title="Estimated spend per minute over the recent window">
              <dt>Burn rate</dt>
              <dd>{formatCost(burn)} / min</dd>
            </div>
          )}
          {cacheHit !== null && (
            <div title="Share of input tokens served from the provider's prompt cache (cheaper than fresh input)">
              <dt>Cache hits</dt>
              <dd>{Math.round(cacheHit * 100)}%</dd>
            </div>
          )}
        </dl>
      )}
      {byRole.length > 1 && (
        <div className="us-roles" role="group" aria-label={roleByCost ? "Estimated cost by role" : "Tokens by role"}>
          <div className="us-roles-title">{roleByCost ? "Cost by role" : "Tokens by role"}</div>
          <ul>
            {byRole.map((r) => {
              const value = roleByCost ? r.cost ?? 0 : r.tokens;
              const detail = `${humanize(r.role)}: ${roleByCost ? formatCost(r.cost) : ""}${roleByCost ? " · " : ""}${formatTokens(r.in)} in, ${formatTokens(r.out)} out${r.agents ? ` · ${r.agents} agent${r.agents === 1 ? "" : "s"}` : ""}`;
              return (
                <li key={r.role} title={detail}>
                  <button
                    type="button"
                    className={`us-role${roleFilter === r.role ? " on" : ""}`}
                    aria-pressed={roleFilter === r.role}
                    onClick={() => { setRoleFilter((cur) => (cur === r.role ? null : r.role)); setOpen(true); }}
                  >
                    <span className="us-role-name">{humanize(r.role)}</span>
                    <span className="us-role-track" aria-hidden><span style={{ width: `${Math.max(2, (value / roleMax) * 100)}%` }} /></span>
                    <span className="us-role-value">{roleByCost ? formatCost(r.cost) : formatTokens(r.tokens)}</span>
                  </button>
                </li>
              );
            })}
          </ul>
        </div>
      )}
      {usage && !usage.cost_complete && (
        <p className="us-note" title="A model without a known price is left out of the estimate. Add its price in Settings.">
          Unknown for some models
        </p>
      )}

      {asst && asst.in + asst.out > 0 && (
        <p
          className="us-note"
          title="Tokens used by the setup agent, quick chat and overseer. They do not count toward the engagement budget."
        >
          Setup and assistants: {formatTokens(asst.in)} in · {formatTokens(asst.out)} out · {formatCost(asst.cost_usd)}
        </p>
      )}

      {budget?.token_budget ? (
        <BudgetBar
          label="Token budget"
          text={`${formatTokens(tokens?.total)} of ${formatTokens(budget.token_budget)}${tokenPct !== null ? ` · ${Math.round(tokenPct)}%` : ""}`}
          value={tokenPct !== null ? Math.min(100, Math.max(0, tokenPct)) : null}
          state={tokenState}
        />
      ) : null}
      {budget?.time_budget_min ? (
        <BudgetBar
          label="Time budget (active)"
          text={
            timeUsed === null
              ? `Not started · ${formatMinutes(budget.time_budget_min)}`
              : `${formatMinutes(timeUsed)} active of ${formatMinutes(budget.time_budget_min)}`
          }
          value={timeUsed === null ? null : timePct}
          state={timeState}
        />
      ) : null}

      <div className="ov-kpi-foot">
        <span>
          {conc
            ? `${conc.running} running · ${conc.queued} queued${conc.max_concurrent ? ` (max ${conc.max_concurrent})` : ""}`
            : DASH}
        </span>
        {allAgents.length > 0 && (
          <button
            type="button"
            className="ov-link us-toggle"
            aria-expanded={open}
            aria-controls={tableId}
            onClick={() => setOpen((v) => !v)}
          >
            <Icon name={open ? "chevron-down" : "chevron-right"} size={12} />
            Per agent ({roleFilter ? `${agents.length} of ${allAgents.length}` : allAgents.length})
          </button>
        )}
      </div>

      {open && allAgents.length > 0 && (
        <div className="us-table-wrap" id={tableId}>
          {roleFilter && (
            <p className="us-filter" role="status">
              Showing {humanize(roleFilter)} only. <button type="button" className="ov-link" onClick={() => setRoleFilter(null)}>Show all roles</button>
            </p>
          )}
          <table className="us-table">
            <thead>
              <tr>
                {th("name", "Agent")}
                {th("role", "Role")}
                <th scope="col">Model</th>
                {th("tokens", "Input", true)}
                <th scope="col" className="num">Output</th>
                {th("cost", "Cost", true)}
                {th("status", "Budget")}
              </tr>
            </thead>
            <tbody>
              {agents.map((a) => (
                <tr key={a.session_id}>
                  <td className="us-name" title={a.name ?? a.session_id}>
                    {a.name || <span className="mono">{a.session_id.slice(0, 8)}</span>}
                    {a.state && a.state !== "ok" && BUDGET_BADGE[a.state] && (
                      <Badge tone={BUDGET_BADGE[a.state]!.tone}>{BUDGET_BADGE[a.state]!.label}</Badge>
                    )}
                  </td>
                  <td>{a.role || DASH}</td>
                  <td className="mono" title={a.model ?? undefined}>{a.model ? shortModel(a.model) : DASH}</td>
                  <td className="num" title={a.in.toLocaleString()}>{formatTokens(a.in)}</td>
                  <td className="num" title={a.out.toLocaleString()}>{formatTokens(a.out)}</td>
                  <td className="num">{formatCost(a.cost_usd)}</td>
                  <td title={a.end_reason ? `Ended: ${a.end_reason.replace(/_/g, " ")}` : undefined}>
                    {a.state && a.state !== "ok" ? BUDGET_BADGE[a.state]?.label ?? a.state : "OK"}
                    {a.end_reason && a.end_reason !== "completed" ? ` · ${a.end_reason.replace(/_/g, " ")}` : ""}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
