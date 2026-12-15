import { type ReactNode, useEffect, useRef, useState } from "react";
import type { Pentest, PentestAgent } from "../types";
import { useConfig } from "../store";
import { providerLabel, shortModel } from "../models";
import { seatVerification, type PreflightResult, type SeatVerification, type SummaryGroup } from "../preflight";
import { pipelineStages, skepticEnabled, formatTokens, formatAgo } from "./pipeline";
import { autonomyLevel } from "./AutonomyControl";
import { APPROVAL_COPY, APPROVAL_KEYS, approvalOn, approvalValue, autoAnswerLabel } from "../approvalCopy";
import { DEFAULT_SANDBOX_IMAGE } from "./TargetCard";
import { humanize } from "./AgentTray";
import { Icon } from "./icons";
import { Badge, Button, IconButton } from "./ui/Primitives";

const MODE_LABEL: Record<string, string> = { pentest: "Pentest", ctf: "CTF", bugbounty: "Bug bounty" };
const DEPTH_LABEL: Record<string, string> = { standard: "Standard", quick: "Quick triage", exhaustive: "Exhaustive" };
const AUTONOMY_LABEL: Record<string, string> = { supervised: "Supervised", assisted: "Assisted", autonomous: "Autonomous" };
const SEAT_LABEL: Record<SeatVerification, string> = {
  ok: "Connection verified",
  failed: "Verification failed",
  unverified: "Not verified",
};
const NOT_SET = "Not set";

function Row({
  label,
  fields,
  highlighted,
  mono = false,
  children,
}: {
  label: string;
  fields: string[];
  highlighted: ReadonlySet<string>;
  mono?: boolean;
  children: ReactNode;
}) {
  const changed = fields.some((f) => highlighted.has(f));
  return (
    <div className={`su-kv${changed ? " su-hl" : ""}`}>
      <dt>{label}</dt>
      <dd className={mono ? "mono" : undefined}>
        {children}
        {changed && <span className="su-sr">(changed by the setup agent)</span>}
      </dd>
    </div>
  );
}

const dim = (text: string) => <span className="su-dim">{text}</span>;

/** The draft's configuration as compact read-only groups. Editing happens in the existing settings form
 *  (`onEdit` opens it at that group) and the existing agent dialog (`onEditSeat`). */
export function SetupSummary({
  pentest,
  highlighted,
  focus,
  verification,
  onEdit,
  onEditSeat,
}: {
  pentest: Pentest;
  highlighted: ReadonlySet<string>; // pentest field names the setup agent just changed
  focus: { group: SummaryGroup; n: number } | null; // scroll to + flash a group (from a check's field link)
  verification: PreflightResult | null; // the latest checklist, for the per-seat verification dots
  onEdit: (group: SummaryGroup) => void;
  onEditSeat: (seat: Partial<PentestAgent>) => void;
}) {
  const { runtimes } = useConfig();
  const rootRef = useRef<HTMLDivElement>(null);
  const [flash, setFlash] = useState<SummaryGroup | null>(null);
  const focusGroup = focus?.group;
  const focusN = focus?.n;
  useEffect(() => {
    if (!focusGroup) return;
    setFlash(focusGroup);
    rootRef.current?.querySelector<HTMLElement>(`[data-group="${focusGroup}"]`)?.scrollIntoView?.({ block: "nearest", behavior: "smooth" });
    const timer = window.setTimeout(() => setFlash(null), 1800);
    return () => window.clearTimeout(timer);
  }, [focusGroup, focusN]);

  const ctf = pentest.mode === "ctf";
  const mode = pentest.mode ?? "pentest";
  const targets = (pentest.targets?.length ? pentest.targets : pentest.target_address ? [pentest.target_address] : [])
    .map((t) => t.trim())
    .filter(Boolean);
  const scope = (pentest.scope ?? "").trim();
  const scopeLines = scope ? scope.split("\n").filter((l) => l.trim()).length : 0;
  const roster = pentest.agents ?? [];
  const stages = pipelineStages(pentest);
  const stageRoles = new Set(stages.flatMap((s) => s.roles));
  const other = roster.filter((a) => !a.role || !stageRoles.has(a.role));
  const level = autonomyLevel(pentest.autonomy);
  const limits: [string, string, string][] = (
    [
      ["Max agents", "max_agents", pentest.max_agents],
      ["Max spawn depth", "max_spawn_depth", pentest.max_spawn_depth],
      ["Max concurrent", "max_concurrent", pentest.max_concurrent],
      ["Spawn delay", "spawn_delay_s", pentest.spawn_delay_s, " s"],
      ["Token budget", "token_budget", pentest.token_budget, "", true],
      ["Token budget per agent", "agent_token_budget", pentest.agent_token_budget, "", true],
      ["Time budget", "time_budget_min", pentest.time_budget_min, " min"],
      ["Steps per turn", "max_turns", pentest.max_turns],
      ["Validators per researcher", "max_validators_per_parent", pentest.max_validators_per_parent],
      ["Validations per finding", "max_validations_per_finding", pentest.max_validations_per_finding],
      ["Helpers per agent", "helper_max_active", pentest.helper_max_active],
      ["Helpers per pentest", "helper_max_total", pentest.helper_max_total],
      ["Steps per helper", "helper_max_steps", pentest.helper_max_steps],
      ["Token budget per helper", "helper_token_budget", pentest.helper_token_budget, "", true],
    ] as [string, string, number | null | undefined, string?, boolean?][]
  )
    .filter(([, , v]) => v !== null && v !== undefined)
    .map(([label, field, v, unit = "", tokens]) => [label, field, `${tokens ? formatTokens(v) : v}${unit}`]);
  if (pentest.noise_profile && pentest.noise_profile !== "off") limits.push(["Noise profile", "noise_profile", pentest.noise_profile]);
  const health = pentest.target_health_url || pentest.target_health_tcp;

  function group(key: SummaryGroup, title: string, fields: string[], body: ReactNode, editLabel = "Edit") {
    const changed = fields.some((f) => highlighted.has(f));
    return (
      <section
        className={`su-sum-group${changed ? " su-sum-group--changed" : ""}${flash === key ? " su-sum-group--focus" : ""}`}
        data-group={key}
        aria-label={title}
      >
        <header className="su-sum-head">
          <h3>{title}</h3>
          {changed && <span className="su-changed-tag">Updated</span>}
          <Button size="sm" variant="ghost" icon="edit" aria-label={`Edit ${title.toLowerCase()}`} onClick={() => onEdit(key)}>
            {editLabel}
          </Button>
        </header>
        {body}
      </section>
    );
  }

  function seatRow(a: PentestAgent) {
    const state = seatVerification(verification, a);
    return (
      <li key={a.id} className="su-seat">
        <span className={`su-seat-dot su-seat-dot--${state}`} role="img" aria-label={SEAT_LABEL[state]} title={SEAT_LABEL[state]} />
        <span className="su-seat-name" title={a.name}>{a.name}</span>
        <span className="su-seat-model mono" title={a.model || "Provider default model"}>
          {providerLabel(a.runtime, a.provider_id, runtimes)} · {shortModel(a.model)}
        </span>
        <IconButton className="su-seat-edit" icon="edit" label={`Edit ${a.name}`} onClick={() => onEditSeat(a)} />
      </li>
    );
  }

  return (
    <div className="su-summary" ref={rootRef}>
      {group("engagement", "Engagement", ["name", "mode", "product", "objective", "depth", "flag_format", "flag_gate"], (
        <dl className="su-kvs">
          <Row label="Name" fields={["name"]} highlighted={highlighted}>{pentest.name}</Row>
          <Row label="Mode" fields={["mode"]} highlighted={highlighted}>{MODE_LABEL[mode] ?? mode}</Row>
          <Row label="Objective" fields={["objective"]} highlighted={highlighted}>
            {pentest.objective?.trim() ? <span className="su-clip">{pentest.objective}</span> : dim(NOT_SET)}
          </Row>
          <Row label={ctf ? "Challenge" : "Description"} fields={["product"]} highlighted={highlighted}>
            {pentest.product?.trim() ? <span className="su-clip">{pentest.product}</span> : dim(NOT_SET)}
          </Row>
          <Row label="Depth" fields={["depth"]} highlighted={highlighted}>
            {DEPTH_LABEL[pentest.depth || "standard"] ?? pentest.depth}
          </Row>
          {ctf && (
            <Row label="Flag gate" fields={["flag_gate", "flag_format"]} highlighted={highlighted} mono={!!pentest.flag_format}>
              {pentest.flag_gate === false ? "Off" : pentest.flag_format || "On, permissive format"}
            </Row>
          )}
        </dl>
      ))}

      {group("targets", ctf ? "Remote instance" : "Targets", ["targets", "target_address", "target_type", "access_notes"], (
        <dl className="su-kvs">
          <Row label={ctf ? "Category" : "Type"} fields={["target_type"]} highlighted={highlighted}>
            {pentest.target_type && pentest.target_type !== "none" ? humanize(pentest.target_type) : dim(ctf ? "Unknown" : "None, code only")}
          </Row>
          <Row label={targets.length === 1 ? "Target" : `Targets (${targets.length})`} fields={["targets", "target_address"]} highlighted={highlighted}>
            {targets.length ? (
              <span className="su-target-list">
                {targets.map((t) => <span key={t} className="mono ov-target-chip">{t}</span>)}
              </span>
            ) : dim("None listed")}
          </Row>
          <Row label={ctf ? "Access and hints" : "Access notes"} fields={["access_notes"]} highlighted={highlighted}>
            {pentest.access_notes?.trim() ? <span className="su-clip">{pentest.access_notes}</span> : dim(NOT_SET)}
          </Row>
        </dl>
      ))}

      {group("scope", "Scope", ["scope"], (
        <div className={`su-scope${highlighted.has("scope") ? " su-hl" : ""}`}>
          {pentest.authorization_confirmed_at ? (
            <p className="su-quiet" data-testid="authorization-state">
              Authorization confirmed {formatAgo(pentest.authorization_confirmed_at)}
            </p>
          ) : (
            pentest.status === "draft" && (
              <p className="su-quiet" data-testid="authorization-state">
                <Badge tone="warning">Authorization not confirmed</Badge>
              </p>
            )
          )}
          {scopeLines ? (
            <details>
              <summary>{scopeLines} {scopeLines === 1 ? "line" : "lines"}</summary>
              <pre className="su-scope-text">{scope}</pre>
            </details>
          ) : (
            <p className="su-quiet">No scope or rules of engagement set.</p>
          )}
        </div>
      ))}

      {group("workspace", "Workspace", ["working_dir"], (
        <dl className="su-kvs">
          <Row label={ctf ? "Challenge files" : "Working directory"} fields={["working_dir"]} highlighted={highlighted} mono={!!pentest.working_dir}>
            {pentest.working_dir?.trim() || dim(NOT_SET)}
          </Row>
        </dl>
      ))}

      {group("pipeline", "Pipeline", ["agents", "skeptic", "gap_fill"], (
        <div className={highlighted.has("agents") ? "su-hl" : undefined}>
          <ol className="su-stages">
            {stages.map((stage) => {
              const seats = roster.filter((a) => a.role && stage.roles.includes(a.role));
              return (
                <li key={stage.key} className="su-stage">
                  <div className="su-stage-head">
                    <span className="su-stage-name">{stage.label}</span>
                    <button
                      type="button"
                      className="su-stage-add"
                      title={`Add a ${stage.roles[0]} agent`}
                      onClick={() => onEditSeat({ role: stage.roles[0], name: stage.roles[0] })}
                    >
                      <Icon name="plus" size={11} /> Add
                    </button>
                  </div>
                  {seats.length ? <ul className="su-seats">{seats.map(seatRow)}</ul> : <p className="su-quiet">No agent configured.</p>}
                </li>
              );
            })}
            {other.length > 0 && (
              <li className="su-stage">
                <div className="su-stage-head"><span className="su-stage-name">Other</span></div>
                <ul className="su-seats">{other.map(seatRow)}</ul>
              </li>
            )}
          </ol>
          {!ctf && (
            <dl className="su-kvs">
              <Row label="Separate skeptic stage" fields={["skeptic"]} highlighted={highlighted}>
                {skepticEnabled(pentest.mode, pentest.skeptic) ? "On" : "Off"}
                {pentest.skeptic === null || pentest.skeptic === undefined ? " (default)" : ""}
              </Row>
            </dl>
          )}
        </div>
      ), "Options")}

      {group("autonomy", "Autonomy", ["autonomy", "standing_instructions", "auto_approve_risky", "auto_approve_out_of_scope", "auto_answer_questions", "http_write_policy", "allow_internet_research", "watchdog", "auto_proceed", "orchestrator_mode", "orchestrator_decision_timeout_s", "orchestrator_token_budget", "orchestrator_gates_helpers"], (
        <dl className="su-kvs">
          <Row label="Level" fields={["autonomy", "auto_proceed"]} highlighted={highlighted}>{AUTONOMY_LABEL[level] ?? level}</Row>
          {APPROVAL_KEYS.map((key) => {
            const copy = APPROVAL_COPY[key];
            const on = approvalOn(pentest, key);
            return (
              <Row key={key} label={copy.noun} fields={[copy.field]} highlighted={highlighted}>
                {on ? (
                  <Badge tone="danger" title={copy.hint}><Icon name="warning" size={11} /> {approvalValue(true)}</Badge>
                ) : (
                  <span title={copy.hint}>{approvalValue(false)}</span>
                )}
              </Row>
            );
          })}
          <Row label="Agent questions" fields={["auto_answer_questions", "autonomy"]} highlighted={highlighted}>
            {autoAnswerLabel(pentest.auto_answer_questions, level).text}
          </Row>
          <Row label="HTTP writes" fields={["http_write_policy"]} highlighted={highlighted}>
            {pentest.http_write_policy === "always-ask" || pentest.http_write_policy === "ask" ? "Always ask" : "Allowed in scope"}
          </Row>
          <Row label="Internet research" fields={["allow_internet_research"]} highlighted={highlighted}>
            {pentest.allow_internet_research === false ? "Off" : "On"}
          </Row>
          <Row label="Watchdog" fields={["watchdog"]} highlighted={highlighted}>
            {pentest.watchdog === true ? "On" : pentest.watchdog === false ? "Off" : "Default"}
          </Row>
          <Row
            label="Orchestrator mode"
            fields={["orchestrator_mode", "orchestrator_decision_timeout_s", "orchestrator_token_budget", "orchestrator_gates_helpers"]}
            highlighted={highlighted}
          >
            {pentest.orchestrator_mode ? (
              <span title="A coordinating agent decides every spawn proposal; agents report to it when they finish.">
                On · {pentest.orchestrator_decision_timeout_s === 0
                  ? "waits for a decision"
                  : `proposals proceed after ${pentest.orchestrator_decision_timeout_s ?? 180} s`}
                {pentest.orchestrator_token_budget ? ` · budget ${formatTokens(pentest.orchestrator_token_budget)}` : ""}
                {pentest.orchestrator_gates_helpers ? " · gates helpers" : ""}
              </span>
            ) : "Off"}
          </Row>
          <Row label="Standing instructions" fields={["standing_instructions"]} highlighted={highlighted}>
            {pentest.standing_instructions?.trim() ? <span className="su-clip">{pentest.standing_instructions}</span> : dim("None")}
          </Row>
        </dl>
      ))}

      {group("limits", "Limits", ["max_agents", "max_spawn_depth", "max_concurrent", "spawn_delay_s", "token_budget", "agent_token_budget", "time_budget_min", "max_turns", "helper_max_active", "helper_max_total", "helper_max_steps", "helper_token_budget", "noise_profile"], (
        limits.length ? (
          <dl className="su-kvs">
            {limits.map(([label, field, value]) => (
              <Row key={field} label={label} fields={[field]} highlighted={highlighted} mono>{value}</Row>
            ))}
          </dl>
        ) : (
          <p className="su-quiet">No limits set.</p>
        )
      ))}

      {group("isolation", "Isolation", ["sandbox", "sandbox_image", "sandbox_network", "sandbox_strict", "sandbox_readonly_root", "sandbox_full_control"], (
        <dl className="su-kvs">
          <Row label="Sandbox" fields={["sandbox"]} highlighted={highlighted}>{pentest.sandbox === "docker" ? "Docker" : "Host"}</Row>
          {pentest.sandbox === "docker" && (
            <>
              <Row label="Image" fields={["sandbox_image"]} highlighted={highlighted} mono>{pentest.sandbox_image || DEFAULT_SANDBOX_IMAGE}</Row>
              <Row label="Network" fields={["sandbox_network"]} highlighted={highlighted} mono>{pentest.sandbox_network || "bridge"}</Row>
              <Row label="Strict" fields={["sandbox_strict"]} highlighted={highlighted}>{pentest.sandbox_strict ? "On" : "Off"}</Row>
              <Row label="Full control" fields={["sandbox_full_control"]} highlighted={highlighted}>
                {pentest.sandbox_full_control ? "On (agents run as root in the container)" : "Off"}
              </Row>
            </>
          )}
        </dl>
      ))}

      {group("target", "Managed target", ["target_start_cmd", "target_stop_cmd", "target_cwd", "target_health_url", "target_health_tcp", "target_ready_timeout", "target_env"], (
        pentest.target_start_cmd?.trim() ? (
          <dl className="su-kvs">
            <Row label="Start command" fields={["target_start_cmd", "target_cwd"]} highlighted={highlighted} mono>{pentest.target_start_cmd}</Row>
            <Row label="Health check" fields={["target_health_url", "target_health_tcp", "target_ready_timeout"]} highlighted={highlighted} mono={!!health}>
              {health || dim("None")}
            </Row>
          </dl>
        ) : (
          <p className="su-quiet">Not configured. You run the target yourself.</p>
        )
      ))}
    </div>
  );
}
