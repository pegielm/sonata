import { useId, useRef, useState } from "react";
import type { Pentest, PentestAgent, Session } from "../types";
import { spawnFromAgent, setRoster, savePreset, updatePreset, loadLoot, useLoot } from "../ws";
import { store, useConfig, useData, useFindings } from "../store";
import { useVisibleInterval } from "../hooks/useVisibleInterval";
import { prompt, confirm, toast } from "../toast";
import type { PreflightCheck } from "../preflight";
import { PreflightBlockDialog, PreflightCard } from "./PreflightChecks";
import { shortModel, keyFor, modelsForKey, runtimeAndProvider } from "../models";
import { AgentConfigModal, type AgentConfigValues } from "./AgentConfigModal";
import { ConfigTestModal } from "./ConfigTestModal";
import { PentestSettingsView } from "./PentestSettingsView";
import { TargetCard } from "./TargetCard";
import { UsageCard } from "./UsageCard";
import { CoverageCard } from "./CoverageCard";
import { SandboxLine } from "./AutonomyControl";
import { RunControls } from "./RunControls";
import { KIND_META, KIND_ORDER, lootKindCounts } from "../loot";
import { pipelineStages } from "./pipeline";
import { Icon } from "./icons";
import { Badge, Button, IconButton, type Tone } from "./ui/Primitives";

const genId = () => Math.random().toString(36).slice(2, 10);

const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;
const MODE_LABEL: Record<string, string> = { pentest: "Pentest", ctf: "CTF", bugbounty: "Bug bounty" };
const STATUS_LABEL: Record<string, string> = {
  running: "Running",
  waiting_user: "Waiting on you",
  idle: "Idle",
  paused: "Paused",
  done: "Done",
  error: "Error",
  stopped: "Stopped",
};
const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

// What the sessions say about one pipeline stage — counted from real session status, nothing inferred.
function stageStatus(sessions: Session[], roles: string[]) {
  const mine = sessions.filter((s) => s.role && roles.includes(s.role));
  const n = (status: string) => mine.filter((s) => s.status === status).length;
  return { total: mine.length, running: n("running"), waiting: n("waiting_user"), done: n("done"), error: n("error") };
}

function StageBadge({ st, configured }: { st: ReturnType<typeof stageStatus>; configured: boolean }) {
  const parts = [
    st.running && `${st.running} running`,
    st.waiting && `${st.waiting} waiting on you`,
    st.done && `${st.done} done`,
    st.error && `${st.error} error`,
  ].filter(Boolean) as string[];
  let tone: Tone = "neutral";
  let text = configured ? "Not started" : "Not configured";
  if (st.waiting) [tone, text] = ["warning", `${st.waiting} waiting`];
  else if (st.running) [tone, text] = ["accent", `${st.running} running`];
  else if (st.error) [tone, text] = ["danger", plural(st.error, "error")];
  else if (st.done) [tone, text] = ["success", `${st.done} done`];
  else if (st.total) text = plural(st.total, "agent");
  return (
    <Badge tone={tone} dot={st.running > 0 || st.waiting > 0} title={parts.length ? parts.join(" · ") : text}>
      {text}
    </Badge>
  );
}

function AgentRow({
  a,
  launch,
  runtimes,
  mcpServers,
  onPatch,
  onEdit,
  onRemove,
  onLaunch,
}: {
  a: PentestAgent;
  onLaunch: (a: PentestAgent) => void;
  launch: boolean;
  runtimes: ReturnType<typeof useConfig>["runtimes"];
  mcpServers: ReturnType<typeof useConfig>["mcpServers"];
  onPatch: (id: string, patch: Partial<PentestAgent>) => void;
  onEdit: (a: PentestAgent) => void;
  onRemove: (id: string) => void;
}) {
  // Two dependent dropdowns: provider (runtime) THEN model filtered to that provider — so a seat
  // can't be given a model from another provider. Changing the provider drops an incompatible model.
  const pkey = keyFor(a.runtime ?? "claude", a.provider_id, runtimes);
  const pmodels = modelsForKey(pkey, runtimes);
  const showRole = !!a.role && a.role !== a.name;
  return (
    <div className="ov-agent">
      <div className="ov-agent-top">
        <div className="ov-agent-id">
          <span className="ov-agent-name" title={a.name}>{a.name}</span>
          {showRole && <span className="ov-agent-role" title={`Role: ${a.role}`}>{a.role}</span>}
        </div>
        <div className="ov-agent-actions">
          {launch && (
            <Button size="sm" variant="secondary" icon="play" onClick={() => onLaunch(a)} title={`Launch ${a.name}`}>
              Launch
            </Button>
          )}
          <IconButton className="ov-icon-btn" icon="edit" label={`Edit ${a.name}`} onClick={() => onEdit(a)} />
          <IconButton className="ov-icon-btn" icon="trash" label={`Remove ${a.name}`} onClick={() => onRemove(a.id)} />
        </div>
      </div>
      <div className="ov-agent-selects">
        <select
          className="ov-select"
          value={pkey}
          aria-label={`Provider for ${a.name}`}
          title="Provider / runtime for this agent"
          onChange={(e) => {
            const { runtime, provider_id } = runtimeAndProvider(e.target.value, runtimes);
            const keep = a.model && modelsForKey(e.target.value, runtimes).includes(a.model) ? a.model : undefined;
            onPatch(a.id, { runtime, provider_id, model: keep });
          }}
        >
          {(runtimes.length ? runtimes : [{ key: "claude", label: "Claude Code" }]).map((r) => (
            <option key={r.key} value={r.key}>
              {r.label}
            </option>
          ))}
        </select>
        <select
          className="ov-select ov-select--mono"
          value={a.model ?? ""}
          aria-label={`Model for ${a.name}`}
          title="Model for this agent"
          onChange={(e) => onPatch(a.id, { model: e.target.value || undefined })}
        >
          <option value="">Default model</option>
          {pmodels.map((m) => (
            <option key={m} value={m}>
              {shortModel(m)}
            </option>
          ))}
        </select>
      </div>
      {(a.system_prompt || (a.mcp_ids && a.mcp_ids.length > 0) || a.reasoning_effort) && (
        <div className="ov-agent-flags">
          {a.system_prompt ? <Badge title="A custom prompt is set for this agent">Custom prompt</Badge> : null}
          {a.mcp_ids && a.mcp_ids.length > 0 ? (
            <Badge tone="info" title={`MCP: ${a.mcp_ids.map((id) => mcpServers.find((m) => m.id === id)?.name ?? id).join(", ")}`}>
              MCP · {a.mcp_ids.length}
            </Badge>
          ) : null}
          {a.reasoning_effort ? (
            <Badge title={`Reasoning effort: ${a.reasoning_effort}`}>
              {a.reasoning_effort[0].toUpperCase() + a.reasoning_effort.slice(1)} effort
            </Badge>
          ) : null}
        </div>
      )}
    </div>
  );
}

export function DashboardView({ pentest, sessions }: { pentest: Pentest; sessions: Session[] }) {
  const { runtimes, presets, mcpServers } = useConfig();
  const { byPentest: findingsByPentest } = useFindings();
  const { byPentest: dataByPentest } = useData();
  const lootByPentest = useLoot();
  const stages = pipelineStages(pentest);
  const stageRoles = new Set(stages.flatMap((s) => s.roles));
  const roster: PentestAgent[] = pentest.agents ?? [];
  const ctf = pentest.mode === "ctf";
  const [editAgent, setEditAgent] = useState<Partial<AgentConfigValues> | null>(null);
  const [showSettings, setShowSettings] = useState(false);
  const [showConfigTest, setShowConfigTest] = useState(false);
  // A launch the backend refused (409) because the preflight still reports errors.
  const [launchBlock, setLaunchBlock] = useState<{ agent: PentestAgent; detail: string; checks: PreflightCheck[] } | null>(null);
  const [launching, setLaunching] = useState(false);
  const [openChecks, setOpenChecks] = useState(0); // bumped to expand + scroll to the Preflight card
  async function launchAgent(a: PentestAgent, force = false) {
    if (launching) return;
    setLaunching(true);
    try {
      const res = await spawnFromAgent(a, force);
      if (res.ok) setLaunchBlock(null);
      else if (res.blocked) setLaunchBlock({ agent: a, ...res.blocked });
      else {
        setLaunchBlock(null);
        toast(res.error || `${a.name} could not be launched.`, "error");
      }
    } catch {
      toast(`${a.name} could not be launched.`, "error");
    } finally {
      setLaunching(false);
    }
  }
  const settingsId = useId();
  const settingsRef = useRef<HTMLElement>(null);
  const [revealTarget, setRevealTarget] = useState(0); // bumped to open the "Managed target" settings group
  function configureTarget() {
    setShowSettings(true);
    setRevealTarget((n) => n + 1);
    settingsRef.current?.scrollIntoView?.({ block: "start", behavior: "smooth" });
  }
  const myPresets = presets.filter((p) => !p.mode || p.mode === pentest.mode);

  async function saveAsPreset() {
    const name = await prompt({
      title: "Save pipeline as preset",
      message: "Saves the whole roster (every stage’s agent · model · prompt) so you can reload it later.",
      placeholder: "Preset name…",
      confirmLabel: "Save",
    });
    if (!name?.trim()) return;
    const nm = name.trim();
    // If a preset with this name already exists for this mode, OVERWRITE it in place (the "modify a preset"
    // flow) instead of leaving a stale duplicate. Match on name within the same mode.
    const existing = presets.find((p) => p.name === nm && (p.mode ?? null) === (pentest.mode ?? null));
    if (existing) {
      if (!(await confirm({
        title: "Overwrite preset?",
        message: `A preset named “${nm}” already exists — overwrite it with the current roster?`,
        confirmLabel: "Overwrite",
      }))) return;
      void updatePreset(existing.id, { name: nm, mode: pentest.mode, description: existing.description, agents: roster });
      return;
    }
    savePreset({ name: nm, mode: pentest.mode, agents: roster });
  }
  async function loadPreset(id: string) {
    const p = presets.find((x) => x.id === id);
    if (!p) return;
    if (
      roster.length &&
      !(await confirm({
        title: "Replace roster?",
        message: `Replace the current ${roster.length} agent(s) with preset “${p.name}”?`,
        confirmLabel: "Replace",
        danger: true,
      }))
    )
      return;
    commitRoster((p.agents ?? []).map((a) => ({ ...a, id: genId() }))); // fresh ids = new seats
  }

  const counts: Record<string, number> = { running: 0, waiting_user: 0, done: 0, error: 0 };
  sessions.forEach((s) => (counts[s.status] = (counts[s.status] ?? 0) + 1));
  useVisibleInterval(() => loadLoot(pentest.id), counts.running > 0 ? 15000 : 60000);
  const loot = lootByPentest[pentest.id] ?? [];
  const lootCounts = lootKindCounts(loot);
  const active = sessions.filter(
    (s) => !s.closed && (s.status === "running" || s.status === "waiting_user" || s.status === "idle"),
  );
  const waiting = sessions
    .filter((s) => !s.closed && s.status === "waiting_user")
    .sort((a, b) => (a.pendingSeq ?? 0) - (b.pendingSeq ?? 0));
  const findings = findingsByPentest[pentest.id] ?? [];
  const knowledge = dataByPentest[pentest.id] ?? [];

  // Findings: real severity distribution + validation state.
  const sevCounts = SEVERITIES.map((sv) => ({
    sv,
    n: findings.filter((f) => (SEVERITIES as readonly string[]).includes(f.severity) ? f.severity === sv : sv === "info").length,
  }));
  const validated = findings.filter((f) => f.status === "validated").length;
  const refuted = findings.filter((f) => f.status === "refuted").length;
  const unvalidated = findings.length - validated - refuted;

  // Knowledge: entry count per kind, most common first.
  const kindCounts = [...knowledge.reduce((m, e) => m.set(e.kind, (m.get(e.kind) ?? 0) + 1), new Map<string, number>())]
    .sort((a, b) => b[1] - a[1]);
  const flags = knowledge.filter((e) => e.kind === "flag");
  const flagsVerified = flags.filter((e) => (e.tags ?? []).includes("verified")).length;

  function commitRoster(next: PentestAgent[]) {
    setRoster(pentest.id, next);
  }
  function saveAgent(v: AgentConfigValues) {
    const entry: PentestAgent = { ...v, id: v.id || genId() };
    const exists = roster.some((a) => a.id === entry.id);
    commitRoster(exists ? roster.map((a) => (a.id === entry.id ? entry : a)) : [...roster, entry]);
  }
  function patchAgent(id: string, patch: Partial<PentestAgent>) {
    commitRoster(roster.map((a) => (a.id === id ? { ...a, ...patch } : a)));
  }
  function removeAgent(id: string) {
    commitRoster(roster.filter((a) => a.id !== id));
  }
  function openWaiting() {
    if (waiting[0]) store.focus(waiting[0].id);
    store.setActiveView("agents");
  }

  const other = roster.filter((a) => !a.role || !stageRoles.has(a.role));
  const rowProps = { runtimes, mcpServers, onPatch: patchAgent, onEdit: setEditAgent, onRemove: removeAgent, onLaunch: launchAgent };
  const target = [pentest.target_type && pentest.target_type !== "none" ? pentest.target_type : null, pentest.target_address]
    .filter(Boolean)
    .join(" · ");
  const allTargets = (pentest.targets ?? []).map((t) => t.trim()).filter(Boolean);
  const multiTarget = allTargets.length > 1;

  return (
    <div className="view-pad ov">
      {/* (a) engagement header + run controls */}
      <header className="ov-header">
        <div className="ov-ident">
          <div className="ov-title-row">
            <h1 className="ov-title" title={pentest.name}>{pentest.name}</h1>
            <Badge>{MODE_LABEL[pentest.mode ?? "pentest"] ?? pentest.mode}</Badge>
            {pentest.sandbox === "docker" && (
              <Badge
                tone="info"
                title="Shell commands from OpenAI-compatible agents and the operator terminal run in a Docker container"
              >
                <Icon name="shield" size={11} /> Sandboxed
              </Badge>
            )}
            {pentest.spawn_paused && (
              <Badge tone="warning"><Icon name="pause" size={11} /> Spawning paused</Badge>
            )}
          </div>
          <dl className="ov-meta">
            <div>
              <dt>{ctf ? "Category" : multiTarget ? "Targets" : "Target"}</dt>
              {multiTarget ? (
                <dd className="ov-targets" title={allTargets.join("\n")}>
                  {allTargets.slice(0, 3).map((t) => (
                    <span key={t} className="mono ov-target-chip">{t}</span>
                  ))}
                  {allTargets.length > 3 && <span className="ov-target-more">+{allTargets.length - 3} more</span>}
                </dd>
              ) : (
                <dd title={target || undefined}>{target || "Not set"}</dd>
              )}
            </div>
            <div>
              <dt>Working directory</dt>
              <dd className="mono" title={pentest.working_dir || undefined}>{pentest.working_dir || "Not set"}</dd>
            </div>
          </dl>
          {pentest.sandbox === "docker" && <SandboxLine key={pentest.id} pentest={pentest} />}
        </div>
        <RunControls pentest={pentest} sessions={sessions} active={counts.running > 0} />
      </header>

      {/* (b) KPIs — every number is a live count */}
      <section className="ov-kpis" aria-label="Summary">
        <div className="ov-kpi">
          <div className="ov-kpi-head">
            <span className="ov-kpi-label"><Icon name="agents" size={14} /> Agents</span>
            <span className="ov-kpi-total">{sessions.length}</span>
          </div>
          <dl className="ov-stats">
            <div><dt>Running</dt><dd>{counts.running}</dd></div>
            <div className={counts.waiting_user ? "attn" : undefined}><dt>Waiting on you</dt><dd>{counts.waiting_user}</dd></div>
            <div><dt>Done</dt><dd>{counts.done}</dd></div>
            <div className={counts.error ? "err" : undefined}><dt>Error</dt><dd>{counts.error}</dd></div>
          </dl>
          {waiting.length > 0 ? (
            <Button variant="primary" className="ov-kpi-cta" onClick={openWaiting}>
              {waiting.length === 1 ? "1 agent is waiting on you" : `${waiting.length} agents are waiting on you`}
              <Icon name="chevron-right" size={13} />
            </Button>
          ) : (
            <div className="ov-kpi-foot">
              {sessions.length === 0 ? "No agents launched yet." : "No agent needs your input."}
            </div>
          )}
        </div>

        {ctf ? (
          <div className="ov-kpi">
            <div className="ov-kpi-head">
              <span className="ov-kpi-label"><Icon name="flag" size={14} /> Flags</span>
              <span className="ov-kpi-total">{flags.length}</span>
            </div>
            <dl className="ov-stats">
              <div><dt>Verified</dt><dd>{flagsVerified}</dd></div>
              <div><dt>Unverified</dt><dd>{flags.length - flagsVerified}</dd></div>
            </dl>
            <div className="ov-kpi-foot">
              {flags.length === 0 ? (
                "No flag captured yet."
              ) : (
                <button className="ov-link" onClick={() => store.setActiveView("solution")}>View solution</button>
              )}
            </div>
          </div>
        ) : (
          <div className="ov-kpi">
            <div className="ov-kpi-head">
              <span className="ov-kpi-label"><Icon name="shield" size={14} /> Findings</span>
              <span className="ov-kpi-total">{findings.length}</span>
            </div>
            {findings.length > 0 ? (
              <>
                <div
                  className="ov-sevbar"
                  role="img"
                  aria-label={`Findings by severity: ${sevCounts.map(({ sv, n }) => `${n} ${sv}`).join(", ")}`}
                >
                  {sevCounts.filter(({ n }) => n > 0).map(({ sv, n }) => (
                    <span key={sv} className={`sev-${sv}`} style={{ flexGrow: n }} title={`${n} ${sv}`} />
                  ))}
                </div>
                <ul className="ov-sevlegend">
                  {sevCounts.map(({ sv, n }) => (
                    <li key={sv} className={n === 0 ? "zero" : undefined}>
                      <span className={`ov-sevdot sev-${sv}`} aria-hidden />
                      <b>{n}</b> {sv[0].toUpperCase() + sv.slice(1)}
                    </li>
                  ))}
                </ul>
                <div className="ov-kpi-foot">
                  <span>
                    {validated} validated · {unvalidated} not validated
                    {refuted > 0 ? ` · ${refuted} refuted` : ""}
                  </span>
                  <button className="ov-link" onClick={() => store.setActiveView("vulns")}>View findings</button>
                </div>
              </>
            ) : (
              <div className="ov-kpi-foot">No findings reported yet.</div>
            )}
          </div>
        )}

        <div className="ov-kpi">
          <div className="ov-kpi-head">
            <span className="ov-kpi-label"><Icon name="database" size={14} /> Knowledge</span>
            <span className="ov-kpi-total">{knowledge.length}</span>
          </div>
          {kindCounts.length > 0 ? (
            <>
              <div className="ov-kinds">
                {kindCounts.slice(0, 8).map(([kind, n]) => (
                  <Badge key={kind}>{kind} <b>{n}</b></Badge>
                ))}
                {kindCounts.length > 8 && <Badge>+{kindCounts.length - 8} more</Badge>}
              </div>
              <div className="ov-kpi-foot">
                <span>{plural(knowledge.length, "entry", "entries")} in {plural(kindCounts.length, "kind")}</span>
                <button className="ov-link" onClick={() => store.setActiveView("data")}>View knowledge</button>
              </div>
            </>
          ) : (
            <div className="ov-kpi-foot">Nothing recorded yet. Recon agents fill this in.</div>
          )}
        </div>

        <div className="ov-kpi">
          <div className="ov-kpi-head">
            <span className="ov-kpi-label"><Icon name="folder" size={14} /> Loot</span>
            <span className="ov-kpi-total">{lootCounts.total}</span>
          </div>
          {lootCounts.total > 0 ? (
            <>
              <div className="ov-kinds">
                {KIND_ORDER.filter((k) => lootCounts[k] > 0).map((k) => (
                  <Badge key={k} tone={KIND_META[k].tone}>{KIND_META[k].label} <b>{lootCounts[k]}</b></Badge>
                ))}
              </div>
              {lootCounts.flag > 0 && (
                <p className="ov-loot-flag"><Icon name="flag" size={12} /> {lootCounts.flag === 1 ? "1 flag captured" : `${lootCounts.flag} flags captured`}</p>
              )}
              <div className="ov-kpi-foot">
                <span>Shared across every target</span>
                <button className="ov-link" onClick={() => store.setActiveView("loot")}>View loot</button>
              </div>
            </>
          ) : (
            <div className="ov-kpi-foot">Nothing captured yet. Credentials, secrets and flags appear here.</div>
          )}
        </div>
      </section>

      <section className="ov-kpis us-row" aria-label="Usage and coverage">
        <UsageCard key={`usage-${pentest.id}`} pentestId={pentest.id} active={counts.running > 0} />
        {!ctf && (pentest.working_dir?.trim() || pentest.mode === "bugbounty") && (
          <CoverageCard key={`coverage-${pentest.id}`} pentestId={pentest.id} active={counts.running > 0} />
        )}
      </section>

      <TargetCard key={pentest.id} pentest={pentest} onConfigure={configureTarget} />

      <PreflightCard key={`preflight-${pentest.id}`} pentest={pentest} openSignal={openChecks} />

      {/* (c) pipeline */}
      <section className="ov-section">
        <div className="ov-section-head">
          <div>
            <h2 className="ov-h2">Pipeline</h2>
            <p className="ov-section-hint">
              Models and prompts set here apply to this {ctf ? "challenge" : "pentest"} only. Launch recon; later
              stages are started by the agents{pentest.auto_proceed ? "." : ", after asking you."}
            </p>
          </div>
          <div className="ov-toolbar">
            <select
              className="ov-select"
              defaultValue=""
              aria-label="Load preset"
              title="Load a saved pipeline preset into this roster"
              onChange={(e) => {
                if (e.target.value) loadPreset(e.target.value);
                e.target.value = "";
              }}
            >
              <option value="">Load preset…</option>
              {myPresets.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name} ({(p.agents ?? []).length})
                </option>
              ))}
            </select>
            <Button size="sm" onClick={saveAsPreset} disabled={roster.length === 0} title="Save this whole roster as a reusable preset">
              Save as preset
            </Button>
            <Button
              size="sm"
              icon="check"
              onClick={() => setShowConfigTest(true)}
              disabled={roster.length === 0}
              title="Check every stage's connection and model, and every attached MCP server, before launching"
            >
              Test configuration
            </Button>
            <Button size="sm" icon="plus" onClick={() => store.openSpawn({})} title="Spawn a one-off agent attached to this engagement">
              Spawn agent
            </Button>
          </div>
        </div>

        <div className="ov-pipeline-wrap">
          <ol className="ov-pipeline" style={{ ["--ov-steps" as string]: stages.length }}>
            {stages.map((st, i) => {
              const mine = roster.filter((a) => a.role && st.roles.includes(a.role));
              const status = stageStatus(sessions, st.roles);
              const state = status.running || status.waiting ? "active" : status.done ? "done" : "idle";
              return (
                <li key={st.key} className={`ov-stage ov-stage--${state}`}>
                  <div className="ov-stage-head">
                    <span className="ov-stage-num" aria-hidden>{i + 1}</span>
                    <div className="ov-stage-title">
                      <h3>{st.label}</h3>
                      <p>{st.hint}</p>
                    </div>
                    <StageBadge st={status} configured={mine.length > 0} />
                  </div>
                  <div className="ov-stage-body">
                    {mine.map((a) => (
                      <AgentRow key={a.id} a={a} launch={st.launch} {...rowProps} />
                    ))}
                    <button
                      className="ov-add"
                      title={`Add a ${st.roles[0]} agent`}
                      onClick={() => setEditAgent({ role: st.roles[0], name: st.roles[0] })}
                    >
                      <Icon name="plus" size={12} /> Add agent
                    </button>
                  </div>
                </li>
              );
            })}
          </ol>

          {other.length > 0 && (
            <div className="ov-stage ov-stage--other">
              <div className="ov-stage-head">
                <span className="ov-stage-num" aria-hidden><Icon name="dots" size={12} /></span>
                <div className="ov-stage-title">
                  <h3>Other</h3>
                  <p>Agents with custom roles, outside the pipeline</p>
                </div>
              </div>
              <div className="ov-stage-body">
                {other.map((a) => (
                  <AgentRow key={a.id} a={a} launch {...rowProps} />
                ))}
              </div>
            </div>
          )}
        </div>
      </section>

      <section className="ov-section ov-settings" ref={settingsRef}>
        <button
          className="ov-disclosure"
          aria-expanded={showSettings}
          aria-controls={settingsId}
          onClick={() => {
            setRevealTarget(0);
            setShowSettings((v) => !v);
          }}
          title="Name, target, scope and reset"
        >
          <Icon name={showSettings ? "chevron-down" : "chevron-right"} size={13} />
          {ctf ? "Challenge" : "Pentest"} settings
        </button>
        {showSettings && (
          <div id={settingsId}>
            <PentestSettingsView pentest={pentest} reveal={revealTarget ? { group: "target", n: revealTarget } : null} />
          </div>
        )}
      </section>

      <section className="ov-section">
        <div className="ov-section-head">
          <h2 className="ov-h2">
            Active agents {active.length > 0 && <span className="ov-count">{active.length}</span>}
          </h2>
          <button className="ov-link" onClick={() => store.setActiveView("agents")}>Open agent workspace</button>
        </div>
        {active.length === 0 ? (
          <p className="ov-quiet">No agents are running.</p>
        ) : (
          <ul className="ov-list">
            {active.map((s) => (
              <li key={s.id} className="ov-list-row">
                <span className={`dot ${s.status}`} aria-hidden />
                <span className="ov-list-name" title={s.name}>{s.name}</span>
                {s.role && s.role !== s.name && <span className="ov-agent-role">{s.role}</span>}
                <Badge tone={s.status === "waiting_user" ? "warning" : s.status === "running" ? "accent" : "neutral"}>
                  {STATUS_LABEL[s.status] ?? s.status}
                </Badge>
                <div className="ov-list-actions">
                  <Button
                    size="sm"
                    variant={s.status === "waiting_user" ? "primary" : "secondary"}
                    aria-label={`Open ${s.name}`}
                    onClick={() => {
                      store.focus(s.id);
                      store.setActiveView("agents");
                    }}
                  >
                    Open
                  </Button>
                  <Button size="sm" variant="ghost" aria-label={`Hide ${s.name}`} title="Minimise this agent's window" onClick={() => store.minimize(s.id)}>
                    Hide
                  </Button>
                </div>
              </li>
            ))}
          </ul>
        )}
      </section>

      {editAgent && (
        <AgentConfigModal
          title={editAgent.id ? "Edit agent (this pentest)" : "Add agent to this pentest"}
          initial={editAgent}
          showDescription={false}
          onSave={saveAgent}
          onClose={() => setEditAgent(null)}
        />
      )}

      {showConfigTest && <ConfigTestModal pentest={pentest} onClose={() => setShowConfigTest(false)} />}

      {launchBlock && (
        <PreflightBlockDialog
          title={`${launchBlock.agent.name} was not launched`}
          detail={launchBlock.detail}
          checks={launchBlock.checks}
          forceLabel="Launch anyway"
          busy={launching}
          onOpenChecks={() => {
            setLaunchBlock(null);
            setOpenChecks((n) => n + 1);
          }}
          onForce={() => void launchAgent(launchBlock.agent, true)}
          onClose={() => setLaunchBlock(null)}
        />
      )}
    </div>
  );
}
