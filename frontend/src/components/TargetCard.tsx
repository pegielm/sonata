import { useCallback, useEffect, useId, useLayoutEffect, useRef, useState, type ReactNode } from "react";
import type { Pentest, SandboxBackends, SandboxIsolation, TargetState, TargetStatus } from "../types";
import { loadSandboxBackends, loadTarget, restartTarget, startTarget, stopTarget, type PentestInput } from "../ws";
import { useConfig } from "../store";
import { AgentShells } from "./AgentShells";
import { claudeDockerHint } from "../claudeToken";
import { useVisibleInterval } from "../hooks/useVisibleInterval";
import { Icon } from "./icons";
import { Badge, Button, IconButton, Segmented, type Tone } from "./ui/Primitives";

// ---------------------------------------------------------------------------------------------------------
// Environment variables: a KEY=VALUE textarea, one per line.
// ---------------------------------------------------------------------------------------------------------

const ENV_KEY = /^[A-Za-z_][A-Za-z0-9_]*$/;

/** Parse a KEY=VALUE block. Blank lines and `#` comments are skipped; the value is everything after the
 *  first `=`, kept verbatim. Errors name the LINE only — a value is never echoed back. */
export function parseEnv(text: string): { env: Record<string, string>; errors: string[] } {
  const env: Record<string, string> = {};
  const errors: string[] = [];
  text.split(/\r?\n/).forEach((raw, index) => {
    const line = raw.trim();
    if (!line || line.startsWith("#")) return;
    const eq = raw.indexOf("=");
    if (eq < 0) {
      errors.push(`Line ${index + 1}: expected KEY=VALUE.`);
      return;
    }
    const key = raw.slice(0, eq).trim();
    if (!ENV_KEY.test(key)) {
      errors.push(`Line ${index + 1}: the name may only contain letters, digits and underscores, and cannot start with a digit.`);
      return;
    }
    if (Object.prototype.hasOwnProperty.call(env, key)) {
      errors.push(`Line ${index + 1}: ${key} is set more than once.`);
      return;
    }
    env[key] = raw.slice(eq + 1);
  });
  return { env, errors };
}

/** The inverse of parseEnv: one KEY=VALUE per line, in insertion order. */
export function serializeEnv(env: Record<string, string> | null | undefined): string {
  return Object.entries(env ?? {})
    .map(([key, value]) => `${key}=${value}`)
    .join("\n");
}

// ---------------------------------------------------------------------------------------------------------
// The "Managed target" + "Isolation" form state shared by the create modal and the pentest settings.
// ---------------------------------------------------------------------------------------------------------

export const DEFAULT_SANDBOX_IMAGE = "kalilinux/kali-rolling";
export const READY_TIMEOUT_MIN = 1;
export const READY_TIMEOUT_MAX = 600;

export type HealthKind = "none" | "http" | "tcp";
export interface RuntimeForm {
  startCmd: string;
  stopCmd: string;
  cwd: string;
  healthKind: HealthKind;
  healthUrl: string;
  healthTcp: string;
  timeout: string; // kept as typed; blank = backend default
  env: string; // KEY=VALUE lines
  sandbox: "off" | "docker";
  image: string;
  network: "bridge" | "none" | "host";
  fullControl: boolean; // Docker only: agents run as root inside the container (opt-in, lowers safety)
}
export type RuntimeErrors = Partial<Record<"healthUrl" | "healthTcp" | "timeout" | "env", string>>;

export function runtimeFormFrom(p?: Partial<Pentest> | null): RuntimeForm {
  return {
    startCmd: p?.target_start_cmd ?? "",
    stopCmd: p?.target_stop_cmd ?? "",
    cwd: p?.target_cwd ?? "",
    healthKind: p?.target_health_url ? "http" : p?.target_health_tcp ? "tcp" : "none",
    healthUrl: p?.target_health_url ?? "",
    healthTcp: p?.target_health_tcp ?? "",
    timeout: p?.target_ready_timeout != null ? String(p.target_ready_timeout) : "",
    env: serializeEnv(p?.target_env),
    sandbox: p?.sandbox === "docker" ? "docker" : "off",
    image: p?.sandbox_image ?? "",
    network: p?.sandbox_network ?? "bridge",
    fullControl: !!p?.sandbox_full_control,
  };
}

/** `host:port` — a hostname, IPv4 address or bracketed IPv6 address, and a port in 1–65535. */
export function isHostPort(value: string): boolean {
  const m = /^(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9._-]+):(\d{1,5})$/.exec(value.trim());
  if (!m) return false;
  const port = Number(m[2]);
  return port >= 1 && port <= 65535;
}

export function validateRuntimeForm(f: RuntimeForm): RuntimeErrors {
  const errors: RuntimeErrors = {};
  if (f.healthKind === "http") {
    const url = f.healthUrl.trim();
    if (!url) errors.healthUrl = "Enter the URL to check, or choose None.";
    else if (!/^https?:\/\/[^\s/]+/i.test(url)) errors.healthUrl = "Enter a full URL starting with http:// or https://.";
  }
  if (f.healthKind === "tcp") {
    const tcp = f.healthTcp.trim();
    if (!tcp) errors.healthTcp = "Enter host:port, or choose None.";
    else if (!isHostPort(tcp)) errors.healthTcp = "Use host:port, for example 127.0.0.1:8080.";
  }
  const timeout = f.timeout.trim();
  if (timeout) {
    const n = Number(timeout);
    if (!Number.isFinite(n) || n < READY_TIMEOUT_MIN || n > READY_TIMEOUT_MAX) {
      errors.timeout = `Enter a number of seconds from ${READY_TIMEOUT_MIN} to ${READY_TIMEOUT_MAX}.`;
    }
  }
  const env = parseEnv(f.env);
  if (env.errors.length) errors.env = env.errors.join(" ");
  return errors;
}

type RuntimeKey =
  | "sandbox" | "sandbox_image" | "sandbox_network" | "sandbox_full_control" | "target_start_cmd" | "target_stop_cmd" | "target_cwd"
  | "target_health_url" | "target_health_tcp" | "target_ready_timeout" | "target_env";

export type RuntimePayload = { [K in RuntimeKey]: NonNullable<PentestInput[K]> | undefined };

/** The pentest fields this form owns. EVERY key is present — undefined means "clear it" — so merging the
 *  result into a pentest update can never leave a stale value behind. Call after validateRuntimeForm. */
export function runtimeFormPayload(f: RuntimeForm): RuntimePayload {
  const text = (s: string) => s.trim() || undefined;
  const { env } = parseEnv(f.env);
  const timeout = f.timeout.trim() ? Number(f.timeout) : undefined;
  return {
    sandbox: f.sandbox,
    sandbox_image: text(f.image),
    sandbox_network: f.network,
    // Full control only means something in the container; leaving Docker turns it off (a tightening).
    sandbox_full_control: f.sandbox === "docker" && f.fullControl,
    target_start_cmd: text(f.startCmd),
    target_stop_cmd: text(f.stopCmd),
    target_cwd: text(f.cwd),
    target_health_url: f.healthKind === "http" ? text(f.healthUrl) : undefined,
    target_health_tcp: f.healthKind === "tcp" ? text(f.healthTcp) : undefined,
    target_ready_timeout: timeout !== undefined && Number.isFinite(timeout) ? timeout : undefined,
    target_env: Object.keys(env).length ? env : undefined,
  };
}

export type RuntimeGroup = "target" | "isolation";

/** The isolation choices the backend offers (Host / Docker, each with availability). null while loading or when
 *  the backend is too old to say; then both choices stay selectable and the backend's own checks decide. */
export function useSandboxBackends(): SandboxBackends | null {
  const [backends, setBackends] = useState<SandboxBackends | null>(null);
  useEffect(() => {
    let live = true;
    void loadSandboxBackends().then((b) => {
      if (live) setBackends(b);
    });
    return () => {
      live = false;
    };
  }, []);
  return backends;
}

/** Label + availability of one isolation choice. */
export function isolationOption(backends: SandboxBackends | null, id: "off" | "docker") {
  const b = backends?.backends.find((x) => x.id === id);
  const label = id === "off" ? "Host" : "Docker";
  if (!b || b.available) return { value: id, label, disabled: false, title: undefined as string | undefined };
  return { value: id, label, disabled: true, title: `Unavailable: ${b.reason || "not available on this machine"}` };
}

/** Operator-facing name of an isolation level (GET /api/sandbox/backends `isolation`). */
export function isolationLevelText(iso: SandboxIsolation | null | undefined): string {
  switch (iso?.full_control_level) {
    case "gvisor":
      return "gVisor";
    case "rootless":
      return "rootless Docker";
    case "userns":
      return "user-namespace remap";
    case "standard":
      return "standard";
    default:
      return "unknown";
  }
}

/** The opt-in "full control inside the container" toggle, its warning and the detected isolation level. */
export function FullControlField({
  id,
  checked,
  network,
  isolation,
  onChange,
}: {
  id: string;
  checked: boolean;
  network: "bridge" | "none" | "host";
  isolation: SandboxIsolation | null;
  onChange: (on: boolean) => void;
}) {
  const level = isolationLevelText(isolation);
  return (
    <div className="field">
      <label className="check-row" htmlFor={id}>
        <input id={id} type="checkbox" checked={checked} onChange={(e) => onChange(e.target.checked)} />
        <span>Full control inside container (agents run as root, can install tools)</span>
      </label>
      <span className="field-hint" role="note">
        Isolation: <strong>{level}</strong>
        {checked
          ? ". Agents run as root in the container and their in-container commands are approved automatically. " +
            "Scope, the backend's own address and your credentials stay protected."
          : ". Off by default: agents run as an unprivileged user."}
      </span>
      {checked && network === "host" && (
        <span className="field-hint" role="alert">Full control cannot use the host network. Choose Bridge or None.</span>
      )}
      {checked && isolation?.full_control_level === "standard" && (
        <span className="field-hint" role="alert">
          {isolation.warning || "Container root is host root if a kernel or runtime escape exists. Consider rootless Docker or gVisor."}
        </span>
      )}
    </div>
  );
}

/** One collapsible settings group (`tg-group`). Shared with PentestPolicyFields. */
export function Group({
  id,
  title,
  summary,
  open,
  onToggle,
  children,
}: {
  id: string;
  title: string;
  summary: string;
  open: boolean;
  onToggle: () => void;
  children: ReactNode;
}) {
  return (
    <div className={`tg-group${open ? " open" : ""}`}>
      <button type="button" className="tg-group-head" aria-expanded={open} aria-controls={id} onClick={onToggle}>
        <Icon name={open ? "chevron-down" : "chevron-right"} size={13} />
        <span className="tg-group-title">{title}</span>
        <span className="tg-group-summary">{summary}</span>
      </button>
      {open && <div className="tg-group-body" id={id}>{children}</div>}
    </div>
  );
}

export function FieldError({ id, message }: { id: string; message?: string }) {
  if (!message) return null;
  return <span className="ui-field-hint error" id={id} role="alert">{message}</span>;
}

/** Two collapsible groups — "Managed target" and "Isolation" — both closed until asked for. A group with a
 *  field error opens itself. `reveal` opens (and scrolls to) a group on demand; bump `n` to re-trigger.
 *  `isolationExtra` is rendered inside the Isolation group while Docker is selected; `children` are further
 *  groups appended to the same list (see PentestPolicyFields). */
export function RuntimeFields({
  form,
  onChange,
  errors = {},
  reveal,
  isolationExtra,
  claudeSeats = true,
  children,
}: {
  form: RuntimeForm;
  onChange: (patch: Partial<RuntimeForm>) => void;
  errors?: RuntimeErrors;
  reveal?: { group: RuntimeGroup; n: number } | null;
  isolationExtra?: ReactNode;
  /** The roster runs Claude seats (shows the Docker token hint when no token is set). */
  claudeSeats?: boolean;
  children?: ReactNode;
}) {
  const uid = useId();
  const id = (name: string) => `${uid}-${name}`;
  const [open, setOpen] = useState<Record<RuntimeGroup, boolean>>({ target: false, isolation: false });
  const targetRef = useRef<HTMLDivElement>(null);
  const isolationRef = useRef<HTMLDivElement>(null);
  const hasTargetError = Object.values(errors).some(Boolean);

  useEffect(() => {
    if (hasTargetError) setOpen((o) => (o.target ? o : { ...o, target: true }));
  }, [hasTargetError, errors]);

  const revealGroup = reveal?.group;
  const revealN = reveal?.n;
  useEffect(() => {
    if (!revealGroup) return;
    setOpen((o) => ({ ...o, [revealGroup]: true }));
    const el = (revealGroup === "target" ? targetRef : isolationRef).current;
    // Wait a frame so the group body exists (and the enclosing section has opened) before scrolling.
    const frame = requestAnimationFrame(() => {
      el?.scrollIntoView?.({ block: "nearest", behavior: "smooth" });
      el?.querySelector<HTMLElement>("input, textarea")?.focus({ preventScroll: true });
    });
    return () => cancelAnimationFrame(frame);
  }, [revealGroup, revealN]);

  const invalid = (key: keyof RuntimeErrors) => (errors[key] ? "ui-input--error" : undefined);
  const describe = (key: keyof RuntimeErrors, hint?: string) =>
    [errors[key] ? id(`${key}-err`) : null, hint ?? null].filter(Boolean).join(" ") || undefined;

  const envCount = Object.keys(parseEnv(form.env).env).length;
  const targetSummary = form.startCmd.trim()
    ? [
        form.healthKind === "http" ? "HTTP health check" : form.healthKind === "tcp" ? "TCP health check" : "No health check",
        envCount ? `${envCount} environment ${envCount === 1 ? "variable" : "variables"}` : null,
      ].filter(Boolean).join(" · ")
    : "Not configured";
  const isolationSummary =
    form.sandbox === "docker"
      ? `Docker · ${form.image.trim() || DEFAULT_SANDBOX_IMAGE} · ${form.network} network${form.fullControl ? " · full control" : ""}`
      : "Host";
  const backends = useSandboxBackends();
  const { settings } = useConfig();
  const dockerOpt = isolationOption(backends, "docker");
  const isWindows = backends?.host_os === "windows";
  const claudeHint = claudeDockerHint(backends, settings.claude, claudeSeats);

  return (
    <div className="tg-groups">
      <div ref={targetRef}>
        <Group
          id={id("target")}
          title="Managed target"
          summary={targetSummary}
          open={open.target}
          onToggle={() => setOpen((o) => ({ ...o, target: !o.target }))}
        >
          <p className="tg-help">
            Sonata can start, health-check and stop the application under test, so validators always have a live
            endpoint. Leave the start command blank if you run the target yourself.
          </p>
          <div className="field">
            <label htmlFor={id("start")}>Start command</label>
            <input
              id={id("start")}
              className="mono"
              value={form.startCmd}
              spellCheck={false}
              autoComplete="off"
              placeholder="docker compose up"
              onChange={(e) => onChange({ startCmd: e.target.value })}
            />
            <span className="field-hint">A foreground command; the target counts as running while it runs.</span>
          </div>
          <div className="field-row">
            <div className="field">
              <label htmlFor={id("stop")}>Stop command <span className="tg-opt">Optional</span></label>
              <input
                id={id("stop")}
                className="mono"
                value={form.stopCmd}
                spellCheck={false}
                autoComplete="off"
                placeholder="docker compose down"
                onChange={(e) => onChange({ stopCmd: e.target.value })}
              />
              <span className="field-hint">Without one, the process tree is killed.</span>
            </div>
            <div className="field">
              <label htmlFor={id("cwd")}>Working directory <span className="tg-opt">Optional</span></label>
              <input
                id={id("cwd")}
                className="mono"
                value={form.cwd}
                spellCheck={false}
                autoComplete="off"
                placeholder="Defaults to the pentest working directory"
                onChange={(e) => onChange({ cwd: e.target.value })}
              />
            </div>
          </div>
          <div className="field">
            <label id={id("health-label")}>Health check</label>
            <div className="tg-health">
              <Segmented<HealthKind>
                label="Health check"
                value={form.healthKind}
                onChange={(healthKind) => onChange({ healthKind })}
                options={[
                  { value: "none", label: "None" },
                  { value: "http", label: "HTTP URL" },
                  { value: "tcp", label: "TCP host:port" },
                ]}
              />
              {form.healthKind === "http" && (
                <input
                  className={["mono", invalid("healthUrl")].filter(Boolean).join(" ")}
                  aria-label="Health check URL"
                  aria-invalid={!!errors.healthUrl}
                  aria-describedby={describe("healthUrl")}
                  value={form.healthUrl}
                  spellCheck={false}
                  autoComplete="off"
                  placeholder="http://127.0.0.1:8080/health"
                  onChange={(e) => onChange({ healthUrl: e.target.value })}
                />
              )}
              {form.healthKind === "tcp" && (
                <input
                  className={["mono", invalid("healthTcp")].filter(Boolean).join(" ")}
                  aria-label="Health check host and port"
                  aria-invalid={!!errors.healthTcp}
                  aria-describedby={describe("healthTcp")}
                  value={form.healthTcp}
                  spellCheck={false}
                  autoComplete="off"
                  placeholder="127.0.0.1:8080"
                  onChange={(e) => onChange({ healthTcp: e.target.value })}
                />
              )}
            </div>
            <FieldError id={id("healthUrl-err")} message={form.healthKind === "http" ? errors.healthUrl : undefined} />
            <FieldError id={id("healthTcp-err")} message={form.healthKind === "tcp" ? errors.healthTcp : undefined} />
            {!errors.healthUrl && !errors.healthTcp && (
              <span className="field-hint">
                {form.healthKind === "http"
                  ? "Any response with status 200–499 counts as up."
                  : form.healthKind === "tcp"
                    ? "A successful TCP connection counts as up."
                    : "Without a check, the target counts as healthy as soon as the process is running."}
              </span>
            )}
          </div>
          <div className="field tg-field-narrow">
            <label htmlFor={id("timeout")}>Ready timeout (seconds)</label>
            <input
              id={id("timeout")}
              className={invalid("timeout")}
              type="number"
              inputMode="numeric"
              min={READY_TIMEOUT_MIN}
              max={READY_TIMEOUT_MAX}
              aria-invalid={!!errors.timeout}
              aria-describedby={describe("timeout")}
              value={form.timeout}
              placeholder="60"
              onChange={(e) => onChange({ timeout: e.target.value })}
            />
            <FieldError id={id("timeout-err")} message={errors.timeout} />
            {!errors.timeout && <span className="field-hint">How long to wait for the health check after starting.</span>}
          </div>
          <div className="field">
            <label htmlFor={id("env")}>Environment variables <span className="tg-opt">Optional</span></label>
            <textarea
              id={id("env")}
              className={["mono", invalid("env")].filter(Boolean).join(" ")}
              rows={3}
              aria-invalid={!!errors.env}
              aria-describedby={describe("env")}
              value={form.env}
              spellCheck={false}
              autoComplete="off"
              placeholder={"KEY=VALUE\nFLASK_ENV=development"}
              onChange={(e) => onChange({ env: e.target.value })}
            />
            <FieldError id={id("env-err")} message={errors.env} />
            {!errors.env && (
              <span className="field-hint">
                One KEY=VALUE per line, added to the target’s environment. Values are stored with the pentest and
                are not shown on the Overview.
              </span>
            )}
          </div>
        </Group>
      </div>

      <div ref={isolationRef}>
        <Group
          id={id("isolation")}
          title="Isolation"
          summary={isolationSummary}
          open={open.isolation}
          onToggle={() => setOpen((o) => ({ ...o, isolation: !o.isolation }))}
        >
          <div className="field">
            <label>Run agents on</label>
            <div>
              <Segmented<"off" | "docker">
                label="Run agents on"
                value={form.sandbox}
                onChange={(sandbox) => onChange({ sandbox })}
                options={[isolationOption(backends, "off"), dockerOpt]}
              />
            </div>
            {dockerOpt.disabled && (
              <span className="field-hint" role="note">Docker {dockerOpt.title?.replace(/^Unavailable/, "is unavailable")}</span>
            )}
          </div>
          {form.sandbox === "off" && isWindows && <AgentShells settings={settings} compact />}
          {form.sandbox === "docker" && (
            <div className="field-row">
              <div className="field">
                <label htmlFor={id("image")}>Image</label>
                <input
                  id={id("image")}
                  className="mono"
                  value={form.image}
                  spellCheck={false}
                  autoComplete="off"
                  placeholder={DEFAULT_SANDBOX_IMAGE}
                  onChange={(e) => onChange({ image: e.target.value })}
                />
              </div>
              <div className="field">
                <label>Network</label>
                <div>
                  <Segmented<"bridge" | "none" | "host">
                    label="Container network"
                    value={form.network}
                    onChange={(network) => onChange({ network })}
                    options={[
                      { value: "bridge", label: "Bridge" },
                      { value: "none", label: "None" },
                      { value: "host", label: "Host" },
                    ]}
                  />
                </div>
                {form.network === "host" && <span className="field-hint">Host networking works on Linux hosts only.</span>}
              </div>
            </div>
          )}
          {form.sandbox === "docker" && (
            <FullControlField
              id={id("fullcontrol")}
              checked={form.fullControl}
              network={form.network}
              isolation={backends?.isolation ?? null}
              onChange={(fullControl) => onChange({ fullControl })}
            />
          )}
          {form.sandbox === "docker" && claudeHint && (
            <span className="field-hint" role={claudeHint.tone === "error" ? "alert" : "note"}>{claudeHint.text}</span>
          )}
          {form.sandbox === "docker" && isolationExtra}
          <ul className="tg-help tg-help-list">
            <li>Host runs agent commands directly on this machine, in the pentest workspace.</li>
            <li>
              Docker runs agent shell commands, the operator terminal and (when the worker image provides them) the
              Claude, Copilot, Codex and Cursor CLIs in one container per pentest, with only the workspace mounted.
            </li>
            <li>Docker is the engine of the OS sonata runs on. If it is unavailable, commands are refused rather than run on the host.</li>
            <li>
              A managed target runs on the host and is reachable from the container at{" "}
              <code>host.docker.internal</code>.
            </li>
          </ul>
        </Group>
      </div>
      {children}
    </div>
  );
}

// ---------------------------------------------------------------------------------------------------------
// Overview card: live status + start / stop / restart + log tail.
// ---------------------------------------------------------------------------------------------------------

type Action = "start" | "stop" | "restart";
const RUNNING: TargetState[] = ["starting", "healthy", "unhealthy"];
const FAST_POLL_MS = 3000;
const SLOW_POLL_MS = 10000;
const LOG_LINES = 100;

/** "42s" · "3m 05s" · "2h 14m" · "3d 4h". */
export function formatUptime(seconds: number): string {
  const s = Math.max(0, Math.floor(seconds));
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.floor(s / 60)}m ${String(s % 60).padStart(2, "0")}s`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`;
  return `${Math.floor(s / 86400)}d ${Math.floor((s % 86400) / 3600)}h`;
}

/** Badge text + tone for a target state. `pending` is the optimistic state while a request is in flight. */
export function targetBadge(
  status: Pick<TargetStatus, "state" | "exit_code"> | null,
  pending: Action | null = null,
): { tone: Tone; label: string; pulse: boolean } {
  if (pending === "start") return { tone: "accent", label: "Starting…", pulse: true };
  if (pending === "restart") return { tone: "accent", label: "Restarting…", pulse: true };
  if (pending === "stop") return { tone: "neutral", label: "Stopping…", pulse: true };
  switch (status?.state) {
    case "healthy":
      return { tone: "success", label: "Healthy", pulse: false };
    case "starting":
      return { tone: "accent", label: "Starting", pulse: true };
    case "unhealthy":
      return { tone: "warning", label: "Unhealthy", pulse: false };
    case "exited":
      return status.exit_code
        ? { tone: "danger", label: `Exited · code ${status.exit_code}`, pulse: false }
        : { tone: "neutral", label: status.exit_code === 0 ? "Exited · code 0" : "Exited", pulse: false };
    case "stopped":
      return { tone: "neutral", label: "Stopped", pulse: false };
    default:
      return { tone: "neutral", label: "Checking…", pulse: false };
  }
}

/** Mount with `key={pentest.id}`: status, poller and log state belong to one pentest. */
export function TargetCard({ pentest, onConfigure }: { pentest: Pentest; onConfigure: () => void }) {
  const pid = pentest.id;
  const configured = !!pentest.target_start_cmd?.trim();
  const [status, setStatus] = useState<TargetStatus | null>(null);
  const [unreachable, setUnreachable] = useState(false);
  const [pending, setPending] = useState<Action | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [failed, setFailed] = useState<Action | null>(null); // the action whose error is shown (for Retry)
  const [logOpen, setLogOpen] = useState(false);
  const [copied, setCopied] = useState(false);
  const [now, setNow] = useState(() => Date.now());
  const logId = useId();
  const logRef = useRef<HTMLPreElement>(null);
  const stickRef = useRef(true); // keep the log pinned to the bottom until the operator scrolls up
  const epochRef = useRef(0); // bumped by every action so a poll that raced it is discarded

  const refresh = useCallback(async () => {
    const epoch = epochRef.current;
    const next = await loadTarget(pid, LOG_LINES);
    if (epoch !== epochRef.current) return;
    setUnreachable(!next);
    if (next) setStatus(next);
  }, [pid]);

  const state = status?.state;
  const settled = state === "healthy" || state === "stopped" || state === "exited";
  useVisibleInterval(refresh, !configured ? null : settled && !pending ? SLOW_POLL_MS : FAST_POLL_MS);

  const running = !!state && RUNNING.includes(state);
  useVisibleInterval(() => setNow(Date.now()), configured && running ? 1000 : null, { immediate: false });

  async function act(action: Action) {
    if (pending) return;
    epochRef.current += 1;
    setPending(action);
    setError(null);
    setFailed(null);
    const result = await (action === "start" ? startTarget : action === "stop" ? stopTarget : restartTarget)(pid);
    epochRef.current += 1;
    setPending(null);
    setNow(Date.now());
    if (result.ok) {
      setStatus(result.status);
      setUnreachable(false);
    } else {
      setError(result.error);
      setFailed(action);
    }
  }

  const log = status?.log ?? [];
  const logText = log.join("\n");
  useLayoutEffect(() => {
    const el = logRef.current;
    if (el && stickRef.current) el.scrollTop = el.scrollHeight;
  }, [logText, logOpen]);

  async function copyLog() {
    try {
      await navigator.clipboard.writeText(logText);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      setError("Could not copy the log to the clipboard.");
    }
  }

  if (!configured) {
    return (
      <section className="tg-card tg-card--empty" aria-label="Managed target">
        <Icon name="target" size={14} />
        <p className="tg-empty-text">
          <b>No managed target.</b> Configure a start command so validators always have a live endpoint.
        </p>
        <Button size="sm" onClick={onConfigure}>Configure</Button>
      </section>
    );
  }

  const badge = targetBadge(status, pending);
  const health = status?.health;
  const endpoint =
    health && health.kind !== "none" && health.target
      ? health.target
      : pentest.target_health_url || pentest.target_health_tcp || null;
  const uptime = running && status?.started_at ? formatUptime(now / 1000 - status.started_at) : null;
  const busy = pending !== null;
  const canStart = !!status && !running && !busy;
  const canStop = running && !busy;

  return (
    <section className="tg-card" aria-label="Managed target">
      <div className="tg-head">
        <div className="tg-ident">
          <h2 className="tg-title"><Icon name="target" size={14} /> Managed target</h2>
          <Badge tone={badge.tone} dot className={badge.pulse ? "tg-pulse" : undefined} role="status" aria-live="polite">
            {badge.label}
          </Badge>
        </div>
        <div className="tg-actions">
          <Button
            size="sm"
            variant={canStart ? "primary" : "secondary"}
            icon="play"
            disabled={!canStart}
            onClick={() => act("start")}
          >
            {pending === "start" ? "Starting…" : "Start"}
          </Button>
          <Button size="sm" icon="stop" disabled={!canStop} onClick={() => act("stop")}>
            {pending === "stop" ? "Stopping…" : "Stop"}
          </Button>
          <Button size="sm" icon="refresh" disabled={!canStop} onClick={() => act("restart")}>
            {pending === "restart" ? "Restarting…" : "Restart"}
          </Button>
          <IconButton className="ov-icon-btn" icon="settings" label="Configure managed target" onClick={onConfigure} />
        </div>
      </div>

      <dl className="tg-meta">
        <div>
          <dt>Health check</dt>
          <dd className={endpoint ? "mono" : "dim"} title={endpoint ?? undefined}>{endpoint ?? "None"}</dd>
        </div>
        <div>
          <dt>Uptime</dt>
          <dd className={uptime ? undefined : "dim"}>{uptime ?? "Not running"}</dd>
        </div>
        <div className="tg-meta-cmd">
          <dt>Start command</dt>
          <dd className="mono" title={pentest.target_start_cmd ?? undefined}>{pentest.target_start_cmd}</dd>
        </div>
      </dl>

      {state === "unhealthy" && health?.last_error && !busy && (
        <p className="tg-note tg-note--warn"><Icon name="warning" size={13} /> Health check failing: {health.last_error}</p>
      )}
      {error && (
        <p className="tg-note tg-note--err" role="alert">
          <Icon name="warning" size={13} /> {error}
          {failed && (
            <Button size="sm" variant="ghost" icon="refresh" disabled={!!pending} onClick={() => void act(failed)}>Retry</Button>
          )}
        </p>
      )}
      {unreachable && !error && (
        <p className="tg-note">Target status is unavailable. Retrying while this view is open.</p>
      )}

      <div className="tg-log">
        <div className="tg-log-head">
          <button
            type="button"
            className="ov-disclosure tg-log-toggle"
            aria-expanded={logOpen}
            aria-controls={logId}
            onClick={() => {
              stickRef.current = true;
              setLogOpen((v) => !v);
            }}
          >
            <Icon name={logOpen ? "chevron-down" : "chevron-right"} size={13} />
            Log
            <span className="tg-log-count">
              {log.length === 0 ? "Empty" : log.length >= LOG_LINES ? `Last ${LOG_LINES} lines` : `${log.length} ${log.length === 1 ? "line" : "lines"}`}
            </span>
          </button>
          {logOpen && (
            <Button size="sm" variant="ghost" icon={copied ? "check" : "copy"} disabled={log.length === 0} onClick={copyLog}>
              {copied ? "Copied" : "Copy"}
            </Button>
          )}
        </div>
        {logOpen && (
          <pre
            id={logId}
            ref={logRef}
            className="tg-log-body"
            tabIndex={0}
            aria-label="Target log"
            onScroll={(e) => {
              const el = e.currentTarget;
              stickRef.current = el.scrollHeight - el.scrollTop - el.clientHeight < 24;
            }}
          >
            {log.length ? logText : "No output yet."}
          </pre>
        )}
        {logOpen && status?.log_path && (
          <div className="tg-log-path mono" title={status.log_path}>{status.log_path}</div>
        )}
      </div>
    </section>
  );
}
