import { useCallback, useEffect, useId, useRef, useState } from "react";
import type { Pentest } from "../types";
import {
  VERIFY_AREAS,
  areaLabel,
  groupChecks,
  isLiveCheck,
  summaryChips,
  verifiedLabel,
  type PreflightCheck,
  type PreflightResult,
} from "../preflight";
import { applyPreflightFix, runPreflight, type PreflightOptions } from "../ws";
import { confirm, toast } from "../toast";
import { Icon } from "./icons";
import { Badge, Button, ModalHeader } from "./ui/Primitives";

export type PreflightBusy = "run" | "probe" | "verify" | null;

const LEVEL_LABEL: Record<string, string> = { error: "Error", warn: "Warning", info: "Note", ok: "Passed" };
const levelClass = (level: string) => (level === "error" || level === "warn" || level === "ok" ? level : "info");

export function LevelIcon({ level }: { level: string }) {
  const cls = levelClass(level);
  return (
    <span className={`su-lv su-lv--${cls}`} role="img" aria-label={LEVEL_LABEL[cls]} title={LEVEL_LABEL[cls]}>
      {cls === "info" ? <span aria-hidden>i</span> : <Icon name={cls === "ok" ? "check" : cls === "warn" ? "warning" : "close"} size={11} />}
    </span>
  );
}

// "Verify connections" spends a few tokens and starts the managed target — ask once per page session.
let verifyAcknowledged = false;

export async function confirmProbe(targets?: number): Promise<boolean> {
  return confirm({
    title: "Probe targets?",
    message:
      `This sends one request to each listed target${typeof targets === "number" && targets > 0 ? ` (${targets})` : ""} ` +
      "to check that it is reachable. Only continue if you are allowed to contact them.",
    confirmLabel: "Probe targets",
  });
}

export async function confirmVerify(): Promise<boolean> {
  if (verifyAcknowledged) return true;
  const ok = await confirm({
    title: "Verify connections?",
    message: "This makes one small request to each model connection and starts any configured managed target.",
    confirmLabel: "Verify connections",
  });
  if (ok) verifyAcknowledged = true;
  return ok;
}

/** The preflight checklist: summary chips + actions, then the checks grouped by area (errors first). Purely
 *  presentational — the owner runs the checks and passes the result in. */
export function PreflightChecks({
  result,
  busy = null,
  unavailable = false,
  targets,
  applyingId = null,
  emptyHint = "Checks have not run yet.",
  onRerun,
  onProbe,
  onVerify,
  onApplyFix,
  onFocusField,
}: {
  result: PreflightResult | null;
  busy?: PreflightBusy;
  unavailable?: boolean;
  targets?: number; // how many targets a probe would contact (for the confirm text)
  applyingId?: string | null;
  emptyHint?: string;
  onRerun?: () => void;
  onProbe?: () => void; // called after the operator confirmed
  onVerify?: () => void; // called after the operator confirmed (once per session)
  onApplyFix?: (check: PreflightCheck) => void;
  onFocusField?: (check: PreflightCheck) => void;
}) {
  const groups = result ? groupChecks(result.checks) : [];
  const verified = verifiedLabel(result?.summary);
  const verifying = busy === "verify";
  const hasActions = !!(onRerun || onProbe || onVerify);

  return (
    <div className="su-checks" aria-busy={!!busy}>
      <div className="su-checks-head">
        <div className="su-chips" role="status">
          {result ? (
            summaryChips(result.summary).map((chip) => (
              <Badge key={chip.text} tone={chip.tone}>{chip.text}</Badge>
            ))
          ) : (
            <Badge>{busy ? "Running checks…" : unavailable ? "Checks unavailable" : "Not run"}</Badge>
          )}
          {verified && (
            <Badge tone={verified.verified ? "success" : "neutral"} title="Live verification of model connections, MCP servers, the managed target and the sandbox image">
              {verified.verified && <Icon name="check" size={11} />} {verified.text}
            </Badge>
          )}
        </div>
        {hasActions && (
          <div className="su-checks-actions">
            {onRerun && (
              <Button size="sm" icon="refresh" disabled={!!busy} onClick={onRerun}>
                {busy === "run" ? "Running…" : "Re-run checks"}
              </Button>
            )}
            {onVerify && (
              <Button
                size="sm"
                icon="check"
                disabled={!!busy}
                className={verifying ? "su-busy" : undefined}
                title="Make one small request to each model connection and start any configured managed target"
                onClick={async () => {
                  if (await confirmVerify()) onVerify();
                }}
              >
                {verifying ? "Verifying…" : "Verify connections"}
              </Button>
            )}
            {onProbe && (
              <Button
                size="sm"
                icon="target"
                disabled={!!busy}
                className={busy === "probe" ? "su-busy" : undefined}
                title="Send one request to each listed target to check that it is reachable"
                onClick={async () => {
                  if (await confirmProbe(targets)) onProbe();
                }}
              >
                {busy === "probe" ? "Probing…" : "Probe targets"}
              </Button>
            )}
          </div>
        )}
      </div>

      {verifying && (
        <p className="su-progress" role="status">
          <span className="su-spinner" aria-hidden /> Verifying connections. This can take up to 30 seconds.
        </p>
      )}
      {unavailable && !result && !busy && (
        <p className="su-quiet">The preflight checks are not available on this backend.</p>
      )}
      {!unavailable && !result && !busy && <p className="su-quiet">{emptyHint}</p>}
      {result && result.checks.length === 0 && <p className="su-quiet">No checks were reported.</p>}

      {groups.map((group) => {
        const groupBusy = verifying && VERIFY_AREAS.includes(group.area);
        const counts = [
          group.counts.error && `${group.counts.error} error${group.counts.error === 1 ? "" : "s"}`,
          group.counts.warn && `${group.counts.warn} warning${group.counts.warn === 1 ? "" : "s"}`,
        ].filter(Boolean).join(" · ");
        return (
          <section key={group.area} className={`su-group${groupBusy ? " su-group--busy" : ""}`} aria-label={group.label}>
            <h3 className="su-group-head">
              <LevelIcon level={group.worst} />
              <span className="su-group-name">{group.label}</span>
              {groupBusy && <span className="su-spinner" role="img" aria-label="Verifying" />}
              <span className="su-group-count">{counts || `${group.checks.length} passed`}</span>
            </h3>
            <ul className="su-rows">
              {group.checks.map((check) => (
                <li key={check.id} className={`su-row su-row--${levelClass(check.level)}`}>
                  <LevelIcon level={check.level} />
                  <div className="su-row-copy">
                    <div className="su-row-title">{check.title}</div>
                    {check.detail && <div className="su-row-detail">{check.detail}</div>}
                    {(check.field || check.fix) && (
                      <div className="su-row-foot">
                        {check.field &&
                          (onFocusField ? (
                            <button
                              type="button"
                              className="su-field-link mono"
                              title="Show this setting in the summary"
                              onClick={() => onFocusField(check)}
                            >
                              {check.field}
                            </button>
                          ) : (
                            <span className="su-field mono">{check.field}</span>
                          ))}
                        {check.fix &&
                          (onApplyFix ? (
                            <Button
                              size="sm"
                              disabled={!!busy || applyingId !== null}
                              onClick={() => onApplyFix(check)}
                            >
                              {applyingId === check.id ? "Applying…" : `Apply fix: ${check.fix.label}`}
                            </Button>
                          ) : (
                            <span className="su-fix-text">Suggested fix: {check.fix.label}</span>
                          ))}
                      </div>
                    )}
                  </div>
                </li>
              ))}
            </ul>
          </section>
        );
      })}
    </div>
  );
}

/** Runs the preflight of a STORED pentest and keeps the latest result. A plain re-run never interrupts a
 *  probe / verification that is still in flight, and the live rows of the last verification are kept on
 *  later plain runs for as long as the backend still reports the configuration as verified. */
export function usePreflight(pentestId: string) {
  const [result, setResult] = useState<PreflightResult | null>(null);
  const [busy, setBusy] = useState<PreflightBusy>(null);
  const [unavailable, setUnavailable] = useState(false);
  const [applyingId, setApplyingId] = useState<string | null>(null);
  const seq = useRef(0);
  const heavy = useRef(false); // a probe / verify is running
  const liveRows = useRef<PreflightCheck[]>([]);

  useEffect(() => {
    seq.current++;
    heavy.current = false;
    liveRows.current = [];
    setResult(null);
    setBusy(null);
    setUnavailable(false);
    setApplyingId(null);
  }, [pentestId]);

  const accept = useCallback((r: PreflightResult, verifiedRun: boolean) => {
    if (verifiedRun || r.checks.some(isLiveCheck)) liveRows.current = r.checks.filter(isLiveCheck);
    else if (r.summary.verified === true && liveRows.current.length) r = { ...r, checks: [...r.checks, ...liveRows.current] };
    else liveRows.current = []; // the configuration changed since (or it never passed): the live rows are stale
    setResult(r);
    setUnavailable(false);
    return r;
  }, []);

  const run = useCallback(
    async (options: PreflightOptions = {}): Promise<PreflightResult | null> => {
      const isHeavy = !!(options.probe || options.verify);
      if (!isHeavy && heavy.current) return null;
      const n = ++seq.current;
      if (isHeavy) heavy.current = true;
      setBusy(options.verify ? "verify" : options.probe ? "probe" : "run");
      const r = await runPreflight(pentestId, options);
      if (n !== seq.current) return r;
      if (isHeavy) heavy.current = false;
      setBusy(null);
      if (!r) {
        setUnavailable(true);
        return null;
      }
      return accept(r, !!options.verify);
    },
    [pentestId, accept],
  );

  const applyFix = useCallback(
    async (check: PreflightCheck) => {
      setApplyingId(check.id);
      const res = await applyPreflightFix(pentestId, check.id);
      setApplyingId(null);
      if (!res.ok) {
        toast(`Could not apply the fix: ${res.error}`, "error");
        return false;
      }
      if (res.result) {
        seq.current++;
        accept(res.result, false);
      } else void run();
      return true;
    },
    [pentestId, accept, run],
  );

  /** Replace the shown checks (e.g. with the ones a refused activation returned). */
  const show = useCallback((r: PreflightResult) => {
    seq.current++;
    heavy.current = false;
    setBusy(null);
    accept(r, false);
  }, [accept]);

  return { result, busy, unavailable, applyingId, run, applyFix, show };
}

/** "Preflight" on the Overview of an active pentest: summary chips, expanding to the full checklist. Hidden
 *  entirely when the backend has no preflight endpoint. `openSignal` (bump it) expands and scrolls to it. */
export function PreflightCard({ pentest, openSignal = 0 }: { pentest: Pentest; openSignal?: number }) {
  const { result, busy, unavailable, applyingId, run, applyFix } = usePreflight(pentest.id);
  const [open, setOpen] = useState(false);
  const bodyId = useId();
  const ref = useRef<HTMLElement>(null);

  useEffect(() => {
    void run();
  }, [run]);
  useEffect(() => {
    if (!openSignal) return;
    setOpen(true);
    void run();
    ref.current?.scrollIntoView?.({ block: "start", behavior: "smooth" });
  }, [openSignal, run]);

  if (unavailable && !result) return null;
  const verified = verifiedLabel(result?.summary);
  const targets = (pentest.targets ?? []).filter((t) => t.trim()).length || (pentest.target_address ? 1 : 0);

  return (
    <section className="ov-section su-card" ref={ref} aria-label="Preflight">
      <button className="ov-disclosure su-card-toggle" aria-expanded={open} aria-controls={bodyId} onClick={() => setOpen((v) => !v)}>
        <Icon name={open ? "chevron-down" : "chevron-right"} size={13} />
        Preflight
        <span className="su-chips">
          {result ? (
            summaryChips(result.summary).map((chip) => <Badge key={chip.text} tone={chip.tone}>{chip.text}</Badge>)
          ) : (
            <Badge>{busy ? "Running checks…" : "Not run"}</Badge>
          )}
          {verified && <Badge tone={verified.verified ? "success" : "neutral"}>{verified.text}</Badge>}
        </span>
      </button>
      {open && (
        <div id={bodyId} className="su-card-body">
          <PreflightChecks
            result={result}
            busy={busy}
            unavailable={unavailable}
            targets={targets}
            applyingId={applyingId}
            onRerun={() => void run()}
            onProbe={() => void run({ probe: true })}
            onVerify={() => void run({ verify: true })}
            onApplyFix={(check) => void applyFix(check)}
          />
        </div>
      )}
    </section>
  );
}

/** A refused launch / activation: the checks that failed, each with its suggested fix, and what to do next. */
export function PreflightBlockDialog({
  title,
  detail,
  checks,
  forceLabel,
  busy = false,
  onOpenChecks,
  onRetry,
  onForce,
  onClose,
}: {
  title: string;
  detail: string;
  checks: PreflightCheck[];
  forceLabel: string;
  busy?: boolean;
  onOpenChecks: () => void;
  onRetry?: () => void;
  onForce: () => void;
  onClose: () => void;
}) {
  const titleId = useId();
  const errors = checks.filter((c) => c.level === "error");
  const shown = errors.length ? errors : checks.filter((c) => c.level !== "ok");
  return (
    <div className="modal-overlay" onMouseDown={onClose}>
      <div className="modal su-block" role="alertdialog" aria-modal="true" aria-labelledby={titleId} onMouseDown={(e) => e.stopPropagation()}>
        <ModalHeader id={titleId} title={title} onClose={onClose} />
        <div className="modal-body">
          <p className="su-block-detail">{detail}</p>
          {shown.length > 0 && (
            <ul className="su-rows su-rows--boxed">
              {shown.map((check) => (
                <li key={check.id} className={`su-row su-row--${levelClass(check.level)}`}>
                  <LevelIcon level={check.level} />
                  <div className="su-row-copy">
                    <div className="su-row-title">
                      {check.title} <span className="su-row-area">{areaLabel(check.area)}</span>
                    </div>
                    {check.detail && <div className="su-row-detail">{check.detail}</div>}
                    {check.fix && <div className="su-fix-text">Suggested fix: {check.fix.label}</div>}
                  </div>
                </li>
              ))}
            </ul>
          )}
        </div>
        <div className="modal-foot su-block-foot">
          <Button variant="danger" disabled={busy} onClick={onForce}>{forceLabel}</Button>
          <span className="su-foot-spacer" />
          {onRetry && <Button icon="refresh" disabled={busy} onClick={onRetry}>Retry</Button>}
          <Button variant="primary" disabled={busy} onClick={onOpenChecks}>Open checks</Button>
        </div>
      </div>
    </div>
  );
}
