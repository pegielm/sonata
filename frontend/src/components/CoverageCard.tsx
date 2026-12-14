import { useCallback, useId, useState } from "react";
import type { Coverage, TargetCoverage } from "../types";
import { loadCoverage } from "../ws";
import { useVisibleInterval } from "../hooks/useVisibleInterval";
import { Icon } from "./icons";
import { Badge, type Tone } from "./ui/Primitives";
import { DASH } from "./pipeline";

const ACTIVE_POLL_MS = 15000;
const IDLE_POLL_MS = 60000;

const TARGET_STATUS: Record<TargetCoverage["status"], { label: string; tone: Tone }> = {
  untested: { label: "Untested", tone: "warning" },
  "tested-no-findings": { label: "Tested, no findings", tone: "neutral" },
  findings: { label: "Findings", tone: "accent" },
};

function TargetCoverageTable({ targets }: { targets: TargetCoverage[] }) {
  return (
    <div className="tgt-cov-wrap">
      <table className="tgt-cov">
        <thead>
          <tr>
            <th>Target</th>
            <th>Surfaces</th>
            <th>Researchers</th>
            <th>Findings</th>
            <th>Validated</th>
            <th>Status</th>
          </tr>
        </thead>
        <tbody>
          {targets.map((t) => {
            const st = TARGET_STATUS[t.status] ?? { label: t.status, tone: "neutral" as Tone };
            return (
              <tr key={t.target}>
                <td className="mono tgt-cov-name" title={t.target}>{t.target}</td>
                <td>{t.surfaces}</td>
                <td>{t.researchers}</td>
                <td>{t.findings}</td>
                <td>{t.validated}</td>
                <td><Badge tone={st.tone}>{st.label}</Badge></td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

/** Coverage of the high-priority files in the code-analysis file index. Mount with `key={pentestId}`. */
export function CoverageCard({ pentestId, active }: { pentestId: string; active: boolean }) {
  const [cov, setCov] = useState<Coverage | null | undefined>(undefined); // undefined = loading
  const [open, setOpen] = useState(false);
  const listId = useId();

  const refresh = useCallback(async () => {
    const next = await loadCoverage(pentestId);
    setCov((prev) => next ?? (prev === undefined ? null : prev));
  }, [pentestId]);
  useVisibleInterval(refresh, active ? ACTIVE_POLL_MS : IDLE_POLL_MS);

  if (cov === null) return null;

  const gaps = cov?.gaps ?? [];
  const total = cov?.total ?? 0;
  const covered = cov?.covered ?? 0;
  const percent = total > 0 ? Math.round((covered / total) * 100) : null;
  const targets = cov?.targets ?? [];
  const hasTargets = targets.length > 0;

  return (
    <div className={`ov-kpi cv-card${open ? " cv-card--open" : ""}`}>
      <div className="ov-kpi-head">
        <span className="ov-kpi-label"><Icon name="search" size={14} /> Coverage</span>
        <span className="ov-kpi-total">{cov?.has_index && percent !== null ? `${percent}%` : DASH}</span>
      </div>

      {cov === undefined ? (
        <div className="ov-kpi-foot">Checking…</div>
      ) : !cov.has_index ? (
        hasTargets ? (
          <TargetCoverageTable targets={targets} />
        ) : (
          <div className="ov-kpi-foot">No file index yet — it is produced by the code-analysis stage.</div>
        )
      ) : total === 0 ? (
        <div className="ov-kpi-foot">
          The file index has no high-priority files (rank {cov.threshold} or above).
        </div>
      ) : (
        <>
          <p className="cv-line">
            <b>{covered}</b> of <b>{total}</b> high-priority files examined
          </p>
          <div
            className="cv-bar"
            role="progressbar"
            aria-label="High-priority files examined"
            aria-valuemin={0}
            aria-valuemax={total}
            aria-valuenow={covered}
          >
            <span style={{ width: `${percent ?? 0}%` }} />
          </div>
          <div className="ov-kpi-foot">
            <span title={`High priority means rank ${cov.threshold} or above in the file index.`}>
              {gaps.length === 0
                ? "No gaps."
                : `${gaps.length} not examined yet`}
            </span>
            {gaps.length > 0 && (
              <button
                type="button"
                className="ov-link us-toggle"
                aria-expanded={open}
                aria-controls={listId}
                onClick={() => setOpen((v) => !v)}
              >
                <Icon name={open ? "chevron-down" : "chevron-right"} size={12} />
                {open ? "Hide gaps" : "Show gaps"}
              </button>
            )}
          </div>
          {open && gaps.length > 0 && (
            <ul className="cv-gaps" id={listId}>
              {gaps.map((g) => (
                <li key={g.path}>
                  <Badge title={`Rank ${g.rank} of 5 (5 is the most security-relevant)`}>Rank {g.rank}</Badge>
                  <span className="cv-path mono" title={g.path}>{g.path}</span>
                  {g.why && <span className="cv-why">{g.why}</span>}
                </li>
              ))}
            </ul>
          )}
          {hasTargets && <TargetCoverageTable targets={targets} />}
        </>
      )}
    </div>
  );
}
