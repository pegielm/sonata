import { useState } from "react";
import { usePentests, useData } from "../store";
import { Markdown } from "./Markdown";
import { Icon } from "./icons";
import { EmptyState } from "./ui/Primitives";

// CTF mode's deliverable: the captured flag(s) + the solver's writeup. Reads the solver's output from the
// knowledge store (kind="flag" → record_data; the body's first line is the flag string, the rest is the
// writeup). Replaces the Vulnerabilities + Report tabs when the pentest is in CTF mode.
export function SolutionView() {
  const { activeId } = usePentests();
  const pid = activeId ?? "";
  const { byPentest } = useData();
  const entries = byPentest[pid] ?? [];
  const flags = entries.filter((e) => e.kind === "flag");

  return (
    <div className="view-pad">
      <div className="data-bar">
        <h1 className="vl-title">
          Solution
          {flags.length > 0 && <span className="vl-count">{flags.length} flag{flags.length === 1 ? "" : "s"}</span>}
        </h1>
      </div>

      {flags.length === 0 ? (
        <EmptyState
          icon="flag"
          title="No flag captured yet"
          description="Run the CTF pipeline. A flag is accepted here only when it is backed by real execution output through the provenance gate."
        />
      ) : (
        flags.map((f) => <FlagCard key={f.id} title={f.title} body={f.body} path={f.path} tags={f.tags} />)
      )}
    </div>
  );
}

// The provenance gate tags a recorded flag 'verified' (traced to real execution output) or 'candidate'
// (well-formed but not auto-traced → the operator should confirm it). Surface that distinction prominently.
function FlagCard({
  title,
  body,
  path,
  tags,
}: {
  title: string;
  body?: string | null;
  path?: string | null;
  tags?: string[];
}) {
  const [copied, setCopied] = useState(false);
  const lines = (body ?? "").split("\n");
  const flag = (lines[0] || "").trim();
  const writeup = lines.slice(1).join("\n").trim();
  const candidate = (tags ?? []).includes("candidate");
  const verified = (tags ?? []).includes("verified");

  function copyFlag() {
    navigator.clipboard?.writeText(flag).then(
      () => {
        setCopied(true);
        setTimeout(() => setCopied(false), 1500);
      },
      () => {},
    );
  }

  return (
    <div className="report-section">
      <div className="report-head">
        <h3>{title || "Flag"}</h3>
        {verified && (
          <span className="flag-badge verified" title="Traced to real execution output">
            <Icon name="check" size={11} /> Verified
          </span>
        )}
        {candidate && (
          <span className="flag-badge candidate" title="Not auto-traced to real output — confirm this flag">
            <Icon name="warning" size={11} /> Candidate — confirm
          </span>
        )}
        {path && <code className="report-path">{path}</code>}
      </div>
      {candidate && (
        <div className="flag-note">
          The provenance gate could not trace this flag to real execution output, so it is <b>unverified</b>.
          Confirm it yourself, or have the solver re-run the exploit so the flag prints in actual output.
        </div>
      )}
      <div className="flag-banner">
        <span className="flag-glyph"><Icon name="flag" size={16} /></span>
        <span className="flag-text mono">{flag || "No flag string recorded"}</span>
        {flag && (
          <button className="flag-copy" onClick={copyFlag} title="Copy the flag" aria-label={copied ? "Flag copied" : "Copy the flag"}>
            <Icon name={copied ? "check" : "copy"} size={13} />
          </button>
        )}
      </div>
      {writeup && (
        <div className="report-body">
          <Markdown text={writeup} />
        </div>
      )}
    </div>
  );
}
