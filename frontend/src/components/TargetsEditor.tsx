import { useId } from "react";
import { Icon } from "./icons";
import { IconButton } from "./ui/Primitives";

// ---------------------------------------------------------------------------------------------------------
// Multi-target list editor + the pure helpers it (and the scope-suggestion chip) share. A target is one
// URL/host per row; the first row is the "Primary" (kept as target_address). Validation is loose on purpose:
// non-empty and no embedded whitespace.
// ---------------------------------------------------------------------------------------------------------

/** Split pasted/typed text into targets: one per line or comma, trimmed, blanks and repeats dropped. */
export function parseTargetList(text: string): string[] {
  const out: string[] = [];
  for (const raw of text.split(/[\n,]+/)) {
    const t = raw.trim();
    if (t && !out.includes(t)) out.push(t);
  }
  return out;
}

/** Trim a row list to the targets actually sent: non-empty, de-duplicated, in order. */
export function cleanTargets(rows: string[]): string[] {
  const out: string[] = [];
  for (const raw of rows) {
    const t = raw.trim();
    if (t && !out.includes(t)) out.push(t);
  }
  return out;
}

/** Loose per-entry validity: something is there and it has no spaces. */
export function isValidTarget(value: string): boolean {
  const t = value.trim();
  return t.length > 0 && !/\s/.test(t);
}

/** A target (possibly a URL) reduced to the host[:port] token a scope line wants. */
export function targetToScopeEntry(target: string): string {
  let t = target.trim();
  t = t.replace(/^[A-Za-z][A-Za-z0-9+.-]*:\/\//, ""); // strip scheme
  t = t.split("/")[0].split("?")[0].split("#")[0]; // drop any path/query/fragment
  return t.trim();
}

/** The scope entries for targets that the scope text does not already list (compared case-insensitively). */
export function missingScopeTargets(scope: string, targets: string[]): string[] {
  const existing = new Set(
    (scope || "").split(/[\n,]+/).map((l) => l.trim().toLowerCase()).filter(Boolean),
  );
  const out: string[] = [];
  for (const target of targets) {
    const entry = targetToScopeEntry(target);
    if (!entry) continue;
    const key = entry.toLowerCase();
    if (!existing.has(key) && !out.some((e) => e.toLowerCase() === key)) out.push(entry);
  }
  return out;
}

/** Append any missing targets to the scope text as host:port lines. Returns the scope unchanged when nothing
 *  is missing. */
export function appendTargetsToScope(scope: string, targets: string[]): string {
  const missing = missingScopeTargets(scope, targets);
  if (!missing.length) return scope;
  const base = (scope || "").replace(/\s+$/, "");
  return (base ? base + "\n" : "") + missing.join("\n");
}

export function TargetsEditor({
  targets,
  onChange,
  primaryLabel = "Primary",
  placeholder = "app.example.com:8443",
}: {
  targets: string[];
  onChange: (next: string[]) => void;
  primaryLabel?: string;
  placeholder?: string;
}) {
  const uid = useId();
  const rows = targets.length ? targets : [""];

  function setRow(index: number, value: string) {
    // A paste that carries several lines/commas expands into multiple rows from this position.
    const parts = parseTargetList(value);
    if (parts.length > 1) {
      const next = [...rows];
      next.splice(index, 1, ...parts);
      onChange(next);
      return;
    }
    const next = rows.map((row, i) => (i === index ? value : row));
    onChange(next);
  }
  function addRow() {
    onChange([...rows, ""]);
  }
  function removeRow(index: number) {
    const next = rows.filter((_, i) => i !== index);
    onChange(next.length ? next : [""]);
  }

  return (
    <div className="tgt-editor">
      {rows.map((row, index) => {
        const invalid = row.trim().length > 0 && !isValidTarget(row);
        return (
          <div className="tgt-row" key={index}>
            <span className="tgt-tag">{index === 0 ? primaryLabel : `#${index + 1}`}</span>
            <input
              className={`mono tgt-input${invalid ? " ui-input--error" : ""}`}
              aria-label={index === 0 ? `${primaryLabel} target` : `Target ${index + 1}`}
              aria-invalid={invalid}
              spellCheck={false}
              autoComplete="off"
              value={row}
              placeholder={index === 0 ? placeholder : "Another host or URL"}
              onChange={(e) => setRow(index, e.target.value)}
            />
            <IconButton
              className="tgt-remove"
              icon="close"
              label={index === 0 ? "Clear primary target" : `Remove target ${index + 1}`}
              disabled={rows.length === 1 && !row.trim()}
              onClick={() => removeRow(index)}
            />
          </div>
        );
      })}
      <button type="button" className="tgt-add" onClick={addRow}>
        <Icon name="plus" size={12} /> Add target
      </button>
      <span className="field-hint" id={`${uid}-hint`}>
        One URL or host per row. The first is the primary target; all are shared with agents across surfaces.
      </span>
    </div>
  );
}
