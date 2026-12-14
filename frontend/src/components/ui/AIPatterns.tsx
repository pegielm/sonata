import { useMemo, useState } from "react";
import { Icon, type IconName } from "../icons";
import { Badge, Button, Card, type Tone } from "./Primitives";

export function ContextCard({
  title,
  kind,
  body,
  source,
  path,
  tags = [],
  onOpen,
}: {
  title: string;
  kind: string;
  body?: string | null;
  source?: string;
  path?: string | null;
  tags?: string[];
  onOpen?: () => void;
}) {
  return (
    <Card className="bui-context-card" interactive={!!onOpen} onClick={onOpen}>
      <div className="bui-context-top">
        <span className="bui-context-icon"><Icon name="document" size={14} /></span>
        <div>
          <div className="bui-context-title">{title}</div>
          <div className="bui-context-meta">{kind}{source ? ` · ${source}` : ""}</div>
        </div>
        <Badge tone="info">{body?.length ?? 0} chars</Badge>
      </div>
      {body && <p>{body.length > 260 ? `${body.slice(0, 260)}…` : body}</p>}
      <div className="bui-context-bottom">
        {path && <span><Icon name="folder" size={11} /> {path}</span>}
        {tags.map((tag) => <Badge key={tag}>{tag}</Badge>)}
      </div>
    </Card>
  );
}

function display(value: unknown) {
  if (Array.isArray(value)) return value.join(", ");
  if (value && typeof value === "object") return JSON.stringify(value, null, 2);
  return String(value ?? "—");
}

export function DiffReview<T extends object>({
  title = "Review proposed changes",
  before,
  after,
  labels = {},
  onApply,
  onCancel,
}: {
  title?: string;
  before: T;
  after: T;
  labels?: Partial<Record<keyof T, string>>;
  onApply: (accepted: Partial<T>) => void | Promise<void>;
  onCancel: () => void;
}) {
  const fields = useMemo(
    () => (Object.keys(after) as Array<keyof T>).filter((key) => display(before[key]) !== display(after[key])),
    [after, before],
  );
  const [accepted, setAccepted] = useState<Set<keyof T>>(() => new Set(fields));
  return (
    <div className="bui-diff-review" role="dialog" aria-label={title}>
      <div className="bui-diff-head">
        <div><strong>{title}</strong><span>{fields.length} field{fields.length === 1 ? "" : "s"} changed</span></div>
        <Badge tone="accent">{accepted.size} accepted</Badge>
      </div>
      <div className="bui-diff-table">
        <div className="bui-diff-row header"><span /><span>Field</span><span>Before</span><span>Proposed</span></div>
        {fields.map((field) => (
          <label className={`bui-diff-row ${accepted.has(field) ? "accepted" : ""}`} key={String(field)}>
            <input
              type="checkbox"
              checked={accepted.has(field)}
              onChange={() => setAccepted((current) => {
                const next = new Set(current);
                if (next.has(field)) next.delete(field); else next.add(field);
                return next;
              })}
            />
            <strong>{labels[field] ?? String(field)}</strong>
            <pre>{display(before[field])}</pre>
            <pre>{display(after[field])}</pre>
          </label>
        ))}
      </div>
      <div className="bui-diff-actions">
        <Button variant="ghost" onClick={onCancel}>Back to edit</Button>
        <Button
          variant="primary"
          icon="check"
          disabled={accepted.size === 0}
          onClick={() => onApply(Object.fromEntries([...accepted].map((field) => [field, after[field]])) as Partial<T>)}
        >
          Apply accepted changes
        </Button>
      </div>
    </div>
  );
}

// An honest "next step" banner: states what is outstanding (from real data the caller passes in) and offers
// the action. No scores, no confidence — the app has no such measurement.
export function RecommendationCard({
  title,
  description,
  tone = "accent",
  icon = "sparkles",
  primaryLabel,
  onPrimary,
  secondaryLabel,
  onSecondary,
}: {
  title: string;
  description: string;
  tone?: Tone;
  icon?: IconName;
  primaryLabel: string;
  onPrimary: () => void;
  secondaryLabel?: string;
  onSecondary?: () => void;
}) {
  return (
    <div className={`vl-next vl-next--${tone}`} role="status">
      <span className="vl-next-icon" aria-hidden><Icon name={icon} size={16} /></span>
      <div className="vl-next-copy">
        <strong>{title}</strong>
        <p>{description}</p>
      </div>
      <div className="vl-next-actions">
        {secondaryLabel && onSecondary && <Button variant="ghost" size="sm" onClick={onSecondary}>{secondaryLabel}</Button>}
        <Button variant="primary" size="sm" onClick={onPrimary}>{primaryLabel}</Button>
      </div>
    </div>
  );
}
