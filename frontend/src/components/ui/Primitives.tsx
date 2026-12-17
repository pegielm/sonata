import {
  type ButtonHTMLAttributes,
  type HTMLAttributes,
  type InputHTMLAttributes,
  type ReactNode,
  forwardRef,
  useEffect,
  useId,
  useState,
} from "react";
import { Icon, type IconName } from "../icons";

export type Tone = "neutral" | "accent" | "success" | "warning" | "danger" | "info";

function cx(...values: Array<string | false | null | undefined>) {
  return values.filter(Boolean).join(" ");
}

export function Button({
  variant = "secondary",
  size = "md",
  icon,
  className,
  children,
  ...props
}: ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: "primary" | "secondary" | "ghost" | "danger";
  size?: "sm" | "md" | "icon";
  icon?: IconName;
}) {
  return (
    <button className={cx("ui-button", `ui-button--${variant}`, `ui-button--${size}`, className)} {...props}>
      {icon && <Icon name={icon} size={14} />}
      {children}
    </button>
  );
}

export function IconButton({
  label,
  icon,
  className,
  ...props
}: Omit<ButtonHTMLAttributes<HTMLButtonElement>, "children"> & {
  label: string;
  icon: IconName;
}) {
  return (
    <button className={cx("ui-icon-button", className)} aria-label={label} title={props.title ?? label} {...props}>
      <Icon name={icon} size={16} />
    </button>
  );
}

export function Card({
  className,
  interactive = false,
  children,
  ...props
}: HTMLAttributes<HTMLDivElement> & { interactive?: boolean }) {
  return (
    <div className={cx("ui-card", interactive && "ui-card--interactive", className)} {...props}>
      {children}
    </div>
  );
}

export function Badge({
  tone = "neutral",
  dot = false,
  className,
  children,
  ...props
}: HTMLAttributes<HTMLSpanElement> & { tone?: Tone; dot?: boolean }) {
  return (
    <span className={cx("ui-badge", `ui-badge--${tone}`, className)} {...props}>
      {dot && <span className="ui-badge-dot" aria-hidden />}
      {children}
    </span>
  );
}

export function Input({
  label,
  hint,
  error,
  className,
  ...props
}: InputHTMLAttributes<HTMLInputElement> & {
  label?: string;
  hint?: string;
  error?: string;
}) {
  const generatedId = useId();
  const id = props.id ?? generatedId;
  return (
    <label className="ui-field" htmlFor={id}>
      {label && <span className="ui-field-label">{label}</span>}
      <input id={id} className={cx("ui-input", error && "ui-input--error", className)} {...props} />
      {(error || hint) && <span className={cx("ui-field-hint", error && "error")}>{error ?? hint}</span>}
    </label>
  );
}

export function Segmented<T extends string>({
  value,
  options,
  onChange,
  label,
}: {
  value: T;
  /** `disabled` options are greyed out; `title` explains why (shown on hover). */
  options: Array<{ value: T; label: ReactNode; icon?: IconName; disabled?: boolean; title?: string }>;
  onChange: (value: T) => void;
  label: string;
}) {
  return (
    <div className="ui-segmented" role="group" aria-label={label}>
      {options.map((option) => (
        <button
          key={option.value}
          type="button"
          className={cx("ui-segmented-option", option.value === value && "active")}
          aria-pressed={option.value === value}
          disabled={option.disabled}
          title={option.title}
          onClick={() => onChange(option.value)}
        >
          {option.icon && <Icon name={option.icon} size={13} />}
          {option.label}
        </button>
      ))}
    </div>
  );
}

export function EmptyState({
  icon = "document",
  title,
  description,
  action,
}: {
  icon?: IconName;
  title: ReactNode;
  description?: ReactNode;
  action?: ReactNode;
}) {
  return (
    <div className="ui-empty">
      <span className="ui-empty-icon"><Icon name={icon} size={20} /></span>
      <div className="ui-empty-title">{title}</div>
      {description && <div className="ui-empty-description">{description}</div>}
      {action && <div className="ui-empty-action">{action}</div>}
    </div>
  );
}

export function LoadingState({
  label = "Working",
  startedAt,
  compact = false,
}: {
  label?: string;
  startedAt?: number;
  compact?: boolean;
}) {
  const [elapsed, setElapsed] = useState(0);
  useEffect(() => {
    const start = startedAt ?? Date.now();
    const tick = () => setElapsed(Math.max(0, Date.now() - start));
    tick();
    const timer = window.setInterval(tick, 100);
    return () => window.clearInterval(timer);
  }, [startedAt]);
  return (
    <div className={cx("ui-loading", compact && "ui-loading--compact")} role="status" aria-live="polite">
      <span className="ui-pixel-loader" aria-hidden>
        {Array.from({ length: 9 }, (_, index) => <span key={index} />)}
      </span>
      <span className="ui-loading-label">{label}</span>
      <span className="ui-loading-time">{(elapsed / 1000).toFixed(1)}s</span>
    </div>
  );
}

export const SearchInput = forwardRef<HTMLInputElement, InputHTMLAttributes<HTMLInputElement> & { shortcut?: string }>(function SearchInput({
  shortcut,
  className,
  ...props
}, ref) {
  return (
    <div className={cx("ui-search", className)}>
      <Icon name="search" size={15} />
      <input ref={ref} {...props} />
      {shortcut && <kbd>{shortcut}</kbd>}
    </div>
  );
});

/** Shared modal / side-panel header: 15px title + a labelled close button. Keeps the legacy `.modal-head`
 *  and `.x` hooks so existing styles and selectors continue to match. */
export function ModalHeader({
  title,
  onClose,
  id,
  className = "modal-head",
  children,
}: {
  title: ReactNode;
  onClose: () => void;
  id?: string;
  className?: string;
  children?: ReactNode;
}) {
  return (
    <div className={className}>
      <h2 className="modal-title" id={id}>{title}</h2>
      {children}
      <IconButton className="x" label="Close" icon="close" onClick={onClose} />
    </div>
  );
}
