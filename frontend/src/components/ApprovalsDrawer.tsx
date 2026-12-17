import { useEffect, useMemo, useRef, useState } from "react";
import { createPortal } from "react-dom";
import type { Pentest, Session } from "../types";
import { store } from "../store";
import { allowRule, resolvePermission } from "../ws";
import { approvalDetail, approvalQueue, sameRule, waitLabel, type Approval } from "../runInsights";
import { confirm, toast } from "../toast";
import { useVisibleInterval } from "../hooks/useVisibleInterval";
import { humanize } from "./AgentTray";
import { shellLabel } from "../shells";
import { Icon } from "./icons";
import { Badge, Button, EmptyState, ModalHeader } from "./ui/Primitives";

/** Every approval that is waiting in the pentest, oldest first: what the agent wants to run, which rule
 *  held it, and for how long. Approve / deny one, a selection, or everything one rule held — or tell the
 *  pentest to always allow that rule. */
export function ApprovalsDrawer({ pentest, sessions, onClose }: { pentest: Pentest; sessions: Session[]; onClose: () => void }) {
  const queue = useMemo(() => approvalQueue(sessions, pentest.id), [sessions, pentest.id]);
  const [now, setNow] = useState(() => Date.now() / 1000);
  const [selected, setSelected] = useState<ReadonlySet<string>>(() => new Set());
  const [expanded, setExpanded] = useState<ReadonlySet<string>>(() => new Set());
  const [busy, setBusy] = useState<ReadonlySet<string>>(() => new Set());
  const [refusal, setRefusal] = useState<{ ruleId: string; text: string } | null>(null);
  const ref = useRef<HTMLElement>(null);
  useVisibleInterval(() => setNow(Date.now() / 1000), queue.length ? 5000 : null, { immediate: false });
  const allowed = new Set(pentest.allowed_rule_ids ?? []);

  useEffect(() => {
    ref.current?.focus();
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !document.querySelector(".confirm-box")) onClose();
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [onClose]);
  // A request that was resolved elsewhere drops out of the selection.
  useEffect(() => {
    const ids = new Set(queue.map((a) => a.id));
    setSelected((cur) => ([...cur].every((id) => ids.has(id)) ? cur : new Set([...cur].filter((id) => ids.has(id)))));
  }, [queue]);

  const toggle = (set: ReadonlySet<string>, id: string) => {
    const next = new Set(set);
    if (next.has(id)) next.delete(id);
    else next.add(id);
    return next;
  };

  /** Decide a batch, one request each; the busy rows are disabled meanwhile. Reports what did not go through. */
  async function decide(items: Approval[], allow: boolean) {
    const todo = items.filter((a) => !busy.has(a.id));
    if (!todo.length) return;
    setBusy((cur) => new Set([...cur, ...todo.map((a) => a.id)]));
    try {
      const results = await Promise.all(todo.map((a) => resolvePermission(a.id, allow)));
      const failed = results.filter((ok) => !ok).length;
      const done = todo.length - failed;
      if (failed) toast(`${done ? `${done} ${allow ? "approved" : "denied"}; ` : ""}${failed} could not be ${allow ? "approved" : "denied"} (already decided, or the backend did not answer).`, done ? "warn" : "error", 7000);
      else if (todo.length > 1) toast(`${done} request${done === 1 ? "" : "s"} ${allow ? "approved" : "denied"}.`, "success");
    } finally {
      setBusy((cur) => new Set([...cur].filter((id) => !todo.some((a) => a.id === id))));
    }
  }

  async function alwaysAllow(a: Approval) {
    if (!a.ruleId) return;
    const waiting = sameRule(queue, a);
    const ok = await confirm({
      title: "Always allow this rule?",
      message:
        `"${a.rule || a.ruleId}" will no longer ask in this pentest: every action it would have held is approved without you. ` +
        `The ${waiting.length} request${waiting.length === 1 ? "" : "s"} waiting on it ${waiting.length === 1 ? "is" : "are"} approved now. You can undo this in the pentest's autonomy settings.`,
      confirmLabel: "Always allow",
      danger: true,
    });
    if (!ok) return;
    setRefusal(null);
    const result = await allowRule(pentest.id, a.ruleId, true);
    if (!result.ok) return setRefusal({ ruleId: a.ruleId, text: result.error });
    toast(`"${a.rule || a.ruleId}" is always allowed in this pentest.`, "success");
    await decide(waiting, true);
  }

  const chosen = queue.filter((a) => selected.has(a.id));

  // Portalled to <body>: the drawer is opened from the app bar, whose backdrop-filter / container-type make it
  // the containing block of `position: fixed` descendants — rendered in place, the overlay was only as tall as
  // the bar and clipped the whole list.
  return createPortal(
    <div className="modal-overlay aq-overlay" onMouseDown={onClose}>
      <aside
        ref={ref}
        className="aq"
        role="dialog"
        aria-modal="true"
        aria-labelledby="aq-title"
        tabIndex={-1}
        onMouseDown={(e) => e.stopPropagation()}
      >
        <ModalHeader title={`Approvals${queue.length ? ` (${queue.length})` : ""}`} id="aq-title" onClose={onClose} />
        {queue.length > 0 && (
          <div className="aq-bar">
            <label className="aq-all">
              <input
                type="checkbox"
                checked={chosen.length === queue.length}
                ref={(el) => { if (el) el.indeterminate = chosen.length > 0 && chosen.length < queue.length; }}
                onChange={(e) => setSelected(e.target.checked ? new Set(queue.map((a) => a.id)) : new Set())}
              />
              {chosen.length ? `${chosen.length} selected` : "Select all"}
            </label>
            <span className="aq-bar-end">
              <Button size="sm" variant="danger" disabled={!chosen.length} onClick={() => void decide(chosen, false)}>Deny selected</Button>
              <Button size="sm" variant="primary" icon="check" disabled={!chosen.length} onClick={() => void decide(chosen, true)}>Approve selected</Button>
            </span>
          </div>
        )}
        <div className="aq-list">
          {queue.length === 0 ? (
            <EmptyState icon="check" title="Nothing is waiting for approval" description="Requests agents need you to approve appear here, oldest first." />
          ) : (
            queue.map((a) => {
              const open = expanded.has(a.id);
              const working = busy.has(a.id);
              const detail = approvalDetail(a);
              const siblings = a.ruleId ? sameRule(queue, a).length : 1;
              return (
                <article key={a.id} className={`aq-item${selected.has(a.id) ? " selected" : ""}`} aria-busy={working}>
                  <div className="aq-item-head">
                    <input type="checkbox" checked={selected.has(a.id)} aria-label={`Select the ${a.tool} request of ${a.agent}`} onChange={() => setSelected((s) => toggle(s, a.id))} />
                    <div className="aq-item-main">
                      <div className="aq-item-title">
                        <span className="mono aq-tool">{a.tool}</span>
                        {a.shell && <span className="tool-shell" title="The shell this command would run in">{shellLabel(a.shell)}</span>}
                        <button className="ov-link" title="Open this agent" onClick={() => { store.focus(a.sessionId); store.setActiveView("agents"); onClose(); }}>{a.agent}</button>
                        {a.role && a.role !== a.agent && <span className="aq-dim">{humanize(a.role)}</span>}
                        <span className="aq-wait" title="Waiting for">{waitLabel(a.createdAt, now) || "—"}</span>
                      </div>
                      <p className="aq-reason">{a.reason || "Approval needed"}</p>
                      <div className="aq-rule">
                        {a.rule || a.ruleId ? (
                          <Badge title={a.ruleId ?? undefined}>Rule: {a.rule || a.ruleId}</Badge>
                        ) : (
                          <span className="aq-dim">No rule recorded</span>
                        )}
                        {a.ruleId && allowed.has(a.ruleId) && <Badge tone="warning">Always allowed</Badge>}
                      </div>
                      {detail && (
                        <>
                          <pre className={`aq-detail${open ? " open" : ""}`}>{detail}</pre>
                          {(detail.length > 140 || detail.includes("\n")) && (
                            <button className="ov-link" aria-expanded={open} onClick={() => setExpanded((s) => toggle(s, a.id))}>
                              {open ? "Show less" : "Show the full request"}
                            </button>
                          )}
                        </>
                      )}
                      {refusal && refusal.ruleId === a.ruleId && <p className="orc-error" role="alert">This rule cannot be always allowed: {refusal.text}</p>}
                    </div>
                  </div>
                  <footer className="aq-actions">
                    <Button size="sm" variant="primary" icon="check" disabled={working} onClick={() => void decide([a], true)}>Approve</Button>
                    <Button size="sm" variant="danger" disabled={working} onClick={() => void decide([a], false)}>Deny</Button>
                    {a.ruleId && siblings > 1 && (
                      <Button size="sm" disabled={working} onClick={() => void decide(sameRule(queue, a), true)} title="Approve every waiting request this rule held">
                        Approve all {siblings} with this rule
                      </Button>
                    )}
                    {a.ruleId && a.allowlistable && !allowed.has(a.ruleId) && (
                      <Button size="sm" variant="ghost" disabled={working} onClick={() => void alwaysAllow(a)} title="Stop asking for this rule in this pentest">
                        Always allow this rule
                      </Button>
                    )}
                  </footer>
                </article>
              );
            })
          )}
        </div>
        {queue.length > 0 && (
          <p className="aq-foot"><Icon name="warning" size={12} /> Approving runs the request as shown. Deny tells the agent to find another way.</p>
        )}
      </aside>
    </div>,
    document.body,
  );
}
