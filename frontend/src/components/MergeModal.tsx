import { useState } from "react";
import type { Session } from "../types";
import { store, useConfig } from "../store";
import { mergeSessions } from "../ws";
import { Icon } from "./icons";
import { useEscapeClose } from "../hooks/useEscapeClose";

/** Merge several live own-loop (OpenAI-runtime) sessions into a NEW agent: each source is summarized and the
 * summaries seed a fresh agent with a target role (e.g. validator A + B → a reporter). Claude/Copilot
 * sessions can't be merged (their context is owned by the SDK), so only own-loop sessions are listed. */
export function MergeModal({
  sessions,
  pentestId,
  onClose,
}: {
  sessions: Session[];
  pentestId: string;
  onClose: () => void;
}) {
  const overlayRef = useEscapeClose(onClose);
  const { roles } = useConfig();
  const candidates = sessions.filter(
    (s) => s.runtime === "openai" && s.live && !s.closed && (s.kind ?? "agent") !== "overseer",
  );
  const [sel, setSel] = useState<Set<string>>(new Set());
  const [role, setRole] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  function toggle(id: string) {
    setSel((prev) => {
      const next = new Set(prev);
      next.has(id) ? next.delete(id) : next.add(id);
      return next;
    });
  }

  async function go() {
    if (sel.size < 2 || busy) return;
    setBusy(true);
    setErr(null);
    try {
      const r = await mergeSessions(pentestId, [...sel], role.trim() || undefined);
      if (r?.error) {
        setErr(r.error);
        return;
      }
      onClose();
      if (r?.id) {
        store.setActiveView("agents");
        store.focus(r.id);
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <div ref={overlayRef} className="modal-overlay" onMouseDown={onClose}>
      <div className="modal" onMouseDown={(e) => e.stopPropagation()}>
        <div className="modal-head">
          <span>Merge sessions into a new agent</span>
          <button className="x" onClick={onClose} title="Close" aria-label="Close">
            <Icon name="close" size={16} />
          </button>
        </div>

        <div className="modal-body">
          <div className="ve-sub" style={{ marginBottom: 8 }}>
            Pick 2+ live own-loop (OpenAI-runtime) sessions. Each is summarized, then a new agent is seeded
            with all of them under the role you choose (e.g. two validators → a reporter). A data edge is
            drawn from every source on the map.
          </div>

          {candidates.length === 0 ? (
            <div className="ve-sub">No live OpenAI-runtime sessions to merge (Claude/Copilot can't be merged).</div>
          ) : (
            <div className="merge-list">
              {candidates.map((s) => (
                <label key={s.id} className={`merge-row ${sel.has(s.id) ? "on" : ""}`}>
                  <input type="checkbox" checked={sel.has(s.id)} onChange={() => toggle(s.id)} />
                  <span className={`dot ${s.status}`} />
                  <span className="merge-name">{s.name}</span>
                  <span className="merge-meta">{s.role ?? s.kind ?? "agent"}</span>
                </label>
              ))}
            </div>
          )}

          <div className="field" style={{ marginTop: 10 }}>
            <label>Merged agent role</label>
            <select value={role} onChange={(e) => setRole(e.target.value)}>
              <option value="">Keep the first source's role</option>
              {roles.map((r) => (
                <option key={r.key} value={r.key}>
                  {r.label} ({r.key})
                </option>
              ))}
            </select>
          </div>

          {err && <div className="merge-err"><Icon name="warning" size={13} /> {err}</div>}
        </div>

        <div className="modal-foot">
          <button className="btn" onClick={onClose}>
            Cancel
          </button>
          <button className="btn primary" disabled={sel.size < 2 || busy} onClick={go}>
            {busy ? "Merging…" : <><Icon name="merge" size={13} /> Merge {sel.size || ""} sessions</>}
          </button>
        </div>
      </div>
    </div>
  );
}
