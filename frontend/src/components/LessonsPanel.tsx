import { useEffect, useState } from "react";
import type { Lesson } from "../types";
import { deleteLesson, loadLessons, saveSettings, updateLesson } from "../ws";
import { useConfig, usePentests } from "../store";
import { confirm, toast } from "../toast";
import { Markdown } from "./Markdown";
import { Icon } from "./icons";
import { Button, EmptyState, IconButton } from "./ui/Primitives";
import { DASH, formatDate, parseTags } from "./pipeline";

interface Draft {
  title: string;
  tags: string;
  body: string;
}

/** Settings → Lessons: the cross-engagement technique notes. View, edit (title / tags / body) and delete. */
export function LessonsPanel() {
  const { settings } = useConfig();
  const { list: pentests } = usePentests();
  const [lessons, setLessons] = useState<Lesson[] | null | undefined>(undefined); // undefined = loading
  const [openId, setOpenId] = useState<string | null>(null);
  const [editId, setEditId] = useState<string | null>(null);
  const [draft, setDraft] = useState<Draft>({ title: "", tags: "", body: "" });
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    let cancelled = false;
    void loadLessons().then((rows) => {
      if (!cancelled) setLessons(rows);
    });
    return () => {
      cancelled = true;
    };
  }, []);

  const enabled = settings.lessons_enabled !== false;
  const sourceName = (id?: string | null) => (id ? pentests.find((p) => p.id === id)?.name : undefined);

  function startEdit(l: Lesson) {
    setOpenId(l.id);
    setEditId(l.id);
    setDraft({ title: l.title ?? "", tags: (l.tags ?? []).join(", "), body: l.body ?? "" });
  }
  async function save(l: Lesson) {
    if (saving || !draft.title.trim()) return;
    setSaving(true);
    const next = await updateLesson(l.id, { title: draft.title.trim(), tags: parseTags(draft.tags), body: draft.body });
    setSaving(false);
    if (!next) {
      toast("Could not save the lesson.", "error");
      return;
    }
    setLessons((rows) => (rows ?? []).map((row) => (row.id === next.id ? next : row)));
    setEditId(null);
  }
  async function remove(l: Lesson) {
    const ok = await confirm({
      title: "Delete lesson?",
      message: `Delete “${l.title || l.id}”? It will no longer be given to agents. This can’t be undone.`,
      confirmLabel: "Delete",
      danger: true,
    });
    if (!ok) return;
    if (await deleteLesson(l.id)) {
      setLessons((rows) => (rows ?? []).filter((row) => row.id !== l.id));
      if (openId === l.id) setOpenId(null);
    } else {
      toast("Could not delete the lesson.", "error");
    }
  }

  return (
    <>
      <div className="rp-section">
        <h3 className="modal-section-title">Lessons</h3>
      </div>
      <p className="modal-help">
        Generic technique notes carried from one engagement to the next. The reporter proposes them from validated
        findings, with target-identifying details removed. Lessons whose tags match a pentest’s detected technology
        are given to its analysis agents at launch.
      </p>
      <div className="modal-option">
        <label className="ts-check">
          <input type="checkbox" checked={enabled} onChange={(e) => saveSettings({ lessons_enabled: e.target.checked })} />
          Give matching lessons to agents at launch
        </label>
        {!enabled && <p className="modal-help">Off: stored lessons are kept but not used.</p>}
      </div>

      {lessons === undefined ? (
        <p className="modal-help">Loading lessons…</p>
      ) : lessons === null ? (
        <p className="modal-help" role="alert">Lessons could not be loaded.</p>
      ) : lessons.length === 0 ? (
        <EmptyState
          icon="document"
          title="No lessons yet"
          description="Lessons are generic technique notes that the reporter proposes from validated findings. They appear here once a pentest has produced one."
        />
      ) : (
        <ul className="ls-list">
          {lessons.map((l) => {
            const isOpen = openId === l.id;
            const isEdit = editId === l.id;
            const source = sourceName(l.source_pentest);
            const uses = l.uses ?? 0;
            return (
              <li key={l.id} className={`ls-item${isOpen ? " open" : ""}`}>
                <div className="ls-head">
                  <button
                    type="button"
                    className="ls-toggle"
                    aria-expanded={isOpen}
                    onClick={() => {
                      setEditId(null);
                      setOpenId(isOpen ? null : l.id);
                    }}
                  >
                    <Icon name={isOpen ? "chevron-down" : "chevron-right"} size={12} />
                    <span className="ls-title" title={l.title ?? undefined}>{l.title || <span className="mono">{l.id}</span>}</span>
                  </button>
                  <span className="ls-actions">
                    <IconButton icon="edit" label={`Edit ${l.title || l.id}`} title="Edit" onClick={() => startEdit(l)} />
                    <IconButton icon="trash" label={`Delete ${l.title || l.id}`} title="Delete" className="modal-remove" onClick={() => remove(l)} />
                  </span>
                </div>
                {(l.tags ?? []).length > 0 && (
                  <div className="ls-tags">
                    {(l.tags ?? []).map((t) => (
                      <span key={t} className="model-chip">{t}</span>
                    ))}
                  </div>
                )}
                <dl className="ls-meta">
                  <div>
                    <dt>Bug class</dt>
                    <dd className={l.cwe ? "mono" : undefined}>{l.cwe || DASH}</dd>
                  </div>
                  <div>
                    <dt>Uses</dt>
                    <dd>{uses}</dd>
                  </div>
                  <div>
                    <dt>Last used</dt>
                    <dd>{l.last_used ? formatDate(l.last_used) : "Never"}</dd>
                  </div>
                  <div>
                    <dt>Source</dt>
                    <dd className={source ? undefined : l.source_pentest ? "mono" : undefined} title={l.source_pentest ?? undefined}>
                      {source ?? l.source_pentest ?? DASH}
                    </dd>
                  </div>
                  {l.created_at && (
                    <div>
                      <dt>Created</dt>
                      <dd>{formatDate(l.created_at)}</dd>
                    </div>
                  )}
                </dl>

                {isOpen && !isEdit && (
                  <div className="ls-body">
                    {l.body?.trim() ? <Markdown text={l.body} /> : <p className="modal-help">This lesson has no text.</p>}
                  </div>
                )}

                {isOpen && isEdit && (
                  <div className="ls-form">
                    <div className="field">
                      <label htmlFor={`ls-title-${l.id}`}>Title</label>
                      <input id={`ls-title-${l.id}`} value={draft.title} onChange={(e) => setDraft({ ...draft, title: e.target.value })} />
                    </div>
                    <div className="field">
                      <label htmlFor={`ls-tags-${l.id}`}>Tags</label>
                      <input
                        id={`ls-tags-${l.id}`}
                        className="mono"
                        value={draft.tags}
                        spellCheck={false}
                        placeholder="Comma-separated"
                        onChange={(e) => setDraft({ ...draft, tags: e.target.value })}
                      />
                      <span className="field-hint">A lesson is offered to a pentest when a tag matches its detected technology.</span>
                    </div>
                    <div className="field">
                      <label htmlFor={`ls-body-${l.id}`}>Text</label>
                      <textarea id={`ls-body-${l.id}`} rows={8} value={draft.body} onChange={(e) => setDraft({ ...draft, body: e.target.value })} />
                      <span className="field-hint">Saved text is sanitised again on the server.</span>
                    </div>
                    <div className="modal-form-actions">
                      <Button onClick={() => setEditId(null)} disabled={saving}>Cancel</Button>
                      <Button variant="primary" disabled={saving || !draft.title.trim()} onClick={() => save(l)}>
                        {saving ? "Saving…" : "Save changes"}
                      </Button>
                    </div>
                  </div>
                )}
              </li>
            );
          })}
        </ul>
      )}
    </>
  );
}
