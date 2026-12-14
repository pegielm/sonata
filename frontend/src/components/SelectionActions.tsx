import { type ReactNode, useEffect, useRef, useState } from "react";
import { store } from "../store";
import { openOverseer, sendMessage } from "../ws";
import { Icon } from "./icons";

const ACTIONS = [
  { id: "explain", label: "Explain" },
  { id: "improve", label: "Improve" },
  { id: "shorten", label: "Shorten" },
  { id: "tone", label: "Tone" },
  { id: "grammar", label: "Grammar" },
] as const;

export function SelectionActions({ children, source }: { children: ReactNode; source: string }) {
  const rootRef = useRef<HTMLDivElement>(null);
  const [selection, setSelection] = useState<{ text: string; x: number; y: number } | null>(null);
  useEffect(() => {
    const clear = (event: PointerEvent) => {
      if (!(event.target as HTMLElement).closest(".selection-actions")) setSelection(null);
    };
    window.addEventListener("pointerdown", clear);
    return () => window.removeEventListener("pointerdown", clear);
  }, []);

  function capture() {
    const selected = window.getSelection();
    if (!selected || selected.isCollapsed || !rootRef.current?.contains(selected.anchorNode)) {
      setSelection(null);
      return;
    }
    const text = selected.toString().trim();
    if (text.length < 2) return;
    const rect = selected.getRangeAt(0).getBoundingClientRect();
    setSelection({ text: text.slice(0, 8000), x: rect.left + rect.width / 2, y: Math.max(8, rect.top - 8) });
  }

  async function act(action: typeof ACTIONS[number]["id"]) {
    const selected = selection;
    if (!selected) return;
    const pentestId = store.getActivePentestId();
    let target = store.findAssistant(pentestId, "overseer");
    if (!target) {
      await openOverseer();
      target = store.findAssistant(pentestId, "overseer");
    }
    if (!target) return;
    const instruction = {
      explain: "Explain this clearly in its pentest context. Do not change the source.",
      improve: "Propose a clearer, more precise rewrite. Return the proposed replacement separately.",
      shorten: "Propose a shorter rewrite that preserves the technical meaning.",
      tone: "Propose a professional security-report tone while preserving facts and uncertainty.",
      grammar: "Correct grammar and wording without changing technical meaning.",
    }[action];
    await sendMessage(target, `${instruction}\n\nSource: ${source}\n\nSelected text:\n${selected.text}`, {
      selection: { source, text: selected.text, action },
    });
    store.setActiveView("agents");
    store.focus(target);
    setSelection(null);
  }

  return (
    <div ref={rootRef} className="selection-surface" onMouseUp={capture}>
      {children}
      {selection && (
        <div className="selection-actions" style={{ left: selection.x, top: selection.y }}>
          <span><Icon name="sparkles" size={12} /></span>
          {ACTIONS.map((action) => <button key={action.id} onClick={() => act(action.id)}>{action.label}</button>)}
        </div>
      )}
    </div>
  );
}
