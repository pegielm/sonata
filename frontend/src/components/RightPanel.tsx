import { useState, type ReactNode } from "react";
import { ModalHeader } from "./ui/Primitives";

/** A right-anchored, resizable slide-in panel (settings, blueprints, …). */
export function RightPanel({
  title,
  storageKey,
  onClose,
  children,
}: {
  title: string;
  storageKey: string;
  onClose: () => void;
  children: ReactNode;
}) {
  const [w, setW] = useState(() => Number(localStorage.getItem(storageKey)) || 380);

  function startResize(e: React.PointerEvent) {
    e.preventDefault();
    const move = (ev: PointerEvent) => {
      const nw = Math.min(760, Math.max(320, window.innerWidth - ev.clientX));
      setW(nw);
      localStorage.setItem(storageKey, String(nw));
    };
    const up = () => {
      window.removeEventListener("pointermove", move);
      window.removeEventListener("pointerup", up);
    };
    window.addEventListener("pointermove", move);
    window.addEventListener("pointerup", up);
  }

  return (
    <>
      <div className="panel-scrim" onClick={onClose} />
      <aside className="rpanel" style={{ width: w }} aria-label={title}>
        <div className="rpanel-resizer" onPointerDown={startResize} title="Drag to resize" />
        <ModalHeader className="rpanel-head" title={title} onClose={onClose} />
        <div className="rpanel-body">{children}</div>
      </aside>
    </>
  );
}
