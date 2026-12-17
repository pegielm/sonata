import { useEffect, useRef } from "react";

/** Escape closes a modal — only the TOPMOST open overlay (a modal opened from another closes alone), never
 *  while a confirm box is up, and not when an inner control already handled the key (search fields clear
 *  themselves on Escape and stop it). Put the returned ref on the `.modal-overlay` element. */
export function useEscapeClose<T extends HTMLElement = HTMLDivElement>(onClose: () => void) {
  const ref = useRef<T>(null);
  const close = useRef(onClose);
  close.current = onClose;
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== "Escape" || e.defaultPrevented || document.querySelector(".confirm-box")) return;
      const overlays = document.querySelectorAll(".modal-overlay");
      if (!ref.current || overlays[overlays.length - 1] !== ref.current) return;
      e.preventDefault();
      close.current();
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, []);
  return ref;
}
