import { useEffect, useRef } from "react";

/**
 * Run `fn` repeatedly, `delay` ms after the previous run SETTLED — so an async `fn` never overlaps itself.
 *
 * - Paused while the tab is hidden; resumes with an immediate run when it becomes visible again.
 * - An immediate run when the window regains focus (skipped while a run is still in flight).
 * - `delay: null` disables it; unmounting stops it. Changing `delay` re-arms the pending timer without
 *   forcing a run, so a poller can switch between a fast and a slow cadence.
 * - `immediate` (default true) runs once as soon as it is enabled.
 *
 * `fn` may change every render; the latest one is always the one called.
 */
export function useVisibleInterval(
  fn: () => void | Promise<unknown>,
  delay: number | null,
  { immediate = true }: { immediate?: boolean } = {},
) {
  const fnRef = useRef(fn);
  const delayRef = useRef(delay);
  const rearmRef = useRef<(() => void) | null>(null);
  const enabled = delay != null;

  useEffect(() => {
    fnRef.current = fn;
  });

  useEffect(() => {
    if (!enabled) return;
    let disposed = false;
    let inFlight = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const visible = () => document.visibilityState !== "hidden";

    const arm = () => {
      clearTimeout(timer);
      timer = undefined;
      const ms = delayRef.current;
      if (disposed || inFlight || ms == null || !visible()) return;
      timer = setTimeout(run, ms);
    };
    const run = async () => {
      if (disposed || inFlight || !visible()) return;
      clearTimeout(timer);
      timer = undefined;
      inFlight = true;
      try {
        await fnRef.current();
      } catch {
        /* a failed run must not stop the loop */
      } finally {
        inFlight = false;
        arm();
      }
    };
    const onVisibility = () => {
      if (visible()) void run();
      else {
        clearTimeout(timer);
        timer = undefined;
      }
    };
    const onFocus = () => void run();

    rearmRef.current = arm;
    document.addEventListener("visibilitychange", onVisibility);
    window.addEventListener("focus", onFocus);
    if (immediate) void run();
    else arm();

    return () => {
      disposed = true;
      rearmRef.current = null;
      clearTimeout(timer);
      document.removeEventListener("visibilitychange", onVisibility);
      window.removeEventListener("focus", onFocus);
    };
  }, [enabled, immediate]);

  // A new cadence applies from now, not after the old (possibly much longer) timer fires.
  useEffect(() => {
    delayRef.current = delay;
    rearmRef.current?.();
  }, [delay]);
}
