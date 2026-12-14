// The agents the operator has ticked in the agent workspace's sidebar. Shared (not component state) because
// two places act on it: the sidebar's own Pause / Resume bar and the app bar's "Announce to selected".

import { useSyncExternalStore } from "react";

let selected: ReadonlySet<string> = new Set();
const listeners = new Set<() => void>();

function set(next: ReadonlySet<string>) {
  if (next.size === selected.size && [...next].every((id) => selected.has(id))) return; // unchanged
  selected = next;
  listeners.forEach((l) => l());
}

export const agentSelection = {
  get: (): ReadonlySet<string> => selected,
  toggle(id: string, on: boolean) {
    const next = new Set(selected);
    if (on) next.add(id);
    else next.delete(id);
    set(next);
  },
  clear: () => set(new Set()),
  /** Drop ids that are no longer selectable (the session was archived or removed). */
  retain(selectable: ReadonlySet<string>) {
    set(new Set([...selected].filter((id) => selectable.has(id))));
  },
};

const subscribe = (l: () => void) => {
  listeners.add(l);
  return () => listeners.delete(l);
};

export function useAgentSelection(): ReadonlySet<string> {
  return useSyncExternalStore(subscribe, agentSelection.get, agentSelection.get);
}
