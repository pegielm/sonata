// The "Agent shells" setting (app-wide `agent_shells`): which shells own-loop agents may run commands in, and
// the default. Shown in Settings and, compact, next to the Host isolation choice on a Windows backend.

import { useId } from "react";
import { saveSettings } from "../ws";
import type { AppSettings } from "../types";
import { setDefaultShell, shellInfos, shellLabel, shellSelection, shellsPayload, toggleShell, type ShellSelection } from "../shells";

/** Which shells own-loop agents may run commands in, and which is the default. Saved at once. */
export function AgentShells({ settings, compact = false }: { settings: AppSettings; compact?: boolean }) {
  const infos = shellInfos(settings);
  const selection = shellSelection(settings, infos);
  const uid = useId();
  const save = (next: ShellSelection) => void saveSettings({ agent_shells: shellsPayload(next) });
  // In Auto the backend decides; it reports what that resolves to.
  const resolved = Array.isArray(settings.enabled_shells) ? settings.enabled_shells : null;
  const defaultKind = selection.auto ? settings.shell_default ?? null : selection.enabled[0] ?? null;
  return (
    <fieldset className={compact ? "shells shells--compact" : "modal-option shells"}>
      <legend className="shells-title">Agent shells</legend>
      <p className="modal-help">
        {compact
          ? "With Host isolation, agents run commands in these shells on this machine; choose WSL to keep them in a Linux shell. This is the app-wide setting (also in Settings) and is saved at once."
          : "Agents choose a shell per command from the enabled ones; each is checked by its own safety rules; inside the Docker sandbox only the container shell is used."}
      </p>
      <label className="ts-check">
        <input
          type="checkbox"
          checked={selection.auto}
          onChange={(e) => save(e.target.checked ? { auto: true, enabled: [] } : { auto: false, enabled: infos.filter((i) => i.available).map((i) => i.kind) })}
        />
        Auto: use every shell that is available
      </label>
      <ul className="shells-list">
        {infos.map((info) => {
          const on = selection.auto ? (resolved ? resolved.includes(info.kind) : info.available) : selection.enabled.includes(info.kind);
          const detail = info.available
            ? [info.path, info.python ? `Python: ${info.python}` : "", info.workspacePathExample ? `Workspace: ${info.workspacePathExample}` : ""].filter(Boolean).join(" · ")
            : info.reason ?? "Not available";
          return (
            <li key={info.kind} className={info.available ? undefined : "unavailable"}>
              <label className="ts-check" title={detail || undefined}>
                <input
                  type="checkbox"
                  checked={on}
                  disabled={!info.available}
                  onChange={(e) => save(toggleShell(selection, info.kind, e.target.checked, infos))}
                />
                {shellLabel(info.kind)}
              </label>
              <span className="shells-detail mono" title={detail || undefined}>{detail}</span>
              <label className="shells-default" title="Used when the agent does not ask for a particular shell">
                <input
                  type="radio"
                  name={`${uid}-default`}
                  checked={defaultKind === info.kind}
                  disabled={!info.available}
                  onChange={() => save(setDefaultShell(selection, info.kind, infos))}
                />
                Default
              </label>
            </li>
          );
        })}
      </ul>
      {selection.auto && (
        <p className="modal-help">
          In Auto the backend picks the default shell{settings.shell_default ? ` (now ${shellLabel(settings.shell_default)})` : ""}.
        </p>
      )}
    </fieldset>
  );
}
