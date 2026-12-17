import { useState } from "react";
import type { SpawnPreset } from "../types";
import { useSessions, usePentests, useConfig } from "../store";
import { spawnClaude } from "../ws";
import { AGENT_ROLES } from "../roles";
import { keyFor, runtimeAndProvider, modelsForKey } from "../models";
import { Icon } from "./icons";
import { useEscapeClose } from "../hooks/useEscapeClose";

export function SpawnAgentModal({ preset, onClose }: { preset: SpawnPreset; onClose: () => void }) {
  const overlayRef = useEscapeClose(onClose);
  const sessions = useSessions();
  const { activeId } = usePentests();
  const { blueprints, runtimes, mcpServers } = useConfig();
  const treeAgents = sessions.filter(
    (s) => s.pentestId === activeId && (s.kind ?? "agent") === "agent",
  );
  const enabledMcp = mcpServers.filter((m) => m.enabled);

  const [parentId, setParentId] = useState(preset.parentId ?? "");
  const [blueprintId, setBlueprintId] = useState(preset.blueprint_id ?? "");
  const [name, setName] = useState(preset.name ?? "");
  const [role, setRole] = useState(preset.role ?? "");
  const [model, setModel] = useState(preset.model ?? "");
  const [providerKey, setProviderKey] = useState(keyFor(preset.runtime ?? "claude", undefined, runtimes));
  const [prompt, setPrompt] = useState(preset.system_prompt ?? "");
  const [context, setContext] = useState(preset.context ?? "");
  // Per-agent MCP servers (ADR-046) — pre-checked from each server's "attach by default" flag.
  const [mcpIds, setMcpIds] = useState<string[]>(
    preset.mcp_ids ?? mcpServers.filter((m) => m.enabled && m.default_on).map((m) => m.id),
  );
  const [busy, setBusy] = useState(false);
  const rtDef = runtimes.find((r) => r.key === providerKey);
  const rtModels = modelsForKey(providerKey, runtimes);
  const selRuntime = runtimeAndProvider(providerKey, runtimes).runtime;
  const mcpNative = selRuntime === "claude" || selRuntime === "copilot" || selRuntime === "codex";
  function toggleMcp(id: string) {
    setMcpIds((ids) => (ids.includes(id) ? ids.filter((x) => x !== id) : [...ids, id]));
  }
  function pickProvider(key: string) {
    setProviderKey(key);
    if (model && !modelsForKey(key, runtimes).includes(model)) setModel("");
  }

  function applyBlueprint(id: string) {
    setBlueprintId(id);
    const b = blueprints.find((x) => x.id === id);
    if (b) {
      if (!name) setName(b.name);
      setRole(b.role ?? "");
      setModel(b.model ?? "");
      if (b.runtime) setProviderKey(keyFor(b.runtime, b.provider_id, runtimes));
      setPrompt(b.system_prompt ?? "");
    }
  }

  async function spawn() {
    if (!name.trim() || busy) return;
    setBusy(true);
    try {
      await spawnClaude({
        name: name.trim(),
        role: role.trim() || undefined,
        system_prompt: prompt.trim() || undefined,
        model: model.trim() || undefined,
        ...runtimeAndProvider(providerKey, runtimes),
        task: context.trim() || undefined,
        parentId: parentId || null, // attach as a child of the selected agent (draws a map edge)
        mcp_ids: mcpIds, // per-agent MCP servers (empty = none; ADR-046)
      });
      onClose();
    } finally {
      setBusy(false);
    }
  }

  return (
    <div ref={overlayRef} className="modal-overlay" onMouseDown={onClose}>
      <div className="modal" onMouseDown={(e) => e.stopPropagation()}>
        <div className="modal-head">
          <span>New agent</span>
          <button className="x" onClick={onClose} title="Close" aria-label="Close">
            <Icon name="close" size={16} />
          </button>
        </div>

        <div className="modal-body">
          <div className="field-row">
            <div className="field">
              <label>Attach to (parent)</label>
              <select value={parentId} onChange={(e) => setParentId(e.target.value)}>
                <option value="">Root (the pentest)</option>
                {treeAgents.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.role ? `${s.role} · ` : ""}
                    {s.name}
                  </option>
                ))}
              </select>
            </div>
            <div className="field">
              <label>From blueprint (optional)</label>
              <select value={blueprintId} onChange={(e) => applyBlueprint(e.target.value)}>
                <option value="">Custom</option>
                {blueprints.map((b) => (
                  <option key={b.id} value={b.id}>
                    {b.name}
                    {b.role ? ` (${b.role})` : ""}
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div className="field-row">
            <div className="field">
              <label>Name *</label>
              <input
                value={name}
                autoFocus
                spellCheck={false}
                placeholder="e.g. planner-2"
                onChange={(e) => setName(e.target.value)}
              />
            </div>
            <div className="field">
              <label>Role</label>
              <input
                list="agent-roles"
                value={role}
                spellCheck={false}
                placeholder="Pick a role…"
                onChange={(e) => setRole(e.target.value)}
              />
              <datalist id="agent-roles">
                {AGENT_ROLES.map((r) => (
                  <option key={r} value={r} />
                ))}
              </datalist>
            </div>
          </div>

          <div className="field-row">
            <div className="field">
              <label>Provider (runtime)</label>
              <select value={providerKey} onChange={(e) => pickProvider(e.target.value)}>
                {(runtimes.length ? runtimes : [{ key: "claude", label: "Claude Code" }, { key: "copilot", label: "Copilot CLI" }]).map(
                  (r) => (
                    <option key={r.key} value={r.key}>
                      {r.label}
                    </option>
                  ),
                )}
              </select>
            </div>
            <div className="field" style={{ flex: 2 }}>
              <label>Model</label>
              <select value={model} onChange={(e) => setModel(e.target.value)}>
                <option value="">{rtDef?.default ? `Default (${rtDef.default})` : "Default (login)"}</option>
                {rtModels.map((m) => (
                  <option key={m} value={m}>
                    {m}
                  </option>
                ))}
              </select>
            </div>
          </div>

          {enabledMcp.length > 0 && (
            <div className="field">
              <label>MCP servers (external tools this agent can drive)</label>
              <div className="mcp-picker">
                {enabledMcp.map((m) => (
                  <label key={m.id} className={`mcp-pick ${mcpIds.includes(m.id) ? "on" : ""}`}>
                    <input type="checkbox" checked={mcpIds.includes(m.id)} onChange={() => toggleMcp(m.id)} />
                    <span>{m.name}</span>
                    <span className="mcp-pick-t">{m.transport}</span>
                  </label>
                ))}
              </div>
              {mcpIds.length > 0 && !mcpNative && (
                <div className="ve-sub mcp-warn">
                  ⚠ MCP is wired only on Claude / Copilot / Codex — the selected runtime ({selRuntime}) will run
                  without these servers.
                </div>
              )}
            </div>
          )}

          <div className="field">
            <label>System prompt (what this agent should do)</label>
            <textarea
              rows={4}
              value={prompt}
              placeholder="You are a … . Adjust this when re-spawning a variant."
              onChange={(e) => setPrompt(e.target.value)}
            />
          </div>

          <div className="field">
            <label>Context handed to this agent</label>
            <textarea
              rows={3}
              value={context}
              placeholder="Which files or areas, prior findings, scope, priorities, exclusions…"
              onChange={(e) => setContext(e.target.value)}
            />
          </div>
        </div>

        <div className="modal-foot">
          <button className="btn" onClick={onClose}>
            Cancel
          </button>
          <button className="btn primary" disabled={!name.trim() || busy} onClick={spawn}>
            {busy ? "Spawning…" : <><Icon name="play" size={13} /> Spawn agent</>}
          </button>
        </div>
      </div>
    </div>
  );
}
