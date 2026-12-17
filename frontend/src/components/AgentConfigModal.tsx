import { useState } from "react";
import { useConfig } from "../store";
import { AGENT_ROLES } from "../roles";
import { keyFor, runtimeAndProvider, modelsForKey } from "../models";
import { Icon } from "./icons";
import { Button, ModalHeader } from "./ui/Primitives";
import { useEscapeClose } from "../hooks/useEscapeClose";

export interface AgentConfigValues {
  id?: string;
  name: string;
  // these mirror a blueprint / roster agent, which carry `null` (not just `undefined`) for "unset"
  role?: string | null;
  tier?: string | null;
  provider_id?: string | null;
  model?: string | null;
  runtime?: string | null;
  system_prompt?: string | null;
  description?: string | null;
  mcp_ids?: string[] | null; // external MCP servers this agent gets (ADR-046) — e.g. solver → IDA/Burp
  reasoning_effort?: string | null; // low|medium|high — reasoning effort; "" = provider default
}

export function AgentConfigModal({
  title,
  initial,
  showDescription = true,
  onSave,
  onClose,
}: {
  title: string;
  initial?: Partial<AgentConfigValues>;
  showDescription?: boolean;
  onSave: (v: AgentConfigValues) => void | Promise<void>;
  onClose: () => void;
}) {
  const overlayRef = useEscapeClose(onClose);
  const { roles, runtimes, blueprints, mcpServers } = useConfig();
  const enabledMcp = mcpServers.filter((m) => m.enabled);

  const [name, setName] = useState(initial?.name ?? "");
  const [role, setRole] = useState(initial?.role ?? "");
  const [model, setModel] = useState(initial?.model ?? "");
  const [providerKey, setProviderKey] = useState(
    keyFor(initial?.runtime ?? "claude", initial?.provider_id, runtimes),
  );
  const [prompt, setPrompt] = useState(initial?.system_prompt ?? "");
  const [description, setDescription] = useState(initial?.description ?? "");
  const [mcpIds, setMcpIds] = useState<string[]>(initial?.mcp_ids ?? []);
  const [effort, setEffort] = useState(initial?.reasoning_effort ?? "");
  const [busy, setBusy] = useState(false);
  const roleDef = roles.find((r) => r.key === role.trim());
  const rtDef = runtimes.find((r) => r.key === providerKey);
  const rtModels = modelsForKey(providerKey, runtimes);
  const selRuntime = runtimeAndProvider(providerKey, runtimes).runtime;
  const mcpNative = selRuntime === "claude" || selRuntime === "copilot" || selRuntime === "codex";
  // Reasoning-effort is honored by claude / codex / own-loop reasoning models; copilot & cursor ignore it.
  const effortSupported = selRuntime === "claude" || selRuntime === "codex" || selRuntime === "openai";
  function toggleMcp(id: string) {
    setMcpIds((ids) => (ids.includes(id) ? ids.filter((x) => x !== id) : [...ids, id]));
  }
  function pickProvider(key: string) {
    setProviderKey(key);
    // model id spaces differ per provider — drop a model that the new provider doesn't offer
    if (model && !modelsForKey(key, runtimes).includes(model)) setModel("");
  }
  /** Prefill the form from a saved blueprint (the "select blueprint or no" step). */
  function applyBlueprint(id: string) {
    const b = blueprints.find((x) => x.id === id);
    if (!b) return;
    if (b.name) setName(b.name);
    setRole(b.role ?? "");
    const key = keyFor(b.runtime ?? "claude", b.provider_id, runtimes);
    setProviderKey(key);
    setModel(b.model && modelsForKey(key, runtimes).includes(b.model) ? b.model : "");
    setPrompt(b.system_prompt ?? "");
    if (b.description) setDescription(b.description);
    setMcpIds(b.mcp_ids ?? []);
    setEffort(b.reasoning_effort ?? "");
  }

  async function save() {
    if (!name.trim() || busy) return;
    setBusy(true);
    const { runtime, provider_id } = runtimeAndProvider(providerKey, runtimes);
    try {
      await onSave({
        id: initial?.id,
        name: name.trim(),
        role: role.trim() || undefined,
        provider_id,
        model: model.trim() || undefined,
        runtime,
        system_prompt: prompt.trim() || undefined,
        description: description.trim() || undefined,
        mcp_ids: mcpIds,
        reasoning_effort: effort || undefined,
      });
      onClose();
    } finally {
      setBusy(false);
    }
  }

  return (
    <div ref={overlayRef} className="modal-overlay" onMouseDown={onClose}>
      <div className="modal" role="dialog" aria-modal="true" aria-label={title} onMouseDown={(e) => e.stopPropagation()}>
        <ModalHeader title={title} onClose={onClose} />

        <div className="modal-body">
          {!initial?.id && blueprints.length > 0 && (
            <div className="field">
              <label htmlFor="ac-blueprint">Load from blueprint <span className="modal-opt">Optional</span></label>
              <select
                id="ac-blueprint"
                defaultValue=""
                onChange={(e) => {
                  if (e.target.value) applyBlueprint(e.target.value);
                  e.target.value = "";
                }}
              >
                <option value="">Start blank</option>
                {blueprints.map((b) => (
                  <option key={b.id} value={b.id}>
                    {b.role ? `${b.role} · ${b.name}` : b.name}
                  </option>
                ))}
              </select>
            </div>
          )}
          <div className="field-row">
            <div className="field">
              <label htmlFor="ac-name">Name <span className="modal-req" aria-hidden>*</span></label>
              <input
                id="ac-name"
                required
                value={name}
                autoFocus
                spellCheck={false}
                placeholder="e.g. planner-1"
                onChange={(e) => setName(e.target.value)}
              />
            </div>
            <div className="field">
              <label htmlFor="ac-role">Role</label>
              <input
                id="ac-role"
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
            <div className="field" style={{ flex: 3 }}>
              <label htmlFor="ac-provider">Provider</label>
              <select id="ac-provider" value={providerKey} onChange={(e) => pickProvider(e.target.value)} title="The agent runtime or provider that backs this agent">
                {(runtimes.length ? runtimes : [{ key: "claude", label: "Claude Code" }, { key: "copilot", label: "Copilot CLI" }]).map(
                  (r) => (
                    <option key={r.key} value={r.key}>
                      {r.label}
                    </option>
                  ),
                )}
              </select>
            </div>
            <div className="field" style={{ flex: 3 }}>
              <label htmlFor="ac-model">Model</label>
              <select id="ac-model" className="mono" value={model} onChange={(e) => setModel(e.target.value)}>
                <option value="">
                  {rtDef?.default ? `Default (${rtDef.default})` : "Default (login)"}
                </option>
                {rtModels.map((m) => (
                  <option key={m} value={m}>
                    {m}
                  </option>
                ))}
              </select>
            </div>
            <div className="field" style={{ flex: 2 }}>
              <label htmlFor="ac-effort" title="How hard the model thinks. Honored by Claude, Codex and reasoning models on the own-loop runtime">
                Reasoning effort
              </label>
              <select id="ac-effort" value={effort} onChange={(e) => setEffort(e.target.value)} disabled={!effortSupported}>
                <option value="">Default</option>
                <option value="low">Low</option>
                <option value="medium">Medium</option>
                <option value="high">High</option>
              </select>
            </div>
          </div>
          {effort && !effortSupported && (
            <div className="modal-warn" role="note">
              <Icon name="warning" size={13} />
              <span>Reasoning effort isn't wired on the {selRuntime} runtime. This seat will run at its default.</span>
            </div>
          )}
          {(selRuntime === "cursor" || selRuntime === "codex") && (
            <div className="modal-warn" role="note" data-testid="ungated-runtime-warning">
              <Icon name="warning" size={13} />
              <span>
                The {selRuntime} runtime has no per-command approval gate: its own shell and file tools run without
                asking, even in a supervised or assisted pentest. Use the Docker sandbox, or Claude / Copilot /
                an OpenAI-compatible seat where you need approvals.
              </span>
            </div>
          )}

          {enabledMcp.length > 0 && (
            <div className="field">
              <label id="ac-mcp-label">MCP servers</label>
              <div className="mcp-picker" role="group" aria-labelledby="ac-mcp-label">
                {enabledMcp.map((m) => (
                  <label key={m.id} className={`mcp-pick ${mcpIds.includes(m.id) ? "on" : ""}`}>
                    <input type="checkbox" checked={mcpIds.includes(m.id)} onChange={() => toggleMcp(m.id)} />
                    <span>{m.name}</span>
                    <span className="mcp-pick-t">{m.transport}</span>
                  </label>
                ))}
              </div>
              <span className="field-hint">
                External tools this agent can drive — for example give solvers IDA or Burp, not the overseer.
              </span>
              {mcpIds.length > 0 && !mcpNative && (
                <div className="modal-warn" role="note">
                  <Icon name="warning" size={13} />
                  <span>
                    MCP is wired only on Claude, Copilot and Codex. This runtime ({selRuntime}) will run without
                    these servers.
                  </span>
                </div>
              )}
            </div>
          )}

          <div className="field">
            <label htmlFor="ac-prompt">System prompt</label>
            <textarea
              id="ac-prompt"
              rows={6}
              value={prompt}
              placeholder={
                roleDef
                  ? "Leave blank to use this role's built-in instructions (shown below), or type here to override them."
                  : "You are a … . Focus on … . When unsure, use the ask_user tool."
              }
              onChange={(e) => setPrompt(e.target.value)}
            />
            {roleDef && (
              <div className="role-default">
                <div className="role-default-head">
                  <span>Built-in instructions for “{roleDef.label}”, used if left blank</span>
                  <Button type="button" variant="ghost" size="sm" onClick={() => setPrompt(roleDef.prompt)}>
                    Load to edit
                  </Button>
                </div>
                <pre className="role-default-body">{roleDef.prompt}</pre>
              </div>
            )}
          </div>

          {showDescription && (
            <div className="field">
              <label htmlFor="ac-description">Description</label>
              <input
                id="ac-description"
                value={description}
                spellCheck={false}
                placeholder="Short note about this agent"
                onChange={(e) => setDescription(e.target.value)}
              />
            </div>
          )}
        </div>

        <div className="modal-foot">
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" disabled={!name.trim() || busy} onClick={save}>
            {busy ? "Saving…" : "Save"}
          </Button>
        </div>
      </div>
    </div>
  );
}
