import { useState } from "react";
import { useConfig } from "../store";
import { saveBlueprint, deleteBlueprint } from "../ws";
import { RightPanel } from "./RightPanel";
import { AgentConfigModal, type AgentConfigValues } from "./AgentConfigModal";
import { Badge, Button, EmptyState } from "./ui/Primitives";

export function BlueprintsManager({ onClose }: { onClose: () => void }) {
  const { blueprints } = useConfig();
  const [editBp, setEditBp] = useState<Partial<AgentConfigValues> | null>(null);

  return (
    <>
      <RightPanel title="Agent blueprints" storageKey="panelWidth.blueprints" onClose={onClose}>
        <p className="modal-help">
          Reusable agents: a role, a model and a system prompt. Assign them to any pentest from its settings.
        </p>

        {blueprints.length === 0 ? (
          <EmptyState
            icon="agents"
            title="No blueprints yet"
            description="Save an agent configuration once and reuse it across pentests."
            action={
              <Button variant="primary" icon="plus" onClick={() => setEditBp({})}>
                New blueprint
              </Button>
            }
          />
        ) : (
          <>
            <div className="modal-list">
              {blueprints.map((b) => {
                const model = b.model || b.tier;
                const rest = [b.system_prompt ? "Custom prompt" : null, b.description].filter(Boolean).join(" · ");
                return (
                <div key={b.id} className="prov">
                  <div className="prov-main">
                    <span className="prov-name">{b.name}</span>
                    {b.role && <Badge tone="accent">{b.role}</Badge>}
                    <span className="modal-row-actions">
                      <Button variant="ghost" size="sm" onClick={() => setEditBp(b)}>
                        Edit
                      </Button>
                      <Button
                        variant="ghost"
                        size="sm"
                        className="modal-remove"
                        aria-label={`Remove ${b.name}`}
                        onClick={() => deleteBlueprint(b.id)}
                      >
                        Remove
                      </Button>
                    </span>
                  </div>
                  <div className="prov-meta">
                    {model && <span className="mono">{model}</span>}
                    {model && rest ? " · " : ""}
                    {rest || (model ? "" : "No details")}
                  </div>
                </div>
                );
              })}
            </div>
            <Button className="modal-add" variant="primary" icon="plus" onClick={() => setEditBp({})}>
              New blueprint
            </Button>
          </>
        )}
      </RightPanel>

      {editBp && (
        <AgentConfigModal
          title={editBp.id ? "Edit blueprint" : "New agent blueprint"}
          initial={editBp}
          onSave={(v) => saveBlueprint(v as AgentConfigValues & { name: string })}
          onClose={() => setEditBp(null)}
        />
      )}
    </>
  );
}
