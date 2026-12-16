import { useState } from "react";
import type { Pentest, PentestAgent, Provider } from "../types";
import { useConfig } from "../store";
import { testProvider, testMcpServer } from "../ws";
import { keyFor, runtimeAndProvider, modelsForKey, providerLabel, shortModel } from "../models";
import { Icon } from "./icons";
import { Button, ModalHeader } from "./ui/Primitives";
import { useEscapeClose } from "../hooks/useEscapeClose";

// "Test configuration": before launching, verify every seat's connection + model is real and that
// every attached MCP server is reachable. Reuses the same probes as Settings (testProvider / testMcpServer)
// but rolled up over the whole roster, so the operator catches a dead model (e.g. a stale gpt-5.x-codex seat)
// or an unreachable IDA/Burp MCP up front instead of mid-run.

type Probe = "running" | "ok" | "fail";
type ConnResult = { key: string; label: string; state: Probe; detail: string; models: string[] };
type SeatResult = { seat: PentestAgent; label: string; state: "ok" | "unknown" | "default" | "unconfigured"; note: string };
type McpResult = { id: string; name: string; state: Probe; detail: string };

function providerForKey(key: string, providers: Provider[], runtimes: ReturnType<typeof useConfig>["runtimes"]) {
  const rt = runtimeAndProvider(key, runtimes);
  if (rt.provider_id) return providers.find((p) => p.id === rt.provider_id);
  return providers.find((p) => p.kind === rt.runtime); // login runtimes (claude/copilot/cursor/codex)
}

export function ConfigTestModal({ pentest, onClose }: { pentest: Pentest; onClose: () => void }) {
  const overlayRef = useEscapeClose(onClose);
  const { providers, runtimes, mcpServers } = useConfig();
  const roster: PentestAgent[] = pentest.agents ?? [];
  const [busy, setBusy] = useState(false);
  const [ran, setRan] = useState(false);
  const [conns, setConns] = useState<ConnResult[]>([]);
  const [seats, setSeats] = useState<SeatResult[]>([]);
  const [mcps, setMcps] = useState<McpResult[]>([]);

  async function run() {
    setBusy(true);
    setRan(true);

    // 1) unique connections across the roster
    const seatConfigured = roster.filter((a) => (a.runtime || "").trim());
    const uniqKeys = [...new Set(seatConfigured.map((a) => keyFor(a.runtime, a.provider_id, runtimes)))];
    const connResults: ConnResult[] = [];
    const modelsByKey: Record<string, string[]> = {};
    for (const key of uniqKeys) {
      const label = providerLabel(runtimeAndProvider(key, runtimes).runtime, runtimeAndProvider(key, runtimes).provider_id, runtimes);
      const prov = providerForKey(key, providers, runtimes);
      if (!prov) {
        connResults.push({ key, label, state: "fail", detail: "No matching connection is configured. Add it in Settings › Connections.", models: [] });
        modelsByKey[key] = modelsForKey(key, runtimes);
        continue;
      }
      const res = await testProvider(prov.id);
      const models = res.models ?? modelsForKey(key, runtimes);
      modelsByKey[key] = models;
      connResults.push({ key, label, state: res.ok ? "ok" : "fail", detail: res.detail || (res.ok ? "Connected" : "Failed"), models });
    }
    setConns(connResults);

    // 2) per-seat model membership (against the freshly-pulled list)
    const seatResults: SeatResult[] = roster.map((seat) => {
      const label = `${seat.role || "—"}`;
      if (!(seat.runtime || "").trim()) return { seat, label, state: "unconfigured", note: "No runtime or model selected for this seat" };
      const key = keyFor(seat.runtime, seat.provider_id, runtimes);
      const models = modelsByKey[key] ?? modelsForKey(key, runtimes);
      if (!seat.model) return { seat, label, state: "default", note: `Uses the connection default (${providerLabel(runtimeAndProvider(key, runtimes).runtime, runtimeAndProvider(key, runtimes).provider_id, runtimes)})` };
      if (models.length === 0) return { seat, label, state: "default", note: `“${shortModel(seat.model)}” — the connection returned no model list to check against` };
      if (models.includes(seat.model)) return { seat, label, state: "ok", note: shortModel(seat.model) };
      return { seat, label, state: "unknown", note: `“${seat.model}” is not in the connection's live model list. It was likely renamed or removed.` };
    });
    setSeats(seatResults);

    // 3) unique MCP servers attached across the roster
    const attached = [...new Set(roster.flatMap((a) => a.mcp_ids ?? []))];
    const mcpResults: McpResult[] = [];
    for (const id of attached) {
      const srv = mcpServers.find((m) => m.id === id);
      if (!srv) {
        mcpResults.push({ id, name: id, state: "fail", detail: "Server no longer exists" });
        continue;
      }
      const res = await testMcpServer(id);
      mcpResults.push({ id, name: srv.name, state: res.ok ? "ok" : "fail", detail: res.ok ? `${res.tools.length} tool${res.tools.length === 1 ? "" : "s"}` : res.detail });
    }
    setMcps(mcpResults);

    setBusy(false);
  }

  const anyFail =
    conns.some((c) => c.state === "fail") ||
    seats.some((s) => s.state === "unknown" || s.state === "unconfigured") ||
    mcps.some((m) => m.state === "fail");

  return (
    <div ref={overlayRef} className="modal-overlay" onMouseDown={onClose}>
      <div
        className="modal cfgtest-modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby="cfgtest-title"
        onMouseDown={(e) => e.stopPropagation()}
      >
        <ModalHeader id="cfgtest-title" title="Test configuration" onClose={onClose} />
        <div className="cfgtest-body">
          <p className="modal-help">
            Checks every stage’s connection and model and every attached MCP server, so a dead model or an
            unreachable tool shows up here rather than mid-run.
          </p>

          {!ran && (
            <div className="cfgtest-empty">
              {roster.length === 0
                ? "No agents configured yet. Add stages first."
                : `Ready to test ${roster.length} stage${roster.length === 1 ? "" : "s"}.`}
            </div>
          )}

          {ran && (
            <>
              <h3 className="cfgtest-section">Connections</h3>
              {busy && conns.length === 0 && <div className="cfgtest-row muted">Testing connections…</div>}
              {!busy && conns.length === 0 && (
                <div className="cfgtest-row muted">No configured connections in this roster</div>
              )}
              {conns.map((c) => (
                <div key={c.key} className={`cfgtest-row ${c.state}`}>
                  <StateDot state={c.state} />
                  <span className="cfgtest-name">{c.label}</span>
                  <span className="cfgtest-detail">{c.detail}</span>
                </div>
              ))}

              <h3 className="cfgtest-section">Models</h3>
              {seats.map((s, i) => (
                <div key={i} className={`cfgtest-row ${s.state === "ok" || s.state === "default" ? "ok" : "warn"}`}>
                  <StateDot state={s.state === "ok" || s.state === "default" ? "ok" : "warn"} />
                  <span className="cfgtest-name">{s.label}</span>
                  <span className="cfgtest-detail">{s.note}</span>
                </div>
              ))}

              <h3 className="cfgtest-section">MCP servers</h3>
              {!busy && mcps.length === 0 && <div className="cfgtest-row muted">None attached to any seat</div>}
              {mcps.map((m) => (
                <div key={m.id} className={`cfgtest-row ${m.state}`}>
                  <StateDot state={m.state} />
                  <span className="cfgtest-name">{m.name}</span>
                  <span className="cfgtest-detail">{m.detail}</span>
                </div>
              ))}

              {!busy && (
                <div className={`cfgtest-summary ${anyFail ? "warn" : "ok"}`} role="status">
                  <Icon name={anyFail ? "warning" : "check"} size={14} />
                  {anyFail ? "Some checks need attention." : "All checks passed. The configuration looks good."}
                </div>
              )}
            </>
          )}
        </div>
        <div className="modal-foot cfgtest-foot">
          <Button onClick={onClose}>Close</Button>
          <Button variant="primary" onClick={run} disabled={busy || roster.length === 0}>
            {busy ? "Testing…" : ran ? "Run again" : "Run tests"}
          </Button>
        </div>
      </div>
    </div>
  );
}

function StateDot({ state }: { state: Probe | "warn" }) {
  const cls = state === "ok" ? "ok" : state === "running" ? "running" : state === "warn" ? "warn" : "fail";
  const label = state === "ok" ? "Passed" : state === "running" ? "Running" : state === "warn" ? "Needs attention" : "Failed";
  return (
    <span className={`cfgtest-dot ${cls}`} role="img" aria-label={label} title={label}>
      <Icon name={state === "ok" ? "check" : state === "running" ? "dots" : state === "warn" ? "warning" : "close"} size={11} />
    </span>
  );
}
