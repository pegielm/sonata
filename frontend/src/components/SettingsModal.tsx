import { useId, useState, type ReactNode } from "react";
import { useConfig, store } from "../store";
import { prompt, confirm, toast } from "../toast";
import {
  THEMES,
  setTheme,
  useTheme,
  useOverrides,
  setOverrides,
  resetOverrides,
  useCustomThemes,
  saveCustomTheme,
  deleteCustomTheme,
  loadCustomTheme,
  UI_MODES,
  useUiMode,
  setUiMode,
  type UiMode,
  type ThemeOverrides,
} from "../theme";
import type { AppSettings, McpServer, McpTestResult, PipelinePreset, Provider } from "../types";
import { AgentShells } from "./AgentShells";
import { claudeTokenError, claudeTokenPatch } from "../claudeToken";
import { autoWindowLines, parseContextWindow, readContextWindow } from "../contextWindow";
import { THINKING_OPTIONS, acceptsReasoning, effortLabel, effortLevels, thinkingFrom, thinkingValue, type Thinking } from "../reasoning";
import {
  createProvider,
  deleteProvider,
  saveSettings,
  testProvider,
  setProviderContextWindow,
  setProviderReasoning,
  saveMcpServer,
  deleteMcpServer,
  testMcpServer,
  updatePreset,
  deletePreset,
  testNotification,
} from "../ws";
import { Icon } from "./icons";
import { Badge, Button, EmptyState, IconButton, ModalHeader } from "./ui/Primitives";
import { LessonsPanel } from "./LessonsPanel";
import {
  SEARCH_PROVIDERS, cacheTtlError, providerWarning, researchFormFrom, researchPatch, searxngUrlError,
  type ResearchForm, type ResearchSecret,
} from "../researchSettings";
import { parsePriceRows, priceRows, type PriceRow } from "./pipeline";
import {
  NOTIFY_EVENTS, NOTIFY_FORMATS, NOTIFY_SEVERITIES, delayError, missingUrl, notifyFormFrom, notifyPatch,
  webhookUrlError, type NotifyForm,
} from "../notifySettings";
import { useEscapeClose } from "../hooks/useEscapeClose";

// ---- provider add-form metadata (moved verbatim from the old SettingsPanel) ----
type KindMeta = {
  label: string;
  login?: boolean;
  keyField: "none" | "optional" | "required";
  keyLabel?: string;
  baseUrl?: "hidden" | "editable";
  baseDefault?: string;
  nameField?: boolean;
  models?: boolean;
  note: string;
};

const KIND_META: Record<string, KindMeta> = {
  claude: { label: "Claude", login: true, keyField: "none",
    note: "Runs on your Claude CLI login, no API key needed. Add it, then use Test to confirm the login and pull its models." },
  copilot: { label: "Copilot", login: true, keyField: "none",
    note: "Runs on your GitHub Copilot CLI login, no API key needed. Test confirms it is installed and logged in." },
  cursor: { label: "Cursor", login: true, keyField: "optional", keyLabel: "Cursor API key",
    note: "Runs on your cursor-agent CLI login. An API key (CURSOR_API_KEY) is optional. Test runs one real headless turn." },
  codex: { label: "Codex", login: true, keyField: "none",
    note: "Runs on your ChatGPT or Codex login (openai-codex SDK), no API key needed. Test runs one real turn to confirm auth." },
  gemini: { label: "Gemini", keyField: "required", keyLabel: "Gemini API key", models: true,
    note: "Google Gemini via its OpenAI-compatible endpoint. Needs a Gemini API key." },
  antigravity: { label: "Antigravity", keyField: "required", keyLabel: "Gemini API key", models: true,
    note: "Antigravity's models are Gemini models, reached via Gemini's OpenAI-compatible endpoint. Needs a Gemini API key." },
  openai: { label: "OpenAI", keyField: "required", keyLabel: "OpenAI API key", models: true,
    note: "OpenAI API. Needs an API key." },
  deepseek: { label: "DeepSeek", keyField: "required", keyLabel: "DeepSeek API key", models: true,
    note: "DeepSeek API. Needs an API key." },
  ollama: { label: "Ollama", keyField: "none", baseUrl: "editable", baseDefault: "http://localhost:11434/v1", models: true,
    note: "Local Ollama, or a separate GPU host. Set its base URL; no API key needed." },
  "openai-compatible": { label: "OpenAI-compatible", keyField: "required", keyLabel: "API key", baseUrl: "editable",
    nameField: true, models: true,
    note: "Any OpenAI-compatible endpoint (OpenRouter, Groq, Together, vLLM…). Set the base URL and API key." },
};
const KINDS = Object.keys(KIND_META);

const TABS = [
  { id: "connections", label: "Connections", icon: "settings" },
  { id: "mcp", label: "MCP servers", icon: "branch" },
  { id: "presets", label: "Presets", icon: "folder" },
  { id: "appearance", label: "Appearance", icon: "palette" },
  { id: "display", label: "Display", icon: "eye" },
  { id: "context", label: "Context", icon: "sliders" },
  { id: "lessons", label: "Lessons", icon: "document" },
  { id: "notifications", label: "Notifications", icon: "send" },
  { id: "research", label: "Research", icon: "search" },
] as const;
type TabId = (typeof TABS)[number]["id"];

export function SettingsModal({ onClose }: { onClose: () => void }) {
  const overlayRef = useEscapeClose(onClose);
  const [tab, setTab] = useState<TabId>("connections");
  return (
    <div ref={overlayRef} className="modal-overlay" onMouseDown={onClose}>
      <div
        className="modal settings-modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby="settings-title"
        onMouseDown={(e) => e.stopPropagation()}
      >
        <ModalHeader id="settings-title" title="Settings" onClose={onClose} />
        <div className="settings-wrap">
          <nav className="settings-tabs" aria-label="Settings sections">
            {TABS.map((t) => (
              <button
                key={t.id}
                className={`settings-tab ${tab === t.id ? "on" : ""}`}
                aria-current={tab === t.id ? "page" : undefined}
                onClick={() => setTab(t.id)}
              >
                <Icon name={t.icon} size={14} />
                <span>{t.label}</span>
              </button>
            ))}
          </nav>
          <div className="settings-pane">
            {tab === "connections" && <ConnectionsTab />}
            {tab === "mcp" && <McpTab />}
            {tab === "presets" && <PresetsTab />}
            {tab === "appearance" && <AppearanceTab />}
            {tab === "display" && <DisplayTab />}
            {tab === "context" && <ContextTab />}
            {tab === "lessons" && <LessonsPanel />}
            {tab === "notifications" && <NotificationsTab />}
            {tab === "research" && <ResearchTab />}
          </div>
        </div>
      </div>
    </div>
  );
}

/** Section heading inside a settings pane: 13px title on the left, optional actions on the right. */
function SectionHead({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="rp-section">
      <h3 className="modal-section-title">{title}</h3>
      {children && <span className="modal-row-actions">{children}</span>}
    </div>
  );
}

/** Result line under a connection / MCP row after a test. */
function TestResult({ ok, busy, children }: { ok?: boolean; busy?: boolean; children: ReactNode }) {
  return (
    <div className={`prov-test-res ${busy ? "" : ok === true ? "ok" : ok === false ? "bad" : ""}`}>
      {!busy && ok === true && <Icon name="check" size={12} />}
      {!busy && ok === false && <Icon name="close" size={12} />}
      <span>{children}</span>
    </div>
  );
}

// ---------- Connections (LLM providers) ----------
/** Model list that stays compact — a count + an expandable scroll box, so a provider with a long live
 * model list (Cursor) doesn't clobber the row (the operator's "better model listing" ask). */
function ModelList({ models }: { models?: string | null }) {
  const [open, setOpen] = useState(false);
  const list = (models ?? "").split(",").map((s) => s.trim()).filter(Boolean);
  if (!list.length) return null;
  return (
    <div className="model-list">
      <button className="model-list-toggle" aria-expanded={open} onClick={() => setOpen((o) => !o)}>
        <Icon name={open ? "chevron-down" : "chevron-right"} size={12} />
        {list.length} model{list.length === 1 ? "" : "s"}
      </button>
      {open && (
        <div className="model-list-box">
          {list.map((m) => (
            <span key={m} className="model-chip">{m}</span>
          ))}
        </div>
      )}
    </div>
  );
}

/** A backend message as a sentence: capitalised, with closing punctuation. */
const sentence = (text: string): string => {
  const t = text.trim();
  return t ? t[0].toUpperCase() + t.slice(1) + (/[.!?]$/.test(t) ? "" : ".") : t;
};

/** Per-connection context window: the windows the provider reports per model (auto), and the operator's
 * manual override (empty = use auto). Input is validated as typed ("128k" and "1m" are accepted); a value
 * the backend refuses stays in the field with the backend's message instead of being silently dropped.
 * Only for own-loop kinds — the Claude / Copilot / Cursor / Codex runtimes resolve their own context. */
function ContextWindowField({ provider }: { provider: Provider }) {
  const [text, setText] = useState("");
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  const msgId = useId();
  if (!acceptsReasoning(provider.kind)) return null;
  const ctx = readContextWindow(provider);
  const autoLines = autoWindowLines(ctx);
  const parsed = parseContextWindow(text);
  const error = text.trim() ? parsed.error ?? failure : failure;

  async function save(clear = false) {
    if (busy) return;
    if (!clear && parsed.value === null) return;
    setBusy(true);
    setFailure(null);
    setSaved(false);
    try {
      const result = await setProviderContextWindow(provider.id, clear ? null : parsed.value);
      if (!result.ok) return setFailure(`${sentence(result.error)} Nothing was changed.`);
      setText("");
      setSaved(true);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="prov-ctx">
      <span className="prov-ctx-label">
        Context window:{" "}
        <strong>{ctx.manual !== null ? ctx.manual.toLocaleString() : ctx.auto !== null ? "auto" : "built-in default"}</strong>
        {ctx.manual !== null ? " tokens (manual override)" : ctx.auto !== null ? " (per model, below)" : ""}
      </span>
      <input
        className={`prov-ctx-input mono${error ? " error" : ""}`}
        inputMode="text"
        placeholder={ctx.manual !== null ? String(ctx.manual) : "Override, e.g. 128k"}
        value={text}
        spellCheck={false}
        disabled={busy}
        aria-invalid={!!error}
        aria-describedby={msgId}
        onChange={(e) => { setText(e.target.value); setFailure(null); setSaved(false); }}
        onKeyDown={(e) => { if (e.key === "Enter") void save(); }}
        aria-label={`Manual context window override for ${provider.name}, in tokens (empty uses the automatic value)`}
      />
      <Button size="sm" variant="ghost" disabled={busy || parsed.value === null} onClick={() => void save()}>
        {busy ? "Saving…" : "Set"}
      </Button>
      {ctx.manual !== null && (
        <Button size="sm" variant="ghost" disabled={busy} onClick={() => void save(true)} title="Remove the manual override and use the value the provider reports">
          Clear override
        </Button>
      )}
      <p id={msgId} className={`prov-ctx-msg${error ? " error" : ""}`} role={error ? "alert" : "status"}>
        {error
          ? error
          : parsed.value !== null
            ? `Will set ${parsed.value.toLocaleString()} tokens for every model of this connection.`
            : saved
              ? "Saved."
              : ""}
      </p>
      {autoLines.length > 0 ? (
        <ul className={`prov-ctx-auto${ctx.manual !== null ? " overridden" : ""}`} title={ctx.manual !== null ? "Reported by the provider; not used while the manual override is set" : "Reported by the provider when the connection was tested"}>
          {autoLines.map((line) => <li key={line} className="mono">{line}</li>)}
        </ul>
      ) : (
        ctx.manual === null && <p className="prov-ctx-msg">No window reported yet. Test the connection to pull it from the provider.</p>
      )}
    </div>
  );
}

/** Per-connection reasoning defaults for own-loop models: the thinking switch and the reasoning effort. A
 * roster seat's own effort overrides the connection's, and a live per-session change overrides both. */
function ReasoningFields({ provider }: { provider: Provider }) {
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<{ text: string; error: boolean } | null>(null);
  const uid = useId();
  if (!acceptsReasoning(provider.kind)) return null;
  const levels = effortLevels(provider, null, provider.reasoning_effort);

  async function save(patch: { reasoning_effort?: string | null; thinking?: boolean | null }) {
    if (busy) return;
    setBusy(true);
    setMessage(null);
    try {
      const result = await setProviderReasoning(provider.id, patch);
      setMessage(result.ok ? { text: "Saved. Applies to agents started from now on.", error: false } : { text: `${sentence(result.error)} Nothing was changed.`, error: true });
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="prov-ctx prov-reasoning">
      <label htmlFor={`${uid}-thinking`} className="prov-ctx-label">Thinking</label>
      <select
        id={`${uid}-thinking`}
        className="prov-select"
        value={thinkingFrom(provider.thinking)}
        disabled={busy}
        onChange={(e) => void save({ thinking: thinkingValue(e.target.value as Thinking) })}
      >
        {THINKING_OPTIONS.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
      </select>
      <label htmlFor={`${uid}-effort`} className="prov-ctx-label">Reasoning effort</label>
      <select
        id={`${uid}-effort`}
        className="prov-select"
        value={provider.reasoning_effort ?? ""}
        disabled={busy}
        onChange={(e) => void save({ reasoning_effort: e.target.value || null })}
      >
        <option value="">Default</option>
        {levels.map((level) => <option key={level} value={level}>{effortLabel(level)}</option>)}
      </select>
      {message && <p className={`prov-ctx-msg${message.error ? " error" : ""}`} role={message.error ? "alert" : "status"}>{message.text}</p>}
    </div>
  );
}

function ConnectionsTab() {
  const { providers } = useConfig();
  const [kind, setKind] = useState("");
  const [name, setName] = useState("");
  const [baseUrl, setBaseUrl] = useState("");
  const [apiKey, setApiKey] = useState("");
  const [models, setModels] = useState("");
  const [tests, setTests] = useState<Record<string, { ok?: boolean; detail: string; busy?: boolean }>>({});
  const [testingAll, setTestingAll] = useState(false);

  const meta = kind ? KIND_META[kind] : null;

  function resetForm() {
    setKind(""); setName(""); setBaseUrl(""); setApiKey(""); setModels("");
  }
  const canAdd = !!meta &&
    (meta.keyField !== "required" || apiKey.trim().length > 0) &&
    (kind !== "openai-compatible" || baseUrl.trim().length > 0);

  async function add() {
    if (!meta || !canAdd) return;
    await createProvider({
      name: name.trim() || meta.label,
      kind,
      base_url: (baseUrl.trim() || meta.baseDefault) || undefined,
      api_key: apiKey.trim() || undefined,
      models: models.trim() || undefined,
    });
    resetForm();
  }

  async function runTest(id: string) {
    setTests((t) => ({ ...t, [id]: { detail: "Testing…", busy: true } }));
    const r = await testProvider(id);
    setTests((t) => ({
      ...t,
      [id]: {
        ok: r.ok, busy: false,
        detail: r.ok ? r.detail + (r.models?.length ? ` · ${r.models.slice(0, 6).join(", ")}${r.models.length > 6 ? "…" : ""}` : "") : r.detail,
      },
    }));
    return r.ok === true;
  }
  async function runAllTests() {
    setTestingAll(true);
    try {
      await Promise.all(providers.map((p) => runTest(p.id)));
    } finally {
      setTestingAll(false);
    }
  }
  const testedOk = providers.filter((p) => tests[p.id]?.ok === true).length;
  const testedBad = providers.filter((p) => tests[p.id]?.ok === false).length;

  return (
    <>
      <SectionHead title="Connections">
        {providers.length > 0 && (
          <Button size="sm" icon="check" disabled={testingAll} onClick={runAllTests}
            title="Preflight: test every connection (login, key, quota) before you start a run">
            {testingAll ? "Testing…" : "Test all"}
          </Button>
        )}
      </SectionHead>
      {providers.length === 0 && <p className="modal-help">No connections yet. Add a provider below.</p>}
      {(testedOk > 0 || testedBad > 0) && (
        <div className={`prov-preflight ${testedBad ? "bad" : "ok"}`} role="status">
          <Icon name={testedBad ? "warning" : "check"} size={13} />
          {testedBad
            ? `${testedOk} passed, ${testedBad} failed. Fix the failing connections before running.`
            : `${testedOk} passed. All good.`}
        </div>
      )}
      {providers.map((p) => {
        const t = tests[p.id];
        return (
          <div key={p.id} className="prov">
            <div className="prov-main">
              <span className="prov-name">{p.name}</span>
              <Badge>{KIND_META[p.kind]?.label ?? p.kind}</Badge>
              <span className="modal-row-actions">
                <Button variant="ghost" size="sm" disabled={t?.busy} onClick={() => runTest(p.id)}
                  title="Check the key works and fetch the current model list">
                  {t?.busy ? "Testing…" : "Test"}
                </Button>
                <Button variant="ghost" size="sm" className="modal-remove" aria-label={`Remove ${p.name}`}
                  onClick={() => deleteProvider(p.id)}>
                  Remove
                </Button>
              </span>
            </div>
            <div className="prov-meta">
              {p.base_url && <span className="mono">{p.base_url}</span>}
              {p.base_url ? " · " : ""}
              {p.has_key ? "Key set" : "No key"}
            </div>
            <ModelList models={p.models} />
            <ContextWindowField provider={p} />
            <ReasoningFields provider={p} />
            {t && t.detail && <TestResult ok={t.ok} busy={t.busy}>{t.detail}</TestResult>}
          </div>
        );
      })}

      <ClaudeTokenSection />

      <div className="prov-add">
        <div className="field">
          <label htmlFor="set-kind">Add a connection</label>
          <select id="set-kind" value={kind} onChange={(e) => { resetForm(); setKind(e.target.value); }}>
            <option value="">Pick a provider…</option>
            {KINDS.map((k) => <option key={k} value={k}>{KIND_META[k].label}</option>)}
          </select>
          {meta && <span className="field-hint">{meta.note}</span>}
        </div>
        {meta && (
          <>
            {meta.nameField && (
              <div className="field">
                <label htmlFor="set-name">Name <span className="modal-opt">Optional</span></label>
                <input id="set-name" placeholder={meta.label} value={name} spellCheck={false}
                  onChange={(e) => setName(e.target.value)} />
              </div>
            )}
            {meta.baseUrl === "editable" && (
              <div className="field">
                <label htmlFor="set-base">
                  Base URL {kind === "openai-compatible" && <span className="modal-req" aria-hidden>*</span>}
                </label>
                <input id="set-base" className="mono" placeholder={meta.baseDefault ?? "https://host/v1"}
                  value={baseUrl} spellCheck={false} onChange={(e) => setBaseUrl(e.target.value)} />
              </div>
            )}
            {meta.keyField !== "none" && (
              <div className="field">
                <label htmlFor="set-key">
                  {meta.keyLabel || "API key"}{" "}
                  {meta.keyField === "required" && <span className="modal-req" aria-hidden>*</span>}
                </label>
                <input id="set-key" type="password" autoComplete="off" value={apiKey}
                  onChange={(e) => setApiKey(e.target.value)} />
              </div>
            )}
            {meta.models && (
              <div className="field">
                <label htmlFor="set-models">Models <span className="modal-opt">Optional</span></label>
                <input id="set-models" className="mono" placeholder="Comma-separated" value={models}
                  spellCheck={false} onChange={(e) => setModels(e.target.value)} />
                <span className="field-hint">Test pulls the live list, so this can stay empty.</span>
              </div>
            )}
            <div className="modal-form-actions">
              <Button onClick={resetForm} title="Pick a different provider">Cancel</Button>
              <Button variant="primary" icon="plus" disabled={!canAdd} onClick={add}>Add {meta.label}</Button>
            </div>
          </>
        )}
      </div>
    </>
  );
}

// ---------- MCP servers (ADR-046) ----------
const MCP_BLANK = {
  id: undefined as string | undefined,
  name: "",
  transport: "stdio" as "stdio" | "sse" | "http",
  command: "",
  argsText: "",
  envText: "",
  url: "",
  headersText: "",
  enabled: true,
  default_on: false,
  note: "",
};

function parseLines(s: string): string[] {
  return s.split("\n").map((x) => x.trim()).filter(Boolean);
}
function parseKV(s: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of parseLines(s)) {
    const i = line.indexOf("=");
    if (i > 0) out[line.slice(0, i).trim()] = line.slice(i + 1).trim();
  }
  return out;
}

function McpTab() {
  const { mcpServers } = useConfig();
  const [form, setForm] = useState({ ...MCP_BLANK });
  const [showForm, setShowForm] = useState(false);
  const [tests, setTests] = useState<Record<string, McpTestResult & { busy?: boolean }>>({});

  function edit(m: McpServer) {
    setForm({
      id: m.id, name: m.name, transport: m.transport,
      command: m.command ?? "", argsText: (m.args ?? []).join("\n"), envText: "",
      url: m.url ?? "", headersText: "",
      enabled: m.enabled, default_on: m.default_on, note: m.note ?? "",
    });
    setShowForm(true);
  }
  function blank() {
    setForm({ ...MCP_BLANK });
    setShowForm(true);
  }
  async function save() {
    if (!form.name.trim()) return;
    const stdio = form.transport === "stdio";
    await saveMcpServer({
      id: form.id,
      name: form.name.trim(),
      transport: form.transport,
      command: stdio ? form.command.trim() || undefined : undefined,
      args: stdio ? parseLines(form.argsText) : undefined,
      env: stdio && form.envText.trim() ? parseKV(form.envText) : undefined,
      url: !stdio ? form.url.trim() || undefined : undefined,
      headers: !stdio && form.headersText.trim() ? parseKV(form.headersText) : undefined,
      enabled: form.enabled,
      default_on: form.default_on,
      note: form.note.trim() || undefined,
    });
    setShowForm(false);
    setForm({ ...MCP_BLANK });
  }
  async function toggle(m: McpServer, patch: Partial<McpServer>) {
    // Persist a flag flip without touching secrets (env/headers stay as they are on the server).
    await saveMcpServer({ id: m.id, name: m.name, transport: m.transport,
      command: m.command, args: m.args, url: m.url,
      enabled: patch.enabled ?? m.enabled, default_on: patch.default_on ?? m.default_on, note: m.note });
  }
  async function runTest(id: string) {
    setTests((t) => ({ ...t, [id]: { ok: false, tools: [], detail: "Connecting…", busy: true } }));
    const r = await testMcpServer(id);
    setTests((t) => ({ ...t, [id]: { ...r, busy: false } }));
  }

  const stdio = form.transport === "stdio";
  const editingKeys = form.id
    ? mcpServers.find((m) => m.id === form.id)
    : undefined;

  return (
    <>
      <SectionHead title="MCP servers">
        {!showForm && <Button size="sm" icon="plus" onClick={blank}>Add server</Button>}
      </SectionHead>
      <p className="modal-help">
        External tool servers that agents can drive, such as IDA Pro or Burp Suite. Supported on the Claude,
        Copilot and Codex runtimes. Attach a server per agent at launch, or attach it to every new agent by
        default. Secrets stay on the server.
      </p>

      {mcpServers.length === 0 && !showForm && (
        <div className="mcp-empty">
          <strong>No MCP servers yet</strong>
          <ul>
            <li>IDA Pro: transport <code>sse</code>, URL <code>http://127.0.0.1:13337/sse</code> (or a stdio command)</li>
            <li>Burp Suite: transport <code>sse</code>, URL <code>http://127.0.0.1:9876/sse</code></li>
          </ul>
          Add one, then use Test to confirm it connects and lists its tools.
        </div>
      )}

      {mcpServers.map((m) => {
        const t = tests[m.id];
        const secrets = [...(m.env_keys ?? []), ...(m.header_keys ?? [])];
        return (
          <div key={m.id} className={`prov mcp-row ${m.enabled ? "" : "off"}`}>
            <div className="prov-main">
              <span className="prov-name">{m.name}</span>
              <Badge>{m.transport}</Badge>
              <span className="modal-row-actions">
                <Button variant="ghost" size="sm" disabled={t?.busy} onClick={() => runTest(m.id)}
                  title="Connect and list the server's tools">
                  {t?.busy ? "Testing…" : "Test"}
                </Button>
                <Button variant="ghost" size="sm" onClick={() => edit(m)}>Edit</Button>
                <Button variant="ghost" size="sm" className="modal-remove" aria-label={`Remove ${m.name}`}
                  onClick={() => deleteMcpServer(m.id)}>
                  Remove
                </Button>
              </span>
            </div>
            <div className="prov-meta">
              <span className="mono">
                {m.transport === "stdio"
                  ? [m.command, (m.args ?? []).join(" ")].filter(Boolean).join(" ") || "No command"
                  : m.url || "No URL"}
              </span>
              {secrets.length ? ` · Secrets: ${secrets.join(", ")}` : ""}
            </div>
            <div className="mcp-flags">
              <label className="ts-check">
                <input type="checkbox" checked={m.enabled} onChange={(e) => toggle(m, { enabled: e.target.checked })} />
                Enabled
              </label>
              <label className="ts-check">
                <input type="checkbox" checked={m.default_on} onChange={(e) => toggle(m, { default_on: e.target.checked })} />
                Attach by default
              </label>
            </div>
            {t && t.detail && (
              <TestResult ok={t.ok} busy={t.busy}>
                {t.detail}{t.ok && t.tools.length ? `: ${t.tools.slice(0, 10).join(", ")}${t.tools.length > 10 ? "…" : ""}` : ""}
              </TestResult>
            )}
          </div>
        );
      })}

      {showForm && (
        <div className="prov-add mcp-form">
          <h4 className="modal-form-title">{form.id ? "Edit MCP server" : "New MCP server"}</h4>
          <div className="field-row">
            <div className="field">
              <label htmlFor="mcp-name">Name <span className="modal-req" aria-hidden>*</span></label>
              <input id="mcp-name" placeholder="ida-pro" value={form.name} spellCheck={false}
                onChange={(e) => setForm({ ...form, name: e.target.value })} />
            </div>
            <div className="field">
              <label htmlFor="mcp-transport">Transport</label>
              <select id="mcp-transport" value={form.transport}
                onChange={(e) => setForm({ ...form, transport: e.target.value as typeof form.transport })}>
                <option value="stdio">stdio — a local command</option>
                <option value="sse">sse — a server-sent events URL</option>
                <option value="http">http — a streamable HTTP URL</option>
              </select>
            </div>
          </div>

          {stdio ? (
            <>
              <div className="field">
                <label htmlFor="mcp-command">Command <span className="modal-req" aria-hidden>*</span></label>
                <input id="mcp-command" className="mono" placeholder="ida-pro-mcp, uvx, python…" value={form.command}
                  spellCheck={false} onChange={(e) => setForm({ ...form, command: e.target.value })} />
              </div>
              <div className="field">
                <label htmlFor="mcp-args">Arguments <span className="modal-opt">Optional</span></label>
                <textarea id="mcp-args" rows={2} placeholder="One per line" value={form.argsText} spellCheck={false}
                  onChange={(e) => setForm({ ...form, argsText: e.target.value })} />
              </div>
              <div className="field">
                <label htmlFor="mcp-env">Environment <span className="modal-opt">Optional</span></label>
                <textarea id="mcp-env" rows={2} placeholder="KEY=value, one per line" value={form.envText}
                  spellCheck={false} onChange={(e) => setForm({ ...form, envText: e.target.value })} />
                <span className="field-hint">Stored server-side.</span>
              </div>
            </>
          ) : (
            <>
              <div className="field">
                <label htmlFor="mcp-url">URL <span className="modal-req" aria-hidden>*</span></label>
                <input id="mcp-url" className="mono"
                  placeholder={form.transport === "sse" ? "http://127.0.0.1:9876/sse" : "http://127.0.0.1:8000/mcp"}
                  value={form.url} spellCheck={false} onChange={(e) => setForm({ ...form, url: e.target.value })} />
              </div>
              <div className="field">
                <label htmlFor="mcp-headers">Headers <span className="modal-opt">Optional</span></label>
                <textarea id="mcp-headers" rows={2} placeholder="Authorization=Bearer …, one per line"
                  value={form.headersText} spellCheck={false}
                  onChange={(e) => setForm({ ...form, headersText: e.target.value })} />
              </div>
            </>
          )}
          {editingKeys && ((editingKeys.env_keys?.length ?? 0) + (editingKeys.header_keys?.length ?? 0) > 0) && (
            <p className="modal-help">
              Current secrets: {[...(editingKeys.env_keys ?? []), ...(editingKeys.header_keys ?? [])].join(", ")}. Values
              are hidden — leave the box blank to keep them, or re-enter to change.
            </p>
          )}
          <div className="field">
            <label htmlFor="mcp-note">Note <span className="modal-opt">Optional</span></label>
            <input id="mcp-note" value={form.note} spellCheck={false}
              onChange={(e) => setForm({ ...form, note: e.target.value })} />
          </div>
          <div className="mcp-flags">
            <label className="ts-check">
              <input type="checkbox" checked={form.enabled} onChange={(e) => setForm({ ...form, enabled: e.target.checked })} />
              Enabled
            </label>
            <label className="ts-check">
              <input type="checkbox" checked={form.default_on} onChange={(e) => setForm({ ...form, default_on: e.target.checked })} />
              Attach to new agents by default
            </label>
          </div>
          <div className="modal-form-actions">
            <Button onClick={() => { setShowForm(false); setForm({ ...MCP_BLANK }); }}>Cancel</Button>
            <Button variant="primary" disabled={!form.name.trim() || (stdio ? !form.command.trim() : !form.url.trim())}
              onClick={save}>
              {form.id ? "Save changes" : "Add server"}
            </Button>
          </div>
        </div>
      )}
    </>
  );
}

// ---------- Presets ----------
function PresetsTab() {
  const { presets } = useConfig();
  return (
    <>
      <SectionHead title="Pipeline presets" />
      <p className="modal-help">
        A preset is a saved roster: every stage’s role, model and prompt. Save one from a pentest’s overview,
        then load it into any pentest. To change a preset’s roster, load it, edit it and save it again under
        the same name.
      </p>
      {presets.length === 0 ? (
        <EmptyState
          icon="folder"
          title="No presets yet"
          description="Build a roster on a pentest’s overview and save it as a preset."
        />
      ) : (
        <div className="preset-list">
          {presets.map((p) => (
            <PresetRow key={p.id} p={p} />
          ))}
        </div>
      )}
    </>
  );
}

function PresetRow({ p }: { p: PipelinePreset }) {
  const agents = p.agents ?? [];
  async function rename() {
    const name = await prompt({ title: "Rename preset", value: p.name, confirmLabel: "Rename" });
    if (!name || !name.trim() || name.trim() === p.name) return;
    void updatePreset(p.id, { name: name.trim(), mode: p.mode, description: p.description, agents });
  }
  async function remove() {
    if (!(await confirm({
      title: "Delete preset?",
      message: `Delete preset “${p.name}”? This can’t be undone.`,
      confirmLabel: "Delete",
      danger: true,
    }))) return;
    void deletePreset(p.id);
  }
  return (
    <details className="preset-item">
      <summary>
        <Icon name="chevron-right" size={12} className="preset-chev" />
        <span className="preset-name">{p.name}</span>
        {p.mode && <Badge>{p.mode === "ctf" ? "CTF" : p.mode === "bugbounty" ? "Bug bounty" : "Pentest"}</Badge>}
        <span className="preset-count">{agents.length} stage{agents.length === 1 ? "" : "s"}</span>
        <span className="preset-actions">
          <IconButton icon="edit" label={`Rename ${p.name}`} title="Rename"
            onClick={(e) => { e.preventDefault(); rename(); }} />
          <IconButton icon="trash" label={`Delete ${p.name}`} title="Delete" className="modal-remove"
            onClick={(e) => { e.preventDefault(); remove(); }} />
        </span>
      </summary>
      <div className="preset-roster">
        {agents.length === 0 ? (
          <div className="modal-help">Empty roster</div>
        ) : (
          agents.map((a, i) => (
            <div key={i} className="preset-stage">
              <span className="preset-stage-role">{a.role || "—"}</span>
              <span className="preset-stage-model mono">
                {a.model || "Default model"}
                {a.runtime ? ` · ${a.runtime}` : ""}
              </span>
            </div>
          ))
        )}
      </div>
    </details>
  );
}

// ---------- Appearance (theme preset + custom overrides) ----------
type ColorKey = "primary" | "accent" | "bg" | "surface" | "text";
const setColor = (k: ColorKey, v: string | undefined) => setOverrides({ [k]: v } as Partial<ThemeOverrides>);
const curVar = (name: string) => getComputedStyle(document.documentElement).getPropertyValue(name).trim();

// Hoisted to module scope (NOT nested in AppearanceTab) so its <input type="color"> keeps a stable identity
// across re-renders — a nested component gets a fresh identity each render, remounting the native color
// picker mid-pick and making selection fight the user.
function ColorRow({ label, k, token, o }: { label: string; k: ColorKey; token: string; o: ThemeOverrides }) {
  const id = `appr-color-${k}`;
  // The native colour input needs *some* #rrggbb value; when the token isn't a hex colour it gets a neutral.
  const fallback = "#000000";
  return (
    <>
      <label htmlFor={id}>{label}</label>
      <div className="appr-color">
        <input id={id} type="color" value={o[k] || curVar(token) || fallback} onChange={(e) => setColor(k, e.target.value)} />
        <span className="appr-val">{o[k] ?? "Preset"}</span>
        {o[k] && (
          <IconButton className="appr-clear" icon="refresh" label={`Revert ${label.toLowerCase()} to preset`}
            onClick={() => setColor(k, undefined)} />
        )}
      </div>
    </>
  );
}

function AppearanceTab() {
  const theme = useTheme();
  const o = useOverrides();
  const custom = useCustomThemes();
  const ui = useUiMode();

  function pickUi(m: UiMode) {
    setUiMode(m);
    // pair each layout with its signature theme (you can still change the palette afterward)
    const match = UI_MODES.find((x) => x.id === m);
    if (match) setTheme(match.theme);
  }
  const num = (name: string, fallback: number) => {
    const v = parseFloat(curVar(name));
    return Number.isFinite(v) ? v : fallback;
  };
  const borderW = o.borderW ?? num("--border-w", 1);
  const radius = o.radius ?? num("--r-md", 6);
  const dirty = Object.keys(o).length > 0;

  async function saveNewTheme() {
    const name = await prompt({
      title: "Save as new theme",
      message: "Snapshots the current preset and your customizations as a reusable theme.",
      placeholder: "Theme name",
      confirmLabel: "Save",
    });
    if (name && name.trim()) {
      saveCustomTheme(name.trim());
      toast(`Saved theme “${name.trim()}”`, "success");
    }
  }
  async function removeTheme(id: string, label: string) {
    if (await confirm({ title: "Delete theme?", message: `Delete “${label}”?`, confirmLabel: "Delete", danger: true }))
      deleteCustomTheme(id);
  }

  return (
    <>
      {UI_MODES.length > 1 && (
        <>
          <SectionHead title="Layout" />
          <p className="modal-help">
            A structural skin, not just colors. Each layout pairs with a matching theme you can tweak below.
          </p>
          <div className="appr-ui">
            {UI_MODES.map((m) => (
              <button key={m.id} className={`appr-ui-btn ${ui === m.id ? "on" : ""}`} aria-pressed={ui === m.id}
                onClick={() => pickUi(m.id)}>
                <span className={`appr-ui-preview ui-${m.id}`} aria-hidden>
                  <span className="uip-bar" />
                  <span className="uip-body">
                    <span className="uip-side" />
                    <span className="uip-main" />
                  </span>
                </span>
                <span className="appr-ui-label">{m.label}</span>
                {ui === m.id && <Icon name="check" size={12} />}
              </button>
            ))}
          </div>
        </>
      )}

      <SectionHead title="Theme" />
      <p className="modal-help">
        Pick a preset. Customizations below layer on top and are saved in this browser.
      </p>
      <div className="appr-themes">
        {THEMES.map((t) => (
          <button key={t.id} className={`appr-theme ${theme === t.id ? "on" : ""}`} aria-pressed={theme === t.id}
            onClick={() => setTheme(t.id)}>
            <span className="theme-swatch" aria-hidden>
              {t.swatch.map((c, i) => (
                <span key={i} style={{ background: c }} />
              ))}
            </span>
            <span className="appr-theme-label">{t.label}</span>
            {theme === t.id && <Icon name="check" size={12} />}
          </button>
        ))}
      </div>

      {custom.length > 0 && (
        <>
          <SectionHead title="Your themes" />
          <div className="appr-themes">
            {custom.map((t) => (
              <div key={t.id} className="appr-theme custom">
                <button className="appr-theme-load" onClick={() => loadCustomTheme(t)} title="Apply this theme">
                  <span className="appr-theme-label">{t.label}</span>
                  <span className="appr-theme-base">Based on {t.base}</span>
                </button>
                <IconButton className="appr-clear danger" icon="trash" label={`Delete ${t.label}`}
                  onClick={() => removeTheme(t.id, t.label)} />
              </div>
            ))}
          </div>
        </>
      )}

      <SectionHead title="Customize">
        {dirty && (
          <Button variant="ghost" size="sm" onClick={resetOverrides} title="Clear every override and return to the preset">
            Reset all
          </Button>
        )}
        <Button size="sm" icon="plus" onClick={saveNewTheme}
          title="Save the current preset and customizations as a new named theme">
          Save as theme
        </Button>
      </SectionHead>
      <div className="appr-grid">
        <ColorRow label="Primary" k="primary" token="--primary" o={o} />
        <ColorRow label="Accent" k="accent" token="--accent" o={o} />
        <ColorRow label="Background" k="bg" token="--bg" o={o} />
        <ColorRow label="Surface" k="surface" token="--surface-2" o={o} />
        <ColorRow label="Text" k="text" token="--text" o={o} />

        <label htmlFor="appr-border">Outline weight</label>
        <div className="appr-range">
          <input
            id="appr-border"
            type="range"
            min={0.5}
            max={3}
            step={0.5}
            value={borderW}
            onChange={(e) => setOverrides({ borderW: Number(e.target.value) })}
          />
          <span className="appr-val">{borderW}px</span>
        </div>

        <label htmlFor="appr-radius">Corner radius</label>
        <div className="appr-range">
          <input
            id="appr-radius"
            type="range"
            min={0}
            max={16}
            step={1}
            value={radius}
            onChange={(e) => setOverrides({ radius: Number(e.target.value) })}
          />
          <span className="appr-val">{radius}px</span>
        </div>

        <label htmlFor="appr-font">UI font</label>
        <select id="appr-font" value={o.font ?? "mono"} onChange={(e) => setOverrides({ font: e.target.value as typeof o.font })}>
          <option value="mono">Monospace</option>
          <option value="sans">Inter (sans-serif)</option>
          <option value="system">System UI</option>
        </select>
      </div>
      <p className="modal-help">
        To build your own theme, pick a preset, adjust the colors, shape and font, then save it as a theme.
      </p>
    </>
  );
}

// ---------- Display ----------
function DisplayTab() {
  const { settings } = useConfig();
  const [hideThinking, setHideThink] = useState(store.hideThinkingOn());
  const [expandThinking, setExpandThink] = useState(store.expandThinkingOn());
  return (
    <>
      <SectionHead title="Display" />
      <div className="modal-option">
        <label className="ts-check">
          <input type="checkbox" checked={!hideThinking} onChange={(e) => {
            const show = e.target.checked;
            setHideThink(!show);
            store.setHideThinking(!show);
          }} />
          Show agent thinking in transcripts
        </label>
        <p className="modal-help">
          When off, reasoning blocks are hidden everywhere (the same as the thinking toggle in the agents list).
        </p>
      </div>

      <div className="modal-option">
        <label className="ts-check">
          <input type="checkbox" checked={expandThinking} disabled={hideThinking} onChange={(e) => {
            const on = e.target.checked;
            setExpandThink(on);
            store.setExpandThinking(on);
          }} />
          Expand thinking blocks by default
        </label>
        <p className="modal-help">
          Reasoning opens without a click in every transcript; you can still collapse an individual block.
          {hideThinking ? " Turn “Show agent thinking” back on to use this." : ""}
        </p>
      </div>

      <div className="field">
        <label htmlFor="set-terminal">Open-in-terminal command</label>
        <input id="set-terminal" className="mono" defaultValue={settings.terminal_cmd ?? ""} spellCheck={false}
          placeholder="kitty --directory {dir}"
          onBlur={(e) => saveSettings({ terminal_cmd: e.target.value })} />
        <span className="field-hint">
          Used by the terminal panel’s <b>Open terminal</b> button. <code>{"{dir}"}</code> is replaced with the
          workspace path; leave blank to auto-detect. Examples:{" "}
          <code>gnome-terminal --working-directory={"{dir}"}</code>, <code>kitty --directory {"{dir}"}</code>,{" "}
          <code>wt -d {"{dir}"}</code>
        </span>
      </div>
    </>
  );
}

// ---------- Context / checkpoints ----------
function ContextTab() {
  const { settings } = useConfig();
  const percent = Math.round((settings.auto_compact_at ?? 0.8) * 100);
  return (
    <>
      <SectionHead title="Context and checkpoints" />
      <p className="modal-help">
        On the own-loop runtime (OpenAI, DeepSeek), a session that nears its context limit is summarized at a
        turn boundary. A checkpoint is saved first, so the compaction can be reverted.
      </p>
      <label className="ts-check">
        <input type="checkbox" checked={settings.auto_compact !== false}
          onChange={(e) => saveSettings({ auto_compact: e.target.checked })} />
        Auto-compact near the context limit
      </label>
      <div className="modal-range-row">
        <label htmlFor="set-compact-at">Trigger at</label>
        <input id="set-compact-at" type="range" min={50} max={95} step={5}
          value={percent}
          disabled={settings.auto_compact === false}
          onChange={(e) => saveSettings({ auto_compact_at: Number(e.target.value) / 100 })} />
        <span className="modal-range-value">{percent}% of window</span>
      </div>

      <SectionHead title="Agent behaviour" />
      <AgentShells settings={settings} />
      <div className="modal-option">
        <label className="ts-check">
          <input type="checkbox" checked={settings.conclude_fallback !== false}
            onChange={(e) => saveSettings({ conclude_fallback: e.target.checked })} />
          Conclude fallback
        </label>
        <p className="modal-help">
          When an agent’s turn ends abnormally with nothing recorded, it is asked once to record what it confirmed.
        </p>
      </div>
      <div className="modal-option">
        <label className="ts-check">
          <input type="checkbox" checked={settings.lessons_enabled !== false}
            onChange={(e) => saveSettings({ lessons_enabled: e.target.checked })} />
          Lessons enabled
        </label>
        <p className="modal-help">
          Analysis agents receive matching lessons from earlier engagements at launch. Manage them in the Lessons tab.
        </p>
      </div>

      <div className="modal-option">
        <label className="ts-check">
          <input type="checkbox" checked={settings.auto_resume_on_restart === true}
            onChange={(e) => saveSettings({ auto_resume_on_restart: e.target.checked })} />
          Resume autonomous pentests on restart
        </label>
        <p className="modal-help">
          When the backend starts, the resumable sessions of pentests at the Autonomous level are continued.
        </p>
      </div>

      <PriceTable key={JSON.stringify(settings.prices ?? {})} prices={settings.prices} />
    </>
  );
}

/** Editable cost-estimate overrides. Edits stay local until saved; the whole table is saved at once. */
function PriceTable({ prices }: { prices?: Record<string, { in: number; out: number }> }) {
  const [rows, setRows] = useState<PriceRow[]>(() => priceRows(prices));
  const [error, setError] = useState<string | null>(null);
  const [dirty, setDirty] = useState(false);
  const [saving, setSaving] = useState(false);

  function edit(index: number, patch: Partial<PriceRow>) {
    setRows((cur) => cur.map((row, i) => (i === index ? { ...row, ...patch } : row)));
    setDirty(true);
    setError(null);
  }
  function removeRow(index: number) {
    setRows((cur) => cur.filter((_, i) => i !== index));
    setDirty(true);
    setError(null);
  }
  async function save() {
    const parsed = parsePriceRows(rows);
    if (!parsed.prices) {
      setError(parsed.error ?? "Check the table.");
      return;
    }
    setSaving(true);
    try {
      await saveSettings({ prices: parsed.prices }); // the saved settings re-key this table, resetting it
      setDirty(false);
      toast("Prices saved", "success");
    } catch {
      setError("Could not save the prices.");
    } finally {
      setSaving(false);
    }
  }

  return (
    <>
      <SectionHead title="Model prices">
        <Button size="sm" icon="plus" onClick={() => { setRows((cur) => [...cur, { prefix: "", in: "", out: "" }]); setDirty(true); }}>
          Add row
        </Button>
      </SectionHead>
      <p className="modal-help">
        Estimates; used only for the cost display. A row applies to every model whose id starts with its prefix and
        takes precedence over the built-in list prices. A model with no known price is left out of the estimate.
      </p>
      {rows.length === 0 ? (
        <p className="modal-help">No custom prices. Built-in list prices are used where the model is known.</p>
      ) : (
        <table className="ls-prices">
          <thead>
            <tr>
              <th scope="col">Model prefix</th>
              <th scope="col">Input $ / 1M</th>
              <th scope="col">Output $ / 1M</th>
              <th scope="col"><span className="ls-sr">Remove</span></th>
            </tr>
          </thead>
          <tbody>
            {rows.map((row, i) => (
              <tr key={i}>
                <td>
                  <input className="mono" value={row.prefix} spellCheck={false} autoComplete="off" placeholder="gpt-5"
                    aria-label={`Model prefix, row ${i + 1}`} onChange={(e) => edit(i, { prefix: e.target.value })} />
                </td>
                <td>
                  <input type="number" min={0} step="any" inputMode="decimal" value={row.in} placeholder="0.00"
                    aria-label={`Input price per million tokens, row ${i + 1}`} onChange={(e) => edit(i, { in: e.target.value })} />
                </td>
                <td>
                  <input type="number" min={0} step="any" inputMode="decimal" value={row.out} placeholder="0.00"
                    aria-label={`Output price per million tokens, row ${i + 1}`} onChange={(e) => edit(i, { out: e.target.value })} />
                </td>
                <td>
                  <IconButton icon="trash" label={`Remove row ${i + 1}`} className="modal-remove" onClick={() => removeRow(i)} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {error && <span className="ui-field-hint error" role="alert">{error}</span>}
      {dirty && (
        <div className="modal-form-actions">
          <Button onClick={() => { setRows(priceRows(prices)); setDirty(false); setError(null); }} disabled={saving}>Discard</Button>
          <Button variant="primary" disabled={saving} onClick={save}>{saving ? "Saving…" : "Save prices"}</Button>
        </div>
      )}
    </>
  );
}

/** Operator webhook (backend/app/notify.py). Edits stay local until saved; the stored URL is never shown. */
function NotificationsTab() {
  const { settings } = useConfig();
  const stored = settings.notify ?? null;
  return <NotificationsForm key={JSON.stringify(stored ?? {})} stored={stored} />;
}

function NotificationsForm({ stored }: { stored: AppSettings["notify"] }) {
  const [form, setForm] = useState<NotifyForm>(() => notifyFormFrom(stored));
  const [dirty, setDirty] = useState(false);
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);
  const uid = useId();
  const urlError = webhookUrlError(form.url);
  const delayErr = delayError(form.delay);
  const noUrl = missingUrl(form, stored);

  function edit(patch: Partial<NotifyForm>) {
    setForm((cur) => ({ ...cur, ...patch }));
    setDirty(true);
  }
  function toggleEvent(ev: NotifyForm["events"][number], on: boolean) {
    edit({ events: on ? [...form.events.filter((e) => e !== ev), ev] : form.events.filter((e) => e !== ev) });
  }
  async function save() {
    const patch = notifyPatch(form);
    if (!patch) return;
    setSaving(true);
    const ok = await saveSettings({ notify: patch }); // the saved settings re-key this form, resetting it
    setSaving(false);
    if (ok) {
      setDirty(false);
      toast("Notification settings saved", "success");
    }
  }
  async function sendTest() {
    setTesting(true);
    const res = await testNotification();
    setTesting(false);
    if (res.ok) toast(`Test sent (HTTP ${res.status ?? "ok"}).`, "success");
    else toast(`Test not delivered: ${res.error ?? (res.status ? `HTTP ${res.status}` : "unknown error")}.`, "error", 7000);
  }

  return (
    <>
      <SectionHead title="Notifications" />
      <p className="modal-help">
        Posts a short message to one webhook when an unattended run needs you: a serious finding, or an approval or
        question that nobody has answered. Only the pentest name, the finding title, severity and id, or the agent
        name and tool leave this machine; never commands, request bodies, questions or loot.
      </p>
      <label className="ts-check">
        <input type="checkbox" checked={form.enabled} onChange={(e) => edit({ enabled: e.target.checked })} />
        Send notifications
      </label>
      <div className="modal-option">
        <label htmlFor={`${uid}-url`}>Webhook URL</label>
        <input
          id={`${uid}-url`}
          className="ui-input mono nt-url"
          type="password"
          autoComplete="off"
          spellCheck={false}
          value={form.url}
          disabled={form.clearUrl}
          placeholder={stored?.url_set ? `Stored: ${stored.url_hint || "set"} (type to replace)` : "https://hooks.example.com/…"}
          aria-invalid={!!urlError}
          onChange={(e) => edit({ url: e.target.value })}
        />
        {urlError
          ? <span className="ui-field-hint error" role="alert">{urlError}</span>
          : <p className="modal-help">Stored encrypted. Most chat webhooks carry their token in the URL, so treat it as a secret.</p>}
        {stored?.url_set && (
          <label className="ts-check">
            <input type="checkbox" checked={form.clearUrl} onChange={(e) => edit({ clearUrl: e.target.checked, url: "" })} />
            Remove the stored URL
          </label>
        )}
      </div>
      <div className="modal-option">
        <label htmlFor={`${uid}-format`}>Format</label>
        <select id={`${uid}-format`} className="ui-input" value={form.format} onChange={(e) => edit({ format: e.target.value as NotifyForm["format"] })}>
          {NOTIFY_FORMATS.map((f) => <option key={f.value} value={f.value}>{f.label}</option>)}
        </select>
      </div>
      <div className="modal-option">
        <label htmlFor={`${uid}-sev`}>Minimum finding severity</label>
        <select id={`${uid}-sev`} className="ui-input" value={form.minSeverity} onChange={(e) => edit({ minSeverity: e.target.value as NotifyForm["minSeverity"] })}>
          {NOTIFY_SEVERITIES.map((sv) => <option key={sv} value={sv}>{sv}</option>)}
        </select>
      </div>
      <fieldset className="modal-option nt-events">
        <legend>Notify on</legend>
        {NOTIFY_EVENTS.map((ev) => (
          <label key={ev.value} className="ts-check" title={ev.hint}>
            <input type="checkbox" checked={form.events.includes(ev.value)} onChange={(e) => toggleEvent(ev.value, e.target.checked)} />
            {ev.label}
          </label>
        ))}
      </fieldset>
      <div className="modal-option">
        <label htmlFor={`${uid}-delay`}>Waiting delay (seconds)</label>
        <input id={`${uid}-delay`} className="ui-input nt-delay" inputMode="numeric" value={form.delay}
          aria-invalid={!!delayErr} onChange={(e) => edit({ delay: e.target.value })} />
        {delayErr
          ? <span className="ui-field-hint error" role="alert">{delayErr}</span>
          : <p className="modal-help">An approval or question notifies only if it is still waiting after this long, so requests the autonomy policy decides never notify.</p>}
      </div>
      {noUrl && <span className="ui-field-hint error" role="note">Add a webhook URL, or nothing will be sent.</span>}
      <div className="modal-form-actions">
        <Button icon="send" disabled={testing || dirty || !stored?.url_set} onClick={() => void sendTest()}
          title={dirty ? "Save first" : !stored?.url_set ? "Save a webhook URL first" : "Send one test message now"}>
          {testing ? "Sending…" : "Send test"}
        </Button>
        {dirty && <Button onClick={() => { setForm(notifyFormFrom(stored)); setDirty(false); }} disabled={saving}>Discard</Button>}
        <Button variant="primary" disabled={!dirty || saving || !!urlError || !!delayErr} onClick={() => void save()}>
          {saving ? "Saving…" : "Save"}
        </Button>
      </div>
    </>
  );
}

const TOKEN_SOURCE_TEXT: Record<string, string> = {
  env: "the CLAUDE_CODE_OAUTH_TOKEN environment variable (it takes precedence over a stored token)",
  settings: "the token stored here",
  file: "the file named by SONATA_CLAUDE_TOKEN_FILE",
};

/** The long-lived Claude token for Docker workers (backend/app/claude_auth.py). Write-only: the stored token is
 * never shown, only whether one is set. Re-keyed on the stored state, so a save resets the form. */
function ClaudeTokenSection() {
  const { settings } = useConfig();
  const stored = settings.claude ?? null;
  return <ClaudeTokenForm key={JSON.stringify(stored ?? {})} stored={stored} />;
}

function ClaudeTokenForm({ stored }: { stored: AppSettings["claude"] }) {
  const uid = useId();
  const [value, setValue] = useState("");
  const [remove, setRemove] = useState(false);
  const [saving, setSaving] = useState(false);
  const error = claudeTokenError(value);
  const patch = claudeTokenPatch(value, remove);
  const isSet = !!stored?.oauth_token_set;

  async function save() {
    if (!patch) return;
    setSaving(true);
    const ok = await saveSettings({ claude: patch });
    setSaving(false);
    if (ok) toast(remove ? "Claude token removed" : "Claude token saved", "success");
  }

  return (
    <div className="prov-add">
      <div className="field">
        <label htmlFor={`${uid}-claude-token`}>Claude long-lived token (for Docker workers)</label>
        <input
          id={`${uid}-claude-token`}
          className="mono"
          type="password"
          autoComplete="off"
          spellCheck={false}
          value={value}
          disabled={remove}
          placeholder={isSet ? "Stored (type to replace)" : "Paste the output of claude setup-token"}
          aria-invalid={!!error}
          onChange={(e) => setValue(e.target.value)}
        />
        {error ? (
          <span className="ui-field-hint error" role="alert">{error}</span>
        ) : (
          <span className="field-hint">
            Claude workers in the Docker sandbox use this instead of your Claude login, which is no longer mounted
            into containers (refreshing it there logs you out here). Create one with <code>claude setup-token</code>.
            Stored encrypted; agents inside the container can read it. Host runs keep using your normal login.
          </span>
        )}
        {stored?.token_source && (
          <span className="field-hint" role="status">Docker workers use {TOKEN_SOURCE_TEXT[stored.token_source] ?? stored.token_source}.</span>
        )}
        {!stored?.token_source && stored?.api_key_set && (
          <span className="field-hint" role="status">Docker workers use your Anthropic API key.</span>
        )}
        {stored?.token_file_warning && (
          <span className="ui-field-hint error" role="alert">{stored.token_file_warning}</span>
        )}
        {isSet && (
          <label className="ts-check">
            <input type="checkbox" checked={remove} onChange={(e) => { setRemove(e.target.checked); setValue(""); }} />
            Remove the stored token
          </label>
        )}
      </div>
      <div className="modal-form-actions">
        <Button variant="primary" disabled={!patch || saving} onClick={() => void save()}>
          {saving ? "Saving…" : remove ? "Remove token" : "Save token"}
        </Button>
      </div>
    </div>
  );
}

/** Internet research tools (backend/app/research.py). Edits stay local until saved; stored keys are never shown. */
function ResearchTab() {
  const { settings } = useConfig();
  const stored = settings.research ?? null;
  return <ResearchSettingsForm key={JSON.stringify(stored ?? {})} stored={stored} />;
}

function ResearchSettingsForm({ stored }: { stored: AppSettings["research"] }) {
  const [form, setForm] = useState<ResearchForm>(() => researchFormFrom(stored));
  const [dirty, setDirty] = useState(false);
  const [saving, setSaving] = useState(false);
  const uid = useId();
  const urlError = searxngUrlError(form.searxngUrl);
  const ttlError = cacheTtlError(form.cacheTtl);
  const warning = providerWarning(form, stored);

  function edit(patch: Partial<ResearchForm>) {
    setForm((cur) => ({ ...cur, ...patch }));
    setDirty(true);
  }
  function setClear(key: ResearchSecret, on: boolean) {
    edit({ clear: { ...form.clear, [key]: on }, [key]: "" } as Partial<ResearchForm>);
  }
  async function save() {
    const patch = researchPatch(form);
    if (!patch) return;
    setSaving(true);
    const ok = await saveSettings({ research: patch }); // the saved settings re-key this form, resetting it
    setSaving(false);
    if (ok) {
      setDirty(false);
      toast("Research settings saved", "success");
    }
  }
  function secretField(key: ResearchSecret, label: string, isSet: boolean, placeholder: string, help: string, error?: string | null) {
    return (
      <div className="modal-option">
        <label htmlFor={`${uid}-${key}`}>{label}</label>
        <input
          id={`${uid}-${key}`}
          className="ui-input mono nt-url"
          type="password"
          autoComplete="off"
          spellCheck={false}
          value={form[key]}
          disabled={form.clear[key]}
          placeholder={isSet ? "Stored (type to replace)" : placeholder}
          aria-invalid={!!error}
          onChange={(e) => edit({ [key]: e.target.value } as Partial<ResearchForm>)}
        />
        {error ? <span className="ui-field-hint error" role="alert">{error}</span> : <p className="modal-help">{help}</p>}
        {isSet && (
          <label className="ts-check">
            <input type="checkbox" checked={form.clear[key]} onChange={(e) => setClear(key, e.target.checked)} />
            Remove the stored value
          </label>
        )}
      </div>
    );
  }

  return (
    <>
      <SectionHead title="Research" />
      <p className="modal-help">
        Agents can look up CVEs (NVD and the CISA known-exploited catalog), search the web and read public pages.
        These requests go to the public internet, never to a target: in-scope hosts and private or internal
        addresses are refused. Queries leave this machine exactly as the agent typed them; a query naming a
        target or containing loot is refused. Each pentest can switch research off under Autonomy.
      </p>
      <div className="modal-option">
        <label htmlFor={`${uid}-provider`}>Search provider</label>
        <select id={`${uid}-provider`} className="ui-input" value={form.provider}
          onChange={(e) => edit({ provider: e.target.value as ResearchForm["provider"] })}>
          {SEARCH_PROVIDERS.map((p) => <option key={p.value} value={p.value}>{p.label}</option>)}
        </select>
        <p className="modal-help">{SEARCH_PROVIDERS.find((p) => p.value === form.provider)?.hint}</p>
      </div>
      {form.provider === "brave" && secretField("braveKey", "Brave Search API key", !!stored?.brave_api_key_set,
        "BSA…", "Stored encrypted and sent only to Brave Search.")}
      {form.provider === "searxng" && secretField("searxngUrl", "SearXNG URL", !!stored?.searxng_url_set,
        stored?.searxng_url_hint || "http://localhost:8888", "Stored encrypted. The instance must allow format=json.", urlError)}
      {secretField("nvdKey", "NVD API key (optional)", !!stored?.nvd_api_key_set, "Optional",
        "Raises NVD's rate limit from 5 to 50 requests per 30 seconds. Stored encrypted and sent only to NVD.")}
      <div className="modal-option">
        <label htmlFor={`${uid}-ttl`}>CVE cache (hours)</label>
        <input id={`${uid}-ttl`} className="ui-input nt-delay" inputMode="decimal" value={form.cacheTtl}
          aria-invalid={!!ttlError} onChange={(e) => edit({ cacheTtl: e.target.value })} />
        {ttlError
          ? <span className="ui-field-hint error" role="alert">{ttlError}</span>
          : <p className="modal-help">CVE answers are kept locally this long, so repeat lookups need no network. 0 turns the cache off.</p>}
      </div>
      {warning && <span className="ui-field-hint error" role="note">{warning}</span>}
      <div className="modal-form-actions">
        {dirty && <Button onClick={() => { setForm(researchFormFrom(stored)); setDirty(false); }} disabled={saving}>Discard</Button>}
        <Button variant="primary" disabled={!dirty || saving || !!urlError || !!ttlError} onClick={() => void save()}>
          {saving ? "Saving…" : "Save"}
        </Button>
      </div>
    </>
  );
}
