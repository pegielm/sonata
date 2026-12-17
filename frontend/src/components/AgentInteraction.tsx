import { type ReactNode, useEffect, useMemo, useState } from "react";
import type { Session } from "../types";
import { store, useConfig, useData, useFindings, usePentests } from "../store";
import { autonomyLevel } from "./AutonomyControl";
import {
  sendMessage, resolvePermission, answerAsk, sessionCommand, stopAgent, setAgentModel, interruptAgent, openInTerminal,
  resumeAgents,
} from "../ws";
import { toast } from "../toast";
import { TerminalBody } from "./TerminalBody";
import { TerminalEntries } from "./TerminalFeed";
import { Icon } from "./icons";
import { Badge, Button, IconButton } from "./ui/Primitives";
import { ContextUsage } from "./ContextUsage";

const KV_LINE = /^\s*([A-Za-z][\w ./()-]{0,40}?):\s+(\S.*)$/;

/** A question's text with its line breaks kept. When every line after the first reads `Key: value` it is laid
 *  out as a small definition list; otherwise it falls back to pre-wrapped text. */
export function AskQuestionText({ text }: { text: string }) {
  const lines = String(text ?? "").split(/\r?\n/).filter((l, i) => i === 0 || l.trim());
  const rest = lines.slice(1).map((l) => KV_LINE.exec(l));
  if (lines.length > 1 && rest.every(Boolean)) {
    return (
      <div className="cmp-card-title">
        <div style={{ whiteSpace: "pre-wrap" }}>{lines[0]}</div>
        <dl className="cmp-ask-kv" style={{ margin: "6px 0 0", display: "grid", gridTemplateColumns: "max-content 1fr", gap: "2px 12px", fontWeight: 400 }}>
          {rest.map((m, i) => (
            <div key={i} style={{ display: "contents" }}>
              <dt style={{ opacity: 0.7 }}>{m![1]}</dt>
              <dd style={{ margin: 0, overflowWrap: "anywhere" }}>{m![2]}</dd>
            </div>
          ))}
        </dl>
      </div>
    );
  }
  return <div className="cmp-card-title" style={{ whiteSpace: "pre-wrap" }}>{text}</div>;
}

const SLASH = [
  { name: "compact", desc: "Summarize history to free context (OpenAI runtime)" },
  { name: "checkpoint", desc: "Save a revert or fork point of this conversation (OpenAI runtime)" },
  { name: "fork", desc: "Branch this conversation into a new agent (OpenAI runtime)" },
  { name: "clear", desc: "Clear the transcript, and the model history on OpenAI" },
  { name: "model", desc: "Switch model: /model <id>" },
  { name: "usage", desc: "Show current context and cumulative token usage" },
  { name: "resume", desc: "Resume this paused provider session" },
  { name: "stop", desc: "Stop this agent" },
  { name: "help", desc: "List commands" },
];

// Per-session draft of the input box, kept OUTSIDE component state so it survives switching chats (chats mode
// remounts AgentInteraction, keyed by the active id) and coming back. Cleared when the message is sent.
const inputDrafts = new Map<string, string>();

/** The interactive part of an agent session — transcript + HITL bars (permission / ask) + the input row.
 * Shared by the floating TerminalWindow and the docked ChatsView so both behave identically. `starter` is
 * rendered between the transcript and the composer (the Setup screen's starter chips). */
export function AgentInteraction({ s, starter }: { s: Session; starter?: ReactNode }) {
  const [msg, setMsg] = useState(() => inputDrafts.get(s.id) ?? "");
  const [askText, setAskText] = useState("");
  const [attachments, setAttachments] = useState<Array<{ id: string; type: "knowledge" | "finding"; title: string; body: string }>>([]);
  const { byPentest: data } = useData();
  const { byPentest: findings } = useFindings();
  const { runtimes } = useConfig();
  const { list: pentests } = usePentests();
  const supervised = autonomyLevel(pentests.find((p) => p.id === s.pentestId)?.autonomy) === "supervised";
  // persist the draft so leaving this chat and returning restores what you were typing
  useEffect(() => {
    if (msg) inputDrafts.set(s.id, msg);
    else inputDrafts.delete(s.id);
  }, [s.id, msg]);
  // A collapsible TERMINAL panel under the input (per window / chat): the live feed of this agent's shell
  // commands + output, AND an operator command-runner (type a command → runs in the workspace, ⏹ stops it).
  const [termOpen, setTermOpen] = useState(false);
  const kind = s.kind ?? "agent";
  const isAssistant = kind === "chat" || kind === "overseer" || kind === "setup";
  // Any session not explicitly stopped remains conversational. A paused/done/error provider process is
  // restored through its native resume handle when the operator sends the next turn.
  const resumable = s.status === "paused" || s.status === "done" || s.status === "error";
  const stopped = s.status === "stopped";
  const showInput = !stopped && (isAssistant || !!s.live || resumable);
  const ended = stopped;
  const mentionMatch = /(?:^|\s)@([^@\s]*)$/.exec(msg);
  const mentionQuery = (mentionMatch?.[1] ?? "").toLowerCase();
  const mentionResults = useMemo(() => {
    if (!mentionMatch || !s.pentestId) return [];
    const entries = (data[s.pentestId] ?? []).map((entry) => ({
      id: entry.id,
      type: "knowledge" as const,
      title: entry.title,
      body: entry.body || JSON.stringify(entry.data || {}),
      meta: entry.kind,
    }));
    const findingRows = (findings[s.pentestId] ?? []).map((finding) => ({
      id: finding.id,
      type: "finding" as const,
      title: finding.title,
      body: [finding.detail, finding.impact, finding.mitigation].filter(Boolean).join("\n"),
      meta: finding.severity,
    }));
    return [...entries, ...findingRows]
      .filter((item) => !attachments.some((attachment) => attachment.id === item.id && attachment.type === item.type))
      .filter((item) => !mentionQuery || `${item.title} ${item.meta}`.toLowerCase().includes(mentionQuery))
      .slice(0, 7);
  }, [attachments, data, findings, mentionMatch, mentionQuery, s.pentestId]);
  const runtime = runtimes.find((item) => item.runtime === s.runtime && (!s.providerId || item.provider_id === s.providerId))
    ?? runtimes.find((item) => item.key === s.runtime);
  const showFollowups = s.status === "idle" && !s.pending && s.lines.some((line) => line.tone === "out");
  function sendQuick(text: string) {
    sendMessage(s.id, text, kind === "overseer" ? { pentest_state: store.pentestStateSummary(s.pentestId) } : undefined);
  }

  function approve() {
    if (s.pending) resolvePermission(s.pending.request_id, true);
    store.clearPending(s.id);
  }
  function deny() {
    if (s.pending) resolvePermission(s.pending.request_id, false);
    store.clearPending(s.id);
  }
  function sendAnswerText(text: string) {
    if (!s.pending) return;
    answerAsk(s.pending.request_id, text);
    store.addUserLine(s.id, text);
    setAskText("");
    store.clearPending(s.id);
  }
  function sendAnswer() {
    sendAnswerText(askText.trim() || "(no answer)");
  }
  async function runSlash(raw: string) {
    const [c, ...rest] = raw.slice(1).trim().split(/\s+/);
    const cmd = (c || "").toLowerCase();
    const arg = rest.join(" ");
    if (cmd === "help") {
      store.note(s.id, "commands: " + SLASH.map((x) => "/" + x.name).join("  "));
      return;
    }
    if (cmd === "stop") return void stopAgent(s.id);
    if (cmd === "resume") {
      const result = await resumeAgents([s.id]);
      return store.note(s.id, result[s.id]?.ok ? "Resume requested." : `Resume failed: ${result[s.id]?.reason ?? "unknown error"}`);
    }
    if (cmd === "usage") {
      if (!s.usage) return store.note(s.id, "This connector has not reported usage for the current session.");
      const max = s.usage.ctxMax || 0;
      const pct = max ? ` (${Math.round((s.usage.ctx / max) * 100)}%)` : "";
      return store.note(
        s.id,
        `Context ${s.usage.ctx.toLocaleString()}${max ? ` / ${max.toLocaleString()}` : ""}${pct} tokens · cumulative input ${s.usage.in.toLocaleString()} · output ${s.usage.out.toLocaleString()}.`,
      );
    }
    if (cmd === "clear") {
      store.clearLines(s.id);
      sessionCommand(s.id, "clear"); // also clears the model history on the OpenAI runtime
      return;
    }
    if (cmd === "model") {
      if (!arg) return store.note(s.id, "usage: /model <id>");
      store.setSessionModel(s.id, arg);
      setAgentModel(s.id, arg);
      return store.note(s.id, `· model -> ${arg}`);
    }
    if (cmd === "compact" || cmd === "fork" || cmd === "checkpoint") {
      store.note(s.id, `· /${cmd}…`);
      const r = await sessionCommand(s.id, cmd);
      if (!r?.ok) store.note(s.id, `· /${cmd} not done: ${r?.reason ?? "?"}`);
      else if (cmd === "fork") store.note(s.id, `· forked → new agent (open it from the tray/map)`);
      return;
    }
    store.note(s.id, `· unknown command /${cmd} — try /help`);
  }

  function sendMsg() {
    const t = msg.trim();
    if (!t) return;
    if (t.startsWith("/")) {
      runSlash(t);
      setMsg("");
      return;
    }
    const ctx = {
      ...(kind === "overseer" ? { pentest_state: store.pentestStateSummary(s.pentestId) } : {}),
      ...(attachments.length ? { attachments } : {}),
    };
    // sending while the agent is mid-turn interrupts it and processes this message next
    sendMessage(s.id, t, Object.keys(ctx).length ? ctx : undefined, s.status === "running");
    setMsg("");
    setAttachments([]);
  }

  const slashMatches =
    msg.startsWith("/") && !msg.includes(" ")
      ? SLASH.filter((x) => x.name.startsWith(msg.slice(1).toLowerCase()))
      : [];

  return (
    <>
      <TerminalBody s={s} />
      {starter}

      {showFollowups && kind !== "setup" && (
        <div className="bui-followups" aria-label="Suggested follow-ups">
          <span>Follow-ups</span>
          <button onClick={() => sendQuick("Summarize the progress so far, including verified facts and remaining uncertainty.")}>Summarize progress</button>
          <button onClick={() => sendQuick("What are the highest-value next steps? Rank them by likely impact and cost.")}>Suggest next steps</button>
          {(kind === "agent" || kind === "overseer") && (
            <button onClick={() => sendQuick("Review the evidence gathered so far. If it supports a real finding, record it with impact and reproducible proof; otherwise state what proof is missing.")}>Review as finding</button>
          )}
        </div>
      )}

      {s.pending && s.pending.type === "permission" && (
        <div className="cmp-card cmp-card--approval" role="group" aria-label="Approval required">
          <span className="cmp-card-icon"><Icon name="shield" size={16} /></span>
          <div className="cmp-card-copy">
            <div className="cmp-card-eyebrow">Approval required</div>
            <div className="cmp-card-title">{s.pending.reason || "Allow this agent action?"}</div>
            <Badge tone="warning">
              <Icon name="terminal" size={11} /> <span className="mono">{s.pending.tool || "tool"}</span>
            </Badge>
          </div>
          <div className="cmp-card-actions">
            <Button onClick={deny}>Deny</Button>
            <Button variant="primary" icon="check" onClick={approve}>Approve</Button>
          </div>
        </div>
      )}
      {s.pending && s.pending.type === "permission" && supervised && (
        <p className="cmp-card-hint">
          Tired of approving in-scope requests?{" "}
          <button className="ov-link" onClick={() => store.setActiveView("dashboard")}>Switch autonomy to Assisted on the Overview.</button>
        </p>
      )}
      {s.pending && s.pending.type === "ask" && (
        <div className="cmp-card cmp-card--question" role="group" aria-label="Agent question">
          <span className="cmp-card-icon"><Icon name="chat" size={16} /></span>
          <div className="cmp-card-copy">
            <div className="cmp-card-eyebrow">Agent question</div>
            <AskQuestionText text={s.pending.question ?? ""} />
            <div className="cmp-ask-row">
              <Button onClick={() => sendAnswerText("yes")} title="Answer yes">Yes</Button>
              <Button onClick={() => sendAnswerText("no")} title="Answer no">No</Button>
              <input
                className="ui-input cmp-ask-input"
                aria-label="Your answer"
                value={askText}
                autoFocus
                spellCheck={false}
                placeholder="Or type a specific answer…"
                onChange={(e) => setAskText(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter") sendAnswer();
                }}
              />
              <Button variant="primary" icon="send" onClick={sendAnswer}>Send</Button>
            </div>
          </div>
        </div>
      )}

      {showInput && (
        <div className="chat-input-wrap">
          {slashMatches.length > 0 && (
            <div className="slash-palette" role="listbox" aria-label="Commands">
              <div className="mention-title">Commands</div>
              {slashMatches.map((x) => (
                <button key={x.name} className="slash-opt" role="option" aria-selected={false} onMouseDown={(e) => e.preventDefault()} onClick={() => setMsg("/" + x.name + " ")}>
                  <span className="slash-name">/{x.name}</span>
                  <span className="slash-desc">{x.desc}</span>
                </button>
              ))}
            </div>
          )}
          {mentionResults.length > 0 && (
            <div className="mention-palette" role="listbox" aria-label="Attach context">
              <div className="mention-title">Attach context</div>
              {mentionResults.map((item) => (
                <button
                  key={`${item.type}:${item.id}`}
                  role="option"
                  aria-selected={false}
                  onMouseDown={(event) => event.preventDefault()}
                  onClick={() => {
                    setAttachments((current) => [...current, { id: item.id, type: item.type, title: item.title, body: item.body }]);
                    setMsg((current) => current.slice(0, mentionMatch?.index ?? current.length).trimEnd() + (current.slice(0, mentionMatch?.index ?? current.length).trim() ? " " : ""));
                  }}
                >
                  <Icon name={item.type === "finding" ? "shield" : "database"} size={13} />
                  <span><strong>{item.title}</strong><small>{String(item.meta ?? "").replace(/_/g, " ")}</small></span>
                </button>
              ))}
            </div>
          )}
          <div className="bui-prompt-bar">
            {attachments.length > 0 && (
              <div className="prompt-attachments">
                {attachments.map((attachment) => (
                  <span key={`${attachment.type}:${attachment.id}`}>
                    <Icon name={attachment.type === "finding" ? "shield" : "database"} size={11} />
                    {attachment.title}
                    <button aria-label={`Remove ${attachment.title}`} onClick={() => setAttachments((current) => current.filter((item) => item !== attachment))}>
                      <Icon name="close" size={10} />
                    </button>
                  </span>
                ))}
              </div>
            )}
            <textarea
              value={msg}
              aria-label="Message"
              spellCheck={false}
              disabled={ended}
              placeholder={
                stopped
                  ? "Session stopped"
                  : s.status === "paused"
                    ? "Send a message to resume this paused session…"
                    : s.status === "done"
                      ? "Send a follow-up to continue this completed session…"
                      : s.status === "error"
                        ? "Retry with guidance or ask the agent to recover…"
                    : kind === "setup"
                      ? "Describe the engagement, paste a scope, or answer the setup agent…"
                    : kind === "overseer"
                      ? "Ask the overseer… Type / for commands"
                      : kind === "chat"
                        ? "Ask about the pentest… Use @ to add context"
                        : "Send a follow-up… Use @ to add context"
              }
              onChange={(e) => setMsg(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter" && !e.shiftKey) {
                  e.preventDefault();
                  sendMsg();
                }
              }}
            />
            <div className="prompt-toolbar">
              <div className="prompt-tools">
                <button onClick={() => setMsg((current) => `${current}${current && !current.endsWith(" ") ? " " : ""}@`)} title="Attach pentest context">
                  <Icon name="plus" size={12} /> Context
                </button>
                <button onClick={() => setMsg((current) => current.startsWith("/") ? current : `/${current}`)} title="Use a slash command">
                  <span className="cmp-slash" aria-hidden>/</span> Commands
                </button>
                {runtime && (
                  <select value={s.model || ""} onChange={(event) => {
                    store.setSessionModel(s.id, event.target.value);
                    setAgentModel(s.id, event.target.value);
                  }} aria-label="Agent model" title={s.model || "Default model"}>
                    <option value="">Default model</option>
                    {runtime.models.map((model) => <option key={model} value={model}>{model}</option>)}
                  </select>
                )}
              </div>
              <div className="prompt-actions">
            <ContextUsage session={s} compact />
            <button
              className={`chat-term ${termOpen ? "on" : ""}`}
              onClick={() => setTermOpen((o) => !o)}
              aria-label="Terminal"
              aria-pressed={termOpen}
              title="Terminal: watch the commands run in this workspace and run your own"
            >
              <Icon name="terminal" size={12} />
            </button>
            {s.live && s.status === "running" && (
              <button
                className="chat-pause"
                onClick={() => interruptAgent(s.id)}
                title="Interrupt the current turn so you can send input. The agent stays alive."
              >
                <Icon name="pause" size={12} /> Pause
              </button>
            )}
            <button className="chat-send" onClick={sendMsg} disabled={ended}>
              <Icon name="send" size={13} /> Send
            </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {termOpen && (
        <div className="ai-term">
          <div className="ai-term-head">
            <Icon name="terminal" size={13} />
            <span className="cmp-term-title">Terminal</span>
            <span className="cmp-term-name mono">{s.name}</span>
            <Button
              className="cmp-term-open"
              variant="ghost"
              size="sm"
              icon="terminal"
              title="Open a real interactive terminal in this workspace, for tools the inline runner can't drive (top, vim). Set your terminal in Settings."
              onClick={async () => {
                const r = await openInTerminal(s.id);
                toast(r.detail, r.ok ? "success" : "error");
              }}
            >
              Open terminal
            </Button>
            <IconButton className="cmp-term-hide" icon="chevron-down" label="Hide terminal" onClick={() => setTermOpen(false)} />
          </div>
          <TerminalEntries sessions={[s]} showWho={false} execSession={s} />
        </div>
      )}
    </>
  );
}
