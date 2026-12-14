import { useEffect, useMemo, useRef, useState } from "react";
import type { Line, Session } from "../types";
import { store } from "../store";
import { execCommand, stopExecCommand } from "../ws";
import { Icon } from "./icons";

// Shared "what shell commands are agents running" feed — the per-window terminal pane (AgentInteraction, one
// agent) renders it. Read-only: it shows the commands
// the AGENT runs + their output. Stopping a running command is the agent's interrupt/⏹ (kills the process tree
// on cursor/codex). Tool-call headers are "❯ <name>  <command>"; only shell-like tools count as a terminal.
const SHELL_TOOLS = new Set([
  "run_shell", "bash", "shell", "sh", "cmd", "pwsh", "powershell", "terminal", "exec", "execute", "execute_command",
  "operator", // the operator's own command-runner
]);

export type Entry = { id: number; sid: string; agent: string; role?: string | null; cmd: string; body: Line[]; err: boolean };

const OUT_TAIL_LINES = 40; // per result: show only the end of a long output (the feed is a glance, not a log)

function isResult(ln: Line) {
  return ln.tone === "result" || ln.tone === "error";
}

/** The last `max` lines of a (multi-line) result text, with a marker when earlier lines were dropped. */
export function tailLines(text: string, max = OUT_TAIL_LINES): string {
  const lines = text.replace(/\n+$/, "").split("\n");
  if (lines.length <= max) return lines.join("\n");
  return `⋯ ${(lines.length - max).toLocaleString()} earlier lines\n${lines.slice(-max).join("\n")}`;
}

export function shellEntries(s: Session): Entry[] {
  const out: Entry[] = [];
  const lines = s.lines;
  const start = Math.max(0, lines.length - 400); // tail only — busy agents have thousands of lines
  // Results carry their call's id (and several agents' tools can interleave), so match on that first.
  const byCall = new Map<string, Line[]>();
  for (let i = start; i < lines.length; i++) {
    const ln = lines[i];
    if (!ln.callId || !isResult(ln)) continue;
    const body = byCall.get(ln.callId);
    if (body) body.push(ln);
    else byCall.set(ln.callId, [ln]);
  }
  for (let i = start; i < lines.length; i++) {
    const ln = lines[i];
    if (ln.tone !== "tool") continue;
    const head = ln.text.replace(/^❯\s*/, "");
    const first = ln.toolName || head.split(/\s+/)[0] || "";
    if (!SHELL_TOOLS.has(first.toLowerCase())) continue;
    // The header only carries the command's first line — take the whole command from the call's input.
    const full = ln.input?.command ?? ln.input?.cmd;
    const cmd = typeof full === "string" && full.trim() ? full.trim() : head.slice((head.split(/\s+/)[0] || "").length).trim();
    let body: Line[];
    if (ln.callId) {
      body = byCall.get(ln.callId) ?? [];
    } else {
      // No call id (older transcripts): the result lines that directly follow belong to this call.
      body = [];
      let j = i + 1;
      while (j < lines.length && isResult(lines[j]) && !lines[j].callId) body.push(lines[j++]);
      i = j - 1;
    }
    out.push({ id: ln.id, sid: s.id, agent: s.name, role: s.role, cmd, body, err: body.some((b) => b.tone === "error" || !!b.isError) });
  }
  return out;
}

export function collectEntries(sessions: Session[], cap = 80): Entry[] {
  const all: Entry[] = [];
  for (const s of sessions) all.push(...shellEntries(s));
  all.sort((a, b) => a.id - b.id);
  return all.slice(-cap);
}

/** The scrollable command feed (auto-scrolls while pinned to the bottom). `showWho` tags each command with the
 * agent name (on for the cross-agent dock, off for a single-agent window pane). `execSession`, when set, adds
 * an interactive input row: the operator types a command → it runs in that agent's workspace and streams here,
 * with a STOP that kills it mid-run. */
export function TerminalEntries({
  sessions, showWho = true, cap = 80, execSession,
}: { sessions: Session[]; showWho?: boolean; cap?: number; execSession?: Session }) {
  const entries = useMemo(() => collectEntries(sessions, cap), [sessions, cap]);
  const ref = useRef<HTMLDivElement>(null);
  const pinned = useRef(true);
  const [cmd, setCmd] = useState("");
  function onScroll() {
    const el = ref.current;
    if (el) pinned.current = el.scrollHeight - el.scrollTop - el.clientHeight < 40;
  }
  useEffect(() => {
    const el = ref.current;
    if (el && pinned.current) el.scrollTop = el.scrollHeight;
  }, [entries]);

  const running = !!execSession?.opRunning;
  function runCmd() {
    const c = cmd.trim();
    if (!c || !execSession || running) return;
    execCommand(execSession.id, c);
    setCmd("");
  }

  return (
    <div className="lt-pane">
      <div className="lt-body" ref={ref} onScroll={onScroll}>
        {entries.length === 0 ? (
          <div className="lt-empty">
            no commands yet — what the agent runs appears here live{execSession ? ", and you can run your own below" : ""}
          </div>
        ) : (
          entries.map((e) => (
            <div key={e.id} className="lt-entry">
              <div className="lt-cmd" onClick={() => store.focus(e.sid)} title={showWho ? `${e.agent} — open its window` : undefined}>
                {showWho && <span className="lt-who">{e.agent}</span>}
                <span className="lt-prompt">❯</span> {e.cmd}
              </div>
              {e.body.length > 0 && (
                <div className="lt-out">
                  {e.body.slice(-14).map((b) => (
                    <div key={b.id} className={`lt-ln ${b.tone}`}>{tailLines(b.text)}</div>
                  ))}
                </div>
              )}
            </div>
          ))
        )}
      </div>
      {execSession && (
        <div className="lt-input">
          <span className="lt-ps">❯</span>
          <input
            value={cmd}
            spellCheck={false}
            disabled={running}
            placeholder={running ? "command running… (stop to run another)" : "run a command in this workspace…  (⏎)"}
            onChange={(e) => setCmd(e.target.value)}
            onKeyDown={(e) => { if (e.key === "Enter") runCmd(); }}
          />
          {running ? (
            <button className="lt-run stop" onClick={() => stopExecCommand(execSession.id)} title="kill this command mid-run">
              <Icon name="stop" size={11} /> stop
            </button>
          ) : (
            <button className="lt-run" onClick={runCmd} disabled={!cmd.trim()} title="run this command in the agent's workspace">
              <Icon name="play" size={11} /> run
            </button>
          )}
        </div>
      )}
    </div>
  );
}
