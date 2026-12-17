import { memo, useLayoutEffect, useMemo, useRef, useState } from "react";
import type { Line, Session } from "../types";
import { store } from "../store";
import { loadEarlier, loadFullOutput, sendMessage } from "../ws";
import { isErrorLine, searchLines, stepThrough } from "../runInsights";
import { prompt, toast } from "../toast";
import { shellLabel } from "../shells";
import { Icon } from "./icons";
import type { IconName } from "./icons";
import { CodeBlock } from "./ui/CodeBlock";
import { IconButton, LoadingState } from "./ui/Primitives";
import { ContextCard } from "./ui/AIPatterns";
import { Markdown } from "./Markdown";
import { StructuredToolOutput } from "./StructuredToolOutput";

// Only ever render the tail of a transcript. A long-running agent can accumulate thousands of lines; rendering
// (and re-grouping) all of them on every streaming token is the main cause of windowed-mode lag. The scrollback
// the operator actually reads is the recent tail; older output stays in the store (and on disk).
const MAX_RENDER_LINES = 600;

// Tools whose output is bulky NOISE in the conversation (file contents, dir listings, board dumps, structured
// records) — keep their row collapsed by default so it stops clobbering the chat. Everything else (run_shell,
// web_fetch, …) opens inline unless its output is long.
const QUIET_TOOLS = new Set([
  "read_file", "write_file", "list_dir", "read_board", "write_board", "record_data", "grep", "glob",
  "Read", "Write", "Edit", "LS", "Glob", "Grep",
]);

/** A non-quiet tool's row starts open only while its output is at most this many lines. */
const INLINE_OUTPUT_LINES = 14;
/** Expanded output shows this many lines until the operator asks for all of it. */
const OUTPUT_CLIP_LINES = 60;

const PATH_KEYS = ["file_path", "path", "filename", "target_file"];
const CODE_KEYS = ["content", "code", "new_string", "command", "cmd"];

type ToolBlock = { kind: "tool"; id: number; head: Line; body: Line[]; tool: string; collapse: boolean };
type Block =
  | { kind: "think"; id: number; lines: Line[] }
  | ToolBlock
  | { kind: "plain"; id: number; line: Line };

function str(input: Record<string, unknown> | undefined, keys: string[]): string | undefined {
  if (!input) return undefined;
  for (const key of keys) {
    const value = input[key];
    if (typeof value === "string" && value.trim()) return value;
  }
  return undefined;
}

function firstLine(text: string): string {
  const lines = text.split("\n");
  return (lines.find((l) => l.trim()) ?? "").trim();
}

function headerName(line: Line): string {
  return line.toolName || line.text.replace(/^❯\s*/, "").split(/\s+/)[0] || "";
}

// The research tools reach the public internet (never the target); their rows say so up front.
const RESEARCH_TOOLS = new Set(["cve_lookup", "web_search", "research_search", "fetch_page"]);

/** A tool name without an MCP server prefix (mcp__hitl__browser → browser). */
export function baseToolName(name: string): string {
  return name.replace(/^mcp__[^_]+(?:_[^_]+)*?__/, "");
}

function scalar(input: Record<string, unknown> | undefined, key: string): string {
  const v = input?.[key];
  return v === null || v === undefined || typeof v === "object" ? "" : String(v).trim();
}

/** Summary for the research tools and the browser, or null for any other tool. */
function specialSummary(name: string, input: Record<string, unknown> | undefined): string | null {
  if (name === "cve_lookup") {
    const what = scalar(input, "cve_id") || scalar(input, "cpe")
      || [scalar(input, "vendor"), scalar(input, "product") || scalar(input, "package"), scalar(input, "version")]
        .filter(Boolean).join(" ");
    const kev = input?.kev_only === true ? " (known exploited only)" : "";
    return `internet · CVEs for ${what || "?"}${kev}`;
  }
  if (RESEARCH_TOOLS.has(name)) {
    const what = scalar(input, "query") || scalar(input, "url");
    return `internet · ${name === "fetch_page" ? "fetch " : "search "}${firstLine(what)}`;
  }
  if (name === "browser") {
    const action = scalar(input, "action");
    if (!action) return null;
    const what = scalar(input, "url") || scalar(input, "selector") || scalar(input, "text") || scalar(input, "key");
    return what ? `${action} ${firstLine(what)}` : action;
  }
  return null;
}

/** One-line description of WHAT a tool call did (the path it read, the command it ran, …) for the row summary. */
export function toolSummary(line: Line): string {
  const input = line.input;
  const special = specialSummary(baseToolName(headerName(line)), input);
  if (special !== null) return special;
  const command = str(input, ["command", "cmd"]);
  if (command) return firstLine(command);
  const path = str(input, PATH_KEYS);
  const subject = str(input, ["pattern", "query", "url"]);
  if (subject) return path ? `${firstLine(subject)} in ${path}` : firstLine(subject);
  if (path) return path;
  if (input) {
    const scalars = Object.entries(input)
      .filter(([, v]) => v !== null && v !== undefined && typeof v !== "object")
      .map(([k, v]) => {
        const s = String(v);
        const one = firstLine(s);
        return `${k}=${one.length > 60 ? `${one.slice(0, 60)}…` : one}${one.length <= 60 && s.includes("\n") ? "…" : ""}`;
      })
      .join("  ");
    if (scalars) return scalars;
  }
  const rest = line.text.replace(/^❯\s*/, "");
  const name = rest.split(/\s+/)[0] || "";
  const tail = rest.slice(name.length).trim();
  return tail === "{}" ? "" : firstLine(tail);
}

function toolCode(line: Line): { code: string; filename: string } | null {
  if (!line.input) return null;
  const codeKey = CODE_KEYS.find(
    (key) => typeof line.input?.[key] === "string" && (line.input[key] as string).includes("\n"),
  );
  if (!codeKey) return null;
  const filename = str(line.input, ["path", ...PATH_KEYS]);
  return { code: line.input[codeKey] as string, filename: filename ?? line.toolName ?? "" };
}

/** The full input, shown in the expanded row when the one-line summary can't carry it all. */
function toolInputDetail(line: Line, summary: string, hasCode: boolean): string | null {
  const input = line.input;
  if (!input || hasCode) return null;
  const command = str(input, ["command", "cmd"]);
  if (command) return command.length > 72 ? command : null;
  const keys = Object.keys(input);
  if (!keys.length) return null;
  const complex = keys.some((k) => input[k] !== null && typeof input[k] === "object");
  if (!complex && keys.length <= 2 && summary.length <= 72) return null;
  return JSON.stringify(input, null, 2);
}

function lastTimestamp(lines: Line[]): number | undefined {
  for (let index = lines.length - 1; index >= 0; index--) if (lines[index].ts) return lines[index].ts;
  return undefined;
}

function isResult(line: Line) {
  return line.tone === "result" || line.tone === "error";
}

function outputText(body: Line[]): string {
  return body.map((line) => line.text).join("\n").replace(/\n+$/, "");
}

function countLines(text: string): number {
  if (!text) return 0;
  let n = 1;
  for (let i = 0; i < text.length; i++) if (text.charCodeAt(i) === 10) n++;
  return n;
}

function formatDuration(seconds: number): string {
  if (seconds < 60) return `${seconds.toFixed(1)}s`;
  const m = Math.floor(seconds / 60);
  return `${m}m ${String(Math.round(seconds - m * 60)).padStart(2, "0")}s`;
}

/** Fold the flat line list into render blocks: a run of `think` lines → one collapsible block; a `tool` header
 * + its `result`/`error` lines (matched by callId, else the lines that follow it) → a tool block; anything else
 * stays a plain line. */
function groupLines(lines: Line[]): Block[] {
  const blocks: Block[] = [];
  const resultsByCall = new Map<string, Line[]>();
  const heads = new Set<string>();
  for (const line of lines) {
    if (!line.callId) continue;
    if (line.tone === "tool") heads.add(line.callId);
    else if (isResult(line)) {
      const body = resultsByCall.get(line.callId);
      if (body) body.push(line);
      else resultsByCall.set(line.callId, [line]);
    }
  }
  for (let i = 0; i < lines.length; i++) {
    const ln = lines[i];
    // A result whose call header is in view renders inside that call's row. (If the header scrolled out of the
    // rendered tail, the result falls through and shows as a plain line rather than vanishing.)
    if (ln.callId && isResult(ln) && heads.has(ln.callId)) continue;
    if (ln.tone === "think") {
      const grp: Line[] = [];
      while (i < lines.length && lines[i].tone === "think") grp.push(lines[i++]);
      i--;
      blocks.push({ kind: "think", id: grp[0].id, lines: grp });
    } else if (ln.tone === "tool") {
      const body: Line[] = ln.callId ? resultsByCall.get(ln.callId) ?? [] : [];
      let j = i + 1;
      if (!ln.callId) {
        while (j < lines.length && isResult(lines[j]) && !lines[j].callId) body.push(lines[j++]);
      }
      const tool = headerName(ln);
      const failed = body.some(isErrorLine);
      let outLines = 0;
      for (const line of body) outLines += countLines(line.text.replace(/\n+$/, "")) || 1;
      const open = failed || (!QUIET_TOOLS.has(tool) && outLines <= INLINE_OUTPUT_LINES);
      blocks.push({ kind: "tool", id: ln.id, head: ln, body, tool, collapse: !open });
      i = j - 1;
    } else {
      blocks.push({ kind: "plain", id: ln.id, line: ln });
    }
  }
  return blocks;
}

const SOURCE_LABEL: Record<string, string> = { loot: "from loot", standing: "from your standing instructions", orchestrator: "by the orchestrator" };

/** The operator overrides an automatic answer: their own answer goes to the agent as a normal message. */
async function answerMyself(sessionId: string, question: string) {
  const answer = await prompt({
    title: "Answer it yourself",
    message: `The agent asked: ${question}\nYour answer is sent to it as a message and replaces the automatic one.`,
    placeholder: "Your answer",
    confirmLabel: "Send answer",
  });
  if (!answer?.trim()) return;
  const ok = await sendMessage(sessionId, `Correction to an automatic answer. You asked: "${question}". The operator's answer is: ${answer.trim()}`);
  toast(ok ? "Your answer was sent to the agent." : "Your answer could not be delivered.", ok ? "success" : "error");
}

const Ln = memo(function Ln({ ln, sessionId, hit = false }: { ln: Line; sessionId?: string; hit?: boolean }) {
  if (ln.auto) {
    return (
      <div className={`ln-auto${hit ? " hit" : ""}`} data-bid={ln.id}>
        <div className="ln-auto-head">
          <Icon name="sparkles" size={12} />
          <span>Question answered automatically {SOURCE_LABEL[ln.auto.source] ?? (ln.auto.source ? `(${ln.auto.source})` : "")}</span>
          {ln.auto.category && <span className="ln-auto-cat">{ln.auto.category}</span>}
          {ln.ts && <time>{new Date(ln.ts * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}</time>}
        </div>
        <p className="ln-auto-q"><b>Asked</b> {ln.auto.question}</p>
        <p className="ln-auto-a"><b>Answered</b> {ln.auto.answer}</p>
        {sessionId && (
          <button type="button" className="ov-link" onClick={() => void answerMyself(sessionId, ln.auto!.question)}>
            Answer it myself
          </button>
        )}
      </div>
    );
  }
  if (ln.context) {
    return (
      <ContextCard
        title={ln.context.title}
        kind={ln.context.type}
        body={ln.context.body}
        source="Attached by operator"
      />
    );
  }
  const text = ln.tone === "user" ? ln.text.replace(/^›\s*/, "") : ln.text;
  return (
    <div className={`ln ${ln.tone} bui-message ${ln.eventKind ? `event-${ln.eventKind}` : ""}${hit ? " hit" : ""}`} data-bid={ln.id}>
      {ln.tone === "user" && <span className="bui-message-avatar">You</span>}
      {ln.tone === "out" ? <Markdown text={text} /> : <span className="bui-message-text">{text}</span>}
      {ln.ts && <time>{new Date(ln.ts * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}</time>}
    </div>
  );
});

/** Tool output as ONE <pre> (not a DOM row per line), clipped until the operator asks for all of it. */
function ToolOutput({
  text: served, failed, truncated, pentestId,
}: {
  text: string;
  failed: boolean;
  truncated?: Line["truncated"];
  pentestId?: string | null;
}) {
  const [all, setAll] = useState(false);
  // The server cut this output in the transcript; the full text is fetched only when asked for.
  const [full, setFull] = useState<string | null>(null);
  const [loading, setLoading] = useState<"idle" | "busy" | "failed">("idle");
  const text = full ?? served;
  async function loadFull() {
    if (!truncated?.ref || !pentestId || loading === "busy") return;
    setLoading("busy");
    const out = await loadFullOutput(pentestId, truncated.ref);
    if (out === null) return setLoading("failed");
    setFull(out);
    setAll(true);
    setLoading("idle");
  }
  const total = useMemo(() => countLines(text), [text]);
  const clipped = !all && total > OUTPUT_CLIP_LINES;
  const shown = useMemo(
    () => (clipped ? text.split("\n", OUTPUT_CLIP_LINES).join("\n") : text),
    [clipped, text],
  );
  return (
    <div className="tool-out-wrap">
      <pre className={`tool-out ${failed ? "error" : ""}`}>{shown}</pre>
      {total > OUTPUT_CLIP_LINES && (
        <button type="button" className="tool-out-more" onClick={() => setAll((v) => !v)}>
          {all ? `Show first ${OUTPUT_CLIP_LINES} lines` : `Show all ${total.toLocaleString()} lines`}
        </button>
      )}
      {truncated && full === null && (
        <div className="tool-truncated" role="note">
          <Icon name="warning" size={12} />
          <span>
            Output truncated: {served.length.toLocaleString()}
            {truncated.fullLen ? ` of ${truncated.fullLen.toLocaleString()}` : ""} characters shown.
          </span>
          {truncated.ref && pentestId ? (
            <button type="button" className="ov-link" disabled={loading === "busy"} onClick={() => void loadFull()}>
              {loading === "busy" ? "Loading…" : loading === "failed" ? "Could not load it. Try again" : "Load full output"}
            </button>
          ) : (
            <span>The full output is in the agent's log on disk.</span>
          )}
        </div>
      )}
    </div>
  );
}

type ToolState = "running" | "complete" | "failed" | "pending";
const STATE_ICON: Record<ToolState, IconName> = { running: "terminal", complete: "check", failed: "warning", pending: "dots" };
const STATE_LABEL: Record<ToolState, string> = { running: "Running", complete: "Completed", failed: "Failed", pending: "No result" };

type ToolRowProps = { head: Line; body: Line[]; tool: string; collapse: boolean; live: boolean; hit?: boolean; pentestId?: string | null };

/** One compact row per tool call: status · name · what it did · state · duration; input + output on expand. */
const ToolRow = memo(
  function ToolRow({ head, body, tool, collapse, live, hit = false, pentestId }: ToolRowProps) {
    // null = follow the default (which can change as output streams in); a click pins the operator's choice.
    const [pinned, setPinned] = useState<boolean | null>(null);
    const open = (pinned ?? !collapse) || hit; // a search / error hit inside the row opens it
    const exit = body.find((line) => typeof line.exitCode === "number")?.exitCode ?? null;
    const failed = body.some(isErrorLine);
    const cut = body.find((line) => line.truncated)?.truncated;
    const state: ToolState = failed ? "failed" : body.length ? "complete" : live ? "running" : "pending";
    // `!= null` (not `!== undefined`): a tool_result for a TEXT tool (http_request, web_fetch, read_file …)
    // carries structured_output: null, and `null !== undefined` is true — which would misclassify it as
    // "structured", render an empty JSON view, and blank the readable text. Only a genuine JSON object/array (non-null) should take the structured path.
    const structured = body.find((line) => line.structuredOutput != null);
    const server = head.serverName || structured?.serverName;
    const summary = toolSummary(head);
    const finishedAt = lastTimestamp(body);
    const duration = head.ts && finishedAt ? Math.max(0, finishedAt - head.ts) : null;

    let detail: JSX.Element | null = null;
    if (open) {
      const code = toolCode(head);
      const inputDetail = toolInputDetail(head, summary, !!code);
      const text = structured ? "" : outputText(body);
      detail = (
        <div className="tool-detail">
          {code && <CodeBlock code={code.code} filename={code.filename} />}
          {inputDetail && <pre className="tool-in">{inputDetail}</pre>}
          {structured && (
            <StructuredToolOutput
              value={structured.structuredOutput}
              contentType={structured.contentType}
              serverName={structured.serverName || head.serverName}
            />
          )}
          {!structured && text && <ToolOutput text={text} failed={failed} truncated={cut} pentestId={pentestId} />}
          {!structured && !text && body.length > 0 && <div className="tool-empty">No output</div>}
          {!body.length && !code && !inputDetail && (
            <div className="tool-empty">{live ? "Waiting for the result…" : "No result was recorded for this call."}</div>
          )}
        </div>
      );
    }

    return (
      <details className={`tool-row ${state}${hit ? " hit" : ""}`} open={open} data-bid={head.id}>
        <summary
          title={summary || undefined}
          onClick={(event) => {
            // Drive the open state ourselves so the detail is only mounted while the row is expanded.
            event.preventDefault();
            setPinned(!open);
          }}
        >
          <span className="tool-status" aria-hidden><Icon name={STATE_ICON[state]} size={12} /></span>
          <span className="tool-name">{head.toolName || tool || "Tool"}</span>
          {server && <span className="tool-server">{server}</span>}
          {head.shell && <span className="tool-shell" title="The shell this command ran in">{shellLabel(head.shell)}</span>}
          <span className="tool-summary">{summary}</span>
          {exit !== null && exit !== 0 && <span className="tool-exit" title={`The command exited with code ${exit}`}>exit {exit}</span>}
          {cut && <span className="tool-cut" title="The output was truncated in the transcript">truncated</span>}
          <span className="tool-state">{STATE_LABEL[state]}</span>
          {duration !== null && <span className="tool-duration">{formatDuration(duration)}</span>}
          <span className="tool-chevron" aria-hidden><Icon name="chevron-right" size={12} /></span>
        </summary>
        {detail}
      </details>
    );
  },
  // `body` is a fresh array on every regroup; a row only changes when its header, its result set, its default
  // open state or the session's liveness does — so a streaming token doesn't re-render every earlier row.
  (a, b) =>
    a.head === b.head &&
    a.body.length === b.body.length &&
    a.body[a.body.length - 1] === b.body[b.body.length - 1] &&
    a.collapse === b.collapse &&
    a.hit === b.hit &&
    a.live === b.live &&
    a.tool === b.tool,
);

/** The lines to render: the live tail, or a window of `max` lines around the anchored line. ALWAYS a new
 *  array: `lines` is appended to in place, so returning it as it is would hand React the same reference
 *  after every append and nothing downstream (the block grouping) would recompute. */
export function renderWindow(lines: Line[], anchor: number | null, max = MAX_RENDER_LINES): Line[] {
  const at = anchor === null ? -1 : lines.findIndex((l) => l.id === anchor);
  if (at < 0) return lines.slice(-max);
  const start = Math.max(0, Math.min(at - Math.floor(max / 2), lines.length - max));
  return lines.slice(start, start + max);
}

/** Should the conversation jump to the live end for this append? Yes when the operator just sent a message
 *  (a new user line is the last line) — whatever they were looking at before. */
export function sentMessage(lines: Line[], lastSeenId: number | null): number | null {
  const last = lines[lines.length - 1];
  return last && last.tone === "user" && last.id !== lastSeenId ? last.id : null;
}

/** May "load earlier" fire by itself? Only for a scroll the operator made (wheel / touch / key / scrollbar
 *  drag — never a programmatic one), near the top of a list that is actually longer than its viewport. */
export function shouldAutoPage(m: { scrollTop: number; scrollHeight: number; clientHeight: number; userScrolled: boolean; hasEarlier: boolean; busy: boolean }): boolean {
  return m.userScrolled && m.hasEarlier && !m.busy && m.scrollTop < 40 && m.scrollHeight > m.clientHeight + 80;
}

/** Half the render window when the operator is looking at a place in the history (a search hit, an error,
 *  an older page) instead of the live tail. */
const WINDOW_HALF = MAX_RENDER_LINES / 2;

export function TerminalBody({ s }: { s: Session }) {
  const ref = useRef<HTMLDivElement>(null);
  // "pinned" = the user is parked at the bottom, so new output should follow. The moment they
  // scroll up to browse, we stop yanking the view down; scrolling back to the bottom re-pins.
  const pinned = useRef(true);
  // `lines` is appended to in place: every dependency on it goes through its revision counter.
  const rev = s.linesRev ?? 0;
  const lines = s.lines;

  // Where the render window sits: null = the live tail; a line id = a window around that line.
  const [anchor, setAnchor] = useState<number | null>(null);
  const [query, setQuery] = useState("");
  const [searchOpen, setSearchOpen] = useState(false);
  const [current, setCurrent] = useState<number | null>(null); // the line the operator navigated to
  const searchRef = useRef<HTMLInputElement>(null);
  const keepOffset = useRef<number | null>(null); // distance from the bottom to restore after older lines arrive

  const matches = useMemo(() => (searchOpen ? searchLines(lines, query) : []), [lines, rev, query, searchOpen]); // eslint-disable-line react-hooks/exhaustive-deps
  const errors = useMemo(() => lines.filter(isErrorLine).map((l) => l.id), [lines, rev]); // eslint-disable-line react-hooks/exhaustive-deps

  const userScrollAt = useRef(0); // when the operator last scrolled by hand (wheel / touch / key / drag)
  const lastUserLine = useRef<number | null>(null);
  const scrolledHit = useRef<number | null>(null); // the hit that was already brought into view

  function goTo(id: number | null) {
    if (id === null) return;
    pinned.current = false;
    scrolledHit.current = null;
    setCurrent(id);
    setAnchor(id);
  }
  function backToLatest() {
    setAnchor(null);
    setCurrent(null);
    pinned.current = true;
    store.releaseHistory(s.id);
    requestAnimationFrame(() => {
      if (ref.current) ref.current.scrollTop = ref.current.scrollHeight;
    });
  }
  async function earlier() {
    if (!s.pentestId || s.historyBusy || !s.hasEarlier) return;
    const el = ref.current;
    keepOffset.current = el ? el.scrollHeight - el.scrollTop : null;
    // Keep the window on what is on screen now; the older lines come in above it.
    const first = visibleRef.current[0];
    if (first) setAnchor(first.id);
    pinned.current = false;
    const added = await loadEarlier(s.pentestId, s.id);
    if (!added) keepOffset.current = null;
  }
  const markUserScroll = () => {
    userScrollAt.current = Date.now();
  };

  function onScroll() {
    const el = ref.current;
    if (!el) return;
    const userScrolled = Date.now() - userScrollAt.current < 600;
    const wasPinned = pinned.current;
    pinned.current = el.scrollHeight - el.scrollTop - el.clientHeight < 48;
    if (userScrolled && wasPinned && !pinned.current && anchor === null) {
      // The operator scrolled up from the live end: freeze the window where it is, so lines that arrive
      // (and slide the tail window) no longer move what they are reading.
      const shown = visibleRef.current;
      const hold = shown[Math.max(0, shown.length - WINDOW_HALF)];
      if (hold && lines.length > MAX_RENDER_LINES) setAnchor(hold.id);
    }
    if (pinned.current && anchor !== null && current === null && userScrolled) {
      // Back at the bottom of a history window: return to the live tail (and let old pages go).
      const last = visibleRef.current[visibleRef.current.length - 1];
      if (last && last === lines[lines.length - 1]) backToLatest();
    }
    const first = visibleRef.current[0];
    if (shouldAutoPage({ scrollTop: el.scrollTop, scrollHeight: el.scrollHeight, clientHeight: el.clientHeight, userScrolled, hasEarlier: !!s.hasEarlier || (!!first && first !== lines[0]), busy: !!s.historyBusy })) {
      if (first && first === lines[0]) void earlier(); // the window already starts at the oldest line held
      else if (first) {
        keepOffset.current = el.scrollHeight - el.scrollTop;
        setAnchor(first.id); // slide the window up within what is held
      }
    }
  }

  // New output: follow it while parked at the bottom; never move a reader who scrolled up. Sending a message
  // always returns to the live end.
  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    const sent = sentMessage(lines, lastUserLine.current);
    const lastLine = lines[lines.length - 1];
    if (lastLine?.tone === "user") lastUserLine.current = lastLine.id;
    if (sent !== null) {
      pinned.current = true;
      if (anchor !== null || current !== null) return backToLatest();
      el.scrollTop = el.scrollHeight;
      return;
    }
    if (!pinned.current || anchor !== null) return;
    // Don't scroll while the user is selecting text inside this terminal.
    const sel = window.getSelection();
    if (sel && !sel.isCollapsed && el.contains(sel.anchorNode)) return;
    el.scrollTop = el.scrollHeight;
  }, [lines, rev, anchor]); // eslint-disable-line react-hooks/exhaustive-deps

  // #2 — global "hide thinking" toggle (AgentTray): drop reasoning lines entirely (they're collapsed by
  // default, but on noisy runs the operator wants them gone). Read live; setHideThinking() forces a re-render.
  const hideThink = store.hideThinkingOn();
  const expandThink = store.expandThinkingOn(); // #3 — auto-open thinking blocks (no click to view)
  // Render only a window (bounds per-token grouping + render cost — see MAX_RENDER_LINES): the live tail,
  // or MAX_RENDER_LINES around the anchor when the operator jumped somewhere.
  const visible = useMemo(() => renderWindow(lines, anchor), [lines, rev, anchor]); // eslint-disable-line react-hooks/exhaustive-deps
  const visibleRef = useRef(visible);
  visibleRef.current = visible;
  const hiddenBefore = visible.length ? lines.indexOf(visible[0]) : 0;
  const hiddenAfter = visible.length ? lines.length - 1 - lines.indexOf(visible[visible.length - 1]) : 0;
  const blocks = useMemo(() => {
    const grouped = groupLines(visible);
    return hideThink ? grouped.filter((b) => b.kind !== "think") : grouped;
  }, [visible, hideThink]);
  // The block that holds the line the operator navigated to (a result line lives inside its call's row).
  const hitBlock = useMemo(() => {
    if (current === null) return null;
    for (const b of blocks) {
      if (b.kind === "plain" && b.line.id === current) return b.id;
      if (b.kind === "tool" && (b.head.id === current || b.body.some((l) => l.id === current))) return b.id;
      if (b.kind === "think" && b.lines.some((l) => l.id === current)) return b.id;
    }
    return null;
  }, [blocks, current]);
  const live = s.status === "running";

  // After older lines were put in front: keep what was on screen exactly where it was. After a jump: bring
  // the hit into view — ONCE per jump, not again every time a line is appended.
  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    if (keepOffset.current !== null) {
      el.scrollTop = el.scrollHeight - keepOffset.current;
      keepOffset.current = null;
      return;
    }
    if (hitBlock !== null && current !== null && scrolledHit.current !== current) {
      scrolledHit.current = current;
      el.querySelector<HTMLElement>(`[data-bid="${hitBlock}"]`)?.scrollIntoView?.({ block: "center" });
    }
  }, [hitBlock, current, rev]);

  // Ctrl/Cmd+F inside the conversation opens its own search instead of the browser's.
  function onKeyDown(e: React.KeyboardEvent) {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "f") {
      e.preventDefault();
      setSearchOpen(true);
      requestAnimationFrame(() => searchRef.current?.select());
    }
  }
  const matchAt = current === null ? -1 : matches.indexOf(current);
  const total = (s.trimmed ?? 0) + hiddenBefore;

  return (
    <div className="term-wrap" onKeyDown={onKeyDown}>
      <div className="term-tools" role="toolbar" aria-label="Conversation tools">
        {searchOpen ? (
          <div className="term-search" role="search">
            <Icon name="search" size={13} />
            <input
              ref={searchRef}
              autoFocus
              value={query}
              placeholder="Search this conversation"
              aria-label="Search this conversation"
              spellCheck={false}
              onChange={(e) => { setQuery(e.target.value); setCurrent(null); }}
              onKeyDown={(e) => {
                if (e.key === "Enter") { e.preventDefault(); goTo(stepThrough(matches, current, e.shiftKey ? -1 : 1)); }
                if (e.key === "Escape") { e.stopPropagation(); setSearchOpen(false); setQuery(""); setCurrent(null); }
              }}
            />
            <span className="term-search-count" aria-live="polite">
              {query.trim() ? (matches.length ? `${matchAt >= 0 ? matchAt + 1 : "–"} of ${matches.length}` : "No matches") : ""}
            </span>
            <IconButton icon="chevron-up" label="Previous match" title="Previous match (Shift+Enter)" disabled={!matches.length} onClick={() => goTo(stepThrough(matches, current, -1))} />
            <IconButton icon="chevron-down" label="Next match" title="Next match (Enter)" disabled={!matches.length} onClick={() => goTo(stepThrough(matches, current, 1))} />
            <IconButton icon="close" label="Close search" onClick={() => { setSearchOpen(false); setQuery(""); setCurrent(null); }} />
          </div>
        ) : (
          <button type="button" className="term-tool" onClick={() => setSearchOpen(true)} title="Search this conversation (Ctrl+F)">
            <Icon name="search" size={12} /> Search
          </button>
        )}
        {errors.length > 0 && (
          <button type="button" className="term-tool term-tool--err" onClick={() => goTo(stepThrough(errors, current, 1))} title="Jump to the next failed call or error">
            <Icon name="warning" size={12} /> Next error ({errors.length})
          </button>
        )}
        {anchor !== null && (
          <button type="button" className="term-tool" onClick={backToLatest} title="Return to the live end of the conversation">
            <Icon name="chevron-down" size={12} /> Latest
          </button>
        )}
      </div>
      <div
        className="term-body"
        ref={ref}
        onScroll={onScroll}
        onWheel={markUserScroll}
        onTouchMove={markUserScroll}
        onPointerDown={markUserScroll}
        onKeyDown={markUserScroll}
      >
        {(s.hasEarlier || total > 0) && hiddenBefore === 0 && (
          <div className="ln-trimmed">
            {s.hasEarlier ? (
              <button type="button" className="ov-link" disabled={s.historyBusy} onClick={() => void earlier()}>
                {s.historyBusy ? "Loading earlier messages…" : "Load earlier messages"}
              </button>
            ) : (
              <span>⋯ {(s.trimmed ?? 0).toLocaleString()} earlier line{s.trimmed === 1 ? "" : "s"} are in the log on disk</span>
            )}
          </div>
        )}
        {hiddenBefore > 0 && (
          <div className="ln-trimmed">
            <button type="button" className="ov-link" onClick={() => setAnchor(visible[0].id)}>
              ⋯ {hiddenBefore.toLocaleString()} earlier line{hiddenBefore === 1 ? "" : "s"} — show them
            </button>
          </div>
        )}
        {blocks.map((b) => {
          if (b.kind === "think") {
            const n = b.lines.length;
            // Collapsed by default — reasoning is ~90% of a DeepSeek transcript and was burying the actual work.
            return (
              <details key={b.id} className={`ln-grp think${hitBlock === b.id ? " hit" : ""}`} open={expandThink || hitBlock === b.id} data-bid={b.id}>
                <summary>
                  <span className="bui-thinking-icon"><Icon name="sparkles" size={13} /></span>
                  <span>Thinking</span>
                  <span className="bui-thinking-meta">{n} step{n === 1 ? "" : "s"}</span>
                  <Icon name="chevron-down" size={12} />
                </summary>
                {b.lines.map((ln) => (
                  <Ln key={ln.id} ln={ln} />
                ))}
              </details>
            );
          }
          if (b.kind === "tool") {
            return <ToolRow key={b.id} head={b.head} body={b.body} tool={b.tool} collapse={b.collapse} live={live} hit={hitBlock === b.id} pentestId={s.pentestId} />;
          }
          return <Ln key={b.id} ln={b.line} sessionId={s.id} hit={hitBlock === b.id} />;
        })}
        {hiddenAfter > 0 && (
          <div className="ln-trimmed">
            <button type="button" className="ov-link" onClick={backToLatest}>
              ⋯ {hiddenAfter.toLocaleString()} newer line{hiddenAfter === 1 ? "" : "s"} — jump to the latest
            </button>
          </div>
        )}
        {s.status === "running" && hiddenAfter === 0 && <LoadingState label="Agent is working" startedAt={(lastTimestamp(lines) ?? Date.now() / 1000) * 1000} compact />}
      </div>
    </div>
  );
}
