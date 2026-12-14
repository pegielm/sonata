import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import type { Line, Session } from "../types";
import { DiffReview, RecommendationCard } from "../components/ui/AIPatterns";
import { TerminalBody, toolSummary } from "../components/TerminalBody";
import { shellEntries, tailLines } from "../components/TerminalFeed";
import { Markdown } from "../components/Markdown";

describe("Beautiful UI interaction patterns", () => {
  it("applies only accepted diff fields", () => {
    const apply = vi.fn();
    render(
      <DiffReview
        before={{ title: "Before", status: "open" }}
        after={{ title: "After", status: "validated" }}
        onCancel={() => {}}
        onApply={apply}
      />,
    );
    fireEvent.click(screen.getByText("status").closest("label")!.querySelector("input")!);
    fireEvent.click(screen.getByRole("button", { name: "Apply accepted changes" }));
    expect(apply).toHaveBeenCalledWith({ title: "After" });
  });

  it("wires recommendation actions to real callbacks", () => {
    const act = vi.fn();
    render(
      <RecommendationCard
        title="Validate finding"
        description="Proof is still required."
        primaryLabel="Launch validator"
        onPrimary={act}
      />,
    );
    expect(screen.getByText("Validate finding")).toBeInTheDocument();
    expect(screen.queryByText(/confidence/i)).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Launch validator" }));
    expect(act).toHaveBeenCalledOnce();
  });

  it("renders semantic tool metadata and multiline code", () => {
    const session: Session = {
      id: "s1",
      name: "agent",
      pentestId: "p1",
      status: "done",
      minimized: false,
      attention: false,
      x: 0,
      y: 0,
      z: 1,
      outOpen: false,
      lines: [
        {
          id: 1,
          tone: "tool",
          text: "❯ write_file",
          eventKind: "tool_call",
          toolName: "write_file",
          callId: "c1",
          input: { path: "proof.py", content: "print('proof')\nprint('done')" },
          ts: 1,
        },
        { id: 2, tone: "result", text: "ok", eventKind: "tool_result", callId: "c1", ts: 2 },
      ],
    };
    const { container } = render(<TerminalBody s={session} />);
    expect(screen.getByText("write_file")).toBeInTheDocument();
    expect(screen.getByText("Completed")).toBeInTheDocument();
    // The row itself says what the call did (the path), before anything is expanded.
    const row = container.querySelector("details.tool-row")!;
    expect(row).toHaveClass("complete");
    expect(row.querySelector(".tool-summary")).toHaveTextContent("proof.py");
    // write_file is a quiet tool: collapsed by default, its body is not mounted until opened.
    expect(row).not.toHaveAttribute("open");
    expect(screen.queryByText("print('done')")).not.toBeInTheDocument();
    fireEvent.click(row.querySelector("summary")!);
    expect(row).toHaveAttribute("open");
    expect(screen.getAllByText("proof.py").length).toBe(2); // summary + code block filename
    expect(screen.getByText("print('done')")).toBeInTheDocument();
    expect(row.querySelector("pre.tool-out")).toHaveTextContent("ok");
  });

  it("summarises what a tool call did", () => {
    const line = (input: Record<string, unknown>, text = "❯ tool"): Line => ({ id: 1, tone: "tool", text, input });
    expect(toolSummary(line({ file_path: "/src/app.ts" }))).toBe("/src/app.ts");
    expect(toolSummary(line({ command: "nmap -sV 10.0.0.1\necho done" }))).toBe("nmap -sV 10.0.0.1");
    expect(toolSummary(line({ cmd: "whoami" }))).toBe("whoami");
    expect(toolSummary(line({ pattern: "TODO", path: "src" }))).toBe("TODO in src");
    expect(toolSummary(line({ url: "https://example.test/x" }))).toBe("https://example.test/x");
    expect(toolSummary(line({ depth: 2, deep: true, nested: { a: 1 } }))).toBe("depth=2  deep=true");
    expect(toolSummary({ id: 1, tone: "tool", text: "❯ lookup  host example.test" })).toBe("host example.test");
  });

  it("renders long output as one clipped pre with a show-all toggle", () => {
    const output = Array.from({ length: 200 }, (_, i) => `row ${i + 1}`).join("\n");
    const session: Session = {
      id: "s3", name: "agent", pentestId: "p1", status: "done", minimized: false,
      attention: false, x: 0, y: 0, z: 1, outOpen: false,
      lines: [
        { id: 1, tone: "tool", text: "❯ run_shell  seq 200", toolName: "run_shell", callId: "c1", input: { command: "seq 200" }, ts: 1 },
        { id: 2, tone: "result", text: output, callId: "c1", ts: 3 },
      ],
    };
    const { container } = render(<TerminalBody s={session} />);
    const row = container.querySelector("details.tool-row")!;
    expect(row.querySelector(".tool-summary")).toHaveTextContent("seq 200");
    expect(row).not.toHaveAttribute("open"); // more than 14 lines → collapsed by default
    fireEvent.click(row.querySelector("summary")!);
    const pres = container.querySelectorAll("pre.tool-out");
    expect(pres.length).toBe(1);
    expect(pres[0].textContent!.split("\n").length).toBe(60);
    fireEvent.click(screen.getByRole("button", { name: "Show all 200 lines" }));
    expect(container.querySelectorAll("pre.tool-out").length).toBe(1);
    expect(container.querySelector("pre.tool-out")!.textContent!.split("\n").length).toBe(200);
  });

  it("opens short output inline and only spins while the session is running", () => {
    const base = {
      name: "agent", pentestId: "p1", minimized: false, attention: false, x: 0, y: 0, z: 1, outOpen: false,
    };
    const call = { id: 1, tone: "tool" as const, text: "❯ run_shell  id", toolName: "run_shell", callId: "c1", input: { command: "id" } };
    const done = render(
      <TerminalBody s={{ ...base, id: "s4", status: "done", lines: [call, { id: 2, tone: "error", text: "boom\nbang", callId: "c1", isError: true }] }} />,
    );
    const failed = done.container.querySelector("details.tool-row")!;
    expect(failed).toHaveClass("failed");
    expect(failed).toHaveAttribute("open");
    expect(failed.querySelector("pre.tool-out")!.textContent).toBe("boom\nbang");
    done.unmount();

    const idle = render(<TerminalBody s={{ ...base, id: "s5", status: "done", lines: [call] }} />);
    expect(idle.container.querySelector("details.tool-row")).toHaveClass("pending");
    expect(screen.getByText("No result")).toBeInTheDocument();
    idle.unmount();

    const live = render(<TerminalBody s={{ ...base, id: "s6", status: "running", lines: [call] }} />);
    expect(live.container.querySelector("details.tool-row")).toHaveClass("running");
    expect(screen.getByText("Running")).toBeInTheDocument();
  });

  it("matches shell feed results by call id and keeps the full command", () => {
    const session: Session = {
      id: "s7", name: "agent", pentestId: "p1", status: "done", minimized: false,
      attention: false, x: 0, y: 0, z: 1, outOpen: false,
      lines: [
        { id: 1, tone: "tool", text: "❯ run_shell  cat <<EOF", toolName: "run_shell", callId: "a", input: { command: "cat <<EOF\nhi\nEOF" } },
        { id: 2, tone: "tool", text: "❯ run_shell  id", toolName: "run_shell", callId: "b", input: { command: "id" } },
        { id: 3, tone: "result", text: "uid=0", callId: "b" },
        { id: 4, tone: "result", text: "hi\n", callId: "a" },
        { id: 5, tone: "tool", text: "❯ bash  ls" },
        { id: 6, tone: "result", text: "one\ntwo" },
      ],
    };
    const entries = shellEntries(session);
    expect(entries.map((e) => e.cmd)).toEqual(["cat <<EOF\nhi\nEOF", "id", "ls"]);
    expect(entries.map((e) => e.body.map((b) => b.id))).toEqual([[4], [3], [6]]);
    const long = Array.from({ length: 100 }, (_, i) => `l${i + 1}`).join("\n");
    const tail = tailLines(long).split("\n");
    expect(tail.length).toBe(41);
    expect(tail[40]).toBe("l100");
  });

  it("renders structured connector output and safe external markdown links", () => {
    const session: Session = {
      id: "s2", name: "agent", pentestId: "p1", status: "done", minimized: false,
      attention: false, x: 0, y: 0, z: 1, outOpen: false,
      lines: [
        { id: 1, tone: "tool", text: "❯ lookup", toolName: "lookup", callId: "m1", serverName: "burp" },
        {
          id: 2, tone: "result", text: "result", callId: "m1",
          structuredOutput: { host: "example.test", status: 200 }, contentType: "application/json",
        },
      ],
    };
    render(<TerminalBody s={session} />);
    expect(screen.getByText("Structured output")).toBeInTheDocument();
    expect(screen.getAllByText("burp").length).toBeGreaterThan(0);
    expect(screen.getByText("example.test")).toBeInTheDocument();

    const { container } = render(<Markdown text="[source](https://example.test)\n\n- one\n- two" />);
    expect(container.querySelector("a")).toHaveAttribute("target", "_blank");
  });
});
