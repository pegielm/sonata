import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { AgentEvent, Pentest } from "../types";
import {
  checkGroup,
  fieldGroup,
  groupChecks,
  parsePreflight,
  patchDiff,
  popChange,
  pushChange,
  readinessText,
  seatVerification,
  summarizeChecks,
  summaryChips,
  verifiedLabel,
  type PreflightCheck,
  type PreflightResult,
  type SetupChange,
} from "../preflight";
import { PreflightBlockDialog, PreflightChecks } from "../components/PreflightChecks";
import { buildPentestPayload } from "../ws";
import { store } from "../store";

afterEach(cleanup);

const check = (id: string, level: string, area: string, rest: Partial<PreflightCheck> = {}): PreflightCheck => ({
  id,
  level,
  area,
  title: `${id} title`,
  detail: `${id} detail`,
  field: null,
  fix: null,
  ...rest,
});

const FIXTURE: PreflightCheck[] = [
  check("workspace.exists", "ok", "workspace"),
  check("limits.none", "info", "limits"),
  check("scope.missing-target", "error", "scope", {
    title: "A target is not in scope",
    detail: "app.example.com:8443 is listed as a target but no scope line allows it.",
    field: "scope",
    fix: { label: "Add the target to the scope", patch: { scope: "app.example.com:8443" } },
  }),
  check("targets.duplicate", "warn", "targets", { field: "targets" }),
  check("scope.rules", "warn", "scope"),
  check("targets.reachable", "ok", "targets"),
];

describe("preflight helpers", () => {
  it("groups by area with errors first and the most severe row leading each group", () => {
    const groups = groupChecks(FIXTURE);
    expect(groups.map((g) => g.area)).toEqual(["scope", "targets", "limits", "workspace"]);
    expect(groups[0].label).toBe("Scope");
    expect(groups[0].checks.map((c) => c.id)).toEqual(["scope.missing-target", "scope.rules"]);
    expect(groups[0].counts).toEqual({ error: 1, warn: 1, info: 0, ok: 0 });
    expect(groups[0].worst).toBe("error");
    expect(groups[1].checks.map((c) => c.id)).toEqual(["targets.duplicate", "targets.reachable"]);
    expect(groups[3].worst).toBe("ok");
  });

  it("labels unknown areas and keeps unknown levels as notes", () => {
    const groups = groupChecks([check("x", "weird", "some-new_area")]);
    expect(groups[0].label).toBe("Some new area");
    expect(groups[0].counts.info).toBe(1);
  });

  it("counts a check list and reads a response body defensively", () => {
    expect(summarizeChecks(FIXTURE)).toEqual({ errors: 1, warnings: 2, infos: 1, ready: false });
    expect(parsePreflight(null)).toBeNull();
    expect(parsePreflight({ detail: "nope" })).toBeNull();
    const parsed = parsePreflight({ checks: [{ id: "a", title: "A", level: "warn" }, { nope: true }] })!;
    expect(parsed.checks).toHaveLength(1);
    expect(parsed.checks[0]).toMatchObject({ area: "other", detail: "", field: null, fix: null });
    expect(parsed.summary).toEqual({ errors: 0, warnings: 1, infos: 0, ready: true });
    // an older backend sends no verification fields: they stay absent so the chips can hide
    expect("verified" in parsed.summary).toBe(false);
    const verified = parsePreflight({ checks: [], summary: { errors: 0, warnings: 0, infos: 0, ready: true, verified: true, verified_at: 100 } })!;
    expect(verified.summary).toMatchObject({ verified: true, verified_at: 100 });
  });

  it("words the readiness state", () => {
    expect(readinessText(null).text).toBe("Checks have not run");
    expect(readinessText({ errors: 3, warnings: 1, infos: 0, ready: false })).toEqual({ text: "3 errors to resolve", tone: "danger" });
    expect(readinessText({ errors: 1, warnings: 0, infos: 0, ready: false }).text).toBe("1 error to resolve");
    expect(readinessText({ errors: 0, warnings: 2, infos: 0, ready: true })).toEqual({ text: "Ready — 2 warnings accepted?", tone: "warning" });
    expect(readinessText({ errors: 0, warnings: 0, infos: 4, ready: true })).toEqual({ text: "Ready", tone: "success" });
    expect(summaryChips({ errors: 2, warnings: 1, infos: 0, ready: false }).map((c) => c.text)).toEqual(["2 errors", "1 warning"]);
    expect(summaryChips({ errors: 0, warnings: 0, infos: 0, ready: true })[0].text).toBe("All checks passed");
  });

  it("words the verification chip, and hides it when the backend does not report it", () => {
    const base = { errors: 0, warnings: 0, infos: 0, ready: true };
    expect(verifiedLabel(base)).toBeNull();
    expect(verifiedLabel({ ...base, verified: false })).toEqual({ text: "Not verified", verified: false });
    expect(verifiedLabel({ ...base, verified: true, verified_at: 1000 }, 1000_000 + 125_000)?.text).toBe("Verified 2 min ago");
    expect(verifiedLabel({ ...base, verified: true, verified_at: "2026-01-01T00:00:00+00:00" }, Date.parse("2026-01-01T03:00:30Z"))?.text).toBe("Verified 3 h ago");
    expect(verifiedLabel({ ...base, verified: true, verified_at: null })?.text).toBe("Verified");
  });

  it("derives a seat's verification state from the live rows", () => {
    const summary = { errors: 0, warnings: 0, infos: 0, ready: true };
    const rows = [
      check("verify.runtime:claude:default", "ok", "runtimes"),
      check("verify.runtime:claude:claude-opus-4-8", "ok", "runtimes"),
      check("verify.runtime:openai:deepseek-chat", "error", "runtimes", { detail: "401 from the provider" }),
      check("verify.bridge", "ok", "runtimes"),
      check("runtimes.configured", "ok", "runtimes"),
    ];
    const seat = { runtime: "claude", model: "claude-opus-4-8" };
    expect(seatVerification(null, seat)).toBe("unverified");
    // static rows only (no verification run yet)
    expect(seatVerification({ checks: [rows[4]], summary }, seat)).toBe("unverified");
    // a failed verification still reports per seat (summary.verified is false then)
    const failed: PreflightResult = { checks: rows, summary: { ...summary, verified: false } };
    expect(seatVerification(failed, seat)).toBe("ok");
    expect(seatVerification(failed, { runtime: "claude" })).toBe("ok");
    expect(seatVerification(failed, { runtime: "openai", provider_id: "p1", model: "deepseek-chat" })).toBe("failed");
    // no row names this seat: claimed only when the whole verification passed
    expect(seatVerification(failed, { runtime: "copilot", model: "gpt-5" })).toBe("unverified");
    expect(seatVerification({ checks: rows.slice(0, 2), summary: { ...summary, verified: true } }, { runtime: "copilot", model: "gpt-5" })).toBe("ok");
  });

  it("maps fields and checks to their summary group", () => {
    expect(fieldGroup("scope")).toBe("scope");
    expect(fieldGroup("agents[2].model")).toBe("pipeline");
    expect(fieldGroup("target_health_url")).toBe("target");
    expect(fieldGroup("unknown_field")).toBeNull();
    expect(checkGroup({ field: null, area: "runtimes" })).toBe("pipeline");
    expect(checkGroup({ field: "working_dir", area: "targets" })).toBe("workspace");
  });

  it("diffs a patch against the record: only real changes, with the values to restore", () => {
    const before = { name: "acme", scope: "a.example.com", targets: ["a.example.com"], max_agents: 4 };
    const diff = patchDiff(before, { name: "acme", scope: "a.example.com\nb.example.com", targets: ["a.example.com"], token_budget: 1000, id: "p1" });
    expect(diff.fields).toEqual(["scope", "token_budget"]);
    expect(diff.previous).toEqual({ scope: "a.example.com", token_budget: null });
    expect(patchDiff(null, null)).toEqual({ fields: [], previous: {} });
  });

  it("keeps an undo stack of the last 10 changes", () => {
    const change = (id: number, fields = ["scope"]): SetupChange => ({ id, reason: `r${id}`, fields, previous: {}, at: id });
    let stack: SetupChange[] = [];
    for (let i = 1; i <= 12; i++) stack = pushChange(stack, change(i));
    expect(stack).toHaveLength(10);
    expect(stack[0].id).toBe(3);
    expect(pushChange(stack, change(99, []))).toBe(stack); // nothing changed → nothing to undo
    const popped = popChange(stack);
    expect(popped.change?.id).toBe(12);
    expect(popped.rest).toHaveLength(9);
    expect(popChange([])).toEqual({ change: null, rest: [] });
  });
});

describe("PreflightChecks", () => {
  const result: PreflightResult = { checks: FIXTURE, summary: summarizeChecks(FIXTURE) };

  it("renders the grouped checklist and wires the fix and field callbacks", () => {
    const applyFix = vi.fn();
    const focusField = vi.fn();
    const rerun = vi.fn();
    render(<PreflightChecks result={result} onRerun={rerun} onApplyFix={applyFix} onFocusField={focusField} />);

    expect(screen.getByText("1 error")).toBeInTheDocument();
    expect(screen.getByText("2 warnings")).toBeInTheDocument();
    // no verification fields on the summary → no "Verified" / "Not verified" chip
    expect(screen.queryByText(/verified/i)).toBeNull();

    const groups = screen.getAllByRole("region").map((el) => el.getAttribute("aria-label"));
    expect(groups).toEqual(["Scope", "Targets", "Limits", "Workspace"]);
    const scope = screen.getByRole("region", { name: "Scope" });
    expect(within(scope).getByText("1 error · 1 warning")).toBeInTheDocument();
    expect(within(scope).getByText(/no scope line allows it/)).toBeInTheDocument();

    fireEvent.click(within(scope).getByRole("button", { name: "Apply fix: Add the target to the scope" }));
    expect(applyFix).toHaveBeenCalledOnce();
    expect(applyFix.mock.calls[0][0].id).toBe("scope.missing-target");

    fireEvent.click(within(scope).getByRole("button", { name: "scope" }));
    expect(focusField.mock.calls[0][0].id).toBe("scope.missing-target");

    fireEvent.click(screen.getByRole("button", { name: "Re-run checks" }));
    expect(rerun).toHaveBeenCalledOnce();
  });

  it("shows the verification chip and an indeterminate state while verifying", () => {
    const verified: PreflightResult = {
      checks: [check("live.model.claude", "ok", "runtimes"), check("scope.ok", "ok", "scope")],
      summary: { errors: 0, warnings: 0, infos: 0, ready: true, verified: false, verified_at: null },
    };
    const { rerender } = render(<PreflightChecks result={verified} onVerify={() => {}} onRerun={() => {}} />);
    expect(screen.getByText("Not verified")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Verify connections" })).toBeEnabled();

    rerender(<PreflightChecks result={verified} busy="verify" onVerify={() => {}} onRerun={() => {}} />);
    expect(screen.getByRole("button", { name: "Verifying…" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Re-run checks" })).toBeDisabled();
    expect(screen.getByRole("region", { name: "Model connections" }).className).toContain("su-group--busy");
    expect(screen.getByRole("region", { name: "Scope" }).className).not.toContain("su-group--busy");
  });

  it("degrades to a plain note when the endpoint is missing", () => {
    render(<PreflightChecks result={null} unavailable />);
    expect(screen.getByText("Checks unavailable")).toBeInTheDocument();
    expect(screen.getByText(/not available on this backend/)).toBeInTheDocument();
  });

  it("lists the failing checks of a refused start with their fix and the three actions", () => {
    const open = vi.fn();
    const retry = vi.fn();
    const force = vi.fn();
    render(
      <PreflightBlockDialog
        title="The engagement was not started"
        detail="Live verification failed."
        checks={FIXTURE}
        forceLabel="Start anyway"
        onOpenChecks={open}
        onRetry={retry}
        onForce={force}
        onClose={() => {}}
      />,
    );
    const dialog = screen.getByRole("alertdialog", { name: "The engagement was not started" });
    expect(within(dialog).getByText("Live verification failed.")).toBeInTheDocument();
    expect(within(dialog).getAllByRole("listitem")).toHaveLength(1); // errors only
    expect(within(dialog).getByText("Suggested fix: Add the target to the scope")).toBeInTheDocument();
    fireEvent.click(within(dialog).getByRole("button", { name: "Open checks" }));
    fireEvent.click(within(dialog).getByRole("button", { name: "Retry" }));
    fireEvent.click(within(dialog).getByRole("button", { name: "Start anyway" }));
    expect([open.mock.calls.length, retry.mock.calls.length, force.mock.calls.length]).toEqual([1, 1, 1]);
  });
});

describe("setup store + payload", () => {
  it("carries the draft status in the PUT body", () => {
    const draft: Pentest = { id: "p-draft", name: "draft", status: "draft", mode: "pentest" };
    expect(buildPentestPayload(draft, { scope: "a.example.com" })).toMatchObject({ status: "draft", scope: "a.example.com" });
    expect("status" in buildPentestPayload({ id: "p-old", name: "old" })).toBe(false);
  });

  it("folds setup_update into the pentest record and a quiet line, never a new session", () => {
    const pid = `p-setup-${Date.now()}`;
    const sid = `setup-session-${Date.now()}`;
    store.upsertPentest({ id: pid, name: "draft", status: "draft", scope: "old" });
    store.addSession(sid, "Setup agent", pid, null, null, null, "setup", true);
    const seen: unknown[] = [];
    const off = store.onSetupUpdate((u) => seen.push(u));
    const ev = (session_id: string, seq: number, replay = false) =>
      store.applyEvent(
        { kind: "setup_update", session_id, pentest_id: pid, seq, patch: { scope: "new", id: "ignored" }, reason: "Added the scope" } as AgentEvent,
        replay,
      );
    ev(sid, 9_000_001);
    off();

    const record = store.getPentestSnapshot().list.find((p) => p.id === pid)!;
    expect(record.scope).toBe("new");
    expect(record.id).toBe(pid);
    expect(seen).toEqual([{ pentestId: pid, sessionId: sid, patch: { scope: "new" }, previous: { scope: "old" }, reason: "Added the scope" }]);
    const session = store.getSnapshot().find((s) => s.id === sid)!;
    expect(session.kind).toBe("setup");
    expect(session.lines[session.lines.length - 1]).toMatchObject({ tone: "system", text: "Configuration updated: Added the scope" });

    // an unknown session is not auto-registered, and a replayed event does not touch the record again
    store.upsertPentest({ ...record, scope: "edited by hand" });
    ev("setup-ghost-session", 9_000_002);
    ev(sid, 9_000_003, true);
    expect(store.getSnapshot().some((s) => s.id === "setup-ghost-session")).toBe(false);
    expect(store.getPentestSnapshot().list.find((p) => p.id === pid)!.scope).toBe("new");
  });
});

describe("preflight ids and areas the UI has not seen", () => {
  it("groups unknown ids in an unknown area without throwing", () => {
    const groups = groupChecks([
      check("limits.token_budget_too_low", "error", "limits"),
      check("pipeline.model_default", "warn", "pipeline"),
      check("brand.new_check", "warn", "brand-new_area"),
    ]);
    expect(groups.map((g) => g.area)).toContain("brand-new_area");
    expect(groups.find((g) => g.area === "brand-new_area")?.label).toBe("Brand new area");
  });
});

describe("AskQuestionText", () => {
  it("lays key: value lines out as a definition list, else pre-wrapped text", async () => {
    const { AskQuestionText } = await import("../components/AgentInteraction");
    const { container } = render(<AskQuestionText text={"Ready to activate:\nEngagement: Acme\nTargets: https://a.test"} />);
    expect(container.querySelectorAll("dt").length).toBe(2);
    expect(screen.getByText("https://a.test")).toBeTruthy();
    cleanup();
    const plain = render(<AskQuestionText text={"Line one\nnot a pair\nTargets: x"} />);
    expect(plain.container.querySelector("dl")).toBeNull();
  });
});

describe("authorization start flow helpers", () => {
  it("labels the primary button and builds the sentence", async () => {
    const { startButtonLabel, needsAuthorization, authorizationSentence, parsePreflight: parse } = await import("../preflight");
    expect(startButtonLabel(null, true)).toBe("Confirm authorization and start");
    expect(startButtonLabel(null, false)).toBe("Start engagement");
    expect(startButtonLabel("starting", true)).toBe("Starting…");
    expect(needsAuthorization({})).toBe(true);
    expect(needsAuthorization({ authorization_confirmed_at: 5 })).toBe(false);
    expect(authorizationSentence({ targets: ["http://a.test"], scope: "a.test" })).toContain("target(s) http://a.test, within this scope: a.test");
    expect(authorizationSentence({}, "from backend")).toBe("from backend");
    const r = parse({ checks: [], summary: { authorization_prompt: "p", authorization_confirmed_at: null } });
    expect(r?.summary.authorization_prompt).toBe("p");
  });
});
