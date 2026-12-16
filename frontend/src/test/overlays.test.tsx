import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render } from "@testing-library/react";
import type { Pentest, Session } from "../types";
import { ApprovalsDrawer } from "../components/ApprovalsDrawer";
import { useEscapeClose } from "../hooks/useEscapeClose";
import { approvalQueue } from "../runInsights";

// Overlay regressions found driving the UI against a live run:
//  1. the approvals drawer is opened from the app bar, whose backdrop-filter / container-type made it the
//     containing block of the drawer's `position: fixed` overlay — the list was clipped to the bar's height;
//  2. "Always allow this rule" was offered for rules the backend never allow-lists;
//  3. Escape did not close most modals.

afterEach(cleanup);

const pentest = { id: "p1", name: "lab", allowed_rule_ids: [] } as unknown as Pentest;
const session = (approvals: Session["approvals"]): Session => ({
  id: "s1", name: "validator-1", pentestId: "p1", status: "waiting_user", live: true, lines: [], outOpen: false,
  minimized: false, attention: true, x: 0, y: 0, z: 0, approvals,
} as Session);

describe("approvals drawer", () => {
  it("renders into <body>, outside the app bar that opened it", () => {
    const s = session([{ id: "r1", tool: "Bash", input: { command: "env" }, reason: "dumps the environment",
      rule_id: "cred-env-dump", allowlistable: true }]);
    const { getByRole } = render(
      <header className="appbar" data-testid="bar">
        <ApprovalsDrawer pentest={pentest} sessions={[s]} onClose={() => {}} />
      </header>,
    );
    const dialog = getByRole("dialog");
    expect(dialog.closest(".appbar")).toBeNull();
    expect(dialog.parentElement?.parentElement).toBe(document.body);
  });

  it("offers 'Always allow' only for rules the backend accepts", () => {
    const s = session([
      { id: "r1", tool: "Bash", input: { command: "env" }, reason: "x [rule:cred-env-dump]", rule_id: "cred-env-dump",
        allowlistable: true },
      { id: "r2", tool: "Bash", input: { command: "curl -L x" }, reason: "y [rule:net-follow-redirect]",
        rule_id: "net-follow-redirect", allowlistable: false },
    ]);
    expect(approvalQueue([s], "p1").map((a) => a.allowlistable)).toEqual([true, false]);
    const { getAllByText } = render(<ApprovalsDrawer pentest={pentest} sessions={[s]} onClose={() => {}} />);
    expect(getAllByText("Always allow this rule")).toHaveLength(1);
  });

  it("treats an older event without the flag as allow-listable", () => {
    const s = session([{ id: "r1", tool: "Bash", reason: "x", rule_id: "cred-env-dump" }]);
    expect(approvalQueue([s], "p1")[0].allowlistable).toBe(true);
  });
});

function Modal({ name, onClose }: { name: string; onClose: () => void }) {
  const ref = useEscapeClose(onClose);
  return <div ref={ref} className="modal-overlay" data-testid={name} />;
}

describe("useEscapeClose", () => {
  it("closes only the topmost modal", () => {
    const outer = vi.fn();
    const inner = vi.fn();
    render(<><Modal name="outer" onClose={outer} /><Modal name="inner" onClose={inner} /></>);
    fireEvent.keyDown(document, { key: "Escape" });
    expect(inner).toHaveBeenCalledTimes(1);
    expect(outer).not.toHaveBeenCalled();
  });

  it("ignores other keys and a key an inner control already handled", () => {
    const close = vi.fn();
    render(<Modal name="m" onClose={close} />);
    fireEvent.keyDown(document, { key: "Enter" });
    const ev = new KeyboardEvent("keydown", { key: "Escape", cancelable: true });
    ev.preventDefault();
    document.dispatchEvent(ev);
    expect(close).not.toHaveBeenCalled();
    fireEvent.keyDown(document, { key: "Escape" });
    expect(close).toHaveBeenCalledTimes(1);
  });
});
