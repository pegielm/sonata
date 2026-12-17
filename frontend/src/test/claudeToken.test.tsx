import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { claudeDockerHint, claudeTokenError, claudeTokenPatch, usesClaudeSeats } from "../claudeToken";
import { RuntimeFields, runtimeFormFrom } from "../components/TargetCard";
import { SettingsModal } from "../components/SettingsModal";
import { store } from "../store";
import { saveSettings } from "../ws";
import type { SandboxBackends } from "../types";

const TOKEN = "test-not-a-real-token";

const docker = (over: Partial<SandboxBackends> = {}): SandboxBackends => ({
  host_os: "linux",
  backends: [
    { id: "off", label: "Host", available: true, reason: "" },
    { id: "docker", label: "Docker", available: true, reason: "" },
  ],
  claude_token_set: false,
  claude_api_key_set: false,
  ...over,
});

function stubFetch(body: unknown, sent?: unknown[]) {
  vi.stubGlobal("fetch", vi.fn(async (_url: string, init?: RequestInit) => {
    if (sent && init?.body) sent.push(JSON.parse(String(init.body)));
    return { ok: true, status: 200, json: async () => body, headers: new Headers() } as unknown as Response;
  }));
}

describe("claude token logic", () => {
  it("validates like the backend and never echoes the value", () => {
    expect(claudeTokenError("")).toBeNull();
    expect(claudeTokenError(TOKEN)).toBeNull();
    expect(claudeTokenError("short")).toMatch(/16/);
    const spaced = "has a space in it, not a token";
    expect(claudeTokenError(spaced)).toMatch(/one line/);
    expect(claudeTokenError(spaced)).not.toContain("space in it");
  });

  it("builds the patch: new token, removal, or nothing", () => {
    expect(claudeTokenPatch(` ${TOKEN} `, false)).toEqual({ oauth_token: TOKEN });
    expect(claudeTokenPatch("", true)).toEqual({ oauth_token: "" });
    expect(claudeTokenPatch("", false)).toBeNull();
    expect(claudeTokenPatch("bad token", false)).toBeNull();
  });

  it("knows when the roster runs Claude seats", () => {
    expect(usesClaudeSeats([])).toBe(true);
    expect(usesClaudeSeats([{ id: "a", name: "a", runtime: null }])).toBe(true);
    expect(usesClaudeSeats([{ id: "a", name: "a", runtime: "codex" }])).toBe(false);
    expect(usesClaudeSeats([{ id: "a", name: "a", runtime: "codex" }, { id: "b", name: "b", runtime: "Claude" }])).toBe(true);
  });

  it("hints only when Claude seats have no token or key", () => {
    expect(claudeDockerHint(docker(), null, true)?.tone).toBe("error");
    expect(claudeDockerHint(docker(), null, true)?.text).toMatch(/claude setup-token/);
    expect(claudeDockerHint(docker(), null, false)).toBeNull();
    expect(claudeDockerHint(docker({ claude_token_set: true }), null, true)).toBeNull();
    expect(claudeDockerHint(docker({ claude_api_key_set: true }), null, true)).toBeNull();
    expect(claudeDockerHint(docker(), { oauth_token_set: true }, true)).toBeNull(); // saved a moment ago
    expect(claudeDockerHint(docker({ claude_mount_opt_in: true }), null, true)?.tone).toBe("warn");
    expect(claudeDockerHint(null, null, true)).toBeNull();
    expect(claudeDockerHint(docker({ claude_token_set: undefined }), null, true)).toBeNull(); // older backend
  });
});

describe("claude token UI", () => {
  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
  });

  it("saves the token under settings.claude", async () => {
    const sent: unknown[] = [];
    stubFetch({ tier_count: 2, tiers: {}, claude: { oauth_token_set: true, token_source: "settings" } }, sent);
    expect(await saveSettings({ claude: { oauth_token: TOKEN } })).toBe(true);
    expect(sent[0]).toEqual({ claude: { oauth_token: TOKEN } });
  });

  it("shows a write-only field with a remove option in Settings → Connections", async () => {
    const sent: unknown[] = [];
    stubFetch({ tier_count: 2, tiers: {}, claude: { oauth_token_set: false } }, sent);
    store.setSettings({ tier_count: 2, tiers: {}, claude: { oauth_token_set: true, token_source: "settings" } } as never);
    render(<SettingsModal onClose={() => {}} />);
    const input = screen.getByLabelText(/Claude long-lived token/) as HTMLInputElement;
    expect(input.type).toBe("password");
    expect(input.value).toBe("");
    expect(input.placeholder).toMatch(/Stored/);
    expect(screen.getByText(/Docker workers use the token stored here/)).toBeTruthy();
    fireEvent.click(screen.getByLabelText(/Remove the stored token/));
    fireEvent.click(screen.getByRole("button", { name: "Remove token" }));
    await vi.waitFor(() => expect(sent).toEqual([{ claude: { oauth_token: "" } }]));
  });

  it("hints in the Docker isolation section when no token is set", async () => {
    stubFetch(docker());
    store.setSettings({ tier_count: 2, tiers: {} } as never);
    render(<RuntimeFields form={{ ...runtimeFormFrom(), sandbox: "docker" }} onChange={() => {}} />);
    fireEvent.click(screen.getByRole("button", { name: /Isolation/ }));
    expect(await screen.findByText(/need a long-lived token/)).toBeTruthy();
  });

  it("does not hint for a roster without Claude seats", async () => {
    stubFetch(docker());
    store.setSettings({ tier_count: 2, tiers: {} } as never);
    render(<RuntimeFields form={{ ...runtimeFormFrom(), sandbox: "docker" }} onChange={() => {}} claudeSeats={false} />);
    fireEvent.click(screen.getByRole("button", { name: /Isolation/ }));
    await screen.findByText(/Full control inside container/);
    expect(screen.queryByText(/need a long-lived token/)).toBeNull();
  });
});
