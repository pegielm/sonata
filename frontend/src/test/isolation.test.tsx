import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { RuntimeFields, isolationOption, runtimeFormFrom } from "../components/TargetCard";
import { store } from "../store";
import type { SandboxBackends } from "../types";

const winNoDocker: SandboxBackends = {
  host_os: "windows",
  backends: [
    { id: "off", label: "Host", available: true, reason: "" },
    { id: "docker", label: "Docker", available: false, reason: "the `docker` CLI is not on PATH of this Windows host" },
  ],
};
const linuxDocker: SandboxBackends = {
  host_os: "linux",
  backends: [
    { id: "off", label: "Host", available: true, reason: "" },
    { id: "docker", label: "Docker", available: true, reason: "" },
  ],
};

function stubBackends(body: SandboxBackends) {
  vi.stubGlobal("fetch", vi.fn(async () => ({ ok: true, status: 200, json: async () => body, headers: new Headers() }) as unknown as Response));
}

function openIsolation() {
  fireEvent.click(screen.getByRole("button", { name: /Isolation/ }));
}

describe("isolation choice", () => {
  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
  });

  it("maps backend availability to option state", () => {
    expect(isolationOption(null, "docker")).toMatchObject({ label: "Docker", disabled: false });
    expect(isolationOption(winNoDocker, "off")).toMatchObject({ label: "Host", disabled: false });
    const d = isolationOption(winNoDocker, "docker");
    expect(d.disabled).toBe(true);
    expect(d.title).toMatch(/not on PATH/);
  });

  it("greys out Docker with the reason and offers the agent shells (WSL) next to Host on Windows", async () => {
    stubBackends(winNoDocker);
    store.setSettings({
      tier_count: 2,
      tiers: {},
      agent_shells: ["git-bash"],
      shells: [
        { kind: "wsl", available: true, path: "C:\\Windows\\System32\\wsl.exe" },
        { kind: "git-bash", available: true, path: "bash.exe" },
      ],
    } as never);
    render(<RuntimeFields form={runtimeFormFrom()} onChange={() => {}} />);
    openIsolation();
    const docker = await screen.findByRole("button", { name: "Docker" });
    await waitFor(() => expect(docker).toBeDisabled());
    expect(docker.getAttribute("title")).toMatch(/Unavailable: .*not on PATH/);
    expect(screen.getByRole("button", { name: "Host" })).toHaveAttribute("aria-pressed", "true");
    expect(screen.getByText(/Docker is unavailable/)).toBeInTheDocument();
    // The shell choice is the app-wide agent_shells setting (same component as Settings), not new state.
    expect(screen.getByText("Agent shells")).toBeInTheDocument();
    expect(screen.getByRole("checkbox", { name: "WSL" })).toBeInTheDocument();
  });

  it("does not show the shell choice on Linux or while Docker is selected", async () => {
    stubBackends(linuxDocker);
    const { unmount } = render(<RuntimeFields form={runtimeFormFrom()} onChange={() => {}} />);
    openIsolation();
    await waitFor(() => expect(screen.getByRole("button", { name: "Docker" })).not.toBeDisabled());
    expect(screen.queryByText("Agent shells")).toBeNull();
    unmount();

    stubBackends(winNoDocker);
    render(<RuntimeFields form={runtimeFormFrom({ sandbox: "docker" })} onChange={() => {}} />);
    openIsolation();
    await screen.findByRole("button", { name: "Docker" });
    await waitFor(() => expect(screen.getByRole("button", { name: "Docker" })).toBeDisabled());
    expect(screen.queryByText("Agent shells")).toBeNull();
    // an existing Docker pentest keeps its value (only choosing Docker anew is blocked)
    expect(screen.getByRole("button", { name: "Docker" })).toHaveAttribute("aria-pressed", "true");
  });

  it("selecting Docker reports the change", async () => {
    stubBackends(linuxDocker);
    const onChange = vi.fn();
    render(<RuntimeFields form={runtimeFormFrom()} onChange={onChange} />);
    openIsolation();
    const docker = screen.getByRole("button", { name: "Docker" });
    await waitFor(() => expect(docker).not.toBeDisabled());
    fireEvent.click(docker);
    expect(onChange).toHaveBeenCalledWith({ sandbox: "docker" });
  });
});
