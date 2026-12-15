import { act, renderHook } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  formatUptime,
  isHostPort,
  parseEnv,
  runtimeFormFrom,
  runtimeFormPayload,
  serializeEnv,
  targetBadge,
  validateRuntimeForm,
} from "../components/TargetCard";
import { useVisibleInterval } from "../hooks/useVisibleInterval";
import type { Pentest } from "../types";
import { buildPentestPayload } from "../ws";

describe("parseEnv / serializeEnv", () => {
  it("parses KEY=VALUE lines, skipping blanks and comments", () => {
    const { env, errors } = parseEnv("FOO=bar\n\n# a comment\n  BAZ = a=b c \r\nEMPTY=");
    expect(errors).toEqual([]);
    expect(env).toEqual({ FOO: "bar", BAZ: " a=b c ", EMPTY: "" });
  });

  it("round-trips through serializeEnv", () => {
    const env = { DATABASE_URL: "postgres://u:p@localhost/db?x=1", DEBUG: "1" };
    expect(serializeEnv(env)).toBe("DATABASE_URL=postgres://u:p@localhost/db?x=1\nDEBUG=1");
    expect(parseEnv(serializeEnv(env)).env).toEqual(env);
    expect(serializeEnv(null)).toBe("");
    expect(serializeEnv(undefined)).toBe("");
  });

  it("reports bad lines by number without echoing the value", () => {
    const { env, errors } = parseEnv("GOOD=1\nhunter2secret\n9BAD=topsecret\nGOOD=again-secret");
    expect(env).toEqual({ GOOD: "1" });
    expect(errors).toHaveLength(3);
    expect(errors[0]).toMatch(/^Line 2:/);
    expect(errors[1]).toMatch(/^Line 3:/);
    expect(errors[2]).toMatch(/^Line 4: GOOD/);
    expect(errors.join(" ")).not.toMatch(/secret/);
  });
});

describe("runtime form", () => {
  it("accepts host:port and rejects everything else", () => {
    for (const ok of ["127.0.0.1:8080", "localhost:1", "db.internal:65535", "[::1]:443"]) expect(isHostPort(ok)).toBe(true);
    for (const bad of ["localhost", ":80", "host:0", "host:65536", "host:abc", "http://host:80", "a b:80", ""]) {
      expect(isHostPort(bad)).toBe(false);
    }
  });

  it("validates the health check, timeout and environment", () => {
    const base = runtimeFormFrom();
    expect(validateRuntimeForm(base)).toEqual({});
    expect(validateRuntimeForm({ ...base, healthKind: "tcp", healthTcp: "nope" }).healthTcp).toBeTruthy();
    expect(validateRuntimeForm({ ...base, healthKind: "tcp", healthTcp: "" }).healthTcp).toBeTruthy();
    expect(validateRuntimeForm({ ...base, healthKind: "tcp", healthTcp: "127.0.0.1:80" })).toEqual({});
    expect(validateRuntimeForm({ ...base, healthKind: "http", healthUrl: "localhost:80" }).healthUrl).toBeTruthy();
    expect(validateRuntimeForm({ ...base, healthKind: "http", healthUrl: "http://localhost:80/health" })).toEqual({});
    // a stale value for the check that is NOT selected is ignored
    expect(validateRuntimeForm({ ...base, healthKind: "none", healthTcp: "nope" })).toEqual({});
    for (const bad of ["0", "601", "-5", "abc"]) expect(validateRuntimeForm({ ...base, timeout: bad }).timeout).toBeTruthy();
    for (const ok of ["", "1", "600", "45.5"]) expect(validateRuntimeForm({ ...base, timeout: ok }).timeout).toBeUndefined();
    expect(validateRuntimeForm({ ...base, env: "not a pair" }).env).toMatch(/Line 1/);
  });

  it("builds a payload with every key present, clearing what is blank or deselected", () => {
    const payload = runtimeFormPayload({
      ...runtimeFormFrom(),
      startCmd: "  python app.py ",
      healthKind: "tcp",
      healthUrl: "http://stale/",
      healthTcp: "127.0.0.1:5000",
      timeout: "90",
      env: "A=1",
      sandbox: "docker",
      network: "none",
    });
    expect(payload).toEqual({
      sandbox: "docker",
      sandbox_image: undefined,
      sandbox_network: "none",
      sandbox_full_control: false,
      target_start_cmd: "python app.py",
      target_stop_cmd: undefined,
      target_cwd: undefined,
      target_health_url: undefined,
      target_health_tcp: "127.0.0.1:5000",
      target_ready_timeout: 90,
      target_env: { A: "1" },
    });
    expect(Object.keys(payload)).toHaveLength(11);
  });

  it("carries full control only while Docker is selected", () => {
    const on = runtimeFormFrom({ sandbox: "docker", sandbox_full_control: true });
    expect(on.fullControl).toBe(true);
    expect(runtimeFormPayload(on).sandbox_full_control).toBe(true);
    expect(runtimeFormPayload({ ...on, sandbox: "off" }).sandbox_full_control).toBe(false);
    expect(runtimeFormFrom().fullControl).toBe(false);
  });

  it("round-trips a pentest through the form", () => {
    const p: Partial<Pentest> = {
      sandbox: "docker",
      sandbox_image: "img:1",
      sandbox_network: "host",
      target_start_cmd: "run",
      target_stop_cmd: "halt",
      target_cwd: "/srv",
      target_health_url: "http://h/ok",
      target_ready_timeout: 30,
      target_env: { K: "v" },
    };
    const form = runtimeFormFrom(p);
    expect(form.healthKind).toBe("http");
    expect(runtimeFormPayload(form)).toEqual({ ...p, sandbox_full_control: false, target_health_tcp: undefined });
  });
});

describe("buildPentestPayload", () => {
  const current: Pentest = {
    id: "p1",
    name: "acme",
    product: "api",
    mode: "bugbounty",
    scope: "*.acme.test",
    depth: "quick",
    auto_proceed: true,
    flag_gate: false,
    sandbox: "docker",
    sandbox_image: "img:1",
    sandbox_network: "none",
    target_start_cmd: "run",
    target_health_tcp: "127.0.0.1:80",
    target_ready_timeout: 30,
    target_env: { K: "v" },
    agents: [],
    spawn_paused: true,
  };

  it("sends every field back when only one changes", () => {
    const body = buildPentestPayload(current, { name: "acme 2" });
    expect(body).toEqual({
      name: "acme 2",
      product: "api",
      mode: "bugbounty",
      scope: "*.acme.test",
      depth: "quick",
      auto_proceed: true,
      flag_gate: false,
      sandbox: "docker",
      sandbox_image: "img:1",
      sandbox_network: "none",
      target_start_cmd: "run",
      target_health_tcp: "127.0.0.1:80",
      target_ready_timeout: 30,
      target_env: { K: "v" },
    });
  });

  it("clears a field only when its key is present, and never sends non-body fields", () => {
    const body = buildPentestPayload(current, { product: undefined, target_env: null, sandbox: "off" }) as unknown as Record<string, unknown>;
    expect("product" in body).toBe(false);
    expect("target_env" in body).toBe(false);
    expect(body.sandbox).toBe("off");
    expect(body.target_start_cmd).toBe("run");
    expect("id" in body || "agents" in body || "spawn_paused" in body).toBe(false);
  });

  it("keeps the current name when the change would blank it", () => {
    expect(buildPentestPayload(current, { name: "  " as string }).name).toBe("acme");
  });
});

describe("target card helpers", () => {
  it("formats uptime", () => {
    expect(formatUptime(-3)).toBe("0s");
    expect(formatUptime(42.9)).toBe("42s");
    expect(formatUptime(185)).toBe("3m 05s");
    expect(formatUptime(2 * 3600 + 14 * 60 + 5)).toBe("2h 14m");
    expect(formatUptime(3 * 86400 + 4 * 3600)).toBe("3d 4h");
  });

  it("maps state to a badge tone", () => {
    expect(targetBadge({ state: "healthy", exit_code: null })).toMatchObject({ tone: "success", pulse: false });
    expect(targetBadge({ state: "starting", exit_code: null })).toMatchObject({ tone: "accent", pulse: true });
    expect(targetBadge({ state: "unhealthy", exit_code: null }).tone).toBe("warning");
    expect(targetBadge({ state: "stopped", exit_code: null }).tone).toBe("neutral");
    expect(targetBadge({ state: "exited", exit_code: 0 })).toMatchObject({ tone: "neutral", label: "Exited · code 0" });
    expect(targetBadge({ state: "exited", exit_code: 137 })).toMatchObject({ tone: "danger", label: "Exited · code 137" });
    expect(targetBadge({ state: "stopped", exit_code: null }, "start")).toMatchObject({ tone: "accent", pulse: true });
    expect(targetBadge(null).label).toBe("Checking…");
  });
});

describe("useVisibleInterval", () => {
  let visibility: DocumentVisibilityState = "visible";
  const setVisibility = (next: DocumentVisibilityState) => {
    visibility = next;
    document.dispatchEvent(new Event("visibilitychange"));
  };
  // Let the hook's `await fn()` + `finally` settle, then move the clock.
  const advance = (ms: number) => act(async () => { await vi.advanceTimersByTimeAsync(ms); });

  beforeEach(() => {
    vi.useFakeTimers();
    visibility = "visible";
    Object.defineProperty(document, "visibilityState", { configurable: true, get: () => visibility });
  });
  afterEach(() => {
    vi.useRealTimers();
    Reflect.deleteProperty(document, "visibilityState");
  });

  it("runs immediately, then once per interval", async () => {
    const fn = vi.fn();
    renderHook(() => useVisibleInterval(fn, 1000));
    await advance(0);
    expect(fn).toHaveBeenCalledTimes(1);
    await advance(999);
    expect(fn).toHaveBeenCalledTimes(1);
    await advance(1);
    expect(fn).toHaveBeenCalledTimes(2);
    await advance(3000);
    expect(fn).toHaveBeenCalledTimes(5);
  });

  it("can skip the immediate run, and does nothing when disabled", async () => {
    const lazy = vi.fn();
    const off = vi.fn();
    renderHook(() => useVisibleInterval(lazy, 1000, { immediate: false }));
    renderHook(() => useVisibleInterval(off, null));
    await advance(999);
    expect(lazy).not.toHaveBeenCalled();
    await advance(1);
    expect(lazy).toHaveBeenCalledTimes(1);
    await advance(5000);
    expect(off).not.toHaveBeenCalled();
  });

  it("never overlaps a slow async run", async () => {
    let release: () => void = () => {};
    const fn = vi.fn(() => new Promise<void>((resolve) => { release = resolve; }));
    renderHook(() => useVisibleInterval(fn, 1000));
    await advance(0);
    expect(fn).toHaveBeenCalledTimes(1);
    await advance(5000); // still in flight: no second call, even on focus
    act(() => { window.dispatchEvent(new Event("focus")); });
    await advance(0);
    expect(fn).toHaveBeenCalledTimes(1);
    release();
    await advance(999);
    expect(fn).toHaveBeenCalledTimes(1);
    await advance(1); // the next run is one interval after the previous one SETTLED
    expect(fn).toHaveBeenCalledTimes(2);
  });

  it("keeps going after a run throws or rejects", async () => {
    const fn = vi.fn().mockRejectedValueOnce(new Error("boom")).mockResolvedValue(undefined);
    renderHook(() => useVisibleInterval(fn, 1000));
    await advance(0);
    await advance(1000);
    expect(fn).toHaveBeenCalledTimes(2);
  });

  it("pauses while hidden and refreshes at once when visible again", async () => {
    const fn = vi.fn();
    renderHook(() => useVisibleInterval(fn, 1000));
    await advance(0);
    expect(fn).toHaveBeenCalledTimes(1);
    act(() => setVisibility("hidden"));
    await advance(10000);
    expect(fn).toHaveBeenCalledTimes(1);
    act(() => window.dispatchEvent(new Event("focus"))); // focus events on a hidden tab are ignored too
    await advance(0);
    expect(fn).toHaveBeenCalledTimes(1);
    act(() => setVisibility("visible"));
    await advance(0);
    expect(fn).toHaveBeenCalledTimes(2);
    await advance(1000);
    expect(fn).toHaveBeenCalledTimes(3);
  });

  it("refreshes on window focus and restarts the interval from there", async () => {
    const fn = vi.fn();
    renderHook(() => useVisibleInterval(fn, 1000));
    await advance(0);
    await advance(600);
    act(() => { window.dispatchEvent(new Event("focus")); });
    await advance(0);
    expect(fn).toHaveBeenCalledTimes(2);
    await advance(600); // the old timer (due at 1000) was cancelled
    expect(fn).toHaveBeenCalledTimes(2);
    await advance(400);
    expect(fn).toHaveBeenCalledTimes(3);
  });

  it("applies a new delay without an extra run, and calls the latest callback", async () => {
    const first = vi.fn();
    const second = vi.fn();
    const { rerender } = renderHook(({ fn, delay }) => useVisibleInterval(fn, delay), {
      initialProps: { fn: first, delay: 10000 as number | null },
    });
    await advance(0);
    expect(first).toHaveBeenCalledTimes(1);
    rerender({ fn: second, delay: 3000 });
    await advance(0);
    expect(first).toHaveBeenCalledTimes(1);
    expect(second).not.toHaveBeenCalled();
    await advance(3000);
    expect(second).toHaveBeenCalledTimes(1);
    rerender({ fn: second, delay: null });
    await advance(20000);
    expect(second).toHaveBeenCalledTimes(1);
  });

  it("stops on unmount", async () => {
    const fn = vi.fn();
    const { unmount } = renderHook(() => useVisibleInterval(fn, 1000));
    await advance(0);
    unmount();
    await advance(5000);
    act(() => { window.dispatchEvent(new Event("focus")); });
    await advance(0);
    expect(fn).toHaveBeenCalledTimes(1);
  });
});
