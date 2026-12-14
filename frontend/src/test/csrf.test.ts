import { describe, expect, it } from "vitest";
import { withCsrfHeader } from "../ws";

describe("withCsrfHeader", () => {
  it("adds X-Sonata to every state-changing request and keeps the caller's headers", () => {
    const init = withCsrfHeader({ method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
    const h = new Headers(init.headers);
    expect(h.get("X-Sonata")).toBe("1");
    expect(h.get("Content-Type")).toBe("application/json");
    expect(init.method).toBe("POST");
    expect(new Headers(withCsrfHeader({ method: "DELETE" }).headers).get("x-sonata")).toBe("1");
  });
});
