import { describe, expect, it } from "vitest";
import {
  NOISE_PROFILES, noiseProfileFrom, policyFormFrom, policyFormPayload,
} from "../components/PentestPolicyFields";

describe("noise profile in the policy form", () => {
  const caps = { autonomy: true, gapFill: true, strict: true };

  it("defaults to off and round-trips", () => {
    expect(policyFormFrom().noiseProfile).toBe("off");
    expect(policyFormPayload(policyFormFrom(), caps).noise_profile).toBe("off");
    expect(policyFormPayload(policyFormFrom({ noise_profile: "quiet" }), caps).noise_profile).toBe("quiet");
  });

  it("ignores unknown values", () => {
    expect(noiseProfileFrom("loud")).toBe("off");
    expect(noiseProfileFrom(null)).toBe("off");
    expect(NOISE_PROFILES.map((p) => p.value)).toEqual(["off", "quiet", "balanced", "aggressive"]);
  });
});
