import { describe, expect, it } from "vitest";
import { planSessionRecovery, resolveLogoutTarget } from "./mpass-sso";

const memoryStorage = () => {
  const values = new Map<string, string>();
  return {
    getItem: (key: string) => values.get(key) ?? null,
    setItem: (key: string, value: string) => void values.set(key, value),
  };
};

describe("resolveLogoutTarget", () => {
  it("uses an absolute http(s) logout URL", () => {
    expect(
      resolveLogoutTarget("https://auth.example.com/oauth2/sign_out"),
    ).toBe("https://auth.example.com/oauth2/sign_out");
  });

  it.each([undefined, "", "javascript:alert(1)", "/relative", "not a url"])(
    "falls back to home for %p",
    (value) => {
      expect(resolveLogoutTarget(value)).toBe("/home");
    },
  );
});

describe("planSessionRecovery", () => {
  it("reloads on the first 401", () => {
    expect(planSessionRecovery(memoryStorage(), 1_000_000)).toBe("reload");
  });

  it("gives up on a second 401 within the window", () => {
    const storage = memoryStorage();
    planSessionRecovery(storage, 1_000_000);
    expect(planSessionRecovery(storage, 1_010_000)).toBe("give-up");
  });

  it("reloads again once the window has passed", () => {
    const storage = memoryStorage();
    planSessionRecovery(storage, 1_000_000);
    expect(planSessionRecovery(storage, 1_031_000)).toBe("reload");
  });
});
