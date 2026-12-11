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
  const LOADED = 1_000_000;

  it("reloads on the first 401 of a page load", () => {
    expect(planSessionRecovery(memoryStorage(), LOADED + 50, LOADED)).toBe(
      "reload",
    );
  });

  it("waits for the pending reload on further 401s of the same page load", () => {
    const storage = memoryStorage();
    planSessionRecovery(storage, LOADED + 50, LOADED);
    expect(planSessionRecovery(storage, LOADED + 60, LOADED)).toBe("wait");
  });

  it("gives up when the reloaded page still gets a 401 within the window", () => {
    const storage = memoryStorage();
    planSessionRecovery(storage, LOADED + 50, LOADED);
    const reloadedAt = LOADED + 500;
    expect(planSessionRecovery(storage, reloadedAt + 50, reloadedAt)).toBe(
      "give-up",
    );
  });

  it("reloads again once the window has passed", () => {
    const storage = memoryStorage();
    planSessionRecovery(storage, LOADED + 50, LOADED);
    const laterLoad = LOADED + 60_000;
    expect(planSessionRecovery(storage, laterLoad + 50, laterLoad)).toBe(
      "reload",
    );
  });
});
