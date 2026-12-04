import { AxiosError, type AxiosAdapter } from "axios";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import api from "./api-client";

vi.mock("@/lib/config.ts", () => ({
  isCloud: () => false,
  isMpassHeaderSso: () => true,
}));

const PAGE_URL = "http://localhost/s/general/p/policy-abc";

const respondWith =
  (status: number): AxiosAdapter =>
  async (config) => {
    throw new AxiosError(
      `Request failed with status code ${status}`,
      AxiosError.ERR_BAD_REQUEST,
      config,
      { responseURL: `http://localhost/api${config.url}` },
      { status, statusText: "", headers: {}, config, data: {} },
    );
  };

let location: {
  pathname: string;
  search: string;
  hash: string;
  href: string;
  reload: ReturnType<typeof vi.fn>;
};

beforeEach(() => {
  window.sessionStorage.clear();
  location = {
    pathname: "/s/general/p/policy-abc",
    search: "",
    hash: "",
    href: PAGE_URL,
    reload: vi.fn(),
  };
  vi.stubGlobal("location", location);
});

afterEach(() => vi.unstubAllGlobals());

describe("api client on 401 with mPass header SSO", () => {
  it("reloads the page instead of opening the login form", async () => {
    await expect(
      api.post("/pages/info", undefined, { adapter: respondWith(401) }),
    ).rejects.toMatchObject({ response: { status: 401 } });

    expect(location.reload).toHaveBeenCalledTimes(1);
    expect(location.href).toBe(PAGE_URL);
  });

  it("reloads once for parallel 401s of the same page load", async () => {
    await Promise.all([
      api.post("/pages/info", undefined, { adapter: respondWith(401) }),
      api.post("/spaces/info", undefined, { adapter: respondWith(401) }),
    ]).catch(() => undefined);

    expect(location.reload).toHaveBeenCalledTimes(1);
    expect(location.href).toBe(PAGE_URL);
  });

  it("stops reloading when the reloaded page still gets a 401", async () => {
    window.sessionStorage.setItem(
      "mpass-sso-recovery-at",
      String(performance.timeOrigin - 1_000),
    );

    await api
      .post("/pages/info", undefined, { adapter: respondWith(401) })
      .catch(() => undefined);

    expect(location.reload).not.toHaveBeenCalled();
    expect(location.href).toBe("/login");
  });
});
