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

  it("stops reloading when the session cannot be recovered", async () => {
    await api
      .post("/pages/info", undefined, { adapter: respondWith(401) })
      .catch(() => undefined);
    await api
      .post("/pages/info", undefined, { adapter: respondWith(401) })
      .catch(() => undefined);

    expect(location.reload).toHaveBeenCalledTimes(1);
    expect(location.href).toBe("/login");
  });
});
