import { MantineProvider } from "@mantine/core";
import { cleanup, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { HelmetProvider } from "react-helmet-async";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";

const sso = vi.hoisted(() => ({ enabled: true }));

vi.mock("@/lib/config.ts", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/config.ts")>()),
  isMpassHeaderSso: () => sso.enabled,
}));

vi.mock("react-i18next", () => ({
  useTranslation: () => ({ t: (key: string) => key }),
}));

vi.mock("@/ee/announcement/components/announcement-banners.tsx", () => ({
  default: () => null,
}));

vi.mock("@/features/auth/components/login-form", () => ({
  LoginForm: () => <div>password login form</div>,
}));

vi.mock("@/features/auth/components/forgot-password-form", () => ({
  ForgotPasswordForm: () => <div>forgot password form</div>,
}));

vi.mock("@/features/auth/components/invite-sign-up-form.tsx", () => ({
  InviteSignUpForm: () => <div>invite password form</div>,
}));

import LoginPage from "./login";
import ForgotPassword from "./forgot-password";
import InviteSignup from "./invite-signup";
import PasswordReset from "./password-reset";

const renderPage = (ui: React.ReactNode) =>
  render(
    <HelmetProvider>
      <MantineProvider>
        <MemoryRouter>{ui}</MemoryRouter>
      </MantineProvider>
    </HelmetProvider>,
  );

beforeAll(() => {
  Object.defineProperty(window, "matchMedia", {
    configurable: true,
    value: vi.fn().mockImplementation((query: string) => ({
      matches: false,
      media: query,
      onchange: null,
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
      addListener: vi.fn(),
      removeListener: vi.fn(),
      dispatchEvent: vi.fn(),
    })),
  });
});

afterEach(cleanup);

describe("auth pages with mPass header SSO", () => {
  it.each([
    ["login", <LoginPage />],
    ["forgot password", <ForgotPassword />],
    ["invite sign-up", <InviteSignup />],
    ["password reset", <PasswordReset />],
  ])("replaces the %s page with the mPass notice", (_name, page) => {
    sso.enabled = true;
    renderPage(page);
    expect(screen.getByText("Sign in with mPass")).toBeTruthy();
    expect(screen.queryByText(/form$/)).toBeNull();
  });

  it("keeps the password login form when header SSO is off", () => {
    sso.enabled = false;
    renderPage(<LoginPage />);
    expect(screen.getByText("password login form")).toBeTruthy();
    expect(screen.queryByText("Sign in with mPass")).toBeNull();
  });
});
