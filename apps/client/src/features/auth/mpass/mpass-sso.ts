import APP_ROUTE from "@/lib/app-route.ts";

const RECOVERY_KEY = "mpass-sso-recovery-at";
const RECOVERY_WINDOW_MS = 30_000;

type RecoveryStorage = Pick<Storage, "getItem" | "setItem">;

export function resolveLogoutTarget(logoutUrl: string | undefined): string {
  if (!logoutUrl) return APP_ROUTE.HOME;
  try {
    const url = new URL(logoutUrl);
    const isHttp = url.protocol === "https:" || url.protocol === "http:";
    return isHttp ? url.toString() : APP_ROUTE.HOME;
  } catch {
    return APP_ROUTE.HOME;
  }
}

export type RecoveryPlan = "reload" | "wait" | "give-up";

export function planSessionRecovery(
  storage: RecoveryStorage,
  now: number,
  pageLoadedAt: number,
): RecoveryPlan {
  const lastAttempt = Number(storage.getItem(RECOVERY_KEY) ?? 0);
  if (lastAttempt >= pageLoadedAt) return "wait";
  if (now - lastAttempt < RECOVERY_WINDOW_MS) return "give-up";
  storage.setItem(RECOVERY_KEY, String(now));
  return "reload";
}

export function recoverSsoSession() {
  const plan = planSessionRecovery(
    window.sessionStorage,
    Date.now(),
    performance.timeOrigin,
  );
  // The edge re-authenticates every request, so a reload is enough to get a fresh session cookie.
  if (plan === "reload") {
    window.location.reload();
    return;
  }
  if (plan === "give-up" && window.location.pathname !== APP_ROUTE.AUTH.LOGIN) {
    window.location.href = APP_ROUTE.AUTH.LOGIN;
  }
}
