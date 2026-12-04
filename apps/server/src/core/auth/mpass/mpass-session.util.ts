import { HeaderBag } from './mpass-identity';

export const AUTH_COOKIE = 'authToken';

export interface CurrentSession {
  userId: string;
  sessionId: string;
}

const SKIPPED_PATH_PREFIXES = ['/api/health', '/assets/'];

function pathOf(url: string): string {
  return url.split('?')[0];
}

function hasBearerToken(headers: HeaderBag): boolean {
  const authorization = headers['authorization'];
  return typeof authorization === 'string' && /^bearer\s/i.test(authorization);
}

export function shouldHandleRequest(url: string, headers: HeaderBag): boolean {
  const path = pathOf(url);
  if (SKIPPED_PATH_PREFIXES.some((prefix) => path.startsWith(prefix))) {
    return false;
  }
  return !hasBearerToken(headers);
}

export function isSameUser(
  current: CurrentSession | null,
  userId: string | null,
): boolean {
  return !!current && !!userId && current.userId === userId;
}
