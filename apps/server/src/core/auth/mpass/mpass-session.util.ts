import { HeaderBag } from './mpass-identity';

export const AUTH_COOKIE = 'authToken';

export interface CurrentSession {
  userId: string;
  sessionId: string;
}

export const MCP_TOKEN_PATH_PREFIX = '/api/mpass/mcp/';

const SKIPPED_PATH_PREFIXES = [
  '/api/health',
  '/assets/',
  MCP_TOKEN_PATH_PREFIX,
];

function pathOf(url: string): string {
  return url.split('?')[0];
}

export function hasBearerToken(headers: HeaderBag): boolean {
  const authorization = headers['authorization'];
  return typeof authorization === 'string' && /^bearer\s/i.test(authorization);
}

export function shouldHandleRequest(url: string): boolean {
  const path = pathOf(url);
  return !SKIPPED_PATH_PREFIXES.some((prefix) => path.startsWith(prefix));
}

export function isSameUser(
  current: CurrentSession | null,
  userId: string | null,
): boolean {
  return !!current && !!userId && current.userId === userId;
}
