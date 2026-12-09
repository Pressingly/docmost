import { createHash, timingSafeEqual } from 'node:crypto';

export const MPASS_PROVIDER_NAME = 'mPass';
export const MPASS_PROVIDER_TYPE = 'mpass';
export const MIN_EDGE_SECRET_LENGTH = 32;

export const MPASS_HEADERS = {
  edgeSecret: 'x-mpass-edge-secret',
  sub: 'x-auth-request-user',
  email: 'x-auth-request-email',
  preferredUsername: 'x-auth-request-preferred-username',
  accessToken: 'x-auth-request-access-token',
} as const;

const MAX_EMAIL_LENGTH = 255;
const MAX_NAME_LENGTH = 100;

export type HeaderBag = Record<string, string | string[] | undefined>;

export interface MpassIdentity {
  sub: string;
  email: string | null;
  preferredUsername: string | null;
}

function sha256(value: string): Buffer {
  return createHash('sha256').update(value, 'utf8').digest();
}

export function isValidEdgeSecret(
  expected: string,
  provided: string | null,
): boolean {
  if (!expected || expected.length < MIN_EDGE_SECRET_LENGTH) return false;
  if (!provided) return false;
  return timingSafeEqual(sha256(expected), sha256(provided));
}

export function readSingleHeader(
  headers: HeaderBag,
  name: string,
): string | null {
  const value = headers[name];
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  return trimmed === '' ? null : trimmed;
}

export function isEmailShaped(value: string): boolean {
  const at = value.indexOf('@');
  if (at <= 0 || at !== value.lastIndexOf('@')) return false;
  const dot = value.indexOf('.', at + 2);
  return dot > at + 1 && dot < value.length - 1 && !/\s/.test(value);
}

export function normalizeEmail(raw: string | null): string | null {
  if (!raw) return null;
  const email = raw.trim().toLowerCase();
  return isEmailShaped(email) && email.length <= MAX_EMAIL_LENGTH
    ? email
    : null;
}

export function readMpassIdentity(
  headers: HeaderBag,
  edgeSecret: string,
): MpassIdentity | null {
  const provided = readSingleHeader(headers, MPASS_HEADERS.edgeSecret);
  if (!isValidEdgeSecret(edgeSecret, provided)) return null;

  const sub = readSingleHeader(headers, MPASS_HEADERS.sub);
  if (!sub) return null;

  return {
    sub,
    email: normalizeEmail(readSingleHeader(headers, MPASS_HEADERS.email)),
    preferredUsername: readSingleHeader(
      headers,
      MPASS_HEADERS.preferredUsername,
    ),
  };
}

const MPASS_MEMBER_ID = /^\d+$/;

export function isMpassMemberId(value: string | null): boolean {
  return !!value && MPASS_MEMBER_ID.test(value);
}

function isUsableUsername(identity: MpassIdentity): boolean {
  const username = identity.preferredUsername;
  return (
    !!username &&
    username !== identity.sub &&
    !username.includes('@') &&
    !isMpassMemberId(username)
  );
}

export function deriveDisplayName(identity: MpassIdentity): string {
  const name = isUsableUsername(identity)
    ? identity.preferredUsername
    : (identity.email?.split('@')[0] ?? 'user');
  return name.slice(0, MAX_NAME_LENGTH);
}

export function hasMemberIdAsName(
  name: string,
  identity: MpassIdentity,
): boolean {
  return isMpassMemberId(name) && name === identity.preferredUsername;
}

export function isSafeLogoutUrl(value: string): boolean {
  try {
    const url = new URL(value);
    return (
      (url.protocol === 'https:' || url.protocol === 'http:') && !!url.host
    );
  } catch {
    return false;
  }
}

function decodeJwtClaims(token: string | null): Record<string, unknown> | null {
  const parts = token?.split('.') ?? [];
  if (parts.length !== 3 || !parts[1]) return null;
  try {
    const claims = JSON.parse(Buffer.from(parts[1], 'base64url').toString());
    return claims && typeof claims === 'object' ? claims : null;
  } catch {
    return null;
  }
}

export function hasCorporateClaims(
  claims: Record<string, unknown> | null,
  expectedCorporateId: string,
): boolean {
  if (!expectedCorporateId) return true;
  return (
    claims?.['custom:is_corporate'] === 'true' &&
    claims?.['custom:corporate_id'] === expectedCorporateId
  );
}

// The access token is not verified here: oauth2-proxy validated it, and the edge secret proves it came from there.
export function isCorporateTenantAllowed(
  headers: HeaderBag,
  expectedCorporateId: string,
): boolean {
  if (!expectedCorporateId) return true;
  return hasCorporateClaims(
    decodeJwtClaims(readSingleHeader(headers, MPASS_HEADERS.accessToken)),
    expectedCorporateId,
  );
}
