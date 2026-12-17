import { createHash, timingSafeEqual } from 'node:crypto';

export const MPASS_PROVIDER_NAME = 'mPass';
export const MPASS_PROVIDER_TYPE = 'mpass';
export const MIN_EDGE_SECRET_LENGTH = 32;

export const MPASS_HEADERS = {
  edgeSecret: 'x-mpass-edge-secret',
  cognitoSub: 'x-auth-request-user',
  email: 'x-auth-request-email',
  preferredUsername: 'x-auth-request-preferred-username',
  accessToken: 'x-auth-request-access-token',
} as const;

const MAX_EMAIL_LENGTH = 255;
const MAX_NAME_LENGTH = 100;

export type HeaderBag = Record<string, string | string[] | undefined>;

// mpassId is the account key. cognitoSub is the key older links were stored under, kept only to relink them.
export interface MpassIdentity {
  mpassId: string;
  cognitoSub: string | null;
  email: string | null;
  preferredUsername: string | null;
}

export type MpassIdentityRejection =
  | 'missing-mpass-id'
  | 'token-without-mpass-id'
  | 'mpass-id-mismatch';

export type MpassIdentityResult =
  | { identity: MpassIdentity }
  | { rejection: MpassIdentityRejection; mpassIdForLogs: string };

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

// Preferred-Username carries the mPass id with email capture on; with it off the email header carries it bare.
function forwardedMpassId(headers: HeaderBag): string | null {
  const preferred = readSingleHeader(headers, MPASS_HEADERS.preferredUsername);
  if (preferred) return preferred;
  const email = readSingleHeader(headers, MPASS_HEADERS.email);
  return email && !email.includes('@') ? email : null;
}

const TOKEN_MPASS_ID_CLAIMS: Record<string, string> = {
  id: 'cognito:username',
  access: 'username',
};

function readClaim(claims: Record<string, unknown> | null, name: string) {
  const value = claims?.[name];
  return typeof value === 'string' && value.trim() ? value.trim() : null;
}

function tokenMpassId(claims: Record<string, unknown> | null): string | null {
  const claim = TOKEN_MPASS_ID_CLAIMS[String(claims?.['token_use'])];
  return claim ? readClaim(claims, claim) : null;
}

function bindToToken(
  headers: HeaderBag,
  mpassId: string,
): MpassIdentityRejection | null {
  const expected = tokenMpassId(readAccessTokenClaims(headers));
  if (!expected) return 'token-without-mpass-id';
  return expected === mpassId ? null : 'mpass-id-mismatch';
}

function legacyCognitoSub(headers: HeaderBag): string | null {
  const headerSub = readSingleHeader(headers, MPASS_HEADERS.cognitoSub);
  const tokenSub = readClaim(readAccessTokenClaims(headers), 'sub');
  return headerSub && headerSub === tokenSub ? headerSub : null;
}

const IDENTITY_HEADERS = [
  MPASS_HEADERS.cognitoSub,
  MPASS_HEADERS.email,
  MPASS_HEADERS.preferredUsername,
  MPASS_HEADERS.accessToken,
];

// oauth2-proxy's skip-auth routes reach Docmost through the edge without vouching for anyone.
function carriesIdentity(headers: HeaderBag): boolean {
  return IDENTITY_HEADERS.some((name) => headers[name] !== undefined);
}

export function mpassIdForLogs(value: string | null): string {
  return value && !value.includes('@') ? value : '-';
}

// The access token is decoded, not verified: oauth2-proxy validated it, and the edge secret proves it came from there.
export function readMpassIdentity(
  headers: HeaderBag,
  edgeSecret: string,
): MpassIdentityResult | null {
  const provided = readSingleHeader(headers, MPASS_HEADERS.edgeSecret);
  if (!isValidEdgeSecret(edgeSecret, provided)) return null;
  if (!carriesIdentity(headers)) return null;

  const mpassId = forwardedMpassId(headers);
  if (!mpassId) {
    return { rejection: 'missing-mpass-id', mpassIdForLogs: '-' };
  }
  const rejection = bindToToken(headers, mpassId);
  if (rejection) {
    return { rejection, mpassIdForLogs: mpassIdForLogs(mpassId) };
  }

  return {
    identity: {
      mpassId,
      cognitoSub: legacyCognitoSub(headers),
      email: normalizeEmail(readSingleHeader(headers, MPASS_HEADERS.email)),
      preferredUsername: readSingleHeader(
        headers,
        MPASS_HEADERS.preferredUsername,
      ),
    },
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
    username !== identity.mpassId &&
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

// Migrations pre-provision authors as `<mpassId>@placeholder.invalid` until they sign in.
export const MPASS_PLACEHOLDER_EMAIL_DOMAIN = 'placeholder.invalid';

export function isPlaceholderEmail(email: string | null): boolean {
  return (
    !!email &&
    email.toLowerCase().endsWith(`@${MPASS_PLACEHOLDER_EMAIL_DOMAIN}`)
  );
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

function readAccessTokenClaims(headers: HeaderBag) {
  return decodeJwtClaims(readSingleHeader(headers, MPASS_HEADERS.accessToken));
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
    readAccessTokenClaims(headers),
    expectedCorporateId,
  );
}
