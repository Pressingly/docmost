import { createPublicKey, KeyObject } from 'node:crypto';
import * as jwt from 'jsonwebtoken';

export type JwtClaims = Record<string, unknown>;

export type FetchJwks = (url: string) => Promise<unknown>;

export type MpassTokenUse = 'id' | 'access';

export interface JwtVerifierOptions {
  tokenUse: MpassTokenUse;
  jwksUrl: string;
  issuer: string;
  clientId: string;
  fetchJwks?: FetchJwks;
  now?: () => number;
  onJwksError?: (error: unknown) => void;
  cacheTtlMs?: number;
  minRefetchIntervalMs?: number;
}

export class TokenRejectedError extends Error {
  constructor(
    readonly reason: string,
    readonly tokenUse: MpassTokenUse,
  ) {
    super(`${tokenUse} token rejected: ${reason}`);
  }
}

export class JwksUnavailableError extends Error {
  constructor() {
    super('mPass token signing keys are unavailable');
  }
}

const SIGNING_ALGORITHM = 'RS256';
const CLOCK_TOLERANCE_SECONDS = 30;
const JWKS_FETCH_TIMEOUT_MS = 5_000;
const DEFAULT_CACHE_TTL_MS = 10 * 60_000;
const DEFAULT_MIN_REFETCH_INTERVAL_MS = 30_000;

async function fetchJwksOverHttp(url: string): Promise<unknown> {
  const response = await fetch(url, {
    signal: AbortSignal.timeout(JWKS_FETCH_TIMEOUT_MS),
    headers: { accept: 'application/json' },
  });
  if (!response.ok) {
    throw new Error(`JWKS fetch returned HTTP ${response.status}`);
  }
  return response.json();
}

function isRsaSigningKey(jwk: any): boolean {
  return (
    jwk?.kty === 'RSA' &&
    typeof jwk.kid === 'string' &&
    jwk.kid !== '' &&
    (jwk.use === undefined || jwk.use === 'sig') &&
    (jwk.alg === undefined || jwk.alg === SIGNING_ALGORITHM)
  );
}

export function parseJwks(document: unknown): Map<string, KeyObject> {
  const keys = (document as { keys?: unknown })?.keys;
  if (!Array.isArray(keys)) throw new Error('JWKS document has no keys array');

  const entries = keys
    .filter(isRsaSigningKey)
    .map((jwk) => [jwk.kid, createPublicKey({ key: jwk, format: 'jwk' })]);
  return new Map(entries as [string, KeyObject][]);
}

type Reject = (reason: string) => TokenRejectedError;

function readKid(token: string, reject: Reject): string {
  const decoded = jwt.decode(token, { complete: true });
  const header = decoded?.header;
  if (!header) throw reject('malformed');
  if (header.alg !== SIGNING_ALGORITHM) throw reject('unexpected-algorithm');
  if (typeof header.kid !== 'string' || !header.kid) {
    throw reject('missing-kid');
  }
  return header.kid;
}

function rejectionReason(error: unknown): string {
  if (error instanceof jwt.TokenExpiredError) return 'expired';
  if (error instanceof jwt.NotBeforeError) return 'not-yet-valid';
  if (!(error instanceof jwt.JsonWebTokenError)) return 'invalid';
  if (error.message.startsWith('jwt issuer invalid')) return 'wrong-issuer';
  if (error.message.startsWith('jwt audience invalid')) return 'wrong-audience';
  return 'invalid-signature';
}

// Cognito access tokens carry no aud: the client is named by client_id instead.
function audienceCheck(
  tokenUse: MpassTokenUse,
  clientId: string,
): { audience?: string } {
  return tokenUse === 'id' ? { audience: clientId } : {};
}

function hasExpectedClient(
  claims: jwt.JwtPayload,
  tokenUse: MpassTokenUse,
  clientId: string,
): boolean {
  return tokenUse === 'id' || claims.client_id === clientId;
}

export class MpassJwtVerifier {
  private keys = new Map<string, KeyObject>();
  private fetchedAt = Number.NEGATIVE_INFINITY;
  private inflight: Promise<void> | null = null;
  private readonly fetchJwks: FetchJwks;
  private readonly now: () => number;
  private readonly cacheTtlMs: number;
  private readonly minRefetchIntervalMs: number;

  constructor(private readonly options: JwtVerifierOptions) {
    if (!options.jwksUrl || !options.issuer || !options.clientId) {
      throw new Error(
        `${options.tokenUse} token verifier needs a JWKS URL, issuer and client id`,
      );
    }
    this.fetchJwks = options.fetchJwks ?? fetchJwksOverHttp;
    this.now = options.now ?? Date.now;
    this.cacheTtlMs = options.cacheTtlMs ?? DEFAULT_CACHE_TTL_MS;
    this.minRefetchIntervalMs =
      options.minRefetchIntervalMs ?? DEFAULT_MIN_REFETCH_INTERVAL_MS;
  }

  async verify(token: string): Promise<JwtClaims> {
    const { tokenUse, issuer, clientId } = this.options;
    const reject: Reject = (reason) => new TokenRejectedError(reason, tokenUse);
    const kid = readKid(token, reject);
    const key = await this.keyFor(kid, reject);

    let claims: string | jwt.JwtPayload;
    try {
      claims = jwt.verify(token, key, {
        algorithms: [SIGNING_ALGORITHM],
        issuer,
        ...audienceCheck(tokenUse, clientId),
        clockTolerance: CLOCK_TOLERANCE_SECONDS,
        clockTimestamp: Math.floor(this.now() / 1000),
      });
    } catch (error) {
      throw reject(rejectionReason(error));
    }

    if (typeof claims !== 'object' || claims.token_use !== tokenUse) {
      throw reject('wrong-token-use');
    }
    if (!hasExpectedClient(claims, tokenUse, clientId)) {
      throw reject('wrong-client');
    }
    if (typeof claims.exp !== 'number') throw reject('missing-exp');
    return claims;
  }

  private async keyFor(kid: string, reject: Reject): Promise<KeyObject> {
    if (this.isCacheStale()) await this.refresh();
    if (!this.keys.has(kid) && this.mayRefetch()) await this.refresh();

    if (this.keys.size === 0) throw new JwksUnavailableError();
    const key = this.keys.get(kid);
    if (!key) throw reject('unknown-kid');
    return key;
  }

  private isCacheStale(): boolean {
    return this.now() - this.fetchedAt > this.cacheTtlMs;
  }

  private mayRefetch(): boolean {
    return this.now() - this.fetchedAt >= this.minRefetchIntervalMs;
  }

  private refresh(): Promise<void> {
    this.inflight ??= this.load().finally(() => {
      this.inflight = null;
    });
    return this.inflight;
  }

  private async load(): Promise<void> {
    try {
      this.keys = parseJwks(await this.fetchJwks(this.options.jwksUrl));
    } catch (error) {
      this.options.onJwksError?.(error);
    } finally {
      this.fetchedAt = this.now();
    }
  }
}
