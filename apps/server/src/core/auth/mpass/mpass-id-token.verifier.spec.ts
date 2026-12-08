import { generateKeyPairSync, KeyObject } from 'node:crypto';
import * as jwt from 'jsonwebtoken';
import {
  JwksUnavailableError,
  MpassIdTokenVerifier,
  parseJwks,
} from './mpass-id-token.verifier';

const ISSUER = 'https://mpass-auth-proxy.test';
const AUDIENCE = 'edge-client-id';
const NOW_MS = 1_800_000_000_000;
const NOW_S = NOW_MS / 1000;

const newKey = () => generateKeyPairSync('rsa', { modulusLength: 2048 });
const keyA = newKey();
const keyB = newKey();

const jwkFor = (publicKey: KeyObject, kid: string) => ({
  ...publicKey.export({ format: 'jwk' }),
  kid,
  use: 'sig',
  alg: 'RS256',
});

function sign(
  overrides: Record<string, unknown> = {},
  { key = keyA.privateKey, kid = 'a' }: { key?: KeyObject; kid?: string } = {},
) {
  return jwt.sign(
    {
      'cognito:username': 'member-1',
      token_use: 'id',
      iss: ISSUER,
      aud: AUDIENCE,
      iat: NOW_S,
      exp: NOW_S + 600,
      ...overrides,
    },
    key,
    { algorithm: 'RS256', keyid: kid },
  );
}

function setup(
  documents: unknown[] = [{ keys: [jwkFor(keyA.publicKey, 'a')] }],
) {
  let clock = NOW_MS;
  const fetchJwks = jest.fn(async () => {
    const next = documents.length > 1 ? documents.shift() : documents[0];
    if (next instanceof Error) throw next;
    return next;
  });
  const verifier = new MpassIdTokenVerifier({
    jwksUrl: 'https://mpass-auth-proxy.test/.well-known/jwks.json',
    issuer: ISSUER,
    audience: AUDIENCE,
    fetchJwks,
    now: () => clock,
  });
  const advance = (ms: number) => {
    clock += ms;
  };
  return { verifier, fetchJwks, advance };
}

const rejectsWith = (promise: Promise<unknown>, reason: string) =>
  expect(promise).rejects.toMatchObject({ reason });

describe('MpassIdTokenVerifier', () => {
  it('returns the claims of a valid id_token', async () => {
    const { verifier } = setup();

    await expect(verifier.verify(sign())).resolves.toMatchObject({
      'cognito:username': 'member-1',
    });
  });

  it('refuses a token signed by another key under a known kid', async () => {
    const { verifier } = setup();

    await rejectsWith(
      verifier.verify(sign({}, { key: keyB.privateKey })),
      'invalid-signature',
    );
  });

  it('refuses HS256 signed with the public key', async () => {
    const { verifier } = setup();
    const pem = keyA.publicKey.export({ format: 'pem', type: 'spki' });
    const forged = jwt.sign(
      { token_use: 'id', iss: ISSUER, aud: AUDIENCE, exp: NOW_S + 600 },
      pem,
      { algorithm: 'HS256', keyid: 'a' },
    );

    await rejectsWith(verifier.verify(forged), 'unexpected-algorithm');
  });

  it('refuses an unsigned token', async () => {
    const { verifier } = setup();
    const unsigned = jwt.sign({ token_use: 'id' }, '', { algorithm: 'none' });

    await rejectsWith(verifier.verify(unsigned), 'unexpected-algorithm');
  });

  it.each([
    ['wrong-issuer', { iss: 'https://cognito.test' }],
    ['wrong-audience', { aud: 'other-client' }],
    ['expired', { exp: NOW_S - 60 }],
    ['not-yet-valid', { nbf: NOW_S + 120 }],
    ['not-an-id-token', { token_use: 'access' }],
  ])('refuses a token that is %s', async (reason, overrides) => {
    const { verifier } = setup();

    await rejectsWith(verifier.verify(sign(overrides)), reason);
  });

  it('refuses a token without an expiry', async () => {
    const { verifier } = setup();

    const withoutExp = jwt.sign(
      JSON.stringify({ token_use: 'id', iss: ISSUER, aud: AUDIENCE }),
      keyA.privateKey,
      { algorithm: 'RS256', keyid: 'a' },
    );

    await rejectsWith(verifier.verify(withoutExp), 'missing-exp');
  });

  it('tolerates small clock skew', async () => {
    const { verifier } = setup();

    await expect(
      verifier.verify(sign({ exp: NOW_S - 10 })),
    ).resolves.toBeDefined();
  });

  it('refuses a malformed token and a token without a kid', async () => {
    const { verifier } = setup();
    const withoutKid = jwt.sign({ token_use: 'id' }, keyA.privateKey, {
      algorithm: 'RS256',
    });

    await rejectsWith(verifier.verify('not-a-jwt'), 'malformed');
    await rejectsWith(verifier.verify(withoutKid), 'missing-kid');
  });

  it('caches the key set between verifications', async () => {
    const { verifier, fetchJwks } = setup();

    await verifier.verify(sign());
    await verifier.verify(sign());

    expect(fetchJwks).toHaveBeenCalledTimes(1);
  });

  it('refetches once for a rotated kid, then rate-limits misses', async () => {
    const { verifier, fetchJwks, advance } = setup([
      { keys: [jwkFor(keyA.publicKey, 'a')] },
      { keys: [jwkFor(keyB.publicKey, 'b')] },
    ]);
    await verifier.verify(sign());
    advance(31_000);

    await expect(
      verifier.verify(sign({}, { key: keyB.privateKey, kid: 'b' })),
    ).resolves.toBeDefined();
    await rejectsWith(
      verifier.verify(sign({}, { kid: 'unknown' })),
      'unknown-kid',
    );
    expect(fetchJwks).toHaveBeenCalledTimes(2);
  });

  it('reports an unreachable key set and logs the cause', async () => {
    const onJwksError = jest.fn();
    const verifier = new MpassIdTokenVerifier({
      jwksUrl: 'https://mpass-auth-proxy.test/.well-known/jwks.json',
      issuer: ISSUER,
      audience: AUDIENCE,
      fetchJwks: async () => {
        throw new Error('connection refused');
      },
      now: () => NOW_MS,
      onJwksError,
    });

    await expect(verifier.verify(sign())).rejects.toBeInstanceOf(
      JwksUnavailableError,
    );
    expect(onJwksError).toHaveBeenCalledWith(new Error('connection refused'));
  });

  it('keeps the last good keys when a refresh fails', async () => {
    const { verifier, advance } = setup([
      { keys: [jwkFor(keyA.publicKey, 'a')] },
      new Error('connection refused'),
    ]);
    await verifier.verify(sign());
    advance(11 * 60_000);

    await expect(
      verifier.verify(sign({ iat: NOW_S + 660, exp: NOW_S + 1200 })),
    ).resolves.toBeDefined();
  });

  it('refuses to start without an issuer or audience', () => {
    expect(
      () =>
        new MpassIdTokenVerifier({
          jwksUrl: 'https://x',
          issuer: '',
          audience: 'a',
        }),
    ).toThrow();
    expect(
      () =>
        new MpassIdTokenVerifier({
          jwksUrl: 'https://x',
          issuer: 'i',
          audience: '',
        }),
    ).toThrow();
  });
});

describe('parseJwks', () => {
  it('keeps only RSA signing keys with a kid', () => {
    const keys = parseJwks({
      keys: [
        jwkFor(keyA.publicKey, 'a'),
        { ...jwkFor(keyB.publicKey, 'enc'), use: 'enc' },
        { ...jwkFor(keyB.publicKey, 'hs'), alg: 'HS256' },
        { ...jwkFor(keyB.publicKey, ''), kid: '' },
        { kty: 'oct', kid: 'sym', k: 'c2VjcmV0' },
      ],
    });

    expect([...keys.keys()]).toEqual(['a']);
  });

  it('rejects a document without a keys array', () => {
    expect(() => parseJwks({})).toThrow();
  });
});
