import {
  parseRequestedScopes,
  parseTokenTtlSeconds,
  readMcpMintConfig,
} from './mpass-mcp.config';

const SECRET = 'm'.repeat(40);

function environment(overrides: Record<string, unknown> = {}) {
  const values = {
    mintSecret: SECRET,
    headerSso: true,
    jwksUrl: 'https://mpass-auth-proxy.test/.well-known/jwks.json',
    issuer: 'https://mpass-auth-proxy.test',
    audience: 'edge-client-id',
    accessTokenJwksUrl: 'https://cognito.test/.well-known/jwks.json',
    accessTokenIssuer: 'https://cognito.test',
    userClaim: 'cognito:username',
    corporateId: 'corp-1',
    ttl: '1h',
    ...overrides,
  };
  return {
    getDocmostMcpMintSecret: () => values.mintSecret,
    isMpassHeaderSso: () => values.headerSso,
    getDocmostMcpIdTokenJwksUrl: () => values.jwksUrl,
    getDocmostMcpIdTokenIssuer: () => values.issuer,
    getDocmostMcpIdTokenAudience: () => values.audience,
    getDocmostMcpAccessTokenJwksUrl: () => values.accessTokenJwksUrl,
    getDocmostMcpAccessTokenIssuer: () => values.accessTokenIssuer,
    getDocmostMcpUserClaim: () => values.userClaim,
    getSmbCorporateId: () => values.corporateId,
    getDocmostMcpTokenTtl: () => values.ttl,
  } as any;
}

describe('readMcpMintConfig', () => {
  it('is off when no mint secret is set', () => {
    expect(readMcpMintConfig(environment({ mintSecret: '' }))).toBeNull();
  });

  it('reads a complete configuration', () => {
    expect(readMcpMintConfig(environment())).toEqual({
      mintSecret: SECRET,
      jwksUrl: 'https://mpass-auth-proxy.test/.well-known/jwks.json',
      issuer: 'https://mpass-auth-proxy.test',
      audience: 'edge-client-id',
      accessTokenJwksUrl: 'https://cognito.test/.well-known/jwks.json',
      accessTokenIssuer: 'https://cognito.test',
      userClaim: 'cognito:username',
      corporateId: 'corp-1',
      tokenTtlSeconds: 3600,
    });
  });

  it.each([
    ['header SSO is off', { headerSso: false }],
    ['the secret is short', { mintSecret: 'short' }],
    ['the JWKS URL is missing', { jwksUrl: '' }],
    ['the issuer is missing', { issuer: '' }],
    ['the audience is missing', { audience: '' }],
    ['the access token JWKS URL is missing', { accessTokenJwksUrl: '' }],
    ['the access token issuer is missing', { accessTokenIssuer: '' }],
    ['the TTL is over 24h', { ttl: '25h' }],
  ])('refuses to start when %s', (_, overrides) => {
    expect(() => readMcpMintConfig(environment(overrides))).toThrow();
  });
});

describe('parseTokenTtlSeconds', () => {
  it.each([
    ['1h', 3600],
    ['15m', 900],
    ['24h', 86_400],
  ])('parses %s', (value, seconds) => {
    expect(parseTokenTtlSeconds(value)).toBe(seconds);
  });

  it.each(['0', '-1h', 'soon', '500', '3600', '25h'])('refuses %s', (value) => {
    expect(() => parseTokenTtlSeconds(value)).toThrow();
  });
});

describe('parseRequestedScopes', () => {
  it.each([
    [undefined, ['read']],
    [null, []],
    ['read', ['read']],
    ['write read', ['read', 'write']],
    ['read  write', ['read', 'write']],
    ['', []],
    ['admin', []],
    ['read admin', []],
  ])('maps %p to %p', (scope, expected) => {
    expect(parseRequestedScopes(scope as string | null | undefined)).toEqual(
      expected,
    );
  });
});
