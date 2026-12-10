import { generateKeyPairSync, KeyObject, randomUUID } from 'node:crypto';
import * as jwt from 'jsonwebtoken';
import { MpassJwtVerifier, MpassTokenUse } from './mpass-jwt.verifier';
import { McpMintConfig } from './mpass-mcp.config';
import {
  McpMintRefusedError,
  MpassMcpTokenService,
} from './mpass-mcp-token.service';

const PROXY_ISSUER = 'https://mpass-auth-proxy.test';
const IDP_ISSUER = 'https://cognito-idp.test/pool-1';
const CLIENT_ID = 'edge-client-id';
const CORPORATE_ID = 'corp-1';
const MEMBER_ID = 'member-1';

const proxyKey = generateKeyPairSync('rsa', { modulusLength: 2048 });
const idpKey = generateKeyPairSync('rsa', { modulusLength: 2048 });

const config: McpMintConfig = {
  mintSecret: 'm'.repeat(40),
  jwksUrl: `${PROXY_ISSUER}/.well-known/jwks.json`,
  issuer: PROXY_ISSUER,
  audience: CLIENT_ID,
  accessTokenJwksUrl: `${IDP_ISSUER}/.well-known/jwks.json`,
  accessTokenIssuer: IDP_ISSUER,
  corporateId: CORPORATE_ID,
  tokenTtlSeconds: 3600,
};

const nowSeconds = () => Math.floor(Date.now() / 1000);

function jwksFor(publicKey: KeyObject) {
  return {
    keys: [{ ...publicKey.export({ format: 'jwk' }), kid: 'k', alg: 'RS256' }],
  };
}

function verifier(tokenUse: MpassTokenUse, issuer: string, key: KeyObject) {
  return new MpassJwtVerifier({
    tokenUse,
    jwksUrl: `${issuer}/.well-known/jwks.json`,
    issuer,
    clientId: CLIENT_ID,
    fetchJwks: async () => jwksFor(key),
  });
}

const signWith = (key: KeyObject, claims: Record<string, unknown>) =>
  jwt.sign(claims, key, { algorithm: 'RS256', keyid: 'k' });

function credentials(
  overrides: {
    id?: Record<string, unknown>;
    access?: Record<string, unknown>;
  } = {},
) {
  const sub = randomUUID();
  const lifetime = { iat: nowSeconds(), exp: nowSeconds() + 7200 };
  return {
    idToken: signWith(proxyKey.privateKey, {
      sub,
      'cognito:username': MEMBER_ID,
      token_use: 'id',
      iss: PROXY_ISSUER,
      aud: CLIENT_ID,
      ...lifetime,
      ...overrides.id,
    }),
    accessToken: signWith(idpKey.privateKey, {
      sub,
      username: MEMBER_ID,
      client_id: CLIENT_ID,
      token_use: 'access',
      iss: IDP_ISSUER,
      'custom:is_corporate': 'true',
      'custom:corporate_id': CORPORATE_ID,
      ...lifetime,
      ...overrides.access,
    }),
  };
}

function setup() {
  const user = { id: 'user-1', workspaceId: 'ws-1' };
  const accountService = { findLinkedUserId: jest.fn(async () => user.id) };
  const userRepo = { findById: jest.fn(async () => user) };
  const tokenService = {
    generateMcpAccessToken: jest.fn(async () => 'minted-token'),
  };
  const service = new MpassMcpTokenService(
    {} as any,
    config,
    {
      idToken: verifier('id', PROXY_ISSUER, proxyKey.publicKey),
      accessToken: verifier('access', IDP_ISSUER, idpKey.publicKey),
    },
    accountService as any,
    userRepo as any,
    {} as any,
    {} as any,
    tokenService as any,
  );
  jest
    .spyOn(service as any, 'replaceMcpSession')
    .mockResolvedValue('session-1');
  return { service, accountService, tokenService };
}

const workspace = { id: 'ws-1' } as any;

async function refusalOf(promise: Promise<unknown>): Promise<string> {
  const error = await promise.then(
    () => null,
    (caught) => caught,
  );
  expect(error).toBeInstanceOf(McpMintRefusedError);
  return error.reason;
}

describe('MpassMcpTokenService.mint', () => {
  it('reads the corporate claims from the access token only', async () => {
    const { service, accountService } = setup();

    const minted = await service.mint(credentials(), workspace);

    expect(minted).toMatchObject({
      accessToken: 'minted-token',
      scope: 'read',
    });
    expect(accountService.findLinkedUserId).toHaveBeenCalledWith(
      MEMBER_ID,
      workspace.id,
    );
  });

  it('refuses corporate claims carried only on the id_token', async () => {
    const { service } = setup();
    const corporate = {
      'custom:is_corporate': 'true',
      'custom:corporate_id': CORPORATE_ID,
    };
    const tokens = credentials({
      id: corporate,
      access: {
        'custom:is_corporate': undefined,
        'custom:corporate_id': undefined,
      },
    });

    expect(await refusalOf(service.mint(tokens, workspace))).toBe(
      'corporate-tenant-mismatch',
    );
  });

  it.each([
    ['custom:corporate_id', { 'custom:corporate_id': undefined }],
    ['custom:is_corporate', { 'custom:is_corporate': undefined }],
    ['a foreign corporate id', { 'custom:corporate_id': 'corp-2' }],
  ])('refuses an access token missing %s', async (_, access) => {
    const { service } = setup();

    expect(
      await refusalOf(service.mint(credentials({ access }), workspace)),
    ).toBe('corporate-tenant-mismatch');
  });

  it('refuses tokens for different subjects', async () => {
    const { service, tokenService } = setup();
    const tokens = credentials({ access: { sub: randomUUID() } });

    expect(await refusalOf(service.mint(tokens, workspace))).toBe(
      'subject-mismatch',
    );
    expect(tokenService.generateMcpAccessToken).not.toHaveBeenCalled();
  });

  it('resolves the account by the mPass id, never the email', async () => {
    const { service, accountService } = setup();

    await service.mint(
      credentials({ id: { email: 'someone@example.com' } }),
      workspace,
    );

    expect(accountService.findLinkedUserId).toHaveBeenCalledWith(
      MEMBER_ID,
      workspace.id,
    );
  });

  it('refuses an id_token without an mPass id even when it has an email', async () => {
    const { service, accountService } = setup();
    const tokens = credentials({
      id: { 'cognito:username': undefined, email: 'someone@example.com' },
    });

    expect(await refusalOf(service.mint(tokens, workspace))).toBe(
      'missing-user-claim',
    );
    expect(accountService.findLinkedUserId).not.toHaveBeenCalled();
  });

  it('refuses an id_token without a subject as invalid', async () => {
    const { service } = setup();
    const tokens = credentials({
      id: { sub: undefined },
      access: { sub: undefined },
    });

    expect(await refusalOf(service.mint(tokens, workspace))).toBe(
      'invalid-id-token',
    );
  });

  it('signs the token from the same instant its lifetime is bounded from', async () => {
    const { service, tokenService } = setup();

    const minted = await service.mint(credentials(), workspace, 'read');

    expect(tokenService.generateMcpAccessToken).toHaveBeenCalledWith(
      expect.objectContaining({
        issuedAt: expect.any(Number),
        expiresInSeconds: minted.expiresIn,
      }),
    );
  });

  it.each([
    ['id_token', { id: { token_use: 'access' } }, 'invalid-id-token'],
    ['access token', { access: { token_use: 'id' } }, 'invalid-access-token'],
  ])('refuses an %s with the wrong token_use', async (_, overrides, reason) => {
    const { service } = setup();

    expect(
      await refusalOf(service.mint(credentials(overrides), workspace)),
    ).toBe(reason);
  });

  it.each([null, ''])(
    'refuses a missing access token (%p) before looking up the user',
    async (accessToken) => {
      const { service, accountService } = setup();
      const { idToken } = credentials();

      expect(
        await refusalOf(service.mint({ idToken, accessToken }, workspace)),
      ).toBe('missing-access-token');
      expect(accountService.findLinkedUserId).not.toHaveBeenCalled();
    },
  );

  it('reports an invalid id_token before a missing access token', async () => {
    const { service } = setup();
    const { idToken } = credentials({ id: { exp: nowSeconds() - 120 } });

    expect(
      await refusalOf(service.mint({ idToken, accessToken: null }, workspace)),
    ).toBe('invalid-id-token');
  });

  it('refuses the two tokens swapped between fields', async () => {
    const { service } = setup();
    const { idToken, accessToken } = credentials();

    expect(
      await refusalOf(
        service.mint({ idToken: accessToken, accessToken: idToken }, workspace),
      ),
    ).toBe('invalid-id-token');
  });

  it.each([
    ['id_token', { id: { exp: nowSeconds() - 120 } }, 'invalid-id-token'],
    [
      'access token',
      { access: { exp: nowSeconds() - 120 } },
      'invalid-access-token',
    ],
  ])('refuses an expired %s', async (_, overrides, reason) => {
    const { service } = setup();

    expect(
      await refusalOf(service.mint(credentials(overrides), workspace)),
    ).toBe(reason);
  });

  it('refuses an access token issued to another client', async () => {
    const { service } = setup();
    const tokens = credentials({ access: { client_id: 'other-client' } });

    expect(await refusalOf(service.mint(tokens, workspace))).toBe(
      'invalid-access-token',
    );
  });

  it('caps the minted lifetime at the earlier token expiry', async () => {
    const { service } = setup();
    const tokens = credentials({ access: { exp: nowSeconds() + 90 } });

    const minted = await service.mint(tokens, workspace);

    expect(minted.expiresIn).toBeLessThanOrEqual(90);
  });
});
