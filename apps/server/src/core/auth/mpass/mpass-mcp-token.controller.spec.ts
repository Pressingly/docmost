import {
  BadRequestException,
  ForbiddenException,
  NotFoundException,
  ServiceUnavailableException,
  UnauthorizedException,
} from '@nestjs/common';
import {
  McpMintSecretGuard,
  MpassMcpTokenController,
} from './mpass-mcp-token.controller';
import { McpMintRefusedError } from './mpass-mcp-token.service';
import { MCP_MINT_SECRET_HEADER } from './mpass-mcp.config';
import { MPASS_HEADERS } from './mpass-identity';

const SECRET = 'm'.repeat(40);

const contextWith = (headers: Record<string, string>) =>
  ({ switchToHttp: () => ({ getRequest: () => ({ headers }) }) }) as any;

describe('McpMintSecretGuard', () => {
  const guardFor = (enabled: boolean) =>
    new McpMintSecretGuard({
      isEnabled: () => enabled,
      getMintSecret: () => (enabled ? SECRET : ''),
    } as any);

  it('hides the endpoint when minting is off', () => {
    expect(() =>
      guardFor(false).canActivate(
        contextWith({ [MCP_MINT_SECRET_HEADER]: SECRET }),
      ),
    ).toThrow(NotFoundException);
  });

  it('accepts the configured secret', () => {
    expect(
      guardFor(true).canActivate(
        contextWith({ [MCP_MINT_SECRET_HEADER]: SECRET }),
      ),
    ).toBe(true);
  });

  it('hides the endpoint from a request that came through the public edge', () => {
    expect(() =>
      guardFor(true).canActivate(
        contextWith({
          [MCP_MINT_SECRET_HEADER]: SECRET,
          [MPASS_HEADERS.edgeSecret]: 'e'.repeat(40),
        }),
      ),
    ).toThrow(NotFoundException);
  });

  it.each([{}, { [MCP_MINT_SECRET_HEADER]: `${SECRET}x` }])(
    'refuses %p',
    (headers) => {
      expect(() => guardFor(true).canActivate(contextWith(headers))).toThrow(
        UnauthorizedException,
      );
    },
  );
});

describe('MpassMcpTokenController', () => {
  const requestWith = (headers: Record<string, string> = {}) =>
    ({ headers, raw: { workspace: { id: 'ws-1' } } }) as any;
  const request = requestWith({
    [MPASS_HEADERS.accessToken]: 'access-token',
  });
  const body = { idToken: 'id-token' };

  const minting = () => {
    const mint = jest.fn(async () => ({
      accessToken: 'minted',
      tokenType: 'Bearer',
      expiresIn: 60,
      scope: 'read',
    }));
    return { mint, controller: new MpassMcpTokenController({ mint } as any) };
  };

  it.each([
    ['invalid-scope', BadRequestException, undefined],
    ['invalid-id-token', UnauthorizedException, 'invalid_id_token'],
    ['missing-user-claim', UnauthorizedException, 'invalid_id_token'],
    ['missing-access-token', ForbiddenException, 'missing_access_token'],
    ['invalid-access-token', ForbiddenException, 'invalid_access_token'],
    ['subject-mismatch', ForbiddenException, 'token_subject_mismatch'],
    ['not-linked', ForbiddenException, undefined],
    ['corporate-tenant-mismatch', ForbiddenException, undefined],
    ['inactive', ForbiddenException, undefined],
    ['verifier-unavailable', ServiceUnavailableException, undefined],
  ] as const)('maps a %s refusal to %p', async (reason, httpError, message) => {
    const controller = new MpassMcpTokenController({
      mint: jest.fn(async () => {
        throw new McpMintRefusedError(reason);
      }),
    } as any);

    const refusal = controller.mint(body, request);

    await expect(refusal).rejects.toBeInstanceOf(httpError);
    if (message) await expect(refusal).rejects.toThrow(message);
  });

  it('passes the id_token and the access token header to the mint', async () => {
    const { mint, controller } = minting();

    await controller.mint({ ...body, scope: 'read' }, request);

    expect(mint).toHaveBeenCalledWith(
      { idToken: 'id-token', accessToken: 'access-token' },
      request.raw.workspace,
      'read',
    );
  });

  it.each([
    ['absent', {}],
    ['blank', { [MPASS_HEADERS.accessToken]: '  ' }],
    ['sent twice', { [MPASS_HEADERS.accessToken]: 'a.b.c, a.b.c' }],
  ])('passes no access token when the header is %s', async (_, headers) => {
    const { mint, controller } = minting();

    await controller.mint(body, requestWith(headers));

    expect(mint).toHaveBeenCalledWith(
      { idToken: 'id-token', accessToken: null },
      request.raw.workspace,
      undefined,
    );
  });

  it('ignores an access token sent in the body', async () => {
    const { mint, controller } = minting();

    await controller.mint(
      { ...body, accessToken: 'from-body' } as any,
      requestWith(),
    );

    expect(mint).toHaveBeenCalledWith(
      { idToken: 'id-token', accessToken: null },
      request.raw.workspace,
      undefined,
    );
  });

  it('answers 404 when no workspace is set up', async () => {
    const { controller } = minting();

    await expect(
      controller.mint(body, { headers: {}, raw: {} } as any),
    ).rejects.toBeInstanceOf(NotFoundException);
  });
});
