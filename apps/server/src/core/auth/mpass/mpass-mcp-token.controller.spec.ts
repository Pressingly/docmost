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
  const request = { raw: { workspace: { id: 'ws-1' } } } as any;

  it.each([
    ['invalid-scope', BadRequestException],
    ['invalid-id-token', UnauthorizedException],
    ['missing-user-claim', UnauthorizedException],
    ['not-linked', ForbiddenException],
    ['corporate-tenant-mismatch', ForbiddenException],
    ['inactive', ForbiddenException],
    ['verifier-unavailable', ServiceUnavailableException],
  ] as const)('maps a %s refusal to %p', async (reason, httpError) => {
    const controller = new MpassMcpTokenController({
      mint: jest.fn(async () => {
        throw new McpMintRefusedError(reason);
      }),
    } as any);

    await expect(
      controller.mint({ idToken: 'token' }, request),
    ).rejects.toBeInstanceOf(httpError);
  });

  it('answers 404 when no workspace is set up', async () => {
    const controller = new MpassMcpTokenController({ mint: jest.fn() } as any);

    await expect(
      controller.mint({ idToken: 'token' }, { raw: {} } as any),
    ).rejects.toBeInstanceOf(NotFoundException);
  });
});
