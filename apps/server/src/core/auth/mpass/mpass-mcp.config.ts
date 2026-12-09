import ms, { StringValue } from 'ms';
import { EnvironmentService } from '../../../integrations/environment/environment.service';
import { MIN_EDGE_SECRET_LENGTH } from './mpass-identity';

export const MCP_MINT_SECRET_HEADER = 'x-docmost-mcp-mint-secret';
export const MCP_SESSION_DEVICE_NAME = 'Docmost MCP';
export const MCP_SESSION_KIND = 'mpass-mcp';
export const MCP_SCOPES = ['read', 'write'] as const;
export type McpScope = (typeof MCP_SCOPES)[number];

const MAX_TOKEN_TTL_SECONDS = 24 * 60 * 60;

export interface McpMintConfig {
  mintSecret: string;
  jwksUrl: string;
  issuer: string;
  audience: string;
  accessTokenJwksUrl: string;
  accessTokenIssuer: string;
  userClaim: string;
  corporateId: string;
  tokenTtlSeconds: number;
}

export function parseTokenTtlSeconds(value: string): number {
  if (/^\s*\d+\s*$/.test(value)) {
    throw new Error(
      `DOCMOST_MCP_TOKEN_TTL "${value}" needs a unit, e.g. 1h or 3600s`,
    );
  }
  let millis: number | undefined;
  try {
    millis = ms(value as StringValue);
  } catch {
    millis = undefined;
  }
  const seconds = Math.floor((millis ?? NaN) / 1000);
  if (!Number.isFinite(seconds) || seconds <= 0) {
    throw new Error(
      `DOCMOST_MCP_TOKEN_TTL "${value}" is not a positive duration`,
    );
  }
  if (seconds > MAX_TOKEN_TTL_SECONDS) {
    throw new Error('DOCMOST_MCP_TOKEN_TTL must be 24h or less');
  }
  return seconds;
}

function requireValue(name: string, value: string): string {
  if (!value) {
    throw new Error(`${name} is required when DOCMOST_MCP_MINT_SECRET is set`);
  }
  return value;
}

export function readMcpMintConfig(
  environmentService: EnvironmentService,
): McpMintConfig | null {
  const mintSecret = environmentService.getDocmostMcpMintSecret();
  if (!mintSecret) return null;

  if (!environmentService.isMpassHeaderSso()) {
    throw new Error('DOCMOST_MCP_MINT_SECRET needs MPASS_HEADER_SSO=true');
  }
  if (mintSecret.length < MIN_EDGE_SECRET_LENGTH) {
    throw new Error(
      `DOCMOST_MCP_MINT_SECRET must be at least ${MIN_EDGE_SECRET_LENGTH} characters`,
    );
  }

  return {
    mintSecret,
    jwksUrl: requireValue(
      'DOCMOST_MCP_ID_TOKEN_JWKS_URL',
      environmentService.getDocmostMcpIdTokenJwksUrl(),
    ),
    issuer: requireValue(
      'DOCMOST_MCP_ID_TOKEN_ISSUER',
      environmentService.getDocmostMcpIdTokenIssuer(),
    ),
    audience: requireValue(
      'DOCMOST_MCP_ID_TOKEN_AUDIENCE',
      environmentService.getDocmostMcpIdTokenAudience(),
    ),
    accessTokenJwksUrl: requireValue(
      'DOCMOST_MCP_ACCESS_TOKEN_JWKS_URL',
      environmentService.getDocmostMcpAccessTokenJwksUrl(),
    ),
    accessTokenIssuer: requireValue(
      'DOCMOST_MCP_ACCESS_TOKEN_ISSUER',
      environmentService.getDocmostMcpAccessTokenIssuer(),
    ),
    userClaim: environmentService.getDocmostMcpUserClaim(),
    corporateId: environmentService.getSmbCorporateId(),
    tokenTtlSeconds: parseTokenTtlSeconds(
      environmentService.getDocmostMcpTokenTtl(),
    ),
  };
}

export function parseRequestedScopes(
  scope: string | null | undefined,
): McpScope[] {
  if (scope === undefined) return ['read'];
  if (typeof scope !== 'string') return [];
  const requested = scope.split(' ').filter(Boolean);
  const unknown = requested.filter(
    (value) => !(MCP_SCOPES as readonly string[]).includes(value),
  );
  if (requested.length === 0 || unknown.length > 0) return [];
  return MCP_SCOPES.filter((value) => requested.includes(value));
}
