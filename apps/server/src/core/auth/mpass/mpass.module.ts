import { Logger, Module } from '@nestjs/common';
import { EnvironmentService } from '../../../integrations/environment/environment.service';
import { TokenModule } from '../token.module';
import { MpassAccountService } from './mpass-account.service';
import { MpassSessionService } from './mpass-session.service';
import { McpMintConfig, readMcpMintConfig } from './mpass-mcp.config';
import { MpassJwtVerifier } from './mpass-jwt.verifier';
import {
  MCP_MINT_CONFIG,
  MCP_TOKEN_VERIFIERS,
  McpTokenVerifiers,
  MpassMcpTokenService,
} from './mpass-mcp-token.service';
import {
  McpMintSecretGuard,
  MpassMcpTokenController,
} from './mpass-mcp-token.controller';

const jwksLogger = new Logger('MpassJwtVerifier');

function jwksErrorLogger(tokenUse: string) {
  return (error: unknown) => {
    const reason = error instanceof Error ? error.message : String(error);
    jwksLogger.warn(`${tokenUse} token JWKS refresh failed: ${reason}`);
  };
}

function buildVerifiers(
  config: McpMintConfig | null,
): McpTokenVerifiers | null {
  if (!config) return null;
  return {
    idToken: new MpassJwtVerifier({
      tokenUse: 'id',
      jwksUrl: config.jwksUrl,
      issuer: config.issuer,
      clientId: config.audience,
      onJwksError: jwksErrorLogger('id'),
    }),
    accessToken: new MpassJwtVerifier({
      tokenUse: 'access',
      jwksUrl: config.accessTokenJwksUrl,
      issuer: config.accessTokenIssuer,
      clientId: config.audience,
      onJwksError: jwksErrorLogger('access'),
    }),
  };
}

@Module({
  imports: [TokenModule],
  controllers: [MpassMcpTokenController],
  providers: [
    MpassAccountService,
    MpassSessionService,
    MpassMcpTokenService,
    McpMintSecretGuard,
    {
      provide: MCP_MINT_CONFIG,
      useFactory: readMcpMintConfig,
      inject: [EnvironmentService],
    },
    {
      provide: MCP_TOKEN_VERIFIERS,
      useFactory: buildVerifiers,
      inject: [MCP_MINT_CONFIG],
    },
  ],
  exports: [MpassSessionService, MpassMcpTokenService],
})
export class MpassModule {}
