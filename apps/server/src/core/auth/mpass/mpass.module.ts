import { Logger, Module } from '@nestjs/common';
import { EnvironmentService } from '../../../integrations/environment/environment.service';
import { TokenModule } from '../token.module';
import { MpassAccountService } from './mpass-account.service';
import { MpassSessionService } from './mpass-session.service';
import { McpMintConfig, readMcpMintConfig } from './mpass-mcp.config';
import { MpassIdTokenVerifier } from './mpass-id-token.verifier';
import {
  MCP_ID_TOKEN_VERIFIER,
  MCP_MINT_CONFIG,
  MpassMcpTokenService,
} from './mpass-mcp-token.service';
import {
  McpMintSecretGuard,
  MpassMcpTokenController,
} from './mpass-mcp-token.controller';

const jwksLogger = new Logger('MpassIdTokenVerifier');

function onJwksError(error: unknown) {
  const reason = error instanceof Error ? error.message : String(error);
  jwksLogger.warn(`id_token JWKS refresh failed: ${reason}`);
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
      provide: MCP_ID_TOKEN_VERIFIER,
      useFactory: (config: McpMintConfig | null) =>
        config ? new MpassIdTokenVerifier({ ...config, onJwksError }) : null,
      inject: [MCP_MINT_CONFIG],
    },
  ],
  exports: [MpassSessionService, MpassMcpTokenService],
})
export class MpassModule {}
