import {
  Inject,
  Injectable,
  Logger,
  UnauthorizedException,
} from '@nestjs/common';
import { InjectKysely } from 'nestjs-kysely';
import { sql } from 'kysely';
import { KyselyDB, KyselyTransaction } from '@docmost/db/types/kysely.types';
import { executeTx } from '@docmost/db/utils';
import { UserRepo } from '@docmost/db/repos/user/user.repo';
import { WorkspaceRepo } from '@docmost/db/repos/workspace/workspace.repo';
import { UserSessionRepo } from '@docmost/db/repos/session/user-session.repo';
import { User, UserSession, Workspace } from '@docmost/db/types/entity.types';
import { isUserDisabled } from '../../../common/helpers';
import { JwtMcpAccessPayload, JwtType } from '../dto/jwt-payload';
import { TokenService } from '../services/token.service';
import { MpassAccountService } from './mpass-account.service';
import { hasCorporateClaims } from './mpass-identity';
import {
  IdTokenClaims,
  IdTokenRejectedError,
  JwksUnavailableError,
  MpassIdTokenVerifier,
} from './mpass-id-token.verifier';
import {
  MCP_SESSION_DEVICE_NAME,
  MCP_SESSION_KIND,
  McpMintConfig,
  McpScope,
  parseRequestedScopes,
} from './mpass-mcp.config';

export const MCP_MINT_CONFIG = Symbol('MCP_MINT_CONFIG');
export const MCP_ID_TOKEN_VERIFIER = Symbol('MCP_ID_TOKEN_VERIFIER');

export type McpMintRefusalReason =
  | 'invalid-scope'
  | 'invalid-id-token'
  | 'missing-user-claim'
  | 'corporate-tenant-mismatch'
  | 'not-linked'
  | 'inactive'
  | 'verifier-unavailable';

export class McpMintRefusedError extends Error {
  constructor(readonly reason: McpMintRefusalReason) {
    super(`MCP token mint refused: ${reason}`);
  }
}

export interface McpMintedToken {
  accessToken: string;
  tokenType: 'Bearer';
  expiresIn: number;
  scope: string;
}

export interface McpAuthenticatedUser {
  user: User;
  workspace: Workspace;
  authType: JwtType.MCP_ACCESS;
  oauth: { scopes: McpScope[] };
}

function readUserClaim(
  claims: IdTokenClaims,
  claimName: string,
): string | null {
  const value = claims[claimName];
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  return trimmed === '' ? null : trimmed;
}

function nowInSeconds(): number {
  return Math.floor(Date.now() / 1000);
}

function isMcpSession(session: UserSession): boolean {
  const metadata = session.metadata as { kind?: unknown } | null;
  return metadata?.kind === MCP_SESSION_KIND;
}

@Injectable()
export class MpassMcpTokenService {
  private readonly logger = new Logger(MpassMcpTokenService.name);

  constructor(
    @InjectKysely() private readonly db: KyselyDB,
    @Inject(MCP_MINT_CONFIG) private readonly config: McpMintConfig | null,
    @Inject(MCP_ID_TOKEN_VERIFIER)
    private readonly verifier: MpassIdTokenVerifier | null,
    private readonly accountService: MpassAccountService,
    private readonly userRepo: UserRepo,
    private readonly workspaceRepo: WorkspaceRepo,
    private readonly userSessionRepo: UserSessionRepo,
    private readonly tokenService: TokenService,
  ) {}

  isEnabled(): boolean {
    return !!this.config && !!this.verifier;
  }

  getMintSecret(): string {
    return this.config?.mintSecret ?? '';
  }

  async mint(
    idToken: string,
    workspace: Workspace,
    requestedScope?: string,
  ): Promise<McpMintedToken> {
    const { config, verifier } = this.requireEnabled();

    const scopes = parseRequestedScopes(requestedScope);
    if (scopes.length === 0) throw this.refuse('invalid-scope');

    const claims = await this.verifyIdToken(verifier, idToken);
    const sub = readUserClaim(claims, config.userClaim);
    if (!sub) throw this.refuse('missing-user-claim');
    if (!hasCorporateClaims(claims, config.corporateId)) {
      throw this.refuse('corporate-tenant-mismatch', sub);
    }

    const issuedAt = nowInSeconds();
    const expiresAt = Math.min(
      issuedAt + config.tokenTtlSeconds,
      Number(claims.exp),
    );
    const ttlSeconds = expiresAt - issuedAt;
    if (ttlSeconds <= 0) throw this.refuse('invalid-id-token', sub);

    const user = await this.findLinkedActiveUser(sub, workspace.id);
    const sessionId = await this.replaceMcpSession(
      user,
      new Date(expiresAt * 1000),
    );
    const scope = scopes.join(' ');
    const accessToken = await this.tokenService.generateMcpAccessToken({
      user,
      sessionId,
      scope,
      expiresInSeconds: ttlSeconds,
    });

    this.logger.log(`MCP token minted for user ${user.id} (sub ${sub})`);
    return { accessToken, tokenType: 'Bearer', expiresIn: ttlSeconds, scope };
  }

  async authenticate(
    payload: JwtMcpAccessPayload,
  ): Promise<McpAuthenticatedUser> {
    if (!this.isEnabled() || !payload.sub || !payload.sessionId) {
      throw new UnauthorizedException();
    }
    const scopes = parseRequestedScopes(payload.scope ?? '');
    if (scopes.length === 0) throw new UnauthorizedException();

    const [workspace, user, session] = await Promise.all([
      this.workspaceRepo.findById(payload.workspaceId),
      this.userRepo.findById(payload.sub, payload.workspaceId, {
        includeTimezone: true,
      }),
      this.userSessionRepo.findActiveById(payload.sessionId),
    ]);
    const sessionMatches =
      !!session &&
      session.userId === payload.sub &&
      session.workspaceId === payload.workspaceId &&
      isMcpSession(session);
    if (!workspace || !user || isUserDisabled(user) || !sessionMatches) {
      throw new UnauthorizedException();
    }

    return {
      user,
      workspace,
      authType: JwtType.MCP_ACCESS,
      oauth: { scopes },
    };
  }

  private requireEnabled(): {
    config: McpMintConfig;
    verifier: MpassIdTokenVerifier;
  } {
    if (!this.config || !this.verifier) {
      throw new Error('MCP token minting is not configured');
    }
    return { config: this.config, verifier: this.verifier };
  }

  private async verifyIdToken(
    verifier: MpassIdTokenVerifier,
    idToken: string,
  ): Promise<IdTokenClaims> {
    try {
      return await verifier.verify(idToken);
    } catch (error) {
      if (error instanceof JwksUnavailableError) {
        throw this.refuse('verifier-unavailable');
      }
      if (!(error instanceof IdTokenRejectedError)) throw error;
      this.logger.warn(`MCP token mint refused: id_token ${error.reason}`);
      throw new McpMintRefusedError('invalid-id-token');
    }
  }

  private async findLinkedActiveUser(
    sub: string,
    workspaceId: string,
  ): Promise<User> {
    const userId = await this.accountService.findLinkedUserId(sub, workspaceId);
    if (!userId) throw this.refuse('not-linked', sub);

    const user = await this.userRepo.findById(userId, workspaceId);
    if (!user || isUserDisabled(user)) throw this.refuse('inactive', sub);
    return user;
  }

  private replaceMcpSession(user: User, expiresAt: Date): Promise<string> {
    return executeTx(this.db, async (trx) => {
      await this.lockUserMcpSessions(trx, user.id);
      await this.revokeMcpSessions(trx, user.id, user.workspaceId);
      const session = await trx
        .insertInto('userSessions')
        .values({
          userId: user.id,
          workspaceId: user.workspaceId,
          deviceName: MCP_SESSION_DEVICE_NAME,
          metadata: sql`jsonb_build_object('kind', ${MCP_SESSION_KIND}::text)`,
          expiresAt,
        })
        .returning('id')
        .executeTakeFirstOrThrow();
      return session.id;
    });
  }

  private async lockUserMcpSessions(trx: KyselyTransaction, userId: string) {
    const key = `mpass-mcp-session:${userId}`;
    await sql`select pg_advisory_xact_lock(hashtextextended(${key}, 0))`.execute(
      trx,
    );
  }

  private async revokeMcpSessions(
    trx: KyselyTransaction,
    userId: string,
    workspaceId: string,
  ) {
    await trx
      .updateTable('userSessions')
      .set({ revokedAt: new Date() })
      .where('userId', '=', userId)
      .where('workspaceId', '=', workspaceId)
      .where('revokedAt', 'is', null)
      .where(sql<string>`metadata->>'kind'`, '=', MCP_SESSION_KIND)
      .execute();
  }

  private refuse(reason: McpMintRefusalReason, sub?: string) {
    const who = sub ? ` for sub ${sub}` : '';
    this.logger.warn(`MCP token mint refused${who}: ${reason}`);
    return new McpMintRefusedError(reason);
  }
}
