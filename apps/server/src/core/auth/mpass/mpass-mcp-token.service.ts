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
import { hasCorporateClaims, isEmailShaped } from './mpass-identity';
import {
  JwksUnavailableError,
  JwtClaims,
  MpassJwtVerifier,
  TokenRejectedError,
} from './mpass-jwt.verifier';
import {
  MCP_SESSION_DEVICE_NAME,
  MCP_SESSION_KIND,
  McpMintConfig,
  McpScope,
  parseRequestedScopes,
} from './mpass-mcp.config';

export const MCP_MINT_CONFIG = Symbol('MCP_MINT_CONFIG');
export const MCP_TOKEN_VERIFIERS = Symbol('MCP_TOKEN_VERIFIERS');

export interface McpTokenVerifiers {
  idToken: MpassJwtVerifier;
  accessToken: MpassJwtVerifier;
}

export interface McpMintCredentials {
  idToken: string;
  accessToken: string | null;
}

export type McpMintRefusalReason =
  | 'invalid-scope'
  | 'invalid-id-token'
  | 'missing-access-token'
  | 'invalid-access-token'
  | 'subject-mismatch'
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

function readStringClaim(claims: JwtClaims, claimName: string): string | null {
  const value = claims[claimName];
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  return trimmed === '' ? null : trimmed;
}

function haveSameSubject(idClaims: JwtClaims, accessClaims: JwtClaims) {
  const idSubject = readStringClaim(idClaims, 'sub');
  return !!idSubject && idSubject === readStringClaim(accessClaims, 'sub');
}

// DOCMOST_MCP_USER_CLAIM may be email when the edge keys users on it: an
// email never reaches the logs, the mPass id does.
function loggableSubject(sub: string): string {
  return isEmailShaped(sub) ? '<email>' : sub;
}

function describeCorporateClaims(sub: string, claims: JwtClaims): string {
  const isCorporate = JSON.stringify(claims['custom:is_corporate'] ?? null);
  const corporateId = JSON.stringify(claims['custom:corporate_id'] ?? null);
  return `MCP mint access token for sub ${loggableSubject(sub)}: is_corporate=${isCorporate} corporate_id=${corporateId}`;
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
    @Inject(MCP_TOKEN_VERIFIERS)
    private readonly verifiers: McpTokenVerifiers | null,
    private readonly accountService: MpassAccountService,
    private readonly userRepo: UserRepo,
    private readonly workspaceRepo: WorkspaceRepo,
    private readonly userSessionRepo: UserSessionRepo,
    private readonly tokenService: TokenService,
  ) {}

  isEnabled(): boolean {
    return !!this.config && !!this.verifiers;
  }

  getMintSecret(): string {
    return this.config?.mintSecret ?? '';
  }

  async mint(
    credentials: McpMintCredentials,
    workspace: Workspace,
    requestedScope?: string,
  ): Promise<McpMintedToken> {
    const { config, verifiers } = this.requireEnabled();

    const scopes = parseRequestedScopes(requestedScope);
    if (scopes.length === 0) throw this.refuse('invalid-scope');

    const { idClaims, accessClaims } = await this.verifyCredentials(
      verifiers,
      credentials,
    );
    const sub = readStringClaim(idClaims, config.userClaim);
    if (!sub) throw this.refuse('missing-user-claim');
    if (!readStringClaim(idClaims, 'sub')) {
      throw this.refuse('invalid-id-token', sub);
    }
    if (!haveSameSubject(idClaims, accessClaims)) {
      throw this.refuse('subject-mismatch', sub);
    }
    if (!hasCorporateClaims(accessClaims, config.corporateId)) {
      this.logger.warn(describeCorporateClaims(sub, accessClaims));
      throw this.refuse('corporate-tenant-mismatch', sub);
    }

    const issuedAt = nowInSeconds();
    const idExpiresAt = Number(idClaims.exp);
    const accessExpiresAt = Number(accessClaims.exp);
    const expiresAt = Math.min(
      issuedAt + config.tokenTtlSeconds,
      idExpiresAt,
      accessExpiresAt,
    );
    const ttlSeconds = expiresAt - issuedAt;
    if (ttlSeconds <= 0) {
      const expired =
        idExpiresAt <= accessExpiresAt
          ? 'invalid-id-token'
          : 'invalid-access-token';
      throw this.refuse(expired, sub);
    }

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
      issuedAt,
      expiresInSeconds: ttlSeconds,
    });

    this.logger.log(
      `MCP token minted for user ${user.id} (sub ${loggableSubject(sub)})`,
    );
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
    verifiers: McpTokenVerifiers;
  } {
    if (!this.config || !this.verifiers) {
      throw new Error('MCP token minting is not configured');
    }
    return { config: this.config, verifiers: this.verifiers };
  }

  private async verifyCredentials(
    verifiers: McpTokenVerifiers,
    credentials: McpMintCredentials,
  ): Promise<{ idClaims: JwtClaims; accessClaims: JwtClaims }> {
    if (!credentials.accessToken) {
      await this.verifyToken(
        verifiers.idToken,
        credentials.idToken,
        'invalid-id-token',
      );
      throw this.refuse('missing-access-token');
    }
    const [idResult, accessResult] = await Promise.allSettled([
      this.verifyToken(
        verifiers.idToken,
        credentials.idToken,
        'invalid-id-token',
      ),
      this.verifyToken(
        verifiers.accessToken,
        credentials.accessToken,
        'invalid-access-token',
      ),
    ]);
    if (idResult.status === 'rejected') throw idResult.reason;
    if (accessResult.status === 'rejected') throw accessResult.reason;
    return { idClaims: idResult.value, accessClaims: accessResult.value };
  }

  private async verifyToken(
    verifier: MpassJwtVerifier,
    token: string,
    refusal: 'invalid-id-token' | 'invalid-access-token',
  ): Promise<JwtClaims> {
    try {
      return await verifier.verify(token);
    } catch (error) {
      if (error instanceof JwksUnavailableError) {
        throw this.refuse('verifier-unavailable');
      }
      if (!(error instanceof TokenRejectedError)) throw error;
      this.logger.warn(`MCP token mint refused: ${error.message}`);
      throw new McpMintRefusedError(refusal);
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
    const who = sub ? ` for sub ${loggableSubject(sub)}` : '';
    this.logger.warn(`MCP token mint refused${who}: ${reason}`);
    return new McpMintRefusedError(reason);
  }
}
