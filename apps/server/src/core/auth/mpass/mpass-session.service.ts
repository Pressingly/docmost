import { Injectable, Logger } from '@nestjs/common';
import { FastifyReply, FastifyRequest } from 'fastify';
import { WorkspaceRepo } from '@docmost/db/repos/workspace/workspace.repo';
import { UserRepo } from '@docmost/db/repos/user/user.repo';
import { UserSessionRepo } from '@docmost/db/repos/session/user-session.repo';
import { Workspace } from '@docmost/db/types/entity.types';
import { EnvironmentService } from '../../../integrations/environment/environment.service';
import { TokenService } from '../services/token.service';
import { SessionService } from '../../session/session.service';
import { JwtPayload, JwtType } from '../dto/jwt-payload';
import {
  extractBearerTokenFromHeader,
  isUserDisabled,
} from '../../../common/helpers';
import {
  HeaderBag,
  isCorporateTenantAllowed,
  MpassIdentity,
  readMpassIdentity,
} from './mpass-identity';
import { MpassAccountService } from './mpass-account.service';
import {
  prefersHtml,
  REFUSAL_HTML,
  REFUSAL_MESSAGE,
  RefusalLogLimiter,
} from './mpass-refusal';
import {
  AUTH_COOKIE,
  CurrentSession,
  hasBearerToken,
  isSameUser,
  shouldHandleRequest,
} from './mpass-session.util';

@Injectable()
export class MpassSessionService {
  private readonly logger = new Logger(MpassSessionService.name);
  private readonly refusalLog = new RefusalLogLimiter();

  constructor(
    private readonly environmentService: EnvironmentService,
    private readonly workspaceRepo: WorkspaceRepo,
    private readonly userRepo: UserRepo,
    private readonly userSessionRepo: UserSessionRepo,
    private readonly tokenService: TokenService,
    private readonly sessionService: SessionService,
    private readonly accountService: MpassAccountService,
  ) {}

  async handle(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    if (!shouldHandleRequest(request.url)) return;

    const headers = request.headers as HeaderBag;
    const result = readMpassIdentity(
      headers,
      this.environmentService.getMpassEdgeSecret(),
    );
    if (!result) return;

    if ('rejection' in result) {
      await this.refuseSignIn(
        request,
        reply,
        result.mpassIdForLogs,
        result.rejection,
      );
      return;
    }
    const { identity } = result;

    // Checked before the workspace lookup, so a foreign tenant cannot reach /api/auth/setup on a fresh install.
    if (
      !isCorporateTenantAllowed(
        headers,
        this.environmentService.getSmbCorporateId(),
      )
    ) {
      await this.refuseSignIn(
        request,
        reply,
        identity.mpassId,
        'corporate-tenant-mismatch',
      );
      return;
    }

    const workspace = await this.resolveWorkspace(request);
    if (!workspace) return;

    if (hasBearerToken(headers)) {
      // JwtStrategy prefers the cookie over the bearer token, so a cookie would otherwise ride along unchecked.
      this.dropRequestCookie(request);
      if (await this.isMcpBearer(request)) {
        this.logRefusal(identity.mpassId, 'mcp-token-on-public-host');
        this.forbid(reply, request);
        return;
      }
      if (await this.isForeignSessionBearer(request, identity, workspace.id)) {
        this.logRefusal(identity.mpassId, 'bearer-session-of-another-user');
        this.refuse(reply, request);
      }
      return;
    }

    const current = await this.readCurrentSession(
      request.cookies?.[AUTH_COOKIE],
      workspace.id,
    );
    const linkedUserId = await this.accountService.findLinkedUserId(
      identity.mpassId,
      workspace.id,
    );
    if (isSameUser(current, linkedUserId)) return;

    const resolution = await this.accountService.resolveUser(
      identity,
      workspace,
      { linkByEmail: this.environmentService.isMpassLinkByEmail() },
    );
    if (resolution.kind === 'user' && isSameUser(current, resolution.user.id)) {
      return;
    }

    if (current) {
      await this.sessionService.revokeSession(
        current.sessionId,
        current.userId,
        workspace.id,
      );
    }

    if (resolution.kind === 'refused') {
      this.logRefusal(identity.mpassId, resolution.reason);
      this.refuse(reply, request);
      return;
    }

    const token = await this.sessionService.createSessionAndToken(
      resolution.user,
    );
    await this.userRepo.updateLastLogin(resolution.user.id, workspace.id);
    this.setAuthCookie(reply, request, token);
    this.logger.log(
      `mPass session issued for user ${resolution.user.id} (mPass id ${identity.mpassId})`,
    );
  }

  // API-key and OAuth tokens carry their own type and are left to JwtStrategy; only session tokens are bound to the edge identity.
  private async isForeignSessionBearer(
    request: FastifyRequest,
    identity: MpassIdentity,
    workspaceId: string,
  ): Promise<boolean> {
    const bearer = extractBearerTokenFromHeader(request);
    if (!(await this.isSessionToken(bearer))) return false;

    const [session, linkedUserId] = await Promise.all([
      this.readCurrentSession(bearer, workspaceId),
      this.accountService.findLinkedOrLegacyUserId(identity, workspaceId),
    ]);
    return !isSameUser(session, linkedUserId);
  }

  // MCP tokens are minted for the internal host only, so one arriving through the edge is out of place.
  private isMcpBearer(request: FastifyRequest): Promise<boolean> {
    return this.isTokenOfType(
      extractBearerTokenFromHeader(request),
      JwtType.MCP_ACCESS,
    );
  }

  private isSessionToken(token: string | undefined): Promise<boolean> {
    return this.isTokenOfType(token, JwtType.ACCESS);
  }

  private async isTokenOfType(
    token: string | undefined,
    type: JwtType,
  ): Promise<boolean> {
    if (!token) return false;
    try {
      await this.tokenService.verifyJwt(token, type);
      return true;
    } catch {
      return false;
    }
  }

  private async refuseSignIn(
    request: FastifyRequest,
    reply: FastifyReply,
    mpassId: string,
    reason: string,
  ) {
    this.logRefusal(mpassId, reason);
    const existing = await this.resolveWorkspace(request);
    if (existing) await this.revokeCurrentSession(request, existing.id);
    this.refuse(reply, request);
  }

  private async revokeCurrentSession(
    request: FastifyRequest,
    workspaceId: string,
  ) {
    const current = await this.readCurrentSession(
      request.cookies?.[AUTH_COOKIE],
      workspaceId,
    );
    if (!current) return;
    await this.sessionService.revokeSession(
      current.sessionId,
      current.userId,
      workspaceId,
    );
  }

  private async resolveWorkspace(
    request: FastifyRequest,
  ): Promise<Workspace | null> {
    const attached = (request.raw as any).workspace as Workspace | undefined;
    if (attached) return attached;
    return (await this.workspaceRepo.findFirst()) ?? null;
  }

  async readCurrentSession(
    token: string | undefined,
    workspaceId: string,
  ): Promise<CurrentSession | null> {
    if (!token) return null;

    let payload: JwtPayload;
    try {
      payload = await this.tokenService.verifyJwt(token, JwtType.ACCESS);
    } catch {
      return null;
    }
    if (payload.workspaceId !== workspaceId || !payload.sessionId) return null;

    const [session, user] = await Promise.all([
      this.userSessionRepo.findActiveById(payload.sessionId),
      this.userRepo.findById(payload.sub, workspaceId),
    ]);
    const sessionMatches =
      session?.userId === payload.sub && session?.workspaceId === workspaceId;
    if (!sessionMatches || !user || isUserDisabled(user)) return null;

    return { userId: payload.sub, sessionId: payload.sessionId };
  }

  private setAuthCookie(
    reply: FastifyReply,
    request: FastifyRequest,
    token: string,
  ) {
    reply.setCookie(AUTH_COOKIE, token, {
      httpOnly: true,
      sameSite: 'lax',
      path: '/',
      expires: this.environmentService.getCookieExpiresIn(),
      secure: this.environmentService.isHttps(),
    });
    // The guard on this same request reads request.cookies, not the Set-Cookie header.
    request.cookies = { ...request.cookies, [AUTH_COOKIE]: token };
  }

  private refuse(reply: FastifyReply, request: FastifyRequest) {
    this.clearAuthCookie(reply, request);
    this.forbid(reply, request);
  }

  private forbid(reply: FastifyReply, request: FastifyRequest) {
    reply.code(403);
    if (prefersHtml(request.headers.accept)) {
      reply.type('text/html; charset=utf-8').send(REFUSAL_HTML);
      return;
    }
    reply.send({
      statusCode: 403,
      error: 'Forbidden',
      message: REFUSAL_MESSAGE,
    });
  }

  private logRefusal(mpassId: string, reason: string) {
    if (!this.refusalLog.shouldLog(`${mpassId}:${reason}`, Date.now())) return;
    this.logger.warn(
      `mPass sign-in refused for mPass id ${mpassId}: ${reason}`,
    );
  }

  private clearAuthCookie(reply: FastifyReply, request: FastifyRequest) {
    reply.clearCookie(AUTH_COOKIE, { path: '/' });
    this.dropRequestCookie(request);
  }

  private dropRequestCookie(request: FastifyRequest) {
    const { [AUTH_COOKIE]: _dropped, ...rest } = request.cookies ?? {};
    request.cookies = rest;
  }
}
