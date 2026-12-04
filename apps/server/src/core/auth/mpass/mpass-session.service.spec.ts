import { MpassSessionService } from './mpass-session.service';
import { MPASS_HEADERS } from './mpass-identity';
import { JwtType } from '../dto/jwt-payload';

const SECRET = 's'.repeat(40);
const WORKSPACE = { id: 'ws-1' } as any;
const ALICE = {
  id: 'user-alice',
  workspaceId: 'ws-1',
  email: 'alice@x.co',
} as any;
const BOB = { id: 'user-bob', workspaceId: 'ws-1', email: 'bob@x.co' } as any;

function buildRequest(opts: {
  url?: string;
  headers?: Record<string, any>;
  cookie?: string;
}) {
  return {
    url: opts.url ?? '/api/pages/info',
    headers: {
      [MPASS_HEADERS.edgeSecret]: SECRET,
      [MPASS_HEADERS.sub]: 'sub-bob',
      [MPASS_HEADERS.email]: 'bob@x.co',
      ...opts.headers,
    },
    cookies: opts.cookie ? { authToken: opts.cookie } : {},
    raw: { workspace: WORKSPACE },
  } as any;
}

function buildReply() {
  const reply: any = {
    setCookie: jest.fn(),
    clearCookie: jest.fn(),
    send: jest.fn(),
  };
  reply.code = jest.fn(() => reply);
  return reply;
}

function setup(opts: {
  sessions?: Record<string, { userId: string }>;
  linkedUserId?: string | null;
  resolution?: any;
}) {
  const sessions = opts.sessions ?? {};
  const environmentService = {
    getMpassEdgeSecret: () => SECRET,
    getCookieExpiresIn: () => new Date(Date.now() + 1000),
    isHttps: () => true,
  };
  const tokenService = {
    verifyJwt: jest.fn(async (token: string, type: string) => {
      const session = sessions[token];
      if (!session || type !== JwtType.ACCESS) throw new Error('invalid');
      return {
        sub: session.userId,
        workspaceId: 'ws-1',
        sessionId: `session-of-${token}`,
        type,
      };
    }),
  };
  const userSessionRepo = {
    findActiveById: jest.fn(async (id: string) => {
      const token = id.replace('session-of-', '');
      const session = sessions[token];
      return session
        ? { userId: session.userId, workspaceId: 'ws-1' }
        : undefined;
    }),
  };
  const userRepo = {
    findById: jest.fn(async (id: string) => ({
      id,
      deactivatedAt: null,
      deletedAt: null,
    })),
    updateLastLogin: jest.fn(),
  };
  const sessionService = {
    createSessionAndToken: jest.fn(async (user: any) => `new-token-${user.id}`),
    revokeSession: jest.fn(),
  };
  const accountService = {
    findLinkedUserId: jest.fn(async () => opts.linkedUserId ?? null),
    resolveUser: jest.fn(async () => opts.resolution),
  };
  const workspaceRepo = { findFirst: jest.fn(async () => WORKSPACE) };

  const service = new MpassSessionService(
    environmentService as any,
    workspaceRepo as any,
    userRepo as any,
    userSessionRepo as any,
    tokenService as any,
    sessionService as any,
    accountService as any,
  );
  return { service, sessionService, accountService };
}

describe('MpassSessionService.handle', () => {
  it('does nothing without a valid edge secret', async () => {
    const { service, accountService, sessionService } = setup({});
    const request = buildRequest({
      headers: { [MPASS_HEADERS.edgeSecret]: 'forged' },
    });
    const reply = buildReply();

    await service.handle(request, reply);

    expect(accountService.findLinkedUserId).not.toHaveBeenCalled();
    expect(sessionService.createSessionAndToken).not.toHaveBeenCalled();
    expect(reply.setCookie).not.toHaveBeenCalled();
  });

  it('skips health checks and bearer-token requests', async () => {
    const { service, accountService } = setup({});

    await service.handle(buildRequest({ url: '/api/health' }), buildReply());
    await service.handle(
      buildRequest({ headers: { authorization: 'Bearer api-key' } }),
      buildReply(),
    );

    expect(accountService.findLinkedUserId).not.toHaveBeenCalled();
  });

  it('keeps a valid cookie that belongs to the header identity', async () => {
    const { service, accountService, sessionService } = setup({
      sessions: { 'bob-token': { userId: BOB.id } },
      linkedUserId: BOB.id,
    });
    const reply = buildReply();

    await service.handle(buildRequest({ cookie: 'bob-token' }), reply);

    expect(accountService.resolveUser).not.toHaveBeenCalled();
    expect(sessionService.createSessionAndToken).not.toHaveBeenCalled();
    expect(reply.setCookie).not.toHaveBeenCalled();
  });

  it('issues a session and authenticates the same request when no cookie is present', async () => {
    const { service, sessionService } = setup({
      resolution: { kind: 'user', user: BOB, created: true },
    });
    const request = buildRequest({});
    const reply = buildReply();

    await service.handle(request, reply);

    expect(sessionService.createSessionAndToken).toHaveBeenCalledWith(BOB);
    expect(reply.setCookie).toHaveBeenCalledWith(
      'authToken',
      'new-token-user-bob',
      expect.objectContaining({
        httpOnly: true,
        sameSite: 'lax',
        path: '/',
        secure: true,
      }),
    );
    expect(request.cookies.authToken).toBe('new-token-user-bob');
  });

  it('switches accounts when the cookie belongs to another user', async () => {
    const { service, sessionService } = setup({
      sessions: { 'alice-token': { userId: ALICE.id } },
      linkedUserId: BOB.id,
      resolution: { kind: 'user', user: BOB, created: false },
    });
    const request = buildRequest({ cookie: 'alice-token' });
    const reply = buildReply();

    await service.handle(request, reply);

    expect(sessionService.revokeSession).toHaveBeenCalledWith(
      'session-of-alice-token',
      ALICE.id,
      'ws-1',
    );
    expect(sessionService.createSessionAndToken).toHaveBeenCalledWith(BOB);
    expect(request.cookies.authToken).toBe('new-token-user-bob');
  });

  it('replaces an expired or revoked cookie', async () => {
    const { service, sessionService } = setup({
      linkedUserId: BOB.id,
      resolution: { kind: 'user', user: BOB, created: false },
    });
    const request = buildRequest({ cookie: 'stale-token' });

    await service.handle(request, buildReply());

    expect(sessionService.revokeSession).not.toHaveBeenCalled();
    expect(request.cookies.authToken).toBe('new-token-user-bob');
  });

  it('keeps the session when the first sign-in links the cookie owner by email', async () => {
    const { service, sessionService } = setup({
      sessions: { 'bob-token': { userId: BOB.id } },
      linkedUserId: null,
      resolution: { kind: 'user', user: BOB, created: false },
    });

    await service.handle(buildRequest({ cookie: 'bob-token' }), buildReply());

    expect(sessionService.createSessionAndToken).not.toHaveBeenCalled();
    expect(sessionService.revokeSession).not.toHaveBeenCalled();
  });

  it('refuses with 403 and drops the old session when the identity is refused', async () => {
    const { service, sessionService } = setup({
      sessions: { 'alice-token': { userId: ALICE.id } },
      resolution: { kind: 'refused', reason: 'inactive' },
    });
    const request = buildRequest({ cookie: 'alice-token' });
    const reply = buildReply();

    await service.handle(request, reply);

    expect(sessionService.revokeSession).toHaveBeenCalled();
    expect(reply.clearCookie).toHaveBeenCalledWith('authToken', { path: '/' });
    expect(reply.code).toHaveBeenCalledWith(403);
    expect(request.cookies.authToken).toBeUndefined();
    expect(sessionService.createSessionAndToken).not.toHaveBeenCalled();
  });

  it('does nothing before the workspace exists', async () => {
    const { service, accountService } = setup({});
    const request = buildRequest({});
    request.raw = {};
    (service as any).workspaceRepo.findFirst = jest.fn(async () => undefined);

    await service.handle(request, buildReply());

    expect(accountService.findLinkedUserId).not.toHaveBeenCalled();
  });
});
