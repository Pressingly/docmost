import { MpassSessionService } from './mpass-session.service';
import { MPASS_HEADERS } from './mpass-identity';
import { JwtType } from '../dto/jwt-payload';

const BOB_MPASS_ID = '1020010000027870';
const BOB_COGNITO_SUB = '296ad51c-c071-70b0-b56e-98c8cefd4584';

const accessToken = (claims: Record<string, unknown> = {}) =>
  [
    'h',
    Buffer.from(
      JSON.stringify({
        token_use: 'access',
        sub: BOB_COGNITO_SUB,
        username: BOB_MPASS_ID,
        ...claims,
      }),
    ).toString('base64url'),
    's',
  ].join('.');
const CORPORATE_TOKEN = accessToken({
  'custom:is_corporate': 'true',
  'custom:corporate_id': 'corp-1',
});

const SECRET = 's'.repeat(40);
const MCP_JWT = 'mcp-jwt';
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
      [MPASS_HEADERS.cognitoSub]: BOB_COGNITO_SUB,
      [MPASS_HEADERS.email]: 'bob@x.co',
      [MPASS_HEADERS.preferredUsername]: BOB_MPASS_ID,
      [MPASS_HEADERS.accessToken]: accessToken(),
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
  reply.type = jest.fn(() => reply);
  return reply;
}

function setup(opts: {
  sessions?: Record<string, { userId: string }>;
  linkedUserId?: string | null;
  legacyLinkedUserId?: string | null;
  resolution?: any;
  corporateId?: string;
  linkByEmail?: boolean;
}) {
  const sessions = opts.sessions ?? {};
  const environmentService = {
    getMpassEdgeSecret: () => SECRET,
    getSmbCorporateId: () => opts.corporateId ?? '',
    isMpassLinkByEmail: () => opts.linkByEmail ?? false,
    getCookieExpiresIn: () => new Date(Date.now() + 1000),
    isHttps: () => true,
  };
  const tokenService = {
    verifyJwt: jest.fn(async (token: string, type: string) => {
      if (token === MCP_JWT && type === JwtType.MCP_ACCESS) {
        return { sub: BOB.id, workspaceId: 'ws-1', type };
      }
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
    findLinkedOrLegacyUserId: jest.fn(
      async () => opts.legacyLinkedUserId ?? opts.linkedUserId ?? null,
    ),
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

  it('skips health checks', async () => {
    const { service, accountService } = setup({});

    await service.handle(buildRequest({ url: '/api/health' }), buildReply());

    expect(accountService.findLinkedUserId).not.toHaveBeenCalled();
  });

  it('ignores the cookie on a bearer request so only the bearer token can authenticate', async () => {
    const { service, accountService, sessionService } = setup({
      sessions: { 'bob-token': { userId: BOB.id } },
      linkedUserId: BOB.id,
    });
    const request = buildRequest({
      cookie: 'bob-token',
      headers: { authorization: 'Bearer junk' },
    });
    const reply = buildReply();

    await service.handle(request, reply);

    expect(request.cookies.authToken).toBeUndefined();
    expect(reply.setCookie).not.toHaveBeenCalled();
    expect(reply.clearCookie).not.toHaveBeenCalled();
    expect(accountService.resolveUser).not.toHaveBeenCalled();
    expect(sessionService.createSessionAndToken).not.toHaveBeenCalled();
  });

  it("refuses another user's session token sent as a bearer token", async () => {
    const { service, sessionService } = setup({
      sessions: { 'alice-token': { userId: ALICE.id } },
      linkedUserId: BOB.id,
    });
    const request = buildRequest({
      headers: { authorization: 'Bearer alice-token' },
    });
    const reply = buildReply();

    await service.handle(request, reply);

    expect(reply.code).toHaveBeenCalledWith(403);
    expect(sessionService.revokeSession).not.toHaveBeenCalled();
    expect(sessionService.createSessionAndToken).not.toHaveBeenCalled();
  });

  it('allows a bearer session of a user still linked under the Cognito sub', async () => {
    const { service, accountService } = setup({
      sessions: { 'bob-token': { userId: BOB.id } },
      legacyLinkedUserId: BOB.id,
    });
    const reply = buildReply();

    await service.handle(
      buildRequest({ headers: { authorization: 'Bearer bob-token' } }),
      reply,
    );

    expect(reply.code).not.toHaveBeenCalled();
    expect(accountService.findLinkedOrLegacyUserId).toHaveBeenCalledWith(
      expect.objectContaining({ mpassId: BOB_MPASS_ID }),
      WORKSPACE.id,
    );
  });

  it("allows the edge user's own session token as a bearer token", async () => {
    const { service } = setup({
      sessions: { 'bob-token': { userId: BOB.id } },
      linkedUserId: BOB.id,
    });
    const reply = buildReply();

    await service.handle(
      buildRequest({ headers: { authorization: 'Bearer bob-token' } }),
      reply,
    );

    expect(reply.code).not.toHaveBeenCalled();
  });

  it('leaves API-key and OAuth bearer tokens to JwtStrategy', async () => {
    const { service } = setup({ linkedUserId: BOB.id });
    const reply = buildReply();

    await service.handle(
      buildRequest({ headers: { authorization: 'Bearer api-key-jwt' } }),
      reply,
    );

    expect(reply.code).not.toHaveBeenCalled();
  });

  it('refuses an MCP token that arrives through the edge', async () => {
    const { service } = setup({ linkedUserId: BOB.id });
    const reply = buildReply();

    await service.handle(
      buildRequest({ headers: { authorization: `Bearer ${MCP_JWT}` } }),
      reply,
    );

    expect(reply.code).toHaveBeenCalledWith(403);
    expect(reply.clearCookie).not.toHaveBeenCalled();
  });

  it('leaves an MCP token on the internal host to JwtStrategy', async () => {
    const { service } = setup({ linkedUserId: BOB.id });
    const reply = buildReply();

    await service.handle(
      buildRequest({
        headers: {
          authorization: `Bearer ${MCP_JWT}`,
          [MPASS_HEADERS.edgeSecret]: undefined,
        },
      }),
      reply,
    );

    expect(reply.code).not.toHaveBeenCalled();
  });

  it('leaves non-edge bearer requests untouched', async () => {
    const { service } = setup({});
    const request = buildRequest({
      cookie: 'bob-token',
      headers: {
        authorization: 'Bearer api-key',
        [MPASS_HEADERS.edgeSecret]: undefined,
      },
    });

    await service.handle(request, buildReply());

    expect(request.cookies.authToken).toBe('bob-token');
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
    const { service, sessionService, accountService } = setup({
      resolution: { kind: 'user', user: BOB, created: true },
    });
    const request = buildRequest({});
    const reply = buildReply();

    await service.handle(request, reply);

    expect(sessionService.createSessionAndToken).toHaveBeenCalledWith(BOB);
    expect(accountService.resolveUser).toHaveBeenCalledWith(
      expect.objectContaining({
        mpassId: BOB_MPASS_ID,
        cognitoSub: BOB_COGNITO_SUB,
      }),
      WORKSPACE,
      { linkByEmail: false },
    );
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

  it('looks the account up by the mPass id, never X-Auth-Request-User', async () => {
    const { service, accountService } = setup({
      sessions: { 'bob-token': { userId: BOB.id } },
      linkedUserId: BOB.id,
    });

    await service.handle(buildRequest({ cookie: 'bob-token' }), buildReply());

    expect(accountService.findLinkedUserId).toHaveBeenCalledWith(
      BOB_MPASS_ID,
      WORKSPACE.id,
    );
  });

  it('keys on the bare email header with email capture off', async () => {
    const { service, accountService } = setup({
      resolution: { kind: 'user', user: BOB, created: false },
    });
    const request = buildRequest({
      headers: {
        [MPASS_HEADERS.email]: BOB_MPASS_ID,
        [MPASS_HEADERS.preferredUsername]: undefined,
      },
    });

    await service.handle(request, buildReply());

    expect(accountService.resolveUser).toHaveBeenCalledWith(
      expect.objectContaining({ mpassId: BOB_MPASS_ID, email: null }),
      WORKSPACE,
      { linkByEmail: false },
    );
  });

  it.each([
    [
      'an mPass id the access token does not name',
      { [MPASS_HEADERS.accessToken]: accessToken({ username: '9000000001' }) },
    ],
    ['a missing access token', { [MPASS_HEADERS.accessToken]: undefined }],
    [
      'no header carrying an mPass id',
      { [MPASS_HEADERS.preferredUsername]: undefined },
    ],
  ])(
    'refuses %s and drops the current session',
    async (_name, headers: Record<string, any>) => {
      const { service, sessionService, accountService } = setup({
        sessions: { 'bob-token': { userId: BOB.id } },
        linkedUserId: BOB.id,
      });
      const reply = buildReply();

      await service.handle(
        buildRequest({ cookie: 'bob-token', headers }),
        reply,
      );

      expect(reply.code).toHaveBeenCalledWith(403);
      expect(sessionService.revokeSession).toHaveBeenCalledWith(
        'session-of-bob-token',
        BOB.id,
        WORKSPACE.id,
      );
      expect(accountService.findLinkedUserId).not.toHaveBeenCalled();
      expect(accountService.resolveUser).not.toHaveBeenCalled();
    },
  );

  it('leaves a skip-auth request without identity headers to Docmost', async () => {
    const { service, sessionService, accountService } = setup({
      sessions: { 'bob-token': { userId: BOB.id } },
    });
    const request = {
      url: '/manifest.json',
      headers: { [MPASS_HEADERS.edgeSecret]: SECRET },
      cookies: { authToken: 'bob-token' },
      raw: { workspace: WORKSPACE },
    } as any;
    const reply = buildReply();

    await service.handle(request, reply);

    expect(reply.code).not.toHaveBeenCalled();
    expect(reply.clearCookie).not.toHaveBeenCalled();
    expect(sessionService.revokeSession).not.toHaveBeenCalled();
    expect(accountService.findLinkedUserId).not.toHaveBeenCalled();
    expect(request.cookies.authToken).toBe('bob-token');
  });

  it('does nothing before the workspace exists', async () => {
    const { service, accountService } = setup({});
    const request = buildRequest({});
    request.raw = {};
    (service as any).workspaceRepo.findFirst = jest.fn(async () => undefined);

    await service.handle(request, buildReply());

    expect(accountService.findLinkedUserId).not.toHaveBeenCalled();
  });

  describe('corporate tenant', () => {
    it('does not check the tenant when SMB_CORPORATE_ID is unset', async () => {
      const { service, sessionService } = setup({
        resolution: { kind: 'user', user: BOB, created: false },
      });
      const reply = buildReply();

      await service.handle(buildRequest({}), reply);

      expect(reply.code).not.toHaveBeenCalled();
      expect(sessionService.createSessionAndToken).toHaveBeenCalledWith(BOB);
    });

    it('allows a matching corporate tenant', async () => {
      const { service, sessionService } = setup({
        corporateId: 'corp-1',
        resolution: { kind: 'user', user: BOB, created: false },
      });
      const reply = buildReply();

      await service.handle(
        buildRequest({
          headers: { [MPASS_HEADERS.accessToken]: CORPORATE_TOKEN },
        }),
        reply,
      );

      expect(reply.code).not.toHaveBeenCalled();
      expect(sessionService.createSessionAndToken).toHaveBeenCalledWith(BOB);
    });

    it.each([
      [
        'a different corporate id',
        { 'custom:is_corporate': 'true', 'custom:corporate_id': 'corp-2' },
      ],
      [
        'a non-corporate account',
        { 'custom:is_corporate': 'false', 'custom:corporate_id': 'corp-1' },
      ],
      ['no corporate claims', {}],
    ])('refuses %s with 403 and drops the cookie', async (_name, claims) => {
      const { service, accountService, sessionService } = setup({
        corporateId: 'corp-1',
        sessions: { 'bob-token': { userId: BOB.id } },
        linkedUserId: BOB.id,
      });
      const request = buildRequest({
        cookie: 'bob-token',
        headers: { [MPASS_HEADERS.accessToken]: accessToken(claims) },
      });
      const reply = buildReply();

      await service.handle(request, reply);

      expect(reply.code).toHaveBeenCalledWith(403);
      expect(reply.clearCookie).toHaveBeenCalledWith('authToken', {
        path: '/',
      });
      expect(request.cookies.authToken).toBeUndefined();
      expect(accountService.resolveUser).not.toHaveBeenCalled();
      expect(sessionService.createSessionAndToken).not.toHaveBeenCalled();
    });

    it('refuses a bearer request with a valid cookie and a non-corporate token', async () => {
      const { service, sessionService } = setup({
        corporateId: 'corp-1',
        sessions: { 'bob-token': { userId: BOB.id } },
        linkedUserId: BOB.id,
      });
      const request = buildRequest({
        cookie: 'bob-token',
        headers: {
          authorization: 'Bearer junk',
          [MPASS_HEADERS.accessToken]: accessToken({
            'custom:is_corporate': 'false',
          }),
        },
      });
      const reply = buildReply();

      await service.handle(request, reply);

      expect(reply.code).toHaveBeenCalledWith(403);
      expect(request.cookies.authToken).toBeUndefined();
      expect(sessionService.revokeSession).toHaveBeenCalled();
      expect(sessionService.createSessionAndToken).not.toHaveBeenCalled();
    });

    it('refuses a non-corporate token before setup, when no workspace exists', async () => {
      const { service, sessionService } = setup({ corporateId: 'corp-1' });
      const request = buildRequest({
        url: '/api/auth/setup',
        headers: {
          [MPASS_HEADERS.accessToken]: accessToken({
            'custom:is_corporate': 'false',
          }),
        },
      });
      request.raw = {};
      (service as any).workspaceRepo.findFirst = jest.fn(async () => undefined);
      const reply = buildReply();

      await service.handle(request, reply);

      expect(reply.code).toHaveBeenCalledWith(403);
      expect(sessionService.revokeSession).not.toHaveBeenCalled();
    });

    it('refuses a missing access token header when enforced', async () => {
      const { service, accountService } = setup({ corporateId: 'corp-1' });
      const reply = buildReply();

      await service.handle(buildRequest({}), reply);

      expect(reply.code).toHaveBeenCalledWith(403);
      expect(accountService.findLinkedUserId).not.toHaveBeenCalled();
    });

    it('ignores the tenant headers on requests without a valid edge secret', async () => {
      const { service } = setup({ corporateId: 'corp-1' });
      const reply = buildReply();

      await service.handle(
        buildRequest({ headers: { [MPASS_HEADERS.edgeSecret]: 'forged' } }),
        reply,
      );

      expect(reply.code).not.toHaveBeenCalled();
    });
  });

  describe('refusal responses', () => {
    const refusedSetup = () =>
      setup({ resolution: { kind: 'refused', reason: 'inactive' } });

    it('answers a browser navigation with a plain HTML page', async () => {
      const { service } = refusedSetup();
      const reply = buildReply();

      await service.handle(
        buildRequest({ url: '/home', headers: { accept: 'text/html' } }),
        reply,
      );

      expect(reply.code).toHaveBeenCalledWith(403);
      expect(reply.type).toHaveBeenCalledWith('text/html; charset=utf-8');
      const body = reply.send.mock.calls[0][0];
      expect(body).toContain('Access denied');
      expect(body).not.toContain('bob@x.co');
      expect(body).not.toContain(BOB_MPASS_ID);
    });

    it('answers API calls with JSON', async () => {
      const { service } = refusedSetup();
      const reply = buildReply();

      await service.handle(
        buildRequest({ headers: { accept: 'application/json' } }),
        reply,
      );

      expect(reply.type).not.toHaveBeenCalled();
      expect(reply.send).toHaveBeenCalledWith(
        expect.objectContaining({ statusCode: 403 }),
      );
    });

    it('logs a repeated refusal for the same mPass id once per minute, without the email', async () => {
      const { service } = refusedSetup();
      const warn = jest
        .spyOn((service as any).logger, 'warn')
        .mockImplementation(() => undefined);

      await service.handle(buildRequest({}), buildReply());
      await service.handle(buildRequest({}), buildReply());

      expect(warn).toHaveBeenCalledTimes(1);
      expect(warn.mock.calls[0][0]).toContain(BOB_MPASS_ID);
      expect(warn.mock.calls[0][0]).not.toContain('bob@x.co');
    });
  });
});
