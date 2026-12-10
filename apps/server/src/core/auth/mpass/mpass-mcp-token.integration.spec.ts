import { CamelCasePlugin, Kysely } from 'kysely';
import { PostgresJSDialect } from 'kysely-postgres-js';
import postgres = require('postgres');
import { generateKeyPairSync, randomInt, randomUUID } from 'node:crypto';
import * as jwt from 'jsonwebtoken';
import { InjectionToken } from '@nestjs/common';
import { Test } from '@nestjs/testing';
import { JwtService } from '@nestjs/jwt';
import {
  FastifyAdapter,
  NestFastifyApplication,
} from '@nestjs/platform-fastify';
import type { DbInterface } from '@docmost/db/types/db.interface';
import { UserRepo } from '@docmost/db/repos/user/user.repo';
import { GroupRepo } from '@docmost/db/repos/group/group.repo';
import { GroupUserRepo } from '@docmost/db/repos/group/group-user.repo';
import { WorkspaceRepo } from '@docmost/db/repos/workspace/workspace.repo';
import { UserSessionRepo } from '@docmost/db/repos/session/user-session.repo';
import { SpaceMemberRepo } from '@docmost/db/repos/space/space-member.repo';
import { SpaceRepo } from '@docmost/db/repos/space/space.repo';
import { PagePermissionRepo } from '@docmost/db/repos/page/page-permission.repo';
import { EnvironmentService } from '../../../integrations/environment/environment.service';
import { TokenService } from '../services/token.service';
import { JwtStrategy } from '../strategies/jwt.strategy';
import { JwtAuthGuard } from '../../../common/guards/jwt-auth.guard';
import { SessionActivityService } from '../../session/session-activity.service';
import { SessionService } from '../../session/session.service';
import { SessionController } from '../../session/session.controller';
import { UserController } from '../../user/user.controller';
import { UserService } from '../../user/user.service';
import { UserProfileService } from '../../user/user-profile.service';
import { SpaceController } from '../../space/space.controller';
import { SpaceService } from '../../space/services/space.service';
import { SpaceMemberService } from '../../space/services/space-member.service';
import SpaceAbilityFactory from '../../casl/abilities/space-ability.factory';
import WorkspaceAbilityFactory from '../../casl/abilities/workspace-ability.factory';
import { LinkPreviewController } from '../../../integrations/link-preview/link-preview.controller';
import { LinkPreviewService } from '../../../integrations/link-preview/link-preview.service';
import { UserThrottlerGuard } from '../../../integrations/throttle/user-throttler.guard';
import { MpassAccountService } from './mpass-account.service';
import { MpassJwtVerifier } from './mpass-jwt.verifier';
import { MPASS_HEADERS, MpassIdentity } from './mpass-identity';
import { MpassSessionService } from './mpass-session.service';
import { McpMintConfig, MCP_MINT_SECRET_HEADER } from './mpass-mcp.config';
import { MpassMcpTokenService } from './mpass-mcp-token.service';
import {
  McpMintSecretGuard,
  MpassMcpTokenController,
  NOT_LINKED_MESSAGE,
} from './mpass-mcp-token.controller';

const databaseUrl = process.env.MPASS_TEST_DATABASE_URL;

const APP_SECRET = 'a'.repeat(48);
const MINT_SECRET = 'm'.repeat(40);
const ISSUER = 'https://mpass-auth-proxy.test';
const IDP_ISSUER = 'https://cognito-idp.test/pool-1';
const AUDIENCE = 'edge-client-id';
const KID = 'kid-1';
const IDP_KID = 'idp-kid-1';
const CORPORATE_ID = 'corp-1';
const EDGE_SECRET = 'e'.repeat(40);

const signingKeys = generateKeyPairSync('rsa', { modulusLength: 2048 });
const idpKeys = generateKeyPairSync('rsa', { modulusLength: 2048 });
const strangerKeys = generateKeyPairSync('rsa', { modulusLength: 2048 });
const jwksOf = (publicKey: typeof signingKeys.publicKey, kid: string) => ({
  keys: [
    { ...publicKey.export({ format: 'jwk' }), kid, use: 'sig', alg: 'RS256' },
  ],
});
const proxyJwks = jwksOf(signingKeys.publicKey, KID);
const idpJwks = jwksOf(idpKeys.publicKey, IDP_KID);

const config: McpMintConfig = {
  mintSecret: MINT_SECRET,
  jwksUrl: 'https://mpass-auth-proxy.test/.well-known/jwks.json',
  issuer: ISSUER,
  audience: AUDIENCE,
  accessTokenJwksUrl: 'https://cognito-idp.test/pool-1/.well-known/jwks.json',
  accessTokenIssuer: IDP_ISSUER,
  corporateId: CORPORATE_ID,
  tokenTtlSeconds: 3600,
};

type Claims = Record<string, unknown>;

// An mPass user as the edge sees them: a digit mPass id and the Cognito sub UUID.
interface Person {
  mpassId: string;
  cognitoSub: string;
}

const newPerson = (): Person => ({
  mpassId: `9${randomInt(10 ** 9, 10 ** 10)}`,
  cognitoSub: randomUUID(),
});

interface TokenOverrides {
  id?: Claims;
  access?: Claims;
  idKey?: typeof signingKeys.privateKey;
  accessKey?: typeof idpKeys.privateKey;
}

function tokensFor(person: Person, overrides: TokenOverrides = {}) {
  const nowSeconds = Math.floor(Date.now() / 1000);
  const subject = person.cognitoSub;
  const memberId = person.mpassId;
  const lifetime = { iat: nowSeconds, exp: nowSeconds + 7200 };
  const idToken = jwt.sign(
    {
      sub: subject,
      'cognito:username': memberId,
      token_use: 'id',
      iss: ISSUER,
      aud: AUDIENCE,
      ...lifetime,
      ...overrides.id,
    },
    overrides.idKey ?? signingKeys.privateKey,
    { algorithm: 'RS256', keyid: KID },
  );
  const accessToken = jwt.sign(
    {
      sub: subject,
      username: memberId,
      client_id: AUDIENCE,
      token_use: 'access',
      iss: IDP_ISSUER,
      ...lifetime,
      'custom:is_corporate': 'true',
      'custom:corporate_id': CORPORATE_ID,
      ...overrides.access,
    },
    overrides.accessKey ?? idpKeys.privateKey,
    { algorithm: 'RS256', keyid: IDP_KID },
  );
  return { idToken, accessToken };
}

(databaseUrl ? describe : describe.skip)(
  'Docmost MCP token mint in PostgreSQL',
  () => {
    let db: Kysely<DbInterface>;
    let app: NestFastifyApplication;
    let accountService: MpassAccountService;
    let tokenService: TokenService;
    let userSessionRepo: UserSessionRepo;
    let userRepo: UserRepo;
    let mpassSessionService: MpassSessionService;
    let workspace: any;

    beforeAll(async () => {
      db = new Kysely<DbInterface>({
        dialect: new PostgresJSDialect({
          postgres: postgres(databaseUrl, { max: 5 }),
        }),
        plugins: [new CamelCasePlugin()],
      });
      userRepo = new UserRepo(db as any);
      const workspaceRepo = new WorkspaceRepo(db as any);
      userSessionRepo = new UserSessionRepo(db as any);
      const groupUserRepo = new GroupUserRepo(
        db as any,
        new GroupRepo(db as any),
        userRepo,
      );
      accountService = new MpassAccountService(
        db as any,
        userRepo,
        groupUserRepo,
        { log: jest.fn() } as any,
      );
      const environmentService = {
        getAppSecret: () => APP_SECRET,
        isCloud: () => false,
        getCookieExpiresIn: () => new Date(Date.now() + 86_400_000),
        getMpassEdgeSecret: () => EDGE_SECRET,
        getSmbCorporateId: () => CORPORATE_ID,
        isMpassLinkByEmail: () => false,
        isHttps: () => true,
      };
      tokenService = new TokenService(
        new JwtService({
          secret: APP_SECRET,
          signOptions: { issuer: 'Docmost', expiresIn: '90d' },
        }),
        environmentService as any,
      );
      const verifiers = {
        idToken: new MpassJwtVerifier({
          tokenUse: 'id',
          jwksUrl: config.jwksUrl,
          issuer: config.issuer,
          clientId: config.audience,
          fetchJwks: async () => proxyJwks,
        }),
        accessToken: new MpassJwtVerifier({
          tokenUse: 'access',
          jwksUrl: config.accessTokenJwksUrl,
          issuer: config.accessTokenIssuer,
          clientId: config.audience,
          fetchJwks: async () => idpJwks,
        }),
      };
      const mcpTokenService = new MpassMcpTokenService(
        db as any,
        config,
        verifiers,
        accountService,
        userRepo,
        workspaceRepo,
        userSessionRepo,
        tokenService,
      );
      const sessionService = new SessionService(
        tokenService,
        userSessionRepo,
        environmentService as any,
        { get: () => undefined } as any,
        {
          disconnectOtherSessions: jest.fn(),
          disconnectSession: jest.fn(),
        } as any,
      );

      mpassSessionService = new MpassSessionService(
        environmentService as any,
        workspaceRepo,
        userRepo,
        userSessionRepo,
        tokenService,
        sessionService,
        accountService,
      );

      const stub = (provide: InjectionToken, useValue: unknown = {}) => ({
        provide,
        useValue,
      });
      const moduleRef = await Test.createTestingModule({
        controllers: [
          MpassMcpTokenController,
          UserController,
          SpaceController,
          LinkPreviewController,
          SessionController,
        ],
        providers: [
          JwtStrategy,
          JwtAuthGuard,
          McpMintSecretGuard,
          stub(EnvironmentService, environmentService),
          stub(MpassMcpTokenService, mcpTokenService),
          stub(UserRepo, userRepo),
          stub(WorkspaceRepo, workspaceRepo),
          stub(UserSessionRepo, userSessionRepo),
          stub(SessionService, sessionService),
          stub(SessionActivityService, { trackActivity: jest.fn() }),
          stub(UserService),
          stub(UserProfileService),
          stub(SpaceService, {
            createSpace: jest.fn(async () => ({ id: 'space-1' })),
          }),
          stub(SpaceMemberService),
          stub(SpaceMemberRepo),
          stub(SpaceAbilityFactory),
          stub(WorkspaceAbilityFactory, {
            createForUser: () => ({ cannot: () => false }),
          }),
          stub(SpaceRepo),
          stub(PagePermissionRepo),
          stub(LinkPreviewService, { getPreview: jest.fn(async () => null) }),
        ],
      })
        .overrideGuard(UserThrottlerGuard)
        .useValue({ canActivate: () => true })
        .compile();

      app = moduleRef.createNestApplication<NestFastifyApplication>(
        new FastifyAdapter(),
      );
      app
        .getHttpAdapter()
        .getInstance()
        .addHook('onRequest', async (request) => {
          (request.raw as any).workspace = workspace;
          (request.raw as any).workspaceId = workspace?.id;
        });
      await app.init();
      await app.getHttpAdapter().getInstance().ready();

      workspace = await db
        .insertInto('workspaces')
        .values({ name: `mcp-test-${randomUUID()}`, defaultRole: 'member' })
        .returningAll()
        .executeTakeFirstOrThrow();
      await db
        .insertInto('groups')
        .values({
          name: 'Everyone',
          isDefault: true,
          workspaceId: workspace.id,
        })
        .execute();
    });

    afterAll(async () => {
      await app?.close();
      await db?.destroy();
    });

    // The browser path with the headers oauth2-proxy sends when email capture is on.
    const edgeHeaders = (person: Person) => ({
      [MPASS_HEADERS.edgeSecret]: EDGE_SECRET,
      [MPASS_HEADERS.cognitoSub]: person.cognitoSub,
      [MPASS_HEADERS.email]: `${person.mpassId}.user@example.com`,
      [MPASS_HEADERS.preferredUsername]: person.mpassId,
      [MPASS_HEADERS.accessToken]: tokensFor(person).accessToken,
    });

    const browserSignIn = async (person: Person) => {
      const reply: any = { setCookie: jest.fn(), clearCookie: jest.fn() };
      reply.code = jest.fn(() => reply);
      reply.type = jest.fn(() => reply);
      reply.send = jest.fn(() => reply);
      await mpassSessionService.handle(
        {
          url: '/home',
          headers: edgeHeaders(person),
          cookies: {},
          raw: { workspace },
        } as any,
        reply,
      );
      return reply;
    };

    const linkedUser = async () => {
      const person = newPerson();
      const reply = await browserSignIn(person);
      expect(reply.setCookie).toHaveBeenCalled();
      const userId = await accountService.findLinkedUserId(
        person.mpassId,
        workspace.id,
      );
      return { person, user: await userRepo.findById(userId!, workspace.id) };
    };

    // A link as the code before mPass-id keying stored it: under X-Auth-Request-User, the Cognito sub.
    const legacyLinkedUser = async () => {
      const person = newPerson();
      const legacy: MpassIdentity = {
        mpassId: person.cognitoSub,
        cognitoSub: null,
        email: `${person.mpassId}.user@example.com`,
        preferredUsername: person.mpassId,
      };
      const resolution = await accountService.resolveUser(legacy, workspace, {
        linkByEmail: false,
      });
      return { person, user: (resolution as any).user };
    };

    const providerUserIdsOf = async (userId: string) =>
      (
        await db
          .selectFrom('authAccounts')
          .select('providerUserId')
          .where('userId', '=', userId)
          .execute()
      ).map((row) => row.providerUserId);

    const mintHeaders = (secret: string | null, accessToken: unknown) => ({
      ...(secret ? { [MCP_MINT_SECRET_HEADER]: secret } : {}),
      ...(typeof accessToken === 'string'
        ? { [MPASS_HEADERS.accessToken]: accessToken }
        : {}),
    });

    const mint = (
      { accessToken, ...body }: Record<string, unknown>,
      secret: string | null = MINT_SECRET,
    ) =>
      app.inject({
        method: 'POST',
        url: '/mpass/mcp/token',
        headers: mintHeaders(secret, accessToken),
        payload: body,
      });

    const mintFor = async (person: Person, scope?: string) => {
      const response = await mint({ ...tokensFor(person), scope });
      expect(response.statusCode).toBe(200);
      return response.json().access_token as string;
    };

    const call = (url: string, token: string, payload: unknown = {}) =>
      app.inject({
        method: 'POST',
        url,
        headers: { authorization: `Bearer ${token}` },
        payload: payload as any,
      });

    const countUsers = async () =>
      Number(
        (
          await db
            .selectFrom('users')
            .select((eb) => eb.fn.countAll().as('n'))
            .where('workspaceId', '=', workspace.id)
            .executeTakeFirstOrThrow()
        ).n,
      );

    const activeMcpSessions = (userId: string) =>
      db
        .selectFrom('userSessions')
        .selectAll()
        .where('userId', '=', userId)
        .where('revokedAt', 'is', null)
        .where('deviceName', '=', 'Docmost MCP')
        .execute();

    it('mints a bearer token for a linked mPass user', async () => {
      const { person, user } = await linkedUser();

      const response = await mint({
        ...tokensFor(person),
        scope: 'read write',
      });

      expect(response.statusCode).toBe(200);
      expect(response.headers['cache-control']).toBe('no-store');
      expect(response.json()).toMatchObject({
        token_type: 'Bearer',
        expires_in: 3600,
        scope: 'read write',
      });
      const sessions = await activeMcpSessions(user.id);
      expect(sessions).toHaveLength(1);
      expect(sessions[0].metadata).toEqual({ kind: 'mpass-mcp' });
      const lifetime = sessions[0].expiresAt.getTime() - Date.now();
      expect(lifetime).toBeGreaterThan(3500_000);
      expect(lifetime).toBeLessThanOrEqual(3600_000);
    });

    it('mints for the account a browser sign-in provisioned, keyed on the mPass id', async () => {
      const { person, user } = await linkedUser();

      const response = await mint(tokensFor(person));

      expect(response.statusCode).toBe(200);
      expect(await providerUserIdsOf(user.id)).toEqual([person.mpassId]);
      const claims = jwt.decode(response.json().access_token) as any;
      expect(claims.sub).toBe(user.id);
    });

    it('mints for a legacy account only after a browser sign-in relinks it', async () => {
      const { person, user } = await legacyLinkedUser();

      const before = await mint(tokensFor(person));
      expect(before.statusCode).toBe(403);
      expect(before.json().message).toBe(NOT_LINKED_MESSAGE);

      const usersBefore = await countUsers();
      await browserSignIn(person);

      expect(await countUsers()).toBe(usersBefore);
      expect(await providerUserIdsOf(user.id)).toEqual([person.mpassId]);
      const after = await mint(tokensFor(person));
      expect(after.statusCode).toBe(200);
      expect((jwt.decode(after.json().access_token) as any).sub).toBe(user.id);
    });

    it('grants read only when no scope is asked for', async () => {
      const { person } = await linkedUser();

      const response = await mint(tokensFor(person));

      expect(response.statusCode).toBe(200);
      expect(response.json().scope).toBe('read');
    });

    it.each(['id', 'access'] as const)(
      'never outlives the %s token it was minted from',
      async (kind) => {
        const { person, user } = await linkedUser();
        const exp = Math.floor(Date.now() / 1000) + 120;

        const response = await mint(tokensFor(person, { [kind]: { exp } }));

        expect(response.statusCode).toBe(200);
        expect(response.json().expires_in).toBeLessThanOrEqual(120);
        const [session] = await activeMcpSessions(user.id);
        expect(session.expiresAt.getTime()).toBeLessThanOrEqual(exp * 1000);
        const claims = jwt.decode(response.json().access_token) as any;
        expect(claims.exp).toBeLessThanOrEqual(exp);
      },
    );

    it('leaves one active MCP session after concurrent mints', async () => {
      const { person, user } = await linkedUser();

      const responses = await Promise.all(
        Array.from({ length: 5 }, () => mint(tokensFor(person))),
      );

      expect(responses.map((r) => r.statusCode)).toEqual([
        200, 200, 200, 200, 200,
      ]);
      expect(await activeMcpSessions(user.id)).toHaveLength(1);
    });

    it.each([
      ['missing', null],
      ['wrong', 'x'.repeat(40)],
    ])(
      'refuses a %s mint secret before reading the body',
      async (_, secret) => {
        const response = await mint({}, secret);

        expect(response.statusCode).toBe(401);
      },
    );

    const secondsFromNow = (seconds: number) =>
      Math.floor(Date.now() / 1000) + seconds;

    it.each<[string, TokenOverrides]>([
      [
        'an id_token with a foreign signature',
        { idKey: strangerKeys.privateKey },
      ],
      ['an id_token with a wrong issuer', { id: { iss: 'https://evil.test' } }],
      ['an id_token with a wrong audience', { id: { aud: 'other-client' } }],
      ['an expired id_token', { id: { exp: secondsFromNow(-120) } }],
      ['a not-yet-valid id_token', { id: { nbf: secondsFromNow(600) } }],
      ['an id_token that is not token_use id', { id: { token_use: 'access' } }],
      [
        'an id_token without the user claim',
        { id: { 'cognito:username': undefined } },
      ],
    ])('refuses %s with 401', async (_, overrides) => {
      const { person, user } = await linkedUser();

      const response = await mint(tokensFor(person, overrides));

      expect(response.statusCode).toBe(401);
      expect(response.json().message).toBe('invalid_id_token');
      expect(await activeMcpSessions(user.id)).toHaveLength(0);
    });

    it.each<[string, TokenOverrides, string]>([
      [
        'an access token with a foreign signature',
        { accessKey: strangerKeys.privateKey },
        'invalid_access_token',
      ],
      [
        'an access token from the id_token issuer',
        { access: { iss: ISSUER } },
        'invalid_access_token',
      ],
      [
        'an access token for another client',
        { access: { client_id: 'other-client' } },
        'invalid_access_token',
      ],
      [
        'an expired access token',
        { access: { exp: secondsFromNow(-120) } },
        'invalid_access_token',
      ],
      [
        'an access token that is not token_use access',
        { access: { token_use: 'id' } },
        'invalid_access_token',
      ],
      [
        'tokens for different subjects',
        { access: { sub: randomUUID() } },
        'token_subject_mismatch',
      ],
      [
        'an access token without a subject',
        { access: { sub: undefined } },
        'token_subject_mismatch',
      ],
    ])('refuses %s with 403', async (_, overrides, message) => {
      const { person, user } = await linkedUser();

      const response = await mint(tokensFor(person, overrides));

      expect(response.statusCode).toBe(403);
      expect(response.json().message).toBe(message);
      expect(await activeMcpSessions(user.id)).toHaveLength(0);
    });

    it('refuses the two tokens swapped between fields', async () => {
      const { person, user } = await linkedUser();
      const { idToken, accessToken } = tokensFor(person);

      const response = await mint({
        idToken: accessToken,
        accessToken: idToken,
      });

      expect(response.statusCode).toBe(401);
      expect(await activeMcpSessions(user.id)).toHaveLength(0);
    });

    it('refuses a mint without the access token header', async () => {
      const { person, user } = await linkedUser();

      const response = await mint({ idToken: tokensFor(person).idToken });

      expect(response.statusCode).toBe(403);
      expect(response.json().message).toBe('missing_access_token');
      expect(await activeMcpSessions(user.id)).toHaveLength(0);
    });

    it('refuses a blank access token header', async () => {
      const { person, user } = await linkedUser();

      const response = await mint({ ...tokensFor(person), accessToken: '   ' });

      expect(response.statusCode).toBe(403);
      expect(response.json().message).toBe('missing_access_token');
      expect(await activeMcpSessions(user.id)).toHaveLength(0);
    });

    it('refuses an access token header sent twice', async () => {
      const { person, user } = await linkedUser();
      const { idToken, accessToken } = tokensFor(person);

      const response = await app.inject({
        method: 'POST',
        url: '/mpass/mcp/token',
        headers: {
          [MCP_MINT_SECRET_HEADER]: MINT_SECRET,
          [MPASS_HEADERS.accessToken]: [accessToken, accessToken],
        },
        payload: { idToken },
      });

      expect(response.statusCode).toBe(403);
      expect(response.json().message).toBe('missing_access_token');
      expect(await activeMcpSessions(user.id)).toHaveLength(0);
    });

    it('refuses a mint that came through the public edge', async () => {
      const { person, user } = await linkedUser();
      const { idToken, accessToken } = tokensFor(person);

      const response = await app.inject({
        method: 'POST',
        url: '/mpass/mcp/token',
        headers: {
          [MCP_MINT_SECRET_HEADER]: MINT_SECRET,
          [MPASS_HEADERS.accessToken]: accessToken,
          [MPASS_HEADERS.edgeSecret]: 'x'.repeat(40),
        },
        payload: { idToken },
      });

      expect(response.statusCode).toBe(404);
      expect(await activeMcpSessions(user.id)).toHaveLength(0);
    });

    it('answers 401 for a bad id_token even without the access token header', async () => {
      const { person, user } = await linkedUser();
      const { idToken } = tokensFor(person, { idKey: strangerKeys.privateKey });

      const response = await mint({ idToken });

      expect(response.statusCode).toBe(401);
      expect(response.json().message).toBe('invalid_id_token');
      expect(await activeMcpSessions(user.id)).toHaveLength(0);
    });

    it('does not read the access token from the body', async () => {
      const { person, user } = await linkedUser();
      const { idToken, accessToken } = tokensFor(person);

      const response = await app.inject({
        method: 'POST',
        url: '/mpass/mcp/token',
        headers: { [MCP_MINT_SECRET_HEADER]: MINT_SECRET },
        payload: { idToken, accessToken },
      });

      expect(response.statusCode).toBe(403);
      expect(response.json().message).toBe('missing_access_token');
      expect(await activeMcpSessions(user.id)).toHaveLength(0);
    });

    it('refuses an unlinked mPass id without creating a user', async () => {
      const before = await countUsers();

      const response = await mint(tokensFor(newPerson()));

      expect(response.statusCode).toBe(403);
      expect(response.json().message).toBe(NOT_LINKED_MESSAGE);
      expect(await countUsers()).toBe(before);
    });

    it.each([
      ['a foreign corporate id', { 'custom:corporate_id': 'corp-2' }],
      ['an individual account', { 'custom:is_corporate': 'false' }],
      ['a missing corporate id', { 'custom:corporate_id': undefined }],
      [
        'missing corporate claims',
        { 'custom:is_corporate': undefined, 'custom:corporate_id': undefined },
      ],
    ])('refuses an access token with %s', async (_, claims) => {
      const { person, user } = await linkedUser();

      const response = await mint(tokensFor(person, { access: claims }));

      expect(response.statusCode).toBe(403);
      expect(await activeMcpSessions(user.id)).toHaveLength(0);
    });

    it('ignores corporate claims on the id_token', async () => {
      const { person, user } = await linkedUser();
      const corporateIdToken = {
        'custom:is_corporate': 'true',
        'custom:corporate_id': CORPORATE_ID,
      };
      const response = await mint(
        tokensFor(person, {
          id: corporateIdToken,
          access: { 'custom:corporate_id': 'corp-2' },
        }),
      );

      expect(response.statusCode).toBe(403);
      expect(await activeMcpSessions(user.id)).toHaveLength(0);
    });

    it('refuses an unknown scope', async () => {
      const { person } = await linkedUser();

      const response = await mint({ ...tokensFor(person), scope: 'admin' });

      expect(response.statusCode).toBe(400);
    });

    it('lets the token through a read-scoped route', async () => {
      const { person, user } = await linkedUser();
      const token = await mintFor(person);

      const response = await call('/users/me', token);

      expect(response.statusCode).toBe(200);
      expect(response.json().user.id).toBe(user.id);
    });

    it('refuses the token on a route without an OAuth scope', async () => {
      const { person } = await linkedUser();
      const token = await mintFor(person);

      const response = await call('/sessions', token);

      expect(response.statusCode).toBe(403);
    });

    it('refuses the token on a session-only route', async () => {
      const { person } = await linkedUser();
      const token = await mintFor(person);

      const response = await call('/links/preview', token, {
        url: 'https://example.com',
      });

      expect(response.statusCode).toBe(403);
      expect(response.json().message).toBe(
        'This action requires an interactive user session',
      );
    });

    it('enforces the write scope', async () => {
      const { person } = await linkedUser();
      const readOnly = await mintFor(person, 'read');

      const refused = await call('/spaces/create', readOnly, { name: 'x' });
      const readAllowed = await call('/users/me', readOnly);
      const readWrite = await mintFor(person, 'read write');
      const allowed = await call('/spaces/create', readWrite, { name: 'x' });

      expect(refused.statusCode).toBe(403);
      expect(refused.json().message).toBe('insufficient_scope');
      expect(readAllowed.statusCode).toBe(200);
      expect(allowed.statusCode).toBe(200);
    });

    it('revokes the previous MCP token on a new mint', async () => {
      const { person, user } = await linkedUser();
      const first = await mintFor(person);
      const second = await mintFor(person);

      expect((await call('/users/me', first)).statusCode).toBe(401);
      expect((await call('/users/me', second)).statusCode).toBe(200);
      expect(await activeMcpSessions(user.id)).toHaveLength(1);
    });

    it('keeps the browser session when a token is minted', async () => {
      const { person, user } = await linkedUser();
      const browser = await userSessionRepo.insertSession({
        userId: user.id,
        workspaceId: workspace.id,
        deviceName: 'Chrome on macOS',
        expiresAt: new Date(Date.now() + 86_400_000),
      });

      await mintFor(person);

      expect(await userSessionRepo.findActiveById(browser.id)).toBeDefined();
    });

    it('dies with logout everywhere from a browser session', async () => {
      const { person, user } = await linkedUser();
      const mcpToken = await mintFor(person);
      const browser = await userSessionRepo.insertSession({
        userId: user.id,
        workspaceId: workspace.id,
        deviceName: 'Chrome on macOS',
        expiresAt: new Date(Date.now() + 86_400_000),
      });
      const browserToken = await tokenService.generateAccessToken(
        user,
        browser.id,
      );

      const revokeAll = await call('/sessions/revoke-all', browserToken);

      expect(revokeAll.statusCode).toBe(200);
      expect((await call('/users/me', mcpToken)).statusCode).toBe(401);
    });

    it('stops working once the user is deactivated', async () => {
      const { person, user } = await linkedUser();
      const token = await mintFor(person);

      await db
        .updateTable('users')
        .set({ deactivatedAt: new Date() })
        .where('id', '=', user.id)
        .execute();

      expect((await call('/users/me', token)).statusCode).toBe(401);
      expect((await mint(tokensFor(person))).statusCode).toBe(403);
    });

    it('is not accepted where a browser session token is expected', async () => {
      const { person } = await linkedUser();
      const token = await mintFor(person);

      await expect(tokenService.verifyJwt(token, 'access')).rejects.toThrow(
        'Token type does not match',
      );
    });
  },
);
