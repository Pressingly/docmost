import { CamelCasePlugin, Kysely } from 'kysely';
import { PostgresJSDialect } from 'kysely-postgres-js';
import postgres = require('postgres');
import { randomInt, randomUUID } from 'node:crypto';
import type { DbInterface } from '@docmost/db/types/db.interface';
import { UserRepo } from '@docmost/db/repos/user/user.repo';
import { GroupRepo } from '@docmost/db/repos/group/group.repo';
import { GroupUserRepo } from '@docmost/db/repos/group/group-user.repo';
import { MpassAccountService } from './mpass-account.service';
import { MpassIdentity } from './mpass-identity';
import { AuditEvent } from '../../../common/events/audit-events';

const databaseUrl = process.env.MPASS_TEST_DATABASE_URL;

(databaseUrl ? describe : describe.skip)(
  'MpassAccountService in PostgreSQL',
  () => {
    let db: Kysely<DbInterface>;
    let service: MpassAccountService;
    let userRepo: UserRepo;
    const auditService = { log: jest.fn() };

    beforeAll(() => {
      db = new Kysely<DbInterface>({
        dialect: new PostgresJSDialect({
          postgres: postgres(databaseUrl, { max: 5 }),
        }),
        plugins: [new CamelCasePlugin()],
      });
      userRepo = new UserRepo(db as any);
      const groupRepo = new GroupRepo(db as any);
      const groupUserRepo = new GroupUserRepo(db as any, groupRepo, userRepo);
      service = new MpassAccountService(
        db as any,
        userRepo,
        groupUserRepo,
        auditService as any,
      );
    });

    afterAll(async () => {
      await db.destroy();
    });

    const newWorkspace = async () => {
      const workspace = await db
        .insertInto('workspaces')
        .values({ name: `mpass-test-${randomUUID()}`, defaultRole: 'admin' })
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
      return workspace as any;
    };

    const newMpassId = () => `9${randomInt(10 ** 9, 10 ** 10)}`;

    // What the code before mPass-id keying stored: X-Auth-Request-User, the Cognito sub.
    const legacyLink = async (who: MpassIdentity, workspace: any) => {
      const result = await resolve(
        { ...who, mpassId: who.cognitoSub!, cognitoSub: null },
        workspace,
      );
      return (result as any).user;
    };

    const identity = (
      overrides: Partial<MpassIdentity> = {},
    ): MpassIdentity => ({
      mpassId: newMpassId(),
      cognitoSub: randomUUID(),
      email: `${randomUUID()}@example.com`,
      preferredUsername: 'jane',
      ...overrides,
    });

    const localUser = (
      workspaceId: string,
      email: string,
      role: 'owner' | 'admin' | 'member' = 'member',
    ) =>
      userRepo.insertUser({
        name: 'Local',
        email,
        password: 'local-password-123',
        workspaceId,
        role,
      });

    const LINK_OFF = { linkByEmail: false };
    const LINK_ON = { linkByEmail: true };
    const resolve = (who: MpassIdentity, workspace: any, policy = LINK_OFF) =>
      service.resolveUser(who, workspace, policy);

    const accountsFor = (workspaceId: string) =>
      db
        .selectFrom('authAccounts')
        .selectAll()
        .where('workspaceId', '=', workspaceId)
        .execute();

    it('creates a Member on first sign-in and reuses it afterwards', async () => {
      const workspace = await newWorkspace();
      const who = identity();

      const first = await resolve(who, workspace);
      const second = await resolve(who, workspace);

      expect(first).toMatchObject({ kind: 'user', created: true });
      expect(second).toMatchObject({ kind: 'user', created: false });
      const user = (first as any).user;
      expect((second as any).user.id).toBe(user.id);
      expect(user.role).toBe('member');
      expect(user.name).toBe('jane');
      expect(await service.findLinkedUserId(who.mpassId, workspace.id)).toBe(
        user.id,
      );

      const providers = await db
        .selectFrom('authProviders')
        .selectAll()
        .where('workspaceId', '=', workspace.id)
        .execute();
      expect(providers).toHaveLength(1);
      expect(providers[0]).toMatchObject({ name: 'mPass', isEnabled: false });

      const groupMembership = await db
        .selectFrom('groupUsers')
        .select('userId')
        .where('userId', '=', user.id)
        .execute();
      expect(groupMembership).toHaveLength(1);
    });

    it('refuses an unlinked identity whose email belongs to an existing user by default', async () => {
      const workspace = await newWorkspace();
      await localUser(workspace.id, 'member@example.com');

      expect(
        await resolve(identity({ email: 'member@example.com' }), workspace),
      ).toEqual({ kind: 'refused', reason: 'email-belongs-to-existing-user' });
      expect(await accountsFor(workspace.id)).toHaveLength(0);
    });

    it('links an existing Member by email when linking is enabled', async () => {
      const workspace = await newWorkspace();
      const local = await localUser(workspace.id, 'member@example.com');

      const result = await resolve(
        identity({ email: 'member@example.com' }),
        workspace,
        LINK_ON,
      );

      expect(result).toMatchObject({ kind: 'user', created: false });
      expect((result as any).user.id).toBe(local.id);
    });

    it.each(['owner', 'admin'] as const)(
      'never links to an existing %s, even with linking enabled',
      async (role) => {
        const workspace = await newWorkspace();
        await localUser(workspace.id, 'boss@example.com', role);

        expect(
          await resolve(
            identity({ email: 'boss@example.com' }),
            workspace,
            LINK_ON,
          ),
        ).toEqual({ kind: 'refused', reason: 'privileged-account' });
        expect(await accountsFor(workspace.id)).toHaveLength(0);
      },
    );

    it('refuses a second identity claiming an already linked email', async () => {
      const workspace = await newWorkspace();
      const email = 'shared@example.com';
      await resolve(identity({ email }), workspace);

      expect(await resolve(identity({ email }), workspace)).toEqual({
        kind: 'refused',
        reason: 'email-belongs-to-existing-user',
      });
      expect(await resolve(identity({ email }), workspace, LINK_ON)).toEqual({
        kind: 'refused',
        reason: 'email-linked-to-other-identity',
      });
      expect(await accountsFor(workspace.id)).toHaveLength(1);
    });

    it('keeps the stored email when the mPass email changes', async () => {
      const workspace = await newWorkspace();
      const who = identity({ email: 'old@example.com' });
      const { user } = (await resolve(who, workspace)) as any;

      const result = await resolve(
        { ...who, email: 'new@example.com' },
        workspace,
      );

      expect((result as any).user.id).toBe(user.id);
      const stored = await userRepo.findById(user.id, workspace.id);
      expect(stored.email).toBe('old@example.com');
      expect(
        await userRepo.findByEmail('new@example.com', workspace.id),
      ).toBeUndefined();
    });

    it('names a new Member from the email when the username is an mPass member id', async () => {
      const workspace = await newWorkspace();
      const who = identity({
        email: 'jane.doe@example.com',
        preferredUsername: '1020010000027870',
      });

      const { user } = (await resolve(who, workspace)) as any;

      expect(user.name).toBe('jane.doe');
    });

    it('replaces a stored member-id name on the next sign-in', async () => {
      const workspace = await newWorkspace();
      const who = identity({
        email: 'jane.doe@example.com',
        preferredUsername: '1020010000027870',
      });
      const { user } = (await resolve(who, workspace)) as any;
      await userRepo.updateUser(
        { name: '1020010000027870' },
        user.id,
        workspace.id,
      );

      const result = (await resolve(who, workspace)) as any;

      expect(result.user.name).toBe('jane.doe');
      const stored = await userRepo.findById(user.id, workspace.id);
      expect(stored.name).toBe('jane.doe');
    });

    it('leaves a member-id name alone when the email gives the same name', async () => {
      const workspace = await newWorkspace();
      const who = identity({
        email: '1020010000027870@example.com',
        preferredUsername: '1020010000027870',
      });
      const { user } = (await resolve(who, workspace)) as any;
      const before = await userRepo.findById(user.id, workspace.id);
      auditService.log.mockClear();

      const result = (await resolve(who, workspace)) as any;

      expect(result.user.name).toBe('1020010000027870');
      const stored = await userRepo.findById(user.id, workspace.id);
      expect(stored.updatedAt).toEqual(before.updatedAt);
      const renames = auditService.log.mock.calls.filter(
        ([entry]) => entry.event === AuditEvent.USER_UPDATED,
      );
      expect(renames).toHaveLength(0);
    });

    it('keeps a name the user chose on later sign-ins', async () => {
      const workspace = await newWorkspace();
      const who = identity({ preferredUsername: '1020010000027870' });
      const { user } = (await resolve(who, workspace)) as any;
      await userRepo.updateUser({ name: 'Jane Doe' }, user.id, workspace.id);

      const result = (await resolve(who, workspace)) as any;

      expect(result.user.name).toBe('Jane Doe');
    });

    describe('placeholder emails from a migration', () => {
      const placeholderFor = (mpassId: string) =>
        `${mpassId}@placeholder.invalid`;

      const preProvision = async (who: MpassIdentity, workspace: any) => {
        const { user } = (await resolve(who, workspace)) as any;
        await userRepo.updateUser(
          { email: placeholderFor(who.mpassId) },
          user.id,
          workspace.id,
        );
        auditService.log.mockClear();
        return user;
      };

      const userUpdates = () =>
        auditService.log.mock.calls.filter(
          ([entry]) => entry.event === AuditEvent.USER_UPDATED,
        );

      const storedEmail = async (userId: string, workspaceId: string) =>
        (await userRepo.findById(userId, workspaceId)).email;

      it('swaps the placeholder for the mPass email on sign-in', async () => {
        const workspace = await newWorkspace();
        const who = identity({ email: 'jane.doe@example.com' });
        const user = await preProvision(who, workspace);

        const result = (await resolve(who, workspace)) as any;

        expect(result.user.email).toBe('jane.doe@example.com');
        expect(await storedEmail(user.id, workspace.id)).toBe(
          'jane.doe@example.com',
        );
        expect(userUpdates()).toEqual([
          [
            {
              event: AuditEvent.USER_UPDATED,
              resourceType: 'user',
              resourceId: user.id,
              changes: {
                before: { placeholderEmail: true },
                after: { placeholderEmail: false },
              },
              metadata: { source: 'mpass' },
            },
          ],
        ]);
      });

      it('keeps the placeholder and warns without the email when another user holds it', async () => {
        const workspace = await newWorkspace();
        const who = identity({ email: 'taken@example.com' });
        const user = await preProvision(who, workspace);
        const holder = await localUser(workspace.id, 'taken@example.com');
        await db
          .updateTable('users')
          .set({ email: 'Taken@Example.com' })
          .where('id', '=', holder.id)
          .execute();
        const warn = jest.spyOn((service as any).logger, 'warn');

        const result = (await resolve(who, workspace)) as any;

        expect(result.user.email).toBe(placeholderFor(who.mpassId));
        expect(await storedEmail(user.id, workspace.id)).toBe(
          placeholderFor(who.mpassId),
        );
        expect(warn).toHaveBeenCalledWith(
          `mPass kept the placeholder email of user ${user.id} (mPass id ${who.mpassId}): another user ${holder.id} holds the mPass email`,
        );
        expect(warn.mock.calls.flat().join(' ')).not.toMatch(/taken@/i);
        expect(userUpdates()).toHaveLength(0);
        warn.mockRestore();
      });

      it('leaves a non-placeholder email alone', async () => {
        const workspace = await newWorkspace();
        const who = identity({ email: 'old@example.com' });
        const { user } = (await resolve(who, workspace)) as any;
        auditService.log.mockClear();

        const result = (await resolve(
          { ...who, email: 'new@example.com' },
          workspace,
        )) as any;

        expect(result.user.email).toBe('old@example.com');
        expect(await storedEmail(user.id, workspace.id)).toBe(
          'old@example.com',
        );
        expect(userUpdates()).toHaveLength(0);
      });

      it('keeps the placeholder when the mPass email is missing', async () => {
        const workspace = await newWorkspace();
        const who = identity();
        const user = await preProvision(who, workspace);

        const result = (await resolve(
          { ...who, email: null },
          workspace,
        )) as any;

        expect(result.user.email).toBe(placeholderFor(who.mpassId));
        expect(await storedEmail(user.id, workspace.id)).toBe(
          placeholderFor(who.mpassId),
        );
        expect(userUpdates()).toHaveLength(0);
      });

      it('keeps the placeholder when the mPass email is itself a placeholder', async () => {
        const workspace = await newWorkspace();
        const who = identity();
        const user = await preProvision(who, workspace);

        const result = (await resolve(
          { ...who, email: 'someone@PLACEHOLDER.invalid' },
          workspace,
        )) as any;

        expect(result.user.email).toBe(placeholderFor(who.mpassId));
        expect(await storedEmail(user.id, workspace.id)).toBe(
          placeholderFor(who.mpassId),
        );
        expect(userUpdates()).toHaveLength(0);
      });

      it('refuses an unlinked identity whose email is a placeholder', async () => {
        const workspace = await newWorkspace();
        const who = identity();

        const result = await resolve(
          { ...who, email: placeholderFor(who.mpassId) },
          workspace,
          LINK_ON,
        );

        expect(result).toEqual({
          kind: 'refused',
          reason: 'placeholder-email',
        });
        const users = await db
          .selectFrom('users')
          .select('id')
          .where('workspaceId', '=', workspace.id)
          .execute();
        expect(users).toHaveLength(0);
        expect(await accountsFor(workspace.id)).toHaveLength(0);
      });

      it('never links an unlinked placeholder user by its placeholder email', async () => {
        const workspace = await newWorkspace();
        const who = identity();
        await localUser(workspace.id, placeholderFor(who.mpassId));

        const result = await resolve(
          { ...who, email: placeholderFor(who.mpassId) },
          workspace,
          LINK_ON,
        );

        expect(result).toEqual({
          kind: 'refused',
          reason: 'placeholder-email',
        });
        expect(await accountsFor(workspace.id)).toHaveLength(0);
      });

      it('replaces a member-id name and the placeholder in one sign-in', async () => {
        const workspace = await newWorkspace();
        const who = identity({
          email: 'jane.doe@example.com',
          preferredUsername: '1020010000027870',
        });
        const user = await preProvision(who, workspace);
        await userRepo.updateUser(
          { name: '1020010000027870' },
          user.id,
          workspace.id,
        );

        const result = (await resolve(who, workspace)) as any;

        expect(result.user).toMatchObject({
          name: 'jane.doe',
          email: 'jane.doe@example.com',
        });
        const stored = await userRepo.findById(user.id, workspace.id);
        expect(stored).toMatchObject({
          name: 'jane.doe',
          email: 'jane.doe@example.com',
        });
        expect(userUpdates()).toHaveLength(2);
      });
    });

    it('refuses an unknown identity without an email but accepts a linked one', async () => {
      const workspace = await newWorkspace();
      const who = identity();
      await resolve(who, workspace);

      expect(await resolve(identity({ email: null }), workspace)).toEqual({
        kind: 'refused',
        reason: 'missing-email',
      });
      expect(await resolve({ ...who, email: null }, workspace)).toMatchObject({
        kind: 'user',
      });
    });

    it('refuses a deactivated user', async () => {
      const workspace = await newWorkspace();
      const local = await localUser(workspace.id, 'gone@example.com');
      await db
        .updateTable('users')
        .set({ deactivatedAt: new Date() })
        .where('id', '=', local.id)
        .execute();

      expect(
        await resolve(
          identity({ email: 'gone@example.com' }),
          workspace,
          LINK_ON,
        ),
      ).toEqual({ kind: 'refused', reason: 'inactive' });
    });

    describe('relinking accounts stored under the Cognito sub', () => {
      it('moves the link to the mPass id on the next sign-in, without a second account', async () => {
        const workspace = await newWorkspace();
        const who = identity();
        const legacyUser = await legacyLink(who, workspace);
        const log = jest.spyOn((service as any).logger, 'log');

        const result = await resolve(who, workspace);

        expect(result).toMatchObject({
          kind: 'user',
          created: false,
          user: { id: legacyUser.id },
        });
        const accounts = await accountsFor(workspace.id);
        expect(accounts).toHaveLength(1);
        expect(accounts[0].providerUserId).toBe(who.mpassId);
        expect(log).toHaveBeenCalledWith(
          `mPass account relinked for user ${legacyUser.id}: sub ${who.cognitoSub} -> mPass id ${who.mpassId}`,
        );
        const users = await db
          .selectFrom('users')
          .select('id')
          .where('workspaceId', '=', workspace.id)
          .execute();
        expect(users).toHaveLength(1);
      });

      it('finds the account by the mPass id once relinked', async () => {
        const workspace = await newWorkspace();
        const who = identity();
        const legacyUser = await legacyLink(who, workspace);
        await resolve(who, workspace);

        const again = await resolve({ ...who, cognitoSub: null }, workspace);

        expect(again).toMatchObject({
          kind: 'user',
          user: { id: legacyUser.id },
        });
        expect(
          await service.findLinkedUserId(who.cognitoSub!, workspace.id),
        ).toBeNull();
      });

      it('never relinks without a Cognito sub, and never by email', async () => {
        const workspace = await newWorkspace();
        const who = identity();
        await legacyLink(who, workspace);

        const result = await resolve({ ...who, cognitoSub: null }, workspace);

        expect(result).toEqual({
          kind: 'refused',
          reason: 'email-belongs-to-existing-user',
        });
        const accounts = await accountsFor(workspace.id);
        expect(accounts.map((a) => a.providerUserId)).toEqual([who.cognitoSub]);
      });

      it('never relinks an account from another workspace', async () => {
        const home = await newWorkspace();
        const other = await newWorkspace();
        const who = identity();
        await legacyLink(who, home);

        const result = await resolve(who, other);

        expect(result).toMatchObject({ kind: 'user', created: true });
        expect((await accountsFor(home.id))[0].providerUserId).toBe(
          who.cognitoSub,
        );
      });

      it('reads a legacy link without rewriting it', async () => {
        const workspace = await newWorkspace();
        const who = identity();
        const legacyUser = await legacyLink(who, workspace);

        expect(await service.findLinkedOrLegacyUserId(who, workspace.id)).toBe(
          legacyUser.id,
        );
        expect((await accountsFor(workspace.id))[0].providerUserId).toBe(
          who.cognitoSub,
        );
      });

      it('prefers the mPass-id link over a legacy one', async () => {
        const workspace = await newWorkspace();
        const who = identity();
        const current = (
          (await resolve({ ...who, cognitoSub: null }, workspace)) as any
        ).user;
        await legacyLink(
          { ...identity(), cognitoSub: who.cognitoSub },
          workspace,
        );

        expect(await service.findLinkedOrLegacyUserId(who, workspace.id)).toBe(
          current.id,
        );
      });

      it('relinks once under concurrent sign-ins', async () => {
        const workspace = await newWorkspace();
        const who = identity();
        const legacyUser = await legacyLink(who, workspace);

        const results = await Promise.all(
          Array.from({ length: 5 }, () => resolve(who, workspace)),
        );

        expect(new Set(results.map((r: any) => r.user.id))).toEqual(
          new Set([legacyUser.id]),
        );
        const accounts = await accountsFor(workspace.id);
        expect(accounts).toHaveLength(1);
        expect(accounts[0].providerUserId).toBe(who.mpassId);
      });
    });

    it('provisions once under concurrent first requests', async () => {
      const workspace = await newWorkspace();
      const who = identity();

      const results = await Promise.all(
        Array.from({ length: 5 }, () => resolve(who, workspace)),
      );

      const userIds = new Set(results.map((r: any) => r.user.id));
      expect(userIds.size).toBe(1);
      expect(await accountsFor(workspace.id)).toHaveLength(1);
    });
  },
);
