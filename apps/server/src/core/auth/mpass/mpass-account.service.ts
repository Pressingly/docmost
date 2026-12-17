import { Inject, Injectable, Logger } from '@nestjs/common';
import { InjectKysely } from 'nestjs-kysely';
import { sql } from 'kysely';
import { randomBytes } from 'node:crypto';
import { KyselyDB, KyselyTransaction } from '@docmost/db/types/kysely.types';
import { executeTx } from '@docmost/db/utils';
import { UserRepo } from '@docmost/db/repos/user/user.repo';
import { GroupUserRepo } from '@docmost/db/repos/group/group-user.repo';
import { User, Workspace } from '@docmost/db/types/entity.types';
import { UserRole } from '../../../common/helpers/types/permission';
import { isUserDisabled } from '../../../common/helpers';
import { AuditEvent, AuditResource } from '../../../common/events/audit-events';
import {
  AUDIT_SERVICE,
  IAuditService,
} from '../../../integrations/audit/audit.service';
import {
  getWorkspaceDefaultLocale,
  getWorkspaceDefaultPageEditMode,
} from '../../workspace/workspace.util';
import {
  deriveDisplayName,
  hasMemberIdAsName,
  isPlaceholderEmail,
  MPASS_PROVIDER_NAME,
  MPASS_PROVIDER_TYPE,
  MpassIdentity,
} from './mpass-identity';

export type MpassRefusalReason =
  | 'missing-email'
  | 'placeholder-email'
  | 'inactive'
  | 'email-belongs-to-existing-user'
  | 'privileged-account'
  | 'email-linked-to-other-identity';

export interface MpassLinkPolicy {
  linkByEmail: boolean;
}

const PRIVILEGED_ROLES: ReadonlySet<string> = new Set([
  UserRole.OWNER,
  UserRole.ADMIN,
]);

export type MpassResolution =
  | { kind: 'user'; user: User; created: boolean }
  | { kind: 'refused'; reason: MpassRefusalReason };

@Injectable()
export class MpassAccountService {
  private readonly logger = new Logger(MpassAccountService.name);

  constructor(
    @InjectKysely() private readonly db: KyselyDB,
    private readonly userRepo: UserRepo,
    private readonly groupUserRepo: GroupUserRepo,
    @Inject(AUDIT_SERVICE) private readonly auditService: IAuditService,
  ) {}

  async findLinkedUserId(
    mpassId: string,
    workspaceId: string,
    trx?: KyselyTransaction,
  ): Promise<string | null> {
    const [row] = await this.findAccounts([mpassId], workspaceId, trx);
    return row?.userId ?? null;
  }

  // Read-only and one statement, so a relink committing in between cannot hide both keys.
  async findLinkedOrLegacyUserId(
    identity: MpassIdentity,
    workspaceId: string,
  ): Promise<string | null> {
    const legacyKey = legacyKeyOf(identity);
    const keys = legacyKey ? [identity.mpassId, legacyKey] : [identity.mpassId];
    const rows = await this.findAccounts(keys, workspaceId);
    const linked =
      rows.find((row) => row.providerUserId === identity.mpassId) ?? rows[0];
    return linked?.userId ?? null;
  }

  private findAccounts(
    providerUserIds: string[],
    workspaceId: string,
    trx?: KyselyTransaction,
  ) {
    return (trx ?? this.db)
      .selectFrom('authAccounts')
      .innerJoin(
        'authProviders',
        'authProviders.id',
        'authAccounts.authProviderId',
      )
      .select(['authAccounts.userId', 'authAccounts.providerUserId'])
      .where('authAccounts.providerUserId', 'in', providerUserIds)
      .where('authAccounts.workspaceId', '=', workspaceId)
      .where('authProviders.workspaceId', '=', workspaceId)
      .where('authProviders.name', '=', MPASS_PROVIDER_NAME)
      .where('authProviders.type', '=', MPASS_PROVIDER_TYPE)
      .execute();
  }

  async resolveUser(
    identity: MpassIdentity,
    workspace: Workspace,
    policy: MpassLinkPolicy,
  ): Promise<MpassResolution> {
    const resolution = await executeTx(this.db, async (trx) => {
      await this.lockProvisioning(trx, workspace.id);
      const providerId = await this.ensureProvider(trx, workspace.id);

      const linkedUserId =
        (await this.findLinkedUserId(identity.mpassId, workspace.id, trx)) ??
        (await this.relinkLegacyAccount(
          trx,
          identity,
          providerId,
          workspace.id,
        ));
      if (linkedUserId) {
        return this.resolveLinked(trx, linkedUserId, workspace.id, identity);
      }

      if (!identity.email) {
        return refuse('missing-email');
      }
      if (isPlaceholderEmail(identity.email)) {
        return refuse('placeholder-email');
      }

      const existing = await this.userRepo.findByEmail(
        identity.email,
        workspace.id,
        { trx },
      );
      if (existing) {
        return this.linkExisting(trx, existing, providerId, identity, policy);
      }

      const user = await this.createMember(trx, identity, workspace);
      await this.insertAccount(
        trx,
        user.id,
        providerId,
        identity.mpassId,
        workspace.id,
      );
      return { kind: 'user', user, created: true } as MpassResolution;
    });

    this.logResolution(identity.mpassId, resolution);
    return resolution;
  }

  private async lockProvisioning(trx: KyselyTransaction, workspaceId: string) {
    const key = `mpass-provision:${workspaceId}`;
    await sql`select pg_advisory_xact_lock(hashtextextended(${key}, 0))`.execute(
      trx,
    );
  }

  // Links made before accounts were keyed on the mPass id hold the Cognito sub; the same request vouches for both.
  private async relinkLegacyAccount(
    trx: KyselyTransaction,
    identity: MpassIdentity,
    providerId: string,
    workspaceId: string,
  ): Promise<string | null> {
    const legacyKey = legacyKeyOf(identity);
    if (!legacyKey) return null;
    const relinked = await trx
      .updateTable('authAccounts')
      .set({ providerUserId: identity.mpassId, updatedAt: new Date() })
      .where('providerUserId', '=', legacyKey)
      .where('authProviderId', '=', providerId)
      .where('workspaceId', '=', workspaceId)
      .returning('userId')
      .executeTakeFirst();
    if (!relinked) return null;
    this.logger.log(
      `mPass account relinked for user ${relinked.userId}: sub ${legacyKey} -> mPass id ${identity.mpassId}`,
    );
    return relinked.userId;
  }

  private async ensureProvider(
    trx: KyselyTransaction,
    workspaceId: string,
  ): Promise<string> {
    const existing = await trx
      .selectFrom('authProviders')
      .select('id')
      .where('workspaceId', '=', workspaceId)
      .where('name', '=', MPASS_PROVIDER_NAME)
      .where('type', '=', MPASS_PROVIDER_TYPE)
      .executeTakeFirst();
    if (existing) return existing.id;

    // Disabled on purpose: enabled providers are listed as login buttons and count towards enforceSso.
    const created = await trx
      .insertInto('authProviders')
      .values({
        name: MPASS_PROVIDER_NAME,
        type: MPASS_PROVIDER_TYPE,
        isEnabled: false,
        allowSignup: true,
        workspaceId,
      })
      .returning('id')
      .executeTakeFirstOrThrow();
    return created.id;
  }

  // The mPass id is the identity; the email is an unverified label, never followed, replaced only while a migration placeholder.
  private async resolveLinked(
    trx: KyselyTransaction,
    userId: string,
    workspaceId: string,
    identity: MpassIdentity,
  ): Promise<MpassResolution> {
    const user = await this.userRepo.findById(userId, workspaceId, { trx });
    if (!user || isUserDisabled(user)) return refuse('inactive');
    const named = await this.replaceMemberIdName(trx, user, identity);
    const addressed = await this.replacePlaceholderEmail(trx, named, identity);
    return { kind: 'user', user: addressed, created: false };
  }

  // Trusts the header email exactly as createMember does, and only for accounts a migration pre-provisioned.
  private async replacePlaceholderEmail(
    trx: KyselyTransaction,
    user: User,
    identity: MpassIdentity,
  ): Promise<User> {
    if (!isPlaceholderEmail(user.email)) return user;
    if (!identity.email || isPlaceholderEmail(identity.email)) return user;
    const email = identity.email.toLowerCase();
    const holder = await this.userRepo.findByEmail(email, user.workspaceId, {
      trx,
    });
    if (holder) {
      this.logger.warn(
        `mPass kept the placeholder email of user ${user.id} (mPass id ${identity.mpassId}): another user ${holder.id} holds the mPass email`,
      );
      return user;
    }
    await this.userRepo.updateUser({ email }, user.id, user.workspaceId, trx);
    this.auditService.log({
      event: AuditEvent.USER_UPDATED,
      resourceType: AuditResource.USER,
      resourceId: user.id,
      changes: {
        before: { placeholderEmail: true },
        after: { placeholderEmail: false },
      },
      metadata: { source: 'mpass' },
    });
    return { ...user, email };
  }

  // Accounts created before member ids were filtered carry the id as their name; a name the user chose is left alone.
  private async replaceMemberIdName(
    trx: KyselyTransaction,
    user: User,
    identity: MpassIdentity,
  ): Promise<User> {
    if (!identity.email || !hasMemberIdAsName(user.name, identity)) return user;
    const name = deriveDisplayName(identity);
    if (name === user.name) return user;
    await this.userRepo.updateUser({ name }, user.id, user.workspaceId, trx);
    this.auditService.log({
      event: AuditEvent.USER_UPDATED,
      resourceType: AuditResource.USER,
      resourceId: user.id,
      changes: { before: { name: user.name }, after: { name } },
      metadata: { source: 'mpass' },
    });
    return { ...user, name };
  }

  // Email headers are not proof of ownership (unverified emails pass the edge), so linking is opt-in.
  private async linkExisting(
    trx: KyselyTransaction,
    user: User,
    providerId: string,
    identity: MpassIdentity,
    policy: MpassLinkPolicy,
  ): Promise<MpassResolution> {
    if (!policy.linkByEmail) return refuse('email-belongs-to-existing-user');
    if (isUserDisabled(user)) return refuse('inactive');
    if (PRIVILEGED_ROLES.has(user.role)) return refuse('privileged-account');

    const priorLink = await trx
      .selectFrom('authAccounts')
      .select('providerUserId')
      .where('userId', '=', user.id)
      .where('authProviderId', '=', providerId)
      .executeTakeFirst();
    if (priorLink) return refuse('email-linked-to-other-identity');

    await this.insertAccount(
      trx,
      user.id,
      providerId,
      identity.mpassId,
      user.workspaceId,
    );
    return { kind: 'user', user, created: false };
  }

  private async createMember(
    trx: KyselyTransaction,
    identity: MpassIdentity,
    workspace: Workspace,
  ): Promise<User> {
    const user = await this.userRepo.insertUser(
      {
        name: deriveDisplayName(identity),
        email: identity.email,
        password: randomBytes(32).toString('base64url'),
        hasGeneratedPassword: true,
        emailVerifiedAt: new Date(),
        role: UserRole.MEMBER,
        workspaceId: workspace.id,
      },
      trx,
      {
        pageEditMode: getWorkspaceDefaultPageEditMode(workspace),
        locale: getWorkspaceDefaultLocale(workspace),
      },
    );
    await this.groupUserRepo.addUserToDefaultGroup(user.id, workspace.id, trx);

    this.auditService.log({
      event: AuditEvent.USER_CREATED,
      resourceType: AuditResource.USER,
      resourceId: user.id,
      changes: { after: { name: user.name, role: user.role } },
      metadata: { source: 'mpass' },
    });
    return user;
  }

  private async insertAccount(
    trx: KyselyTransaction,
    userId: string,
    providerId: string,
    mpassId: string,
    workspaceId: string,
  ) {
    await trx
      .insertInto('authAccounts')
      .values({
        userId,
        providerUserId: mpassId,
        authProviderId: providerId,
        workspaceId,
      })
      .execute();
  }

  private logResolution(mpassId: string, resolution: MpassResolution) {
    if (resolution.kind === 'user' && resolution.created) {
      this.logger.log(
        `mPass created user ${resolution.user.id} for mPass id ${mpassId}`,
      );
    }
  }
}

function legacyKeyOf(identity: MpassIdentity): string | null {
  const { cognitoSub, mpassId } = identity;
  return cognitoSub && cognitoSub !== mpassId ? cognitoSub : null;
}

function refuse(reason: MpassRefusalReason): MpassResolution {
  return { kind: 'refused', reason };
}
