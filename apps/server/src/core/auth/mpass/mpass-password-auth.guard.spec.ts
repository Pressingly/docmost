import 'reflect-metadata';
import { ForbiddenException } from '@nestjs/common';
import { GUARDS_METADATA } from '@nestjs/common/constants';
import {
  MpassManagedEmailGuard,
  MpassPasswordAuthGuard,
} from './mpass-password-auth.guard';
import { AuthController } from '../auth.controller';
import { WorkspaceController } from '../../workspace/controllers/workspace.controller';
import { UserController } from '../../user/user.controller';
import { assertMpassConfig } from './mpass-sso.hook';

const env = (sso: boolean, overrides: Record<string, any> = {}) =>
  ({
    isMpassHeaderSso: () => sso,
    isCloud: () => false,
    getMpassEdgeSecret: () => 'x'.repeat(32),
    getMpassLogoutUrl: () => '',
    ...overrides,
  }) as any;

const httpContext = (body: any, email: string) =>
  ({
    switchToHttp: () => ({
      getRequest: () => ({ body, user: { user: { email } } }),
    }),
  }) as any;

const guardsOn = (controller: any, method: string) =>
  Reflect.getMetadata(GUARDS_METADATA, controller.prototype[method]) ?? [];

describe('MpassPasswordAuthGuard', () => {
  it('allows password endpoints when header SSO is off', () => {
    expect(new MpassPasswordAuthGuard(env(false)).canActivate()).toBe(true);
  });

  it('refuses password endpoints when header SSO is on', () => {
    expect(() => new MpassPasswordAuthGuard(env(true)).canActivate()).toThrow(
      ForbiddenException,
    );
  });

  it.each([
    [AuthController, 'login'],
    [AuthController, 'changePassword'],
    [AuthController, 'forgotPassword'],
    [AuthController, 'passwordReset'],
    [AuthController, 'verifyResetToken'],
    [WorkspaceController, 'acceptInvite'],
    [WorkspaceController, 'inviteUser'],
    [WorkspaceController, 'resendInvite'],
    [WorkspaceController, 'getInviteLink'],
  ])('guards %p.%s', (controller, method) => {
    expect(guardsOn(controller, method)).toContain(MpassPasswordAuthGuard);
  });
});

describe('MpassManagedEmailGuard', () => {
  it('lets anything through when header SSO is off', () => {
    const guard = new MpassManagedEmailGuard(env(false));
    expect(
      guard.canActivate(httpContext({ email: 'new@x.co' }, 'old@x.co')),
    ).toBe(true);
  });

  it('refuses an email change when header SSO is on', () => {
    const guard = new MpassManagedEmailGuard(env(true));
    expect(() =>
      guard.canActivate(httpContext({ email: 'new@x.co' }, 'old@x.co')),
    ).toThrow(ForbiddenException);
  });

  it('allows other profile updates when header SSO is on', () => {
    const guard = new MpassManagedEmailGuard(env(true));
    expect(guard.canActivate(httpContext({ name: 'Bob' }, 'old@x.co'))).toBe(
      true,
    );
    expect(
      guard.canActivate(httpContext({ email: 'OLD@x.co' }, 'old@x.co')),
    ).toBe(true);
  });

  it('guards the profile update route', () => {
    expect(guardsOn(UserController, 'updateUser')).toContain(
      MpassManagedEmailGuard,
    );
  });
});

describe('assertMpassConfig', () => {
  it('accepts a disabled configuration with no secret', () => {
    expect(() =>
      assertMpassConfig(env(false, { getMpassEdgeSecret: () => '' })),
    ).not.toThrow();
  });

  it('fails fast on a missing or short edge secret', () => {
    expect(() =>
      assertMpassConfig(env(true, { getMpassEdgeSecret: () => '' })),
    ).toThrow(/MPASS_EDGE_SECRET/);
    expect(() =>
      assertMpassConfig(env(true, { getMpassEdgeSecret: () => 'short' })),
    ).toThrow(/MPASS_EDGE_SECRET/);
  });

  it('fails fast in cloud mode', () => {
    expect(() => assertMpassConfig(env(true, { isCloud: () => true }))).toThrow(
      /self-hosted/,
    );
  });

  it('fails fast on a non-http logout URL', () => {
    expect(() =>
      assertMpassConfig(
        env(true, { getMpassLogoutUrl: () => 'javascript:alert(1)' }),
      ),
    ).toThrow(/MPASS_LOGOUT_URL/);
  });
});

describe('SetupGuard with header SSO', () => {
  it('refuses setup once a workspace exists', async () => {
    const { SetupGuard } = await import('../guards/setup.guard');
    const guard = new SetupGuard({ count: async () => 1 } as any, env(true));
    await expect(guard.canActivate()).rejects.toThrow(ForbiddenException);
  });
});

describe('environment validation', () => {
  const base = {
    DATABASE_URL: 'postgresql://u:p@localhost:5432/db',
    REDIS_URL: 'redis://localhost:6379',
    APP_SECRET: 'z'.repeat(40),
  };

  const errorsFor = async (vars: Record<string, string>) => {
    const { plainToInstance } = await import('class-transformer');
    const { validateSync } = await import('class-validator');
    const { EnvironmentVariables } =
      await import('../../../integrations/environment/environment.validation');
    return validateSync(
      plainToInstance(EnvironmentVariables, { ...base, ...vars }),
    ).map((e) => e.property);
  };

  it('needs no mPass settings when header SSO is off', async () => {
    expect(await errorsFor({})).toEqual([]);
    expect(await errorsFor({ MPASS_HEADER_SSO: '' })).toEqual([]);
    expect(await errorsFor({ MPASS_HEADER_SSO: 'false' })).toEqual([]);
  });

  it('accepts an optional corporate id', async () => {
    expect(
      await errorsFor({
        MPASS_HEADER_SSO: 'true',
        MPASS_EDGE_SECRET: 'e'.repeat(32),
        SMB_CORPORATE_ID: 'corp-1',
      }),
    ).toEqual([]);
  });

  it('validates the link-by-email flag', async () => {
    expect(await errorsFor({ MPASS_LINK_BY_EMAIL: '' })).toEqual([]);
    expect(await errorsFor({ MPASS_LINK_BY_EMAIL: 'true' })).toEqual([]);
    expect(await errorsFor({ MPASS_LINK_BY_EMAIL: 'yes' })).toContain(
      'MPASS_LINK_BY_EMAIL',
    );
  });

  it('rejects an unrecognised header SSO flag', async () => {
    expect(await errorsFor({ MPASS_HEADER_SSO: 'yes' })).toContain(
      'MPASS_HEADER_SSO',
    );
  });

  it('requires a 32+ character edge secret when header SSO is on', async () => {
    expect(await errorsFor({ MPASS_HEADER_SSO: 'true' })).toContain(
      'MPASS_EDGE_SECRET',
    );
    expect(
      await errorsFor({ MPASS_HEADER_SSO: 'true', MPASS_EDGE_SECRET: 'short' }),
    ).toContain('MPASS_EDGE_SECRET');
    expect(
      await errorsFor({
        MPASS_HEADER_SSO: 'true',
        MPASS_EDGE_SECRET: 'e'.repeat(32),
      }),
    ).toEqual([]);
  });

  it('rejects header SSO in cloud mode', async () => {
    expect(
      await errorsFor({
        MPASS_HEADER_SSO: 'true',
        MPASS_EDGE_SECRET: 'e'.repeat(32),
        CLOUD: 'true',
      }),
    ).toContain('CLOUD');
  });
});

describe('mPass environment values', () => {
  const serviceWith = async (values: Record<string, string>) => {
    const { EnvironmentService } =
      await import('../../../integrations/environment/environment.service');
    return new EnvironmentService({
      get: (key: string, fallback?: string) => values[key] ?? fallback,
    } as any);
  };

  it('trims the edge secret and logout URL', async () => {
    const service = await serviceWith({
      MPASS_EDGE_SECRET: `  ${'e'.repeat(32)}\n`,
      MPASS_LOGOUT_URL: ' https://auth.example.com/oauth2/sign_out ',
    });
    expect(service.getMpassEdgeSecret()).toBe('e'.repeat(32));
    expect(service.getMpassLogoutUrl()).toBe(
      'https://auth.example.com/oauth2/sign_out',
    );
  });

  it('fails fast on a secret that is only long because of whitespace', async () => {
    const service = await serviceWith({
      MPASS_HEADER_SSO: 'true',
      MPASS_EDGE_SECRET: `${' '.repeat(40)}short`,
    });
    expect(() => assertMpassConfig(service)).toThrow(/MPASS_EDGE_SECRET/);
  });
});
