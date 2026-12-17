import * as crypto from 'node:crypto';
import {
  deriveDisplayName,
  hasMemberIdAsName,
  isCorporateTenantAllowed,
  isPlaceholderEmail,
  isSafeLogoutUrl,
  isValidEdgeSecret,
  MPASS_HEADERS,
  normalizeEmail,
  readMpassIdentity,
} from './mpass-identity';

jest.mock('node:crypto', () => {
  const actual = jest.requireActual('node:crypto');
  return { ...actual, timingSafeEqual: jest.fn(actual.timingSafeEqual) };
});

const SECRET = 'a'.repeat(40);

const MPASS_ID = '1020010000027870';
const COGNITO_SUB = '296ad51c-c071-70b0-b56e-98c8cefd4584';

const jwt = (claims: unknown) =>
  `h.${Buffer.from(JSON.stringify(claims)).toString('base64url')}.s`;

const accessToken = (claims: Record<string, unknown> = {}) =>
  jwt({ token_use: 'access', sub: COGNITO_SUB, username: MPASS_ID, ...claims });

const edgeHeaders = (overrides: Record<string, any> = {}) => ({
  [MPASS_HEADERS.edgeSecret]: SECRET,
  [MPASS_HEADERS.cognitoSub]: COGNITO_SUB,
  [MPASS_HEADERS.email]: 'Jane.Doe@Example.com',
  [MPASS_HEADERS.preferredUsername]: MPASS_ID,
  [MPASS_HEADERS.accessToken]: accessToken(),
  ...overrides,
});

const captureOffHeaders = (overrides: Record<string, any> = {}) =>
  edgeHeaders({
    [MPASS_HEADERS.email]: MPASS_ID,
    [MPASS_HEADERS.preferredUsername]: undefined,
    ...overrides,
  });

describe('isValidEdgeSecret', () => {
  beforeEach(() => jest.mocked(crypto.timingSafeEqual).mockClear());

  it('rejects a missing header', () => {
    expect(isValidEdgeSecret(SECRET, null)).toBe(false);
  });

  it('rejects a wrong secret of the same length', () => {
    expect(isValidEdgeSecret(SECRET, 'b'.repeat(40))).toBe(false);
  });

  it('rejects a wrong secret of a different length without throwing', () => {
    expect(isValidEdgeSecret(SECRET, 'short')).toBe(false);
    expect(isValidEdgeSecret(SECRET, SECRET + 'x')).toBe(false);
  });

  it('accepts the configured secret', () => {
    expect(isValidEdgeSecret(SECRET, SECRET)).toBe(true);
  });

  it('compares fixed-length digests with timingSafeEqual', () => {
    isValidEdgeSecret(SECRET, 'short');
    const [a, b] = jest.mocked(crypto.timingSafeEqual).mock.calls[0];
    expect((a as Buffer).length).toBe(32);
    expect((b as Buffer).length).toBe(32);
  });

  it('trusts nothing when the configured secret is empty or short', () => {
    expect(isValidEdgeSecret('', '')).toBe(false);
    expect(isValidEdgeSecret('short', 'short')).toBe(false);
  });
});

describe('readMpassIdentity', () => {
  it('keys on Preferred-Username with email capture on', () => {
    expect(readMpassIdentity(edgeHeaders(), SECRET)).toEqual({
      identity: {
        mpassId: MPASS_ID,
        cognitoSub: COGNITO_SUB,
        email: 'jane.doe@example.com',
        preferredUsername: MPASS_ID,
      },
    });
  });

  it('keys on the bare email header with email capture off', () => {
    expect(readMpassIdentity(captureOffHeaders(), SECRET)).toEqual({
      identity: {
        mpassId: MPASS_ID,
        cognitoSub: COGNITO_SUB,
        email: null,
        preferredUsername: null,
      },
    });
  });

  it('never keys on X-Auth-Request-User', () => {
    const headers = edgeHeaders({
      [MPASS_HEADERS.cognitoSub]: MPASS_ID,
      [MPASS_HEADERS.preferredUsername]: undefined,
    });
    expect(readMpassIdentity(headers, SECRET)).toEqual({
      rejection: 'missing-mpass-id',
      mpassIdForLogs: '-',
    });
  });

  it('passes through an edge request that vouches for no one', () => {
    const headers = { [MPASS_HEADERS.edgeSecret]: SECRET };
    expect(readMpassIdentity(headers, SECRET)).toBeNull();
  });

  it('accepts an id_token in the access token header', () => {
    const headers = edgeHeaders({
      [MPASS_HEADERS.accessToken]: jwt({
        token_use: 'id',
        sub: COGNITO_SUB,
        'cognito:username': MPASS_ID,
      }),
    });
    expect(readMpassIdentity(headers, SECRET)).toMatchObject({
      identity: { mpassId: MPASS_ID, cognitoSub: COGNITO_SUB },
    });
  });

  it('ignores identity headers without the edge secret', () => {
    const headers = edgeHeaders({ [MPASS_HEADERS.edgeSecret]: undefined });
    expect(readMpassIdentity(headers, SECRET)).toBeNull();
  });

  it('ignores identity headers with a wrong edge secret', () => {
    const headers = edgeHeaders({ [MPASS_HEADERS.edgeSecret]: 'x'.repeat(40) });
    expect(readMpassIdentity(headers, SECRET)).toBeNull();
  });

  it('ignores a repeated edge secret header', () => {
    const headers = edgeHeaders({
      [MPASS_HEADERS.edgeSecret]: [SECRET, SECRET],
    });
    expect(readMpassIdentity(headers, SECRET)).toBeNull();
  });

  it('refuses when no header carries an mPass id', () => {
    const headers = edgeHeaders({ [MPASS_HEADERS.preferredUsername]: '  ' });
    expect(readMpassIdentity(headers, SECRET)).toEqual({
      rejection: 'missing-mpass-id',
      mpassIdForLogs: '-',
    });
  });

  it.each([
    ['a missing access token', undefined],
    ['a repeated access token', [accessToken(), accessToken()]],
    ['a malformed access token', 'not-a-jwt'],
    ['a token without username', accessToken({ username: undefined })],
    ['a token of unknown use', accessToken({ token_use: 'refresh' })],
  ])('refuses %s', (_name, token) => {
    const headers = edgeHeaders({ [MPASS_HEADERS.accessToken]: token });
    expect(readMpassIdentity(headers, SECRET)).toEqual({
      rejection: 'token-without-mpass-id',
      mpassIdForLogs: MPASS_ID,
    });
  });

  it('refuses an mPass id the access token does not name', () => {
    const headers = edgeHeaders({
      [MPASS_HEADERS.accessToken]: accessToken({ username: '9000000001' }),
    });
    expect(readMpassIdentity(headers, SECRET)).toEqual({
      rejection: 'mpass-id-mismatch',
      mpassIdForLogs: MPASS_ID,
    });
  });

  it('never logs an email-shaped forwarded id', () => {
    const headers = edgeHeaders({
      [MPASS_HEADERS.preferredUsername]: 'jane@example.com',
    });
    expect(readMpassIdentity(headers, SECRET)).toEqual({
      rejection: 'mpass-id-mismatch',
      mpassIdForLogs: '-',
    });
  });

  it('drops a Cognito sub the access token does not carry', () => {
    const headers = edgeHeaders({
      [MPASS_HEADERS.cognitoSub]: 'b1c4c3e2-0000-7000-8000-000000000000',
    });
    expect(readMpassIdentity(headers, SECRET)).toMatchObject({
      identity: { mpassId: MPASS_ID, cognitoSub: null },
    });
  });

  it('keeps the mPass id when the email is missing or malformed', () => {
    const headers = edgeHeaders({ [MPASS_HEADERS.email]: 'not-an-email' });
    expect(readMpassIdentity(headers, SECRET)).toMatchObject({
      identity: { mpassId: MPASS_ID, email: null },
    });
  });
});

describe('normalizeEmail', () => {
  it.each([
    ['  A@B.co ', 'a@b.co'],
    ['a@b', null],
    ['@b.co', null],
    ['a@@b.co', null],
    ['a b@c.co', null],
    [null, null],
  ])('%p -> %p', (raw, expected) => {
    expect(normalizeEmail(raw)).toBe(expected);
  });
});

describe('deriveDisplayName', () => {
  it('prefers the preferred username', () => {
    expect(
      deriveDisplayName({
        mpassId: 's',
        cognitoSub: null,
        email: 'x@y.co',
        preferredUsername: 'Jane',
      }),
    ).toBe('Jane');
  });

  it('falls back to the email local part when the username is the mPass id', () => {
    expect(
      deriveDisplayName({
        mpassId: 's',
        cognitoSub: null,
        email: 'jdoe@y.co',
        preferredUsername: 's',
      }),
    ).toBe('jdoe');
  });

  it('falls back to the email local part when the username is missing', () => {
    expect(
      deriveDisplayName({
        mpassId: 's',
        cognitoSub: null,
        email: 'jdoe@y.co',
        preferredUsername: null,
      }),
    ).toBe('jdoe');
  });

  it('falls back to the email local part when the username is an mPass member id', () => {
    expect(
      deriveDisplayName({
        mpassId: 's',
        cognitoSub: null,
        email: 'jdoe@y.co',
        preferredUsername: '1020010000027870',
      }),
    ).toBe('jdoe');
  });

  it('keeps a username that only contains digits among other characters', () => {
    expect(
      deriveDisplayName({
        mpassId: 's',
        cognitoSub: null,
        email: 'jdoe@y.co',
        preferredUsername: 'jane2',
      }),
    ).toBe('jane2');
  });
});

describe('hasMemberIdAsName', () => {
  const who = {
    mpassId: 's',
    cognitoSub: null,
    email: 'jdoe@y.co',
    preferredUsername: '1020010000027870',
  };

  it('is true for a name that is the identity member id', () => {
    expect(hasMemberIdAsName('1020010000027870', who)).toBe(true);
  });

  it('is false for a name the user chose', () => {
    expect(hasMemberIdAsName('Jane Doe', who)).toBe(false);
  });

  it('is false for a different all-digit name', () => {
    expect(hasMemberIdAsName('12345', who)).toBe(false);
  });
});

describe('isSafeLogoutUrl', () => {
  it.each([
    ['https://auth.example.com/oauth2/sign_out', true],
    ['http://localhost:4180/oauth2/sign_out', true],
    ['javascript:alert(1)', false],
    ['/oauth2/sign_out', false],
  ])('%p -> %p', (url, expected) => {
    expect(isSafeLogoutUrl(url)).toBe(expected);
  });
});

describe('isCorporateTenantAllowed', () => {
  const token = (claims: unknown) =>
    `h.${Buffer.from(JSON.stringify(claims)).toString('base64url')}.s`;
  const headersWith = (accessToken?: unknown) => ({
    [MPASS_HEADERS.accessToken]: accessToken as any,
  });
  const corporate = {
    'custom:is_corporate': 'true',
    'custom:corporate_id': 'corp-1',
  };

  it('skips the check when no corporate id is configured', () => {
    expect(isCorporateTenantAllowed(headersWith(), '')).toBe(true);
  });

  it('allows a corporate token for the configured tenant', () => {
    expect(
      isCorporateTenantAllowed(headersWith(token(corporate)), 'corp-1'),
    ).toBe(true);
  });

  it.each([
    [
      'another tenant',
      headersWith(token({ ...corporate, 'custom:corporate_id': 'corp-2' })),
    ],
    [
      'a non-corporate account',
      headersWith(token({ ...corporate, 'custom:is_corporate': 'false' })),
    ],
    [
      'a boolean is_corporate claim',
      headersWith(token({ ...corporate, 'custom:is_corporate': true })),
    ],
    ['a missing header', headersWith()],
    ['a repeated header', headersWith([token(corporate), token(corporate)])],
    ['a malformed token', headersWith('not-a-jwt')],
    ['an undecodable payload', headersWith('h.%%%.s')],
  ])('refuses %s when enforced', (_name, headers) => {
    expect(isCorporateTenantAllowed(headers, 'corp-1')).toBe(false);
  });
});

describe('isPlaceholderEmail', () => {
  it.each([
    '1020010000027870@placeholder.invalid',
    '1020010000027870@PLACEHOLDER.Invalid',
  ])('recognises %s', (email) => {
    expect(isPlaceholderEmail(email)).toBe(true);
  });

  it.each([
    null,
    '',
    'jane@example.com',
    'jane@notplaceholder.invalid',
    'jane@placeholder.invalid.example.com',
    'placeholder.invalid',
  ])('rejects %p', (email) => {
    expect(isPlaceholderEmail(email)).toBe(false);
  });
});
