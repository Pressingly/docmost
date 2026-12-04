import * as crypto from 'node:crypto';
import {
  deriveDisplayName,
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

const edgeHeaders = (overrides: Record<string, any> = {}) => ({
  [MPASS_HEADERS.edgeSecret]: SECRET,
  [MPASS_HEADERS.sub]: 'sub-123',
  [MPASS_HEADERS.email]: 'Jane.Doe@Example.com',
  [MPASS_HEADERS.preferredUsername]: 'jane',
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
  it('returns the identity for a request with a valid edge secret', () => {
    expect(readMpassIdentity(edgeHeaders(), SECRET)).toEqual({
      sub: 'sub-123',
      email: 'jane.doe@example.com',
      preferredUsername: 'jane',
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

  it('returns null without a sub', () => {
    const headers = edgeHeaders({ [MPASS_HEADERS.sub]: '  ' });
    expect(readMpassIdentity(headers, SECRET)).toBeNull();
  });

  it('keeps the sub when the email is missing or malformed', () => {
    const headers = edgeHeaders({ [MPASS_HEADERS.email]: 'not-an-email' });
    expect(readMpassIdentity(headers, SECRET)).toMatchObject({
      sub: 'sub-123',
      email: null,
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
        sub: 's',
        email: 'x@y.co',
        preferredUsername: 'Jane',
      }),
    ).toBe('Jane');
  });

  it('falls back to the email local part when the username is the sub', () => {
    expect(
      deriveDisplayName({
        sub: 's',
        email: 'jdoe@y.co',
        preferredUsername: 's',
      }),
    ).toBe('jdoe');
  });

  it('falls back to the email local part when the username is missing', () => {
    expect(
      deriveDisplayName({
        sub: 's',
        email: 'jdoe@y.co',
        preferredUsername: null,
      }),
    ).toBe('jdoe');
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
