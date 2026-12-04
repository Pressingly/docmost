import { prefersHtml, REFUSAL_HTML, RefusalLogLimiter } from './mpass-refusal';

describe('prefersHtml', () => {
  it.each([
    ['text/html,application/xhtml+xml,*/*;q=0.8', true],
    ['application/json, text/plain, */*', false],
    [undefined, false],
    [['text/html', 'text/html'], false],
  ])('%p -> %p', (accept, expected) => {
    expect(prefersHtml(accept as any)).toBe(expected);
  });
});

describe('REFUSAL_HTML', () => {
  it('loads no external assets', () => {
    expect(REFUSAL_HTML).not.toMatch(/<(script|link|img)\b|https?:\/\//i);
  });
});

describe('RefusalLogLimiter', () => {
  it('logs a key once per window', () => {
    const limiter = new RefusalLogLimiter(60_000, 10);
    expect(limiter.shouldLog('sub-a', 0)).toBe(true);
    expect(limiter.shouldLog('sub-a', 59_999)).toBe(false);
    expect(limiter.shouldLog('sub-b', 59_999)).toBe(true);
    expect(limiter.shouldLog('sub-a', 60_000)).toBe(true);
  });

  it('stays bounded by evicting the oldest key', () => {
    const limiter = new RefusalLogLimiter(60_000, 2);
    limiter.shouldLog('sub-a', 0);
    limiter.shouldLog('sub-b', 1);
    limiter.shouldLog('sub-c', 2);
    expect(limiter.shouldLog('sub-a', 3)).toBe(true);
    expect(limiter.shouldLog('sub-c', 4)).toBe(false);
  });
});
