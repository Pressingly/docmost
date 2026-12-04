export const REFUSAL_MESSAGE =
  'Your mPass account cannot access this workspace.';

export const REFUSAL_HTML = `<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Access denied</title></head>
<body style="font-family: system-ui, sans-serif; max-width: 32rem; margin: 4rem auto; padding: 0 1rem; color: #222">
<h1 style="font-size: 1.4rem">Access denied</h1>
<p>${REFUSAL_MESSAGE}</p>
<p>If you think this is a mistake, contact your workspace administrator.</p>
</body>
</html>
`;

export function prefersHtml(accept: string | string[] | undefined): boolean {
  return typeof accept === 'string' && accept.includes('text/html');
}

export class RefusalLogLimiter {
  private readonly lastLoggedAt = new Map<string, number>();

  constructor(
    private readonly windowMs = 60_000,
    private readonly maxEntries = 1_000,
  ) {}

  shouldLog(key: string, now: number): boolean {
    const last = this.lastLoggedAt.get(key);
    if (last !== undefined && now - last < this.windowMs) return false;

    this.lastLoggedAt.delete(key);
    this.evictOldestWhenFull();
    this.lastLoggedAt.set(key, now);
    return true;
  }

  private evictOldestWhenFull() {
    if (this.lastLoggedAt.size < this.maxEntries) return;
    const oldest = this.lastLoggedAt.keys().next().value;
    this.lastLoggedAt.delete(oldest);
  }
}
