// Clean-room stub (FOSS-877): written from AGPL core call sites only, contains no Docmost Enterprise code.
export function getHostnameUrl(hostname: string): string {
  return `${window.location.protocol}//${hostname}`;
}

export function exchangeTokenRedirectUrl(
  hostname: string,
  _exchangeToken: string,
): string {
  return `${getHostnameUrl(hostname)}/login`;
}
