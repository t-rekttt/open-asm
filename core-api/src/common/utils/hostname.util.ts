/** One DNS label: letters, digits, `_` and inner `-`, at most 63 characters. */
const LABEL = '[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?';
const HOSTNAME = new RegExp(`^(?:${LABEL}\\.)*${LABEL}$`);

/**
 * True for a syntactically valid DNS hostname (no wildcard, no trailing dot,
 * at most 253 characters). Use it on host names reported by scanners before
 * they become assets.
 */
export function isValidHostname(value: string): boolean {
  return value.length > 0 && value.length <= 253 && HOSTNAME.test(value);
}

/** True when `host` is `domain` itself or one of its subdomains. */
export function isWithinDomain(host: string, domain: string): boolean {
  const h = host.toLowerCase();
  const d = domain.toLowerCase().replace(/\.$/, '');
  return h === d || h.endsWith(`.${d}`);
}
