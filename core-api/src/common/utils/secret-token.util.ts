import { createHash } from 'crypto';

/**
 * The stored form of a bearer secret (worker token): its SHA-256 in
 * hex. The secrets are long random strings, so a plain hash is enough, and
 * a copy of the table no longer hands out working credentials.
 */
export const hashSecretToken = (token: string): string =>
  createHash('sha256').update(token, 'utf8').digest('hex');
