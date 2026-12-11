import { createHash } from 'crypto';

/**
 * The stored form of a bearer secret (worker token, API key): its SHA-256 in
 * hex. The secrets are long random strings, so a plain hash is enough, and
 * a copy of the table no longer hands out working credentials.
 */
export const hashSecretToken = (token: string): string =>
  createHash('sha256').update(token, 'utf8').digest('hex');

/**
 * A label for an API key in logs and audit records: never the key, only its
 * last four characters, enough to tell keys apart.
 */
export const apiKeyLabel = (key: unknown): string =>
  typeof key === 'string' && key.length > 8
    ? `API key …${key.slice(-4)}`
    : 'API key';
