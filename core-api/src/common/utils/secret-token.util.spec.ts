import { apiKeyLabel, hashSecretToken } from './secret-token.util';

describe('hashSecretToken', () => {
  it('is the hex SHA-256 of the token', () => {
    expect(hashSecretToken('abc')).toBe(
      'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
    );
  });
});

describe('apiKeyLabel', () => {
  it('shows only the last four characters', () => {
    const key = 'abcdefghijklmnopqrstuvwxyz0123456789';
    expect(apiKeyLabel(key)).toBe('API key …6789');
    expect(apiKeyLabel(key)).not.toContain('abcdef');
  });

  it('names short or missing keys generically', () => {
    expect(apiKeyLabel('short')).toBe('API key');
    expect(apiKeyLabel(undefined)).toBe('API key');
    expect(apiKeyLabel(['x'])).toBe('API key');
  });
});
