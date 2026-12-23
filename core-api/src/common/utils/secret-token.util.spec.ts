import { hashSecretToken } from './secret-token.util';

describe('hashSecretToken', () => {
  it('is the hex SHA-256 of the token', () => {
    expect(hashSecretToken('abc')).toBe(
      'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
    );
  });
});
