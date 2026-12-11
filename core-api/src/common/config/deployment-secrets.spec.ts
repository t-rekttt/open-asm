import {
  assertDeploymentSecrets,
  deploymentSecretWarnings,
} from './deployment-secrets';

const strong = 'x'.repeat(40);
const deployed = {
  RUSTFS_ACCESS_KEY: 'my-access-key',
  RUSTFS_SECRET_KEY: strong,
} as NodeJS.ProcessEnv;

describe('assertDeploymentSecrets', () => {
  it('allows anything in local development and tests', () => {
    expect(() =>
      assertDeploymentSecrets({
        NODE_ENV: 'development',
        OASM_CLOUD_APIKEY: 'change_me',
      }),
    ).not.toThrow();
    expect(() => assertDeploymentSecrets({ NODE_ENV: 'test' })).not.toThrow();
  });

  it('accepts strong values, or an empty cloud key', () => {
    expect(() => assertDeploymentSecrets(deployed)).not.toThrow();
    expect(() =>
      assertDeploymentSecrets({ ...deployed, OASM_CLOUD_APIKEY: strong }),
    ).not.toThrow();
  });

  it.each(['change_me', 'CHANGE_ME', 'short-key'])(
    'refuses OASM_CLOUD_APIKEY=%s when deployed',
    (key) => {
      expect(() =>
        assertDeploymentSecrets({ ...deployed, OASM_CLOUD_APIKEY: key }),
      ).toThrow(/OASM_CLOUD_APIKEY/);
    },
  );

  it.each([
    [{}],
    [{ RUSTFS_ACCESS_KEY: 'rustfsadmin', RUSTFS_SECRET_KEY: strong }],
    [{ RUSTFS_ACCESS_KEY: 'mine', RUSTFS_SECRET_KEY: 'rustfssecret' }],
    [{ RUSTFS_ACCESS_KEY: 'mine' }],
  ])('refuses missing or default storage keys %j', (env) => {
    expect(() => assertDeploymentSecrets(env)).toThrow(/RUSTFS_ACCESS_KEY/);
  });

  it('skips the storage keys with S3_USE_DEFAULT_CREDENTIALS=true', () => {
    expect(() =>
      assertDeploymentSecrets({ S3_USE_DEFAULT_CREDENTIALS: 'true' }),
    ).not.toThrow();
  });
});

describe('deploymentSecretWarnings', () => {
  it('says nothing in local development', () => {
    expect(deploymentSecretWarnings({ NODE_ENV: 'development' })).toEqual([]);
  });

  it('warns about the shipped Postgres and Redis passwords when deployed', () => {
    const warnings = deploymentSecretWarnings({
      POSTGRES_PASSWORD: 'postgres',
      REDIS_URL: 'redis://:password@redis:6379/0',
    });
    expect(warnings).toHaveLength(2);
  });

  it('accepts chosen passwords', () => {
    expect(
      deploymentSecretWarnings({
        POSTGRES_PASSWORD: 'k3pV9-something-random',
        REDIS_URL: 'redis://:another%2Frandom@redis:6379/0',
      }),
    ).toEqual([]);
  });

  it('warns about a Redis URL without a password', () => {
    expect(
      deploymentSecretWarnings({
        POSTGRES_PASSWORD: 'random-enough',
        REDIS_URL: 'redis://redis:6379/0',
      }),
    ).toHaveLength(1);
  });
});
