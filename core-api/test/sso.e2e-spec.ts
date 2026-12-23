import { encrypt } from '@/common/utils/encryption.util';
import { SsoProvider } from '@/modules/admin/sso/entities/sso-provider.entity';
import { Account } from '@/modules/auth/entities/account.entity';
import { User } from '@/modules/auth/entities/user.entity';
import { SsoProviderType } from '@/modules/auth/sso/sso-registry';
import { generateKeyPairSync, randomUUID, sign, type KeyObject } from 'node:crypto';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import * as request from 'supertest';
import { closeTestApp, createTestApp, type TestApp } from './helpers/app';
import { createUser } from './helpers/workspace';

/**
 * Single sign-on through better-auth's real routes, against an identity
 * provider that runs in this process and signs its ID tokens.
 *
 * Providers are rows in `sso_providers`, changed while the API runs, so each
 * case writes the row it needs and signs in with it at once.
 */
const ORIGIN = 'http://localhost:5173';
const CLIENT_ID = 'oasm-e2e';
const ENTRA_DISCOVERY = 'https://login.microsoftonline.com/';

type Claims = Record<string, unknown>;

const b64 = (value: unknown) =>
  Buffer.from(JSON.stringify(value)).toString('base64url');

describe('Single sign-on', () => {
  jest.setTimeout(60_000);

  const keys = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const otherKeys = generateKeyPairSync('rsa', { modulusLength: 2048 });
  /** The ID token each authorization code is worth */
  const codes = new Map<string, string>();
  const run = randomUUID().slice(0, 8);
  const email = (name: string) => `sso-${name}-${run}@example.com`;

  let app: TestApp;
  let idp: Server;
  let issuer: string;

  const signToken = (claims: Claims, key: KeyObject = keys.privateKey) => {
    const body = `${b64({ alg: 'RS256', kid: 'k1', typ: 'JWT' })}.${b64(claims)}`;
    return `${body}.${sign('sha256', Buffer.from(body), key).toString('base64url')}`;
  };

  const idToken = (claims: Claims, key?: KeyObject) => {
    const now = Math.floor(Date.now() / 1000);
    return signToken(
      { iss: issuer, aud: CLIENT_ID, iat: now, exp: now + 300, ...claims },
      key,
    );
  };

  const saveProvider = async (values: Partial<SsoProvider> = {}) => {
    const repository = app.dataSource.getRepository(SsoProvider);
    const { providerId } = await repository.save(
      repository.create({
        providerId: `idp-${randomUUID().slice(0, 8)}`,
        name: 'E2E',
        type: SsoProviderType.OIDC,
        issuerUrl: issuer,
        clientId: CLIENT_ID,
        clientSecret: encrypt('client-secret'),
        scopes: ['openid', 'profile', 'email'],
        enabled: true,
        pkce: true,
        allowSignUp: true,
        roleClaim: 'roles',
        adminRoleValues: ['admin'],
        ...values,
      }),
    );
    return providerId;
  };

  const start = (provider: string, body: Record<string, unknown> = {}) =>
    request(app.server)
      .post('/api/auth/sign-in/social')
      .set('Origin', ORIGIN)
      .send({
        provider,
        callbackURL: `${ORIGIN}/done`,
        errorCallbackURL: `${ORIGIN}/login?sso=failed`,
        ...body,
      });

  const cookies = (res: request.Response) =>
    ((res.headers['set-cookie'] as unknown as string[] | undefined) ?? [])
      .map((c) => c.split(';')[0])
      .join('; ');

  /** The whole round trip: start, the provider's answer, the callback */
  const signIn = async (
    provider: string,
    claims: Claims,
    options: {
      key?: KeyObject;
      nonce?: string;
      beforeCallback?: () => Promise<unknown>;
    } = {},
  ) => {
    const started = await start(provider).expect(200);
    const authorize = new URL((started.body as { url: string }).url);
    // The URL registered with every identity provider
    expect(new URL(authorize.searchParams.get('redirect_uri')!).pathname).toBe(
      `/api/auth/oauth2/callback/${provider}`,
    );
    const code = randomUUID();
    codes.set(
      code,
      idToken(
        {
          nonce: options.nonce ?? authorize.searchParams.get('nonce'),
          email_verified: true,
          name: 'Sso User',
          ...claims,
        },
        options.key,
      ),
    );
    await options.beforeCallback?.();
    const res = await request(app.server)
      .get(`/api/auth/oauth2/callback/${provider}`)
      .query({ code, state: authorize.searchParams.get('state') })
      .set('Cookie', cookies(started))
      .expect(302);
    const location = new URL(res.headers.location);
    return {
      path: location.pathname,
      error: location.searchParams.get('error'),
      cookie: cookies(res),
    };
  };

  const findUser = (address: string) =>
    app.dataSource.getRepository(User).findOneBy({ email: address });
  const accountsOf = (providerId: string) =>
    app.dataSource
      .getRepository(Account)
      .find({ where: { providerId }, relations: { user: true } });

  beforeAll(async () => {
    idp = createServer((req, res) => {
      const reply = (body: unknown, status = 200) => {
        res.writeHead(status, { 'content-type': 'application/json' });
        res.end(JSON.stringify(body));
      };
      if (req.url === '/.well-known/openid-configuration') {
        return reply({
          issuer,
          authorization_endpoint: `${issuer}/authorize`,
          token_endpoint: `${issuer}/token`,
          jwks_uri: `${issuer}/jwks`,
          end_session_endpoint: `${issuer}/logout`,
          id_token_signing_alg_values_supported: ['RS256'],
        });
      }
      if (req.url === '/jwks') {
        return reply({
          keys: [
            {
              ...keys.publicKey.export({ format: 'jwk' }),
              kid: 'k1',
              alg: 'RS256',
              use: 'sig',
            },
          ],
        });
      }
      if (req.url === '/token') {
        let body = '';
        req.on('data', (chunk: Buffer) => (body += chunk.toString()));
        req.on('end', () => {
          const token = codes.get(new URLSearchParams(body).get('code') ?? '');
          if (!token) return reply({ error: 'invalid_grant' }, 400);
          reply({
            access_token: 'access',
            token_type: 'Bearer',
            expires_in: 300,
            id_token: token,
          });
        });
        return;
      }
      reply({ error: 'not found' }, 404);
    });
    await new Promise<void>((resolve) => idp.listen(0, '127.0.0.1', resolve));
    issuer = `http://127.0.0.1:${(idp.address() as AddressInfo).port}`;

    // Entra's discovery URL is fixed to Microsoft: answer it from here
    const realFetch = globalThis.fetch;
    jest.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      const url = input instanceof Request ? input.url : String(input);
      return url.startsWith(ENTRA_DISCOVERY)
        ? realFetch(`${issuer}/.well-known/openid-configuration`, init)
        : realFetch(input, init);
    });

    app = await createTestApp();
  });

  afterAll(async () => {
    await app.dataSource.query(`DELETE FROM users WHERE email LIKE $1`, [
      `sso-%-${run}@example.com`,
    ]);
    await app.dataSource.query(
      `DELETE FROM sso_providers WHERE "issuerUrl" = $1 OR "tenantId" = $2`,
      [issuer, run],
    );
    await closeTestApp(app.app);
    jest.restoreAllMocks();
    await new Promise((resolve) => idp.close(resolve));
  });

  it('signs a new person up, then sets the role again at every sign-in', async () => {
    const provider = await saveProvider({ roleSync: true });
    const claims = { sub: 'sub-1', email: email('new') };

    const first = await signIn(provider, { ...claims, roles: ['admin'] });
    expect(first).toMatchObject({ path: '/done', error: null });
    const session = await request(app.server)
      .get('/api/auth/get-session')
      .set('Cookie', first.cookie)
      .expect(200);
    expect(session.body).toMatchObject({
      user: { email: claims.email, role: 'admin' },
    });

    const second = await signIn(provider, { ...claims, roles: [] });
    expect(second.error).toBeNull();
    expect(await findUser(claims.email)).toMatchObject({ role: 'user' });
    expect(await accountsOf(provider)).toHaveLength(1);

    // Signing out stays local: no provider logout page
    const out = await request(app.server)
      .post('/api/auth/sign-out')
      .set('Origin', ORIGIN)
      .set('Cookie', second.cookie)
      .expect(200);
    expect(out.body).toEqual({ success: true });
  });

  it('keeps an Entra account on its oid, not on the ID token sub', async () => {
    const provider = await saveProvider({
      type: SsoProviderType.ENTRA,
      issuerUrl: null as never,
      tenantId: run,
    });
    const person = { email: email('entra'), oid: 'oid-1' };

    expect((await signIn(provider, { ...person, sub: 'a' })).error).toBeNull();
    expect((await signIn(provider, { ...person, sub: 'b' })).error).toBeNull();
    expect((await accountsOf(provider)).map((a) => a.accountId)).toEqual([
      'oid-1',
    ]);
  });

  it('only links to an existing account when the provider allows it', async () => {
    const existing = await createUser(app.server, { email: email('local') });
    // better-auth also wants the local address confirmed before it links
    await app.dataSource
      .getRepository(User)
      .update({ id: existing.userId }, { emailVerified: true });
    const claims = { sub: 'sub-2', email: existing.email };

    const closed = await saveProvider({ allowAccountLinking: false });
    const refused = await signIn(closed, claims);
    expect(refused.path).toBe('/login');
    expect(refused.error).toBe('ACCOUNT_NOT_LINKED');
    expect(refused.cookie).not.toContain('session=');
    expect(await accountsOf(closed)).toHaveLength(0);

    const open = await saveProvider({ allowAccountLinking: true });
    expect((await signIn(open, claims)).error).toBeNull();
    expect((await accountsOf(open)).map((a) => a.user.id)).toEqual([
      existing.userId,
    ]);
  });

  it.each([
    ['signed with another key', { key: otherKeys.privateKey }, {}],
    ['made for another sign-in', { nonce: 'someone-elses' }, {}],
    ['from another issuer', {}, { iss: 'https://evil.example' }],
    ['for another client', {}, { aud: 'other-client' }],
    ['that has expired', {}, { exp: 1 }],
  ])('refuses an ID token %s', async (_name, options, claims) => {
    const provider = await saveProvider();
    const address = email(`bad-${randomUUID().slice(0, 6)}`);
    const res = await signIn(
      provider,
      { sub: 'sub-3', email: address, ...claims },
      options,
    );
    expect(res).toMatchObject({
      path: '/login',
      error: 'unable_to_get_user_info',
    });
    expect(res.cookie).not.toContain('session=');
    expect(await findUser(address)).toBeNull();
  });

  it('creates nobody when sign-up is off or the required role is missing', async () => {
    const address = email('refused');
    const claims = { sub: 'sub-4', email: address };
    const noSignUp = await saveProvider({ allowSignUp: false });
    expect((await signIn(noSignUp, claims)).error).toBe('signup_disabled');
    const gated = await saveProvider({ allowedRoleValues: ['staff'] });
    expect((await signIn(gated, { ...claims, roles: ['guest'] })).error).toBe(
      'unable_to_get_user_info',
    );
    expect(await findUser(address)).toBeNull();
  });

  it('sends a banned person back to the sign-in page', async () => {
    const provider = await saveProvider();
    const claims = { sub: 'sub-7', email: email('banned') };
    expect((await signIn(provider, claims)).error).toBeNull();
    await app.dataSource
      .getRepository(User)
      .update({ email: claims.email }, { banned: true });
    const res = await signIn(provider, claims);
    expect(res.error).toMatch(/banned/i);
    expect(res.cookie).not.toContain('session=');
  });

  it('stops at once when the provider is turned off, also mid sign-in', async () => {
    const provider = await saveProvider();
    const address = email('off');
    const res = await signIn(
      provider,
      { sub: 'sub-5', email: address },
      {
        beforeCallback: () =>
          app.dataSource
            .getRepository(SsoProvider)
            .update({ providerId: provider }, { enabled: false }),
      },
    );
    expect(res.error).toBe('oauth_provider_not_found');
    expect(await findUser(address)).toBeNull();
    await start(provider).expect(404);
  });

  it('offers no way around the callback', async () => {
    const provider = await saveProvider();
    const address = email('token');
    // A valid ID token, but posted straight to the API
    await start(provider, {
      idToken: { token: idToken({ sub: 'sub-6', email: address }) },
    }).expect(400);
    expect(await findUser(address)).toBeNull();

    const { cookie } = await createUser(app.server, { email: email('linker') });
    await request(app.server)
      .post('/api/auth/link-social')
      .set('Origin', ORIGIN)
      .set('Cookie', cookie)
      .send({ provider, callbackURL: ORIGIN })
      .expect(404);
  });

  it('says so when the provider cannot be reached', async () => {
    const provider = await saveProvider({ issuerUrl: `${issuer}/missing` });
    const res = await start(provider).expect(503);
    expect(res.body).toMatchObject({ code: 'SSO_DISCOVERY_FAILED' });
    await app.dataSource
      .getRepository(SsoProvider)
      .delete({ providerId: provider });
  });
});
