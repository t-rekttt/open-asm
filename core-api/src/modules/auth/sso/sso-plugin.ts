import type { BetterAuthPlugin } from 'better-auth';
import { APIError, createAuthMiddleware } from 'better-auth/api';
import { genericOAuth } from 'better-auth/plugins';
import {
  getSsoProvider,
  ssoCallbackRoute,
  toGenericOAuthConfig,
  type SsoRuntimeProvider,
} from './sso-registry';

/**
 * Single sign-on on top of better-auth's own `/sign-in/social` and
 * `/callback/:id`.
 *
 * Since 1.7, genericOAuth turns its config into social providers once, at
 * init. OASM's providers live in the database and change at runtime, so this
 * plugin builds the one a request asks for, for that request only. Every
 * other endpoint keeps seeing no social provider at all: linking while signed
 * in, the provider's tokens and its logout page are not offered.
 */

const SIGN_IN_PATH = '/sign-in/social';
const CALLBACK_PATH = '/callback/:id';

type PluginContext = Parameters<NonNullable<BetterAuthPlugin['init']>>[0];
type OAuthProviders = PluginContext['socialProviders'];

/** Reads the provider's discovery document; empty when it is not usable */
async function buildSsoProvider(
  provider: SsoRuntimeProvider,
  context: PluginContext,
): Promise<OAuthProviders> {
  const { init } = genericOAuth({ config: [toGenericOAuthConfig(provider)] });
  const built = await init({ ...context, socialProviders: [] });
  return built.context.socialProviders.map((p) => ({
    ...p,
    callbackPath: ssoCallbackRoute(provider.providerId),
  }));
}

/**
 * The public callback URL is `/oauth2/callback/<provider ID>`, the one
 * registered with every identity provider. better-auth serves it at
 * `/callback/<provider ID>` since 1.7.
 */
export function toCoreCallbackUrl(url: string, baseURL: string): string | null {
  const target = new URL(url);
  const prefix = `${new URL(baseURL).pathname.replace(/\/+$/, '')}${ssoCallbackRoute('')}`;
  if (!target.pathname.startsWith(prefix)) return null;
  const id = target.pathname.slice(prefix.length);
  if (!id || id.includes('/')) return null;
  target.pathname = `${prefix.slice(0, -ssoCallbackRoute('').length)}/callback/${id}`;
  return target.toString();
}

export const ssoOAuth = () =>
  ({
    id: 'oasm-sso',
    onRequest: (request, context) => {
      const url = toCoreCallbackUrl(request.url, context.baseURL);
      return Promise.resolve(
        url ? { request: new Request(url, request) } : undefined,
      );
    },
    hooks: {
      // Runs after the app's own hooks, so SsoProvidersHook has reloaded the
      // providers by now
      before: [
        {
          matcher: ({ path }) => path === SIGN_IN_PATH || path === CALLBACK_PATH,
          handler: createAuthMiddleware(async (ctx) => {
            const signingIn = ctx.path === SIGN_IN_PATH;
            const body = ctx.body as
              | { provider?: unknown; idToken?: unknown }
              | undefined;
            // An ID token posted here would sign in without the callback, and
            // so without its role sync and account checks (sso-hooks.ts)
            if (signingIn && body?.idToken !== undefined) {
              // APIError is an Error at runtime; its better-call typing hides that
              // eslint-disable-next-line @typescript-eslint/only-throw-error
              throw new APIError('BAD_REQUEST', {
                message: 'Signing in with an ID token is not supported',
                code: 'ID_TOKEN_NOT_SUPPORTED',
              });
            }
            const id: unknown = signingIn
              ? body?.provider
              : (ctx.params as { id?: unknown } | undefined)?.id;
            const provider =
              typeof id === 'string' ? getSsoProvider(id) : undefined;
            const socialProviders = provider
              ? await buildSsoProvider(provider, ctx.context)
              : [];
            if (provider && signingIn && !socialProviders.length) {
              // eslint-disable-next-line @typescript-eslint/only-throw-error
              throw new APIError('SERVICE_UNAVAILABLE', {
                message: "Could not read the provider's OpenID configuration",
                code: 'SSO_DISCOVERY_FAILED',
              });
            }
            return { context: { context: { socialProviders } } };
          }),
        },
      ],
    },
  }) satisfies BetterAuthPlugin;
