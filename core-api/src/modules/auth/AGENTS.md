# auth module

Wires the better-auth instance into Nest: it mounts the handler on `/api/auth/*`, runs `@Hook()` providers, caches sessions in Redis and tracks user presence. The guard that checks every request is `AuthGuard` in `src/common/guards/auth.guard.ts`.

## Layout

- `auth.ts`: the better-auth instance (`auth`). It is built at import time, outside Nest DI, with its own `pg` `Pool` and its own Redis connection (shared by the session cache and the rate limiter).
- `rate-limit-storage.ts`: better-auth rate-limit `customStorage` in Redis (`createRateLimitStorage`, keys `auth-rate-limit:*`).
- `auth.module.ts`: `@Global()` `AuthModule.forRoot()`, called once in `combine.module.ts` with `disableExceptionFilter: true` and `disableTrustedOriginsCors: true` (CORS is set once, for every route, in `bootstrap/configure-app.ts`; `AuthModule.configure` would throw on the function-form `trustedOrigins` otherwise). Provides and exports `AUTH_INSTANCE_KEY`, `AUTH_MODULE_OPTIONS_KEY`, `AuthService`, `UserPresenceService`.
- `auth.service.ts`: thin wrapper (`.api`, `.instance`).
- `session-storage.ts`: better-auth `secondaryStorage` backed by Redis (`createSessionStorage`, `createSessionRedis`).
- `user-presence.service.ts`: last-request time per user in Redis (`presence:<userId>`, 30-day TTL).
- `auth-env.ts`: `resolveAuthSecret()`, and `resolveSigningSecret()` (the same secret, or better-auth's public fallback in local/test runs) for other signatures derived from it: attack-surface-query cursors use it. `auth-logger.ts`: routes better-auth logs into Nest's logger.
- `sso/sso-hooks.ts`: the SSO database hooks `auth.ts` wires in (`markNewSsoUser`, `guardSsoAccount`, `syncSsoRole`), apart from the auth instance so `sso-hooks.spec.ts` tests them.
- `sso/sso-plugin.ts`: the better-auth plugin (`ssoOAuth`) that serves single sign-on: it builds the provider a request asks for and keeps the public callback URL.
- `sso/sso-registry.ts`: the single sign-on providers better-auth runs, filled by `SsoProvidersService` (admin module) through `applySsoProviders`. Builds each provider's genericOAuth config (discovery URL from the Entra tenant or the issuer, `getUserInfo` from the ID token, plus the userinfo endpoint for non-Entra types) and keeps the role read at sign-in for the session hook (`takePendingRole`).
- `entities/`: `User`, `Session`, `Account`, `Verification` (tables `users`, `sessions`, `accounts`, `verifications`).

## Request authentication (`AuthGuard`)

- Registered globally in `bootstrap/configure-app.ts` with `app.useGlobalGuards(new AuthGuard(...))`. It is not an `APP_GUARD` provider. A few controllers (`agents`, `events`, `notifications`) also add `@UseGuards(AuthGuard)`.
- Order of checks: paths in `disabledPaths` (prefix match) and `@Public()` pass. MCP has no shortcut any more: `/api/mcp*` takes an API key like every other route (`@ApiKeyOnly()` on `McpController`), authenticated by AuthGuard, never by a path exemption. Otherwise `auth.api.getSession` runs. Its refreshed `Set-Cookie` is copied onto the response. `@Optional()` lets a request without a session through. Then `request.session` / `request.user` are set, presence is touched (except while an admin impersonates), and `@Roles` is checked.
- `@Public()` and `@Optional()` are read from the **handler only**, so class-level use does nothing. `@Roles` uses `getAllAndOverride`, so class-level works.
- `@Roles()` with no roles allows everyone, whatever the comment in `app.decorator.ts` says. A user without a `role` is refused wherever roles are required.
- Roles are `Role.USER`, `Role.ADMIN`, `Role.BOT` (`common/enums/enum.ts`). Workspace permissions are separate; see `modules/workspaces/AGENTS.md`.

## better-auth config facts (`auth.ts`)

- Session cookie name is `session` (httpOnly). better-auth adds `SameSite=Lax`, and `Secure` with a `__Secure-` name prefix when `BASE_URL` is https (or unset under `NODE_ENV=production`), so changing `BASE_URL`'s scheme renames the cookie and signs everyone out. Session model `sessions`, user model `users` with extra `role` and `language` fields.
- A client cannot set `role` at sign-up. `user.additionalFields.role` has no `input: false`, but better-auth's `getFields` merges plugin schemas last, so the admin plugin's `role` (`input: false`) wins and a body containing `role` gets a 400. If you drop or reorder the admin plugin, add `input: false` to `additionalFields.role`.
- `additionalFields.language` is the account's console language (default `en`), written by the client through `update-user` (or at sign-up). Its zod validator only accepts a folder name under `src/i18n/` (`SUPPORTED_LANGUAGES`, read with `readdirSync` at import), so adding a language means adding its folder. The console mirrors it into `localStorage` and syncs it on session load.
- better-auth 1.7 compares its schema with the database on first use and answers every request with an error when a column is missing. Each plugin field whose column has another name needs a mapping (`admin`'s `impersonatedBy` is the column `impersonatedById`); any e2e spec that signs in catches a missing one, unit specs do not.
- `disabledPaths`: `/link-social`, `/admin/impersonate-user` (never worked here, not offered by the console), `/admin/remove-user`, `/admin/list-users`, `/admin/get-user`, `/delete-user`, `/delete-user/callback`. Users are never deleted, because `workspaces.ownerId` cascades. Admins ban instead. The listing routes are replaced by `GET /api/admin/users[/:id]`.
- Public sign-up (`/sign-up/email`) is gated by `SignUpHook` (admin module). A `databaseHooks.user.create.before` hook creates HTTP sign-ups banned with `PENDING_APPROVAL_REASON`; approving means unbanning. Server-side calls (no `ctx.request`) skip both, which is how `POST /admin/init` works.
- `autoSignIn: false`. Email verification is sent on sign-up. `MailService` sets `sendVerificationEmail` at boot.
- `hooks: {}` must stay an object: `AuthModule.onModuleInit` chains every `@BeforeHook` / `@AfterHook` method of `@Hook()` providers into it, and skips this when `hooks` is unset. Hooks match on the exact `ctx.path`.
- Rate limit: 100 req / 60 s per client IP and path (better-auth's built-in rules are stricter on `/sign-in`, `/sign-up`, `/change-password`, `/change-email`: 3 per 10 s). It is counted in Redis by `createRateLimitStorage`, one atomic script per request, so all replicas share the budget. While Redis is unreachable each instance counts in memory instead; auth never fails on it. `AUTH_RATE_LIMIT_DISABLED=true` is meant only for the e2e harness. Every HTTP request also passes the API-wide limiter in `src/common/middleware/api-rate-limit.middleware.ts` (`API_RATE_LIMIT_MAX` per `API_RATE_LIMIT_WINDOW_SECONDS` per client IP, same storage, key prefix `api:`).
- `resolveAuthSecret` refuses to boot outside local env when `BETTER_AUTH_SECRET` is missing, shorter than 32 characters, or the public default.
- `trustedOrigins` is `resolveTrustedOrigins()` (`common/config/allowed-origins.ts`: `TRUSTED_ORIGINS`, the `BASE_URL` origin, and `localhost:5173`/`:3000` in local env) plus the request's own `Origin` when the browser sends `Sec-Fetch-Site: same-origin` (`trustedRequestOrigins`). That last part is what lets the console sign in behind nginx, which drops the port from `Host`. Browsers send `Sec-Fetch-Site` only to https or localhost, so a console opened over plain http on another address (`http://<lan-ip>:3000`) must be listed in `TRUSTED_ORIGINS`, or sign-in gets `403 INVALID_ORIGIN`. better-auth refuses a cookie-carrying POST from any other origin, and a `callbackURL` off those origins. `advanced.disableOriginCheck: false` keeps these checks on under `NODE_ENV=test` too (better-auth skips them there by default), so `test/auth-tenancy.e2e-spec.ts` covers them, and an e2e POST to `/api/auth/*` that carries a cookie must send a trusted `Origin`. The same list is the CORS allow-list in `bootstrap/configure-app.ts` and the storage buckets' CORS (`modules/storage/storage.config.ts`). A bad `TRUSTED_ORIGINS`/`BASE_URL` value (not an http(s) URL, or a wildcard) stops the boot.
- `TRUSTED_PROXIES` feeds client IP resolution for the rate limiter.

## Single sign-on (`sso/sso-plugin.ts` + `sso/sso-registry.ts`)

- Routes: `POST /sign-in/social` (`{ provider, callbackURL, errorCallbackURL }`) and `GET /oauth2/callback/:providerId`, the URL registered with the identity providers. better-auth 1.7 serves the callback at `/callback/:id`, so the plugin's `onRequest` rewrites the path; hooks see `/callback/:id` with `params.id`. Providers live in the `sso_providers` table (admin module) and are edited at runtime, but genericOAuth builds its providers once, at init. So `ssoOAuth` runs genericOAuth for the one provider a sign-in or callback names, on every request (one discovery fetch each), and puts it in that request's `socialProviders`. An unreachable discovery document answers `503 SSO_DISCOVERY_FAILED`.
- An `idToken` in the `/sign-in/social` body is refused (400): it would sign in without the callback, and so without role sync and the account checks.
- The account id is the `id` from `getUserInfo` (`accountSubject`), not the ID token's `sub`: Entra accounts are stored under `oid`.
- better-auth checks the ID token before `getUserInfo` sees it: signature against the provider's JWKS, `iss`, `aud`, expiry and `nonce`. `requireIdTokenVerification` refuses a provider whose discovery document has no issuer or `jwks_uri`. Entra: the account id is `oid` (stable per tenant), the email falls back to `preferred_username`/`upn`, and the userinfo endpoint is never called (it lives on Graph and has no roles).
- Role sync: `getUserInfo` stores the role for `(providerId, accountId)` for 2 min; `databaseHooks.session.create.before` (`syncSsoRole`, only on the callback) takes it and updates `users.role` before the session is written. Not in account `after` hooks: better-auth queues those until the whole handler is done (after the session and cookie), and an error there is a 500 after a finished sign-in. Plugin hooks run first, so the admin plugin has already refused banned and pending users; `syncSsoRole` also skips banned users and the bot user. A failure throws `ROLE_SYNC_FAILED` and the callback redirects to the error URL (fails closed). An admin's manual role change is overwritten at the next SSO sign-in while sync is on.
- Account linking: `databaseHooks.account.create.before` (`guardSsoAccount`) allows a non-credential account only for a user created by the same callback (`user.create.before` gives such users their id and records it per request in `newSsoUsers`) or, when the provider's `allowAccountLinking` is on, for an existing user that is not the bot user. A provider that is not loaded is refused, for a new user already in `user.create.before` (`markNewSsoUser`), so no user row without accounts is left behind (the pg Pool adapter has no rollback). `/link-social` (linking while signed in) is in `disabledPaths`: the console doesn't offer it, and a refusal there would end on raw JSON. better-auth itself only links when `emailVerified` is true: `isEmailVerified` takes an explicit `email_verified: true` only (Entra sends none, so it is treated as verified unless the optional `xms_edov` claim says otherwise). Refused links redirect with `error=ACCOUNT_NOT_LINKED`; an error thrown in these hooks needs a `code`, or the callback answers raw JSON instead of redirecting.
- Errors before the state is read (the provider's `?error=access_denied`, state mismatch) use `onAPIError.errorURL`, `${BASE_URL}/login?sso=failed`; without it better-auth shows its own `/api/auth/error` page.
- Required role: with `allowedRoleValues` set, `getUserInfo` returns null unless `roleClaim` holds one of them or an admin value (`hasRequiredRole`). Nothing is written then, and better-auth redirects with `error=unable_to_get_user_info` (the console shows it as "no access"; a refused ID token gets the same code). It guards against an IdP that lets unassigned users through (Entra with "Assignment required" off).
- `/get-access-token`, `/refresh-token` and `/account-info` don't know SSO providers: only the sign-in and callback requests get one. Signing out therefore stays local, too. Nothing in OASM uses them for SSO accounts.
- SSO sign-ups do not pass `/sign-up/email`, so they skip the public sign-up setting and approval and are created active; `disableSignUp` follows the provider's `allowSignUp`, off by default. Google needs required values (`hd`) for sign-up (service check). New SSO users get no verification email (`MailService`). Banned users are still refused by the admin plugin at session creation.

## Session cache invariants (`session-storage.ts`)

- The database stays the source of truth (`storeSessionInDatabase: true`). Redis entries live at most `SESSION_CACHE_TTL_SECONDS` (5 min).
- Deleting a token writes a `session:revoked:<token>` marker. A Lua script refuses to re-cache while the marker exists. Keep this when changing revocation.
- `active-sessions-<userId>` is always answered from the database. Verification keys are never cached.
- A Redis failure must never fail auth: reads fall back to the database, and write/delete errors are only logged. The connection uses `enableOfflineQueue: false` and a 500 ms command timeout.
- better-auth >= 1.7 also requires `getAndDelete` (a cached token is read, then revoked like `delete`; verification keys read as absent) and `increment` (an atomic counter under `session:counter:`; it throws on a Redis failure, since its callers are replay guards). Neither is reached with today's options. The rate-limit storage must keep a single atomic `consume`: 1.7 dropped the `get`/`set` shape.

## Data model

- `users`: `email` unique, `role` varchar (default `user`), ban columns from the admin plugin, `language`. Many modules point at `User` with `onDelete: CASCADE`, one-way: `User` declares only the inverse relations something reads (`sessions`, `accounts`, and `workspaceMembers`, which the notifications lane joins). Add one only with a reader, or the entity imports half the modules again.
- `sessions` and `accounts` cascade on user delete. `sessions.impersonatedBy` is a second FK to `users`.
- `UsersService.onModuleInit` (users module) seeds the bot user `BOT_ID`.
- `accounts.password` holds better-auth's hash. Never write it through TypeORM.

## Coupling

- `UserPresenceService` needs the global `RedisService`. `AdminUsersService` reads it.
- `AdminService` uses `AuthService.api` (`signUpEmail`, `signInEmail`). `MailService` injects `AUTH_INSTANCE_KEY` and mutates `auth.options.emailVerification`.
- Hook providers live in `admin/`: `SignUpHook`, `PendingApprovalHook`.
- Importing `auth.ts` (directly, or via `auth.module.ts`) creates a `pg` `Pool` and an ioredis client (from `REDIS_URL`) as a side effect. Unit specs should mock it or import only the pieces they test.

## Testing

Specs: `sso/sso-registry.spec.ts`, `sso/sso-hooks.spec.ts`, `auth-env.spec.ts`, `auth-logger.spec.ts`, `rate-limit-storage.spec.ts`, `session-storage.spec.ts`, `user-presence.service.spec.ts`. Trusted-origin resolution is in `src/common/config/allowed-origins.spec.ts`. Guard behaviour is in `src/common/guards/auth.guard.spec.ts`. End-to-end sign-up and tenancy are in `test/auth-tenancy.e2e-spec.ts`.
