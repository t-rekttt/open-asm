/**
 * Header AuthModule sets on every better-auth request to the client IP it
 * resolved (TRUSTED_PROXIES-aware), after removing any value the client sent.
 * Hooks read it with `authClientIp`: they only get a fetch Request.
 */
export const AUTH_CLIENT_IP_HEADER = 'x-oasm-auth-client-ip';

export function authClientIp(ctx: {
  request?: Request;
  headers?: Headers;
}): string | undefined {
  return (
    ctx.request?.headers.get(AUTH_CLIENT_IP_HEADER) ??
    ctx.headers?.get(AUTH_CLIENT_IP_HEADER) ??
    undefined
  );
}
