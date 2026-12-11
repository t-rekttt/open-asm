// better-auth ships ESM that the SWC jest transform does not process; the hook
// only needs APIError, so stub it with a class that keeps the status and body.
jest.mock('better-auth/api', () => ({
  APIError: class APIError extends Error {
    constructor(
      readonly status: string,
      readonly body?: { message?: string },
    ) {
      super(body?.message);
    }
  },
}));

import { AUTH_CLIENT_IP_HEADER } from '@/modules/auth/auth-client-ip';
import { matchesHookPath } from '@/modules/auth/auth-hook-path';
import { AdminIpHook } from './admin-ip.hook';
import type { SystemConfigsService } from './system-configs.service';

describe('AdminIpHook', () => {
  const isAdminIpAllowed = jest.fn();
  const hook = new AdminIpHook({
    isAdminIpAllowed,
  } as unknown as SystemConfigsService);

  const requestFrom = (ip?: string) =>
    new Request('http://localhost/api/auth/admin/set-role', {
      method: 'POST',
      headers: ip ? { [AUTH_CLIENT_IP_HEADER]: ip } : {},
    });

  beforeEach(() => isAdminIpAllowed.mockReset());

  it('lets an allowed IP through', async () => {
    isAdminIpAllowed.mockResolvedValue(true);
    await expect(
      hook.requireAllowedIp({ request: requestFrom('203.0.113.7') }),
    ).resolves.toBeUndefined();
    expect(isAdminIpAllowed).toHaveBeenCalledWith('203.0.113.7');
  });

  it('refuses an IP outside the allow-list', async () => {
    isAdminIpAllowed.mockResolvedValue(false);
    await expect(
      hook.requireAllowedIp({ request: requestFrom('198.51.100.1') }),
    ).rejects.toMatchObject({ status: 'FORBIDDEN' });
  });

  it('checks a request without the header as an unknown IP', async () => {
    isAdminIpAllowed.mockResolvedValue(false);
    await expect(
      hook.requireAllowedIp({ request: requestFrom() }),
    ).rejects.toBeDefined();
    expect(isAdminIpAllowed).toHaveBeenCalledWith(undefined);
  });

  it('leaves server-side calls (no request) alone', async () => {
    await expect(hook.requireAllowedIp({})).resolves.toBeUndefined();
    expect(isAdminIpAllowed).not.toHaveBeenCalled();
  });
});

describe('matchesHookPath', () => {
  it.each([
    ['/admin/*', '/admin/set-role', true],
    ['/admin/*', '/admin/impersonate-user', true],
    ['/admin/*', '/administrator', false],
    ['/admin/*', '/sign-in/email', false],
    ['/sign-up/email', '/sign-up/email', true],
    ['/sign-up/email', '/sign-up/email/x', false],
  ])('%s matches %s: %s', (hookPath, path, expected) => {
    expect(matchesHookPath(hookPath, path)).toBe(expected);
  });
});
