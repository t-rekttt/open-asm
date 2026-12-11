import { BeforeHook, Hook } from '@/common/decorators/app.decorator';
import { authClientIp } from '@/modules/auth/auth-client-ip';
import { Injectable } from '@nestjs/common';
import { APIError } from 'better-auth/api';
import { SystemConfigsService } from './system-configs.service';

/**
 * The admin IP allow-list (settings.adminAccess.allowedIps) for better-auth's
 * own admin endpoints (/api/auth/admin/*: create-user, set-role,
 * set-user-password, impersonate-user, ban...). AdminGuard only covers the
 * Nest /api/admin controllers, so without this a stolen admin session kept
 * the most powerful actions from any address.
 */
@Hook()
@Injectable()
export class AdminIpHook {
  constructor(private readonly systemConfigsService: SystemConfigsService) {}

  @BeforeHook('/admin/*')
  async requireAllowedIp(ctx: {
    request?: Request;
    headers?: Headers;
  }): Promise<void> {
    // Server-side calls (auth.api.* from the API itself) carry no request.
    if (!ctx.request) return;
    if (await this.systemConfigsService.isAdminIpAllowed(authClientIp(ctx))) {
      return;
    }
    // APIError is an Error at runtime and what better-auth expects a hook to
    // throw; its better-call typing hides that from the lint rule
    // eslint-disable-next-line @typescript-eslint/only-throw-error
    throw new APIError('FORBIDDEN', {
      message: 'Admin access is not allowed from this IP address',
    });
  }
}
