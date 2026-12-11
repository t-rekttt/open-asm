import { requestClientIp } from '@/common/config/trusted-proxies';
import { createRateLimitStorage } from '@/modules/auth/rate-limit-storage';
import { createSessionRedis } from '@/modules/auth/session-storage';
import type { NodeRequest, NodeResponse } from '@nestjs/platform-node';
import type { BetterAuthRateLimitStorage } from 'better-auth';

/** Requests one client IP may make per window unless API_RATE_LIMIT_MAX says otherwise. */
export const DEFAULT_API_RATE_LIMIT_MAX = 1200;
/** Window length unless API_RATE_LIMIT_WINDOW_SECONDS says otherwise. */
export const DEFAULT_API_RATE_LIMIT_WINDOW_SECONDS = 60;

export interface ApiRateLimitSettings {
  /** Requests per window; 0 turns the limiter off. */
  max: number;
  windowSeconds: number;
}

function nonNegativeInt(raw: string | undefined, fallback: number): number {
  if (raw === undefined || raw.trim() === '') return fallback;
  const value = Number(raw);
  return Number.isInteger(value) && value >= 0 ? value : fallback;
}

/** Reads API_RATE_LIMIT_MAX and API_RATE_LIMIT_WINDOW_SECONDS. */
export function apiRateLimitSettings(
  env: NodeJS.ProcessEnv = process.env,
): ApiRateLimitSettings {
  const windowSeconds = nonNegativeInt(
    env.API_RATE_LIMIT_WINDOW_SECONDS,
    DEFAULT_API_RATE_LIMIT_WINDOW_SECONDS,
  );
  return {
    max: nonNegativeInt(env.API_RATE_LIMIT_MAX, DEFAULT_API_RATE_LIMIT_MAX),
    windowSeconds:
      windowSeconds > 0 ? windowSeconds : DEFAULT_API_RATE_LIMIT_WINDOW_SECONDS,
  };
}

type Middleware = (
  req: NodeRequest,
  res: NodeResponse,
  next: () => void,
) => void;

/**
 * Limits every HTTP request to `max` per window per client IP
 * (TRUSTED_PROXIES-aware), so one client cannot flood the API, its database
 * queries or the job queue. Counted in Redis with the auth limiter's storage,
 * so all replicas share one budget; while Redis is unreachable each instance
 * counts in memory. better-auth's stricter limits on sign-in and the like
 * still apply on top.
 *
 * Over the limit the request is answered 429 with Retry-After and goes no
 * further.
 */
export function createApiRateLimitMiddleware(
  settings: ApiRateLimitSettings,
  storage: Pick<BetterAuthRateLimitStorage, 'consume'>,
): Middleware {
  const rule = { window: settings.windowSeconds, max: settings.max };
  return (req, res, next) => {
    const ip = requestClientIp(req);
    if (!ip || !storage.consume) {
      next();
      return;
    }
    storage
      .consume(`api:${ip}`, rule)
      .then(({ allowed, retryAfter }) => {
        if (allowed) {
          next();
          return;
        }
        res.statusCode = 429;
        res.setHeader(
          'Retry-After',
          String(retryAfter ?? settings.windowSeconds),
        );
        res.setHeader('Content-Type', 'application/json; charset=utf-8');
        res.end(
          JSON.stringify({
            statusCode: 429,
            message: 'Too many requests',
            error: 'Too Many Requests',
          }),
        );
      })
      // consume already falls back to memory on a Redis error; anything else
      // must not take the API down.
      .catch(() => next());
  };
}

/**
 * The limiter `configureApp` installs, on its own Redis connection, or null
 * when API_RATE_LIMIT_MAX is 0.
 */
export function apiRateLimitMiddlewareFromEnv(): Middleware | null {
  const settings = apiRateLimitSettings();
  if (settings.max === 0) return null;
  const redis = createSessionRedis(process.env.REDIS_URL);
  return createApiRateLimitMiddleware(
    settings,
    createRateLimitStorage(redis, settings.windowSeconds),
  );
}
