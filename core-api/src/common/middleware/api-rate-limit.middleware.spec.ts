import type { NodeRequest, NodeResponse } from '@nestjs/platform-node';
import {
  apiRateLimitSettings,
  createApiRateLimitMiddleware,
  DEFAULT_API_RATE_LIMIT_MAX,
  DEFAULT_API_RATE_LIMIT_WINDOW_SECONDS,
} from './api-rate-limit.middleware';

function request(remoteAddress: string, forwardedFor?: string): NodeRequest {
  return {
    socket: { remoteAddress },
    headers: forwardedFor ? { 'x-forwarded-for': forwardedFor } : {},
  } as unknown as NodeRequest;
}

function response() {
  const headers: Record<string, string> = {};
  let body = '';
  const res = {
    statusCode: 200,
    setHeader: (name: string, value: string) => {
      headers[name] = value;
    },
    end: (chunk: string) => {
      body = chunk;
    },
  };
  return {
    res: res as unknown as NodeResponse,
    headers,
    body: () => body,
    raw: res,
  };
}

/** In-memory counter with the same contract as the Redis storage. */
function memoryStorage() {
  const counts = new Map<string, number>();
  return {
    keys: counts,
    consume: (key: string, rule: { max: number; window: number }) => {
      const count = (counts.get(key) ?? 0) + 1;
      counts.set(key, count);
      return Promise.resolve(
        count <= rule.max
          ? { allowed: true, retryAfter: null }
          : { allowed: false, retryAfter: rule.window },
      );
    },
  };
}

async function run(
  middleware: ReturnType<typeof createApiRateLimitMiddleware>,
  req: NodeRequest,
) {
  const out = response();
  const passed = await new Promise<boolean>((resolve) => {
    middleware(req, out.res, () => resolve(true));
    setImmediate(() => resolve(false));
  });
  return { passed, ...out };
}

describe('apiRateLimitSettings', () => {
  it('uses the defaults when unset or malformed', () => {
    expect(apiRateLimitSettings({})).toEqual({
      max: DEFAULT_API_RATE_LIMIT_MAX,
      windowSeconds: DEFAULT_API_RATE_LIMIT_WINDOW_SECONDS,
    });
    expect(
      apiRateLimitSettings({
        API_RATE_LIMIT_MAX: 'many',
        API_RATE_LIMIT_WINDOW_SECONDS: '0',
      }),
    ).toEqual({
      max: DEFAULT_API_RATE_LIMIT_MAX,
      windowSeconds: DEFAULT_API_RATE_LIMIT_WINDOW_SECONDS,
    });
  });

  it('reads the configured values, 0 turning the limiter off', () => {
    expect(
      apiRateLimitSettings({
        API_RATE_LIMIT_MAX: '0',
        API_RATE_LIMIT_WINDOW_SECONDS: '30',
      }),
    ).toEqual({ max: 0, windowSeconds: 30 });
  });
});

describe('createApiRateLimitMiddleware', () => {
  const originalTrusted = process.env.TRUSTED_PROXIES;
  afterEach(() => {
    process.env.TRUSTED_PROXIES = originalTrusted;
  });

  it('answers 429 with Retry-After once a client spends its budget', async () => {
    const storage = memoryStorage();
    const middleware = createApiRateLimitMiddleware(
      { max: 2, windowSeconds: 60 },
      storage,
    );

    expect((await run(middleware, request('203.0.113.5'))).passed).toBe(true);
    expect((await run(middleware, request('203.0.113.5'))).passed).toBe(true);
    const third = await run(middleware, request('203.0.113.5'));
    expect(third.passed).toBe(false);
    expect(third.raw.statusCode).toBe(429);
    expect(third.headers['Retry-After']).toBe('60');
    expect(JSON.parse(third.body())).toMatchObject({ statusCode: 429 });

    // Another client keeps its own budget.
    expect((await run(middleware, request('203.0.113.6'))).passed).toBe(true);
  });

  it('counts the forwarded client only behind a trusted proxy', async () => {
    process.env.TRUSTED_PROXIES = '10.0.0.0/8';
    const storage = memoryStorage();
    const middleware = createApiRateLimitMiddleware(
      { max: 10, windowSeconds: 60 },
      storage,
    );

    await run(middleware, request('10.0.0.2', '198.51.100.7'));
    // An untrusted peer cannot pick its own key with X-Forwarded-For.
    await run(middleware, request('203.0.113.9', '198.51.100.8'));
    expect([...storage.keys.keys()]).toEqual([
      'api:198.51.100.7',
      'api:203.0.113.9',
    ]);
  });

  it('lets the request through when counting fails', async () => {
    const middleware = createApiRateLimitMiddleware(
      { max: 1, windowSeconds: 60 },
      { consume: () => Promise.reject(new Error('boom')) },
    );
    expect((await run(middleware, request('203.0.113.5'))).passed).toBe(true);
  });
});
