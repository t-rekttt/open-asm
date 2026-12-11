import { Readable } from 'stream';
import {
  SkipBodyParsingMiddleware,
  bodyParsersFor,
} from './skip-body-parsing.middleware';

describe('SkipBodyParsingMiddleware', () => {
  const middleware = new SkipBodyParsingMiddleware();

  const post = (url: string, bytes: number) => {
    const body = JSON.stringify({ data: 'x'.repeat(bytes) });
    const req = Object.assign(Readable.from([Buffer.from(body)]), {
      method: 'POST',
      url,
      originalUrl: url,
      baseUrl: url.split('?')[0],
      headers: {
        'content-type': 'application/json',
        'content-length': String(Buffer.byteLength(body)),
      },
    });
    return new Promise<unknown>((resolve) =>
      middleware.use(req as never, {} as never, (error?: unknown) =>
        resolve(error),
      ),
    );
  };

  it('refuses a body over 5 MB on an ordinary route, before any guard', async () => {
    const error = (await post('/api/targets', 6 * 1024 * 1024)) as {
      status?: number;
    };
    expect(error?.status).toBe(413);
  });

  it('accepts a large worker result upload', async () => {
    await expect(
      post('/api/jobs-registry/w-1/result/screenshot?x=1', 6 * 1024 * 1024),
    ).resolves.toBeUndefined();
  });

  it('gives the large limit to worker result routes only', () => {
    const large = bodyParsersFor('/api/jobs-registry/w-1/result');
    expect(bodyParsersFor('/api/jobs-registry/w-1/result/ports')).toBe(large);
    expect(bodyParsersFor('/api/jobs-registry/w-1/re-run')).not.toBe(large);
    expect(bodyParsersFor('/api/jobs-registry/w-1/result/a/b')).not.toBe(large);
  });
});
