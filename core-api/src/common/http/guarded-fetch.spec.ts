import * as http from 'node:http';
import type { AddressInfo } from 'node:net';
import { gzipSync } from 'node:zlib';

import { BlockedAddressError, guardedFetch } from './guarded-fetch';

describe('guardedFetch', () => {
  let server: http.Server;
  let base: string;
  const local = { allowPrivate: ['127.0.0.1/32'] };

  beforeAll(async () => {
    server = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (c: Buffer) => chunks.push(c));
      req.on('end', () => {
        const body = Buffer.concat(chunks).toString();
        switch (req.url) {
          case '/echo':
            res.setHeader('content-type', 'application/json');
            res.end(
              JSON.stringify({
                method: req.method,
                body,
                auth: req.headers.authorization ?? null,
              }),
            );
            return;
          case '/gzip':
            res.setHeader('content-encoding', 'gzip');
            res.end(gzipSync('compressed'));
            return;
          case '/to-echo':
            res.writeHead(302, { location: '/echo' });
            res.end();
            return;
          case '/to-private':
            res.writeHead(302, { location: 'http://10.0.0.1/' });
            res.end();
            return;
          case '/empty':
            res.writeHead(204);
            res.end();
            return;
          default:
            res.writeHead(404);
            res.end('nope');
        }
      });
    });
    await new Promise<void>((resolve) =>
      server.listen(0, '127.0.0.1', resolve),
    );
    base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  });

  afterAll(() => new Promise<void>((resolve) => server.close(() => resolve())));

  it('refuses a private address unless it is allowed', async () => {
    await expect(
      guardedFetch(`${base}/echo`, undefined, { allowPrivate: [] }),
    ).rejects.toBeInstanceOf(BlockedAddressError);
    const res = await guardedFetch(`${base}/echo`, undefined, local);
    expect(res.status).toBe(200);
  });

  it.each([
    'http://169.254.169.254/latest/meta-data/',
    'http://[::ffff:7f00:1]/',
    'http://[::1]/',
    'http://0.0.0.0/',
  ])('refuses %s', async (url) => {
    await expect(
      guardedFetch(url, undefined, { allowPrivate: [] }),
    ).rejects.toBeInstanceOf(BlockedAddressError);
  });

  it('refuses names that resolve to a private address', async () => {
    await expect(
      guardedFetch('http://localhost/', undefined, { allowPrivate: [] }),
    ).rejects.toBeInstanceOf(BlockedAddressError);
  });

  it('refuses non-http schemes', async () => {
    await expect(guardedFetch('file:///etc/passwd')).rejects.toThrow(
      'Only http and https',
    );
  });

  it('sends method, headers and body like fetch', async () => {
    const res = await guardedFetch(
      `${base}/echo`,
      {
        method: 'POST',
        headers: {
          authorization: 'Bearer t',
          'content-type': 'application/json',
        },
        body: JSON.stringify({ a: 1 }),
      },
      local,
    );
    await expect(res.json()).resolves.toEqual({
      method: 'POST',
      body: '{"a":1}',
      auth: 'Bearer t',
    });
    expect(res.ok).toBe(true);
    expect(res.headers.get('content-type')).toBe('application/json');
  });

  it('follows redirects, turning a POST into a GET on 302', async () => {
    const res = await guardedFetch(
      `${base}/to-echo`,
      { method: 'POST', body: 'x' },
      local,
    );
    await expect(res.json()).resolves.toMatchObject({
      method: 'GET',
      body: '',
    });
    expect(res.url).toBe(`${base}/echo`);
  });

  it('re-checks the address of every redirect', async () => {
    await expect(
      guardedFetch(`${base}/to-private`, undefined, local),
    ).rejects.toBeInstanceOf(BlockedAddressError);
  });

  it('returns a redirect as is with redirect: manual', async () => {
    const res = await guardedFetch(
      `${base}/to-private`,
      { redirect: 'manual' },
      local,
    );
    expect(res.status).toBe(302);
    expect(res.headers.get('location')).toBe('http://10.0.0.1/');
  });

  it('decompresses gzip bodies', async () => {
    const res = await guardedFetch(`${base}/gzip`, undefined, local);
    await expect(res.text()).resolves.toBe('compressed');
    expect(res.headers.get('content-encoding')).toBeNull();
  });

  it('handles bodiless statuses and errors', async () => {
    expect((await guardedFetch(`${base}/empty`, undefined, local)).status).toBe(
      204,
    );
    const missing = await guardedFetch(`${base}/missing`, undefined, local);
    expect(missing.ok).toBe(false);
    await expect(missing.text()).resolves.toBe('nope');
  });

  it('accepts a Request object', async () => {
    const res = await guardedFetch(
      new Request(`${base}/echo`, { method: 'PUT', body: 'abc' }),
      undefined,
      local,
    );
    await expect(res.json()).resolves.toMatchObject({
      method: 'PUT',
      body: 'abc',
    });
  });

  it('reads OUTBOUND_ALLOW_PRIVATE when no allow list is given', async () => {
    const previous = process.env.OUTBOUND_ALLOW_PRIVATE;
    process.env.OUTBOUND_ALLOW_PRIVATE = '127.0.0.0/8';
    try {
      expect((await guardedFetch(`${base}/echo`)).status).toBe(200);
    } finally {
      if (previous === undefined) delete process.env.OUTBOUND_ALLOW_PRIVATE;
      else process.env.OUTBOUND_ALLOW_PRIVATE = previous;
    }
  });
});
