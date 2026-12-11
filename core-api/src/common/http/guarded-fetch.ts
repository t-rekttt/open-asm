import * as dns from 'node:dns';
import * as http from 'node:http';
import * as https from 'node:https';
import type { BlockList } from 'node:net';
import { isIP, type LookupFunction } from 'node:net';
import { Readable } from 'node:stream';
import * as zlib from 'node:zlib';

import { isFetchableIp, toBlockList } from '@/common/utils/ip-range.util';

/**
 * Outbound requests to URLs a user typed (webhooks, MCP servers, custom LLM
 * endpoints, self-hosted Git servers) go through `guardedFetch`: a
 * fetch-compatible client that only connects to public addresses, checked on
 * the address the socket actually uses (so DNS rebinding cannot swap one in),
 * and re-checked on every redirect.
 *
 * Operators that need such a URL to reach their own network (an internal
 * Mattermost webhook, Ollama on the host) list those addresses in
 * OUTBOUND_ALLOW_PRIVATE as comma-separated IPs/CIDRs.
 */

export class BlockedAddressError extends Error {
  constructor(host: string) {
    super(
      `Request blocked: ${host} is not a publicly accessible address. Operators can allow it with OUTBOUND_ALLOW_PRIVATE.`,
    );
    this.name = 'BlockedAddressError';
  }
}

export interface GuardOptions {
  /**
   * Non-public IPs/CIDRs that may still be reached. Defaults to
   * OUTBOUND_ALLOW_PRIVATE; pass [] for requests that must stay public
   * whatever the operator allows (the agent's web fetch).
   */
  allowPrivate?: string[];
}

const MAX_REDIRECTS = 5;

function operatorAllowList(): string[] {
  return (process.env.OUTBOUND_ALLOW_PRIVATE ?? '')
    .split(',')
    .map((entry) => entry.trim())
    .filter(Boolean);
}

function allowListFor(options?: GuardOptions): BlockList | null {
  const entries = options?.allowPrivate ?? operatorAllowList();
  return entries.length ? toBlockList(entries) : null;
}

function isAllowedAddress(ip: string, allow: BlockList | null): boolean {
  if (isFetchableIp(ip)) return true;
  if (!allow) return false;
  const family = isIP(ip);
  return family !== 0 && allow.check(ip, family === 4 ? 'ipv4' : 'ipv6');
}

/** A `lookup` that refuses a host when any of its addresses is not allowed. */
export function guardedLookup(options?: GuardOptions): LookupFunction {
  const allow = allowListFor(options);
  return (hostname, lookupOptions, callback) => {
    dns.lookup(hostname, { all: true, verbatim: true }, (error, addresses) => {
      if (error) {
        callback(error, '', 0);
        return;
      }
      if (
        addresses.length === 0 ||
        addresses.some((a) => !isAllowedAddress(a.address, allow))
      ) {
        callback(new BlockedAddressError(hostname), '', 0);
        return;
      }
      const wanted =
        lookupOptions.family === 4 || lookupOptions.family === 6
          ? lookupOptions.family
          : 0;
      const usable = wanted
        ? addresses.filter((a) => a.family === wanted)
        : addresses;
      if (usable.length === 0) {
        callback(
          Object.assign(new Error(`getaddrinfo ENOTFOUND ${hostname}`), {
            code: 'ENOTFOUND',
          }),
          '',
          0,
        );
        return;
      }
      if (lookupOptions.all) {
        (
          callback as unknown as (
            err: null,
            addresses: dns.LookupAddress[],
          ) => void
        )(null, usable);
        return;
      }
      callback(null, usable[0].address, usable[0].family);
    });
  };
}

/** Throws when `url` cannot be requested under `options` before any lookup. */
export function assertGuardedUrl(url: URL, options?: GuardOptions): void {
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new Error('Only http and https URLs are allowed');
  }
  const host = url.hostname.replace(/^\[|\]$/g, '');
  if (isIP(host) && !isAllowedAddress(host, allowListFor(options))) {
    throw new BlockedAddressError(url.hostname);
  }
}

const NULL_BODY_STATUSES = new Set([101, 103, 204, 205, 304]);
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

async function bodyBytes(
  body: BodyInit | null | undefined,
): Promise<Buffer | undefined> {
  if (body === undefined || body === null) return undefined;
  if (typeof body === 'string') return Buffer.from(body);
  if (Buffer.isBuffer(body)) return body;
  return Buffer.from(await new Response(body).arrayBuffer());
}

function decode(response: http.IncomingMessage): Readable {
  const encoding = String(response.headers['content-encoding'] ?? '')
    .trim()
    .toLowerCase();
  if (encoding === 'gzip' || encoding === 'x-gzip') {
    return response.pipe(zlib.createGunzip());
  }
  if (encoding === 'deflate') return response.pipe(zlib.createInflate());
  if (encoding === 'br') return response.pipe(zlib.createBrotliDecompress());
  return response;
}

function toResponse(
  response: http.IncomingMessage,
  method: string,
  url: URL,
): Response {
  const headers = new Headers();
  const decoded =
    response.headers['content-encoding'] !== undefined &&
    ['gzip', 'x-gzip', 'deflate', 'br'].includes(
      String(response.headers['content-encoding']).trim().toLowerCase(),
    );
  for (let i = 0; i < response.rawHeaders.length; i += 2) {
    const name = response.rawHeaders[i];
    const lower = name.toLowerCase();
    if (decoded && (lower === 'content-encoding' || lower === 'content-length'))
      continue;
    headers.append(name, response.rawHeaders[i + 1]);
  }
  const status = response.statusCode ?? 0;
  const hasBody = method !== 'HEAD' && !NULL_BODY_STATUSES.has(status);
  if (!hasBody) response.resume();
  const result = new Response(
    hasBody
      ? (Readable.toWeb(decode(response)) as unknown as ReadableStream)
      : null,
    { status, statusText: response.statusMessage, headers },
  );
  Object.defineProperty(result, 'url', { value: url.href });
  return result;
}

function send(
  url: URL,
  method: string,
  headers: Record<string, string>,
  body: Buffer | undefined,
  signal: AbortSignal | null | undefined,
  options?: GuardOptions,
): Promise<http.IncomingMessage> {
  assertGuardedUrl(url, options);
  const client = url.protocol === 'https:' ? https : http;
  return new Promise((resolve, reject) => {
    const request = client.request(
      url,
      {
        method,
        headers,
        signal: signal ?? undefined,
        // A fresh connection per request: a pooled socket may have been
        // opened to another, unchecked address.
        agent: false,
        lookup: guardedLookup(options),
      },
      resolve,
    );
    request.on('error', reject);
    request.end(body);
  });
}

/**
 * fetch() that only reaches public addresses (plus OUTBOUND_ALLOW_PRIVATE,
 * unless `options.allowPrivate` overrides it). Same signature as fetch, so it
 * can be handed to SDKs that take a custom fetch.
 */
export async function guardedFetch(
  input: string | URL | Request,
  init?: RequestInit,
  options?: GuardOptions,
): Promise<Response> {
  const request = input instanceof Request ? input : undefined;
  let url = new URL(
    input instanceof Request
      ? input.url
      : input instanceof URL
        ? input.href
        : input,
  );
  let method = (init?.method ?? request?.method ?? 'GET').toUpperCase();
  const headerBag = new Headers(request?.headers);
  new Headers(init?.headers).forEach((value, key) => headerBag.set(key, value));
  let body = await bodyBytes(
    init?.body !== undefined
      ? init.body
      : request && method !== 'GET' && method !== 'HEAD'
        ? await request.arrayBuffer()
        : undefined,
  );
  const signal = init?.signal ?? request?.signal;
  const redirect = init?.redirect ?? request?.redirect ?? 'follow';

  for (let hop = 0; ; hop++) {
    const headers: Record<string, string> = {};
    headerBag.forEach((value, key) => {
      headers[key] = value;
    });
    if (body !== undefined) headers['content-length'] = String(body.length);

    const response = await send(url, method, headers, body, signal, options);
    const status = response.statusCode ?? 0;
    const location = response.headers.location;
    if (redirect === 'follow' && REDIRECT_STATUSES.has(status) && location) {
      response.resume();
      if (hop >= MAX_REDIRECTS) throw new Error('Too many redirects');
      const next = new URL(location, url);
      if (next.origin !== url.origin) {
        // Credentials stay with the origin they were given for.
        headerBag.delete('authorization');
        headerBag.delete('cookie');
      }
      url = next;
      if (
        status === 303 ||
        ((status === 301 || status === 302) && method === 'POST')
      ) {
        method = method === 'HEAD' ? 'HEAD' : 'GET';
        body = undefined;
        headerBag.delete('content-type');
      }
      continue;
    }
    if (redirect === 'error' && REDIRECT_STATUSES.has(status)) {
      response.resume();
      throw new Error(`Unexpected redirect to ${location ?? '(none)'}`);
    }
    return toResponse(response, method, url);
  }
}

/** guardedFetch bound to fixed options, for SDKs that take a `fetch`. */
export function createGuardedFetch(options?: GuardOptions): typeof fetch {
  return (input: string | URL | Request, init?: RequestInit) =>
    guardedFetch(input, init, options);
}

/** The origin of `url` for logs, without path or query (which may hold tokens). */
export function urlOrigin(url: string | URL): string {
  try {
    return new URL(String(url)).origin;
  } catch {
    return '(invalid URL)';
  }
}
