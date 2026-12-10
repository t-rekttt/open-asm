import * as dns from 'node:dns';
import * as http from 'node:http';
import * as https from 'node:https';
import { isIP, type LookupFunction } from 'node:net';

import { isFetchableIp } from '@/common/utils/ip-range.util';

export class BlockedAddressError extends Error {
  constructor(host: string) {
    super(`Request blocked: ${host} is not a publicly accessible address`);
    this.name = 'BlockedAddressError';
  }
}

/**
 * A `lookup` for http(s).request that resolves the host and refuses it when
 * any of its addresses is not public. The socket connects to the address
 * checked here, so a DNS answer that changes between a check and the
 * connection (DNS rebinding) cannot slip a private address through.
 */
export const publicOnlyLookup: LookupFunction = (
  hostname,
  options,
  callback,
) => {
  dns.lookup(hostname, { all: true, verbatim: true }, (error, addresses) => {
    if (error) {
      callback(error, '', 0);
      return;
    }
    if (
      addresses.length === 0 ||
      addresses.some((a) => !isFetchableIp(a.address))
    ) {
      callback(new BlockedAddressError(hostname), '', 0);
      return;
    }
    const wanted =
      options.family === 4 || options.family === 6 ? options.family : 0;
    const usable = wanted
      ? addresses.filter((a) => a.family === wanted)
      : addresses;
    if (usable.length === 0) {
      const notFound = Object.assign(
        new Error(`getaddrinfo ENOTFOUND ${hostname}`),
        {
          code: 'ENOTFOUND',
        },
      );
      callback(notFound, '', 0);
      return;
    }
    if (options.all) {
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

export interface PublicResponse {
  status: number;
  location: string | null;
  /** Reads at most `maxBytes` of the body, then drops the rest unread. */
  readBody(maxBytes: number): Promise<string>;
  discard(): void;
}

/**
 * GET `url` without following redirects, connecting only to public
 * addresses: a literal IP host is checked directly, a name through
 * {@link publicOnlyLookup}. Throws {@link BlockedAddressError} otherwise.
 */
export function publicGet(
  url: URL,
  {
    headers,
    signal,
  }: { headers?: Record<string, string>; signal?: AbortSignal },
): Promise<PublicResponse> {
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    return Promise.reject(
      new Error('Only http and https protocols are allowed'),
    );
  }
  const host = url.hostname.replace(/^\[|\]$/g, '');
  if (isIP(host) && !isFetchableIp(host)) {
    return Promise.reject(new BlockedAddressError(url.hostname));
  }
  const client = url.protocol === 'https:' ? https : http;
  return new Promise((resolve, reject) => {
    const request = client.get(
      url,
      {
        headers,
        signal,
        // A fresh connection per request: a pooled socket could have been
        // opened for another host.
        agent: false,
        lookup: publicOnlyLookup,
      },
      (response) => {
        resolve({
          status: response.statusCode ?? 0,
          location: response.headers.location ?? null,
          discard: () => response.destroy(),
          readBody: async (maxBytes) => {
            const chunks: Buffer[] = [];
            let size = 0;
            for await (const chunk of response) {
              const buffer = Buffer.isBuffer(chunk)
                ? chunk
                : Buffer.from(chunk as string);
              chunks.push(buffer);
              size += buffer.byteLength;
              if (size >= maxBytes) break;
            }
            response.destroy();
            return Buffer.concat(chunks).subarray(0, maxBytes).toString('utf8');
          },
        });
      },
    );
    request.on('error', reject);
  });
}
