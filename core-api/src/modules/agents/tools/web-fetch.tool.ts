import { Injectable } from '@nestjs/common';
import { z } from 'zod';

import { AgentFunction } from './agent-function';
import * as publicHttp from './public-http';
import type { AgentFunctionContext } from './types';

const webFetchSchema = z.object({
  url: z.string().url().describe('Target URL'),
});

/** A fetch, redirects included, gives up after this */
const WEB_FETCH_TIMEOUT_MS = 15_000;
/** Redirects followed, each one re-checked against private addresses */
const WEB_FETCH_MAX_REDIRECTS = 5;
/** Body characters returned to the model: it is resent on every later step */
const WEB_FETCH_MAX_BODY_CHARS = 16 * 1024;
/** Bytes read from the response before the rest is dropped unread */
const WEB_FETCH_MAX_BYTES = 1024 * 1024;

@Injectable()
export class WebFetchTools {
  @AgentFunction({
    name: 'retrieve_web_page',
    description: `HTTP GET to any public URL. Returns statusCode + body (first ${WEB_FETCH_MAX_BODY_CHARS / 1024}KB, truncated: true when cut). Params: url.`,
    inputSchema: webFetchSchema,
    // Fetches a public URL: no workspace data. Not read-only: a URL it
    // fetches can carry data out.
    permissions: [],
    // core-api fetches it directly
    networkEgress: true,
  })
  async retrieveWebPage(
    { url: rawUrl }: z.infer<typeof webFetchSchema>,
    ctx: AgentFunctionContext,
  ) {
    try {
      // Stopping the run cancels the request; a slow server can't hold it
      const signal = AbortSignal.any([
        AbortSignal.timeout(WEB_FETCH_TIMEOUT_MS),
        ...(ctx.abortSignal ? [ctx.abortSignal] : []),
      ]);

      let url = new URL(rawUrl);
      for (let hop = 0; ; hop++) {
        if (url.protocol !== 'http:' && url.protocol !== 'https:') {
          return {
            error: 'Only http and https protocols are allowed',
            url: rawUrl,
          };
        }
        // Every hop connects only to public addresses, checked on the
        // address the socket actually uses: a public URL may redirect to a
        // private one, and a name may resolve differently on a second lookup.
        let response: publicHttp.PublicResponse;
        try {
          response = await publicHttp.publicGet(url, {
            headers: { 'User-Agent': 'OASM-Security-Agent/1.0' },
            signal,
          });
        } catch (error) {
          if (error instanceof publicHttp.BlockedAddressError) {
            return {
              error: 'Request blocked: target address is not publicly accessible',
              url: rawUrl,
            };
          }
          throw error;
        }
        const location = response.location;
        if (response.status >= 300 && response.status < 400 && location) {
          response.discard();
          if (hop >= WEB_FETCH_MAX_REDIRECTS) {
            return { error: 'Too many redirects', url: rawUrl };
          }
          url = new URL(location, url);
          continue;
        }

        const body = await response.readBody(WEB_FETCH_MAX_BYTES);
        const truncated = body.length > WEB_FETCH_MAX_BODY_CHARS;
        return {
          statusCode: response.status,
          ...(url.href !== new URL(rawUrl).href ? { finalUrl: url.href } : {}),
          body: body.slice(0, WEB_FETCH_MAX_BODY_CHARS),
          ...(truncated ? { truncated: true } : {}),
        };
      }
    } catch (error) {
      return {
        error: error instanceof Error ? error.message : 'Unknown error',
        url: rawUrl,
      };
    }
  }
}
