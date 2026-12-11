import { Injectable, type NestMiddleware } from '@nestjs/common';
import type { NodeRequest, NodeResponse } from '@nestjs/platform-node';
import { json, urlencoded } from 'body-parser';

/**
 * Bodies are parsed here, before any guard runs, so the size limit applies to
 * anonymous callers too. Files travel through presigned storage URLs, so the
 * default stays small; only the worker result uploads (scan output,
 * screenshots) get the large limit.
 */
export const DEFAULT_BODY_LIMIT = '5mb';
export const WORKER_RESULT_BODY_LIMIT = '50mb';

const WORKER_RESULT_PATH =
  /^\/api\/jobs-registry\/[^/]+\/result(?:\/[^/]+)?\/?$/;

type Parser = ReturnType<typeof json>;
interface BodyParsers {
  json: Parser;
  urlencoded: Parser;
}

const parsers = (limit: string): BodyParsers => ({
  json: json({ limit }),
  urlencoded: urlencoded({ extended: true, limit }),
});
const defaultParsers = parsers(DEFAULT_BODY_LIMIT);
const workerResultParsers = parsers(WORKER_RESULT_BODY_LIMIT);

/** The body parsers for a request path (without its query string). */
export const bodyParsersFor = (path: string): BodyParsers =>
  WORKER_RESULT_PATH.test(path) ? workerResultParsers : defaultParsers;

@Injectable()
export class SkipBodyParsingMiddleware implements NestMiddleware {
  use(req: NodeRequest, res: NodeResponse, next: (error?: unknown) => void) {
    // Skip body parsing for /api/auth routes
    if (req.baseUrl.startsWith('/api/auth')) {
      return next();
    }

    const url = req.originalUrl ?? req.url ?? '';
    const { json: jsonParser, urlencoded: urlencodedParser } = bodyParsersFor(
      url.split('?')[0],
    );
    jsonParser(req, res, (err) => {
      if (err) {
        return next(err);
      }
      urlencodedParser(req, res, next);
    });
  }
}
