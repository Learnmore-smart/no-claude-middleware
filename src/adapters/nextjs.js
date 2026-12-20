/**
 * Next.js Edge middleware helper.
 */
import { evaluateRequest, blockedBody } from '../core.js';
import { inputFromFetch } from './worker.js';

/**
 * Next.js middleware factory. Wire it in `middleware.ts` at the project root:
 *
 * @param {object} [options] evaluateRequest options
 * @returns {(request: Request) => Response | undefined}
 *
 * @example
 * // middleware.ts
 * import { nextMiddleware } from 'no-claude-middleware/nextjs';
 * export default nextMiddleware();
 * export const config = { matcher: '/((?!_next/static|_next/image|favicon.ico).*)' };
 */
export function nextMiddleware(options = {}) {
  return (request) => {
    // Next.js edge runs behind Vercel/Cloudflare-style proxies: x-forwarded-for
    // is written by the platform, so trusting it is correct in this context.
    const ip = request.headers.get('x-real-ip') || undefined;
    const result = evaluateRequest(inputFromFetch(request, ip), {
      trustProxy: true,
      ...options,
    });
    if (!result.blocked) return undefined;
    return new Response(blockedBody(result), {
      status: result.statusCode,
      headers: { 'content-type': 'text/plain; charset=utf-8', ...result.headers },
    });
  };
}

export default nextMiddleware;
