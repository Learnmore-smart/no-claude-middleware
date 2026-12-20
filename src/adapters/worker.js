/**
 * Fetch API (Cloudflare Workers / Deno / edge) and Hono adapters.
 */
import { evaluateRequest, blockedBody } from '../core.js';

/**
 * Build the input object for evaluateRequest from a Fetch API Request.
 * @param {Request} request
 * @param {string | null} [ip] peer IP if the platform exposes it (cfConnectingIp on Cloudflare)
 */
export function inputFromFetch(request, ip = null) {
  const headers = {};
  request.headers.forEach((value, key) => { headers[key.toLowerCase()] = value; });
  return {
    userAgent: request.headers.get('user-agent') || undefined,
    ip: ip || undefined,
    forwardedFor: request.headers.get('x-forwarded-for') || undefined,
    cfConnectingIp: request.headers.get('cf-connecting-ip') || undefined,
    origin: request.headers.get('origin') || undefined,
    signatureAgent: request.headers.get('signature-agent') || undefined,
    headers,
  };
}

/**
 * Cloudflare Worker-style handler.
 * Returns a Response when the request is blocked, or null when it should pass through.
 *
 * @param {Request} request
 * @param {object} [options] evaluateRequest options. trustProxy is forced true: on the
 *   edge, cf-connecting-ip is set by Cloudflare itself and cannot be spoofed.
 * @returns {Promise<Response | null>}
 *
 * @example
 * export default {
 *   async fetch(request, env, ctx) {
 *     const blocked = await workerHandler(request);
 *     if (blocked) return blocked;
 *     return fetch(request);
 *   },
 * };
 */
export async function workerHandler(request, options = {}) {
  const result = evaluateRequest(inputFromFetch(request, request.headers.get('cf-connecting-ip')), {
    trustProxy: true,
    ...options,
  });
  if (!result.blocked) return null;
  return new Response(blockedBody(result), {
    status: result.statusCode,
    headers: { 'content-type': 'text/plain; charset=utf-8', ...result.headers },
  });
}

/**
 * Hono middleware factory.
 * @param {object} [options]
 * @example
 * import { Hono } from 'hono';
 * const app = new Hono();
 * app.use('*', honoMiddleware());
 */
export function honoMiddleware(options = {}) {
  return async (c, next) => {
    const ip = c.req.header('cf-connecting-ip') || c.env?.CF_CONNECTING_IP || null;
    const result = evaluateRequest(inputFromFetch(c.req.raw, ip), {
      trustProxy: true,
      ...options,
    });
    if (!result.blocked) {
      await next();
      return;
    }
    return new Response(blockedBody(result), {
      status: result.statusCode,
      headers: { 'content-type': 'text/plain; charset=utf-8', ...result.headers },
    });
  };
}
