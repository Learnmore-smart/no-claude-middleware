/**
 * Fastify adapter (onRequest hook).
 */
import { evaluateRequest, blockedBody } from '../core.js';

/**
 * Fastify plugin registering an onRequest hook that blocks Anthropic traffic.
 * Usage: `fastify.register(fastifyPlugin)` or `fastify.addHook('onRequest', fastifyHook())`.
 *
 * @param {object} fastify
 * @param {object} [options]
 */
export async function fastifyPlugin(fastify, options = {}) {
  fastify.addHook('onRequest', fastifyHook(options));
}

/**
 * Standalone onRequest hook factory.
 * @param {object} [options]
 */
export function fastifyHook(options = {}) {
  return (request, reply, done) => {
    const headers = {};
    for (const [key, value] of Object.entries(request.headers || {})) {
      headers[key.toLowerCase()] = Array.isArray(value) ? value.join(',') : String(value);
    }
    const result = evaluateRequest({
      userAgent: request.headers['user-agent'],
      ip: request.socket?.remoteAddress,
      forwardedFor: request.headers['x-forwarded-for'],
      cfConnectingIp: request.headers['cf-connecting-ip'],
      origin: request.headers.origin,
      signatureAgent: request.headers['signature-agent'],
      headers,
    }, options);

    if (!result.blocked) {
      done();
      return;
    }
    reply
      .code(result.statusCode)
      .headers({ 'content-type': 'text/plain; charset=utf-8', ...result.headers })
      .send(blockedBody(result));
  };
}

export default fastifyPlugin;
