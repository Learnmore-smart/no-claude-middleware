/**
 * Express / Connect middleware adapter.
 */
import { evaluateRequest, blockedBody } from '../core.js';

/**
 * Express/Connect middleware factory.
 * Reads the peer IP from `req.socket.remoteAddress`; forwarding headers are only
 * honored when `trustProxy: true` is passed (spoofable otherwise).
 *
 * @param {object} [options] evaluateRequest options
 * @example
 * import express from 'express';
 * import { expressMiddleware } from 'no-claude-middleware/express';
 * const app = express();
 * app.use(expressMiddleware());
 */
export function expressMiddleware(options = {}) {
  return (req, res, next) => {
    const headers = {};
    for (const [key, value] of Object.entries(req.headers || {})) {
      headers[key.toLowerCase()] = Array.isArray(value) ? value.join(',') : String(value);
    }
    const result = evaluateRequest({
      userAgent: req.headers?.['user-agent'],
      ip: req.socket?.remoteAddress,
      forwardedFor: req.headers?.['x-forwarded-for'],
      cfConnectingIp: req.headers?.['cf-connecting-ip'],
      origin: req.headers?.origin,
      signatureAgent: req.headers?.['signature-agent'],
      headers,
    }, options);

    if (!result.blocked) {
      next();
      return;
    }
    res.writeHead(result.statusCode, {
      'content-type': 'text/plain; charset=utf-8',
      ...result.headers,
    });
    res.end(blockedBody(result));
  };
}

export default expressMiddleware;
