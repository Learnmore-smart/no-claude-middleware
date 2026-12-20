/**
 * Raw Node.js http adapter.
 */
import { evaluateRequest, blockedBody } from '../core.js';

/**
 * Wrap a raw `http` request listener with Anthropic blocking.
 * Blocked requests never reach your handler.
 *
 * @param {(req: import('node:http').IncomingMessage, res: import('node:http').ServerResponse) => void} handler
 * @param {object} [options] evaluateRequest options
 * @returns {(req: import('node:http').IncomingMessage, res: import('node:http').ServerResponse) => void}
 *
 * @example
 * import http from 'node:http';
 * import { withNodeBlock } from 'no-claude-middleware/node';
 * const server = http.createServer(withNodeBlock((req, res) => {
 *   res.end('hello');
 * }));
 * server.listen(3000);
 */
export function withNodeBlock(handler, options = {}) {
  return (req, res) => {
    const headers = {};
    for (const [key, value] of Object.entries(req.headers || {})) {
      headers[key.toLowerCase()] = Array.isArray(value) ? value.join(',') : String(value);
    }
    const result = evaluateRequest({
      userAgent: req.headers['user-agent'],
      ip: req.socket?.remoteAddress,
      forwardedFor: req.headers['x-forwarded-for'],
      cfConnectingIp: req.headers['cf-connecting-ip'],
      origin: req.headers.origin,
      signatureAgent: req.headers['signature-agent'],
      headers,
    }, options);

    if (!result.blocked) {
      handler(req, res);
      return;
    }
    res.writeHead(result.statusCode, {
      'content-type': 'text/plain; charset=utf-8',
      ...result.headers,
    });
    res.end(blockedBody(result));
  };
}

/**
 * Pre-built checker for custom integrations: evaluate a raw req and decide yourself.
 * @param {import('node:http').IncomingMessage} req
 * @param {object} [options]
 */
export function checkNodeRequest(req, options = {}) {
  return evaluateRequest({
    userAgent: req.headers['user-agent'],
    ip: req.socket?.remoteAddress,
    forwardedFor: req.headers['x-forwarded-for'],
    cfConnectingIp: req.headers['cf-connecting-ip'],
    origin: req.headers.origin,
    signatureAgent: req.headers['signature-agent'],
  }, options);
}
