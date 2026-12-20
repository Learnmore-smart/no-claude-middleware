/**
 * no-claude-middleware: zero-dependency L7 middleware blocking Anthropic
 * crawlers, hosted agents, Claude Code, and Anthropic network ranges.
 */
export { evaluateRequest, blockedBody, DEFAULTS, clientIp } from './core.js';
export { parseIP, parseIPv4, parseIPv6, parseCIDR, matchCIDR, compileMatcher } from './cidr.js';
export { IPV4_CIDRS, IPV6_CIDRS, UA_TOKENS, ORIGIN_MARKERS, ASNS } from './data.js';
export { workerHandler, honoMiddleware, inputFromFetch } from './adapters/worker.js';
export { expressMiddleware } from './adapters/express.js';
export { nextMiddleware } from './adapters/nextjs.js';
export { withNodeBlock, checkNodeRequest } from './adapters/node.js';
export { fastifyPlugin, fastifyHook } from './adapters/fastify.js';
