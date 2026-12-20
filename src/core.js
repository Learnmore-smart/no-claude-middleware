/**
 * Core request evaluation for no-claude-middleware.
 * Pure logic, no framework dependencies: adapters translate their native
 * request shapes into the input of evaluateRequest.
 */
import { CORE_IPV4_CIDRS, AGENTIC_IPV4_CIDRS, IPV6_CIDRS, UA_TOKENS, ORIGIN_MARKERS } from './data.js';
import { compileMatcher } from './cidr.js';

const matchCoreV4 = compileMatcher(CORE_IPV4_CIDRS);
const matchAgenticV4 = compileMatcher(AGENTIC_IPV4_CIDRS);
const matchV6 = compileMatcher(IPV6_CIDRS);

export const DEFAULTS = {
  statusCode: 451,
  blockCrawlers: true,
  blockIPs: true,
  blockAgenticBrowsers: true,
  blockOrigins: true,
  trustProxy: false,
  mode: 'block',
  licenseUrl: 'https://github.com/Learnmore-smart/mitna',
};

/**
 * First IP of a comma-separated forwarding chain.
 * @param {string | undefined} chain
 */
function firstForwarded(chain) {
  if (!chain) return null;
  return chain.split(',')[0].trim() || null;
}

/**
 * Extract the client IP according to trust settings.
 * @param {{ ip?: string, forwardedFor?: string, cfConnectingIp?: string }} input
 * @param {boolean} trustProxy
 */
export function clientIp(input, trustProxy) {
  if (trustProxy) {
    const cf = input.cfConnectingIp;
    if (cf) return cf.trim();
    const fwd = firstForwarded(input.forwardedFor);
    if (fwd) return fwd;
  }
  return input.ip ? input.ip.trim() : null;
}

function matchUA(userAgent) {
  if (!userAgent) return null;
  const ua = userAgent.toLowerCase();
  for (const token of UA_TOKENS) {
    if (ua.includes(token)) return token;
  }
  return null;
}

function matchIP(ip, { includeAgentic = true } = {}) {
  if (!ip) return null;
  if (matchCoreV4(ip) || matchV6(ip)) return { ip, agentic: false };
  if (includeAgentic && matchAgenticV4(ip)) return { ip, agentic: true };
  return null;
}

/**
 * Extract a real hostname out of an Origin / Signature-Agent style header value.
 * Strips RFC 8941 surrounding quotes, parses via URL when a scheme is present,
 * otherwise strips path and port. Returns lowercase host or null.
 * @param {string | undefined} value
 */
export function extractHostname(value) {
  if (!value) return null;
  let v = String(value).trim().toLowerCase();
  if (v.startsWith('"')) {
    const close = v.indexOf('"', 1);
    if (close === -1) return null;
    v = v.slice(1, close);
  }
  if (!v) return null;
  if (v.includes('://')) {
    try {
      return new URL(v).hostname || null;
    } catch {
      return null;
    }
  }
  v = v.split('/')[0];
  v = v.split(':')[0];
  return v || null;
}

function hostMatches(value) {
  const host = extractHostname(value);
  if (!host) return false;
  return ORIGIN_MARKERS.some((m) => host === m || host.endsWith('.' + m));
}

/**
 * Evaluate a request against the Anthropic block rules.
 *
 * @param {object} input
 * @param {string} [input.userAgent] User-Agent header
 * @param {string} [input.ip] direct peer IP
 * @param {string} [input.forwardedFor] X-Forwarded-For header (untrusted unless trustProxy)
 * @param {string} [input.cfConnectingIp] CF-Connecting-IP header (untrusted unless trustProxy)
 * @param {string} [input.origin] Origin header
 * @param {string} [input.signatureAgent] Signature-Agent header
 * @param {Record<string, string>} [input.headers] full header map (lowercased keys), fallback source
 * @param {Partial<typeof DEFAULTS>} [options]
 * @returns {{
 *   blocked: boolean,
 *   reason: string | null,
 *   matchedRule: string | null,
 *   category: 'ua' | 'ip' | 'origin' | 'signature' | null,
 *   statusCode: number,
 *   headers: Record<string, string>,
 *   logOnly: boolean
 * }}
 */
export function evaluateRequest(input = {}, options = {}) {
  const opts = { ...DEFAULTS, ...options };
  const headers = input.headers || {};
  const userAgent = input.userAgent ?? headers['user-agent'];
  const origin = input.origin ?? headers['origin'];
  const signatureAgent = input.signatureAgent ?? headers['signature-agent'];
  const ip = clientIp({
    ip: input.ip,
    forwardedFor: input.forwardedFor ?? headers['x-forwarded-for'],
    cfConnectingIp: input.cfConnectingIp ?? headers['cf-connecting-ip'],
  }, opts.trustProxy);

  /** @type {{ blocked: boolean, reason: string | null, matchedRule: string | null, category: 'ua'|'ip'|'origin'|'signature'|null }} */
  let verdict = { blocked: false, reason: null, matchedRule: null, category: null };

  if (opts.blockCrawlers) {
    const token = matchUA(userAgent);
    if (token) {
      verdict = { blocked: true, reason: `user-agent matches Anthropic token "${token}"`, matchedRule: `ua:${token}`, category: 'ua' };
    }
  }

  {
    const hit = matchIP(ip, { includeAgentic: true });
    if (!verdict.blocked && hit && !hit.agentic && opts.blockIPs) {
      verdict = { blocked: true, reason: `client ip ${hit.ip} is inside a documented Anthropic range`, matchedRule: `ip:${hit.ip}`, category: 'ip' };
    }
    if (!verdict.blocked && hit && hit.agentic && opts.blockIPs && opts.blockAgenticBrowsers) {
      verdict = { blocked: true, reason: `client ip ${hit.ip} is Anthropic agentic-browser egress (SAIL)`, matchedRule: `ip-agentic:${hit.ip}`, category: 'ip' };
    }
  }

  if (!verdict.blocked && opts.blockOrigins && hostMatches(origin)) {
    verdict = { blocked: true, reason: 'origin is an Anthropic host', matchedRule: `origin:${origin}`, category: 'origin' };
  }

  if (!verdict.blocked && opts.blockAgenticBrowsers && signatureAgent && hostMatches(signatureAgent)) {
    verdict = { blocked: true, reason: 'signature-agent is an Anthropic host', matchedRule: `signature:${signatureAgent}`, category: 'signature' };
  }

  const logOnly = opts.mode === 'log-only';
  const blocked = verdict.blocked && !logOnly;

  const responseHeaders = {
    'x-robots-tag': 'noai, noimageai',
    'tdm-reservation': '1',
    'x-blocked-by': 'no-claude-middleware',
    'link': `<${opts.licenseUrl}>; rel="license"`,
  };

  if (verdict.blocked && typeof opts.onBlock === 'function') {
    opts.onBlock({ ...verdict, ip, userAgent, logOnly });
  }

  return {
    blocked,
    reason: verdict.reason,
    matchedRule: verdict.matchedRule,
    category: verdict.category,
    statusCode: opts.statusCode,
    headers: responseHeaders,
    logOnly,
    wouldBlock: verdict.blocked,
    licenseUrl: opts.licenseUrl,
  };
}

/**
 * Body text for a blocked response.
 * @param {ReturnType<typeof evaluateRequest>} result
 */
export function blockedBody(result) {
  const status = result.statusCode;
  const title = status === 451 ? 'Unavailable For Legal Reasons' : 'Forbidden';
  return `${status} ${title}\n\nThis resource is not licensed for access by Anthropic crawlers, agents, or infrastructure.\nLicense: ${result.licenseUrl}\n`;
}
