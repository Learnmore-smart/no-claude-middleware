/**
 * TypeScript declarations for no-claude-middleware.
 */

export interface EvaluateInput {
  userAgent?: string;
  ip?: string;
  forwardedFor?: string;
  cfConnectingIp?: string;
  origin?: string;
  signatureAgent?: string;
  headers?: Record<string, string>;
}

export interface MiddlewareOptions {
  /** HTTP status for blocked responses. Default 451 (Unavailable For Legal Reasons). */
  statusCode?: 451 | 403 | number;
  /** Match Anthropic user-agent tokens. Default true. */
  blockCrawlers?: boolean;
  /** Match Anthropic CIDR ranges. Default true. */
  blockIPs?: boolean;
  /** Match Anthropic Signature-Agent markers. Default true. */
  blockAgenticBrowsers?: boolean;
  /** Match Anthropic Origin headers. Default true. */
  blockOrigins?: boolean;
  /** Honor X-Forwarded-For / CF-Connecting-IP. Default false (spoof protection). */
  trustProxy?: boolean;
  /** 'block' enforces, 'log-only' only reports. Default 'block'. */
  mode?: 'block' | 'log-only';
  /** Callback invoked whenever a request matches, in both modes. */
  onBlock?: (info: {
    blocked: boolean;
    reason: string | null;
    matchedRule: string | null;
    category: 'ua' | 'ip' | 'origin' | 'signature' | null;
    ip: string | null;
    userAgent?: string;
    logOnly: boolean;
  }) => void;
  /** License URL emitted in the Link response header. */
  licenseUrl?: string;
}

export interface EvaluateResult {
  blocked: boolean;
  reason: string | null;
  matchedRule: string | null;
  category: 'ua' | 'ip' | 'origin' | 'signature' | null;
  statusCode: number;
  headers: Record<string, string>;
  logOnly: boolean;
  wouldBlock: boolean;
  licenseUrl: string;
}

export function evaluateRequest(input?: EvaluateInput, options?: MiddlewareOptions): EvaluateResult;
export function blockedBody(result: EvaluateResult): string;
export function clientIp(
  input: { ip?: string; forwardedFor?: string; cfConnectingIp?: string },
  trustProxy: boolean,
): string | null;

export const DEFAULTS: Required<Omit<MiddlewareOptions, 'onBlock'>> & { onBlock?: MiddlewareOptions['onBlock'] };

// cidr.js
export function parseIPv4(ip: string): bigint | null;
export function parseIPv6(ip: string): bigint | null;
export function parseIP(ip: string): { version: 4 | 6; value: bigint } | null;
export function parseCIDR(cidr: string): { version: 4 | 6; network: bigint; bits: number } | null;
export function matchCIDR(ip: string, cidr: string): boolean;
export function compileMatcher(cidrs: string[]): (ip: string) => boolean;

// data.js
export const IPV4_CIDRS: string[];
export const IPV6_CIDRS: string[];
export const UA_TOKENS: string[];
export const ORIGIN_MARKERS: string[];
export const ASNS: number[];

// adapters
export function inputFromFetch(request: Request, ip?: string | null): EvaluateInput;
export function workerHandler(request: Request, options?: MiddlewareOptions): Promise<Response | null>;
export function honoMiddleware(options?: MiddlewareOptions): (c: any, next: () => Promise<void>) => Promise<Response | void>;
export function expressMiddleware(options?: MiddlewareOptions): (req: any, res: any, next: () => void) => void;
export function nextMiddleware(options?: MiddlewareOptions): (request: Request) => Response | undefined;
export function withNodeBlock(
  handler: (req: import('node:http').IncomingMessage, res: import('node:http').ServerResponse) => void,
  options?: MiddlewareOptions,
): (req: import('node:http').IncomingMessage, res: import('node:http').ServerResponse) => void;
export function checkNodeRequest(req: import('node:http').IncomingMessage, options?: MiddlewareOptions): EvaluateResult;
export function fastifyPlugin(fastify: any, options?: MiddlewareOptions): Promise<void>;
export function fastifyHook(options?: MiddlewareOptions): (request: any, reply: any, done: () => void) => void;
