<img src="assets/badge.svg" alt="MITNA-1.0 L7 middleware">

# no-claude-middleware

Zero-dependency L7 HTTP and edge middleware that blocks Anthropic crawlers, hosted agents (`Claude-Agent`), Claude Code, and every documented Anthropic IP range. Works in Cloudflare Workers, Next.js, Express, Hono, Fastify, and raw Node `http`.

## Why this layer exists

DNS and network firewalls stop direct connections, but HTTP traffic arriving through Cloudflare, a CDN, or a reverse proxy carries the client identity only in headers. This middleware evaluates that identity correctly: user-agent tokens, CIDR ranges (with proper IPv6 support and spoof-resistant proxy handling), `Signature-Agent` headers used by Anthropic's agentic browsing, and Anthropic origins. Blocked responses answer `451 Unavailable For Legal Reasons` with machine-readable opt-out headers.

## Quickstart

```sh
node --test   # run the test suite (zero dependencies, nothing to install)
```

Express:

```js
import express from 'express';
import { expressMiddleware } from 'no-claude-middleware/express';

const app = express();
app.use(expressMiddleware());
```

Cloudflare Worker:

```js
import { workerHandler } from 'no-claude-middleware/worker';

export default {
  async fetch(request) {
    const blocked = await workerHandler(request);
    if (blocked) return blocked;
    return fetch(request);
  },
};
```

Raw Node:

```js
import http from 'node:http';
import { withNodeBlock } from 'no-claude-middleware/node';

http.createServer(withNodeBlock((req, res) => res.end('hello'))).listen(3000);
```

## Reference

### `evaluateRequest(input, options)`

The pure core every adapter uses. Returns `{ blocked, reason, matchedRule, category, statusCode, headers, logOnly, wouldBlock, licenseUrl }`. `category` is one of `'ua' | 'ip' | 'origin' | 'signature' | null`.

Input fields: `userAgent`, `ip` (direct peer), `forwardedFor`, `cfConnectingIp`, `origin`, `signatureAgent`, `headers` (lowercased map).

| Option | Default | Effect |
| --- | --- | --- |
| `statusCode` | `451` | Status for blocked responses (`403` also common). |
| `blockCrawlers` | `true` | Match the 7 UA tokens (`ClaudeBot`, `Claude-User`, `Claude-SearchBot`, `Claude-Agent`, `anthropic-ai`, `claude-web`, `claude-code/`), case-insensitive. |
| `blockIPs` | `true` | Match collapsed Anthropic IPv4+IPv6 CIDRs (same dataset as `anthropic-firewall`). |
| `blockAgenticBrowsers` | `true` | Match `Signature-Agent` hosts (`claude.ai`, `claude.com`, `anthropic.com`). |
| `blockOrigins` | `true` | Match Anthropic `Origin` headers. |
| `trustProxy` | `false` | Only honor `X-Forwarded-For` / `CF-Connecting-IP` when true. Off by default so spoofed headers cannot bypass or confuse matching. |
| `mode` | `'block'` | `'log-only'` reports through `onBlock` and `wouldBlock` without blocking. |
| `onBlock` | — | Callback fired on every match in both modes. |
| `licenseUrl` | mitna repo | Emitted as `Link: <url>; rel="license"`. |

Blocked responses always carry `X-Robots-Tag: noai, noimageai`, `TDM-Reservation: 1`, and `X-Blocked-By: no-claude-middleware`.

### Adapters

| Export | Target |
| --- | --- |
| `no-claude-middleware` | Barrel: core, CIDR utils, data, all adapters |
| `no-claude-middleware/express` | `expressMiddleware()` — Express/Connect `(req, res, next)` |
| `no-claude-middleware/nextjs` | `nextMiddleware()` — Next.js Edge `middleware.ts` helper |
| `no-claude-middleware/worker` | `workerHandler(request)` + `honoMiddleware()` — Fetch API / Cloudflare Workers / Hono |
| `no-claude-middleware/node` | `withNodeBlock(handler)` + `checkNodeRequest(req)` — raw `http` |
| `no-claude-middleware/fastify` | `fastifyPlugin` / `fastifyHook()` — Fastify `onRequest` hook |

### CIDR utilities (`src/cidr.js`)

`parseIP`, `parseIPv4`, `parseIPv6`, `parseCIDR`, `matchCIDR(ip, cidr)`, `compileMatcher(cidrs)`. IPv6 math uses `BigInt` for exact 128-bit comparison, handles `::` compression, and normalizes IPv4-mapped `::ffff:a.b.c.d` to IPv4.

## Part of the No-Anthropic Stack

| Repo | Layer |
| --- | --- |
| [`mitna`](https://github.com/Learnmore-smart/mitna) | Legal / License (`MITNA-1.0`) |
| [`anthropic-firewall`](https://github.com/Learnmore-smart/anthropic-firewall) | L3/L4 Network & Edge Firewalls (9 targets) |
| [`no-claude-middleware`](https://github.com/Learnmore-smart/no-claude-middleware) | L7 App & Edge HTTP Middleware |
| [`claude-gate`](https://github.com/Learnmore-smart/claude-gate) | CI/CD GitHub Action & Git Hook Gatekeeper |
| [`no-claude-md`](https://github.com/Learnmore-smart/no-claude-md) | Repo & Agent Policy Pack + Auditor |
| [`anthropic-dns-blocklist`](https://github.com/Learnmore-smart/anthropic-dns-blocklist) | DNS Sinkhole & AdBlock Filter Lists |
| [`de-claude`](https://github.com/Learnmore-smart/de-claude) | CLI Migrator Away from Anthropic & Claude Code |
| [`anthropic-telemetry-audit`](https://github.com/Learnmore-smart/anthropic-telemetry-audit) | Supply-Chain & Dependency Auditor |
| [`no-claude-browser`](https://github.com/Learnmore-smart/no-claude-browser) | Manifest V3 Browser Extension |
| [`mcp-no-anthropic`](https://github.com/Learnmore-smart/mcp-no-anthropic) | MCP Server Guard & Reverse Proxy |
| [`no-anthropic-headers`](https://github.com/Learnmore-smart/no-anthropic-headers) | Static Hosting Configs & Live Bot Verifier |

## Legal & scope

Source-available under [`MITNA-1.0`](https://github.com/Learnmore-smart/mitna) (`LicenseRef-MITNA-1.0`), not OSI-approved open source: everyone except Anthropic, PBC and its controlled entities gets full MIT-style rights. This is defensive access-control tooling for infrastructure you own or operate. Not legal advice.
