import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';

import { evaluateRequest, blockedBody } from '../src/core.js';
import { parseIP, matchCIDR, compileMatcher } from '../src/cidr.js';
import { IPV4_CIDRS, IPV6_CIDRS } from '../src/data.js';
import { expressMiddleware } from '../src/adapters/express.js';
import { withNodeBlock } from '../src/adapters/node.js';

describe('cidr parsing and matching', () => {
  test('IPv4 matching', () => {
    assert.equal(matchCIDR('160.79.104.10', '160.79.104.0/21'), true);
    assert.equal(matchCIDR('153.61.224.5', '153.61.224.0/22'), true);
    assert.equal(matchCIDR('160.79.112.1', '160.79.104.0/21'), false);
  });

  test('IPv6 matching with compression', () => {
    assert.equal(matchCIDR('2607:6bc0::1', '2607:6bc0::/48'), true);
    assert.equal(matchCIDR('2607:6bc0:11::1', '2607:6bc0:11::/48'), true);
    assert.equal(matchCIDR('2607:6bc0:0000:0000:0000:0000:0000:0001', '2607:6bc0::/48'), true);
    assert.equal(matchCIDR('2607:6bc0:22::1', '2607:6bc0::/48'), false);
  });

  test('IPv4-mapped IPv6 normalizes to IPv4', () => {
    const parsed = parseIP('::ffff:160.79.104.5');
    assert.equal(parsed.version, 4);
    assert.equal(matchCIDR('::ffff:160.79.104.5', '160.79.104.0/21'), true);
  });

  test('non-matching public IPs', () => {
    assert.equal(matchCIDR('8.8.8.8', '160.79.104.0/21'), false);
    assert.equal(matchCIDR('2001:4860:4860::8888', '2607:6bc0::/48'), false);
    const matcher = compileMatcher([...IPV4_CIDRS, ...IPV6_CIDRS]);
    assert.equal(matcher('8.8.8.8'), false);
    assert.equal(matcher('2001:4860:4860::8888'), false);
    assert.equal(matcher('160.79.105.9'), true);
    assert.equal(matcher('2607:6bc0::99'), true);
  });

  test('garbage input rejected', () => {
    assert.equal(parseIP('not-an-ip'), null);
    assert.equal(parseIP('999.1.1.1'), null);
    assert.equal(parseIP(''), null);
    assert.equal(matchCIDR('::zzz', '2607:6bc0::/48'), false);
  });
});

describe('evaluateRequest user agents', () => {
  const tokens = ['ClaudeBot', 'Claude-User', 'Claude-SearchBot', 'Claude-Agent', 'anthropic-ai', 'claude-web', 'claude-code/'];
  for (const token of tokens) {
    test(`blocks UA token ${token} (case-insensitive)`, () => {
      const r = evaluateRequest({ userAgent: `Mozilla/5.0 (compatible; ${token.toLowerCase()} 1.0)` });
      assert.equal(r.wouldBlock, true);
      assert.equal(r.category, 'ua');
    });
  }

  test('passes a normal browser UA', () => {
    const r = evaluateRequest({ userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0' });
    assert.equal(r.blocked, false);
    assert.equal(r.reason, null);
  });
});

describe('evaluateRequest trust and modes', () => {
  test('trustProxy false ignores X-Forwarded-For', () => {
    const r = evaluateRequest({ ip: '8.8.8.8', forwardedFor: '160.79.104.5' });
    assert.equal(r.blocked, false);
  });

  test('trustProxy true reads X-Forwarded-For', () => {
    const r = evaluateRequest({ ip: '8.8.8.8', forwardedFor: '160.79.104.5, 10.0.0.1' }, { trustProxy: true });
    assert.equal(r.wouldBlock, true);
    assert.equal(r.category, 'ip');
  });

  test('direct peer IP blocks regardless of proxy trust', () => {
    const r = evaluateRequest({ ip: '153.61.224.10' });
    assert.equal(r.wouldBlock, true);
    assert.equal(r.category, 'ip');
  });

  test('mode log-only reports but does not block', () => {
    const r = evaluateRequest({ userAgent: 'ClaudeBot/1.0' }, { mode: 'log-only' });
    assert.equal(r.wouldBlock, true);
    assert.equal(r.blocked, false);
    assert.equal(r.logOnly, true);
  });

  test('onBlock fires in both modes', () => {
    let hits = 0;
    evaluateRequest({ userAgent: 'ClaudeBot/1.0' }, { onBlock: () => { hits += 1; } });
    evaluateRequest({ userAgent: 'ClaudeBot/1.0' }, { mode: 'log-only', onBlock: () => { hits += 1; } });
    assert.equal(hits, 2);
  });

  test('headers carry TDM and license markers', () => {
    const r = evaluateRequest({ userAgent: 'ClaudeBot/1.0' });
    assert.equal(r.headers['x-robots-tag'], 'noai, noimageai');
    assert.equal(r.headers['tdm-reservation'], '1');
    assert.equal(r.headers['x-blocked-by'], 'no-claude-middleware');
    assert.match(r.headers.link, /rel="license"/);
    assert.equal(r.statusCode, 451);
    const r403 = evaluateRequest({ userAgent: 'ClaudeBot/1.0' }, { statusCode: 403 });
    assert.equal(r403.statusCode, 403);
  });

  test('signature-agent and origin markers', () => {
    const r1 = evaluateRequest({ signatureAgent: 'https://claude.ai' });
    assert.equal(r1.wouldBlock, true);
    assert.equal(r1.category, 'signature');
    const r2 = evaluateRequest({ origin: 'https://claude.com' });
    assert.equal(r2.wouldBlock, true);
    assert.equal(r2.category, 'origin');
  });
});

function listen(server) {
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => resolve(server.address().port));
  });
}

function get(port, headers = {}) {
  return new Promise((resolve, reject) => {
    const req = http.get({ host: '127.0.0.1', port, path: '/', headers }, (res) => {
      let body = '';
      res.on('data', (c) => { body += c; });
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body }));
    });
    req.on('error', reject);
  });
}

describe('live http integration', () => {
  test('node adapter blocks Claude UA end-to-end', async () => {
    const server = http.createServer(withNodeBlock((req, res) => {
      res.writeHead(200);
      res.end('ok');
    }));
    const port = await listen(server);
    try {
      const blockedRes = await get(port, { 'user-agent': 'ClaudeBot/1.0' });
      assert.equal(blockedRes.status, 451);
      assert.equal(blockedRes.headers['x-blocked-by'], 'no-claude-middleware');
      assert.match(blockedRes.body, /Unavailable For Legal Reasons/);

      const clean = await get(port, { 'user-agent': 'curl/8.0' });
      assert.equal(clean.status, 200);
      assert.equal(clean.body, 'ok');
    } finally {
      server.close();
    }
  });

  test('express adapter blocks and passes end-to-end', async () => {
    const middleware = expressMiddleware();
    const server = http.createServer((req, res) => {
      middleware(req, res, () => {
        res.writeHead(200);
        res.end('express-ok');
      });
    });
    const port = await listen(server);
    try {
      const blockedRes = await get(port, { 'user-agent': 'claude-code/1.0' });
      assert.equal(blockedRes.status, 451);
      assert.match(blockedRes.body, /not licensed/);

      const clean = await get(port, { 'user-agent': 'curl/8.0' });
      assert.equal(clean.status, 200);
      assert.equal(clean.body, 'express-ok');
    } finally {
      server.close();
    }
  });

  test('403 statusCode option is honored in live responses', async () => {
    const server = http.createServer(withNodeBlock((req, res) => {
      res.writeHead(200);
      res.end('ok');
    }, { statusCode: 403 }));
    const port = await listen(server);
    try {
      const r = await get(port, { 'user-agent': 'anthropic-ai crawler' });
      assert.equal(r.status, 403);
    } finally {
      server.close();
    }
  });

  test('blockedBody includes license url', () => {
    const r = evaluateRequest({ userAgent: 'ClaudeBot/1.0' });
    assert.match(blockedBody(r), /Learnmore-smart\/mitna/);
  });
});

describe('hostname extraction strictness', () => {
  test('spoofed substring hostnames do NOT match', () => {
    const r1 = evaluateRequest({ origin: 'https://my-claude.ai.attacker.example' });
    assert.equal(r1.wouldBlock, false);
    const r2 = evaluateRequest({ origin: 'https://notclaude.ai' });
    assert.equal(r2.wouldBlock, false);
    const r3 = evaluateRequest({ signatureAgent: 'https://claude.ai.evil.example' });
    assert.equal(r3.wouldBlock, false);
  });

  test('real Anthropic hosts and subdomains match', () => {
    assert.equal(evaluateRequest({ origin: 'https://claude.ai' }).wouldBlock, true);
    assert.equal(evaluateRequest({ origin: 'https://platform.claude.com' }).wouldBlock, true);
    assert.equal(evaluateRequest({ origin: 'claude.ai' }).wouldBlock, true);
  });

  test('RFC 8941 quoted Signature-Agent matches', () => {
    const r = evaluateRequest({ signatureAgent: '"https://claude.ai"' });
    assert.equal(r.wouldBlock, true);
    assert.equal(r.category, 'signature');
  });

  test('Signature-Agent with parameters matches host correctly', () => {
    const r = evaluateRequest({ signatureAgent: '"https://claude.ai";sig=abc' });
    // no scheme-parseable host after stripping quotes+params is not claude.ai exactly,
    // but URL parsing handles it: host extraction takes care of the pathless form
    assert.equal(r.wouldBlock, true);
  });
});

describe('agentic ip separation', () => {
  test('blockAgenticBrowsers false allows standalone SAIL ip', () => {
    const r = evaluateRequest({ ip: '136.71.21.147' }, { blockAgenticBrowsers: false });
    assert.equal(r.wouldBlock, false);
  });

  test('blockAgenticBrowsers true (default) blocks standalone SAIL ip', () => {
    const r = evaluateRequest({ ip: '136.71.21.147' });
    assert.equal(r.wouldBlock, true);
    assert.equal(r.category, 'ip');
    assert.match(r.matchedRule, /^ip-agentic:/);
  });

  test('core service range still blocked when agentic blocking disabled', () => {
    const r = evaluateRequest({ ip: '160.79.104.5' }, { blockAgenticBrowsers: false });
    assert.equal(r.wouldBlock, true);
    assert.equal(r.matchedRule, 'ip:160.79.104.5');
  });

  test('blockIPs false disables both core and agentic ip blocking', () => {
    const r = evaluateRequest({ ip: '136.71.21.147' }, { blockIPs: false });
    assert.equal(r.wouldBlock, false);
  });
});
