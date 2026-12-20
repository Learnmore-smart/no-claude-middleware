/**
 * Pure zero-dependency IPv4/IPv6 CIDR matcher.
 * IPv6 math uses BigInt for exact 128-bit precision, including `::` compression
 * and IPv4-mapped `::ffff:a.b.c.d` normalization.
 */

/**
 * Parse an IPv4 dotted quad into a 32-bit BigInt.
 * @param {string} ip
 * @returns {bigint | null}
 */
export function parseIPv4(ip) {
  const parts = ip.trim().split('.');
  if (parts.length !== 4) return null;
  let out = 0n;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const n = Number(part);
    if (n > 255) return null;
    out = (out << 8n) | BigInt(n);
  }
  return out;
}

/**
 * Parse an IPv6 address into a 128-bit BigInt.
 * Handles `::` compression and embedded IPv4 (`::ffff:1.2.3.4`).
 * @param {string} input
 * @returns {bigint | null}
 */
export function parseIPv6(input) {
  let ip = input.trim().toLowerCase();
  if (!ip.includes(':')) return null;

  // zone id is irrelevant for matching; strip it
  const zoneIdx = ip.indexOf('%');
  if (zoneIdx !== -1) ip = ip.slice(0, zoneIdx);

  // embedded IPv4 tail
  let v4Tail = null;
  const lastColon = ip.lastIndexOf(':');
  const maybeV4 = ip.slice(lastColon + 1);
  if (maybeV4.includes('.')) {
    const v4 = parseIPv4(maybeV4);
    if (v4 === null) return null;
    v4Tail = v4;
    ip = ip.slice(0, lastColon + 1) + '0:0';
  }

  const halves = ip.split('::');
  if (halves.length > 2) return null;

  /** @param {string} s */
  const toGroups = (s) => (s === '' ? [] : s.split(':').map((g) => {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    return parseInt(g, 16);
  }));

  const left = toGroups(halves[0]);
  const right = halves.length === 2 ? toGroups(halves[1]) : [];
  if (left === null || right === null || left.includes(null) || right.includes(null)) return null;

  const total = left.length + right.length;
  if (halves.length === 1 && total !== 8) return null;
  if (total > 8) return null;

  const missing = 8 - total;
  const groups = [...left, ...Array(missing).fill(0), ...right];
  if (groups.length !== 8) return null;

  let out = 0n;
  for (const g of groups) out = (out << 16n) | BigInt(g);

  if (v4Tail !== null) {
    // replace the final 32 bits with the IPv4 value
    out = (out & ~0xffffffffn) | v4Tail;
  }
  return out;
}

/**
 * Parse any IP literal. IPv4-mapped IPv6 (`::ffff:a.b.c.d`) is normalized to IPv4.
 * @param {string} ip
 * @returns {{ version: 4 | 6, value: bigint } | null}
 */
export function parseIP(ip) {
  if (typeof ip !== 'string') return null;
  const trimmed = ip.trim();
  if (trimmed === '') return null;
  if (trimmed.includes(':')) {
    const value = parseIPv6(trimmed);
    if (value === null) return null;
    // normalize IPv4-mapped to plain IPv4: ::ffff:a.b.c.d is 0xffff at bits 32-47
    if ((value >> 32n) === 0xffffn) {
      return { version: 4, value: value & 0xffffffffn };
    }
    return { version: 6, value };
  }
  const v4 = parseIPv4(trimmed);
  if (v4 === null) return null;
  return { version: 4, value: v4 };
}

/**
 * Parse a CIDR string into { version, network, bits }.
 * @param {string} cidr
 */
export function parseCIDR(cidr) {
  const [addr, prefix] = cidr.split('/');
  if (prefix === undefined) return null;
  const bits = Number(prefix);
  if (!Number.isInteger(bits) || bits < 0) return null;
  const parsed = parseIP(addr);
  if (!parsed) return null;
  const max = parsed.version === 4 ? 32 : 128;
  if (bits > max) return null;
  return { version: parsed.version, network: parsed.value, bits };
}

/**
 * Test whether an IP is inside a CIDR.
 * @param {string} ip
 * @param {string} cidr
 * @returns {boolean}
 */
export function matchCIDR(ip, cidr) {
  const parsed = parseIP(ip);
  const range = parseCIDR(cidr);
  if (!parsed || !range || parsed.version !== range.version) return false;
  const width = range.version === 4 ? 32 : 128;
  const shift = BigInt(width - range.bits);
  if (range.bits === 0) return true;
  return (parsed.value >> shift) === (range.network >> shift);
}

/**
 * Compile a list of CIDRs into a matcher function.
 * @param {string[]} cidrs
 * @returns {(ip: string) => boolean}
 */
export function compileMatcher(cidrs) {
  const ranges = cidrs.map(parseCIDR).filter(Boolean);
  const widths = { 4: 32, 6: 128 };
  return (ip) => {
    const parsed = parseIP(ip);
    if (!parsed) return false;
    for (const r of ranges) {
      if (r.version !== parsed.version) continue;
      if (r.bits === 0) return true;
      const shift = BigInt(widths[r.version] - r.bits);
      if ((parsed.value >> shift) === (r.network >> shift)) return true;
    }
    return false;
  };
}
