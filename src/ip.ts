// Strict IP / CIDR parsing and formatting. Fail-closed: anything that two
// reasonable parsers could read differently is rejected, never guessed.
// No regular expressions are used anywhere in this project.
import { ParseError } from "./model.ts";
import type { Cidr, Family } from "./model.ts";

export function bitsOf(family: Family): number {
  return family === 4 ? 32 : 128;
}

export function maxAddr(family: Family): bigint {
  return (1n << BigInt(bitsOf(family))) - 1n;
}

// Decimal integer, digits only, no leading zero unless the value is "0".
export function parseDecimalStrict(s: string, what: string): number {
  if (s.length === 0) throw new ParseError(`missing ${what}`);
  if (s.length > 10) throw new ParseError(`${what} too large: '${s}'`);
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c < 48 || c > 57) throw new ParseError(`invalid ${what}: '${s}'`);
  }
  if (s.length > 1 && s.charCodeAt(0) === 48) {
    throw new ParseError(`${what} has a leading zero (ambiguous): '${s}'`);
  }
  return Number(s);
}

export function parsePort(s: string): number {
  const n = parseDecimalStrict(s, "port");
  if (n > 65535) throw new ParseError(`port out of range 0-65535: '${s}'`);
  return n;
}

export function parsePortRange(s: string): [number, number] {
  const dash = s.indexOf("-");
  if (dash === -1) {
    const p = parsePort(s);
    return [p, p];
  }
  if (s.indexOf("-", dash + 1) !== -1) {
    throw new ParseError(`invalid port range: '${s}'`);
  }
  const lo = parsePort(s.slice(0, dash));
  const hi = parsePort(s.slice(dash + 1));
  if (lo > hi) throw new ParseError(`port range lo > hi: '${s}'`);
  return [lo, hi];
}

export function parseIPv4(s: string): bigint {
  const parts = s.split(".");
  if (parts.length !== 4) {
    throw new ParseError(`IPv4 address must have exactly 4 octets: '${s}'`);
  }
  let value = 0n;
  for (const part of parts) {
    if (part.length > 3) throw new ParseError(`invalid IPv4 octet: '${part}'`);
    const n = parseDecimalStrict(part, "IPv4 octet");
    if (n > 255) throw new ParseError(`IPv4 octet out of range 0-255: '${part}'`);
    value = (value << 8n) | BigInt(n);
  }
  return value;
}

function parseHexGroup(s: string): number {
  if (s.length === 0 || s.length > 4) {
    throw new ParseError(`invalid IPv6 group: '${s}'`);
  }
  let value = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    let d: number;
    if (c >= 48 && c <= 57) d = c - 48;
    else if (c >= 97 && c <= 102) d = c - 87;
    else if (c >= 65 && c <= 70) d = c - 55;
    else throw new ParseError(`invalid IPv6 group: '${s}'`);
    value = value * 16 + d;
  }
  return value;
}

export function parseIPv6(s: string): bigint {
  if (s.length === 0) throw new ParseError("empty IPv6 address");
  if (s.indexOf("%") !== -1) {
    throw new ParseError(`IPv6 zone ids are not allowed: '${s}'`);
  }
  let rest = s;
  let embedded: number[] = [];
  if (s.indexOf(".") !== -1) {
    // Embedded strict IPv4 must be the final component.
    const lastColon = s.lastIndexOf(":");
    if (lastColon === -1) throw new ParseError(`invalid IPv6 address: '${s}'`);
    const v4 = parseIPv4(s.slice(lastColon + 1));
    embedded = [Number(v4 >> 16n), Number(v4 & 0xffffn)];
    rest = s.slice(0, lastColon);
    // "::ffff:1.2.3.4" -> rest "::ffff"; "1.2.3.4" handled above.
    // A trailing "::" before the v4 ("::1.2.3.4") leaves rest ":" -> fix.
    if (rest.endsWith(":")) rest = rest + ":";
  }
  const dc = rest.indexOf("::");
  let groups: number[];
  if (dc !== -1) {
    if (rest.indexOf("::", dc + 2) !== -1) {
      throw new ParseError(`IPv6 address has more than one '::': '${s}'`);
    }
    const leftText = rest.slice(0, dc);
    const rightText = rest.slice(dc + 2);
    const left = leftText === "" ? [] : leftText.split(":").map(parseHexGroup);
    const right = rightText === "" ? [] : rightText.split(":").map(parseHexGroup);
    const total = left.length + right.length + embedded.length;
    if (total >= 8) {
      throw new ParseError(`'::' must compress at least one group: '${s}'`);
    }
    groups = left.concat(new Array(8 - total).fill(0), right, embedded);
  } else {
    if (rest.startsWith(":") || rest.endsWith(":")) {
      throw new ParseError(`invalid IPv6 address: '${s}'`);
    }
    groups = rest.split(":").map(parseHexGroup).concat(embedded);
    if (groups.length !== 8) {
      throw new ParseError(`IPv6 address without '::' needs 8 groups: '${s}'`);
    }
  }
  let value = 0n;
  for (const g of groups) value = (value << 16n) | BigInt(g);
  return value;
}

export function parseAddress(s: string): { family: Family; value: bigint } {
  if (s.indexOf(":") !== -1) return { family: 6, value: parseIPv6(s) };
  if (s.indexOf(".") !== -1) return { family: 4, value: parseIPv4(s) };
  throw new ParseError(`not an IP address: '${s}'`);
}

export function parseCidr(s: string): Cidr {
  const slash = s.indexOf("/");
  if (slash === -1 || s.indexOf("/", slash + 1) !== -1) {
    throw new ParseError(`CIDR must be address/prefix: '${s}'`);
  }
  const { family, value } = parseAddress(s.slice(0, slash));
  const prefix = parseDecimalStrict(s.slice(slash + 1), "prefix length");
  const bits = bitsOf(family);
  if (prefix > bits) {
    throw new ParseError(`prefix length out of range 0-${bits}: '${s}'`);
  }
  const hostBits = BigInt(bits - prefix);
  const lo = hostBits === 0n ? value : (value >> hostBits) << hostBits;
  if (lo !== value) {
    throw new ParseError(
      `CIDR has host bits set (ambiguous host vs network): '${s}'`,
    );
  }
  const hi = lo + ((1n << hostBits) - 1n);
  return { family, lo, hi, prefix };
}

export function formatIPv4(value: bigint): string {
  const parts: string[] = [];
  for (let i = 3; i >= 0; i--) {
    parts.push(String(Number((value >> BigInt(i * 8)) & 0xffn)));
  }
  return parts.join(".");
}

export function formatIPv6(value: bigint): string {
  const groups: number[] = [];
  for (let i = 7; i >= 0; i--) {
    groups.push(Number((value >> BigInt(i * 16)) & 0xffffn));
  }
  // Longest run of zero groups, length >= 2, first one wins (RFC 5952).
  let bestStart = -1;
  let bestLen = 0;
  let i = 0;
  while (i < 8) {
    if (groups[i] === 0) {
      let j = i;
      while (j < 8 && groups[j] === 0) j++;
      if (j - i > bestLen) {
        bestLen = j - i;
        bestStart = i;
      }
      i = j;
    } else i++;
  }
  const hex = groups.map((g) => g.toString(16));
  if (bestLen < 2) return hex.join(":");
  const left = hex.slice(0, bestStart).join(":");
  const right = hex.slice(bestStart + bestLen).join(":");
  return left + "::" + right;
}

export function formatAddress(family: Family, value: bigint): string {
  return family === 4 ? formatIPv4(value) : formatIPv6(value);
}

export function formatCidr(c: Cidr): string {
  return formatAddress(c.family, c.lo) + "/" + c.prefix;
}

// Minimal CIDR decomposition of an inclusive interval.
export function intervalToCidrs(family: Family, lo: bigint, hi: bigint): Cidr[] {
  const bits = bitsOf(family);
  const out: Cidr[] = [];
  let cur = lo;
  while (cur <= hi) {
    // Largest block aligned at cur.
    let maxSize = 1n;
    while (
      cur % (maxSize * 2n) === 0n &&
      cur + maxSize * 2n - 1n <= hi &&
      maxSize * 2n <= (1n << BigInt(bits))
    ) {
      maxSize *= 2n;
    }
    let hostBits = 0;
    let tmp = maxSize;
    while (tmp > 1n) {
      tmp >>= 1n;
      hostBits++;
    }
    out.push({
      family,
      lo: cur,
      hi: cur + maxSize - 1n,
      prefix: bits - hostBits,
    });
    cur += maxSize;
  }
  return out;
}
