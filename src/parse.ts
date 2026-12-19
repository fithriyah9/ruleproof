// Strict parsers for the three input formats (DSL, JSON IR, AWS SG subset).
// Fail-closed throughout: unknown keys/keywords, duplicates, ambiguous
// numbers and addresses are all errors with positions where available.
import {
  MAX_INPUT_BYTES,
  MAX_LINE_CHARS,
  MAX_RULES,
  ParseError,
} from "./model.ts";
import type { Action, Cidr, Policy, Proto, Rule } from "./model.ts";
import { parseCidr, parseDecimalStrict, parsePortRange } from "./ip.ts";

function checkSize(text: string): void {
  // Byte length without allocating a copy for the common ASCII case.
  let bytes = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    bytes += c < 0x80 ? 1 : c < 0x800 ? 2 : 3;
    if (bytes > MAX_INPUT_BYTES) {
      throw new ParseError(`input exceeds ${MAX_INPUT_BYTES} bytes`);
    }
  }
}

function validateRule(rule: Rule, where: string): void {
  if (
    (rule.sport !== null || rule.dport !== null) &&
    rule.proto !== "tcp" &&
    rule.proto !== "udp"
  ) {
    throw new ParseError(
      `${where}: ports are only allowed with proto tcp/udp, not ${rule.proto}`,
    );
  }
  if (rule.src && rule.dst && rule.src.family !== rule.dst.family) {
    throw new ParseError(`${where}: src and dst address families differ`);
  }
}

function validatePolicy(policy: Policy): Policy {
  if (policy.rules.length > MAX_RULES) {
    throw new ParseError(`too many rules: ${policy.rules.length} > ${MAX_RULES}`);
  }
  let anyPriority = false;
  let allPriority = true;
  for (const r of policy.rules) {
    if (r.priority === null) allPriority = false;
    else anyPriority = true;
  }
  if (anyPriority && !allPriority) {
    throw new ParseError(
      "priority must be present on every rule or on none",
    );
  }
  if (anyPriority) {
    for (let i = 1; i < policy.rules.length; i++) {
      const prev = policy.rules[i - 1].priority as number;
      const cur = policy.rules[i].priority as number;
      if (cur <= prev) {
        throw new ParseError(
          `priorities must strictly increase (rule ${i + 1}: ${cur} after ${prev})`,
        );
      }
    }
  }
  return policy;
}

// ---------------------------------------------------------------- DSL ----

interface Token {
  text: string;
  col: number;
}

function tokenizeLine(line: string, lineNo: number): Token[] {
  const tokens: Token[] = [];
  let i = 0;
  while (i < line.length) {
    const c = line[i];
    if (c === " " || c === "\t") {
      i++;
      continue;
    }
    if (c === "#") break;
    const code = line.charCodeAt(i);
    if (code < 0x21 || code > 0x7e) {
      throw new ParseError(
        `illegal character U+${code.toString(16).toUpperCase()} in policy`,
        lineNo,
        i + 1,
      );
    }
    const start = i;
    while (i < line.length) {
      const ch = line[i];
      if (ch === " " || ch === "\t" || ch === "#") break;
      const cc = line.charCodeAt(i);
      if (cc < 0x21 || cc > 0x7e) {
        throw new ParseError("illegal character in token", lineNo, i + 1);
      }
      i++;
    }
    tokens.push({ text: line.slice(start, i), col: start + 1 });
  }
  return tokens;
}

function parseCidrOrAny(s: string): Cidr | null {
  if (s === "any") return null;
  return parseCidr(s);
}

export function parseDsl(text: string): Policy {
  checkSize(text);
  if (text.charCodeAt(0) === 0xfeff) {
    throw new ParseError("byte-order mark is not allowed", 1, 1);
  }
  const lines = text.split("\n");
  let defaultAction: Action = "deny";
  let sawDefault = false;
  const rules: Rule[] = [];
  for (let li = 0; li < lines.length; li++) {
    let line = lines[li];
    if (line.endsWith("\r")) line = line.slice(0, -1);
    if (line.length > MAX_LINE_CHARS) {
      throw new ParseError(`line exceeds ${MAX_LINE_CHARS} chars`, li + 1, 1);
    }
    if (line.indexOf("\r") !== -1) {
      throw new ParseError("stray carriage return", li + 1, line.indexOf("\r") + 1);
    }
    const tokens = tokenizeLine(line, li + 1);
    if (tokens.length === 0) continue;
    const head = tokens[0].text;
    if (head === "default") {
      if (sawDefault) {
        throw new ParseError("duplicate default line", li + 1, tokens[0].col);
      }
      if (tokens.length !== 2 || (tokens[1].text !== "allow" && tokens[1].text !== "deny")) {
        throw new ParseError("expected: default allow|deny", li + 1, tokens[0].col);
      }
      sawDefault = true;
      defaultAction = tokens[1].text as Action;
      continue;
    }
    if (head !== "allow" && head !== "deny") {
      throw new ParseError(
        `expected allow, deny or default, got '${head}'`,
        li + 1,
        tokens[0].col,
      );
    }
    const seen = new Set<string>();
    const rule: Rule = {
      action: head,
      priority: null,
      proto: "any",
      src: null,
      dst: null,
      sport: null,
      dport: null,
    };
    let haveProto = false;
    let haveSrc = false;
    let haveDst = false;
    let idx = 1;
    while (idx < tokens.length) {
      const key = tokens[idx];
      const value = tokens[idx + 1];
      if (!value) {
        throw new ParseError(`field '${key.text}' needs a value`, li + 1, key.col);
      }
      if (seen.has(key.text)) {
        throw new ParseError(`duplicate field '${key.text}'`, li + 1, key.col);
      }
      seen.add(key.text);
      try {
        switch (key.text) {
          case "priority": {
            const n = parseDecimalStrict(value.text, "priority");
            if (n > 1000000000) throw new ParseError("priority too large");
            rule.priority = n;
            break;
          }
          case "proto":
            if (
              value.text !== "tcp" && value.text !== "udp" &&
              value.text !== "icmp" && value.text !== "any"
            ) {
              throw new ParseError(`invalid proto '${value.text}'`);
            }
            rule.proto = value.text as Proto;
            haveProto = true;
            break;
          case "src":
            rule.src = parseCidrOrAny(value.text);
            haveSrc = true;
            break;
          case "dst":
            rule.dst = parseCidrOrAny(value.text);
            haveDst = true;
            break;
          case "sport":
            rule.sport = parsePortRange(value.text);
            break;
          case "dport":
            rule.dport = parsePortRange(value.text);
            break;
          default:
            throw new ParseError(`unknown field '${key.text}'`);
        }
      } catch (e) {
        if (e instanceof ParseError && e.line === 0) {
          throw new ParseError(e.message, li + 1, value.col);
        }
        throw e;
      }
      idx += 2;
    }
    if (!haveProto || !haveSrc || !haveDst) {
      throw new ParseError(
        "rule requires proto, src and dst fields",
        li + 1,
        tokens[0].col,
      );
    }
    try {
      validateRule(rule, `rule ${rules.length + 1}`);
    } catch (e) {
      if (e instanceof ParseError) {
        throw new ParseError(e.message, li + 1, tokens[0].col);
      }
      throw e;
    }
    rules.push(rule);
    if (rules.length > MAX_RULES) {
      throw new ParseError(`too many rules: > ${MAX_RULES}`, li + 1, 1);
    }
  }
  return validatePolicy({ defaultAction, rules });
}

// --------------------------------------------------------------- JSON ----

// JSON.parse silently keeps the last of duplicate keys; scan the raw text
// (iteratively, string-aware) and reject duplicates at any object level.
function rejectDuplicateKeys(text: string): void {
  const stack: (Set<string> | null)[] = [];
  let i = 0;
  const n = text.length;
  const readString = (): string => {
    // text[i] === '"'; returns the decoded string, advances past the quote.
    let out = "";
    i++;
    while (i < n) {
      const c = text[i];
      if (c === '"') {
        i++;
        return out;
      }
      if (c === "\\") {
        const esc = text[i + 1];
        if (esc === "u") {
          out += String.fromCharCode(parseInt(text.slice(i + 2, i + 6), 16));
          i += 6;
        } else {
          // Decode exactly as JSON.parse does, or duplicate detection
          // could be evaded (e.g. "a\nb" vs "a\u000ab" are the same key).
          const decoded: Record<string, string> = {
            '"': '"', "\\": "\\", "/": "/", b: "\b",
            f: "\f", n: "\n", r: "\r", t: "\t",
          };
          out += decoded[esc] ?? esc;
          i += 2;
        }
      } else {
        out += c;
        i++;
      }
    }
    return out; // unterminated: JSON.parse will report it
  };
  while (i < n) {
    const c = text[i];
    if (c === "{") {
      stack.push(new Set());
      i++;
    } else if (c === "[") {
      stack.push(null);
      i++;
    } else if (c === "}" || c === "]") {
      stack.pop();
      i++;
    } else if (c === '"') {
      const s = readString();
      // A string is a key iff the next non-space char is ':' and the
      // enclosing container is an object.
      let j = i;
      while (j < n && (text[j] === " " || text[j] === "\t" || text[j] === "\n" || text[j] === "\r")) j++;
      const top = stack[stack.length - 1];
      if (text[j] === ":" && top instanceof Set) {
        if (top.has(s)) throw new ParseError(`duplicate JSON key '${s}'`);
        top.add(s);
      }
    } else {
      i++;
    }
  }
}

// Every number in both JSON schemas is an integer, and JSON.parse would
// silently normalise 443.0, 1e3 and -0 to plain integers. The spec
// rejects those spellings, so scan raw number tokens (outside strings)
// and require the canonical integer form -?(0|[1-9][0-9]*), with -0
// rejected as ambiguous. Range checks happen after parsing.
function rejectNonCanonicalNumbers(text: string): void {
  let i = 0;
  const n = text.length;
  while (i < n) {
    const c = text[i];
    if (c === '"') {
      i++;
      while (i < n && text[i] !== '"') {
        if (text[i] === "\\") i++;
        i++;
      }
      i++;
    } else if (c === "-" || (c >= "0" && c <= "9")) {
      const start = i;
      if (c === "-") i++;
      while (i < n && text[i] >= "0" && text[i] <= "9") i++;
      const intPart = text.slice(start, i);
      if (i < n && (text[i] === "." || text[i] === "e" || text[i] === "E")) {
        throw new ParseError(
          "non-canonical JSON number (fractions/exponents are not integers here)",
        );
      }
      if (intPart === "-0" || intPart === "-" || intPart === "") {
        throw new ParseError(`non-canonical JSON number '${intPart}'`);
      }
    } else {
      i++;
    }
  }
}

function parseJsonStrict(text: string): unknown {
  checkSize(text);
  rejectDuplicateKeys(text);
  rejectNonCanonicalNumbers(text);
  try {
    return JSON.parse(text);
  } catch (e) {
    throw new ParseError(`invalid JSON: ${(e as Error).message}`);
  }
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function checkKeys(obj: Record<string, unknown>, allowed: string[], where: string): void {
  for (const k of Object.keys(obj)) {
    if (!allowed.includes(k)) {
      throw new ParseError(`${where}: unknown key '${k}'`);
    }
  }
}

function jsonInt(v: unknown, what: string, lo: number, hi: number): number {
  if (typeof v !== "number" || !Number.isInteger(v) || v < lo || v > hi) {
    throw new ParseError(`${what} must be an integer ${lo}-${hi}`);
  }
  return v;
}

function jsonPortRange(v: unknown, what: string): [number, number] {
  if (typeof v === "number") {
    const p = jsonInt(v, what, 0, 65535);
    return [p, p];
  }
  if (Array.isArray(v) && v.length === 2) {
    const lo = jsonInt(v[0], what, 0, 65535);
    const hi = jsonInt(v[1], what, 0, 65535);
    if (lo > hi) throw new ParseError(`${what}: lo > hi`);
    return [lo, hi];
  }
  throw new ParseError(`${what} must be a port or [lo, hi] pair`);
}

function jsonCidrOrAny(v: unknown, what: string): Cidr | null {
  if (v === "any") return null;
  if (typeof v !== "string") {
    throw new ParseError(`${what} must be a CIDR string or "any"`);
  }
  return parseCidr(v);
}

export function parseJsonIr(text: string): Policy {
  const root = parseJsonStrict(text);
  if (!isRecord(root)) throw new ParseError("policy JSON must be an object");
  checkKeys(root, ["version", "default", "rules"], "policy");
  if (root.version !== 1) throw new ParseError("version must be the number 1");
  let defaultAction: Action = "deny";
  if (root.default !== undefined) {
    if (root.default !== "allow" && root.default !== "deny") {
      throw new ParseError('default must be "allow" or "deny"');
    }
    defaultAction = root.default;
  }
  if (!Array.isArray(root.rules)) throw new ParseError("rules must be an array");
  if (root.rules.length > MAX_RULES) {
    throw new ParseError(`too many rules: > ${MAX_RULES}`);
  }
  const rules: Rule[] = root.rules.map((raw, i) => {
    const where = `rules[${i}]`;
    if (!isRecord(raw)) throw new ParseError(`${where} must be an object`);
    checkKeys(
      raw,
      ["action", "priority", "proto", "src", "dst", "sport", "dport"],
      where,
    );
    if (raw.action !== "allow" && raw.action !== "deny") {
      throw new ParseError(`${where}.action must be "allow" or "deny"`);
    }
    if (
      raw.proto !== "tcp" && raw.proto !== "udp" &&
      raw.proto !== "icmp" && raw.proto !== "any"
    ) {
      throw new ParseError(`${where}.proto must be tcp|udp|icmp|any`);
    }
    if (!("src" in raw) || !("dst" in raw)) {
      throw new ParseError(`${where} requires src and dst`);
    }
    const rule: Rule = {
      action: raw.action,
      priority: raw.priority === undefined
        ? null
        : jsonInt(raw.priority, `${where}.priority`, 0, 1000000000),
      proto: raw.proto,
      src: jsonCidrOrAny(raw.src, `${where}.src`),
      dst: jsonCidrOrAny(raw.dst, `${where}.dst`),
      sport: raw.sport === undefined ? null : jsonPortRange(raw.sport, `${where}.sport`),
      dport: raw.dport === undefined ? null : jsonPortRange(raw.dport, `${where}.dport`),
    };
    validateRule(rule, where);
    return rule;
  });
  return validatePolicy({ defaultAction, rules });
}

export function parseAwsSg(text: string): Policy {
  const root = parseJsonStrict(text);
  if (!isRecord(root)) throw new ParseError("security group JSON must be an object");
  checkKeys(root, ["ingress"], "security group");
  if (!Array.isArray(root.ingress)) {
    throw new ParseError("ingress must be an array");
  }
  if (root.ingress.length > MAX_RULES) {
    throw new ParseError(`too many rules: > ${MAX_RULES}`);
  }
  const rules: Rule[] = root.ingress.map((raw, i) => {
    const where = `ingress[${i}]`;
    if (!isRecord(raw)) throw new ParseError(`${where} must be an object`);
    checkKeys(raw, ["protocol", "fromPort", "toPort", "cidrIpv4", "cidrIpv6"], where);
    const has4 = "cidrIpv4" in raw;
    const has6 = "cidrIpv6" in raw;
    if (has4 === has6) {
      throw new ParseError(`${where}: exactly one of cidrIpv4/cidrIpv6 is required`);
    }
    if (typeof (has4 ? raw.cidrIpv4 : raw.cidrIpv6) !== "string") {
      throw new ParseError(`${where}: CIDR must be a string`);
    }
    const src = parseCidr((has4 ? raw.cidrIpv4 : raw.cidrIpv6) as string);
    if (src.family !== (has4 ? 4 : 6)) {
      throw new ParseError(`${where}: CIDR family does not match its key`);
    }
    const protoRaw = raw.protocol;
    let proto: Proto;
    let dport: [number, number] | null = null;
    if (protoRaw === "tcp" || protoRaw === "udp") {
      proto = protoRaw;
      if (!("fromPort" in raw) || !("toPort" in raw)) {
        throw new ParseError(`${where}: fromPort/toPort are required for ${protoRaw}`);
      }
      const lo = jsonInt(raw.fromPort, `${where}.fromPort`, 0, 65535);
      const hi = jsonInt(raw.toPort, `${where}.toPort`, 0, 65535);
      if (lo > hi) throw new ParseError(`${where}: fromPort > toPort`);
      dport = [lo, hi];
    } else if (protoRaw === "icmp" || protoRaw === "-1") {
      proto = protoRaw === "icmp" ? "icmp" : "any";
      const fp = raw.fromPort;
      const tp = raw.toPort;
      const okAbsent = fp === undefined && tp === undefined;
      const okMinusOne = fp === -1 && tp === -1;
      if (!okAbsent && !okMinusOne) {
        throw new ParseError(
          `${where}: ports for ${protoRaw} must be absent or -1/-1 ` +
            "(ICMP type/code encoding is ambiguous here and is rejected)",
        );
      }
    } else {
      throw new ParseError(`${where}.protocol must be tcp|udp|icmp|-1`);
    }
    const rule: Rule = {
      action: "allow",
      priority: null,
      proto,
      src,
      dst: null,
      sport: null,
      dport,
    };
    validateRule(rule, where);
    return rule;
  });
  return validatePolicy({ defaultAction: "deny", rules });
}

// Auto-detect: leading '{' (after whitespace) means JSON; an "ingress" key
// means the AWS subset, otherwise the JSON IR. Anything else is DSL.
export function parsePolicy(text: string): Policy {
  checkSize(text);
  let i = 0;
  while (i < text.length && (text[i] === " " || text[i] === "\t" || text[i] === "\n" || text[i] === "\r")) i++;
  if (text[i] === "{") {
    const root = parseJsonStrict(text);
    if (isRecord(root) && "ingress" in root) return parseAwsSg(text);
    return parseJsonIr(text);
  }
  return parseDsl(text);
}
