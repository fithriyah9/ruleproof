import { test } from "node:test";
import assert from "node:assert/strict";
import { parsePolicy } from "../src/parse.ts";
import { parseCidr, formatCidr } from "../src/ip.ts";

test("valid DSL: comments, tabs, field order, priorities, IPv6", () => {
  const p = parsePolicy(
    "# heading\n" +
      "default deny\n" +
      "allow priority 10 dport 443 dst any src 2001:db8::/32 proto tcp\n" +
      "deny\tpriority 20 proto icmp src ::/0 dst any # trailing comment\n",
  );
  assert.equal(p.rules.length, 2);
  assert.equal(p.rules[0].proto, "tcp");
  assert.equal(p.rules[1].src?.prefix, 0);
});

test("valid: embedded IPv4 in IPv6, uppercase hex, CRLF", () => {
  const p = parsePolicy(
    "allow proto any src ::FFFF:192.0.2.0/120 dst any\r\n",
  );
  assert.equal(p.rules.length, 1);
  assert.equal(formatCidr(parseCidr("2001:0DB8:0000:0000:0000:0000:0000:0000/32")), "2001:db8::/32");
});

test("valid JSON IR and AWS subset", () => {
  const a = parsePolicy(
    '{"version":1,"rules":[{"action":"allow","proto":"udp","src":"any","dst":"10.0.0.0/8","dport":[53,53]}]}',
  );
  assert.equal(a.defaultAction, "deny");
  const b = parsePolicy(
    '{"ingress":[{"protocol":"-1","fromPort":-1,"toPort":-1,"cidrIpv6":"::/0"}]}',
  );
  assert.equal(b.rules[0].proto, "any");
});

// Every entry must be rejected. These are the ambiguous/hostile shapes a
// lenient parser would silently reinterpret.
const HOSTILE: [string, string][] = [
  ["octal-looking IPv4", "allow proto tcp src 010.0.0.0/8 dst any"],
  ["IPv4 shorthand", "allow proto tcp src 10.1/16 dst any"],
  ["IPv4 hex", "allow proto tcp src 0x0a000000/8 dst any"],
  ["IPv4 octet >255", "allow proto tcp src 10.0.0.256/32 dst any"],
  ["IPv4 trailing dot", "allow proto tcp src 10.0.0.0./8 dst any"],
  ["IPv4 five octets", "allow proto tcp src 10.0.0.0.1/8 dst any"],
  ["host bits set v4", "allow proto tcp src 10.0.0.1/8 dst any"],
  ["host bits set v6", "allow proto tcp src 2001:db8::1/32 dst any"],
  ["prefix too big v4", "allow proto tcp src 10.0.0.0/33 dst any"],
  ["prefix too big v6", "allow proto tcp src ::/129 dst any"],
  ["prefix leading zero", "allow proto tcp src 10.0.0.0/08 dst any"],
  ["prefix missing", "allow proto tcp src 10.0.0.0 dst any"],
  ["negative prefix", "allow proto tcp src 10.0.0.0/-1 dst any"],
  ["double ::", "allow proto tcp src 2001::db8::/32 dst any"],
  [":: compresses nothing", "allow proto tcp src 1:2:3:4:5:6:7:8::/128 dst any"],
  ["IPv6 group too long", "allow proto tcp src 12345::/16 dst any"],
  ["IPv6 zone id", "allow proto tcp src fe80::/10%eth0 dst any"],
  ["IPv6 too few groups", "allow proto tcp src 1:2:3:4:5:6:7/112 dst any"],
  ["IPv6 single leading colon", "allow proto tcp src :1:2:3:4:5:6:7:8/128 dst any"],
  ["embedded v4 octal", "allow proto tcp src ::ffff:010.0.2.0/120 dst any"],
  ["port >65535", "allow proto tcp src any dst any dport 65536"],
  ["port leading zero", "allow proto tcp src any dst any dport 0443"],
  ["port range reversed", "allow proto tcp src any dst any dport 443-80"],
  ["port negative", "allow proto tcp src any dst any dport -1"],
  ["port named service", "allow proto tcp src any dst any dport https"],
  ["ports with icmp", "allow proto icmp src any dst any dport 8"],
  ["ports with any", "allow proto any src any dst any sport 1024"],
  ["mixed families", "allow proto tcp src 10.0.0.0/8 dst 2001:db8::/32"],
  ["unknown proto", "allow proto gre src any dst any"],
  ["unknown field", "allow proto tcp src any dst any stateful yes"],
  ["duplicate field", "allow proto tcp proto udp src any dst any"],
  ["missing dst", "allow proto tcp src any"],
  ["missing value", "allow proto tcp src any dst"],
  ["unknown action", "permit proto tcp src any dst any"],
  ["duplicate default", "default deny\ndefault allow"],
  ["bad default", "default reject"],
  ["priority not increasing", "allow priority 10 proto tcp src any dst any\ndeny priority 10 proto tcp src any dst any"],
  ["priority decreasing", "allow priority 20 proto tcp src any dst any\ndeny priority 10 proto tcp src any dst any"],
  ["priority on some rules", "allow priority 10 proto tcp src any dst any\ndeny proto tcp src any dst any"],
  ["priority leading zero", "allow priority 010 proto tcp src any dst any"],
  ["uppercase keyword", "ALLOW proto tcp src any dst any"],
  ["BOM", "﻿allow proto tcp src any dst any"],
  ["NUL byte", "allow proto tcp src any dst any\u0000"],
  ["unicode homoglyph field", "allow proto tcp src any dst any dport 443\u00a0"],
  ["JSON duplicate key", '{"version":1,"version":1,"rules":[]}'],
  ["JSON duplicate nested key", '{"version":1,"rules":[{"action":"allow","action":"deny","proto":"tcp","src":"any","dst":"any"}]}'],
  ["JSON unknown key", '{"version":1,"rules":[],"extra":true}'],
  ["JSON unknown rule key", '{"version":1,"rules":[{"action":"allow","proto":"tcp","src":"any","dst":"any","log":true}]}'],
  ["JSON version string", '{"version":"1","rules":[]}'],
  ["JSON port as string", '{"version":1,"rules":[{"action":"allow","proto":"tcp","src":"any","dst":"any","dport":"443"}]}'],
  ["JSON port float", '{"version":1,"rules":[{"action":"allow","proto":"tcp","src":"any","dst":"any","dport":443.5}]}'],
  ["JSON port range reversed", '{"version":1,"rules":[{"action":"allow","proto":"tcp","src":"any","dst":"any","dport":[443,80]}]}'],
  ["JSON rules not array", '{"version":1,"rules":{}}'],
  ["JSON trailing garbage", '{"version":1,"rules":[]} garbage'],
  ["AWS icmp type in port", '{"ingress":[{"protocol":"icmp","fromPort":8,"toPort":-1,"cidrIpv4":"0.0.0.0/0"}]}'],
  ["AWS -1 with ports", '{"ingress":[{"protocol":"-1","fromPort":0,"toPort":65535,"cidrIpv4":"0.0.0.0/0"}]}'],
  ["AWS both cidrs", '{"ingress":[{"protocol":"tcp","fromPort":80,"toPort":80,"cidrIpv4":"0.0.0.0/0","cidrIpv6":"::/0"}]}'],
  ["AWS cidr family mismatch", '{"ingress":[{"protocol":"tcp","fromPort":80,"toPort":80,"cidrIpv4":"::/0"}]}'],
  ["AWS missing ports tcp", '{"ingress":[{"protocol":"tcp","cidrIpv4":"0.0.0.0/0"}]}'],
  ["AWS unknown key", '{"ingress":[{"protocol":"tcp","fromPort":80,"toPort":80,"cidrIpv4":"0.0.0.0/0","groupId":"sg-1"}]}'],
  ["AWS protocol number", '{"ingress":[{"protocol":6,"fromPort":80,"toPort":80,"cidrIpv4":"0.0.0.0/0"}]}'],
  ["empty-ish garbage", "hello world"],
];

for (const [name, input] of HOSTILE) {
  test(`hostile rejected: ${name}`, () => {
    assert.throws(() => parsePolicy(input), undefined, name);
  });
}

test("hostile corpus size is at least 50", () => {
  assert.ok(HOSTILE.length >= 50, `only ${HOSTILE.length}`);
});

test("empty policy is valid (default deny, no rules)", () => {
  const p = parsePolicy("");
  assert.equal(p.rules.length, 0);
  assert.equal(p.defaultAction, "deny");
});

test("oversized input and overlong line are rejected cleanly", () => {
  assert.throws(() => parsePolicy("#" + "x".repeat(1024 * 1024)));
  assert.throws(() => parsePolicy("#" + "x".repeat(5000)));
});

test("error messages carry line and column", () => {
  try {
    parsePolicy("allow proto tcp src any dst any\nallow proto tcp src 010.0.0.0/8 dst any");
    assert.fail("should have thrown");
  } catch (e) {
    assert.match((e as Error).message, /line 2, col \d+/);
  }
});
