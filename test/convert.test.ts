import { test } from "node:test";
import assert from "node:assert/strict";
import { parsePolicy } from "../src/parse.ts";
import { policyToAwsSg, policyToDsl, policyToJson } from "../src/convert.ts";
import { comparePolicies } from "../src/solver.ts";
import { intervalToCidrs, formatCidr } from "../src/ip.ts";

const SAMPLES = [
  "default deny\nallow proto tcp src 10.0.0.0/8 dst 192.168.1.0/24 dport 443\n",
  "default allow\ndeny proto udp src any dst any dport 53\nallow proto icmp src 2001:db8::/32 dst any\n",
  "allow priority 5 proto tcp src any dst any sport 1024-65535 dport 80\nallow priority 9 proto any src ::/0 dst any\n",
  "",
];

test("DSL round-trip is semantics-preserving and idempotent", () => {
  for (const s of SAMPLES) {
    const a = parsePolicy(s);
    const text = policyToDsl(a);
    const b = parsePolicy(text);
    assert.equal(comparePolicies(a, b).equivalent, true);
    assert.equal(policyToDsl(b), text);
  }
});

test("JSON round-trip is semantics-preserving", () => {
  for (const s of SAMPLES) {
    const a = parsePolicy(s);
    const b = parsePolicy(policyToJson(a));
    assert.equal(comparePolicies(a, b).equivalent, true);
  }
});

test("AWS conversion succeeds when dst/sport-independent, with proof", () => {
  const a = parsePolicy(
    "allow proto tcp src 10.0.0.0/8 dst any dport 443\n" +
      "allow proto tcp src 10.0.0.0/8 dst any dport 80\n" +
      "allow proto icmp src 192.168.0.0/16 dst any\n",
  );
  const result = policyToAwsSg(a);
  assert.ok(result.ok);
  const back = parsePolicy(JSON.stringify({ ingress: result.ingress }));
  assert.equal(comparePolicies(a, back).equivalent, true);
});

test("AWS conversion of ALLOW\\DENY carve-out decomposes to CIDRs", () => {
  const a = parsePolicy(
    "deny proto tcp src 10.1.0.0/16 dst any dport 443\n" +
      "allow proto tcp src 10.0.0.0/8 dst any dport 443\n",
  );
  const result = policyToAwsSg(a);
  assert.ok(result.ok);
  assert.ok(result.ingress.length >= 2);
  const back = parsePolicy(JSON.stringify({ ingress: result.ingress }));
  assert.equal(comparePolicies(a, back).equivalent, true);
});

test("AWS conversion refuses dst-dependent policy with a witness", () => {
  const a = parsePolicy("allow proto tcp src 10.0.0.0/8 dst 192.168.1.0/24 dport 443");
  const result = policyToAwsSg(a);
  assert.equal(result.ok, false);
  if (!result.ok) {
    assert.equal(result.witness.aAction, "deny");
    assert.equal(result.witness.bAction, "allow");
  }
});

test("AWS conversion refuses sport-dependent policy", () => {
  const a = parsePolicy("allow proto tcp src any dst any sport 1024-65535 dport 443");
  assert.equal(policyToAwsSg(a).ok, false);
});

test("AWS conversion: proto any becomes -1 only when faithful", () => {
  const a = parsePolicy("allow proto any src 10.0.0.0/8 dst any");
  const result = policyToAwsSg(a);
  assert.ok(result.ok);
  assert.ok(result.ingress.some((r) => r.protocol === "-1"));
  const back = parsePolicy(JSON.stringify({ ingress: result.ingress }));
  assert.equal(comparePolicies(a, back).equivalent, true);
});

test("interval-to-CIDR decomposition is exact and minimal", () => {
  const cases: [bigint, bigint][] = [
    [0n, 255n],
    [1n, 254n],
    [10n, 10n],
    [0n, 0xffffffffn],
    [0x0a000001n, 0x0a0000fen],
  ];
  for (const [lo, hi] of cases) {
    const cidrs = intervalToCidrs(4, lo, hi);
    let covered = 0n;
    let expectLo = lo;
    for (const c of cidrs) {
      assert.equal(c.lo, expectLo, formatCidr(c));
      covered += c.hi - c.lo + 1n;
      expectLo = c.hi + 1n;
    }
    assert.equal(covered, hi - lo + 1n);
    assert.equal(expectLo, hi + 1n);
  }
  // Known minimal decomposition of 1..254 has 14 blocks.
  assert.equal(intervalToCidrs(4, 1n, 254n).length, 14);
});
