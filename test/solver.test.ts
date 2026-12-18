import { test } from "node:test";
import assert from "node:assert/strict";
import { parsePolicy } from "../src/parse.ts";
import { comparePolicies, auditPolicy } from "../src/solver.ts";
import { evalPolicy } from "../src/naive.ts";
import { BudgetError } from "../src/model.ts";

const P = (s: string) => parsePolicy(s);

test("identical and reordered-independent policies are equivalent", () => {
  const a = P(
    "allow proto tcp src 10.0.0.0/8 dst any dport 443\n" +
      "allow proto udp src 10.0.0.0/8 dst any dport 53\n",
  );
  const b = P(
    "allow proto udp src 10.0.0.0/8 dst any dport 53\n" +
      "allow proto tcp src 10.0.0.0/8 dst any dport 443\n",
  );
  assert.equal(comparePolicies(a, b).equivalent, true);
});

test("split CIDRs equal the covering CIDR (union reasoning)", () => {
  const a = P("allow proto tcp src 10.0.0.0/8 dst any dport 443");
  const b = P(
    "allow proto tcp src 10.0.0.0/9 dst any dport 443\n" +
      "allow proto tcp src 10.128.0.0/9 dst any dport 443\n",
  );
  assert.equal(comparePolicies(a, b).equivalent, true);
});

test("deny carve-out equals the two remaining pieces", () => {
  const a = P(
    "deny proto tcp src 10.1.0.0/16 dst any dport 443\n" +
      "allow proto tcp src 10.0.0.0/8 dst any dport 443\n",
  );
  const b = P(
    "allow proto tcp src 10.0.0.0/16 dst any dport 443\n" +
      "allow proto tcp src 10.2.0.0/15 dst any dport 443\n" +
      "allow proto tcp src 10.4.0.0/14 dst any dport 443\n" +
      "allow proto tcp src 10.8.0.0/13 dst any dport 443\n" +
      "allow proto tcp src 10.16.0.0/12 dst any dport 443\n" +
      "allow proto tcp src 10.32.0.0/11 dst any dport 443\n" +
      "allow proto tcp src 10.64.0.0/10 dst any dport 443\n" +
      "allow proto tcp src 10.128.0.0/9 dst any dport 443\n",
  );
  assert.equal(comparePolicies(a, b).equivalent, true);
});

test("difference produces a naive-verified witness", () => {
  const a = P("allow proto tcp src 10.0.0.0/8 dst any dport 443");
  const b = P("allow proto tcp src 10.0.0.0/8 dst any dport 444");
  const r = comparePolicies(a, b);
  assert.equal(r.equivalent, false);
  assert.ok(r.witness);
  assert.notEqual(
    evalPolicy(a, r.witness.packet).action,
    evalPolicy(b, r.witness.packet).action,
  );
});

test("diff counts are exact on a small space", () => {
  // A allows exactly one packet; B allows none.
  const a = P("allow proto tcp src 10.0.0.1/32 dst 10.0.0.2/32 sport 1234 dport 443");
  const b = P("");
  const r = comparePolicies(a, b);
  assert.equal(r.onlyA, 1n);
  assert.equal(r.onlyB, 0n);
});

test("proto any includes other; tcp+udp+icmp does not", () => {
  const a = P("allow proto any src 10.0.0.0/8 dst any");
  const b = P(
    "allow proto tcp src 10.0.0.0/8 dst any\n" +
      "allow proto udp src 10.0.0.0/8 dst any\n" +
      "allow proto icmp src 10.0.0.0/8 dst any\n",
  );
  const r = comparePolicies(a, b);
  assert.equal(r.equivalent, false);
  assert.equal(r.witness?.packet.proto, "other");
});

test("IPv6 equivalence and witness stay in-family", () => {
  const a = P("allow proto tcp src 2001:db8::/32 dst any dport 443");
  const b = P("allow proto tcp src 2001:db8:1::/48 dst any dport 443");
  const r = comparePolicies(a, b);
  assert.equal(r.equivalent, false);
  assert.equal(r.witness?.packet.family, 6);
});

test("default allow with deny carve-out", () => {
  const a = P("default allow\ndeny proto tcp src any dst any dport 23");
  const b = P(
    "default allow\ndeny proto tcp src 0.0.0.0/1 dst any dport 23\n" +
      "deny proto tcp src 128.0.0.0/1 dst any dport 23\n" +
      "deny proto tcp src ::/1 dst any dport 23\n" +
      "deny proto tcp src 8000::/1 dst any dport 23\n",
  );
  assert.equal(comparePolicies(a, b).equivalent, true);
});

test("audit: plain shadow, union shadow, redundancy", () => {
  const policy = P(
    "allow proto tcp src 10.0.0.0/9 dst any dport 443\n" + // 1
      "allow proto tcp src 10.128.0.0/9 dst any dport 443\n" + // 2
      "deny proto tcp src 10.0.0.0/8 dst any dport 443\n" + // 3 union-shadowed
      "allow proto udp src any dst any dport 53\n" + // 4
      "allow proto udp src any dst any dport 53\n" + // 5 shadowed by 4
      "deny proto icmp src any dst any\n", // 6 redundant (default deny)
  );
  const audits = auditPolicy(policy);
  assert.equal(audits[0].status, "effective");
  assert.equal(audits[2].status, "shadowed");
  assert.equal(audits[2].unionShadow, true);
  assert.equal(audits[4].status, "shadowed");
  assert.equal(audits[4].unionShadow, false);
  assert.equal(audits[5].status, "effective");
  assert.equal(audits[5].redundant, true);
  assert.equal(audits[3].redundant, true); // rule 5 duplicates it
  assert.equal(audits[0].redundant, false);
});

test("budget exhaustion is a clean BudgetError, not a hang", () => {
  const a = P("allow proto tcp src 10.0.0.0/8 dst any dport 443");
  const b = P("allow proto tcp src 10.0.0.0/9 dst any dport 443");
  assert.throws(() => comparePolicies(a, b, 1), BudgetError);
});

test("empty vs empty, empty vs default-allow", () => {
  assert.equal(comparePolicies(P(""), P("default deny")).equivalent, true);
  const r = comparePolicies(P(""), P("default allow"));
  assert.equal(r.equivalent, false);
  assert.ok(r.onlyB > 0n);
});

test("scale: 500-rule policy verifies and audits within budget", () => {
  const lines = ["default deny"];
  for (let i = 0; i < 500; i++) {
    lines.push(`allow proto tcp src 10.${i % 256}.0.0/16 dst 192.168.0.0/16 dport ${1000 + i}`);
  }
  const policy = P(lines.join("\n"));
  assert.equal(comparePolicies(policy, policy).equivalent, true);
  const audits = auditPolicy(policy);
  assert.equal(audits.length, 500);
  assert.ok(audits.every((a) => a.status === "effective"));
});
