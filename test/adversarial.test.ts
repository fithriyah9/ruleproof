import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parsePolicy } from "../src/parse.ts";
import { auditPolicy, comparePolicies } from "../src/solver.ts";
import { policyToAwsSg } from "../src/convert.ts";
import { formatAddress, intervalToCidrs, parseAddress } from "../src/ip.ts";
import { BudgetError } from "../src/model.ts";

// Second hostile pass, written after the main suite: every case here was
// first demonstrated against the shipped code, then fixed. The audit
// differential is the important one — it caught a real redundancy bug
// (suffix decision map built with first-match order inverted) that the
// example-based audit tests all missed.

test("audit regression: deny before allow-behind-catch-all is not redundant", () => {
  const p = parsePolicy(
    "default deny\n" +
      "deny proto icmp src 0.0.0.0/0 dst any\n" +
      "allow proto any src 0.0.0.0/0 dst 192.168.0.0/30\n" +
      "deny proto any src any dst any\n",
  );
  const audits = auditPolicy(p);
  // Removing rule 1 lets icmp to 192.168.0.0/30 fall through to the allow.
  assert.equal(audits[0].redundant, false);
  assert.equal(audits[1].redundant, false);
  assert.equal(audits[2].redundant, true); // default deny already covers it
});

test("audit differential: redundant == removal-equivalent on 250 seeded policies", () => {
  let seed = 20261220;
  const rnd = () => {
    seed = (seed * 1103515245 + 12345) & 0x7fffffff;
    return seed / 0x7fffffff;
  };
  const pick = <T,>(a: T[]): T => a[Math.floor(rnd() * a.length)];
  let checked = 0;
  for (let trial = 0; trial < 250; trial++) {
    const nr = 1 + Math.floor(rnd() * 6);
    const lines = [pick(["default deny", "default allow"])];
    for (let i = 0; i < nr; i++) {
      const proto = pick(["tcp", "udp", "icmp", "any"]);
      let line =
        `${pick(["allow", "deny"])} proto ${proto} ` +
        `src ${pick(["any", "10.0.0.0/30", "10.0.0.0/31", "10.0.0.2/31", "0.0.0.0/0", "2001:db8::/126"])} ` +
        `dst ${pick(["any", "192.168.0.0/30", "192.168.0.1/32"])}`;
      if ((proto === "tcp" || proto === "udp") && rnd() < 0.6) {
        line += ` dport ${pick(["80", "443", "80-443", "0-65535"])}`;
      }
      // Mixed-family src/dst pairs are parse errors by design; skip those.
      if (line.includes("2001:") && line.includes("192.168")) continue;
      lines.push(line);
    }
    const pol = parsePolicy(lines.join("\n"));
    const audits = auditPolicy(pol);
    for (let i = 0; i < pol.rules.length; i++) {
      const without = {
        defaultAction: pol.defaultAction,
        rules: pol.rules.filter((_, j) => j !== i),
      };
      const eq = comparePolicies(pol, without).equivalent;
      assert.equal(
        audits[i].redundant,
        eq,
        `rule ${i + 1} of:\n${lines.join("\n")}`,
      );
      if (audits[i].status === "shadowed") {
        assert.equal(eq, true, "shadowed rule removal must not change semantics");
        assert.equal(audits[i].effectivePackets, 0n);
      }
      if (audits[i].unionShadow) assert.equal(audits[i].status, "shadowed");
      checked++;
    }
  }
  assert.ok(checked > 700, `only ${checked} rules checked`);
});

test("JSON non-canonical numbers are rejected (443.0, 1e3, -0)", () => {
  const bad = [
    '{"version":1.0,"rules":[]}',
    '{"version":1e0,"rules":[]}',
    '{"version":1,"rules":[{"action":"allow","proto":"tcp","src":"any","dst":"any","dport":443.0}]}',
    '{"version":1,"rules":[{"action":"allow","proto":"tcp","src":"any","dst":"any","dport":1e3}]}',
    '{"version":1,"rules":[{"action":"allow","proto":"tcp","src":"any","dst":"any","dport":-0}]}',
    '{"ingress":[{"protocol":"tcp","fromPort":80.0,"toPort":80,"cidrIpv4":"0.0.0.0/0"}]}',
    '{"ingress":[{"protocol":"icmp","fromPort":-1.0,"toPort":-1,"cidrIpv4":"0.0.0.0/0"}]}',
  ];
  for (const input of bad) {
    assert.throws(() => parsePolicy(input), /non-canonical/, input);
  }
  // Digits and dashes inside strings are not numbers and stay legal.
  const ok = parsePolicy(
    '{"version":1,"rules":[{"action":"allow","proto":"tcp","src":"10.0.0.0/8","dst":"any","dport":443}]}',
  );
  assert.equal(ok.rules.length, 1);
});

test("JSON duplicate key via different escapes is rejected", () => {
  assert.throws(
    () => parsePolicy('{"version":1,"versio\\u006e":1,"rules":[]}'),
    /duplicate JSON key/,
  );
  assert.throws(
    () => parsePolicy('{"version":1,"rules":[],"a\\nb":1,"a\\u000ab":2}'),
    /duplicate JSON key/,
  );
});

test("deeply nested JSON fails cleanly, never crashes", () => {
  const deep =
    '{"version":1,"rules":' + "[".repeat(50000) + "]".repeat(50000) + "}";
  assert.throws(() => parsePolicy(deep), /must be an object/);
});

test("IPv6 witness brackets the address so the port is unambiguous", () => {
  const a = parsePolicy(
    "allow proto tcp src 2001:db8::/32 dst any dport 443",
  );
  const b = parsePolicy("default deny");
  const r = comparePolicies(a, b);
  assert.equal(r.equivalent, false);
  assert.match(r.witness!.text, /^tcp \[2001:db8::\]:0 -> \[::\]:443$/);
});

test("IPv6 format/parse round-trips on 1000 seeded addresses", () => {
  let seed = 99;
  const rnd = () => {
    seed = (seed * 1103515245 + 12345) & 0x7fffffff;
    return seed;
  };
  for (let i = 0; i < 1000; i++) {
    let v = 0n;
    for (let g = 0; g < 8; g++) {
      // Bias toward zero groups so :: compression is exercised.
      const group = rnd() % 3 === 0 ? 0 : rnd() & 0xffff;
      v = (v << 16n) | BigInt(group);
    }
    const text = formatAddress(6, v);
    assert.equal(parseAddress(text).value, v, text);
    assert.equal(formatAddress(6, parseAddress(text).value), text);
  }
});

test("interval-to-CIDR is exact on seeded IPv6 intervals", () => {
  let seed = 7;
  const rnd = () => {
    seed = (seed * 1103515245 + 12345) & 0x7fffffff;
    return BigInt(seed);
  };
  for (let i = 0; i < 200; i++) {
    const lo = (rnd() << 64n) | rnd();
    const hi = lo + (rnd() % 100000n);
    const cidrs = intervalToCidrs(6, lo, hi);
    let expectLo = lo;
    for (const c of cidrs) {
      assert.equal(c.lo, expectLo);
      // Aligned: lo is a multiple of the block size.
      assert.equal(c.lo % (c.hi - c.lo + 1n), 0n);
      expectLo = c.hi + 1n;
    }
    assert.equal(expectLo, hi + 1n);
  }
});

test("AWS conversion emits -1/-1 ports for icmp and -1, and re-parses", () => {
  const a = parsePolicy(
    "allow proto icmp src 192.168.0.0/16 dst any\n" +
      "allow proto any src 10.0.0.0/8 dst any\n",
  );
  const result = policyToAwsSg(a);
  assert.ok(result.ok);
  for (const r of result.ingress) {
    if (r.protocol === "icmp" || r.protocol === "-1") {
      assert.equal(r.fromPort, -1);
      assert.equal(r.toPort, -1);
    }
  }
  const back = parsePolicy(JSON.stringify({ ingress: result.ingress }));
  assert.equal(comparePolicies(a, back).equivalent, true);
});

test("AWS conversion merges all touching dport ranges for a CIDR", () => {
  const a = parsePolicy(
    "allow proto tcp src 10.0.0.0/8 dst any dport 443\n" +
      "allow proto tcp src 10.0.0.0/8 dst any dport 80\n" +
      "allow proto tcp src 10.0.0.0/8 dst any dport 81\n" +
      "allow proto tcp src 10.0.0.0/8 dst any dport 442\n",
  );
  const result = policyToAwsSg(a);
  assert.ok(result.ok);
  assert.equal(result.ingress.length, 2); // 80-81 and 442-443
});

test("AWS conversion refuses an oversized group cleanly (BudgetError)", () => {
  const lines = ["allow proto tcp src any dst any dport 443"];
  for (let i = 0; i < 300; i++) {
    lines.unshift(
      `deny proto tcp src 10.${i >> 8}.${i & 255}.1/32 dst any dport 443`,
    );
  }
  assert.throws(() => policyToAwsSg(parsePolicy(lines.join("\n"))), BudgetError);
});

test("AWS conversion round-trips 200 seeded SG-expressible policies", () => {
  let seed = 4242;
  const rnd = () => {
    seed = (seed * 1103515245 + 12345) & 0x7fffffff;
    return seed / 0x7fffffff;
  };
  const pick = <T,>(a: T[]): T => a[Math.floor(rnd() * a.length)];
  for (let trial = 0; trial < 200; trial++) {
    const lines = ["default deny"];
    const nr = 1 + Math.floor(rnd() * 5);
    for (let i = 0; i < nr; i++) {
      const proto = pick(["tcp", "udp", "icmp", "any"]);
      let line =
        `${pick(["allow", "deny"])} proto ${proto} ` +
        `src ${pick(["any", "10.0.0.0/8", "10.1.0.0/16", "192.168.0.0/16", "2001:db8::/32"])} dst any`;
      if (proto === "tcp" || proto === "udp") {
        line += ` dport ${pick(["80", "443", "53", "1024-2048"])}`;
      }
      lines.push(line);
    }
    const pol = parsePolicy(lines.join("\n"));
    const result = policyToAwsSg(pol);
    if (!result.ok) {
      // Legitimate refusal: protocol "other" is only expressible via
      // "-1", which also allows tcp/udp/icmp — so a policy that allows
      // "other" from a source while denying some tcp from it has no
      // faithful security group. The witness must show the over-allow.
      assert.equal(result.witness.aAction, "deny", lines.join("\n"));
      assert.equal(result.witness.bAction, "allow", lines.join("\n"));
      continue;
    }
    const back = parsePolicy(JSON.stringify({ ingress: result.ingress }));
    assert.equal(comparePolicies(pol, back).equivalent, true, lines.join("\n"));
  }
});

// ------------------------------------------------------------ CLI -----

const dir = mkdtempSync(join(tmpdir(), "ruleproof-adv-"));
function pol(name: string, text: string): string {
  const p = join(dir, name);
  writeFileSync(p, text);
  return p;
}
function run(args: string[], input?: string) {
  return spawnSync(process.execPath, ["src/cli.ts", ...args], {
    encoding: "utf8",
    input,
  });
}

test("CLI rejects duplicate/leading-zero/misapplied --budget", () => {
  const f = pol("b.rp", "default deny\n");
  assert.equal(run(["verify", "--budget", "10", "--budget", "20", f, f]).status, 2);
  assert.equal(run(["verify", "--budget", "007", f, f]).status, 2);
  assert.equal(run(["check", "--budget", "10", f]).status, 2);
  assert.equal(run(["verify", "--budget", "10", f, f]).status, 0);
});

test("CLI eval rejects bracketed IPv4 endpoints", () => {
  const f = pol("e.rp", "allow proto tcp src any dst any dport 443\n");
  const r = run(["eval", f, "tcp", "[10.0.0.1]:5000", "192.168.1.5:443"]);
  assert.equal(r.status, 2);
  assert.match(r.stderr, /brackets are only for IPv6/);
});

test("CLI rejects oversized file and oversized stdin before parsing", () => {
  const big = pol("big.rp", "#" + "x".repeat(1024 * 1024));
  const r1 = run(["check", big]);
  assert.equal(r1.status, 2);
  assert.match(r1.stderr, /exceeds 1048576 bytes/);
  const r2 = run(["check", "-"], "#" + "x".repeat(1024 * 1024));
  assert.equal(r2.status, 2);
  assert.match(r2.stderr, /exceeds 1048576 bytes/);
});

test("CLI convert --to twice is a usage error", () => {
  const f = pol("c.rp", "default deny\n");
  assert.equal(run(["convert", f, "--to", "dsl", "--to", "json"]).status, 2);
});
