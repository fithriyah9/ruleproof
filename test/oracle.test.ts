// Differential testing against the naive oracle: exhaustive enumeration of
// a mini packet domain plus seeded-random policy pairs. The solver's
// verdict must match brute force on every packet of the mini domain, and
// every witness must be confirmed by the naive evaluator.
import { test } from "node:test";
import assert from "node:assert/strict";
import { parsePolicy } from "../src/parse.ts";
import { comparePolicies, allowRegion, Budget, partitionKey } from "../src/solver.ts";
import { evalPolicy } from "../src/naive.ts";
import type { Packet, Policy } from "../src/model.ts";

// Deterministic RNG (mulberry32) so failures reproduce exactly.
function rng(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const SRC_CIDRS = [
  "any",
  "10.0.0.0/28",
  "10.0.0.0/29",
  "10.0.0.8/29",
  "10.0.0.0/30",
  "10.0.0.4/30",
  "10.0.0.1/32",
  "192.168.0.0/24",
];
const PORTS: [number, number][] = [
  [0, 65535],
  [80, 80],
  [80, 443],
  [443, 443],
  [0, 1023],
  [1024, 65535],
];

function randomPolicy(rand: () => number): Policy {
  const n = 1 + Math.floor(rand() * 6);
  const lines: string[] = [rand() < 0.15 ? "default allow" : "default deny"];
  for (let i = 0; i < n; i++) {
    const action = rand() < 0.6 ? "allow" : "deny";
    const proto = ["tcp", "udp", "icmp", "any"][Math.floor(rand() * 4)];
    const src = SRC_CIDRS[Math.floor(rand() * SRC_CIDRS.length)];
    const dst = SRC_CIDRS[Math.floor(rand() * SRC_CIDRS.length)];
    let line = `${action} proto ${proto} src ${src} dst ${dst}`;
    if (proto === "tcp" || proto === "udp") {
      if (rand() < 0.8) {
        const [lo, hi] = PORTS[Math.floor(rand() * PORTS.length)];
        line += ` dport ${lo === hi ? lo : `${lo}-${hi}`}`;
      }
      if (rand() < 0.3) {
        const [lo, hi] = PORTS[Math.floor(rand() * PORTS.length)];
        line += ` sport ${lo === hi ? lo : `${lo}-${hi}`}`;
      }
    }
    lines.push(line);
  }
  return parsePolicy(lines.join("\n"));
}

// Mini domain: every address in 10.0.0.0/28 plus two outsiders, boundary
// ports, all protocol classes. Rules generated above can only distinguish
// packets at these boundaries, so brute force here is a true oracle for
// the generated policy class.
const ADDRS: bigint[] = [];
for (let i = 0; i < 16; i++) ADDRS.push(0x0a000000n + BigInt(i));
ADDRS.push(0x0a000010n, 0xc0a80001n);
const BOUNDARY_PORTS = [0, 79, 80, 81, 442, 443, 444, 1023, 1024, 65535];

function* miniPackets(): Generator<Packet> {
  for (const src of ADDRS) {
    for (const dst of ADDRS) {
      for (const proto of ["tcp", "udp"] as const) {
        for (const sport of BOUNDARY_PORTS) {
          for (const dport of BOUNDARY_PORTS) {
            yield { family: 4, src, dst, proto, sport, dport };
          }
        }
      }
      for (const proto of ["icmp", "other"] as const) {
        yield { family: 4, src, dst, proto, sport: null, dport: null };
      }
    }
  }
}

test("exhaustive mini-domain: allow region membership == naive eval", () => {
  const rand = rng(20261219);
  let packetsChecked = 0;
  for (let p = 0; p < 40; p++) {
    const policy = randomPolicy(rand);
    const region = allowRegion(policy, new Budget());
    for (const packet of miniPackets()) {
      const boxes = region.get(partitionKey({ family: 4, proto: packet.proto })) ?? [];
      const inRegion = boxes.some(
        (b) =>
          packet.src >= b[0][0] && packet.src <= b[0][1] &&
          packet.dst >= b[1][0] && packet.dst <= b[1][1] &&
          BigInt(packet.sport ?? 0) >= b[2][0] && BigInt(packet.sport ?? 0) <= b[2][1] &&
          BigInt(packet.dport ?? 0) >= b[3][0] && BigInt(packet.dport ?? 0) <= b[3][1],
      );
      const naive = evalPolicy(policy, packet).action === "allow";
      assert.equal(inRegion, naive, `policy ${p}, packet ${JSON.stringify(packet, (_, v) => typeof v === "bigint" ? String(v) : v)}`);
      packetsChecked++;
    }
  }
  // 40 policies x 18x18 addr pairs x (2*10*10 + 2) = 2,617,920 packets.
  assert.equal(packetsChecked, 40 * 324 * 202);
});

test("seeded random pairs: solver verdict == brute-force verdict", () => {
  const rand = rng(987654321);
  // Smaller packet set for pair checks: boundary addresses only.
  const addrs = [0x0a000000n, 0x0a000001n, 0x0a000007n, 0x0a000008n, 0x0a00000fn, 0xc0a80001n];
  const packets: Packet[] = [];
  for (const src of addrs) {
    for (const dst of addrs) {
      for (const proto of ["tcp", "udp"] as const) {
        for (const dport of BOUNDARY_PORTS) {
          packets.push({ family: 4, src, dst, proto, sport: 1024, dport });
        }
      }
      packets.push({ family: 4, src, dst, proto: "icmp", sport: null, dport: null });
      packets.push({ family: 4, src, dst, proto: "other", sport: null, dport: null });
    }
  }
  let equivalentCount = 0;
  const PAIRS = 3000;
  for (let i = 0; i < PAIRS; i++) {
    const a = randomPolicy(rand);
    // Half the time, B is a mutation of A (near-equivalent, harder).
    let b: Policy;
    if (i % 2 === 0) {
      b = randomPolicy(rand);
    } else {
      b = {
        defaultAction: a.defaultAction,
        rules: a.rules.map((r) => ({ ...r })),
      };
      if (b.rules.length > 0 && rand() < 0.8) {
        const idx = Math.floor(rand() * b.rules.length);
        b.rules[idx] = {
          ...b.rules[idx],
          action: b.rules[idx].action === "allow" ? "deny" : "allow",
        };
      }
    }
    const bruteDiffers = packets.some(
      (pkt) => evalPolicy(a, pkt).action !== evalPolicy(b, pkt).action,
    );
    const verdict = comparePolicies(a, b);
    if (bruteDiffers) {
      assert.equal(verdict.equivalent, false, `pair ${i}: brute force found a difference`);
    }
    if (verdict.equivalent) {
      equivalentCount++;
      assert.equal(bruteDiffers, false, `pair ${i}: solver said equivalent, brute force disagrees`);
    } else {
      assert.ok(verdict.witness, `pair ${i}: no witness`);
      assert.notEqual(
        evalPolicy(a, verdict.witness.packet).action,
        evalPolicy(b, verdict.witness.packet).action,
        `pair ${i}: witness not confirmed by naive eval`,
      );
    }
  }
  assert.ok(equivalentCount > 0, "expected some equivalent pairs in the sample");
});

test("mutation fuzz: single-character mutations never crash the parser", () => {
  const rand = rng(424242);
  const base =
    "default deny\nallow proto tcp src 10.0.0.0/8 dst 192.168.1.0/24 dport 443\n" +
    "deny proto udp src any dst any dport 53\n";
  const chars = "abcxyz0123456789.:/-# \t\n\"{}[],";
  for (let i = 0; i < 5000; i++) {
    const pos = Math.floor(rand() * base.length);
    const mutated =
      base.slice(0, pos) + chars[Math.floor(rand() * chars.length)] + base.slice(pos + 1);
    try {
      const policy = parsePolicy(mutated);
      // If it parses, the solver must decide it against itself cleanly.
      assert.equal(comparePolicies(policy, policy).equivalent, true);
    } catch (e) {
      // Only clean parse/budget errors are acceptable — never a crash type.
      assert.ok(
        (e as Error).name === "ParseError" || (e as Error).name === "BudgetError",
        `mutation ${i} threw ${(e as Error).name}: ${(e as Error).message}`,
      );
    }
  }
});
