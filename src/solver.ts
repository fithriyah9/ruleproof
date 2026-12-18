// Exact solver. Per (family, protocol-class) partition, every rule is an
// axis-aligned box in 4 dimensions (src, dst, sport, dport). The allow
// region is built by exact box subtraction: a rule's effective region is
// its box minus the union of all earlier boxes. Equivalence, difference
// size, shadowing and redundancy are all decided on these regions — no
// sampling, no heuristics. A hard operation budget turns pathological
// inputs into a clean BudgetError instead of a hang.
import { BudgetError, DEFAULT_BUDGET, InternalError } from "./model.ts";
import type {
  Action,
  Family,
  Packet,
  Policy,
  ProtoClass,
  Rule,
} from "./model.ts";
import { maxAddr } from "./ip.ts";
import { evalPolicy, formatPacket } from "./naive.ts";

export type Interval = [bigint, bigint];
export type Box = [Interval, Interval, Interval, Interval];

export interface Partition {
  family: Family;
  proto: ProtoClass;
}

export const PARTITIONS: Partition[] = [];
for (const family of [4, 6] as Family[]) {
  for (const proto of ["tcp", "udp", "icmp", "other"] as ProtoClass[]) {
    PARTITIONS.push({ family, proto });
  }
}

export function partitionKey(p: Partition): string {
  return p.family + "/" + p.proto;
}

export class Budget {
  remaining: number;
  constructor(limit: number = DEFAULT_BUDGET) {
    if (!Number.isInteger(limit) || limit < 1) {
      throw new BudgetError("budget must be a positive integer");
    }
    this.remaining = limit;
  }
  spend(n: number = 1): void {
    this.remaining -= n;
    if (this.remaining < 0) {
      throw new BudgetError(
        "solver budget exceeded: policy pair is too complex to decide " +
          "within the configured limit (raise --budget to retry)",
      );
    }
  }
}

function fullBox(family: Family, proto: ProtoClass): Box {
  const max = maxAddr(family);
  const ports: Interval =
    proto === "tcp" || proto === "udp" ? [0n, 65535n] : [0n, 0n];
  return [[0n, max], [0n, max], ports, [ports[0], ports[1]]];
}

// The box a rule matches inside one partition, or null if it cannot match
// any packet of that partition.
export function ruleBox(rule: Rule, part: Partition): Box | null {
  if (rule.proto !== "any" && rule.proto !== part.proto) return null;
  if (rule.src && rule.src.family !== part.family) return null;
  if (rule.dst && rule.dst.family !== part.family) return null;
  const max = maxAddr(part.family);
  const portInterval = (r: [number, number] | null): Interval => {
    if (part.proto !== "tcp" && part.proto !== "udp") return [0n, 0n];
    if (r === null) return [0n, 65535n];
    return [BigInt(r[0]), BigInt(r[1])];
  };
  return [
    rule.src ? [rule.src.lo, rule.src.hi] : [0n, max],
    rule.dst ? [rule.dst.lo, rule.dst.hi] : [0n, max],
    portInterval(rule.sport),
    portInterval(rule.dport),
  ];
}

function overlaps(a: Box, b: Box): boolean {
  for (let d = 0; d < 4; d++) {
    if (a[d][1] < b[d][0] || b[d][1] < a[d][0]) return false;
  }
  return true;
}

// Exact a \ b as a list of disjoint boxes (at most 8 pieces).
export function subtractBox(a: Box, b: Box, budget: Budget): Box[] {
  budget.spend();
  if (!overlaps(a, b)) return [a];
  const pieces: Box[] = [];
  let rest: Box = [
    [a[0][0], a[0][1]],
    [a[1][0], a[1][1]],
    [a[2][0], a[2][1]],
    [a[3][0], a[3][1]],
  ];
  for (let d = 0; d < 4; d++) {
    if (rest[d][0] < b[d][0]) {
      const piece: Box = [
        [rest[0][0], rest[0][1]],
        [rest[1][0], rest[1][1]],
        [rest[2][0], rest[2][1]],
        [rest[3][0], rest[3][1]],
      ];
      piece[d] = [rest[d][0], b[d][0] - 1n];
      pieces.push(piece);
      rest[d] = [b[d][0], rest[d][1]];
    }
    if (rest[d][1] > b[d][1]) {
      const piece: Box = [
        [rest[0][0], rest[0][1]],
        [rest[1][0], rest[1][1]],
        [rest[2][0], rest[2][1]],
        [rest[3][0], rest[3][1]],
      ];
      piece[d] = [b[d][1] + 1n, rest[d][1]];
      pieces.push(piece);
      rest[d] = [rest[d][0], b[d][1]];
    }
  }
  // Whatever remains of `rest` is inside b and is discarded.
  return pieces;
}

export function subtractMany(boxes: Box[], cutters: Box[], budget: Budget): Box[] {
  let current = boxes;
  for (const cutter of cutters) {
    if (current.length === 0) break;
    const next: Box[] = [];
    for (const box of current) {
      for (const piece of subtractBox(box, cutter, budget)) next.push(piece);
    }
    budget.spend(next.length);
    current = next;
  }
  return current;
}

export function boxVolume(box: Box): bigint {
  let v = 1n;
  for (let d = 0; d < 4; d++) v *= box[d][1] - box[d][0] + 1n;
  return v;
}

export function regionVolume(boxes: Box[]): bigint {
  let v = 0n;
  for (const b of boxes) v += boxVolume(b);
  return v;
}

export type Region = Map<string, Box[]>;

// Exact allow region of a policy, per partition (disjoint boxes).
export function allowRegion(policy: Policy, budget: Budget): Region {
  const region: Region = new Map();
  for (const part of PARTITIONS) {
    const decided: Box[] = []; // disjoint union of earlier rule boxes
    const allow: Box[] = [];
    for (const rule of policy.rules) {
      const box = ruleBox(rule, part);
      if (box === null) continue;
      const effective = subtractMany([box], decided, budget);
      if (rule.action === "allow") {
        for (const piece of effective) allow.push(piece);
      }
      for (const piece of effective) decided.push(piece);
      budget.spend(decided.length > 0 ? 1 : 0);
    }
    if (policy.defaultAction === "allow") {
      const rest = subtractMany([fullBox(part.family, part.proto)], decided, budget);
      for (const piece of rest) allow.push(piece);
    }
    region.set(partitionKey(part), allow);
  }
  return region;
}

function packetFromBox(part: Partition, box: Box): Packet {
  const hasPorts = part.proto === "tcp" || part.proto === "udp";
  return {
    family: part.family,
    src: box[0][0],
    dst: box[1][0],
    proto: part.proto,
    sport: hasPorts ? Number(box[2][0]) : null,
    dport: hasPorts ? Number(box[3][0]) : null,
  };
}

export interface Witness {
  packet: Packet;
  text: string;
  aAction: Action;
  bAction: Action;
}

export interface CompareResult {
  equivalent: boolean;
  witness: Witness | null;
  // Exact packet counts allowed by one side and denied by the other.
  onlyA: bigint;
  onlyB: bigint;
}

export function comparePolicies(
  a: Policy,
  b: Policy,
  budgetLimit: number = DEFAULT_BUDGET,
): CompareResult {
  const budget = new Budget(budgetLimit);
  const regionA = allowRegion(a, budget);
  const regionB = allowRegion(b, budget);
  let onlyA = 0n;
  let onlyB = 0n;
  let witness: Witness | null = null;
  for (const part of PARTITIONS) {
    const key = partitionKey(part);
    const boxesA = regionA.get(key) as Box[];
    const boxesB = regionB.get(key) as Box[];
    const diffAB = subtractMany(boxesA, boxesB, budget);
    const diffBA = subtractMany(boxesB, boxesA, budget);
    onlyA += regionVolume(diffAB);
    onlyB += regionVolume(diffBA);
    if (witness === null && (diffAB.length > 0 || diffBA.length > 0)) {
      const box = diffAB.length > 0 ? diffAB[0] : diffBA[0];
      const packet = packetFromBox(part, box);
      // Independent re-check: never report a witness the naive oracle
      // does not confirm.
      const aAction = evalPolicy(a, packet).action;
      const bAction = evalPolicy(b, packet).action;
      if (aAction === bAction) {
        throw new InternalError(
          `witness ${formatPacket(packet)} failed naive re-check ` +
            `(both ${aAction}); refusing to report a false counterexample`,
        );
      }
      witness = { packet, text: formatPacket(packet), aAction, bAction };
    }
  }
  return { equivalent: onlyA === 0n && onlyB === 0n, witness, onlyA, onlyB };
}

// ---------------------------------------------------------------- audit --

export interface RuleAudit {
  index: number;
  action: Action;
  status: "effective" | "shadowed";
  unionShadow: boolean; // shadowed, but no single earlier rule covers it
  redundant: boolean; // removing it does not change the allow region
  effectivePackets: bigint;
  matchedPackets: bigint;
}

function boxCovers(outer: Box, inner: Box): boolean {
  for (let d = 0; d < 4; d++) {
    if (outer[d][0] > inner[d][0] || outer[d][1] < inner[d][1]) return false;
  }
  return true;
}

export function auditPolicy(
  policy: Policy,
  budgetLimit: number = DEFAULT_BUDGET,
): RuleAudit[] {
  const budget = new Budget(budgetLimit);
  const n = policy.rules.length;
  const effectivePackets = new Array<bigint>(n).fill(0n);
  const matchedPackets = new Array<bigint>(n).fill(0n);
  // coveredBySingle[i]: in every partition where rule i applies, some
  // single earlier rule covers its whole box there.
  const coveredBySingle = new Array<boolean>(n).fill(true);
  const appliesSomewhere = new Array<boolean>(n).fill(false);

  for (const part of PARTITIONS) {
    const decided: Box[] = [];
    const earlierBoxes: (Box | null)[] = [];
    for (let i = 0; i < n; i++) {
      const box = ruleBox(policy.rules[i], part);
      earlierBoxes.push(box);
      if (box === null) continue;
      appliesSomewhere[i] = true;
      matchedPackets[i] += boxVolume(box);
      const effective = subtractMany([box], decided, budget);
      effectivePackets[i] += regionVolume(effective);
      let single = false;
      for (let j = 0; j < i; j++) {
        const earlier = earlierBoxes[j];
        if (earlier !== null && boxCovers(earlier, box)) {
          single = true;
          break;
        }
      }
      if (!single) coveredBySingle[i] = false;
      for (const piece of effective) decided.push(piece);
    }
  }

  const audits: RuleAudit[] = [];
  for (let i = 0; i < n; i++) {
    const shadowed = effectivePackets[i] === 0n;
    let redundant: boolean;
    if (shadowed) {
      redundant = true;
    } else {
      const without: Policy = {
        defaultAction: policy.defaultAction,
        rules: policy.rules.filter((_, j) => j !== i),
      };
      // Fresh budget per redundancy proof so one hard rule cannot starve
      // the rest; the limit still bounds each individual proof.
      redundant = comparePolicies(policy, without, budgetLimit).equivalent;
    }
    audits.push({
      index: i,
      action: policy.rules[i].action,
      status: shadowed ? "shadowed" : "effective",
      unionShadow: shadowed && appliesSomewhere[i] && !coveredBySingle[i],
      redundant,
      effectivePackets: effectivePackets[i],
      matchedPackets: matchedPackets[i],
    });
  }
  return audits;
}
