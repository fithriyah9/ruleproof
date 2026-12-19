// Serializers and the AWS security-group converter. The SG conversion is
// proof-carrying: the candidate group is built from the exact projection
// of the allow region, then verified equivalent to the input by the exact
// solver before anything is emitted. If verification fails, the witness
// packet is reported instead of an approximate group.
import { BudgetError, DEFAULT_BUDGET, MAX_RULES } from "./model.ts";
import type { Policy, Rule } from "./model.ts";
import { formatCidr, intervalToCidrs, parseCidr } from "./ip.ts";
import {
  allowRegion,
  Budget,
  comparePolicies,
  PARTITIONS,
  partitionKey,
} from "./solver.ts";
import type { Witness } from "./solver.ts";

function portText(r: [number, number]): string {
  return r[0] === r[1] ? String(r[0]) : `${r[0]}-${r[1]}`;
}

export function policyToDsl(policy: Policy): string {
  const lines: string[] = [`default ${policy.defaultAction}`];
  for (const rule of policy.rules) {
    const parts = [rule.action];
    if (rule.priority !== null) parts.push(`priority ${rule.priority}`);
    parts.push(`proto ${rule.proto}`);
    parts.push(`src ${rule.src ? formatCidr(rule.src) : "any"}`);
    parts.push(`dst ${rule.dst ? formatCidr(rule.dst) : "any"}`);
    if (rule.sport) parts.push(`sport ${portText(rule.sport)}`);
    if (rule.dport) parts.push(`dport ${portText(rule.dport)}`);
    lines.push(parts.join(" "));
  }
  return lines.join("\n") + "\n";
}

export function policyToJson(policy: Policy): string {
  const obj = {
    version: 1,
    default: policy.defaultAction,
    rules: policy.rules.map((rule) => {
      const r: Record<string, unknown> = {
        action: rule.action,
        proto: rule.proto,
        src: rule.src ? formatCidr(rule.src) : "any",
        dst: rule.dst ? formatCidr(rule.dst) : "any",
      };
      if (rule.priority !== null) r.priority = rule.priority;
      if (rule.sport) r.sport = rule.sport;
      if (rule.dport) r.dport = rule.dport;
      return r;
    }),
  };
  return JSON.stringify(obj, null, 2) + "\n";
}

export interface AwsRule {
  protocol: string;
  fromPort?: number;
  toPort?: number;
  cidrIpv4?: string;
  cidrIpv6?: string;
}

export type AwsConvertResult =
  | { ok: true; ingress: AwsRule[] }
  | { ok: false; witness: Witness };

export function policyToAwsSg(
  policy: Policy,
  budgetLimit: number = DEFAULT_BUDGET,
): AwsConvertResult {
  const budget = new Budget(budgetLimit);
  const region = allowRegion(policy, budget);

  // Candidate rules from the exact projection of the allow region onto
  // (family, protocol, src, dport). A security group can only express
  // regions independent of dst and sport; if this policy's region is not,
  // the projection over-approximates and verification below will fail
  // with a witness. If it is independent, the projection is exact.
  // Protocol "other" can only be expressed via "-1", which also allows
  // tcp/udp/icmp — the verifier decides whether that is faithful here.
  interface Cand {
    protocol: string;
    family: 4 | 6;
    cidr: string;
    dport: [number, number] | null;
  }
  const cands: Cand[] = [];
  for (const part of PARTITIONS) {
    const boxes = region.get(partitionKey(part)) ?? [];
    for (const box of boxes) {
      const cidrs = intervalToCidrs(part.family, box[0][0], box[0][1]);
      for (const cidr of cidrs) {
        if (part.proto === "tcp" || part.proto === "udp") {
          cands.push({
            protocol: part.proto,
            family: part.family,
            cidr: formatCidr(cidr),
            dport: [Number(box[3][0]), Number(box[3][1])],
          });
        } else if (part.proto === "icmp") {
          cands.push({ protocol: "icmp", family: part.family, cidr: formatCidr(cidr), dport: null });
        } else {
          cands.push({ protocol: "-1", family: part.family, cidr: formatCidr(cidr), dport: null });
        }
      }
    }
  }

  // Dedupe, drop rules subsumed by a "-1" rule for the same CIDR, and
  // merge adjacent/overlapping dport ranges for the same protocol+CIDR.
  const minusOne = new Set(
    cands.filter((c) => c.protocol === "-1").map((c) => c.cidr),
  );
  const kept = cands.filter(
    (c) => c.protocol === "-1" || !minusOne.has(c.cidr),
  );
  // Group by protocol+CIDR and merge every overlapping/touching dport
  // range (sort first, then sweep — checking only the first stored range
  // would leave later ranges unmerged and inflate the rule count).
  const groups = new Map<string, Cand[]>();
  for (const c of kept) {
    const key = `${c.protocol}|${c.cidr}`;
    const group = groups.get(key);
    if (group) group.push(c);
    else groups.set(key, [c]);
  }
  const mergedCands: Cand[] = [];
  for (const group of groups.values()) {
    if (!group[0].dport) {
      mergedCands.push({ ...group[0], dport: null });
      continue;
    }
    const ranges = group
      .map((c) => c.dport as [number, number])
      .sort((a, b) => a[0] - b[0] || a[1] - b[1]);
    let cur: [number, number] = [...ranges[0]];
    for (let i = 1; i < ranges.length; i++) {
      const r = ranges[i];
      if (r[0] <= cur[1] + 1) {
        cur[1] = Math.max(cur[1], r[1]);
      } else {
        mergedCands.push({ ...group[0], dport: cur });
        cur = [...r];
      }
    }
    mergedCands.push({ ...group[0], dport: cur });
  }
  const finalCands = mergedCands.sort((x, y) => {
    const a = `${x.family}|${x.cidr}|${x.protocol}|${x.dport?.[0] ?? -1}`;
    const b = `${y.family}|${y.cidr}|${y.protocol}|${y.dport?.[0] ?? -1}`;
    return a < b ? -1 : a > b ? 1 : 0;
  });
  if (finalCands.length > MAX_RULES) {
    // Never emit a group our own parser (or AWS) would reject for size:
    // fail cleanly as a budget error instead of an unusable success.
    throw new BudgetError(
      `converted security group would need ${finalCands.length} rules ` +
        `(limit ${MAX_RULES}); refusing to emit an oversized group`,
    );
  }

  // Build the candidate as a Policy and prove equivalence exactly.
  const candidateRules: Rule[] = finalCands.map((c) => ({
    action: "allow",
    priority: null,
    proto: c.protocol === "-1" ? "any" : (c.protocol as Rule["proto"]),
    src: parseCidr(c.cidr),
    dst: null,
    sport: null,
    dport: c.dport,
  }));
  const candidate: Policy = { defaultAction: "deny", rules: candidateRules };
  const verdict = comparePolicies(policy, candidate, budgetLimit);
  if (!verdict.equivalent) {
    // comparePolicies guarantees a naive-verified witness when not equal.
    return { ok: false, witness: verdict.witness as Witness };
  }

  const ingress: AwsRule[] = finalCands.map((c) => {
    const r: AwsRule = { protocol: c.protocol };
    if (c.dport) {
      r.fromPort = c.dport[0];
      r.toPort = c.dport[1];
    } else {
      // AWS encodes icmp/-1 with -1/-1 in the port fields; emit that
      // form so the output is valid AWS, not just valid RuleProof.
      r.fromPort = -1;
      r.toPort = -1;
    }
    if (c.family === 4) r.cidrIpv4 = c.cidr;
    else r.cidrIpv6 = c.cidr;
    return r;
  });
  return { ok: true, ingress };
}

