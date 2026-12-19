// The naive evaluator: deliberately the simplest possible first-match
// implementation. It shares no code with the solver and serves as the
// independent oracle for witnesses and for the exhaustive tests.
import type { Action, Packet, Policy, Rule } from "./model.ts";
import { formatAddress } from "./ip.ts";

export function ruleMatches(rule: Rule, packet: Packet): boolean {
  if (rule.proto !== "any" && rule.proto !== packet.proto) return false;
  if (rule.src !== null) {
    if (rule.src.family !== packet.family) return false;
    if (packet.src < rule.src.lo || packet.src > rule.src.hi) return false;
  }
  if (rule.dst !== null) {
    if (rule.dst.family !== packet.family) return false;
    if (packet.dst < rule.dst.lo || packet.dst > rule.dst.hi) return false;
  }
  if (rule.sport !== null) {
    if (packet.sport === null) return false;
    if (packet.sport < rule.sport[0] || packet.sport > rule.sport[1]) return false;
  }
  if (rule.dport !== null) {
    if (packet.dport === null) return false;
    if (packet.dport < rule.dport[0] || packet.dport > rule.dport[1]) return false;
  }
  return true;
}

export interface EvalResult {
  action: Action;
  ruleIndex: number | null; // null = default applied
}

export function evalPolicy(policy: Policy, packet: Packet): EvalResult {
  for (let i = 0; i < policy.rules.length; i++) {
    if (ruleMatches(policy.rules[i], packet)) {
      return { action: policy.rules[i].action, ruleIndex: i };
    }
  }
  return { action: policy.defaultAction, ruleIndex: null };
}

export function formatPacket(packet: Packet): string {
  const src = formatAddress(packet.family, packet.src);
  const dst = formatAddress(packet.family, packet.dst);
  if (packet.proto === "tcp" || packet.proto === "udp") {
    // Bracket IPv6 so the port separator is unambiguous
    // ("tcp [2001:db8::]:0", never "tcp 2001:db8:::0").
    const s = packet.family === 6 ? `[${src}]` : src;
    const d = packet.family === 6 ? `[${dst}]` : dst;
    return `${packet.proto} ${s}:${packet.sport} -> ${d}:${packet.dport}`;
  }
  return `${packet.proto} ${src} -> ${dst}`;
}
