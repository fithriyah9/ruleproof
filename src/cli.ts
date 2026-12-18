#!/usr/bin/env node
// RuleProof CLI. Exit codes: 0 ok/equivalent, 1 differ/impossible,
// 2 parse or usage error, 3 budget exceeded, 4 internal error.
import { readFileSync } from "node:fs";
import {
  BudgetError,
  DEFAULT_BUDGET,
  InternalError,
  ParseError,
} from "./model.ts";
import type { Packet, Policy } from "./model.ts";
import { parseAddress, parsePort } from "./ip.ts";
import { parsePolicy } from "./parse.ts";
import { evalPolicy, formatPacket } from "./naive.ts";
import { auditPolicy, comparePolicies } from "./solver.ts";
import { policyToAwsSg, policyToDsl, policyToJson } from "./convert.ts";

const USAGE = `RuleProof — exact firewall-policy equivalence verifier

Usage:
  ruleproof verify  <policyA> <policyB> [--budget N]
  ruleproof diff    <policyA> <policyB> [--budget N]
  ruleproof audit   <policy> [--budget N]
  ruleproof check   <policy>
  ruleproof eval    <policy> <proto> <src[:sport]> <dst[:dport]>
  ruleproof convert <policy> --to dsl|json|aws-sg [--budget N]

Policies may be DSL (.rp), JSON IR, or AWS security-group JSON; the format
is detected from content. Use "-" to read a policy from stdin (once).
proto for eval: tcp|udp|icmp|other (ports required for tcp/udp, forbidden
otherwise).

Exit codes: 0 ok/equivalent · 1 differ/impossible · 2 parse/usage ·
3 budget exceeded · 4 internal error`;

let stdinUsed = false;
function readPolicy(path: string): Policy {
  let text: string;
  if (path === "-") {
    if (stdinUsed) throw new ParseError("stdin can be used for only one policy");
    stdinUsed = true;
    text = readFileSync(0, "utf8");
  } else {
    try {
      text = readFileSync(path, "utf8");
    } catch (e) {
      throw new ParseError(`cannot read ${path}: ${(e as Error).message}`);
    }
  }
  try {
    return parsePolicy(text);
  } catch (e) {
    if (e instanceof ParseError) {
      throw new ParseError(`${path}: ${e.message}`);
    }
    throw e;
  }
}

function takeBudget(args: string[]): { rest: string[]; budget: number } {
  const rest: string[] = [];
  let budget = DEFAULT_BUDGET;
  for (let i = 0; i < args.length; i++) {
    if (args[i] === "--budget") {
      const v = args[i + 1];
      if (v === undefined) {
        throw new ParseError("--budget needs a positive integer");
      }
      for (const ch of v) {
        if (ch < "0" || ch > "9") {
          throw new ParseError("--budget needs a positive integer");
        }
      }
      budget = Number(v);
      if (!Number.isSafeInteger(budget) || budget < 1) {
        throw new ParseError("--budget needs a positive integer");
      }
      i++;
    } else {
      rest.push(args[i]);
    }
  }
  return { rest, budget };
}

function parseEndpoint(s: string, needPort: boolean, what: string) {
  // IPv6 endpoints with ports use [addr]:port; without ports, bare addr.
  let addrText = s;
  let port: number | null = null;
  if (s.startsWith("[")) {
    const close = s.indexOf("]");
    if (close === -1) throw new ParseError(`${what}: missing closing ]`);
    addrText = s.slice(1, close);
    const tail = s.slice(close + 1);
    if (tail !== "") {
      if (!tail.startsWith(":")) throw new ParseError(`${what}: expected :port after ]`);
      port = parsePort(tail.slice(1));
    }
  } else {
    const firstColon = s.indexOf(":");
    const lastColon = s.lastIndexOf(":");
    if (firstColon !== -1 && firstColon === lastColon) {
      addrText = s.slice(0, lastColon);
      port = parsePort(s.slice(lastColon + 1));
    }
  }
  if (needPort && port === null) {
    throw new ParseError(`${what}: port is required for tcp/udp (addr:port)`);
  }
  if (!needPort && port !== null) {
    throw new ParseError(`${what}: ports are not allowed for icmp/other`);
  }
  const { family, value } = parseAddress(addrText);
  return { family, value, port };
}

function main(argv: string[]): number {
  const [cmd, ...rawArgs] = argv;
  if (cmd === undefined || cmd === "--help" || cmd === "-h" || cmd === "help") {
    console.log(USAGE);
    return cmd === undefined ? 2 : 0;
  }
  const { rest: args, budget } = takeBudget(rawArgs);

  switch (cmd) {
    case "check": {
      if (args.length !== 1) throw new ParseError("check needs one policy file");
      const policy = readPolicy(args[0]);
      console.log(
        `ok: ${policy.rules.length} rule(s), default ${policy.defaultAction}`,
      );
      return 0;
    }
    case "verify":
    case "diff": {
      if (args.length !== 2) throw new ParseError(`${cmd} needs two policy files`);
      const a = readPolicy(args[0]);
      const b = readPolicy(args[1]);
      const result = comparePolicies(a, b, budget);
      if (result.equivalent) {
        console.log("equivalent: both policies allow exactly the same packets");
        return 0;
      }
      const w = result.witness as NonNullable<typeof result.witness>;
      console.log("not equivalent");
      console.log(`witness: ${w.text}`);
      console.log(`  ${args[0]}: ${w.aAction}`);
      console.log(`  ${args[1]}: ${w.bAction}`);
      if (cmd === "diff") {
        console.log(`packets allowed only by ${args[0]}: ${result.onlyA}`);
        console.log(`packets allowed only by ${args[1]}: ${result.onlyB}`);
      }
      return 1;
    }
    case "audit": {
      if (args.length !== 1) throw new ParseError("audit needs one policy file");
      const policy = readPolicy(args[0]);
      const audits = auditPolicy(policy, budget);
      for (const a of audits) {
        const flags: string[] = [a.status];
        if (a.unionShadow) flags.push("union-shadow");
        if (a.redundant) flags.push("redundant");
        console.log(
          `rule ${a.index + 1} (${a.action}): ${flags.join(", ")}` +
            ` — decides ${a.effectivePackets} of ${a.matchedPackets} matched packets`,
        );
      }
      if (audits.length === 0) console.log("no rules");
      return 0;
    }
    case "eval": {
      if (args.length !== 4) {
        throw new ParseError("eval needs: <policy> <proto> <src[:sport]> <dst[:dport]>");
      }
      const policy = readPolicy(args[0]);
      const proto = args[1];
      if (proto !== "tcp" && proto !== "udp" && proto !== "icmp" && proto !== "other") {
        throw new ParseError("proto must be tcp|udp|icmp|other");
      }
      const needPort = proto === "tcp" || proto === "udp";
      const src = parseEndpoint(args[2], needPort, "src");
      const dst = parseEndpoint(args[3], needPort, "dst");
      if (src.family !== dst.family) {
        throw new ParseError("src and dst address families differ");
      }
      const packet: Packet = {
        family: src.family,
        src: src.value,
        dst: dst.value,
        proto,
        sport: src.port,
        dport: dst.port,
      };
      const result = evalPolicy(policy, packet);
      console.log(
        `${formatPacket(packet)} -> ${result.action}` +
          (result.ruleIndex === null
            ? " (default)"
            : ` (rule ${result.ruleIndex + 1})`),
      );
      return 0;
    }
    case "convert": {
      let to: string | null = null;
      const files: string[] = [];
      for (let i = 0; i < args.length; i++) {
        if (args[i] === "--to") {
          to = args[i + 1] ?? null;
          i++;
        } else files.push(args[i]);
      }
      if (files.length !== 1 || (to !== "dsl" && to !== "json" && to !== "aws-sg")) {
        throw new ParseError("convert needs: <policy> --to dsl|json|aws-sg");
      }
      const policy = readPolicy(files[0]);
      if (to === "dsl") process.stdout.write(policyToDsl(policy));
      else if (to === "json") process.stdout.write(policyToJson(policy));
      else {
        const result = policyToAwsSg(policy, budget);
        if (!result.ok) {
          console.error(
            "cannot convert to an AWS security group without changing semantics",
          );
          console.error(`witness: ${result.witness.text}`);
          console.error(
            `  input policy: ${result.witness.aAction}; ` +
              `any security group expressing the rest would: ${result.witness.bAction}`,
          );
          return 1;
        }
        console.log(JSON.stringify({ ingress: result.ingress }, null, 2));
      }
      return 0;
    }
    default:
      console.error(USAGE);
      return 2;
  }
}

try {
  process.exitCode = main(process.argv.slice(2));
} catch (e) {
  if (e instanceof BudgetError) {
    console.error(`budget exceeded: ${e.message}`);
    process.exitCode = 3;
  } else if (e instanceof InternalError) {
    console.error(`internal error: ${e.message}`);
    process.exitCode = 4;
  } else if (e instanceof ParseError) {
    console.error(`error: ${e.message}`);
    process.exitCode = 2;
  } else {
    console.error(`internal error: ${(e as Error).message}`);
    process.exitCode = 4;
  }
}
