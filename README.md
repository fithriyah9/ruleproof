# RuleProof

**Discipline: Precision** — Code Olympics Winter Championship 2026.

RuleProof answers one question *exactly*: **do two firewall policies allow
exactly the same packets?** Not by sampling, not by heuristics — by exact
set arithmetic over the whole packet space (IPv4 + IPv6 × tcp/udp/icmp/other
× src × dst × sport × dport). When the answer is no, it prints a concrete
counterexample packet and re-checks that packet with an independent naive
evaluator before reporting it. It also audits rules that can never fire —
including rules shadowed only by the *union* of earlier rules, which
pairwise checkers miss — and converts a policy to AWS-security-group form
only when the conversion is *proved* semantics-preserving.

Ambiguous input is rejected, never guessed: `010.0.0.0/8` (octal-looking),
`10.1/16` (shorthand), `10.0.0.1/8` (host bits set), ports on `proto icmp`,
duplicate JSON keys, non-canonical JSON numbers (`443.0`, `1e3`), ICMP type codes hiding in AWS port fields — all are
clean parse errors with line/column positions. Pathological inputs hit a
hard solver budget and fail cleanly (exit 3) instead of hanging.

## Run it

Requires Node.js 24+ (the TypeScript sources run directly via Node's type
stripping; there are **zero dependencies** and nothing to install).

```sh
npm test                                   # the whole test suite, one command
node src/cli.ts verify examples/before.rp examples/after.rp
node src/cli.ts diff   examples/before.rp examples/after.rp
node src/cli.ts audit  examples/before.rp
node src/cli.ts eval   examples/before.rp tcp 10.1.2.3:5000 192.168.1.5:443
node src/cli.ts convert examples/web-sg.json --to dsl
node src/cli.ts convert examples/before.rp --to aws-sg   # refuses, with witness
```

Or use the live playground:
https://fithriyah9.github.io/ruleproof/ (mirror: https://cdn.statically.io/gh/fithriyah9/ruleproof/gh-pages/index.html)
(same tested core, bundled by `scripts/build-web.mjs` into
`web/ruleproof.js`; also openable locally as `web/index.html`).

Exit codes: `0` ok/equivalent · `1` differ/impossible · `2` parse/usage ·
`3` budget exceeded · `4` internal error.

## The example that motivates it

`examples/before.rp` allows dport 80 and 443; `examples/after.rp` "tidies"
that into `dport 80-443`. RuleProof:

```
$ node src/cli.ts diff examples/before.rp examples/after.rp
not equivalent
witness: tcp 10.0.0.0:0 -> 192.168.1.0:81
  examples/before.rp: deny
  examples/after.rp: allow
packets allowed only by examples/before.rp: 0
packets allowed only by examples/after.rp: 101893941569257472
```

## How it works

Per (address-family, protocol-class) partition, each rule is an
axis-aligned box in four dimensions (src, dst, sport, dport; addresses are
`BigInt` intervals, so IPv6 needs no special casing). A rule's *effective*
region is its box minus the union of all earlier boxes, computed by exact
box subtraction. The allow region is the union of effective regions of
allow rules (plus the default). Equivalence, exact difference packet
counts, shadowing and redundancy are all decided on these regions.
`src/naive.ts` is a deliberately trivial first-match evaluator that shares
no code with the solver; it is the oracle for witness re-checks and for the
exhaustive tests.

Conversion to an AWS security group builds a candidate from the exact
projection of the allow region, then *proves* it equivalent to the input
with the same verifier. If the proof fails, you get the witness packet no
security group can express instead of an approximate group. `ALLOW \ DENY`
carve-outs convert by decomposing the remaining source intervals into a
minimal CIDR list.

Full semantics, grammars, limits and non-goals: [SPEC.md](SPEC.md).
Every claim in this README is mapped to the test that backs it in
[CLAIMS.md](CLAIMS.md).

## Tests

`npm test` — one command, no install. The suite includes:

- **62 hostile-input cases** that must be rejected (octal/shorthand/hex
  IPv4, host-bit CIDRs, double `::`, zone ids, leading-zero ports, ports
  on icmp/any, duplicate fields/keys/priorities, AWS ICMP type-in-port, …);
- **exhaustive mini-domain oracle**: allow-region membership vs naive
  evaluation on all 2,617,920 packets of a boundary-complete mini domain
  across 40 generated policies;
- **3,000 seeded random policy pairs** (half of them near-equivalent
  mutations): solver verdict vs brute-force verdict, every witness
  re-confirmed by the naive evaluator;
- **5,000 single-character mutation-fuzz inputs**: parser must fail cleanly
  or produce a policy the solver decides — never crash;
- union-shadow / redundancy audit cases, exact diff counts, budget
  exhaustion, round-trips (DSL/JSON/AWS), CLI exit codes, web bundle;
- **second hostile pass** (`test/adversarial.test.ts`): audit redundancy
  differentially checked against removal-equivalence on 250 seeded
  policies (this caught and fixed a real first-match-order bug in the
  audit pass), non-canonical JSON numbers (`443.0`, `1e3`, `-0`),
  duplicate keys via differing escapes, deeply nested JSON, IPv6
  witness bracketing, oversized file/stdin rejection before parsing,
  AWS `-1/-1` port encoding, oversized-group refusal, and 200 seeded
  conversion round-trips. **125 tests, all passing.**

## Decisions and limits

- **Fail-closed over lenient.** Where real tools disagree on what input
  means, RuleProof rejects it. That is the point of the tool.
- **First-match ordered rules**, default deny unless stated. Priorities,
  if used, must be on every rule and strictly increasing.
- **Not modelled** (rejected, not approximated): stateful inspection, NAT,
  ICMP type/code, L7 fields, vendor formats beyond the AWS subset.
- **Hard limits**: 1 MiB input, 2,000 rules, solver budget 60,000
  box-split operations by default (`--budget N`). Exceeding them is a clean error.
- **Zero dependencies.** Node 24 runs the TypeScript directly; the web
  bundle is generated from the same sources by a 30-line script.

## AI tools

Built with AI assistance (Muse) during the 72-hour window, per the event
rules. The design, specification and test oracles were written first;
every solver claim is backed by the differential/exhaustive tests above,
which do not depend on the implementation being correct — they compare it
against an independent naive evaluator and brute force.
