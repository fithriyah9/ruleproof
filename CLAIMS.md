# Claim-to-test matrix

Every claim made in README.md / SPEC.md, and the test that backs it.
Run everything with `npm test`.

| Claim | Backing test |
|---|---|
| Equivalence is exact over the full packet space (union reasoning, split CIDRs, deny carve-outs) | `test/solver.test.ts`: split-CIDR, carve-out, reorder cases; `test/oracle.test.ts`: exhaustive mini-domain + 3,000 seeded pairs vs brute force |
| Witnesses are concrete and independently re-checked | `test/solver.test.ts` witness test; every non-equivalent pair in the 3,000-pair differential test re-confirms its witness with the naive evaluator; solver throws `InternalError` if a witness ever failed the re-check |
| Diff packet counts are exact integers | `test/solver.test.ts`: single-packet diff = 1; README example output reproduced by `examples/` |
| Union-shadow detection (no single earlier rule covers it) | `test/solver.test.ts` audit test; `test/cli.test.ts` audit test |
| Redundancy = removal does not change allow region | `test/solver.test.ts` audit test; `test/adversarial.test.ts`: audit-vs-removal differential on 250 seeded policies (>700 rules) + the catch-all regression case it caught |
| Ambiguous/hostile input rejected (62 cases) | `test/parse.test.ts` hostile corpus (asserts corpus size ≥ 50) |
| Parser never crashes on mutated input | `test/oracle.test.ts`: 5,000 single-character mutations, only `ParseError`/`BudgetError` allowed |
| Budget exhaustion is a clean error, not a hang | `test/solver.test.ts` budget test; `test/cli.test.ts` exit code 3 |
| AWS conversion only when provably equivalent; refusal carries a witness | `test/convert.test.ts`: success + round-trip proof, carve-out CIDR decomposition, dst-dependent refusal, sport-dependent refusal, `proto any` → `-1` |
| DSL/JSON round-trips preserve semantics | `test/convert.test.ts` round-trip tests (verified by the solver, not string equality) |
| Interval→CIDR decomposition exact and minimal | `test/convert.test.ts`: coverage/contiguity checks + known 14-block decomposition of 1..254 |
| CLI exit codes 0/1/2/3 | `test/cli.test.ts` |
| Web playground runs the same core | `test/web.test.ts`: bundle loaded in a VM decides equivalence + conversion; bundle generated from `src/` by `scripts/build-web.mjs` |
| IPv6 handled exactly (incl. embedded IPv4, `::` rules) | `test/parse.test.ts` valid/hostile IPv6 cases; `test/solver.test.ts` IPv6 witness stays in-family |
| `proto any` includes non-tcp/udp/icmp protocols | `test/solver.test.ts`: witness protocol is `other` |
| JSON numbers are canonical integers (`443.0`/`1e3`/`-0` rejected) | `test/adversarial.test.ts` non-canonical number cases |
| Oversized input rejected before it is loaded | `test/adversarial.test.ts` CLI oversized file/stdin (exit 2) |
| IPv6 witness ports unambiguous (bracketed) | `test/adversarial.test.ts` witness format case |
| AWS output uses `-1/-1` for icmp/`-1` and never exceeds 2,000 rules | `test/adversarial.test.ts` encoding, merge and oversized-group cases |
| Conversion round-trips or refuses with an over-allow witness | `test/adversarial.test.ts`: 200 seeded policies |
