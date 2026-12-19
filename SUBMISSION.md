# Submission package — RuleProof (Code Olympics Winter 2026, Precision)

**Title:** RuleProof — exact firewall-policy equivalence, with counterexample witnesses

**Discipline:** Precision (correctness under hostile input; judges run the
test suite, then try to break the program).

**One-liner:** RuleProof decides *exactly* whether two firewall policies
allow the same packets — over the whole IPv4+IPv6 × tcp/udp/icmp/other ×
src × dst × sport × dport space, by exact box-set arithmetic, never by
sampling. When policies differ it prints a concrete counterexample packet
(re-checked by an independent naive evaluator) and the exact packet counts
of each side's excess. It also audits rules that can never fire — including
union-shadowed rules pairwise checkers miss — and converts a policy to AWS
security-group form only when the conversion is *proved*
semantics-preserving; otherwise it refuses with the witness packet no
security group can express.

**Run it (one command, zero dependencies, Node 24+):**

```sh
npm test
node src/cli.ts diff examples/before.rp examples/after.rp
```

Playground: open `web/index.html` (same tested core, bundled to
`web/ruleproof.js`). Demo video: `demo/demo.mp4` (68 s, readable slides
with real CLI output; rebuild with `python3 demo/make_demo.py`).

**Verified claims (measured 19 Dec 2026, this repo):**

- Test suite: **109/109 pass** (`npm test`, one command, no install) —
  62 hostile-input rejections, exhaustive mini-domain oracle
  (2,617,920 packets × 40 policies vs naive evaluator), 3,000 seeded
  policy pairs vs brute force with every witness re-confirmed, 5,000
  single-character mutation-fuzz inputs (clean `ParseError`/`BudgetError`
  only), union-shadow/redundancy audit, exact diff counts, budget
  exhaustion as clean exit 3, DSL/JSON/AWS round-trips proved by the
  solver, CLI exit codes 0/1/2/3, web-bundle parity, plus 7 held-out
  cases added after the main suite (unicode digits, sport-only diff,
  IPv6 /127 split, duplicate priorities, CRLF/tab/comments, eval port
  misuse, `--budget 1`).
- Every README claim is mapped to its backing test in `CLAIMS.md`.
- Ambiguous input is rejected, never guessed: octal-looking/shorthand/
  hex IPv4, host-bit CIDRs, ports on icmp, duplicate JSON keys, ICMP
  type codes in AWS port fields — clean parse errors with line/column.
- Hard limits fail cleanly: 1 MiB input, 2,000 rules, solver budget
  60,000 box-splits by default (`--budget N`), exit 3 instead of a hang.
- 500-rule policies verify and audit within budget (scale test).

**AI tools:** Built with AI assistance (Muse) inside the 72-hour window,
per event rules; design/spec/test oracles first, every solver claim backed
by differential/exhaustive tests against an independent naive evaluator.

**Not modelled (rejected, not approximated):** stateful inspection, NAT,
ICMP type/code, L7 fields, vendor formats beyond the AWS subset.

---

## Maintainer notes (not part of the pitch)

- Deadline: 21 Dec 2026 18:00 UTC = 22 Dec 2026 01:00 WIB
  (codeolympics.com/winter-2026). Rubric: Functionality 30, Discipline
  Mastery 30, Code Quality 20, Innovation 20. Precision gold $300,
  overall champion $800.
- GitHub Pages: `web/index.html` + `web/ruleproof.js` are Pages-ready
  (relative script path). Enabling needs repo Settings → Pages (source:
  GitHub Actions publishing `web/`, or move `web/` content to `/docs`).
  Not enabled from the build VM: no `gh` auth token there, and repo
  visibility was not changed (private-by-default rule) — Pages on a
  private repo needs a paid plan, so going public is an owner decision.
