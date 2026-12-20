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

Playground (live): https://fithriyah9.github.io/ruleproof/ (mirror: https://cdn.statically.io/gh/fithriyah9/ruleproof/gh-pages/index.html)
(same tested core, bundled to `web/ruleproof.js`; local copy `web/index.html`). Demo video: `demo/demo.mp4` (68 s, readable slides
with real CLI output; rebuild with `python3 demo/make_demo.py`).

**Verified claims (measured 19 Dec 2026, this repo):**

- Test suite: **125/125 pass** (`npm test`, one command, no install) —
  62 hostile-input rejections, exhaustive mini-domain oracle
  (2,617,920 packets × 40 policies vs naive evaluator), 3,000 seeded
  policy pairs vs brute force with every witness re-confirmed, 5,000
  single-character mutation-fuzz inputs (clean `ParseError`/`BudgetError`
  only), union-shadow/redundancy audit, exact diff counts, budget
  exhaustion as clean exit 3, DSL/JSON/AWS round-trips proved by the
  solver, CLI exit codes 0/1/2/3, web-bundle parity, plus 7 held-out
  cases added after the main suite (unicode digits, sport-only diff,
  IPv6 /127 split, duplicate priorities, CRLF/tab/comments, eval port
  misuse, `--budget 1`), plus a second hostile pass: audit redundancy
  differentially verified against removal-equivalence on 250 seeded
  policies (caught and fixed a real first-match-order bug), canonical
  JSON numbers, escape-evaded duplicate keys, oversized-input rejection
  before loading, bracketed IPv6 witnesses, AWS `-1/-1` encoding and
  oversized-group refusal, 200 conversion round-trips.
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
- Live link: GitHub Pages live at https://fithriyah9.github.io/ruleproof/
  (source: gh-pages branch, verified 20 Dec 2026); statically.io mirror
  also verified live. Early submission sent 20 Dec 2026 11:44 WIB via
  Tally form, confirmation email "Submission received" received; final
  resubmission (same team name + contact email) due before 21 Dec
  18:00 UTC. Repo is public; keep public until 8 Jan 2027 per brief.
