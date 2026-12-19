# RuleProof specification

RuleProof answers one question exactly: **do two firewall policies allow
exactly the same packets?** If not, it prints a concrete counterexample
packet and re-checks that packet with an independent naive evaluator before
reporting it. It also audits rules that can never fire (including rules
shadowed only by the *union* of earlier rules) and converts a policy to an
AWS-security-group-style allow-only form when — and only when — that
conversion is provably semantics-preserving.

Everything ambiguous is rejected (fail-closed). Nothing is guessed, coerced,
or silently repaired.

## 1. Packet model

A packet is `(family, src, dst, protocol, sport, dport)`:

- `family`: IPv4 (32-bit addresses) or IPv6 (128-bit addresses).
- `protocol`: `tcp`, `udp`, `icmp`, or `other` (any other IP protocol).
- `sport`/`dport`: integers 0–65535, present only for `tcp`/`udp`.
  ICMP type/code and other-protocol payloads are **not** modelled; a rule
  cannot match on them (see §5, non-goals).

A policy is an ordered list of rules plus a default action (`deny` unless
stated otherwise). The first rule whose match fields all match the packet
decides. If no rule matches, the default applies.

## 2. Rule fields

| field | values |
|---|---|
| action | `allow` \| `deny` |
| priority | optional non-negative integer; if present on any rule it must be present on all, and strictly increasing down the list |
| proto | `tcp` \| `udp` \| `icmp` \| `any` (`any` also matches protocol `other`) |
| src | CIDR or `any` |
| dst | CIDR or `any` |
| sport | port or `lo-hi` range; only with `tcp`/`udp` |
| dport | port or `lo-hi` range; only with `tcp`/`udp` |

A rule whose `src` and `dst` are in different address families is rejected.
A rule with ports and proto `icmp`/`any` is rejected (ports are meaningless
there — accepting them would be guessing).

## 3. Input formats

### 3.1 DSL (`.rp`)

One rule per line. `#` starts a comment. Blank lines are ignored.

```
# comment
default deny
allow proto tcp src 10.0.0.0/8 dst 192.168.1.0/24 dport 443
deny  proto udp src any        dst 192.168.1.0/24 dport 53
allow priority 30 proto icmp src 2001:db8::/32 dst any
```

Grammar (tokens separated by single spaces or tabs; no other whitespace
characters are allowed anywhere in the file):

```
policy  := line*
line    := "default" ("allow"|"deny")
         | ("allow"|"deny") field+
field   := "priority" uint | "proto" proto | "src" cidr-or-any
         | "dst" cidr-or-any | "sport" portrange | "dport" portrange
```

`proto`, `src`, `dst` are required exactly once; `priority`, `sport`,
`dport` at most once. Field order is free. `default` may appear at most
once, anywhere. Unknown keywords, duplicate fields, and missing fields are
errors with line/column positions.

### 3.2 JSON IR (`.json`)

```json
{"version":1,"default":"deny","rules":[
  {"action":"allow","proto":"tcp","src":"10.0.0.0/8","dst":"any","dport":[443,443]}
]}
```

Strict: unknown keys anywhere are errors; `version` must be the number 1;
port ranges are `[lo,hi]` integer pairs or a single integer; strings must
match the same grammars as the DSL. Duplicate JSON object keys are rejected
(the parser scans the raw text — `JSON.parse` alone would silently keep the
last value). Numbers must be integers in range; `1e3`, `443.0`, `"443"` are
all rejected where an integer is required.

### 3.3 AWS security-group subset (`.json` with `ingress`)

```json
{"ingress":[
  {"protocol":"tcp","fromPort":443,"toPort":443,"cidrIpv4":"10.0.0.0/8"},
  {"protocol":"-1","cidrIpv6":"2001:db8::/32"}
]}
```

Allow-only, default deny, `dst` is the group itself (unconstrained),
`sport` unconstrained. `protocol` is `tcp|udp|icmp|-1`. For `tcp`/`udp`,
`fromPort`/`toPort` are required integers 0–65535, `fromPort<=toPort`.
For `-1` and `icmp`, ports must be absent or exactly `-1/-1` (AWS encodes
ICMP type/code in the port fields; anything else is ambiguous here and is
rejected rather than reinterpreted). Exactly one of `cidrIpv4`/`cidrIpv6`
per rule. Unknown keys are errors.

## 4. Address grammar (fail-closed)

IPv4: exactly four decimal octets 0–255, no leading zeros (`010` rejected —
other parsers read it as octal), no shorthand (`10.1` rejected), no hex,
no sign, no trailing dot. CIDR: `addr/prefix`, prefix decimal 0–32, no
leading zeros, and **host bits must be zero** (`10.0.0.1/8` rejected — it is
ambiguous whether the author meant the host or the network).

IPv6: RFC 4291 text form. `::` at most once and must compress at least one
group; groups are 1–4 hex digits; an embedded strict IPv4 address may end
the address (`::ffff:192.0.2.1`); zone ids (`%eth0`) rejected; prefix
0–128, host bits zero. Uppercase hex is accepted (unambiguous).

Ports: decimal, no leading zeros, 0–65535, range `lo<=hi`.

## 5. Semantics of the operations

- **eval** — naive first-match evaluation of one packet. This evaluator is
  deliberately simple and shares no code with the solver; it is the oracle.
- **verify A B** — exact equivalence over the whole packet space
  (both families × 4 protocol classes × src × dst × sport × dport).
  Method: per (family, protocol-class) partition, each rule is an
  axis-aligned box in 4 dimensions; the allow region is built by exact box
  subtraction of earlier rules. A and B are equivalent iff both
  `allow(A)\allow(B)` and `allow(B)\allow(A)` are empty. Otherwise a corner
  of a non-empty difference box is emitted as a witness packet and
  **re-checked with the naive evaluator on both policies**; if the naive
  check does not confirm a difference, the tool reports an internal error
  instead of a false counterexample.
- **diff A B** — like verify, but also reports the size (packet count, as an
  exact integer) of each direction of difference.
- **audit A** — per rule: `effective` (some packet reaches it),
  `shadowed` (no packet reaches it; flagged `union-shadow` when no single
  earlier rule covers it but their union does), `redundant` (removing it
  does not change the allow region — decided on the suffix decision map
  and differentially tested against removal-equivalence).
- **convert** — to `dsl`, `json`, or `aws-sg`. Conversion to `aws-sg`
  succeeds only if the allow region is independent of `dst` and `sport`;
  the candidate group is built from the exact projection of the allow
  region and then **proved equivalent to the input by the verifier** before
  anything is printed. If not equivalent, conversion fails and prints the
  witness packet that no security group can express. Source intervals are
  decomposed into a minimal CIDR list.

## 6. Resource limits (hard, clean failure)

Exceeding any limit is a clean `budget exceeded` error (exit 3), never a
hang, OOM, or partial answer:

- input file ≤ 1 MiB, line ≤ 4096 chars, rules ≤ 2000 per policy;
- solver budget: ≤ 60000 box-split operations by default
  (configurable via `--budget`, minimum 1), plus a proportional cap on
  overlap scans;
- audit redundancy checks reuse the same budget.

## 7. Exit codes

`0` success / equivalent · `1` policies differ / conversion impossible ·
`2` parse or usage error · `3` budget exceeded · `4` internal error
(witness failed naive re-check — should never happen; tested by fault
injection).

## 8. Non-goals (stated, not hidden)

Stateful inspection, NAT, ICMP type/code matching, L7 fields, rule
*reordering* optimisation, and vendor formats beyond the AWS subset above.
A policy needing those cannot be expressed here and is rejected, not
approximated.
