import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

// Held-out cases written after the main suite, probing inputs the suite
// did not cover: unicode digits, sport-only differences, IPv6 /127 splits,
// duplicate priorities, CRLF/tab/comment tolerance, eval port misuse,
// and budget exhaustion via the CLI flag.
const dir = mkdtempSync(join(tmpdir(), "ruleproof-heldout-"));
function pol(name: string, text: string): string {
  const p = join(dir, name);
  writeFileSync(p, text);
  return p;
}
function run(args: string[]) {
  return spawnSync(process.execPath, ["src/cli.ts", ...args], { encoding: "utf8" });
}

test("held-out: fullwidth unicode digit is a clean parse error", () => {
  const f = pol("h1.rp", "default deny\nallow proto tcp src 10.0.0.0/8 dst any dport ４４３\n");
  const r = run(["check", f]);
  assert.equal(r.status, 2);
  assert.match(r.stderr, /illegal character U\+FF14/);
});

test("held-out: sport-only difference yields a low-sport witness", () => {
  const a = pol("h2a.rp", "default deny\nallow proto tcp src any dst any sport 1024-65535 dport 443\n");
  const b = pol("h2b.rp", "default deny\nallow proto tcp src any dst any dport 443\n");
  const r = run(["diff", a, b]);
  assert.equal(r.status, 1);
  assert.match(r.stdout, /witness: tcp 0\.0\.0\.0:0 -> 0\.0\.0\.0:443/);
});

test("held-out: IPv6 /127 equals its two /128 halves", () => {
  const a = pol("h3a.rp", "default deny\nallow proto tcp src 2001:db8::/127 dst any dport 22\n");
  const b = pol("h3b.rp", "default deny\nallow proto tcp src 2001:db8::/128 dst any dport 22\nallow proto tcp src 2001:db8::1/128 dst any dport 22\n");
  assert.equal(run(["verify", a, b]).status, 0);
});

test("held-out: duplicate priorities are rejected", () => {
  const f = pol("h4.rp", "default deny\nallow priority 10 proto tcp src any dst any dport 80\nallow priority 10 proto tcp src any dst any dport 443\n");
  const r = run(["check", f]);
  assert.equal(r.status, 2);
  assert.match(r.stderr, /priorities must strictly increase/);
});

test("held-out: CRLF, tabs and trailing comments parse identically", () => {
  const a = pol("h5.rp", "default deny\r\nallow\tproto tcp src 10.0.0.0/8 dst any dport 443 # https\r\n");
  const b = pol("h5b.rp", "default deny\nallow proto tcp src 10.0.0.0/8 dst any dport 443\n");
  assert.equal(run(["verify", a, b]).status, 0);
});

test("held-out: eval refuses ports for icmp", () => {
  const f = pol("h6.rp", "default deny\nallow proto icmp src any dst any\n");
  const r = run(["eval", f, "icmp", "10.0.0.1:8", "192.168.1.5"]);
  assert.equal(r.status, 2);
  assert.match(r.stderr, /ports are not allowed for icmp/);
});

test("held-out: tiny --budget exits 3, never hangs or guesses", () => {
  const r = run(["verify", "--budget", "1", "examples/before.rp", "examples/after.rp"]);
  assert.equal(r.status, 3);
  assert.match(r.stderr, /budget exceeded/);
});
