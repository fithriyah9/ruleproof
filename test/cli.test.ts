import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const dir = mkdtempSync(join(tmpdir(), "ruleproof-test-"));
const fileA = join(dir, "a.rp");
const fileB = join(dir, "b.rp");
const fileBad = join(dir, "bad.rp");
writeFileSync(fileA, "allow proto tcp src 10.0.0.0/8 dst any dport 443\n");
writeFileSync(fileB, "allow proto tcp src 10.0.0.0/9 dst any dport 443\nallow proto tcp src 10.128.0.0/9 dst any dport 443\n");
writeFileSync(fileBad, "allow proto tcp src 010.0.0.0/8 dst any\n");

function run(args: string[], input?: string) {
  return spawnSync(process.execPath, ["src/cli.ts", ...args], {
    encoding: "utf8",
    input,
  });
}

test("verify equivalent exits 0", () => {
  const r = run(["verify", fileA, fileB]);
  assert.equal(r.status, 0);
  assert.match(r.stdout, /equivalent/);
});

test("verify different exits 1 with witness", () => {
  const r2 = run(["verify", fileA, "-"], "allow proto tcp src any dst any dport 22\n");
  assert.equal(r2.status, 1);
  assert.match(r2.stdout, /witness:/);
});

test("parse error exits 2 and names the file", () => {
  const r = run(["check", fileBad]);
  assert.equal(r.status, 2);
  assert.match(r.stderr, /bad\.rp/);
});

test("missing file exits 2", () => {
  assert.equal(run(["check", join(dir, "nope.rp")]).status, 2);
});

test("budget exceeded exits 3", () => {
  const r = run(["verify", fileA, fileB, "--budget", "1"]);
  assert.equal(r.status, 3);
});

test("eval prints action and deciding rule", () => {
  const r = run(["eval", fileA, "tcp", "10.1.2.3:5000", "8.8.8.8:443"]);
  assert.equal(r.status, 0);
  assert.match(r.stdout, /allow \(rule 1\)/);
  const r2 = run(["eval", fileA, "icmp", "10.1.2.3", "8.8.8.8"]);
  assert.match(r2.stdout, /deny \(default\)/);
});

test("eval rejects ports for icmp and missing ports for tcp", () => {
  assert.equal(run(["eval", fileA, "icmp", "10.1.2.3:8", "8.8.8.8"]).status, 2);
  assert.equal(run(["eval", fileA, "tcp", "10.1.2.3", "8.8.8.8:443"]).status, 2);
});

test("convert to aws-sg exits 1 when impossible, 0 when possible", () => {
  assert.equal(run(["convert", fileA, "--to", "aws-sg"]).status, 0);
  const dstFile = join(dir, "dst.rp");
  writeFileSync(dstFile, "allow proto tcp src any dst 192.168.1.0/24 dport 443\n");
  assert.equal(run(["convert", dstFile, "--to", "aws-sg"]).status, 1);
});

test("audit runs and flags union shadow", () => {
  const f = join(dir, "audit.rp");
  writeFileSync(
    f,
    "allow proto tcp src 10.0.0.0/9 dst any dport 443\n" +
      "allow proto tcp src 10.128.0.0/9 dst any dport 443\n" +
      "deny proto tcp src 10.0.0.0/8 dst any dport 443\n",
  );
  const r = run(["audit", f]);
  assert.equal(r.status, 0);
  assert.match(r.stdout, /union-shadow/);
});
