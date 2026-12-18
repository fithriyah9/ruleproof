import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { runInNewContext } from "node:vm";

test("web bundle exposes the same core and decides correctly", () => {
  const code = readFileSync(new URL("../web/ruleproof.js", import.meta.url), "utf8");
  const sandbox: { window: Record<string, unknown> } = { window: {} };
  runInNewContext(code, sandbox);
  const R = sandbox.window.RuleProof as {
    parsePolicy: (s: string) => unknown;
    comparePolicies: (a: unknown, b: unknown) => { equivalent: boolean };
    policyToAwsSg: (a: unknown) => { ok: boolean };
  };
  const a = R.parsePolicy("allow proto tcp src 10.0.0.0/8 dst any dport 443");
  const b = R.parsePolicy(
    "allow proto tcp src 10.0.0.0/9 dst any dport 443\n" +
      "allow proto tcp src 10.128.0.0/9 dst any dport 443\n",
  );
  assert.equal(R.comparePolicies(a, b).equivalent, true);
  assert.equal(R.policyToAwsSg(a).ok, true);
});
