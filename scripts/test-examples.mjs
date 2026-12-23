#!/usr/bin/env node
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import process from "node:process";

function runAudit(args, input = undefined) {
  return spawnSync(process.execPath, ["scripts/seckit-audit.mjs", ...args], {
    input,
    encoding: "utf8",
  });
}

// 1. Core safe/risky example fixtures across all 3 auditors
const coreCases = [
  ["mcp", "examples/mcp-safe.jsonc", 0],
  ["mcp", "examples/mcp-risky.jsonc", 1],
  ["headers", "examples/headers-safe.txt", 0],
  ["headers", "examples/headers-risky.txt", 1],
  ["csp-cors", "examples/csp-cors-safe.txt", 0],
  ["csp-cors", "examples/csp-cors-risky.txt", 1],
];

for (const [cmd, file, expectedExit] of coreCases) {
  const res = runAudit([cmd, file]);
  assert.equal(
    res.status,
    expectedExit,
    `Expected ${cmd} ${file} to exit ${expectedExit}, got ${res.status}\n${res.stderr}`
  );
  console.log(`OK ${cmd} ${file} -> exit ${res.status}`);
}

// 2. Two-frame (nested iframe) fixture & postMessage origin/source/targetOrigin guard
{
  const res = runAudit(["headers", "examples/headers-two-frame.txt", "--json"]);
  assert.equal(res.status, 0, `Expected headers-two-frame.txt to exit 0, got ${res.status}`);
  const report = JSON.parse(res.stdout);
  assert.equal(report.status, "pass");
  const coopFinding = report.findings.find((f) => f.id === "coop-missing");
  assert.ok(coopFinding, "Expected coop-missing advisory on two-frame fixture");
  assert.match(coopFinding.remediation, /event\.origin/);
  assert.match(coopFinding.remediation, /event\.source/);
  assert.match(coopFinding.remediation, /WindowProxy/);
  assert.match(coopFinding.remediation, /targetOrigin/);

  // Deterministic two-frame WindowProxy simulation (outer -> intermediate -> nested frame)
  const ALLOWED_ORIGINS = ["https://auth.example.com"];
  const expectedWindowProxy = { frame: "nested-auth-frame" };
  const intermediateFrameProxy = { frame: "intermediate-sibling-frame" };

  const isTrustedMessage = (event) =>
    ALLOWED_ORIGINS.includes(event.origin) && event.source === expectedWindowProxy;
  const isAllowedTargetOrigin = (targetOrigin) =>
    targetOrigin !== "*" && ALLOWED_ORIGINS.includes(targetOrigin);

  // Same allowlisted origin from a different frame proxy must be rejected
  assert.equal(
    isTrustedMessage({ origin: "https://auth.example.com", source: intermediateFrameProxy }),
    false
  );
  // Exact origin + kept WindowProxy reference is accepted
  assert.equal(
    isTrustedMessage({ origin: "https://auth.example.com", source: expectedWindowProxy }),
    true
  );
  // Wildcard or unallowlisted dynamic targetOrigin must be rejected
  assert.equal(isAllowedTargetOrigin("*"), false);
  assert.equal(isAllowedTargetOrigin("https://evil.example.com"), false);
  assert.equal(isAllowedTargetOrigin("https://auth.example.com"), true);

  console.log("OK headers examples/headers-two-frame.txt -> postMessage origin/source/targetOrigin checks");
}

// 3. Ensure `not_measured` and `error` states fail closed and are excluded from pass count
{
  const safeRes = runAudit(["headers", "examples/headers-safe.txt", "--json"]);
  const riskyRes = runAudit(["headers", "examples/headers-risky.txt", "--json"]);
  const wafRes = runAudit(
    ["headers", "-", "--json"],
    "HTTP/1.1 403 Forbidden\ncf-mitigated: challenge\n"
  );
  const emptyRes = runAudit(["headers", "-", "--json"], "");

  assert.equal(safeRes.status, 0);
  assert.equal(riskyRes.status, 1);
  assert.equal(wafRes.status, 1);
  assert.equal(emptyRes.status, 1);

  const reports = [safeRes, riskyRes, wafRes, emptyRes].map((r) => JSON.parse(r.stdout));
  assert.equal(reports[0].status, "pass");
  assert.equal(reports[1].status, "fail");
  assert.equal(reports[2].status, "not_measured");
  assert.equal(reports[2].passed, false);
  assert.equal(reports[3].status, "error");
  assert.equal(reports[3].passed, false);

  const passCount = reports.filter((r) => r.status === "pass" && r.passed === true).length;
  assert.equal(
    passCount,
    1,
    `Expected passCount === 1 (excluding fail, not_measured, error), got ${passCount}`
  );

  console.log("OK headers status gating -> not_measured and error excluded from pass count (passCount=1/4)");
}
