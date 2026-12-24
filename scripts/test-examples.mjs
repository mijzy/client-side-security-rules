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
  assert.match(coopFinding.remediation, /per frame/i);
  assert.match(coopFinding.remediation, /WindowProxy/);
  assert.match(coopFinding.remediation, /targetOrigin/);

  // Deterministic two-frame per-frame expected-source simulation (frameA & frameB share an allowlisted origin)
  const ALLOWED_ORIGINS = ["https://auth.example.com"];
  const frameAProxy = { frame: "frame-a-auth" };
  const frameBProxy = { frame: "frame-b-sibling" };
  const EXPECTED_SOURCES = new Map([
    ["frameA", frameAProxy],
    ["frameB", frameBProxy],
  ]);

  const verifyFrameMessage = (frameId, event) => {
    if (!ALLOWED_ORIGINS.includes(event.origin)) {
      return { ok: false, reason: "origin" };
    }
    if (event.source !== EXPECTED_SOURCES.get(frameId)) {
      return { ok: false, reason: "source" };
    }
    return { ok: true, reason: "ok" };
  };
  const isAllowedTargetOrigin = (targetOrigin) =>
    targetOrigin !== "*" && ALLOWED_ORIGINS.includes(targetOrigin);

  // Negative regression case: different iframe (frameB) with an allowlisted origin targeting frameA
  const crossFrameEvent = { origin: "https://auth.example.com", source: frameBProxy };
  // Demonstrates the gap an origin-only check misses:
  assert.equal(ALLOWED_ORIGINS.includes(crossFrameEvent.origin), true);
  // Per-frame verifier must fail specifically on `event.source` (NOT `event.origin`):
  const crossFrameResult = verifyFrameMessage("frameA", crossFrameEvent);
  assert.equal(crossFrameResult.ok, false);
  assert.equal(crossFrameResult.reason, "source");

  // Unallowlisted origin fails on `event.origin`
  const badOriginResult = verifyFrameMessage("frameA", {
    origin: "https://evil.example.com",
    source: frameAProxy,
  });
  assert.equal(badOriginResult.ok, false);
  assert.equal(badOriginResult.reason, "origin");

  // Exact origin + matching per-frame WindowProxy reference is accepted
  assert.deepEqual(
    verifyFrameMessage("frameA", { origin: "https://auth.example.com", source: frameAProxy }),
    { ok: true, reason: "ok" }
  );
  assert.deepEqual(
    verifyFrameMessage("frameB", { origin: "https://auth.example.com", source: frameBProxy }),
    { ok: true, reason: "ok" }
  );

  // Wildcard or unallowlisted dynamic targetOrigin must be rejected
  assert.equal(isAllowedTargetOrigin("*"), false);
  assert.equal(isAllowedTargetOrigin("https://evil.example.com"), false);
  assert.equal(isAllowedTargetOrigin("https://auth.example.com"), true);

  console.log(
    "OK headers examples/headers-two-frame.txt -> per-frame expected-source & negative event.source checks"
  );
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
