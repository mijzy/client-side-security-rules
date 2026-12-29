#!/usr/bin/env node
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFile } from "node:fs/promises";
import { stripTypeScriptTypes } from "node:module";
import process from "node:process";

async function importTsModule(relativePath) {
  const moduleUrl = new URL(relativePath, import.meta.url);
  try {
    return await import(moduleUrl.href);
  } catch (err) {
    if (err?.code === "ERR_UNKNOWN_FILE_EXTENSION" && typeof stripTypeScriptTypes === "function") {
      const tsSource = await readFile(moduleUrl, "utf8");
      const jsSource = stripTypeScriptTypes(tsSource, { mode: "strip" });
      const dataUrl = `data:text/javascript;base64,${Buffer.from(jsSource, "utf8").toString("base64")}`;
      return await import(dataUrl);
    }
    throw err;
  }
}

const { isWindowSourceValid, registerFrameSource } = await importTsModule(
  "../src/auditors/http-headers.ts"
);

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
    const sourceCheck = isWindowSourceValid(EXPECTED_SOURCES.get(frameId), event.source);
    if (!sourceCheck.ok) {
      return sourceCheck;
    }
    return { ok: true, reason: "ok" };
  };
  const isAllowedTargetOrigin = (targetOrigin) =>
    targetOrigin !== "*" && ALLOWED_ORIGINS.includes(targetOrigin);

  // Negative regression case (expected reason: "source" — guards origin -> source check order):
  // Different iframe (frameB) with an allowlisted origin targeting frameA.
  const crossFrameEvent = { origin: "https://auth.example.com", source: frameBProxy };
  // Demonstrates the gap an origin-only check misses:
  assert.equal(ALLOWED_ORIGINS.includes(crossFrameEvent.origin), true);
  // Per-frame verifier must fail specifically on `event.source` (NOT `event.origin`):
  const crossFrameResult = verifyFrameMessage("frameA", crossFrameEvent);
  assert.equal(crossFrameResult.ok, false);
  assert.equal(crossFrameResult.reason, "source");

  // Unallowlisted origin, case, port, and scheme mismatches must all fail on `event.origin`
  // (even when `event.source` is null/closed, strictly proving `origin` -> `source` check order):
  const badOriginCases = [
    { origin: "https://evil.example.com", source: frameAProxy },
    { origin: "https://AUTH.example.com", source: frameAProxy },
    { origin: "https://auth.example.com:8443", source: frameAProxy },
    { origin: "https://auth.example.com:443", source: frameAProxy },
    { origin: "http://auth.example.com", source: frameAProxy },
    { origin: "https://AUTH.example.com", source: null },
    { origin: "https://auth.example.com:8443", source: { closed: true } },
  ];
  for (const badEvent of badOriginCases) {
    const res = verifyFrameMessage("frameA", badEvent);
    assert.deepEqual(res, { ok: false, reason: "origin" });
  }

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

  // v0.1.5 browser lifecycle negative tests (all expect reason: "source" after origin passes,
  // guarding against future refactors reordering origin -> source checks):
  {
    // (0) Null / undefined WindowProxy references return { ok: false, reason: "source" }
    assert.deepEqual(isWindowSourceValid(null, frameAProxy), { ok: false, reason: "source" });
    assert.deepEqual(isWindowSourceValid(frameAProxy, null), { ok: false, reason: "source" });
    assert.deepEqual(isWindowSourceValid(null, null), { ok: false, reason: "source" });
    assert.deepEqual(isWindowSourceValid(undefined, undefined), { ok: false, reason: "source" });
    assert.deepEqual(
      verifyFrameMessage("frameA", { origin: "https://auth.example.com", source: null }),
      { ok: false, reason: "source" }
    );

    // (a) Detached/closed WindowProxy returns { ok: false, reason: "source" }
    const closedProxy = { frame: "frame-closed", closed: true };
    EXPECTED_SOURCES.set("frameClosed", closedProxy);
    assert.deepEqual(isWindowSourceValid(closedProxy, closedProxy), {
      ok: false,
      reason: "source",
    });
    assert.deepEqual(
      verifyFrameMessage("frameClosed", {
        origin: "https://auth.example.com",
        source: closedProxy,
      }),
      { ok: false, reason: "source" }
    );
    EXPECTED_SOURCES.delete("frameClosed");

    // (b) Throwing `closed` getter (cross-origin access restriction) is caught -> { ok: false, reason: "source" }
    const throwingProxy = {};
    Object.defineProperty(throwingProxy, "closed", {
      enumerable: true,
      get() {
        throw new Error("SecurityError: blocked cross-origin frame access");
      },
    });
    EXPECTED_SOURCES.set("frameThrowing", throwingProxy);
    assert.deepEqual(isWindowSourceValid(throwingProxy, throwingProxy), {
      ok: false,
      reason: "source",
    });
    assert.deepEqual(
      verifyFrameMessage("frameThrowing", {
        origin: "https://auth.example.com",
        source: throwingProxy,
      }),
      { ok: false, reason: "source" }
    );
    EXPECTED_SOURCES.delete("frameThrowing");

    // (c) Repeated post-navigation `load` re-sync replaces stale WindowProxy; old fails with reason: "source", latest passes
    const winV1 = { frame: "nav-v1", closed: false };
    const winV2 = { frame: "nav-v2", closed: false };
    const winV3 = { frame: "nav-v3", closed: false };
    const listeners = new Set();
    const mockIframe = {
      contentWindow: winV1,
      addEventListener(type, fn) {
        if (type === "load") listeners.add(fn);
      },
      removeEventListener(type, fn) {
        if (type === "load") listeners.delete(fn);
      },
    };
    const fireLoad = () => {
      for (const fn of listeners) fn();
    };

    const cleanup = registerFrameSource("frameNav", mockIframe, EXPECTED_SOURCES);
    assert.deepEqual(isWindowSourceValid(EXPECTED_SOURCES.get("frameNav"), winV1), {
      ok: true,
    });

    // First navigation: v1 -> v2
    mockIframe.contentWindow = winV2;
    fireLoad();

    assert.deepEqual(isWindowSourceValid(EXPECTED_SOURCES.get("frameNav"), winV1), {
      ok: false,
      reason: "source",
    });
    assert.deepEqual(
      verifyFrameMessage("frameNav", {
        origin: "https://auth.example.com",
        source: winV1,
      }),
      { ok: false, reason: "source" }
    );
    assert.deepEqual(isWindowSourceValid(EXPECTED_SOURCES.get("frameNav"), winV2), {
      ok: true,
    });

    // Second navigation: v2 -> v3 (repeated load re-sync)
    mockIframe.contentWindow = winV3;
    fireLoad();

    assert.deepEqual(isWindowSourceValid(EXPECTED_SOURCES.get("frameNav"), winV2), {
      ok: false,
      reason: "source",
    });
    assert.deepEqual(
      verifyFrameMessage("frameNav", {
        origin: "https://auth.example.com",
        source: winV3,
      }),
      { ok: true, reason: "ok" }
    );

    // Detached frame (`contentWindow = null`) on load clears entry
    mockIframe.contentWindow = null;
    fireLoad();
    assert.equal(EXPECTED_SOURCES.has("frameNav"), false);
    assert.deepEqual(isWindowSourceValid(EXPECTED_SOURCES.get("frameNav"), winV3), {
      ok: false,
      reason: "source",
    });

    // Re-attached before cleanup, then cleanup removes listener and deletes entry
    mockIframe.contentWindow = winV3;
    fireLoad();
    assert.equal(EXPECTED_SOURCES.get("frameNav"), winV3);

    cleanup();
    assert.equal(EXPECTED_SOURCES.has("frameNav"), false);
    assert.equal(listeners.size, 0);
    // Firing load after cleanup must not re-register the frame
    fireLoad();
    assert.equal(EXPECTED_SOURCES.has("frameNav"), false);
    assert.deepEqual(isWindowSourceValid(EXPECTED_SOURCES.get("frameNav"), winV3), {
      ok: false,
      reason: "source",
    });

    console.log(
      "OK postMessage lifecycle -> null/closed WindowProxy, throwing closed getter, repeated load re-sync & cleanup"
    );
  }
}

// 3. Ensure `not_measured`, `error`, and 520-526 origin-error states fail closed and are excluded from pass count
{
  const safeRes = runAudit(["headers", "examples/headers-safe.txt", "--json"]);
  const riskyRes = runAudit(["headers", "examples/headers-risky.txt", "--json"]);
  const wafRes = runAudit(
    ["headers", "-", "--json"],
    "HTTP/1.1 403 Forbidden\ncf-mitigated: challenge\n"
  );
  const cf522Res = runAudit(
    ["headers", "-", "--json"],
    "HTTP/1.1 522 Connection Timed Out\nserver: cloudflare\n"
  );
  const emptyRes = runAudit(["headers", "-", "--json"], "");

  assert.equal(safeRes.status, 0);
  assert.equal(riskyRes.status, 1);
  assert.equal(wafRes.status, 1);
  assert.equal(cf522Res.status, 1);
  assert.equal(emptyRes.status, 1);

  const reports = [safeRes, riskyRes, wafRes, cf522Res, emptyRes].map((r) => JSON.parse(r.stdout));
  assert.equal(reports[0].status, "pass");
  assert.equal(reports[1].status, "fail");
  assert.equal(reports[2].status, "not_measured");
  assert.equal(reports[2].passed, false);
  assert.equal(reports[3].passed, false);
  assert.notEqual(reports[3].status, "pass");
  assert.equal(reports[4].status, "error");
  assert.equal(reports[4].passed, false);

  const passCount = reports.filter((r) => r.status === "pass" && r.passed === true).length;
  assert.equal(
    passCount,
    1,
    `Expected passCount === 1 (excluding fail, not_measured, 520-526, error), got ${passCount}`
  );

  console.log(
    "OK headers status gating -> not_measured, 520-526, and error excluded from pass count (passCount=1/5)"
  );
}

// 4. Adversarial MCP config negative regression checks (secrets, unpinned npx -y, broad mounts, http:// + 0.0.0.0)
{
  const advRes = runAudit([
    "mcp",
    "examples/mcp-adversarial.jsonc",
    "--json",
    "--fail-on",
    "high",
  ]);
  assert.equal(advRes.status, 1, `Expected mcp-adversarial.jsonc to exit 1, got ${advRes.status}`);
  const report = JSON.parse(advRes.stdout);
  assert.equal(report.passed, false);
  assert.equal(report.exitCode, 1);

  const findingById = new Map(report.findings.map((f) => [f.id, f]));
  const expectedRules = [
    ["secret-env-local-files-OPENAI_API_KEY", "critical"],
    ["secret-header-remote-sse-Authorization", "critical"],
    ["fs-broad-local-files-1", "high"],
    ["fs-broad-local-files-2", "high"],
    ["transport-wildcard-bind-remote-sse", "high"],
    ["transport-http-remote-sse", "high"],
    ["supply-npx-unpinned-local-files", "medium"],
  ];

  for (const [ruleId, expectedSeverity] of expectedRules) {
    const hit = findingById.get(ruleId);
    assert.ok(hit, `Expected adversarial MCP finding "${ruleId}" to trigger`);
    assert.equal(hit.severity, expectedSeverity, `Expected "${ruleId}" severity "${expectedSeverity}"`);
  }

  // Server inventory must flag unpinned package and never leak raw secret values
  const localFilesInv = report.servers.find((s) => s.name === "local-files");
  assert.ok(localFilesInv && localFilesInv.hasUnpinnedWarning === true);
  const serializedServers = JSON.stringify(report.servers);
  assert.equal(serializedServers.includes("sk-proj-demo"), false);
  assert.equal(serializedServers.includes("sk-live-demo"), false);

  // Confirm 0/1/2 exit-code contract: missing file exits 2
  const missingRes = runAudit(["mcp", "examples/does-not-exist-adversarial.json"]);
  assert.equal(missingRes.status, 2);

  console.log(
    "OK mcp examples/mcp-adversarial.jsonc -> secrets, unpinned npx -y, / & ~/.ssh mounts, http://0.0.0.0 blocked (exit 1)"
  );
}
