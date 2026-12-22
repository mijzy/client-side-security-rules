#!/usr/bin/env node
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { stripTypeScriptTypes } from "node:module";
import { dirname } from "node:path";
import process from "node:process";

const SEVERITY_ORDER = {
  CRITICAL: 0,
  HIGH: 1,
  MEDIUM: 2,
  LOW: 3,
  PASS: 4,
};

const VALID_FAIL_ON = new Set(["critical", "high", "medium", "low", "none"]);

function printUsage(stream = process.stdout) {
  stream.write(
    [
      "Usage: node scripts/headers-audit-cli.mjs [options] [path/to/headers.txt]",
      "",
      "Audits raw HTTP response headers (curl GET headers, key-value text, or JSON) offline.",
      "",
      "Options:",
      "  --json              Output structured JSON report for CI/CD",
      "  --fail-on <level>   Minimum severity to exit 1: critical|high|medium|low|none (default: high)",
      "  --baseline <file>   Compare against a prior --json report or rule ID array; only fail on new findings",
      "  --update-baseline   Write current audit report to the --baseline <file> path and exit 0",
      "  -h, --help          Show this help message",
      "",
      "Examples:",
      "  node scripts/headers-audit-cli.mjs examples/headers-safe.txt",
      "  curl -s -D - -o /dev/null https://seckit.org | node scripts/headers-audit-cli.mjs",
      "  node scripts/headers-audit-cli.mjs examples/headers-risky.txt --baseline ./headers-baseline.json",
      "",
    ].join("\n")
  );
}

function parseArgs(argv) {
  let filePath = null;
  let jsonOutput = false;
  let failOn = "high";
  let baselinePath = null;
  let updateBaseline = false;
  let help = false;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "-h" || arg === "--help") {
      help = true;
    } else if (arg === "--json") {
      jsonOutput = true;
    } else if (arg === "--update-baseline") {
      updateBaseline = true;
    } else if (arg === "--baseline") {
      const next = argv[i + 1];
      if (!next || next.startsWith("-")) {
        throw new Error("Missing file path after --baseline.");
      }
      baselinePath = next;
      i += 1;
    } else if (arg.startsWith("--baseline=")) {
      const value = arg.slice("--baseline=".length);
      if (!value) {
        throw new Error("Missing file path after --baseline=.");
      }
      baselinePath = value;
    } else if (arg === "--fail-on") {
      const next = argv[i + 1];
      if (!next || !VALID_FAIL_ON.has(next.toLowerCase())) {
        throw new Error(
          `Invalid --fail-on value "${next ?? ""}". Expected one of: critical, high, medium, low, none.`
        );
      }
      failOn = next.toLowerCase();
      i += 1;
    } else if (arg.startsWith("--fail-on=")) {
      const value = arg.slice("--fail-on=".length).toLowerCase();
      if (!VALID_FAIL_ON.has(value)) {
        throw new Error(
          `Invalid --fail-on value "${value}". Expected one of: critical, high, medium, low, none.`
        );
      }
      failOn = value;
    } else if (arg === "-") {
      filePath = "-";
    } else if (arg.startsWith("-")) {
      throw new Error(`Unknown option: ${arg}`);
    } else if (!filePath) {
      filePath = arg;
    } else {
      throw new Error(`Unexpected extra argument: ${arg}`);
    }
  }

  if (updateBaseline && !baselinePath) {
    throw new Error("--update-baseline requires --baseline <file>.");
  }

  return { filePath, jsonOutput, failOn, baselinePath, updateBaseline, help };
}

async function readStdin() {
  const chunks = [];
  for await (const chunk of process.stdin) {
    chunks.push(typeof chunk === "string" ? Buffer.from(chunk, "utf8") : chunk);
  }
  return Buffer.concat(chunks).toString("utf8");
}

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

function hasFailingSeverity(findings, failOn) {
  if (failOn === "none") return false;
  const threshold = SEVERITY_ORDER[failOn.toUpperCase()];
  return findings.some(
    (f) => f.severity !== "PASS" && (SEVERITY_ORDER[f.severity] ?? 99) <= threshold
  );
}

function formatTextReport(report, sourceLabel, failOn, failed, baselineInfo) {
  const c = report.severityCounts;
  const lines = [
    "SecKit HTTP Security Headers Audit",
    `Source: ${sourceLabel}`,
    `Grade: ${report.grade} (${report.score}/${report.maxScore}) | Headers: ${report.headerCount} | Critical: ${c.CRITICAL} | High: ${c.HIGH} | Medium: ${c.MEDIUM} | Low: ${c.LOW} | Fail-on: ${failOn.toUpperCase()}`,
  ];

  if (baselineInfo) {
    lines.push(
      `Baseline: ${baselineInfo.path} | New findings: ${baselineInfo.newFindings.length} | Suppressed (baseline): ${baselineInfo.baselineFindings.length}`
    );
  }

  lines.push("");

  const displayedFindings = baselineInfo ? baselineInfo.newFindings : report.findings;
  if (baselineInfo) {
    if (displayedFindings.length === 0) {
      lines.push("[PASS] baseline-clean (all) — 0 new findings compared to baseline.");
    } else {
      lines.push("New Findings:");
      for (const f of displayedFindings) {
        lines.push(`[${f.severity}] ${f.id} (${f.header}) — ${f.message}`);
        if (f.remediation && f.severity !== "PASS") {
          lines.push(`  Fix: ${f.remediation}`);
        }
      }
    }
    if (baselineInfo.baselineFindings.length > 0) {
      lines.push("");
      lines.push(
        `Suppressed baseline findings (${baselineInfo.baselineFindings.length}): ${baselineInfo.baselineFindings.map((f) => f.id).join(", ")}`
      );
    }
  } else {
    for (const f of displayedFindings) {
      lines.push(`[${f.severity}] ${f.id} (${f.header}) — ${f.message}`);
      if (f.remediation && f.severity !== "PASS") {
        lines.push(`  Fix: ${f.remediation}`);
      }
    }
  }

  lines.push("");
  lines.push(`Result: ${failed ? "FAILED" : "PASSED"}`);
  return `${lines.join("\n")}\n`;
}

async function main() {
  let options;
  try {
    options = parseArgs(process.argv.slice(2));
  } catch (err) {
    process.stderr.write(`Error: ${err instanceof Error ? err.message : String(err)}\n`);
    printUsage(process.stderr);
    process.exit(2);
  }

  if (options.help) {
    printUsage(process.stdout);
    process.exit(0);
  }

  const readFromStdin = options.filePath === "-" || (!options.filePath && !process.stdin.isTTY);
  if (!options.filePath && !readFromStdin) {
    process.stderr.write("Error: Provide a path to an HTTP headers file or pipe input via stdin.\n\n");
    printUsage(process.stderr);
    process.exit(2);
  }

  let rawInput;
  let sourceLabel;
  try {
    if (readFromStdin) {
      rawInput = await readStdin();
      sourceLabel = "stdin";
    } else {
      rawInput = await readFile(options.filePath, "utf8");
      sourceLabel = options.filePath;
    }
  } catch (err) {
    process.stderr.write(
      `Error reading ${options.filePath ?? "stdin"}: ${err instanceof Error ? err.message : String(err)}\n`
    );
    process.exit(2);
  }

  const { auditHttpHeaders, parseRawHeaderLists } = await importTsModule("../src/auditors/http-headers.ts");
  const headerLists = parseRawHeaderLists(rawInput);

  if (headerLists.size === 0) {
    const errorMessage = "No valid HTTP headers found (empty scan). Failing closed.";
    const report = auditHttpHeaders(rawInput);
    if (options.jsonOutput) {
      process.stdout.write(
        `${JSON.stringify(
          {
            source: sourceLabel,
            failOn: options.failOn,
            status: "error",
            passed: false,
            exitCode: 1,
            error: errorMessage,
            ...report,
          },
          null,
          2
        )}\n`
      );
    } else {
      process.stderr.write(`Error: ${errorMessage}\n`);
    }
    process.exit(1);
  }

  const cfMitigated = headerLists.get("cf-mitigated");
  if (cfMitigated && cfMitigated.length > 0) {
    const reason = `WAF/challenge response detected (cf-mitigated: ${cfMitigated.join(", ")}). Origin security headers were not evaluated.`;
    if (options.jsonOutput) {
      process.stdout.write(
        `${JSON.stringify(
          {
            source: sourceLabel,
            failOn: options.failOn,
            status: "not_measured",
            passed: false,
            exitCode: 1,
            reason,
            headerCount: headerLists.size,
            score: null,
            maxScore: 100,
            grade: null,
            findings: [],
          },
          null,
          2
        )}\n`
      );
    } else {
      process.stderr.write(`NOT MEASURED: ${reason}\n`);
    }
    process.exit(1);
  }

  const report = auditHttpHeaders(rawInput);

  if (options.updateBaseline && options.baselinePath) {
    const baselinePayload = {
      source: sourceLabel,
      ...report,
    };
    await mkdir(dirname(options.baselinePath), { recursive: true });
    await writeFile(options.baselinePath, `${JSON.stringify(baselinePayload, null, 2)}\n`, "utf8");
    if (options.jsonOutput) {
      process.stdout.write(`${JSON.stringify({ updatedBaseline: options.baselinePath, ...baselinePayload }, null, 2)}\n`);
    } else {
      process.stdout.write(`Updated baseline: ${options.baselinePath}\n`);
    }
    process.exit(0);
  }

  let baselineInfo = null;
  if (options.baselinePath) {
    let rawBaseline;
    try {
      rawBaseline = await readFile(options.baselinePath, "utf8");
    } catch (err) {
      process.stderr.write(
        `Error reading baseline ${options.baselinePath}: ${err instanceof Error ? err.message : String(err)}\n`
      );
      process.exit(2);
    }

    const { parseBaselineIds, splitFindingsByBaseline } = await importTsModule("../src/auditors/baseline.ts");
    let baselineIds;
    try {
      baselineIds = parseBaselineIds(rawBaseline);
    } catch (err) {
      process.stderr.write(`Error: ${err instanceof Error ? err.message : String(err)}\n`);
      process.exit(2);
    }
    const split = splitFindingsByBaseline(report.findings, baselineIds);
    baselineInfo = { path: options.baselinePath, ...split };
  }

  const evaluatedFindings = baselineInfo ? baselineInfo.newFindings : report.findings;
  const failed = hasFailingSeverity(evaluatedFindings, options.failOn);
  const exitCode = failed ? 1 : 0;

  if (options.jsonOutput) {
    const payload = {
      source: sourceLabel,
      failOn: options.failOn,
      status: failed ? "fail" : "pass",
      passed: !failed,
      exitCode,
      ...report,
      ...(baselineInfo
        ? {
            baseline: baselineInfo.path,
            newFindings: baselineInfo.newFindings,
            baselineFindings: baselineInfo.baselineFindings,
          }
        : {}),
    };
    process.stdout.write(`${JSON.stringify(payload, null, 2)}\n`);
  } else {
    process.stdout.write(formatTextReport(report, sourceLabel, options.failOn, failed, baselineInfo));
  }

  process.exit(exitCode);
}

main().catch((err) => {
  process.stderr.write(`Fatal error: ${err instanceof Error ? err.message : String(err)}\n`);
  process.exit(2);
});
