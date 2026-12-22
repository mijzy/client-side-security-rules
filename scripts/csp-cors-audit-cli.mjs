#!/usr/bin/env node
import { readFile } from "node:fs/promises";
import { stripTypeScriptTypes } from "node:module";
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
      "Usage: node scripts/csp-cors-audit-cli.mjs [options] [path/to/headers.txt]",
      "",
      "Audits CSP and CORS response headers (raw headers, JSON, or bare CSP string) offline.",
      "",
      "Options:",
      "  --json              Output structured JSON report for CI/CD",
      "  --fail-on <level>   Minimum severity to exit 1: critical|high|medium|low|none (default: high)",
      "  -h, --help          Show this help message",
      "",
      "Examples:",
      "  node scripts/csp-cors-audit-cli.mjs examples/csp-cors-safe.txt",
      "  node scripts/csp-cors-audit-cli.mjs examples/csp-cors-risky.txt --json",
      "  curl -sI https://seckit.org | node scripts/csp-cors-audit-cli.mjs",
      "",
    ].join("\n")
  );
}

function parseArgs(argv) {
  let filePath = null;
  let jsonOutput = false;
  let failOn = "high";
  let help = false;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "-h" || arg === "--help") {
      help = true;
    } else if (arg === "--json") {
      jsonOutput = true;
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

  return { filePath, jsonOutput, failOn, help };
}

async function readStdin() {
  const chunks = [];
  for await (const chunk of process.stdin) {
    chunks.push(typeof chunk === "string" ? Buffer.from(chunk, "utf8") : chunk);
  }
  return Buffer.concat(chunks).toString("utf8");
}

async function loadAuditorEngine() {
  const engineUrl = new URL("../src/auditors/csp-cors.ts", import.meta.url);
  try {
    return await import(engineUrl.href);
  } catch (err) {
    if (err?.code === "ERR_UNKNOWN_FILE_EXTENSION" && typeof stripTypeScriptTypes === "function") {
      const tsSource = await readFile(engineUrl, "utf8");
      const jsSource = stripTypeScriptTypes(tsSource, { mode: "strip" });
      const dataUrl = `data:text/javascript;base64,${Buffer.from(jsSource, "utf8").toString("base64")}`;
      return await import(dataUrl);
    }
    throw err;
  }
}

function shouldFail(report, failOn) {
  if (failOn === "none") return false;
  const threshold = SEVERITY_ORDER[failOn.toUpperCase()];
  return report.findings.some(
    (f) => f.severity !== "PASS" && (SEVERITY_ORDER[f.severity] ?? 99) <= threshold
  );
}

function formatTextReport(report, sourceLabel, failOn, failed) {
  const c = report.severityCounts;
  const lines = [
    "SecKit CSP & CORS Policy Audit",
    `Source: ${sourceLabel}`,
    `Grade: ${report.grade} (${report.score}/${report.maxScore}) | CSP: ${report.hasCsp ? "yes" : "no"} | CORS: ${report.hasCors ? "yes" : "no"} | Critical: ${c.CRITICAL} | High: ${c.HIGH} | Medium: ${c.MEDIUM} | Low: ${c.LOW} | Fail-on: ${failOn.toUpperCase()}`,
    "",
  ];

  for (const f of report.findings) {
    lines.push(`[${f.severity}] ${f.id} (${f.scope}) — ${f.message}`);
    if (f.remediation && f.severity !== "PASS") {
      lines.push(`  Fix: ${f.remediation}`);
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
    process.stderr.write("Error: Provide a path to a CSP/CORS headers file or pipe input via stdin.\n\n");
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

  const { auditCspCors } = await loadAuditorEngine();
  const report = auditCspCors(rawInput);
  const failed = shouldFail(report, options.failOn);
  const exitCode = failed ? 1 : 0;

  if (options.jsonOutput) {
    process.stdout.write(
      `${JSON.stringify(
        {
          source: sourceLabel,
          failOn: options.failOn,
          passed: !failed,
          exitCode,
          ...report,
        },
        null,
        2
      )}\n`
    );
  } else {
    process.stdout.write(formatTextReport(report, sourceLabel, options.failOn, failed));
  }

  process.exit(exitCode);
}

main().catch((err) => {
  process.stderr.write(`Fatal error: ${err instanceof Error ? err.message : String(err)}\n`);
  process.exit(2);
});
