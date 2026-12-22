#!/usr/bin/env node
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { stripTypeScriptTypes } from "node:module";
import { dirname } from "node:path";
import process from "node:process";

const SEVERITY_ORDER = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  pass: 4,
};

const VALID_FAIL_ON = new Set(["critical", "high", "medium", "low", "none"]);

function printUsage(stream = process.stdout) {
  stream.write(
    [
      "Usage: node scripts/mcp-audit-cli.mjs [options] [path/to/mcp.json]",
      "",
      "Audits an MCP JSON/JSONC configuration file (or stdin) using SecKit's offline engine.",
      "",
      "Options:",
      "  --json              Output structured JSON report for CI/CD",
      "  --fail-on <level>   Minimum severity to exit 1: critical|high|medium|low|none (default: high)",
      "  --baseline <file>   Compare against a prior --json report or rule ID array; only fail on new findings",
      "  --update-baseline   Write current audit report to the --baseline <file> path and exit 0",
      "  -h, --help          Show this help message",
      "",
      "Examples:",
      "  node scripts/mcp-audit-cli.mjs ./mcp.json",
      "  cat ./mcp.json | node scripts/mcp-audit-cli.mjs --json",
      "  node scripts/mcp-audit-cli.mjs ./mcp.json --baseline ./mcp-baseline.json --fail-on high",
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
  const threshold = SEVERITY_ORDER[failOn];
  return findings.some(
    (f) => f.severity !== "pass" && (SEVERITY_ORDER[f.severity] ?? 99) <= threshold
  );
}

function formatTextReport(report, inventory, sourceLabel, failOn, failed, baselineInfo) {
  const lines = [
    "SecKit MCP Config Audit",
    `Source: ${sourceLabel}`,
    `Servers: ${report.serverCount} | Critical: ${report.severityCounts.critical} | High: ${report.severityCounts.high} | Medium: ${report.severityCounts.medium} | Low: ${report.severityCounts.info} | Fail-on: ${failOn.toUpperCase()}`,
  ];

  if (baselineInfo) {
    lines.push(
      `Baseline: ${baselineInfo.path} | New findings: ${baselineInfo.newFindings.length} | Suppressed (baseline): ${baselineInfo.baselineFindings.length}`
    );
  }

  lines.push("");

  if (inventory.length > 0) {
    lines.push("Server Inventory:");
    for (const srv of inventory) {
      const pkgDisplay =
        srv.version && srv.version !== "local" && srv.version !== "remote" && srv.version !== "n/a"
          ? `${srv.packageName}@${srv.version}`
          : `${srv.packageName} (${srv.version})`;
      const warnTag = srv.hasUnpinnedWarning ? " [UNPINNED]" : "";
      const scopesText = srv.scopes.length > 0 ? ` | scopes: ${srv.scopes.join(", ")}` : "";
      lines.push(`- ${srv.name} | ${pkgDisplay}${warnTag}${scopesText}`);
    }
    lines.push("");
  }

  const displayedFindings = baselineInfo ? baselineInfo.newFindings : report.findings;
  if (baselineInfo) {
    if (displayedFindings.length === 0) {
      lines.push("[PASS] baseline-clean (all) — 0 new findings compared to baseline.");
    } else {
      lines.push("New Findings:");
      for (const f of displayedFindings) {
        const sev = f.severity.toUpperCase();
        lines.push(`[${sev}] ${f.id} (${f.serverName}) — ${f.title}`);
        if (f.detail) {
          lines.push(`  ${f.detail}`);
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
      const sev = f.severity.toUpperCase();
      lines.push(`[${sev}] ${f.id} (${f.serverName}) — ${f.title}`);
      if (f.detail) {
        lines.push(`  ${f.detail}`);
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
    process.stderr.write("Error: Provide a path to an MCP JSON/JSONC file or pipe input via stdin.\n\n");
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

  const {
    stripJsoncCommentsAndTrailingCommas,
    auditMcpConfig,
    extractMcpServerInventory,
  } = await importTsModule("../src/auditors/mcp-config.ts");
  const normalizedInput = stripJsoncCommentsAndTrailingCommas(rawInput.replace(/^\uFEFF/, ""));
  const report = auditMcpConfig(normalizedInput);

  let inventory = [];
  if (report.validJson) {
    try {
      inventory = extractMcpServerInventory(JSON.parse(normalizedInput));
    } catch {
      inventory = [];
    }
  }

  if (options.updateBaseline && options.baselinePath) {
    const baselinePayload = {
      source: sourceLabel,
      ...report,
      servers: inventory,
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
  const failed = baselineInfo
    ? hasFailingSeverity(evaluatedFindings, options.failOn)
    : options.failOn !== "none" && (!report.validJson || hasFailingSeverity(evaluatedFindings, options.failOn));
  const exitCode = failed ? 1 : 0;

  if (options.jsonOutput) {
    const payload = {
      source: sourceLabel,
      failOn: options.failOn,
      passed: !failed,
      exitCode,
      ...report,
      servers: inventory,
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
    process.stdout.write(formatTextReport(report, inventory, sourceLabel, options.failOn, failed, baselineInfo));
  }

  process.exit(exitCode);
}

main().catch((err) => {
  process.stderr.write(`Fatal error: ${err instanceof Error ? err.message : String(err)}\n`);
  process.exit(2);
});
