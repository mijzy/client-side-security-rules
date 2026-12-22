#!/usr/bin/env node
import { readFile } from "node:fs/promises";
import { stripTypeScriptTypes } from "node:module";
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
      "  -h, --help          Show this help message",
      "",
      "Examples:",
      "  node scripts/mcp-audit-cli.mjs ./mcp.json",
      "  cat ./mcp.json | node scripts/mcp-audit-cli.mjs --json",
      "  npm run audit:mcp -- ./mcp.json --fail-on medium",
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
  const engineUrl = new URL("../src/auditors/mcp-config.ts", import.meta.url);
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
  if (!report.validJson) return true;
  const threshold = SEVERITY_ORDER[failOn];
  return report.findings.some(
    (f) => f.severity !== "pass" && (SEVERITY_ORDER[f.severity] ?? 99) <= threshold
  );
}

function formatTextReport(report, inventory, sourceLabel, failOn, failed) {
  const lines = [
    "SecKit MCP Config Audit",
    `Source: ${sourceLabel}`,
    `Servers: ${report.serverCount} | Critical: ${report.severityCounts.critical} | High: ${report.severityCounts.high} | Medium: ${report.severityCounts.medium} | Low: ${report.severityCounts.info} | Fail-on: ${failOn.toUpperCase()}`,
    "",
  ];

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

  for (const f of report.findings) {
    const sev = f.severity.toUpperCase();
    lines.push(`[${sev}] ${f.id} (${f.serverName}) — ${f.title}`);
    if (f.detail) {
      lines.push(`  ${f.detail}`);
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
  } = await loadAuditorEngine();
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
          servers: inventory,
        },
        null,
        2
      )}\n`
    );
  } else {
    process.stdout.write(formatTextReport(report, inventory, sourceLabel, options.failOn, failed));
  }

  process.exit(exitCode);
}

main().catch((err) => {
  process.stderr.write(`Fatal error: ${err instanceof Error ? err.message : String(err)}\n`);
  process.exit(2);
});
