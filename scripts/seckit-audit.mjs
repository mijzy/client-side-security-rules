#!/usr/bin/env node
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import process from "node:process";

const COMMANDS = {
  mcp: {
    script: "./mcp-audit-cli.mjs",
    summary: "Audit MCP server JSON/JSONC configs (secrets, shell exec, mounts, pins)",
  },
  headers: {
    script: "./headers-audit-cli.mjs",
    summary: "Audit raw HTTP response headers (HSTS, CSP, nosniff, XFO, Referrer, Permissions)",
  },
  "csp-cors": {
    script: "./csp-cors-audit-cli.mjs",
    summary: "Audit Content-Security-Policy and CORS headers for misconfigurations",
  },
};

function printUsage(stream = process.stdout) {
  stream.write(
    [
      "Usage: node scripts/seckit-audit.mjs <command> <file|-> [options]",
      "",
      "Zero-dependency offline security auditor router (Node.js v22 LTS).",
      "",
      "Commands:",
      "  mcp        " + COMMANDS.mcp.summary,
      "  headers    " + COMMANDS.headers.summary,
      "  csp-cors   " + COMMANDS["csp-cors"].summary,
      "",
      "Common options (forwarded to the selected auditor):",
      "  --json              Output structured JSON report for CI/CD",
      "  --fail-on <level>   Minimum severity to exit 1: critical|high|medium|low|none (default: high)",
      "  --baseline <file>   Compare against a prior --json report or rule ID array; only fail on new findings",
      "  --update-baseline   Write current audit report to the --baseline <file> path and exit 0",
      "  -h, --help          Show help (use `<command> --help` for command-specific help)",
      "",
      "Examples:",
      "  node scripts/seckit-audit.mjs mcp examples/mcp-safe.jsonc",
      "  node scripts/seckit-audit.mjs headers examples/headers-risky.txt --json",
      "  node scripts/seckit-audit.mjs csp-cors examples/csp-cors-risky.txt --fail-on medium",
      "  curl -s -D - -o /dev/null https://seckit.org | node scripts/seckit-audit.mjs headers -",
      "",
    ].join("\n")
  );
}

const args = process.argv.slice(2);
const command = args[0];

if (!command || command === "-h" || command === "--help") {
  printUsage(process.stdout);
  process.exit(0);
}

const entry = COMMANDS[command];
if (!entry) {
  process.stderr.write(`Error: Unknown command "${command}". Expected one of: ${Object.keys(COMMANDS).join(", ")}.\n\n`);
  printUsage(process.stderr);
  process.exit(2);
}

const scriptPath = fileURLToPath(new URL(entry.script, import.meta.url));
const result = spawnSync(process.execPath, [scriptPath, ...args.slice(1)], {
  stdio: "inherit",
});

if (result.error) {
  process.stderr.write(`Error launching ${command} auditor: ${result.error.message}\n`);
  process.exit(2);
}

process.exit(result.status ?? 2);
