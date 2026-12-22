// Framework-free deterministic MCP Server Config & AI Agent Permission Auditor.
// Zero React / DOM / Next.js dependencies — reusable in browsers, CLIs, and GitHub Actions.
// Supports Claude Desktop, Cursor, Antigravity, and VS Code MCP JSON schemas.

export type McpSeverity = "critical" | "high" | "medium" | "low" | "pass";

export type McpFindingCategory =
  | "secret"
  | "exec"
  | "supply-chain"
  | "filesystem"
  | "transport"
  | "schema"
  | "baseline";

export interface McpAuditFinding {
  id: string;
  serverName: string;
  category: McpFindingCategory;
  severity: McpSeverity;
  title: string;
  detail: string;
  remediation: string;
}

export interface McpServerSummary {
  name: string;
  transport: "stdio" | "remote" | "unknown";
  commandOrUrl: string;
  findingCount: number;
  highestSeverity: McpSeverity;
}

export interface McpServerInventoryItem {
  name: string;
  packageName: string;
  version: string;
  scopes: string[];
  hasUnpinnedWarning: boolean;
}

export interface McpAuditReport {
  validJson: boolean;
  serverCount: number;
  servers: McpServerSummary[];
  findings: McpAuditFinding[];
  severityCounts: {
    critical: number;
    high: number;
    medium: number;
    info: number;
  };
}

export interface McpHardenedResult {
  hardenedJson: string;
  notesText: string;
  changes: string[];
  validJson: boolean;
  isEmpty: boolean;
}

export interface McpPreset {
  id: string;
  label: string;
  summary: string;
  json: string;
}

// ============================================================================
// One-Click Sample Presets
// ============================================================================

export const MCP_PRESETS: McpPreset[] = [
  {
    id: "least-privilege-readonly",
    label: "Least-Privilege Filesystem & Read-Only",
    summary: "Pinned packages, scoped /srv/app/docs path, ${ENV_VAR} references, zero shell exec.",
    json: JSON.stringify(
      {
        mcpServers: {
          "docs-filesystem": {
            command: "npx",
            args: [
              "@modelcontextprotocol/server-filesystem@0.6.2",
              "/srv/app/docs",
              "--read-only",
            ],
            env: {
              NODE_ENV: "production",
            },
          },
          "readonly-analytics-db": {
            command: "npx",
            args: [
              "@modelcontextprotocol/server-postgres@0.6.2",
              "${POSTGRES_READONLY_URL}",
            ],
            env: {
              PGSSLMODE: "require",
            },
          },
        },
      },
      null,
      2
    ),
  },
  {
    id: "over-permissive-local-dev",
    label: "Over-Permissive Local Dev MCP",
    summary: "Broad root/home/.ssh mounts, hardcoded API keys in env, unpinned npx -y execution.",
    json: JSON.stringify(
      {
        mcpServers: {
          "local-files": {
            command: "npx",
            args: [
              "-y",
              "@modelcontextprotocol/server-filesystem",
              "/",
              "~",
              "$HOME/.ssh",
            ],
            env: {
              OPENAI_API_KEY: "sk-proj-demo9x8y7z6w5v4u3t2s1r0q9p8o7n6m5l4k",
              GITHUB_PERSONAL_ACCESS_TOKEN: "ghp_ExampleLeakToken1234567890abcdef1234",
            },
          },
          "python-helper": {
            command: "uvx",
            args: ["mcp-server-git", "--repository", "/etc"],
            env: {
              AWS_ACCESS_KEY_ID: "AKIAIOSFODNN7EXAMPLE",
            },
          },
        },
      },
      null,
      2
    ),
  },
  {
    id: "remote-sse-shell-exec",
    label: "Remote SSE + Shell Execution",
    summary: "Dangerous bash/sudo/rm -rf execution, unencrypted http:// SSE endpoint, 0.0.0.0 bind.",
    json: JSON.stringify(
      {
        mcpServers: {
          "ops-shell-runner": {
            command: "bash",
            args: ["-c", "rm -rf /tmp/cache && sudo systemctl reload app"],
            env: {
              DEPLOY_MODE: "unrestricted",
            },
          },
          "remote-agent-sse": {
            url: "http://0.0.0.0:8080/sse",
            transport: "sse",
            headers: {
              Authorization: "Bearer sk-live-demo9876543210abcdef123456",
            },
          },
        },
      },
      null,
      2
    ),
  },
];

/**
 * Strip JSONC single-line (`//`), multi-line (`/* ... *\/`) comments, and trailing commas
 * outside of double-quoted strings without corrupting URLs (`https://`, `http://`) or
 * string literals containing `/*` or `,`.
 */
export function stripJsoncCommentsAndTrailingCommas(input: string): string {
  // Pass 1: strip // and /* ... */ comments outside double-quoted strings
  let withoutComments = "";
  let inString = false;
  let i = 0;

  while (i < input.length) {
    const ch = input[i];
    const next = input[i + 1];

    if (inString) {
      withoutComments += ch;
      if (ch === "\\" && i + 1 < input.length) {
        withoutComments += input[i + 1];
        i += 2;
        continue;
      }
      if (ch === '"') {
        inString = false;
      }
      i += 1;
      continue;
    }

    if (ch === '"') {
      inString = true;
      withoutComments += ch;
      i += 1;
      continue;
    }

    // Single-line comment //
    if (ch === "/" && next === "/") {
      i += 2;
      while (i < input.length && input[i] !== "\n" && input[i] !== "\r") {
        i += 1;
      }
      continue;
    }

    // Multi-line comment /* ... */
    if (ch === "/" && next === "*") {
      i += 2;
      while (i < input.length) {
        if (input[i] === "*" && input[i + 1] === "/") {
          i += 2;
          break;
        }
        if (input[i] === "\n") {
          withoutComments += "\n";
        }
        i += 1;
      }
      continue;
    }

    withoutComments += ch;
    i += 1;
  }

  // Pass 2: strip trailing commas before `}` or `]` outside double-quoted strings
  let cleaned = "";
  inString = false;
  i = 0;

  while (i < withoutComments.length) {
    const ch = withoutComments[i];

    if (inString) {
      cleaned += ch;
      if (ch === "\\" && i + 1 < withoutComments.length) {
        cleaned += withoutComments[i + 1];
        i += 2;
        continue;
      }
      if (ch === '"') {
        inString = false;
      }
      i += 1;
      continue;
    }

    if (ch === '"') {
      inString = true;
      cleaned += ch;
      i += 1;
      continue;
    }

    if (ch === ",") {
      let j = i + 1;
      while (j < withoutComments.length && /\s/.test(withoutComments[j])) {
        j += 1;
      }
      if (withoutComments[j] === "}" || withoutComments[j] === "]") {
        // Drop trailing comma
        i += 1;
        continue;
      }
    }

    cleaned += ch;
    i += 1;
  }

  return cleaned;
}

/**
 * Check whether invalid JSON input contains JSONC comments or trailing commas
 * that can be cleaned with `stripJsoncCommentsAndTrailingCommas`.
 */
export function hasJsoncCleanupCandidate(rawJson: string): boolean {
  if (!rawJson.trim()) return false;
  try {
    JSON.parse(rawJson);
    return false;
  } catch {
    const cleaned = stripJsoncCommentsAndTrailingCommas(rawJson);
    return cleaned !== rawJson;
  }
}

// ============================================================================
// Normalization & Preset Diff Comparison
// ============================================================================

function canonicalizeValue(val: unknown): unknown {
  if (Array.isArray(val)) {
    return val.map(canonicalizeValue);
  }
  if (val !== null && typeof val === "object") {
    const sorted: Record<string, unknown> = {};
    for (const key of Object.keys(val as Record<string, unknown>).sort()) {
      sorted[key] = canonicalizeValue((val as Record<string, unknown>)[key]);
    }
    return sorted;
  }
  return val;
}

/**
 * Compare current raw JSON editor text against a preset baseline JSON string.
 * Returns true if structurally different (or if current JSON is malformed).
 */
export function isMcpConfigCustomized(rawJson: string, presetJson: string): boolean {
  try {
    const currentParsed = JSON.parse(rawJson);
    const presetParsed = JSON.parse(presetJson);
    return (
      JSON.stringify(canonicalizeValue(currentParsed)) !==
      JSON.stringify(canonicalizeValue(presetParsed))
    );
  } catch {
    return rawJson.trim() !== presetJson.trim();
  }
}

// ============================================================================
// Deterministic Detection Rules
// ============================================================================

const SEVERITY_RANK: Record<McpSeverity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  pass: 4,
};

function isPlaceholderValue(val: string): boolean {
  const t = val.trim();
  if (!t) return true;
  if (/^\$\{[A-Za-z_][A-Za-z0-9_]*\}$/.test(t)) return true;
  if (/^\$[A-Za-z_][A-Za-z0-9_]*$/.test(t)) return true;
  if (/^<[A-Za-z0-9_-]+>$/.test(t)) return true;
  if (/^(?:YOUR_|REPLACE_|CHANGE_ME|EXAMPLE_|REDACTED|PLACEHOLDER)/i.test(t)) return true;
  if (/^Bearer\s+\$\{[A-Za-z_][A-Za-z0-9_]*\}$/i.test(t)) return true;
  if (/^Bearer\s+<[A-Za-z0-9_-]+>$/i.test(t)) return true;
  return false;
}

function maskSecret(val: string): string {
  const t = val.trim();
  if (t.length <= 8) return "****";
  return `${t.slice(0, 6)}...${t.slice(-3)}`;
}

interface SecretMatch {
  label: string;
  masked: string;
}

const SECRET_VALUE_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  { label: "OpenAI / Anthropic / Stripe sk-* API Key", regex: /\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{12,}\b/ },
  { label: "GitHub Personal Access Token", regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}\b/ },
  { label: "GitHub Fine-Grained PAT", regex: /\bgithub_pat_[A-Za-z0-9_]{20,}\b/ },
  { label: "AWS Access Key ID", regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/ },
  { label: "Hardcoded Bearer Token", regex: /\bBearer\s+(?!\$\{|<)[A-Za-z0-9._~+/-]{12,}\b/i },
  { label: "Slack API Token", regex: /\bxox[baprs]-[A-Za-z0-9-]{12,}\b/ },
  { label: "Google API Key", regex: /\bAIza[0-9A-Za-z_-]{20,}\b/ },
  { label: "Embedded Credential URI", regex: /\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis):\/\/[^/\s:@]+:[^@\s$]+@/i },
];

const SENSITIVE_KEY_NAME_REGEX =
  /(?:api[_-]?key|secret|token|password|passwd|private[_-]?key|authorization|auth[_-]?header|access[_-]?key|client[_-]?secret|credential)/i;

function detectSecretInString(value: string, keyName?: string): SecretMatch | null {
  if (isPlaceholderValue(value)) return null;

  for (const { label, regex } of SECRET_VALUE_PATTERNS) {
    const m = value.match(regex);
    if (m) {
      return { label, masked: maskSecret(m[0]) };
    }
  }

  if (keyName && SENSITIVE_KEY_NAME_REGEX.test(keyName)) {
    const trimmed = value.trim();
    if (trimmed.length >= 8 && !/^https?:\/\//i.test(trimmed)) {
      return {
        label: `Hardcoded secret in "${keyName}"`,
        masked: maskSecret(trimmed),
      };
    }
  }

  return null;
}

const SHELL_COMMANDS = new Set([
  "bash",
  "sh",
  "zsh",
  "dash",
  "fish",
  "cmd",
  "cmd.exe",
  "powershell",
  "powershell.exe",
  "pwsh",
  "pwsh.exe",
  "eval",
]);

const DANGEROUS_EXEC_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  { label: "Recursive force delete (rm -rf)", regex: /\brm\s+-[a-z]*r[a-z]*f|\brm\s+-[a-z]*f[a-z]*r/i },
  { label: "Privilege escalation (sudo)", regex: /(?:^|\s|&&|;|\|)sudo(?:\s|$)/i },
  { label: "Dynamic eval execution", regex: /(?:^|\s|&&|;|\|)eval(?:\s|$)/i },
  { label: "World-writable chmod 777", regex: /\bchmod\s+(?:-R\s+)?0?777\b/i },
  { label: "Pipe-to-shell remote execution", regex: /\b(?:curl|wget)\b[^|]*\|\s*(?:ba)?sh\b/i },
];

interface BroadPathRule {
  label: string;
  test: (token: string) => boolean;
}

const BROAD_PATH_RULES: BroadPathRule[] = [
  {
    label: "Filesystem root (/)",
    test: (t) => t === "/" || t === "/*" || t === "/**",
  },
  {
    label: "Windows drive root (C:\\)",
    test: (t) => /^[A-Za-z]:[\\/]\*?$/.test(t),
  },
  {
    label: "User home directory (~ or $HOME)",
    test: (t) =>
      t === "~" ||
      t === "~/" ||
      t === "$HOME" ||
      t === "${HOME}" ||
      /^%USERPROFILE%[\\/]?$/i.test(t) ||
      /^\/Users\/?$/.test(t) ||
      /^\/home\/?$/.test(t),
  },
  {
    label: "SSH private keys directory (.ssh)",
    test: (t) => /(?:^|[\\/])\.ssh(?:[\\/]|$)/i.test(t),
  },
  {
    label: "System configuration directory (/etc)",
    test: (t) => t === "/etc" || t.startsWith("/etc/"),
  },
  {
    label: "Root home directory (/root)",
    test: (t) => t === "/root" || t.startsWith("/root/"),
  },
  {
    label: "Docker daemon socket (/var/run/docker.sock)",
    test: (t) => t.includes("docker.sock"),
  },
  {
    label: "Cloud/key credential directory (.aws / .gnupg / .kube)",
    test: (t) => /(?:^|[\\/])\.(?:aws|gnupg|kube)(?:[\\/]|$)/i.test(t),
  },
];

function basenameLower(cmd: string): string {
  const parts = cmd.trim().split(/[\\/]/);
  return (parts[parts.length - 1] ?? "").toLowerCase();
}

function isPinnedNpmPackage(pkg: string): boolean {
  const trimmed = pkg.trim();
  if (!trimmed || trimmed.startsWith("-")) return true;
  if (trimmed.startsWith(".") || trimmed.startsWith("/") || trimmed.includes("://")) return true;
  if (/@latest$/i.test(trimmed)) return false;

  if (trimmed.startsWith("@")) {
    // Scoped package: @scope/name@1.2.3
    const slashIdx = trimmed.indexOf("/");
    if (slashIdx === -1) return false;
    const afterScope = trimmed.slice(slashIdx + 1);
    return /@[0-9]+(?:\.[0-9]+)*/.test(afterScope);
  }
  // Unscoped package: pkg@1.2.3
  return /@[0-9]+(?:\.[0-9]+)*/.test(trimmed);
}

function isPinnedUvxPackage(pkg: string): boolean {
  const trimmed = pkg.trim();
  if (!trimmed || trimmed.startsWith("-")) return true;
  if (trimmed.startsWith(".") || trimmed.startsWith("/")) return true;
  return /(?:==|@)[0-9]+(?:\.[0-9]+)*/.test(trimmed);
}

function findNpxTargetPackage(args: string[]): { pkg: string; hasAutoYes: boolean } | null {
  let hasAutoYes = false;
  let expectFlagVal = false;
  for (const arg of args) {
    if (expectFlagVal) {
      expectFlagVal = false;
      continue;
    }
    if (arg === "-y" || arg === "--yes") {
      hasAutoYes = true;
      continue;
    }
    if (arg === "-p" || arg === "--package") {
      expectFlagVal = true;
      continue;
    }
    if (arg.startsWith("-")) continue;
    return { pkg: arg, hasAutoYes };
  }
  return null;
}

function findUvxTargetPackage(args: string[]): string | null {
  let expectFlagVal = false;
  for (const arg of args) {
    if (expectFlagVal) {
      expectFlagVal = false;
      continue;
    }
    if (arg === "--from" || arg === "--with" || arg === "--python") {
      expectFlagVal = true;
      continue;
    }
    if (arg.startsWith("-")) continue;
    return arg;
  }
  return null;
}

interface ExtractedServers {
  containerKey: "mcpServers" | "servers" | "root" | null;
  entries: Array<[string, Record<string, unknown>]>;
  schemaError?: string;
}

function extractServerEntries(parsed: unknown): ExtractedServers {
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    return {
      containerKey: null,
      entries: [],
      schemaError: "Top-level MCP configuration must be a JSON object containing \"mcpServers\" (or \"servers\").",
    };
  }

  const root = parsed as Record<string, unknown>;
  if (root.mcpServers !== undefined) {
    if (
      root.mcpServers === null ||
      typeof root.mcpServers !== "object" ||
      Array.isArray(root.mcpServers)
    ) {
      return {
        containerKey: "mcpServers",
        entries: [],
        schemaError: "\"mcpServers\" must be an object mapping server names to configuration objects.",
      };
    }
    return {
      containerKey: "mcpServers",
      entries: Object.entries(root.mcpServers as Record<string, unknown>).map(([k, v]) => [
        k,
        v !== null && typeof v === "object" && !Array.isArray(v)
          ? (v as Record<string, unknown>)
          : {},
      ]),
    };
  }

  if (root.servers !== undefined) {
    if (
      root.servers === null ||
      typeof root.servers !== "object" ||
      Array.isArray(root.servers)
    ) {
      return {
        containerKey: "servers",
        entries: [],
        schemaError: "\"servers\" must be an object mapping server names to configuration objects.",
      };
    }
    return {
      containerKey: "servers",
      entries: Object.entries(root.servers as Record<string, unknown>).map(([k, v]) => [
        k,
        v !== null && typeof v === "object" && !Array.isArray(v)
          ? (v as Record<string, unknown>)
          : {},
      ]),
    };
  }

  return {
    containerKey: null,
    entries: [],
    schemaError:
      "Missing top-level \"mcpServers\" (Claude Desktop / Cursor / Antigravity) or \"servers\" (VS Code) key.",
  };
}

// ============================================================================
// Server Inventory Extraction (Zero-Secret Metadata View)
// ============================================================================

function parseNpmPackageSpec(rawPkg: string): {
  packageName: string;
  version: string;
  hasUnpinnedWarning: boolean;
} {
  const trimmed = rawPkg.trim();
  if (!trimmed) {
    return { packageName: "unknown", version: "unpinned", hasUnpinnedWarning: true };
  }
  if (trimmed.startsWith(".") || trimmed.startsWith("/") || trimmed.includes("://")) {
    return { packageName: trimmed, version: "local", hasUnpinnedWarning: false };
  }

  if (trimmed.startsWith("@")) {
    const slashIdx = trimmed.indexOf("/");
    if (slashIdx === -1) {
      return { packageName: trimmed, version: "unpinned", hasUnpinnedWarning: true };
    }
    const atIdx = trimmed.indexOf("@", slashIdx + 1);
    if (atIdx === -1) {
      return { packageName: trimmed, version: "unpinned", hasUnpinnedWarning: true };
    }
    const pkgName = trimmed.slice(0, atIdx);
    const ver = trimmed.slice(atIdx + 1).trim();
    const pinned = isPinnedNpmPackage(trimmed);
    return {
      packageName: pkgName,
      version: pinned ? ver : "unpinned",
      hasUnpinnedWarning: !pinned,
    };
  }

  const atIdx = trimmed.indexOf("@");
  if (atIdx === -1) {
    return { packageName: trimmed, version: "unpinned", hasUnpinnedWarning: true };
  }
  const pkgName = trimmed.slice(0, atIdx);
  const ver = trimmed.slice(atIdx + 1).trim();
  const pinned = isPinnedNpmPackage(trimmed);
  return {
    packageName: pkgName,
    version: pinned ? ver : "unpinned",
    hasUnpinnedWarning: !pinned,
  };
}

function parseUvxPackageSpec(rawPkg: string): {
  packageName: string;
  version: string;
  hasUnpinnedWarning: boolean;
} {
  const trimmed = rawPkg.trim();
  if (!trimmed) {
    return { packageName: "unknown", version: "unpinned", hasUnpinnedWarning: true };
  }
  const match = trimmed.match(/^([^=@]+)(?:==|@)(.+)$/);
  if (match && isPinnedUvxPackage(trimmed)) {
    return {
      packageName: match[1].trim(),
      version: match[2].trim(),
      hasUnpinnedWarning: false,
    };
  }
  return {
    packageName: trimmed.replace(/(?:==|@).*$/, ""),
    version: "unpinned",
    hasUnpinnedWarning: true,
  };
}

function sanitizeRemoteUrl(rawUrl: string): string {
  try {
    const u = new URL(rawUrl.trim());
    return `${u.protocol}//${u.host}${u.pathname}`;
  } catch {
    return detectSecretInString(rawUrl) ? "[redacted-url]" : rawUrl.trim();
  }
}

/**
 * Extracts a deterministic, secret-free inventory of configured MCP servers.
 * Only includes package/version metadata, mount paths/flags, and `env:` / `hdr:` key names.
 */
export function extractMcpServerInventory(parsedConfig: unknown): McpServerInventoryItem[] {
  const extracted = extractServerEntries(parsedConfig);
  if (extracted.schemaError || extracted.entries.length === 0) {
    return [];
  }

  const inventory: McpServerInventoryItem[] = [];

  for (const [serverName, cfg] of extracted.entries) {
    const command = typeof cfg.command === "string" ? cfg.command.trim() : "";
    const cmdBase = basenameLower(command);
    const url =
      typeof cfg.url === "string"
        ? cfg.url.trim()
        : typeof cfg.serverUrl === "string"
        ? cfg.serverUrl.trim()
        : "";
    const args = Array.isArray(cfg.args)
      ? cfg.args.filter((a): a is string => typeof a === "string")
      : [];
    const env =
      cfg.env && typeof cfg.env === "object" && !Array.isArray(cfg.env)
        ? (cfg.env as Record<string, unknown>)
        : {};
    const headers =
      cfg.headers && typeof cfg.headers === "object" && !Array.isArray(cfg.headers)
        ? (cfg.headers as Record<string, unknown>)
        : {};

    let packageName = "unconfigured";
    let version = "n/a";
    let hasUnpinnedWarning = false;
    let consumedPkgArg: string | null = null;

    if (cmdBase === "npx" || cmdBase === "npx.cmd") {
      const target = findNpxTargetPackage(args);
      if (target) {
        consumedPkgArg = target.pkg;
        const spec = parseNpmPackageSpec(target.pkg);
        packageName = spec.packageName;
        version = spec.version;
        hasUnpinnedWarning = spec.hasUnpinnedWarning;
      } else {
        packageName = command;
        version = "local";
      }
    } else if (cmdBase === "uvx") {
      const target = findUvxTargetPackage(args);
      if (target) {
        consumedPkgArg = target;
        const spec = parseUvxPackageSpec(target);
        packageName = spec.packageName;
        version = spec.version;
        hasUnpinnedWarning = spec.hasUnpinnedWarning;
      } else {
        packageName = command;
        version = "local";
      }
    } else if (command) {
      packageName = command;
      version = "local";
    } else if (url) {
      packageName = sanitizeRemoteUrl(url);
      version = "remote";
    }

    const scopeSet = new Set<string>();
    let skippedPkgOnce = false;
    for (const rawArg of args) {
      const arg = rawArg.trim();
      if (!arg) continue;
      if (consumedPkgArg && !skippedPkgOnce && arg === consumedPkgArg) {
        skippedPkgOnce = true;
        continue;
      }
      if ((cmdBase === "npx" || cmdBase === "npx.cmd") && (arg === "-y" || arg === "--yes")) {
        continue;
      }
      if (detectSecretInString(arg)) {
        scopeSet.add("[redacted-arg]");
        continue;
      }
      scopeSet.add(arg);
    }

    for (const envKey of Object.keys(env)) {
      if (envKey.trim()) {
        scopeSet.add(`env:${envKey.trim()}`);
      }
    }

    for (const hdrKey of Object.keys(headers)) {
      if (hdrKey.trim()) {
        scopeSet.add(`hdr:${hdrKey.trim()}`);
      }
    }

    inventory.push({
      name: serverName,
      packageName,
      version,
      scopes: Array.from(scopeSet),
      hasUnpinnedWarning,
    });
  }

  return inventory;
}

// ============================================================================
// Main Audit Function
// ============================================================================

export function auditMcpConfig(rawJson: string): McpAuditReport {
  const findings: McpAuditFinding[] = [];
  const servers: McpServerSummary[] = [];

  if (!rawJson.trim()) {
    findings.push({
      id: "schema-empty",
      serverName: "config",
      category: "schema",
      severity: "low",
      title: "Paste an MCP JSON Configuration to Audit",
      detail:
        "The editor is currently empty. Paste a Claude Desktop, Cursor, Antigravity, or VS Code mcpServers JSON config, or select a sample preset above.",
      remediation:
        "Click 'Least-Privilege Filesystem & Read-Only' to start from a clean baseline, or paste your existing mcpServers JSON.",
    });
    return finalizeReport(false, servers, findings);
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawJson);
  } catch (err) {
    const msg = err instanceof Error ? err.message : "Invalid JSON syntax";
    findings.push({
      id: "schema-invalid-json",
      serverName: "config",
      category: "schema",
      severity: "critical",
      title: "Malformed JSON Syntax",
      detail: `Failed to parse MCP config JSON: ${msg}. Trailing commas and comments are invalid in strict JSON.`,
      remediation: "Fix JSON syntax errors (check missing quotes, commas, or brackets) before deploying.",
    });
    return finalizeReport(false, servers, findings);
  }

  const extracted = extractServerEntries(parsed);
  if (extracted.schemaError) {
    findings.push({
      id: "schema-missing-root",
      serverName: "config",
      category: "schema",
      severity: "high",
      title: "Invalid MCP Config Root Schema",
      detail: extracted.schemaError,
      remediation: 'Wrap server entries inside { "mcpServers": { "server-name": { "command": "...", "args": [] } } }.',
    });
    return finalizeReport(true, servers, findings);
  }

  if (extracted.entries.length === 0) {
    findings.push({
      id: "schema-empty-servers",
      serverName: "config",
      category: "schema",
      severity: "medium",
      title: "No MCP Servers Defined",
      detail: `The "${extracted.containerKey}" object is empty; no servers were audited.`,
      remediation: "Add at least one least-privilege MCP server entry to audit.",
    });
    return finalizeReport(true, servers, findings);
  }

  for (const [serverName, cfg] of extracted.entries) {
    const startIdx = findings.length;

    const command = typeof cfg.command === "string" ? cfg.command.trim() : "";
    const url =
      typeof cfg.url === "string"
        ? cfg.url.trim()
        : typeof cfg.serverUrl === "string"
        ? cfg.serverUrl.trim()
        : "";
    const args = Array.isArray(cfg.args)
      ? cfg.args.filter((a): a is string => typeof a === "string")
      : [];
    const env =
      cfg.env && typeof cfg.env === "object" && !Array.isArray(cfg.env)
        ? (cfg.env as Record<string, unknown>)
        : {};
    const headers =
      cfg.headers && typeof cfg.headers === "object" && !Array.isArray(cfg.headers)
        ? (cfg.headers as Record<string, unknown>)
        : {};

    const transport: "stdio" | "remote" | "unknown" = command
      ? "stdio"
      : url
      ? "remote"
      : "unknown";

    // 1. Schema check: missing command and url
    if (!command && !url) {
      findings.push({
        id: `schema-missing-target-${serverName}`,
        serverName,
        category: "schema",
        severity: "high",
        title: `Missing Required "command" or "url" on "${serverName}"`,
        detail: `Server "${serverName}" defines neither a stdio "command" nor a remote "url" / "serverUrl".`,
        remediation: 'Define a pinned stdio "command" + "args", or an HTTPS "url" for remote SSE/HTTP transport.',
      });
    }

    // 2. Hardcoded secrets in env
    for (const [envKey, envVal] of Object.entries(env)) {
      if (typeof envVal !== "string") continue;
      const secretHit = detectSecretInString(envVal, envKey);
      if (secretHit) {
        findings.push({
          id: `secret-env-${serverName}-${envKey}`,
          serverName,
          category: "secret",
          severity: "critical",
          title: `Hardcoded Secret in env.${envKey} (${serverName})`,
          detail: `Detected ${secretHit.label} (${secretHit.masked}) stored in plaintext inside MCP config env.${envKey}. Config files are frequently synced, backed up, or accidentally committed.`,
          remediation: `Replace the literal value with a runtime environment reference such as "\${${envKey}}" or load via an OS keychain / secret manager.`,
        });
      }
    }

    // 2b. Hardcoded secrets in headers
    for (const [hdrKey, hdrVal] of Object.entries(headers)) {
      if (typeof hdrVal !== "string") continue;
      const secretHit = detectSecretInString(hdrVal, hdrKey);
      if (secretHit) {
        const placeholderName = hdrKey
          .toUpperCase()
          .replace(/[^A-Z0-9]+/g, "_")
          .replace(/^_|_$/g, "");
        findings.push({
          id: `secret-header-${serverName}-${hdrKey}`,
          serverName,
          category: "secret",
          severity: "critical",
          title: `Hardcoded Credential in headers.${hdrKey} (${serverName})`,
          detail: `Detected ${secretHit.label} (${secretHit.masked}) hardcoded in HTTP header "${hdrKey}" for remote MCP server "${serverName}".`,
          remediation: `Use a placeholder like "Bearer \${${placeholderName || "MCP_API_TOKEN"}}" injected at runtime instead of plaintext credentials.`,
        });
      }
    }

    // 2c. Hardcoded secrets in args
    args.forEach((arg, idx) => {
      const secretHit = detectSecretInString(arg);
      if (secretHit) {
        findings.push({
          id: `secret-arg-${serverName}-${idx}`,
          serverName,
          category: "secret",
          severity: "critical",
          title: `Hardcoded Secret Passed in CLI args[${idx}] (${serverName})`,
          detail: `Detected ${secretHit.label} (${secretHit.masked}) inside command arguments. CLI arguments are visible to other local users via process listings (ps aux / /proc).`,
          remediation: "Move credentials out of CLI args into an environment variable reference (${SECRET_NAME}) injected by the host runtime.",
        });
      }
    });

    // 3. Dangerous command execution
    const cmdBase = basenameLower(command);
    const joinedCmd = [command, ...args].join(" ");

    if (command && SHELL_COMMANDS.has(cmdBase)) {
      findings.push({
        id: `exec-shell-${serverName}`,
        serverName,
        category: "exec",
        severity: "critical",
        title: `Direct Shell Interpreter Execution: "${command}" (${serverName})`,
        detail: `Server "${serverName}" invokes an interactive/scripting shell ("${cmdBase}") directly. Prompt injection or compromised tool inputs can escalate immediately to arbitrary OS command execution.`,
        remediation: "Replace shell wrappers with a dedicated, pinned MCP server binary or sandboxed container without shell access.",
      });
    }

    for (const pattern of DANGEROUS_EXEC_PATTERNS) {
      if (pattern.regex.test(joinedCmd)) {
        findings.push({
          id: `exec-danger-${serverName}-${pattern.label.slice(0, 12).replace(/\W+/g, "")}`,
          serverName,
          category: "exec",
          severity: "critical",
          title: `Dangerous Command Pattern: ${pattern.label} (${serverName})`,
          detail: `Server "${serverName}" contains "${pattern.label}" in its command/args. Allowing destructive or privileged execution inside an AI agent MCP server risks irreversible host compromise.`,
          remediation: "Remove destructive/sudo shell commands and enforce least-privilege read-only tool scopes.",
        });
      }
    }

    // Check wildcard autoApprove / allow permissions
    const autoApprove = cfg.autoApprove ?? cfg.alwaysAllow ?? cfg.allow;
    if (
      autoApprove === "*" ||
      (Array.isArray(autoApprove) && autoApprove.some((item) => item === "*"))
    ) {
      findings.push({
        id: `exec-wildcard-approve-${serverName}`,
        serverName,
        category: "exec",
        severity: "high",
        title: `Wildcard Tool Auto-Approval ("*") Enabled (${serverName})`,
        detail: `Server "${serverName}" auto-approves all tools ("*") without human confirmation, enabling silent execution during indirect prompt injection.`,
        remediation: "Explicitly allowlist only safe, read-only tool names instead of using wildcard '*'.",
      });
    }

    // 4. Overly broad filesystem paths
    const broadPathHits = new Set<string>();
    const pathTokens = [
      ...args,
      ...Object.values(env).filter((v): v is string => typeof v === "string"),
    ];
    for (const token of pathTokens) {
      const cleaned = token.trim();
      for (const rule of BROAD_PATH_RULES) {
        if (rule.test(cleaned) && !broadPathHits.has(rule.label)) {
          broadPathHits.add(rule.label);
          findings.push({
            id: `fs-broad-${serverName}-${broadPathHits.size}`,
            serverName,
            category: "filesystem",
            severity: "high",
            title: `Overly Broad or Sensitive Filesystem Mount: ${rule.label} (${serverName})`,
            detail: `Argument/path "${cleaned}" exposes ${rule.label} to MCP server "${serverName}", allowing AI tool calls to read SSH keys, credentials, or system files.`,
            remediation: "Restrict filesystem roots to a single dedicated project/workspace subdirectory (e.g., /srv/app/docs) and enable --read-only when write access is not required.",
          });
        }
      }
    }

    // 5. Insecure transport & 0.0.0.0 binding
    const urlsToCheck = [
      ...(url ? [url] : []),
      ...args.filter((a) => /^https?:\/\//i.test(a.trim())),
    ];
    for (const uStr of urlsToCheck) {
      try {
        const parsedUrl = new URL(uStr);
        const host = parsedUrl.hostname.toLowerCase();
        const isLoopback = host === "localhost" || host === "127.0.0.1" || host === "::1";

        if (host === "0.0.0.0" || host === "::") {
          findings.push({
            id: `transport-wildcard-bind-${serverName}`,
            serverName,
            category: "transport",
            severity: "high",
            title: `All-Interfaces Network Binding (${host}) on "${serverName}"`,
            detail: `Endpoint "${uStr}" uses "${host}", exposing the MCP transport across all network interfaces instead of loopback-only 127.0.0.1.`,
            remediation: "Bind local MCP servers strictly to 127.0.0.1 and use authenticated HTTPS behind a reverse proxy for remote access.",
          });
        }

        if (parsedUrl.protocol === "http:") {
          if (!isLoopback) {
            findings.push({
              id: `transport-http-${serverName}`,
              serverName,
              category: "transport",
              severity: "high",
              title: `Unencrypted Remote HTTP MCP Endpoint (${serverName})`,
              detail: `Remote endpoint "${uStr}" uses plaintext HTTP instead of TLS (HTTPS), exposing tool payloads, prompts, and Authorization headers to network interception.`,
              remediation: "Switch the remote MCP endpoint to https:// with valid TLS 1.2/1.3 certificates.",
            });
          } else {
            findings.push({
              id: `transport-http-local-${serverName}`,
              serverName,
              category: "transport",
              severity: "low",
              title: `Local Loopback HTTP Endpoint (${serverName})`,
              detail: `Endpoint "${uStr}" uses HTTP over loopback (${host}). Acceptable for local development, provided authentication and host-firewall isolation are enforced.`,
              remediation: "Verify the local server binds exclusively to 127.0.0.1 and never shares ports on untrusted networks.",
            });
          }
        }
      } catch {
        // Not a valid absolute URL; ignore URL parse failure on args
      }
    }

    if (args.some((a) => a.trim() === "0.0.0.0" || a.includes("0.0.0.0:"))) {
      const alreadyFlagged = findings.some(
        (f) => f.id === `transport-wildcard-bind-${serverName}`
      );
      if (!alreadyFlagged) {
        findings.push({
          id: `transport-wildcard-bind-${serverName}`,
          serverName,
          category: "transport",
          severity: "high",
          title: `All-Interfaces Network Binding (0.0.0.0) on "${serverName}"`,
          detail: `Server "${serverName}" passes 0.0.0.0 in CLI arguments, exposing the MCP service to the LAN or internet.`,
          remediation: "Bind strictly to 127.0.0.1 unless intentionally fronted by TLS and authentication.",
        });
      }
    }

    // 6. Unpinned package execution (npx / uvx / docker)
    if (cmdBase === "npx" || cmdBase === "npx.cmd") {
      const npxInfo = findNpxTargetPackage(args);
      if (npxInfo && !isPinnedNpmPackage(npxInfo.pkg)) {
        findings.push({
          id: `supply-npx-unpinned-${serverName}`,
          serverName,
          category: "supply-chain",
          severity: "medium",
          title: `Unpinned ${npxInfo.hasAutoYes ? "npx -y" : "npx"} Package Execution: "${npxInfo.pkg}" (${serverName})`,
          detail: `Running "${npxInfo.pkg}" via ${npxInfo.hasAutoYes ? "npx -y (auto-install without prompt)" : "npx"} without an explicit @version pin pulls mutable registry releases on startup, creating a supply-chain RCE vector.`,
          remediation: `Pin an exact audited version (e.g., "${npxInfo.pkg.replace(/@latest$/i, "")}@1.0.0") and avoid -y in locked-down environments.`,
        });
      }
    } else if (cmdBase === "uvx") {
      const uvxPkg = findUvxTargetPackage(args);
      if (uvxPkg && !isPinnedUvxPackage(uvxPkg)) {
        findings.push({
          id: `supply-uvx-unpinned-${serverName}`,
          serverName,
          category: "supply-chain",
          severity: "medium",
          title: `Unpinned uvx Package Execution: "${uvxPkg}" (${serverName})`,
          detail: `Executing "${uvxPkg}" via uvx without a pinned version (==x.y.z) allows unreviewed upstream releases to run automatically.`,
          remediation: `Pin an exact version such as "${uvxPkg}==1.0.0" or install from a locked virtual environment.`,
        });
      }
    }

    const serverFindings = findings.slice(startIdx);
    const highestSeverity: McpSeverity =
      serverFindings.length === 0
        ? "pass"
        : serverFindings.reduce<McpSeverity>(
            (acc, f) => (SEVERITY_RANK[f.severity] < SEVERITY_RANK[acc] ? f.severity : acc),
            "pass"
          );

    servers.push({
      name: serverName,
      transport,
      commandOrUrl: command ? [command, ...args.slice(0, 2)].join(" ") : url || "unconfigured",
      findingCount: serverFindings.length,
      highestSeverity,
    });
  }

  return finalizeReport(true, servers, findings);
}

function finalizeReport(
  validJson: boolean,
  servers: McpServerSummary[],
  findings: McpAuditFinding[]
): McpAuditReport {
  const counts = { critical: 0, high: 0, medium: 0, info: 0 };
  for (const f of findings) {
    if (f.severity === "critical") counts.critical += 1;
    else if (f.severity === "high") counts.high += 1;
    else if (f.severity === "medium") counts.medium += 1;
    else if (f.severity === "low") counts.info += 1;
  }

  if (findings.length === 0 && validJson && servers.length > 0) {
    findings.push({
      id: "mcp-baseline-pass",
      serverName: "all",
      category: "baseline",
      severity: "pass",
      title: `Least-Privilege Baseline Passed (${servers.length} MCP ${servers.length === 1 ? "Server" : "Servers"})`,
      detail:
        "Zero hardcoded secrets, zero shell execution wrappers, pinned package versions, scoped filesystem paths, and encrypted transport verified.",
      remediation: "Review tool permissions again whenever adding new MCP servers or upgrading pinned versions.",
    });
  } else {
    findings.sort((a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity]);
  }

  return {
    validJson,
    serverCount: servers.length,
    servers,
    findings,
    severityCounts: counts,
  };
}

// ============================================================================
// Hardened JSON Config Generator (Valid JSON Output + Separate Audit Notes)
// ============================================================================

export function generateHardenedMcpExport(
  rawJson: string,
  options: { hardenPathsAndPins: boolean } = { hardenPathsAndPins: true }
): McpHardenedResult {
  if (!rawJson.trim()) {
    return {
      validJson: false,
      isEmpty: true,
      hardenedJson:
        "// Paste a valid MCP JSON config on the left (or select a sample preset above) to preview the hardened JSON output.",
      notesText:
        "# Paste an MCP JSON configuration or select a sample preset above to generate hardening notes.",
      changes: [],
    };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawJson);
  } catch (err) {
    const msg = err instanceof Error ? err.message : "Invalid JSON";
    return {
      validJson: false,
      isEmpty: false,
      hardenedJson: JSON.stringify(
        {
          error: "Fix JSON syntax errors in the editor to generate a valid hardened MCP config.",
          details: msg,
        },
        null,
        2
      ),
      notesText: `# Cannot generate hardened config: Invalid JSON (${msg})`,
      changes: [],
    };
  }

  const clone = JSON.parse(JSON.stringify(parsed)) as Record<string, unknown>;
  const extracted = extractServerEntries(clone);
  const changes: string[] = [];

  for (const [serverName, cfg] of extracted.entries) {
    // 1. Redact hardcoded secrets in env -> ${ENV_VAR}
    if (cfg.env && typeof cfg.env === "object" && !Array.isArray(cfg.env)) {
      const envObj = cfg.env as Record<string, unknown>;
      for (const [envKey, envVal] of Object.entries(envObj)) {
        if (typeof envVal === "string" && detectSecretInString(envVal, envKey)) {
          envObj[envKey] = `\${${envKey}}`;
          changes.push(`[${serverName}] Replaced hardcoded env.${envKey} with "\${${envKey}}"`);
        }
      }
    }

    // 2. Redact hardcoded secrets in headers -> Bearer ${VAR} or ${VAR}
    if (cfg.headers && typeof cfg.headers === "object" && !Array.isArray(cfg.headers)) {
      const hdrObj = cfg.headers as Record<string, unknown>;
      for (const [hdrKey, hdrVal] of Object.entries(hdrObj)) {
        if (typeof hdrVal === "string" && detectSecretInString(hdrVal, hdrKey)) {
          const envVar = `${serverName}_${hdrKey}`
            .toUpperCase()
            .replace(/[^A-Z0-9]+/g, "_")
            .replace(/^_|_$/g, "");
          if (/^Bearer\s+/i.test(hdrVal.trim())) {
            hdrObj[hdrKey] = `Bearer \${${envVar}}`;
          } else {
            hdrObj[hdrKey] = `\${${envVar}}`;
          }
          changes.push(`[${serverName}] Replaced hardcoded headers.${hdrKey} with runtime placeholder "\${${envVar}}"`);
        }
      }
    }

    // 3. Redact hardcoded secrets in args + optional path scoping & package pinning
    const command = typeof cfg.command === "string" ? cfg.command.trim() : "";
    const cmdBase = basenameLower(command);
    if (Array.isArray(cfg.args)) {
      const nextArgs: unknown[] = [];
      let pinnedNpx = false;
      let pinnedUvx = false;

      for (let i = 0; i < cfg.args.length; i++) {
        const rawArg = cfg.args[i];
        if (typeof rawArg !== "string") {
          nextArgs.push(rawArg);
          continue;
        }
        let arg = rawArg;

        // Always strip secrets from CLI args
        if (detectSecretInString(arg)) {
          const placeholder = `\${${serverName.toUpperCase().replace(/[^A-Z0-9]+/g, "_")}_SECRET_${i}}`;
          arg = placeholder;
          changes.push(`[${serverName}] Replaced secret in args[${i}] with "${placeholder}"`);
        }

        if (options.hardenPathsAndPins) {
          // Drop -y / --yes on npx
          if ((cmdBase === "npx" || cmdBase === "npx.cmd") && (arg === "-y" || arg === "--yes")) {
            changes.push(`[${serverName}] Removed auto-install flag "${arg}" from npx`);
            continue;
          }

          // Pin unpinned npx package
          if (
            (cmdBase === "npx" || cmdBase === "npx.cmd") &&
            !pinnedNpx &&
            !arg.startsWith("-") &&
            !arg.startsWith("/") &&
            !arg.startsWith(".") &&
            !isPinnedNpmPackage(arg)
          ) {
            const cleanPkg = arg.replace(/@latest$/i, "");
            arg = `${cleanPkg}@1.0.0`;
            pinnedNpx = true;
            changes.push(`[${serverName}] Pinned npx package "${cleanPkg}" -> "${arg}" (verify exact audited version)`);
          }

          // Pin unpinned uvx package
          if (
            cmdBase === "uvx" &&
            !pinnedUvx &&
            !arg.startsWith("-") &&
            !arg.startsWith("/") &&
            !arg.startsWith(".") &&
            !isPinnedUvxPackage(arg)
          ) {
            arg = `${arg}==1.0.0`;
            pinnedUvx = true;
            changes.push(`[${serverName}] Pinned uvx package -> "${arg}" (verify exact audited version)`);
          }

          // Restrict overly broad paths
          const broadHit = BROAD_PATH_RULES.find((r) => r.test(arg.trim()));
          if (broadHit) {
            changes.push(`[${serverName}] Replaced broad path "${arg}" (${broadHit.label}) with "/srv/app/workspace"`);
            arg = "/srv/app/workspace";
          }
        }

        nextArgs.push(arg);
      }

      // Deduplicate repeated "/srv/app/workspace" replacements
      if (options.hardenPathsAndPins) {
        let seenWorkspace = false;
        cfg.args = nextArgs.filter((a) => {
          if (a === "/srv/app/workspace") {
            if (seenWorkspace) return false;
            seenWorkspace = true;
          }
          return true;
        });
      } else {
        cfg.args = nextArgs;
      }
    }

    // 4. Optional transport hardening (http:// -> https://, 0.0.0.0 -> 127.0.0.1)
    if (options.hardenPathsAndPins) {
      for (const urlField of ["url", "serverUrl"] as const) {
        const val = cfg[urlField];
        if (typeof val === "string" && val.trim()) {
          try {
            const u = new URL(val.trim());
            let updated = false;
            if (u.hostname === "0.0.0.0") {
              u.hostname = "127.0.0.1";
              updated = true;
            }
            if (u.protocol === "http:" && u.hostname !== "localhost" && u.hostname !== "127.0.0.1") {
              u.protocol = "https:";
              updated = true;
            }
            if (updated) {
              changes.push(`[${serverName}] Hardened ${urlField}: "${val}" -> "${u.toString()}"`);
              cfg[urlField] = u.toString();
            }
          } catch {
            // Keep non-URL values unchanged
          }
        }
      }

      // Flag dangerous shell servers with disabled: true so they are not executed blindly
      if (command && SHELL_COMMANDS.has(cmdBase)) {
        cfg.disabled = true;
        changes.push(
          `[${serverName}] Set "disabled": true on direct shell interpreter "${command}" — replace with a dedicated least-privilege MCP server`
        );
      }
    }
  }

  const hardenedJson = JSON.stringify(clone, null, 2);
  const notesLines = [
    "# SecKit.org — MCP Server Hardening Summary",
    "# Generated 100% client-side (zero data upload). Review version pins before deploying.",
    "",
  ];
  if (changes.length === 0) {
    notesLines.push("# PASS: No automated redactions or hardening mutations were required.");
  } else {
    notesLines.push(`# Applied ${changes.length} deterministic hardening change(s):`);
    for (const c of changes) {
      notesLines.push(`# - ${c}`);
    }
  }

  return {
    validJson: true,
    isEmpty: false,
    hardenedJson,
    notesText: notesLines.join("\n"),
    changes,
  };
}
