// Zero-dependency, deterministic HTTP Security Headers Auditor.
// Reusable in browsers, Node.js CLIs, and CI/CD pipelines.

export type HeaderSeverity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "PASS";
export type SecurityGrade = "A+" | "A" | "B" | "C" | "D" | "F";

export interface HeaderAuditFinding {
  id: string;
  header: string;
  severity: HeaderSeverity;
  value: string | null;
  message: string;
  remediation: string;
}

export interface HeaderAuditReport {
  headerCount: number;
  score: number;
  maxScore: number;
  grade: SecurityGrade;
  findings: HeaderAuditFinding[];
  severityCounts: {
    CRITICAL: number;
    HIGH: number;
    MEDIUM: number;
    LOW: number;
  };
}

const SEVERITY_RANK: Record<HeaderSeverity, number> = {
  CRITICAL: 0,
  HIGH: 1,
  MEDIUM: 2,
  LOW: 3,
  PASS: 4,
};

const STRONG_REFERRER_POLICIES = new Set([
  "no-referrer",
  "same-origin",
  "strict-origin",
  "strict-origin-when-cross-origin",
]);

function normalizeHeaderListMap(
  record: Record<string, unknown>
): Map<string, string[]> {
  const map = new Map<string, string[]>();
  for (const [rawKey, rawVal] of Object.entries(record)) {
    const key = rawKey.trim().toLowerCase();
    if (!key) continue;
    const list = map.get(key) ?? [];
    if (Array.isArray(rawVal)) {
      for (const v of rawVal) {
        const val = String(v ?? "").trim();
        if (val) list.push(val);
      }
    } else if (rawVal !== null && rawVal !== undefined) {
      const val = String(rawVal).trim();
      if (val) list.push(val);
    }
    if (list.length > 0) {
      map.set(key, list);
    }
  }
  return map;
}

/**
 * Parses raw HTTP response headers while preserving repeated headers
 * (such as multiple `Content-Security-Policy` headers) as separate list entries.
 */
export function parseRawHeaderLists(
  input: string | Record<string, string | string[] | undefined>
): Map<string, string[]> {
  if (typeof input !== "string") {
    return normalizeHeaderListMap(input ?? {});
  }

  const cleaned = input.replace(/^\uFEFF/, "").trim();
  if (!cleaned) {
    return new Map<string, string[]>();
  }

  // 1. Try JSON object input
  if (cleaned.startsWith("{")) {
    try {
      const parsed: unknown = JSON.parse(cleaned);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        return normalizeHeaderListMap(parsed as Record<string, unknown>);
      }
    } catch {
      // Fall through to line-based parsing
    }
  }

  // 2. Parse raw HTTP / curl GET headers / key-value text.
  // If multiple HTTP response blocks exist (e.g. 301 -> 200), keep the last non-empty block.
  const lines = cleaned.split(/\r?\n/);
  const blocks: Map<string, string[]>[] = [];
  let current = new Map<string, string[]>();

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line) {
      if (current.size > 0) {
        blocks.push(current);
        current = new Map<string, string[]>();
      }
      continue;
    }

    // Skip comments and HTTP status lines (e.g. "HTTP/2 200", "HTTP/1.1 301 Moved Permanently")
    if (line.startsWith("#")) continue;
    if (/^HTTP\/\d(?:\.\d)?\s+\d{3}\b/i.test(line)) {
      if (current.size > 0) {
        blocks.push(current);
        current = new Map<string, string[]>();
      }
      continue;
    }

    const colonIdx = line.indexOf(":");
    if (colonIdx <= 0) continue;

    const name = line.slice(0, colonIdx).trim().toLowerCase();
    const value = line.slice(colonIdx + 1).trim();
    if (!/^[a-z0-9-]+$/.test(name) || !value) continue;

    const existing = current.get(name) ?? [];
    existing.push(value);
    current.set(name, existing);
  }

  if (current.size > 0) {
    blocks.push(current);
  }

  return blocks.length > 0 ? blocks[blocks.length - 1] : new Map<string, string[]>();
}

/**
 * Parses raw HTTP response headers into a single-string map (joining repeated headers with ", ").
 */
export function parseRawHeaders(
  input: string | Record<string, string | string[] | undefined>
): Map<string, string> {
  const lists = parseRawHeaderLists(input);
  const map = new Map<string, string>();
  for (const [key, values] of lists.entries()) {
    map.set(key, values.join(", "));
  }
  return map;
}

function splitCspHeaderPolicies(rawValues: string[]): string[] {
  const policies: string[] = [];
  for (const raw of rawValues) {
    let current = "";
    let inSingle = false;
    let inDouble = false;
    for (let i = 0; i < raw.length; i += 1) {
      const ch = raw[i];
      if (ch === "'" && !inDouble) {
        inSingle = !inSingle;
        current += ch;
      } else if (ch === '"' && !inSingle) {
        inDouble = !inDouble;
        current += ch;
      } else if (ch === "," && !inSingle && !inDouble) {
        const trimmed = current.trim();
        if (trimmed) policies.push(trimmed);
        current = "";
      } else {
        current += ch;
      }
    }
    const trimmed = current.trim();
    if (trimmed) policies.push(trimmed);
  }
  return policies;
}

function parseCspDirectives(policy: string): Map<string, string[]> {
  const directives = new Map<string, string[]>();
  for (const rawPart of policy.split(";")) {
    const part = rawPart.trim();
    if (!part) continue;
    const tokens = part.split(/\s+/).filter(Boolean);
    if (tokens.length === 0) continue;
    const name = tokens[0].toLowerCase();
    if (!directives.has(name)) {
      directives.set(name, tokens.slice(1));
    }
  }
  return directives;
}

function hasCspNonceOrHash(tokens: string[]): boolean {
  return tokens.some((t) => /^'(?:nonce-|sha256-|sha384-|sha512-)/i.test(t.trim()));
}

function scoreToGrade(score: number): SecurityGrade {
  if (score >= 95) return "A+";
  if (score >= 85) return "A";
  if (score >= 75) return "B";
  if (score >= 60) return "C";
  if (score >= 40) return "D";
  return "F";
}

/**
 * Audits parsed or raw HTTP response headers against core web security baselines.
 */
export function auditHttpHeaders(
  input: string | Record<string, string | string[] | undefined>
): HeaderAuditReport {
  const headerLists = parseRawHeaderLists(input);
  const headers = new Map<string, string>();
  for (const [key, values] of headerLists.entries()) {
    headers.set(key, values.join(", "));
  }
  const findings: HeaderAuditFinding[] = [];
  const maxScore = 100;

  if (headers.size === 0) {
    findings.push({
      id: "headers-empty",
      header: "HTTP",
      severity: "CRITICAL",
      value: null,
      message: "No valid HTTP headers could be parsed from input.",
      remediation: "Provide `curl -s -D - -o /dev/null <url>` output, `Header: value` lines, or a JSON object of response headers.",
    });
    return finalizeReport(0, 0, maxScore, findings);
  }

  let score = 0;

  // 1. Strict-Transport-Security (20 pts)
  const hsts = headers.get("strict-transport-security") ?? null;
  if (!hsts) {
    findings.push({
      id: "hsts-missing",
      header: "Strict-Transport-Security",
      severity: "HIGH",
      value: null,
      message: "Missing Strict-Transport-Security (HSTS) header; browsers can be downgraded to unencrypted HTTP.",
      remediation:
        "Roll out HSTS in stages: start with a short `max-age` (e.g. `max-age=300`) before raising to `63072000` and enabling `includeSubDomains`/`preload`, so internal or legacy subdomains not yet HTTPS-ready are not locked out.",
    });
  } else {
    const maxAgeMatch = hsts.match(/max-age\s*=\s*(\d+)/i);
    const maxAge = maxAgeMatch ? Number(maxAgeMatch[1]) : -1;
    if (maxAge <= 0) {
      findings.push({
        id: "hsts-disabled",
        header: "Strict-Transport-Security",
        severity: "CRITICAL",
        value: hsts,
        message: "HSTS max-age is 0 or invalid, effectively disabling HTTPS enforcement.",
        remediation:
          "Roll out HSTS with a short `max-age` first before scaling up to `max-age=63072000; includeSubDomains; preload` once all subdomains are verified HTTPS-ready.",
      });
    } else if (maxAge < 31536000) {
      score += 10;
      findings.push({
        id: "hsts-short-max-age",
        header: "Strict-Transport-Security",
        severity: "MEDIUM",
        value: hsts,
        message: `HSTS max-age (${maxAge}s) is below the recommended 1-year minimum (31536000s).`,
        remediation: "Increase max-age to at least 31536000 (63072000 / 2 years recommended).",
      });
    } else if (!/includesubdomains/i.test(hsts)) {
      score += 18;
      findings.push({
        id: "hsts-no-subdomains",
        header: "Strict-Transport-Security",
        severity: "LOW",
        value: hsts,
        message: "HSTS is enabled with >= 1 year max-age, but omits `includeSubDomains`.",
        remediation:
          "Verify internal and legacy subdomains are HTTPS-ready (testing with a short `max-age` first) before appending `includeSubDomains` to avoid locking out non-HTTPS subdomains.",
      });
    } else {
      score += 20;
    }
  }

  // 2. Content-Security-Policy (25 pts) — evaluate repeated or proxy-joined comma-separated CSP headers independently
  const cspPolicies = splitCspHeaderPolicies(headerLists.get("content-security-policy") ?? []);
  const parsedCspPolicies = cspPolicies.map((raw, idx) => ({
    index: idx + 1,
    raw,
    directives: parseCspDirectives(raw),
  }));
  const hasCspFrameAncestors = parsedCspPolicies.some((p) =>
    p.directives.has("frame-ancestors")
  );
  if (parsedCspPolicies.length === 0) {
    findings.push({
      id: "csp-missing",
      header: "Content-Security-Policy",
      severity: "HIGH",
      value: null,
      message: "Missing Content-Security-Policy (CSP) header; increases XSS and data-injection exposure.",
      remediation:
        "Define a strict CSP starting with `default-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'`. Deploy `Content-Security-Policy-Report-Only` first to collect real-traffic violations (inline scripts, analytics tags, image/font origins) before enforcing.",
    });
  } else {
    const weakPolicies: typeof parsedCspPolicies = [];
    const unsafeInlinePolicies: typeof parsedCspPolicies = [];

    for (const policy of parsedCspPolicies) {
      const defaultSrc = policy.directives.get("default-src");
      const scriptSrc = policy.directives.get("script-src");
      const effectiveScript = scriptSrc ?? defaultSrc ?? [];

      const hasUnsafeEval = effectiveScript.some(
        (t) => t.toLowerCase() === "'unsafe-eval'"
      );
      const hasWildcardScript =
        (scriptSrc?.some((t) => t === "*") ?? false) ||
        (defaultSrc?.some((t) => t === "*") ?? false);
      const hasUnsafeInlineScript =
        effectiveScript.some((t) => t.toLowerCase() === "'unsafe-inline'") &&
        !hasCspNonceOrHash(effectiveScript);

      if (hasUnsafeEval || hasWildcardScript) {
        weakPolicies.push(policy);
      } else if (hasUnsafeInlineScript) {
        unsafeInlinePolicies.push(policy);
      }
    }

    const multi = parsedCspPolicies.length > 1;
    if (weakPolicies.length > 0) {
      score += 5;
      const label = multi
        ? `CSP policy #${weakPolicies.map((p) => p.index).join(", #")}`
        : "CSP";
      findings.push({
        id: "csp-weak-directive",
        header: "Content-Security-Policy",
        severity: "HIGH",
        value: weakPolicies.map((p) => p.raw).join(" | "),
        message: `${label} permits \`'unsafe-eval'\` or wildcard (\`*\`) script/default sources, weakening XSS protection.`,
        remediation:
          "Remove `'unsafe-eval'` and wildcard `*` from `default-src`/`script-src`; use explicit origins or nonces, and validate via `Content-Security-Policy-Report-Only` first to catch real-traffic violations before enforcing.",
      });
    } else if (unsafeInlinePolicies.length > 0) {
      score += 15;
      const label = multi
        ? `CSP policy #${unsafeInlinePolicies.map((p) => p.index).join(", #")}`
        : "CSP";
      findings.push({
        id: "csp-unsafe-inline",
        header: "Content-Security-Policy",
        severity: "MEDIUM",
        value: unsafeInlinePolicies.map((p) => p.raw).join(" | "),
        message: `${label} allows \`'unsafe-inline'\` in \`script-src\`/\`default-src\` without nonce or hash restrictions.`,
        remediation:
          "Replace `'unsafe-inline'` with per-request nonces (`'nonce-...'`) or SHA-256 script hashes, rolling out via `Content-Security-Policy-Report-Only` first to capture inline script/analytics/asset violations.",
      });
    } else {
      score += 25;
    }
  }

  // 3. X-Content-Type-Options (15 pts)
  const xcto = headers.get("x-content-type-options") ?? null;
  if (!xcto || xcto.toLowerCase() !== "nosniff") {
    findings.push({
      id: "xcto-missing",
      header: "X-Content-Type-Options",
      severity: "MEDIUM",
      value: xcto,
      message: xcto
        ? `Invalid X-Content-Type-Options value "${xcto}" (expected "nosniff").`
        : "Missing X-Content-Type-Options header; browsers may MIME-sniff responses into executable content.",
      remediation: "Add `X-Content-Type-Options: nosniff`.",
    });
  } else {
    score += 15;
  }

  // 4. X-Frame-Options (15 pts)
  const xfo = headers.get("x-frame-options") ?? null;
  const xfoUpper = xfo?.toUpperCase() ?? "";
  if (xfoUpper === "DENY" || xfoUpper === "SAMEORIGIN" || hasCspFrameAncestors) {
    score += 15;
  } else if (!xfo) {
    findings.push({
      id: "xfo-missing",
      header: "X-Frame-Options",
      severity: "MEDIUM",
      value: null,
      message: "Missing X-Frame-Options (and no CSP `frame-ancestors`); pages may be vulnerable to clickjacking.",
      remediation: "Add `X-Frame-Options: DENY` (or `SAMEORIGIN`) and/or CSP `frame-ancestors 'none'`.",
    });
  } else {
    score += 5;
    findings.push({
      id: "xfo-invalid",
      header: "X-Frame-Options",
      severity: "LOW",
      value: xfo,
      message: `Deprecated or unrecognized X-Frame-Options value "${xfo}".`,
      remediation: "Use `X-Frame-Options: DENY` or `SAMEORIGIN`, and prefer CSP `frame-ancestors`.",
    });
  }

  // 5. Referrer-Policy (15 pts)
  const referrer = headers.get("referrer-policy") ?? null;
  if (!referrer) {
    findings.push({
      id: "referrer-missing",
      header: "Referrer-Policy",
      severity: "LOW",
      value: null,
      message: "Missing Referrer-Policy header; sensitive URL paths or tokens may leak to third-party origins.",
      remediation: "Add `Referrer-Policy: strict-origin-when-cross-origin` or `no-referrer`.",
    });
  } else {
    const tokens = referrer
      .split(",")
      .map((t) => t.trim().toLowerCase())
      .filter(Boolean);
    const effective = tokens[tokens.length - 1] ?? "";
    if (effective === "unsafe-url") {
      score += 5;
      findings.push({
        id: "referrer-unsafe",
        header: "Referrer-Policy",
        severity: "MEDIUM",
        value: referrer,
        message: 'Referrer-Policy is set to "unsafe-url", leaking full URLs (including query strings) over HTTP/HTTPS.',
        remediation: "Change to `Referrer-Policy: strict-origin-when-cross-origin` or `no-referrer`.",
      });
    } else if (STRONG_REFERRER_POLICIES.has(effective)) {
      score += 15;
    } else {
      score += 10;
      findings.push({
        id: "referrer-weak",
        header: "Referrer-Policy",
        severity: "LOW",
        value: referrer,
        message: `Referrer-Policy "${effective}" is less restrictive than recommended.`,
        remediation: "Prefer `strict-origin-when-cross-origin`, `same-origin`, or `no-referrer`.",
      });
    }
  }

  // 6. Permissions-Policy (10 pts)
  const permissions = headers.get("permissions-policy") ?? null;
  if (!permissions) {
    findings.push({
      id: "permissions-missing",
      header: "Permissions-Policy",
      severity: "LOW",
      value: null,
      message: "Missing Permissions-Policy header; powerful browser APIs (camera, mic, geolocation) are not restricted.",
      remediation: "Add `Permissions-Policy: camera=(), microphone=(), geolocation=()`.",
    });
  } else {
    score += 10;
  }

  // 7. Cross-Origin Isolation & Caching Baselines (informational LOW checks; do not alter CRITICAL/HIGH gating)
  const coop = headers.get("cross-origin-opener-policy") ?? null;
  const coopVal = coop?.trim().toLowerCase() ?? "";
  if (!coop) {
    findings.push({
      id: "coop-missing",
      header: "Cross-Origin-Opener-Policy",
      severity: "LOW",
      value: null,
      message: "Missing Cross-Origin-Opener-Policy (COOP) header; browsing context is not isolated from cross-origin popups.",
      remediation:
        "Add `Cross-Origin-Opener-Policy: same-origin-allow-popups` as a safe default (strict `same-origin` can break OAuth/payment popups and should only be used where full cross-origin isolation is required). For OAuth/payment or nested-iframe `postMessage` callbacks, verify `event.origin` against an allowlist and scope `event.source` per frame (each frame only accepts messages from its own retained `WindowProxy`, not any frame sharing an allowlisted origin), and always pass an explicit allowlisted `targetOrigin` (never `*` or an unvalidated dynamic origin).",
    });
  } else if (coopVal !== "same-origin" && coopVal !== "same-origin-allow-popups") {
    findings.push({
      id: "coop-weak",
      header: "Cross-Origin-Opener-Policy",
      severity: "LOW",
      value: coop,
      message: `Cross-Origin-Opener-Policy "${coop}" does not isolate the browsing context from cross-origin windows.`,
      remediation:
        "Set `Cross-Origin-Opener-Policy: same-origin-allow-popups` (use strict `same-origin` only where full cross-origin isolation is required). For OAuth/payment or nested-iframe `postMessage` callbacks, verify `event.origin` against an allowlist and scope `event.source` per frame (each frame only accepts messages from its own retained `WindowProxy`, not any frame sharing an allowlisted origin), and always pass an explicit allowlisted `targetOrigin` (never `*` or an unvalidated dynamic origin).",
    });
  }

  const corp = headers.get("cross-origin-resource-policy") ?? null;
  const corpVal = corp?.trim().toLowerCase() ?? "";
  if (!corp) {
    findings.push({
      id: "corp-missing",
      header: "Cross-Origin-Resource-Policy",
      severity: "LOW",
      value: null,
      message: "Missing Cross-Origin-Resource-Policy (CORP) header; resources may be embedded by untrusted cross-origin sites.",
      remediation: "Add `Cross-Origin-Resource-Policy: same-origin` (or `same-site` for shared subdomains).",
    });
  } else if (corpVal !== "same-origin" && corpVal !== "same-site") {
    findings.push({
      id: "corp-permissive",
      header: "Cross-Origin-Resource-Policy",
      severity: "LOW",
      value: corp,
      message: `Cross-Origin-Resource-Policy is set to "${corp}", permitting cross-origin resource loading.`,
      remediation: "Use `Cross-Origin-Resource-Policy: same-origin` or `same-site` unless assets are intentionally public.",
    });
  }

  const coep = headers.get("cross-origin-embedder-policy") ?? null;
  const coepVal = coep?.trim().toLowerCase() ?? "";
  if (!coep || (coepVal !== "require-corp" && coepVal !== "credentialless")) {
    findings.push({
      id: "coep-optional",
      header: "Cross-Origin-Embedder-Policy",
      severity: "LOW",
      value: coep,
      message: coep
        ? `Advisory: Cross-Origin-Embedder-Policy is "${coep}"; only enable "require-corp" where full cross-origin isolation is needed.`
        : "Advisory: Cross-Origin-Embedder-Policy (COEP) is not set; optional unless the page requires full cross-origin isolation.",
      remediation:
        "Only add `Cross-Origin-Embedder-Policy: require-corp` (or `credentialless`) where cross-origin isolation is required — `require-corp` can block third-party images and iframes that lack CORP/CORS headers until subresources pass.",
    });
  }

  const cacheControl = headers.get("cache-control") ?? null;
  if (!cacheControl || !/\bno-store\b/i.test(cacheControl)) {
    findings.push({
      id: "cache-control-no-store",
      header: "Cache-Control",
      severity: "LOW",
      value: cacheControl,
      message: "Cache-Control does not include `no-store`; verify whether this response serves authenticated or sensitive data.",
      remediation: "Add `Cache-Control: no-store` on authenticated HTML, API, and sensitive responses.",
    });
  }

  // 8. Optional leakage check: Server version / X-Powered-By
  const server = headers.get("server") ?? null;
  const poweredBy = headers.get("x-powered-by") ?? null;
  const leaked: string[] = [];
  if (server && /\/\d+(\.\d+)*/.test(server)) {
    leaked.push(`Server: ${server}`);
  }
  if (poweredBy) {
    leaked.push(`X-Powered-By: ${poweredBy}`);
  }
  if (leaked.length > 0) {
    score = Math.max(0, score - 5);
    findings.push({
      id: "header-version-disclosure",
      header: "Server / X-Powered-By",
      severity: "LOW",
      value: leaked.join("; "),
      message: `Response discloses backend software version (${leaked.join(", ")}).`,
      remediation: "Disable `server_tokens` in Nginx and remove `X-Powered-By` headers.",
    });
  }

  return finalizeReport(headers.size, score, maxScore, findings);
}

function finalizeReport(
  headerCount: number,
  score: number,
  maxScore: number,
  findings: HeaderAuditFinding[]
): HeaderAuditReport {
  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  for (const f of findings) {
    if (f.severity !== "PASS") {
      counts[f.severity] += 1;
    }
  }

  if (findings.length === 0) {
    findings.push({
      id: "headers-baseline-pass",
      header: "all",
      severity: "PASS",
      value: null,
      message: "All baseline HTTP security, cross-origin isolation, and caching headers passed with no version disclosure.",
      remediation: "Re-audit HTML, API, and 404 responses whenever CDN, reverse proxy, or CSP directives change.",
    });
  } else {
    findings.sort((a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity]);
  }

  return {
    headerCount,
    score,
    maxScore,
    grade: scoreToGrade(score),
    findings,
    severityCounts: counts,
  };
}

// ============================================================================
// Cross-Window postMessage WindowProxy Lifecycle Helpers
// ============================================================================

export type WindowSourceValidationResult =
  | { ok: true }
  | { ok: false; reason: "source" };

export interface WindowProxyLike {
  readonly closed?: boolean;
}

export interface FrameElementLike<TWindow extends WindowProxyLike = WindowProxyLike> {
  readonly contentWindow: TWindow | null;
  addEventListener(type: "load", listener: () => void): void;
  removeEventListener(type: "load", listener: () => void): void;
}

/**
 * Validates that `actualSource` strictly matches the retained per-frame `expectedSource`
 * and is neither detached/closed nor throwing on `closed` access.
 */
export function isWindowSourceValid(
  expectedSource: unknown,
  actualSource: unknown
): WindowSourceValidationResult {
  if (expectedSource == null || actualSource == null || actualSource !== expectedSource) {
    return { ok: false, reason: "source" };
  }

  try {
    if (
      typeof actualSource === "object" &&
      "closed" in actualSource &&
      Boolean((actualSource as WindowProxyLike).closed)
    ) {
      return { ok: false, reason: "source" };
    }
  } catch {
    return { ok: false, reason: "source" };
  }

  return { ok: true };
}

/**
 * Registers an iframe's `contentWindow` under `frameId`, re-registers it on every
 * `load` event (after navigation), and returns a cleanup callback that removes the
 * listener and deletes the `expectedSources` entry.
 */
export function registerFrameSource<TWindow extends WindowProxyLike>(
  frameId: string,
  iframe: FrameElementLike<TWindow>,
  expectedSources: Map<string, TWindow>
): () => void {
  const syncSource = () => {
    if (iframe.contentWindow) {
      expectedSources.set(frameId, iframe.contentWindow);
    } else {
      expectedSources.delete(frameId);
    }
  };

  syncSource();
  iframe.addEventListener("load", syncSource);

  return () => {
    iframe.removeEventListener("load", syncSource);
    expectedSources.delete(frameId);
  };
}
