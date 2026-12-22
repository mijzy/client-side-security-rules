// Zero-dependency, deterministic CSP & CORS Policy Auditor.
// Reusable in browsers, Node.js CLIs, and CI/CD pipelines.

export type CspCorsSeverity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "PASS";
export type SecurityGrade = "A+" | "A" | "B" | "C" | "D" | "F";
export type CspCorsScope = "CSP" | "CORS" | "INPUT";

export interface CspCorsFinding {
  id: string;
  scope: CspCorsScope;
  severity: CspCorsSeverity;
  message: string;
  remediation: string;
}

export interface CspCorsAuditReport {
  hasCsp: boolean;
  hasCors: boolean;
  score: number;
  maxScore: number;
  grade: SecurityGrade;
  findings: CspCorsFinding[];
  severityCounts: {
    CRITICAL: number;
    HIGH: number;
    MEDIUM: number;
    LOW: number;
  };
}

const SEVERITY_RANK: Record<CspCorsSeverity, number> = {
  CRITICAL: 0,
  HIGH: 1,
  MEDIUM: 2,
  LOW: 3,
  PASS: 4,
};

const KNOWN_CSP_DIRECTIVE_REGEX =
  /\b(?:default-src|script-src|style-src|img-src|connect-src|font-src|object-src|media-src|frame-src|frame-ancestors|base-uri|form-action|upgrade-insecure-requests)\b/i;

function normalizeHeaderMap(
  record: Record<string, unknown>
): Map<string, string> {
  const map = new Map<string, string>();
  for (const [rawKey, rawVal] of Object.entries(record)) {
    const key = rawKey.trim().toLowerCase();
    if (!key) continue;
    const normalizedKey =
      key === "csp"
        ? "content-security-policy"
        : key === "acao"
        ? "access-control-allow-origin"
        : key === "acac"
        ? "access-control-allow-credentials"
        : key;

    if (Array.isArray(rawVal)) {
      const joined = rawVal
        .map((v) => String(v ?? "").trim())
        .filter(Boolean)
        .join(", ");
      if (joined) map.set(normalizedKey, joined);
    } else if (rawVal !== null && rawVal !== undefined) {
      const val = String(rawVal).trim();
      if (val) map.set(normalizedKey, val);
    }
  }
  return map;
}

/**
 * Parses CSP/CORS input from:
 * - A JSON object string or plain record
 * - Raw HTTP response headers (`curl -I` or `Header: value` lines)
 * - A bare CSP policy string (e.g. `default-src 'self'; object-src 'none'`)
 */
export function parseCspCorsHeaders(
  input: string | Record<string, string | string[] | undefined>
): Map<string, string> {
  if (typeof input !== "string") {
    return normalizeHeaderMap(input ?? {});
  }

  const cleaned = input.replace(/^\uFEFF/, "").trim();
  if (!cleaned) {
    return new Map<string, string>();
  }

  // 1. Try JSON object input
  if (cleaned.startsWith("{")) {
    try {
      const parsed: unknown = JSON.parse(cleaned);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        return normalizeHeaderMap(parsed as Record<string, unknown>);
      }
    } catch {
      // Fall through to header/CSP string parsing
    }
  }

  // 2. Parse HTTP header lines (keep last non-empty block if multiple responses exist)
  const lines = cleaned.split(/\r?\n/);
  const blocks: Map<string, string>[] = [];
  let current = new Map<string, string>();

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line) {
      if (current.size > 0) {
        blocks.push(current);
        current = new Map<string, string>();
      }
      continue;
    }

    if (line.startsWith("#")) continue;
    if (/^HTTP\/\d(?:\.\d)?\s+\d{3}\b/i.test(line)) {
      if (current.size > 0) {
        blocks.push(current);
        current = new Map<string, string>();
      }
      continue;
    }

    const colonIdx = line.indexOf(":");
    if (colonIdx <= 0) continue;

    const name = line.slice(0, colonIdx).trim().toLowerCase();
    const value = line.slice(colonIdx + 1).trim();
    if (!/^[a-z0-9-]+$/.test(name) || !value) continue;

    const existing = current.get(name);
    const sep = name === "content-security-policy" ? "; " : ", ";
    current.set(name, existing ? `${existing}${sep}${value}` : value);
  }

  if (current.size > 0) {
    blocks.push(current);
  }

  const headerMap =
    blocks.length > 0 ? blocks[blocks.length - 1] : new Map<string, string>();

  // 3. Fallback: bare CSP policy string without a "Content-Security-Policy:" prefix
  if (headerMap.size === 0 && KNOWN_CSP_DIRECTIVE_REGEX.test(cleaned)) {
    headerMap.set("content-security-policy", cleaned.replace(/\r?\n/g, " "));
  }

  return headerMap;
}

function parseCspDirectives(cspValue: string): Map<string, string[]> {
  const directives = new Map<string, string[]>();
  const parts = cspValue.split(";");
  for (const rawPart of parts) {
    const part = rawPart.trim();
    if (!part) continue;
    const tokens = part.split(/\s+/).filter(Boolean);
    if (tokens.length === 0) continue;
    const name = tokens[0].toLowerCase();
    const values = tokens.slice(1);
    if (!directives.has(name)) {
      directives.set(name, values);
    }
  }
  return directives;
}

function hasNonceOrHash(tokens: string[]): boolean {
  return tokens.some((t) =>
    /^'(?:nonce-|sha256-|sha384-|sha512-)/i.test(t.trim())
  );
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
 * Audits CSP and/or CORS response headers for common security misconfigurations.
 */
export function auditCspCors(
  input: string | Record<string, string | string[] | undefined>
): CspCorsAuditReport {
  const headers = parseCspCorsHeaders(input);
  const cspValue = headers.get("content-security-policy") ?? null;
  const acao = headers.get("access-control-allow-origin") ?? null;
  const acac = headers.get("access-control-allow-credentials") ?? null;
  const vary = headers.get("vary") ?? null;

  const hasCsp = Boolean(cspValue);
  const hasCors = Boolean(acao || acac);
  const findings: CspCorsFinding[] = [];
  const maxScore = 100;

  if (!hasCsp && !hasCors) {
    findings.push({
      id: "csp-cors-empty",
      scope: "INPUT",
      severity: "CRITICAL",
      message: "No Content-Security-Policy or Access-Control-* CORS headers found in input.",
      remediation:
        "Provide raw HTTP response headers, a JSON object, or a Content-Security-Policy directive string.",
    });
    return finalizeReport(false, false, 0, maxScore, findings);
  }

  let score = 100;

  // ============================================================================
  // CSP Checks
  // ============================================================================
  if (cspValue) {
    const directives = parseCspDirectives(cspValue);
    const defaultSrc = directives.get("default-src");
    const scriptSrc = directives.get("script-src");
    const styleSrc = directives.get("style-src");
    const objectSrc = directives.get("object-src");
    const baseUri = directives.get("base-uri");

    const effectiveScriptTokens = scriptSrc ?? defaultSrc ?? [];
    const defaultIsNone =
      Boolean(defaultSrc) &&
      defaultSrc!.length === 1 &&
      defaultSrc![0].toLowerCase() === "'none'";

    // 1. Missing default-src
    if (!defaultSrc) {
      score -= 20;
      findings.push({
        id: "csp-missing-default-src",
        scope: "CSP",
        severity: "HIGH",
        message: "CSP is missing `default-src`; unlisted fetch directives fall back to unrestricted.",
        remediation: "Add `default-src 'self'` (or `default-src 'none'`) as a strict fallback.",
      });
    }

    // 2. Wildcard * in script-src or default-src
    const hasWildcardScript =
      (scriptSrc?.some((t) => t === "*") ?? false) ||
      (defaultSrc?.some((t) => t === "*") ?? false);
    if (hasWildcardScript) {
      score -= 25;
      findings.push({
        id: "csp-wildcard-script",
        scope: "CSP",
        severity: "CRITICAL",
        message: "CSP contains wildcard `*` in `script-src` or `default-src`, allowing scripts from any origin.",
        remediation: "Replace `*` with explicit trusted origins, `'self'`, or cryptographic nonces/hashes.",
      });
    }

    // 3. 'unsafe-eval' in script-src / default-src
    const hasUnsafeEval = effectiveScriptTokens.some(
      (t) => t.toLowerCase() === "'unsafe-eval'"
    );
    if (hasUnsafeEval) {
      score -= 20;
      findings.push({
        id: "csp-unsafe-eval",
        scope: "CSP",
        severity: "HIGH",
        message: "CSP allows `'unsafe-eval'`, permitting dynamic code execution via eval()/Function().",
        remediation: "Remove `'unsafe-eval'` from `script-src` and `default-src`.",
      });
    }

    // 4. 'unsafe-inline' in script-src / default-src (without nonce/hash)
    const hasUnsafeInlineScript =
      effectiveScriptTokens.some((t) => t.toLowerCase() === "'unsafe-inline'") &&
      !hasNonceOrHash(effectiveScriptTokens);
    if (hasUnsafeInlineScript) {
      score -= 20;
      findings.push({
        id: "csp-unsafe-inline",
        scope: "CSP",
        severity: "HIGH",
        message: "CSP allows `'unsafe-inline'` for scripts without a nonce or SHA hash, leaving XSS vectors open.",
        remediation: "Remove `'unsafe-inline'` and use per-request `'nonce-...'` or SHA-256 hashes for inline scripts.",
      });
    } else if (
      styleSrc &&
      styleSrc.some((t) => t.toLowerCase() === "'unsafe-inline'") &&
      !hasNonceOrHash(styleSrc)
    ) {
      score -= 5;
      findings.push({
        id: "csp-style-unsafe-inline",
        scope: "CSP",
        severity: "LOW",
        message: "CSP `style-src` allows `'unsafe-inline'` without nonces or hashes.",
        remediation: "Consider replacing `'unsafe-inline'` in `style-src` with nonces or external stylesheets.",
      });
    }

    // 5. Missing object-src 'none'
    const hasObjectSrcNone =
      Boolean(objectSrc) &&
      objectSrc!.length === 1 &&
      objectSrc![0].toLowerCase() === "'none'";
    if (!hasObjectSrcNone && !defaultIsNone) {
      score -= 10;
      findings.push({
        id: "csp-missing-object-src-none",
        scope: "CSP",
        severity: "MEDIUM",
        message: "CSP does not set `object-src 'none'`, permitting legacy plugin/object embeds.",
        remediation: "Add `object-src 'none'` to block `<object>`, `<embed>`, and `<applet>` payloads.",
      });
    }

    // 6. Missing base-uri
    if (!baseUri) {
      score -= 10;
      findings.push({
        id: "csp-missing-base-uri",
        scope: "CSP",
        severity: "MEDIUM",
        message: "CSP is missing `base-uri`, allowing injected `<base>` tags to hijack relative script URLs.",
        remediation: "Add `base-uri 'self'` or `base-uri 'none'`.",
      });
    }
  }

  // ============================================================================
  // CORS Checks
  // ============================================================================
  if (hasCors) {
    const originVal = acao?.trim() ?? "";
    const credsEnabled = acac?.trim().toLowerCase() === "true";

    // 1. Wildcard ACAO + Credentials: true
    if (originVal === "*" && credsEnabled) {
      score -= 35;
      findings.push({
        id: "cors-wildcard-credentials",
        scope: "CORS",
        severity: "CRITICAL",
        message:
          "CORS combines `Access-Control-Allow-Origin: *` with `Access-Control-Allow-Credentials: true` (invalid per Fetch spec and unsafe).",
        remediation:
          "Validate the request `Origin` against a strict allowlist, echo that exact origin, and set `Vary: Origin`.",
      });
    } else if (originVal === "*") {
      // 2. Overly broad wildcard origin
      score -= 15;
      findings.push({
        id: "cors-wildcard-origin",
        scope: "CORS",
        severity: "MEDIUM",
        message:
          "CORS sets `Access-Control-Allow-Origin: *`, allowing any external website to read responses.",
        remediation:
          "Restrict `Access-Control-Allow-Origin` to explicit trusted origins unless this endpoint serves strictly public data.",
      });
    } else if (originVal.toLowerCase() === "null") {
      // 3. Reflected null origin
      score -= 20;
      findings.push({
        id: "cors-null-origin",
        scope: "CORS",
        severity: "HIGH",
        message:
          "CORS allows `Access-Control-Allow-Origin: null`, which can be forged by sandboxed iframes.",
        remediation:
          "Reject `Origin: null` and allow only explicit `https://` origins from a server-side allowlist.",
      });
    }

    // 4. Missing Vary: Origin when using specific / reflected origin
    if (originVal && originVal !== "*") {
      const varyTokens = (vary ?? "")
        .split(",")
        .map((t) => t.trim().toLowerCase())
        .filter(Boolean);
      if (!varyTokens.includes("origin")) {
        score -= 10;
        findings.push({
          id: "cors-missing-vary-origin",
          scope: "CORS",
          severity: "MEDIUM",
          message:
            "Missing `Vary: Origin` header alongside a specific `Access-Control-Allow-Origin` value; shared caches may serve mismatched CORS headers.",
          remediation: "Add `Vary: Origin` whenever `Access-Control-Allow-Origin` is dynamically set or origin-specific.",
        });
      }
    }
  }

  const finalScore = Math.max(0, Math.min(maxScore, score));
  return finalizeReport(hasCsp, hasCors, finalScore, maxScore, findings);
}

function finalizeReport(
  hasCsp: boolean,
  hasCors: boolean,
  score: number,
  maxScore: number,
  findings: CspCorsFinding[]
): CspCorsAuditReport {
  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  for (const f of findings) {
    if (f.severity !== "PASS") {
      counts[f.severity] += 1;
    }
  }

  if (findings.length === 0) {
    findings.push({
      id: "csp-cors-baseline-pass",
      scope: hasCsp && hasCors ? "CSP" : hasCsp ? "CSP" : "CORS",
      severity: "PASS",
      message: "CSP and CORS policies passed all deterministic baseline checks.",
      remediation: "Re-audit whenever adding third-party script origins or modifying CORS allowlists.",
    });
  } else {
    findings.sort((a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity]);
  }

  return {
    hasCsp,
    hasCors,
    score,
    maxScore,
    grade: scoreToGrade(score),
    findings,
    severityCounts: counts,
  };
}
