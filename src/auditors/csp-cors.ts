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

function normalizeHeaderListMap(
  record: Record<string, unknown>
): Map<string, string[]> {
  const map = new Map<string, string[]>();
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

    const list = map.get(normalizedKey) ?? [];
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
      map.set(normalizedKey, list);
    }
  }
  return map;
}

/**
 * Parses CSP/CORS input while preserving repeated `Content-Security-Policy` headers
 * as separate policies rather than overwriting or naively merging them.
 */
export function parseCspCorsHeaderLists(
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
      // Fall through to header/CSP string parsing
    }
  }

  // 2. Parse HTTP header lines (keep last non-empty block if multiple responses exist)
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

  const headerMap =
    blocks.length > 0 ? blocks[blocks.length - 1] : new Map<string, string[]>();

  // 3. Fallback: bare CSP policy string without a "Content-Security-Policy:" prefix
  if (headerMap.size === 0 && KNOWN_CSP_DIRECTIVE_REGEX.test(cleaned)) {
    headerMap.set("content-security-policy", [cleaned.replace(/\r?\n/g, " ")]);
  }

  return headerMap;
}

/**
 * Parses CSP/CORS input into a single-string map for backwards compatibility.
 */
export function parseCspCorsHeaders(
  input: string | Record<string, string | string[] | undefined>
): Map<string, string> {
  const lists = parseCspCorsHeaderLists(input);
  const map = new Map<string, string>();
  for (const [key, values] of lists.entries()) {
    map.set(key, values.join(key === "content-security-policy" ? "; " : ", "));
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
  const headerLists = parseCspCorsHeaderLists(input);
  const cspPolicies = splitCspHeaderPolicies(headerLists.get("content-security-policy") ?? []);
  const acao = headerLists.get("access-control-allow-origin")?.join(", ") ?? null;
  const acac = headerLists.get("access-control-allow-credentials")?.join(", ") ?? null;
  const vary = headerLists.get("vary")?.join(", ") ?? null;

  const hasCsp = cspPolicies.length > 0;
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
  // CSP Checks (evaluate repeated CSP headers as independent policies)
  // ============================================================================
  if (cspPolicies.length > 0) {
    const parsedPolicies = cspPolicies.map((raw, idx) => ({
      index: idx + 1,
      raw,
      directives: parseCspDirectives(raw),
    }));
    const multi = parsedPolicies.length > 1;

    const anyDefaultSrc = parsedPolicies.some((p) => p.directives.has("default-src"));
    const anyObjectSrcNone = parsedPolicies.some((p) => {
      const obj = p.directives.get("object-src");
      const def = p.directives.get("default-src");
      const objNone = Boolean(obj && obj.length === 1 && obj[0].toLowerCase() === "'none'");
      const defNone = Boolean(def && def.length === 1 && def[0].toLowerCase() === "'none'");
      return objNone || defNone;
    });
    const anyBaseUri = parsedPolicies.some((p) => p.directives.has("base-uri"));

    // 1. Missing default-src across all CSP policies
    if (!anyDefaultSrc) {
      score -= 20;
      findings.push({
        id: "csp-missing-default-src",
        scope: "CSP",
        severity: "HIGH",
        message: "CSP is missing `default-src`; unlisted fetch directives fall back to unrestricted.",
        remediation:
          "Add `default-src 'self'` (or `default-src 'none'`) as a strict fallback, and deploy via `Content-Security-Policy-Report-Only` first to collect real-traffic violations (inline scripts, analytics tags, image/font origins) before enforcing.",
      });
    }

    // 2-4. Per-policy unsafe directive checks
    const wildcardIdx: number[] = [];
    const unsafeEvalIdx: number[] = [];
    const unsafeInlineScriptIdx: number[] = [];
    const unsafeInlineStyleIdx: number[] = [];

    for (const p of parsedPolicies) {
      const defaultSrc = p.directives.get("default-src");
      const scriptSrc = p.directives.get("script-src");
      const styleSrc = p.directives.get("style-src");
      const effectiveScriptTokens = scriptSrc ?? defaultSrc ?? [];

      if (
        (scriptSrc?.some((t) => t === "*") ?? false) ||
        (defaultSrc?.some((t) => t === "*") ?? false)
      ) {
        wildcardIdx.push(p.index);
      }

      if (effectiveScriptTokens.some((t) => t.toLowerCase() === "'unsafe-eval'")) {
        unsafeEvalIdx.push(p.index);
      }

      if (
        effectiveScriptTokens.some((t) => t.toLowerCase() === "'unsafe-inline'") &&
        !hasNonceOrHash(effectiveScriptTokens)
      ) {
        unsafeInlineScriptIdx.push(p.index);
      } else if (
        styleSrc &&
        styleSrc.some((t) => t.toLowerCase() === "'unsafe-inline'") &&
        !hasNonceOrHash(styleSrc)
      ) {
        unsafeInlineStyleIdx.push(p.index);
      }
    }

    if (wildcardIdx.length > 0) {
      score -= 25;
      const label = multi ? `CSP policy #${wildcardIdx.join(", #")}` : "CSP";
      findings.push({
        id: "csp-wildcard-script",
        scope: "CSP",
        severity: "CRITICAL",
        message: `${label} contains wildcard \`*\` in \`script-src\` or \`default-src\`, allowing scripts from any origin.`,
        remediation: "Replace `*` with explicit trusted origins, `'self'`, or cryptographic nonces/hashes.",
      });
    }

    if (unsafeEvalIdx.length > 0) {
      score -= 20;
      const label = multi ? `CSP policy #${unsafeEvalIdx.join(", #")}` : "CSP";
      findings.push({
        id: "csp-unsafe-eval",
        scope: "CSP",
        severity: "HIGH",
        message: `${label} allows \`'unsafe-eval'\`, permitting dynamic code execution via eval()/Function().`,
        remediation: "Remove `'unsafe-eval'` from `script-src` and `default-src`.",
      });
    }

    if (unsafeInlineScriptIdx.length > 0) {
      score -= 20;
      const label = multi ? `CSP policy #${unsafeInlineScriptIdx.join(", #")}` : "CSP";
      findings.push({
        id: "csp-unsafe-inline",
        scope: "CSP",
        severity: "HIGH",
        message: `${label} allows \`'unsafe-inline'\` for scripts without a nonce or SHA hash, leaving XSS vectors open.`,
        remediation:
          "Remove `'unsafe-inline'` and use per-request `'nonce-...'` or SHA-256 hashes for inline scripts; validate with `Content-Security-Policy-Report-Only` first to capture real-traffic violations before enforcing.",
      });
    } else if (unsafeInlineStyleIdx.length > 0) {
      score -= 5;
      const label = multi ? `CSP policy #${unsafeInlineStyleIdx.join(", #")}` : "CSP";
      findings.push({
        id: "csp-style-unsafe-inline",
        scope: "CSP",
        severity: "LOW",
        message: `${label} \`style-src\` allows \`'unsafe-inline'\` without nonces or hashes.`,
        remediation: "Consider replacing `'unsafe-inline'` in `style-src` with nonces or external stylesheets.",
      });
    }

    // 5. Missing object-src 'none' across all CSP policies
    if (!anyObjectSrcNone) {
      score -= 10;
      findings.push({
        id: "csp-missing-object-src-none",
        scope: "CSP",
        severity: "MEDIUM",
        message: "CSP does not set `object-src 'none'`, permitting legacy plugin/object embeds.",
        remediation: "Add `object-src 'none'` to block `<object>`, `<embed>`, and `<applet>` payloads.",
      });
    }

    // 6. Missing base-uri across all CSP policies
    if (!anyBaseUri) {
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
