// Zero-dependency incremental CI baseline helper for SecKit offline auditors.
// Supports prior `--json` report files or a flat JSON array of rule IDs.

export interface BaselineFindingLike {
  id: string;
  severity?: string;
}

export interface BaselineSplitResult<T extends BaselineFindingLike> {
  newFindings: T[];
  baselineFindings: T[];
}

function collectIdsFromArray(items: unknown[], target: Set<string>): void {
  for (const item of items) {
    if (typeof item === "string") {
      const id = item.trim();
      if (id) target.add(id);
    } else if (item && typeof item === "object") {
      const rec = item as Record<string, unknown>;
      const id = typeof rec.id === "string" ? rec.id.trim() : "";
      const sev = typeof rec.severity === "string" ? rec.severity.toLowerCase() : "";
      if (id && sev !== "pass") {
        target.add(id);
      }
    }
  }
}

/**
 * Parses a baseline JSON file containing either:
 * - A prior SecKit `--json` report object (`{ findings: [...] }`), or
 * - A flat JSON array of rule IDs (`["hsts-missing", "csp-missing"]`).
 */
export function parseBaselineIds(rawJson: string): Set<string> {
  const cleaned = rawJson.replace(/^\uFEFF/, "").trim();
  if (!cleaned) {
    return new Set<string>();
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(cleaned);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new Error(`Invalid baseline JSON: ${msg}`);
  }

  const ids = new Set<string>();

  if (Array.isArray(parsed)) {
    collectIdsFromArray(parsed, ids);
    return ids;
  }

  if (parsed && typeof parsed === "object") {
    const obj = parsed as Record<string, unknown>;
    let matchedKey = false;
    for (const key of ["findings", "baselineFindings", "newFindings", "ruleIds", "ids"]) {
      if (Array.isArray(obj[key])) {
        matchedKey = true;
        collectIdsFromArray(obj[key] as unknown[], ids);
      }
    }
    if (matchedKey) {
      return ids;
    }
  }

  throw new Error(
    'Unrecognized baseline format. Expected a SecKit `--json` report object (`{ "findings": [...] }`) or a JSON array of rule IDs.'
  );
}

/**
 * Splits current non-PASS findings into `newFindings` (not present in baseline)
 * and `baselineFindings` (already recorded in baseline by stable rule `id`).
 */
export function splitFindingsByBaseline<T extends BaselineFindingLike>(
  findings: readonly T[],
  baselineIds: ReadonlySet<string>
): BaselineSplitResult<T> {
  const newFindings: T[] = [];
  const baselineFindings: T[] = [];

  for (const finding of findings) {
    if (finding.severity?.toLowerCase() === "pass") {
      continue;
    }
    if (baselineIds.has(finding.id)) {
      baselineFindings.push(finding);
    } else {
      newFindings.push(finding);
    }
  }

  return { newFindings, baselineFindings };
}
