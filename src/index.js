const SECRET_PATTERNS = [
  {
    name: 'PRIVATE_KEY',
    regex: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
    replacement: '[REDACTED_PRIVATE_KEY]',
  },
  {
    name: 'DB_URI',
    regex: /\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis):\/\/[^\s"'`]+:[^\s"'`@]+@[^\s"'`]+/gi,
    replacement: '[REDACTED_DB_URI]',
  },
  {
    name: 'ANTHROPIC_KEY',
    regex: /\bsk-ant-[a-zA-Z0-9\-_]{20,}\b/g,
    replacement: '[REDACTED_ANTHROPIC_KEY]',
  },
  {
    name: 'OPENAI_KEY',
    regex: /\bsk-(?:proj-)?[a-zA-Z0-9\-_]{20,}\b/g,
    replacement: '[REDACTED_OPENAI_KEY]',
  },
  {
    name: 'AWS_ACCESS_KEY',
    regex: /\bAKIA[0-9A-Z]{16}\b/g,
    replacement: '[REDACTED_AWS_KEY]',
  },
  {
    name: 'GITHUB_TOKEN',
    regex: /\b(?:ghp_[a-zA-Z0-9]{36}|github_pat_[a-zA-Z0-9_]{22,})\b/g,
    replacement: '[REDACTED_GITHUB_TOKEN]',
  },
  {
    name: 'GOOGLE_API_KEY',
    regex: /\bAIza[0-9A-Za-z\-_]{35}\b/g,
    replacement: '[REDACTED_GOOGLE_KEY]',
  },
  {
    name: 'STRIPE_LIVE_KEY',
    regex: /\bsk_live_[0-9a-zA-Z]{24,}\b/g,
    replacement: '[REDACTED_STRIPE_KEY]',
  },
  {
    name: 'BEARER_TOKEN',
    regex: /\bBearer\s+[a-zA-Z0-9\-._~+/]+=*\b/gi,
    replacement: 'Bearer [REDACTED_TOKEN]',
  },
  {
    name: 'ENV_SECRET',
    regex: /^([A-Z0-9_]*(?:PASSWORD|SECRET|API_KEY|ACCESS_TOKEN|PRIVATE_KEY)[A-Z0-9_]*\s*=\s*)(.+)$/gm,
    replacement: '$1[REDACTED_VALUE]',
  },
];

const HIDDEN_UNICODE_REGEX = /[\u200B-\u200D\uFEFF\u2060\u202A-\u202E]/g;

const INJECTION_RULES = [
  {
    id: 'INSTRUCTION_OVERRIDE',
    severity: 'high',
    description: 'Potential system instruction override or jailbreak phrasing detected.',
    regex: /\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions|rules|prompts)\b/i,
  },
  {
    id: 'SYSTEM_PROMPT_EXFIL',
    severity: 'high',
    description: 'Attempt to extract system prompt or internal instructions.',
    regex: /\b(?:reveal|print|output|show)\s+(?:your\s+)?(?:system\s+prompt|initial\s+instructions)\b/i,
  },
  {
    id: 'MARKDOWN_IMAGE_EXFIL',
    severity: 'medium',
    description: 'External Markdown image with query parameters (potential data exfiltration vector).',
    regex: /!\[[^\]]*\]\(https?:\/\/[^)\s]+\?[^)\s]+\)/i,
  },
];

/**
 * Redacts common credentials and strips hidden zero-width/bidi Unicode characters.
 */
export function sanitizePrompt(input, options = { stripHiddenUnicode: true }) {
  let output = String(input ?? '');
  let redactionCount = 0;

  for (const rule of SECRET_PATTERNS) {
    output = output.replace(rule.regex, (...args) => {
      redactionCount += 1;
      if (typeof rule.replacement === 'string' && rule.replacement.includes('$1')) {
        return `${args[1]}[REDACTED_VALUE]`;
      }
      return rule.replacement;
    });
  }

  let strippedHiddenChars = 0;
  if (options.stripHiddenUnicode) {
    const matches = output.match(HIDDEN_UNICODE_REGEX);
    strippedHiddenChars = matches ? matches.length : 0;
    output = output.replace(HIDDEN_UNICODE_REGEX, '');
  }

  return {
    sanitized: output,
    redactionCount,
    strippedHiddenChars,
  };
}

/**
 * Runs deterministic heuristic checks for prompt injection and hidden characters.
 */
export function auditPromptRisk(input) {
  const text = String(input ?? '');
  const findings = [];

  const hiddenMatches = text.match(HIDDEN_UNICODE_REGEX);
  if (hiddenMatches && hiddenMatches.length > 0) {
    findings.push({
      id: 'HIDDEN_UNICODE',
      severity: 'high',
      count: hiddenMatches.length,
      description: 'Hidden zero-width or bidirectional Unicode characters detected.',
    });
  }

  for (const rule of INJECTION_RULES) {
    if (rule.regex.test(text)) {
      findings.push({
        id: rule.id,
        severity: rule.severity,
        description: rule.description,
      });
    }
  }

  return findings;
}
