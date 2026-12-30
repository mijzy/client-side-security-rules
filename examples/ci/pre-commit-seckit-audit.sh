#!/usr/bin/env sh
# Copy-ready pre-commit / coding-agent hook: save as `.git/hooks/pre-commit` (chmod +x)
# or invoke from Husky / lefthook / Claude Code / Cursor pre-commit checks.
# Respects seckit-audit.mjs exit codes: 0 = pass, 1 = policy failure, 2 = error.

set -u

SECKIT_CLI="${SECKIT_CLI:-scripts/seckit-audit.mjs}"
CONFIG_PATH="${1:-}"

if [ -z "$CONFIG_PATH" ]; then
  if [ -f "mcp.json" ]; then
    CONFIG_PATH="mcp.json"
  elif [ -f ".cursor/mcp.json" ]; then
    CONFIG_PATH=".cursor/mcp.json"
  else
    exit 0
  fi
fi

OUTPUT=$(node "$SECKIT_CLI" mcp "$CONFIG_PATH" --json --fail-on high)
STATUS=$?

if [ "$STATUS" -ne 0 ]; then
  printf '%s\n' "$OUTPUT" >&2
  echo "SecKit gate blocked commit (exit $STATUS) for $CONFIG_PATH." >&2
  exit "$STATUS"
fi

exit 0
