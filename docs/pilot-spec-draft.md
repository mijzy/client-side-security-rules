# Team Tier Pilot Specification (Draft) — Scheduled Drift & Regression Gate

> **Status:** Draft (`v0.1.5` rules engine compatible)  
> **Scope:** Zero-dependency, zero-LLM deterministic header & CSP/CORS drift detection for scheduled CI/CD monitoring.

---

## 1. Overview

This pilot spec defines a lightweight, non-intrusive drift monitor (`scan-and-diff.mjs`) built directly on top of the existing `v0.1.5` offline auditors (`src/auditors/http-headers.ts`, `src/auditors/csp-cors.ts`, and `src/auditors/baseline.ts`).

- **Zero external npm dependencies** (Node.js v22 LTS built-ins only).
- **Zero LLM dependencies** (100% deterministic rule evaluation and baseline diffing).
- **Clean separation of concerns:** Header collection (e.g. `curl -s -D - -o /dev/null`) happens in the caller/CI step; `scan-and-diff.mjs` operates strictly on local header snapshots and baseline JSON files.

---

## 2. Minimal `scan-and-diff.mjs` CLI Design

### Command Interface

```bash
node scripts/scan-and-diff.mjs \
  --manifest ./targets.json \
  --headers-dir ./snapshots \
  --baseline ./.seckit/baselines/prod-headers.json \
  --fail-on high \
  --json
```

### Inputs

1. **Target header snapshots (`--headers-dir <dir>` or `--input <file>`):**
   - One raw HTTP response header dump per target route (recommended: check HTML, API, and 404 paths separately using `GET` headers via `curl -s -D - -o /dev/null <url>`).
   - Optional `--manifest <targets.json>` mapping logical target names (e.g. `home-html`, `api-v1`, `not-found-404`) to snapshot filenames and route types.
2. **Baseline file (`--baseline <baseline.json>`):**
   - Stores known finding IDs per target (`{ targets: { "<targetId>": { findings: [...] } } }`) or a flat prior `--json` report compatible with `parseBaselineIds()`.
3. **Flags:**
   - `--fail-on <critical|high|medium|low>` (default: `high`) — minimum severity among **newly introduced** findings that triggers exit code `1`.
   - `--update-baseline` — writes a refreshed baseline only for measured targets (never overwrites a target's baseline with `not_measured`, `520–526`, or `error` output).
   - `--json` — emits a structured diff payload for downstream CI/webhook formatting.

### Exit Code Contract

| Exit Code | Meaning | CI / Webhook Behavior |
| :---: | --- | --- |
| `0` | **No drift / no new regressions** (all measured targets clean or unchanged vs. baseline) | Silent pass — no alert posted |
| `1` | **Security regression detected** (≥ 1 newly introduced finding at or above `--fail-on`) | Post concise diff summary to Slack / Discord / Teams webhook |
| `2` | **Execution / input error** (invalid CLI args, unreadable baseline, empty/headerless snapshot) | Fail job for operator inspection (never counted as pass) |

### Handling `not_measured` and HTTP `520–526` Responses

To prevent false-positive drift alerts during transient CDN/WAF events:

- **WAF / challenge responses** (e.g., `cf-mitigated` header present) are classified as `status: "not_measured"` (`score: null`, `findings: []`).
- **Edge / origin transport errors** (HTTP `520–526` status lines such as `522 Connection Timed Out` or `525 SSL Handshake Failed`) are classified as `status: "not_measured"` for drift comparison.
- **Strict exclusions:**
  - `not_measured` and `520–526` targets are **excluded from `passCount`** (CI cannot turn green by silently passing unmeasured targets).
  - They do **not** trigger false-positive missing-header regressions (`exit 1`) and do **not** overwrite existing baselines on `--update-baseline`.
  - If *all* targets are unmeasured or empty, exit `2` (fail closed).

### Diff Output Schema (`--json`)

```json
{
  "engineVersion": "0.1.5",
  "failOn": "high",
  "exitCode": 1,
  "summary": {
    "totalTargets": 3,
    "measured": 2,
    "passed": 1,
    "regressed": 1,
    "notMeasured": 1,
    "errors": 0
  },
  "regressions": [
    {
      "target": "home-html",
      "addedFindings": [
        {
          "id": "csp-unsafe-inline",
          "severity": "HIGH",
          "message": "CSP policy #1 allows 'unsafe-inline' for scripts without a nonce or SHA hash."
        }
      ],
      "resolvedFindings": []
    }
  ],
  "notMeasured": [
    {
      "target": "api-v1",
      "reason": "WAF/challenge response detected (cf-mitigated: challenge)"
    }
  ]
}
```

---

## 3. Drop-In GitHub Actions Scheduled Workflow (`0 2 * * *`)

Save as `.github/workflows/seckit-drift-monitor.yml`. Fetches `GET` headers for configured routes, runs `scan-and-diff.mjs`, and posts **only the diff summary** to a Slack, Discord, or Microsoft Teams webhook when `EXIT_CODE == 1`.

```yaml
name: SecKit Nightly Header Drift Check

on:
  schedule:
    - cron: "0 2 * * *" # Daily at 02:00 UTC
  workflow_dispatch:

permissions:
  contents: read

jobs:
  drift-check:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Checkout SecKit client-side-security-rules (v0.1.5)
        uses: actions/checkout@v4
        with:
          repository: mijzy/client-side-security-rules
          ref: v0.1.5
          path: .seckit-rules

      - name: Setup Node.js 22 LTS
        uses: actions/setup-node@v4
        with:
          node-version: "22"

      - name: Fetch GET response headers (HTML, API, 404)
        env:
          BASE_URL: ${{ vars.SECKIT_MONITOR_BASE_URL }}
        run: |
          mkdir -p /tmp/seckit-snapshots
          curl -s -D - -o /dev/null "${BASE_URL}/" > /tmp/seckit-snapshots/home-html.txt || true
          curl -s -D - -o /dev/null "${BASE_URL}/api/health" > /tmp/seckit-snapshots/api-health.txt || true
          curl -s -D - -o /dev/null "${BASE_URL}/__seckit_404_probe__" > /tmp/seckit-snapshots/not-found-404.txt || true

      - name: Run offline diff against baseline
        id: diff
        run: |
          set +e
          node .seckit-rules/scripts/scan-and-diff.mjs \
            --headers-dir /tmp/seckit-snapshots \
            --baseline .seckit/baselines/prod-headers.json \
            --fail-on high \
            --json > /tmp/seckit-diff.json
          EXIT_CODE=$?
          echo "exit_code=${EXIT_CODE}" >> "$GITHUB_OUTPUT"
          exit 0

      - name: Notify Slack / Discord / Teams webhook on regression only (exit 1)
        if: steps.diff.outputs.exit_code == '1'
        env:
          WEBHOOK_URL: ${{ secrets.SECKIT_ALERT_WEBHOOK_URL }}
        run: |
          SUMMARY=$(node -e '
            const fs = require("node:fs");
            const r = JSON.parse(fs.readFileSync("/tmp/seckit-diff.json", "utf8"));
            const lines = ["SecKit Header Drift Regression Detected:"];
            for (const reg of r.regressions || []) {
              const ids = reg.addedFindings.map((f) => `[${f.severity}] ${f.id}`).join(", ");
              lines.push(`- ${reg.target}: ${ids}`);
            }
            if ((r.notMeasured || []).length > 0) {
              lines.push(`(Not measured: ${r.notMeasured.map((n) => n.target).join(", ")})`);
            }
            console.log(JSON.stringify({ text: lines.join("\n"), content: lines.join("\n") }));
          ')
          curl -sS -X POST -H "Content-Type: application/json" -d "$SUMMARY" "$WEBHOOK_URL"

      - name: Propagate exit code
        run: exit "${{ steps.diff.outputs.exit_code }}"
```

---

## 4. Pilot Rollout Notes

- **Zero lock-in:** Baseline files are plain JSON committed in `.seckit/baselines/` and audited locally with the exact same `v0.1.5` rule modules.
- **Webhook compatibility:** The JSON payload includes both `text` (Slack / Teams) and `content` (Discord) so a single workflow step works across common chat webhooks with no extra GitHub Actions marketplace dependencies.
- **Next step (when approved):** Implement `scripts/scan-and-diff.mjs` and add deterministic fixture tests in `scripts/test-examples.mjs` without altering core rule behavior in `src/auditors/`.

### Current `v0.1.5` CLI Alignment Note

In `v0.1.5`, `scripts/headers-audit-cli.mjs` keeps its existing contract:
- Empty/headerless scans emit `status: "error"` and exit `1` (rather than `2`).
- Cloudflare `HTTP/1.1 520–526` origin error responses are currently scored as `status: "fail"` (exit `1`, excluded from `passCount`) rather than `status: "not_measured"`.
- Only `headers-audit-cli.mjs` emits the `status` field in `--json` output.

`scan-and-diff.mjs` should parse the final HTTP status line (`520–526` → `not_measured`) and implement the `0` / `1` / `2` exit-code contract above without breaking `v0.1.5` single-file CLI callers.
