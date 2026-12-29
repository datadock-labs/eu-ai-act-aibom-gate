# EU AI Act, AI-BOM & LLM-SDK Security Gate

Offline, zero-dependency Node ESM CLI & GitHub Action (`node24`) that audits **EU AI Act (Articles 5, 50, 53 & Annex III)** compliance, **LLM-SDK security (OWASP LLM Top 10)** across OpenAI, Anthropic, AWS Bedrock, Google Vertex AI, LangChain, Spring AI, and Vercel AI SDK, and exports deterministic **CycloneDX 1.6 AI-BOM** artifacts.

- **Zero runtime/dev dependencies** (`dependencies: {}`, `devDependencies: {}`)
- **Zero API keys, zero outbound network egress, zero telemetry** (`externalEgress: false`, `piiCollected: false`)
- **14 deterministic rules (`AIA-001`..`AIA-014`)** covering EU AI Act governance, prompt injection, PII/PHI egress, model pinning, agentic privileges, and provenance
- **CycloneDX 1.6 AI-BOM JSON** (`type: "machine-learning-model"` + `modelCard` + LLM SDK dependency graph)
- **Audit-ready outputs:** SARIF 2.1.0, GitHub Step Summary Markdown + SHA-256 digest, SHA-256 JSON integrity envelope, and RFC 4180 CSV (with CWE-1236 formula neutralization)

## GitHub Action Usage (`node24`)

```yaml
name: EU AI Act & AI-BOM Gate

on:
  pull_request:
  push:
    branches: [main]

jobs:
  ai-act-gate:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v4

      - uses: datadock-labs/eu-ai-act-aibom-gate@v1
        with:
          path: .
          fail-on: error
          require-model-manifest: "true"
          aibom-file: aibom.cdx.json
          sarif-file: eu-ai-act.sarif
          csv-file: eu-ai-act.csv
          json-file: eu-ai-act.json
          write-summary: "true"

      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: eu-ai-act.sarif
```

### Inputs

| Input | Default | Description |
| --- | --- | --- |
| `path` | `.` | Directory to scan relative to workspace root (or absolute path). |
| `fail-on` | `error` | Failure threshold: `error`, `warning`, or `none`. |
| `strict` | `false` | Fail on warnings as well as errors (`true`/`false`). |
| `config` | `""` | Optional path to `.datadock-policy.json`. |
| `disable-rules` | `""` | Comma-separated rule IDs to disable (e.g. `AIA-007,AIA-011`). |
| `require-model-manifest` | `false` | Require `model-card.json` or `ai-system.yaml` when AI SDKs are detected. |
| `allow-models` | `""` | Comma-separated model IDs exempted from `AIA-007` unpinned-alias warnings. |
| `aibom-file` | `""` | Output path for CycloneDX 1.6 AI-BOM JSON artifact. |
| `sarif-file` | `""` | Output path for SARIF 2.1.0 report. |
| `csv-file` | `""` | Output path for RFC 4180 CSV report. |
| `json-file` | `""` | Output path for deterministic SHA-256 JSON report envelope. |
| `write-summary` | `true` | Write Markdown summary table + SHA-256 digest to `GITHUB_STEP_SUMMARY`. |

### Outputs

| Output | Description |
| --- | --- |
| `status` | `pass` or `fail`. |
| `errors` | Total error-level findings. |
| `warnings` | Total warning-level findings. |
| `total` | Total findings across all severities. |
| `models-detected` | Count of unique AI models catalogued in the AI-BOM. |
| `risk-tier` | Computed EU AI Act risk classification (`prohibited`, `high-risk`, `limited-risk`, `minimal-risk`). |
| `aibom-file` | Written CycloneDX 1.6 AI-BOM JSON path, if requested. |
| `sarif-file` | Written SARIF 2.1.0 report path, if requested. |

## Standalone CLI Usage

```bash
# Scan repository and generate CycloneDX 1.6 AI-BOM + SARIF
node bin/cli.mjs scan . --aibom-file aibom.cdx.json --sarif eu-ai-act.sarif

# Strict mode with JSON integrity report to stdout
node bin/cli.mjs scan ./src --strict --json

# List all 14 deterministic rules as JSON
node bin/cli.mjs rules --json
```

Exit codes: `0` pass · `1` policy violation exceeded threshold · `2` usage/config/runtime error.

## Rules (`AIA-001`..`AIA-014`)

| Rule ID | Family | Severity | Standard | Description |
| --- | --- | --- | --- | --- |
| `AIA-001` | `eu-ai-act` | `error` | EU AI Act Art. 5 | Prohibited AI practice indicators (social scoring, subliminal manipulation, workplace/education emotion recognition, facial scraping). |
| `AIA-002` | `eu-ai-act` | `warning` | EU AI Act Art. 50 | Missing AI transparency/disclosure metadata (`X-AI-Generated`, `ai_disclosure`, `c2pa`, `watermark`). |
| `AIA-003` | `eu-ai-act` | `warning` | EU AI Act Art. 53 / Annex IV | Incomplete or missing GPAI model card / training data summary manifest. |
| `AIA-004` | `eu-ai-act` | `error` | EU AI Act Annex III | High-risk AI domain (biometrics, hiring/HR, credit scoring, medical triage) missing human-oversight or risk-assessment controls. |
| `AIA-005` | `llm-security` | `error` | OWASP LLM01 | Unvalidated prompt-injection sink interpolating untrusted user/request input into LLM prompts. |
| `AIA-006` | `llm-security` | `error` | OWASP LLM02 / GDPR | Unredacted PII/PHI passed directly into external LLM SDK calls. |
| `AIA-007` | `aibom` | `warning` | EU AI Act Art. 53 | Unpinned / floating LLM model alias without dated snapshot or digest. |
| `AIA-008` | `llm-security` | `error` | OWASP LLM05 | Raw LLM output passed directly into dynamic code execution, shell, HTML sink, or raw SQL without schema validation. |
| `AIA-009` | `llm-security` | `error` | OWASP LLM06 | Excessive agentic privilege (`allow_dangerous_code_execution`, `auto_approve`, wildcard tools) or unguarded tool-call dispatch. |
| `AIA-010` | `llm-security` | `error` | OWASP LLM02 / CWE-798 | Hardcoded LLM provider API key (always masked as `[REDACTED]`). |
| `AIA-011` | `llm-security` | `warning` | OWASP LLM10 | Unbounded LLM call missing `max_tokens`/`maxTokens` budget and timeout cap. |
| `AIA-012` | `llm-security` | `error` | OWASP LLM03 / LLM08 | Unsafe ML model deserialization or untrusted RAG document concatenation into system prompts. |
| `AIA-013` | `llm-security` | `warning` | OWASP LLM02 / LLM07 | Raw prompt/completion logging without redaction or disabled safety guardrails. |
| `AIA-014` | `aibom` | `warning` | CycloneDX 1.6 AI-BOM | External model weights or downloads lacking pinned revision hash or SHA-256 provenance digest. |

## Privacy & Security

This action runs 100% locally inside your GitHub Actions runner with zero outbound network calls, zero API keys, and zero telemetry. Read the privacy policy at [https://datadock-labs.github.io/privacy/github-eu-ai-act-aibom-gate.html](https://datadock-labs.github.io/privacy/github-eu-ai-act-aibom-gate.html).

## License

MIT — Copyright (c) 2026 DataDock Labs.
