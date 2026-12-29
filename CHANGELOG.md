# Changelog

## 1.0.0 — 2026-12-29
- Initial release of **EU AI Act, AI-BOM & LLM-SDK Security Gate** (`M51`).
- Added 14 deterministic rules (`AIA-001`..`AIA-014`) covering EU AI Act Art. 5, Art. 50, Art. 53, Annex III, OWASP LLM Top 10, and AI-BOM provenance.
- Added deterministic CycloneDX 1.6 AI-BOM JSON exporter (`formatAiBom`, `aibom-file`), SARIF 2.1.0, RFC 4180 CSV, SHA-256 JSON integrity envelope, and GitHub Step Summary Markdown.
- Zero runtime/dev dependencies and zero outbound network egress on Node 24.
