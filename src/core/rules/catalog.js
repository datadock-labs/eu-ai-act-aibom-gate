export const RULES = Object.freeze([
  {
    id: 'AIA-001',
    family: 'eu-ai-act',
    standard: 'EU AI Act Art. 5',
    title: 'Prohibited AI practice pattern detected',
    defaultSeverity: 'error',
    description:
      'Detects EU AI Act Article 5 prohibited AI practice indicators including social scoring, subliminal manipulation, workplace/education emotion recognition, and untargeted biometric facial scraping.',
    recommendation:
      'Remove Article 5 prohibited AI functionality immediately or obtain legal review proving an explicit statutory exemption (e.g. medical/safety emotion detection).',
  },
  {
    id: 'AIA-002',
    family: 'eu-ai-act',
    standard: 'EU AI Act Art. 50',
    title: 'Missing AI transparency or synthetic-content disclosure',
    defaultSeverity: 'warning',
    description:
      'Chatbot, conversational agent, voice synthesis, or synthetic-media handler lacks explicit EU AI Act Article 50 disclosure metadata (e.g. X-AI-Generated header, ai_disclosure, c2pa, or watermark flag).',
    recommendation:
      'Expose machine-readable AI disclosure metadata (e.g. X-AI-Generated: true, ai_disclosure: true, C2PA provenance) and visible user-facing AI interaction notice.',
  },
  {
    id: 'AIA-003',
    family: 'eu-ai-act',
    standard: 'EU AI Act Art. 53 / Annex IV',
    title: 'Missing or incomplete GPAI model card / training summary',
    defaultSeverity: 'warning',
    description:
      'AI governance manifest (model-card.json / ai-system.yaml / ai-manifest.yaml) omits required Article 53 / Annex IV fields (intended_use, training_data_summary, risk_tier, human_oversight, provider_version) or no manifest exists when required.',
    recommendation:
      'Add a complete model-card.json or ai-system.yaml documenting intended_use, training_data_summary, copyright_policy, risk_tier, human_oversight, and provider_version.',
  },
  {
    id: 'AIA-004',
    family: 'eu-ai-act',
    standard: 'EU AI Act Annex III / Art. 14',
    title: 'High-risk Annex III AI domain missing human-oversight or risk-assessment manifest',
    defaultSeverity: 'error',
    description:
      'Code or manifest references Annex III high-risk AI domains (biometrics, hiring/CV screening, credit scoring, medical triage, critical infrastructure) without human-oversight or risk-assessment controls.',
    recommendation:
      'Document risk_assessment / FRIA and enforce explicit human_oversight / human_in_the_loop review gates before deploying Annex III AI decisions.',
  },
  {
    id: 'AIA-005',
    family: 'llm-security',
    standard: 'OWASP LLM01',
    title: 'Unvalidated direct prompt-injection sink in LLM call',
    defaultSeverity: 'error',
    description:
      'Untrusted request/user input (req.body, req.query, request.getParameter, userInput, user_input, userPrompt) is directly interpolated or concatenated into an LLM system or prompt string.',
    recommendation:
      'Separate static system instructions from user messages via structured role parameters, validate/delimit untrusted input, and apply strict prompt-guard sanitization.',
  },
  {
    id: 'AIA-006',
    family: 'llm-security',
    standard: 'OWASP LLM02 / GDPR',
    title: 'Unredacted PII/PHI passed directly into external LLM SDK call',
    defaultSeverity: 'error',
    description:
      'Personal or health data fields (email, ssn, iban, passport, dob, patient, diagnosis, medicalRecord, creditCard) are sent to an external LLM SDK without redaction or pseudonymization.',
    recommendation:
      'Mask, tokenize, or pseudonymize PII/PHI with an explicit redaction helper (redactPii/maskPii/anonymize) before sending prompts to external LLM APIs.',
  },
  {
    id: 'AIA-007',
    family: 'aibom',
    standard: 'EU AI Act Art. 53 / Reproducibility',
    title: 'Unpinned or floating LLM model alias',
    defaultSeverity: 'warning',
    description:
      'LLM invocation or manifest references a mutable floating model alias (e.g. gpt-4o, claude-3-5-sonnet-latest, gemini-pro, *:latest) rather than a dated immutable snapshot or digest.',
    recommendation:
      'Pin to an explicit dated model snapshot or digest (e.g. gpt-4o-2024-11-20, claude-sonnet-4-20250514, gemini-2.5-pro-001) to maintain AI-BOM reproducibility.',
  },
  {
    id: 'AIA-008',
    family: 'llm-security',
    standard: 'OWASP LLM05',
    title: 'Missing LLM output validation or unsafe dynamic execution',
    defaultSeverity: 'error',
    description:
      'Raw LLM completion/response output is executed directly via eval(), new Function(), exec(), subprocess, Runtime.exec(), ProcessBuilder, innerHTML, dangerouslySetInnerHTML, or raw SQL without schema validation.',
    recommendation:
      'Never execute unvalidated LLM output directly; parse structured JSON against a strict schema (Zod/AJV/Pydantic), parameterize queries, and sanitize rendered HTML.',
  },
  {
    id: 'AIA-009',
    family: 'llm-security',
    standard: 'OWASP LLM06',
    title: 'Missing tool-call allowlist or excessive agentic privilege',
    defaultSeverity: 'error',
    description:
      'AI agent grants dangerous privileges (allow_dangerous_code_execution, allow_all_tools, auto_approve, bypass_approval, shell_tool) or dispatches LLM tool_calls without an explicit allowlist or human-approval gate.',
    recommendation:
      'Enforce an explicit static tool allowlist, least-privilege scopes, and human-in-the-loop confirmation for destructive or external tool executions.',
  },
  {
    id: 'AIA-010',
    family: 'llm-security',
    standard: 'OWASP LLM02 / CWE-798',
    title: 'Hardcoded LLM provider API key',
    defaultSeverity: 'error',
    description:
      'Hardcoded LLM provider secret (OpenAI sk-, Anthropic sk-ant-, Google AIza, HuggingFace hf_) detected in source or config. Values are always masked as [REDACTED].',
    recommendation:
      'Revoke and rotate the exposed credential immediately and load provider keys exclusively from environment secrets or a KMS vault.',
  },
  {
    id: 'AIA-011',
    family: 'llm-security',
    standard: 'OWASP LLM10',
    title: 'Unbounded LLM call missing max_tokens or timeout cap',
    defaultSeverity: 'warning',
    description:
      'LLM API invocation lacks an explicit token budget (max_tokens / maxTokens / max_output_tokens) or request timeout cap, risking unbounded cost and resource exhaustion.',
    recommendation:
      'Set explicit max_tokens / maxOutputTokens and request timeout limits on every LLM SDK call.',
  },
  {
    id: 'AIA-012',
    family: 'llm-security',
    standard: 'OWASP LLM03 / LLM08',
    title: 'Unsafe model deserialization or untrusted RAG prompt concatenation',
    defaultSeverity: 'error',
    description:
      'Unsafe ML artifact deserialization (pickle, unguarded torch.load, unsafe yaml.load, or remote code trust) or raw RAG documents concatenated into system instructions.',
    recommendation:
      'Use safetensors or torch.load(..., weights_only=True), yaml.safe_load(), disable trust_remote_code, and isolate retrieved RAG context as untrusted data.',
  },
  {
    id: 'AIA-013',
    family: 'llm-security',
    standard: 'OWASP LLM02 / LLM07',
    title: 'Raw LLM prompt/completion logging or disabled safety guardrails',
    defaultSeverity: 'warning',
    description:
      'Raw LLM prompts or completions are logged without redaction, or provider safety filters/guardrails are explicitly disabled in code or config.',
    recommendation:
      'Redact user prompts/completions before logging and retain provider safety thresholds and input/output guardrails.',
  },
  {
    id: 'AIA-014',
    family: 'aibom',
    standard: 'EU AI Act Art. 53 / CycloneDX 1.6 AI-BOM',
    title: 'Unverified AI model weight or dataset provenance',
    defaultSeverity: 'warning',
    description:
      'External model weight download or reference lacks a pinned commit revision hash or SHA-256 digest for AI-BOM integrity.',
    recommendation:
      'Pin Hugging Face / external model weights to an exact commit revision or SHA-256 digest and record provenance in CycloneDX 1.6 AI-BOM metadata.',
  },
]);

export const ALL_RULES = RULES;
export const RULE_MAP = new Map(RULES.map((r) => [r.id, r]));
