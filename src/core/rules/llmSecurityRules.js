import {
  REDACTED,
  createFinding,
  getExtension,
  isCommentLine,
  isRegexDefinitionLine,
  parseInlineSuppression,
} from '../utils.js';
import { RULE_MAP } from './catalog.js';

const CODE_EXTS = new Set([
  '.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx', '.py', '.java', '.kt', '.go', '.cs', '.rb', '.php',
]);
const CONFIG_EXTS = new Set(['.json', '.yaml', '.yml', '.toml', '.properties', '.env', '.env.example']);

// Recognized AI/LLM SDK imports & invocations
const LLM_SDK_DETECTORS = [
  { name: 'openai', provider: 'OpenAI', pattern: /\b(?:from\s+['"]openai['"]|require\(['"]openai['"]\)|import\s+openai|from\s+openai\s+import|OpenAiChatModel|new\s+OpenAI\s*\()/ },
  { name: '@anthropic-ai/sdk', provider: 'Anthropic', pattern: /\b(?:@anthropic-ai\/sdk|import\s+anthropic|from\s+anthropic\s+import|AnthropicChatModel|new\s+Anthropic\s*\()/ },
  { name: 'aws-bedrock', provider: 'AWS Bedrock', pattern: /\b(?:@aws-sdk\/client-bedrock|bedrock-runtime|BedrockRuntimeClient|invoke_model\s*\(|converse\s*\()/ },
  { name: 'google-vertex-ai', provider: 'Google Vertex AI', pattern: /\b(?:@google-cloud\/vertexai|@google\/generative-ai|vertexai|google\.generativeai|GenerativeModel\s*\()/ },
  { name: 'langchain', provider: 'LangChain', pattern: /\b(?:langchain|@langchain\/|langchain4j|ChatOpenAI|ChatAnthropic)\b/ },
  { name: 'spring-ai', provider: 'Spring AI', pattern: /\b(?:org\.springframework\.ai|ChatClient|ChatModel|SystemMessage)\b/ },
  { name: 'vercel-ai-sdk', provider: 'Vercel AI SDK', pattern: /\b(?:@ai-sdk\/|from\s+['"]ai['"]|generateText\s*\(|streamText\s*\(|generateObject\s*\()/ },
];

const LLM_CALL_START_RE =
  /\b(?:chat\.completions\.create|responses\.create|messages\.create|invoke_model|generate_content|generateText|streamText|generateObject|chatClient\.prompt|ChatClient\.create|(?:llm|chain|agent|model|chatModel)\.(?:invoke|call))\s*\(?/;

const PROMPT_ROLE_RE =
  /\b(?:system_?prompt|systemMessage|SystemMessage|role\s*[:=]\s*["'](?:system|developer|user)["']|prompt\s*[:=]|messages\s*[:=]|user\s*\(\s*["'`])/i;

const UNTRUSTED_INPUT_RE =
  /\b(?:req\.body|req\.query|req\.params|request\.body|request\.json|request\.args|request\.form|request\.getParameter|userInput|user_input|userPrompt|user_prompt|userMessage|user_message|rawInput|raw_prompt|input\.prompt|ctx\.request\.body)\b/;

const PROMPT_INTERPOLATION_RE =
  /(?:\$\{[^}]*(?:req\.body|req\.query|req\.params|userInput|user_input|userPrompt|user_prompt|userMessage|user_message|input\.prompt)[^}]*\}|f["'][^"']*\{[^}]*(?:user_input|user_prompt|user_message|request\.|req\.)[^}]*\}|\+\s*(?:req\.body|req\.query|request\.getParameter|userInput|user_input|userPrompt|user_prompt|userMessage|user_message)|%s[^,\n]*,\s*(?:user_input|user_prompt|request\.))/i;

const PROMPT_SANITIZER_RE =
  /\b(?:sanitizePrompt|escapePrompt|validatePrompt|stripInjection|promptGuard|wrapUntrusted|delimitInput|allowlist)\w*/i;

const PII_FIELD_RE =
  /\b(email|e_?mail|ssn|social_?security|iban|passport|phone(?:_?number)?|dob|birth_?date|birthdate|patient(?:_?id|_?name|_?record)?|diagnosis|medical_?record|mrn|credit_?card|card_?number|tax_?id|national_?id)\b/i;

const REDACTION_HELPER_RE =
  /\b(?:redact|mask|anonymiz|pseudonymiz|scrub|sanitiz|tokenize|deidentif|sha256|hmac)\w*/i;

const UNSAFE_LLM_OUTPUT_EXEC_RE =
  /(?:\b(?:eval|exec|new\s+Function)\s*\([^)]*(?:completion|llmOutput|llm_output|aiResponse|ai_response|modelOutput|model_output|generatedText|generated_text|choices\[0\]|message\.content|response\.text|reply\.text)\b|\b(?:Runtime\.getRuntime\(\)\.exec|ProcessBuilder|subprocess\.(?:run|Popen|call)|child_process\.exec(?:Sync)?|execSync)\s*\([^)]*(?:completion|llmOutput|llm_output|aiResponse|ai_response|modelOutput|generatedText|choices\[0\]|message\.content)|\.(?:innerHTML|outerHTML)\s*=\s*[^;\n]*(?:completion|llmOutput|aiResponse|modelOutput|generatedText|choices\[0\]|message\.content)|dangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:\s*[^}]*(?:completion|llmOutput|aiResponse|modelOutput|generatedText|message\.content)|(?:query|execute)\s*\([^)]*(?:\$\{|\+\s*)(?:completion|llmOutput|llm_output|aiResponse|modelOutput|generatedText|sqlFromLlm))/i;

const OUTPUT_VALIDATOR_RE =
  /\b(?:zod|safeParse|ajv|pydantic|model_validate|sanitizeHtml|DOMPurify|validateOutput|schema\.parse)\b/i;

const DANGEROUS_AGENT_PRIV_RE =
  /\b(?:allow_dangerous_code_execution\s*=\s*True|allow_all_tools\s*[:=]\s*(?:true|True)|tools\s*[:=]\s*\[\s*["']\*["']\s*\]|auto_?approve\s*[:=]\s*(?:true|True)|bypass_?approval\s*[:=]\s*(?:true|True)|require_?confirmation\s*[:=]\s*(?:false|False)|human_?approval\s*[:=]\s*(?:false|False)|dangerouslyAllowAllTools\s*[:=]\s*true|ShellTool\s*\(|BashTool\s*\(|PythonREPLTool\s*\()/;

const DYNAMIC_TOOL_DISPATCH_RE =
  /\b(?:tool_calls|function_call|toolCall)\b/;

const TOOL_ALLOWLIST_RE =
  /\b(?:ALLOWED_TOOLS|TOOL_ALLOWLIST|toolAllowlist|allowedTools|approvedTools|requireApproval|humanApproval|confirmToolExecution)\b/i;

const LLM_API_KEY_PATTERNS = [
  { provider: 'OpenAI', pattern: /\b(sk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,})\b/ },
  { provider: 'Anthropic', pattern: /\b(sk-ant-[A-Za-z0-9_-]{20,})\b/ },
  { provider: 'Google AI', pattern: /\b(AIza[0-9A-Za-z_-]{28,})\b/ },
  { provider: 'Hugging Face', pattern: /\b(hf_[A-Za-z0-9]{20,})\b/ },
];

const PLACEHOLDER_KEY_RE = /(?:example|placeholder|dummy|fake|your[_-]?key|xxxx|0000|test_key_placeholder)/i;

const TOKEN_CAP_RE = /\b(?:max_tokens|maxTokens|max_output_tokens|maxOutputTokens|max_completion_tokens|maxCompletionTokens|max_new_tokens)\b/;
const TIMEOUT_CAP_RE = /\b(?:timeout|timeoutMs|requestTimeout|abortSignal|signal)\b/i;

const UNSAFE_DESER_RE =
  /\b(?:pickle\.loads?\s*\(|joblib\.load\s*\(|cloudpickle\.loads?\s*\(|trust_remote_code\s*=\s*True)\b/;

const TORCH_LOAD_RE = /\btorch\.load\s*\(/;
const YAML_LOAD_RE = /\byaml\.load\s*\(/;

const RAG_SYSTEM_INJECT_RE =
  /\b(?:system_?prompt|systemMessage|SystemMessage|role\s*[:=]\s*["']system["'])\b[^;\n]*(?:\$\{|\+|f["']|%s)[^;\n]*\b(?:retrievedDocs|retrieved_docs|ragContext|rag_context|vectorDocs|searchResults|docChunk|document_text|externalDoc)\b/i;

const RAW_PROMPT_LOG_RE =
  /\b(?:console\.(?:log|info|debug)|logger\.(?:info|debug|warn)|logging\.(?:info|debug)|print)\s*\([^)]*\b(?:systemPrompt|system_prompt|userPrompt|user_prompt|fullPrompt|rawPrompt|completion\.choices|llmResponse|modelResponse|chatHistory|promptMessages)\b/i;

const DISABLED_SAFETY_RE =
  /\b(?:BLOCK_NONE|HARM_BLOCK_THRESHOLD_OFF|safety_settings\s*=\s*(?:None|\[\s*\]|\{\s*\})|moderation\s*[:=]\s*(?:false|False)|guardrails\s*[:=]\s*(?:false|False)|disableSafetyFilters\s*[:=]\s*true)\b/;

export function scanLlmSecurityRules(relPath, content) {
  const ext = getExtension(relPath);
  const isCode = CODE_EXTS.has(ext);
  const isConfig = CONFIG_EXTS.has(ext);
  const findings = [];
  const discoveredSdks = [];

  if (!isCode && !isConfig) {
    return { findings, discoveredSdks };
  }

  // Discover LLM SDKs present in file
  for (const sdk of LLM_SDK_DETECTORS) {
    if (sdk.pattern.test(content)) {
      discoveredSdks.push({
        name: sdk.name,
        provider: sdk.provider,
        file: relPath,
      });
    }
  }

  const lines = content.split('\n');
  const fileHasLlmContext = discoveredSdks.length > 0 || LLM_CALL_START_RE.test(content);

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const lineNo = i + 1;
    const trimmed = line.trim();
    if (!trimmed || isCommentLine(line, ext) || isRegexDefinitionLine(line)) continue;

    // AIA-010: Hardcoded LLM API key (code and config)
    if (!PLACEHOLDER_KEY_RE.test(line)) {
      for (const item of LLM_API_KEY_PATTERNS) {
        const keyMatch = line.match(item.pattern);
        if (keyMatch && !parseInlineSuppression(lines, i, 'AIA-010')) {
          findings.push(
            createFinding(RULE_MAP.get('AIA-010'), {
              file: relPath,
              line: lineNo,
              column: Math.max(1, (keyMatch.index ?? 0) + 1),
              message: `Hardcoded ${item.provider} API key detected: ${REDACTED}.`,
              evidence: trimmed,
              metadata: { provider: item.provider },
            }),
          );
          break;
        }
      }
    }

    // AIA-013 (config or code): Disabled safety filters / guardrails
    if (DISABLED_SAFETY_RE.test(line) && !parseInlineSuppression(lines, i, 'AIA-013')) {
      const m = line.match(DISABLED_SAFETY_RE);
      findings.push(
        createFinding(RULE_MAP.get('AIA-013'), {
          file: relPath,
          line: lineNo,
          column: Math.max(1, (m?.index ?? 0) + 1),
          message: `LLM safety filter or guardrail explicitly disabled ('${m ? m[0] : 'safety-off'}').`,
          evidence: trimmed,
        }),
      );
    }

    // AIA-009 (config or code): Excessive agentic privilege
    if (DANGEROUS_AGENT_PRIV_RE.test(line) && !parseInlineSuppression(lines, i, 'AIA-009')) {
      const m = line.match(DANGEROUS_AGENT_PRIV_RE);
      findings.push(
        createFinding(RULE_MAP.get('AIA-009'), {
          file: relPath,
          line: lineNo,
          column: Math.max(1, (m?.index ?? 0) + 1),
          message: `Excessive agentic privilege or bypassed approval gate ('${m ? m[0].trim() : 'unsafe-agent'}') detected.`,
          evidence: trimmed,
        }),
      );
    }

    if (!isCode) continue;

    // AIA-005: Direct prompt-injection sink
    if ((fileHasLlmContext || PROMPT_ROLE_RE.test(line)) && !PROMPT_SANITIZER_RE.test(line)) {
      if (PROMPT_INTERPOLATION_RE.test(line) && (PROMPT_ROLE_RE.test(line) || /\b(?:prompt|content|messages|system|instruction)\b/i.test(line))) {
        if (!parseInlineSuppression(lines, i, 'AIA-005')) {
          findings.push(
            createFinding(RULE_MAP.get('AIA-005'), {
              file: relPath,
              line: lineNo,
              column: 1,
              message: 'Untrusted user/request input directly interpolated into an LLM prompt without sanitization or role isolation.',
              evidence: trimmed,
            }),
          );
        }
      } else if (PROMPT_ROLE_RE.test(line) && UNTRUSTED_INPUT_RE.test(line) && /\+|`|\bf["']|%s|\.concat\(|\.format\(/.test(line)) {
        if (!parseInlineSuppression(lines, i, 'AIA-005')) {
          findings.push(
            createFinding(RULE_MAP.get('AIA-005'), {
              file: relPath,
              line: lineNo,
              column: 1,
              message: 'Untrusted user/request input concatenated into an LLM system/user prompt string.',
              evidence: trimmed,
            }),
          );
        }
      }
    }

    // AIA-006 & AIA-011: LLM API call inspection (PII egress + unbounded tokens/timeout)
    if (LLM_CALL_START_RE.test(line) && !/^\s*(?:import|from|require\()/.test(line)) {
      const callWindow = lines.slice(i, Math.min(lines.length, i + 16)).join('\n');

      // AIA-006: Unredacted PII/PHI in LLM call window
      const piiMatch = callWindow.match(PII_FIELD_RE);
      if (piiMatch && !REDACTION_HELPER_RE.test(callWindow) && !parseInlineSuppression(lines, i, 'AIA-006')) {
        findings.push(
          createFinding(RULE_MAP.get('AIA-006'), {
            file: relPath,
            line: lineNo,
            column: 1,
            message: `Unredacted PII/PHI field ('${piiMatch[1]}') passed into external LLM SDK call without redaction helper.`,
            evidence: trimmed,
            metadata: { field: piiMatch[1] },
          }),
        );
      }

      // AIA-011: Missing max_tokens / maxTokens or timeout cap
      const hasTokenCap = TOKEN_CAP_RE.test(callWindow);
      const hasTimeout = TIMEOUT_CAP_RE.test(callWindow);
      if (!hasTokenCap && !hasTimeout && !parseInlineSuppression(lines, i, 'AIA-011')) {
        findings.push(
          createFinding(RULE_MAP.get('AIA-011'), {
            file: relPath,
            line: lineNo,
            column: 1,
            message: 'LLM SDK invocation omits explicit max_tokens/maxTokens budget and timeout cap.',
            evidence: trimmed,
          }),
        );
      }
    }

    // AIA-008: Unsafe execution of raw LLM output without validation
    if (UNSAFE_LLM_OUTPUT_EXEC_RE.test(line) && !OUTPUT_VALIDATOR_RE.test(line)) {
      if (!parseInlineSuppression(lines, i, 'AIA-008')) {
        findings.push(
          createFinding(RULE_MAP.get('AIA-008'), {
            file: relPath,
            line: lineNo,
            column: 1,
            message: 'Raw LLM output passed directly to dynamic execution, shell, HTML sink, or SQL query without schema validation.',
            evidence: trimmed,
          }),
        );
      }
    }

    // AIA-009 (code): Dynamic tool_calls dispatch without allowlist
    if (DYNAMIC_TOOL_DISPATCH_RE.test(line) && /\b(?:tools\[|handlers\[|registry\[|eval\(|exec\(|invokeTool|executeTool)\b/.test(line)) {
      const window = lines.slice(Math.max(0, i - 6), Math.min(lines.length, i + 6)).join('\n');
      if (!TOOL_ALLOWLIST_RE.test(window) && !parseInlineSuppression(lines, i, 'AIA-009')) {
        findings.push(
          createFinding(RULE_MAP.get('AIA-009'), {
            file: relPath,
            line: lineNo,
            column: 1,
            message: 'Dynamic LLM tool_call invocation lacks an explicit static tool allowlist or human-approval check.',
            evidence: trimmed,
          }),
        );
      }
    }

    // AIA-012: Unsafe model deserialization or untrusted RAG prompt concatenation
    if (UNSAFE_DESER_RE.test(line) && !parseInlineSuppression(lines, i, 'AIA-012')) {
      const m = line.match(UNSAFE_DESER_RE);
      findings.push(
        createFinding(RULE_MAP.get('AIA-012'), {
          file: relPath,
          line: lineNo,
          column: Math.max(1, (m?.index ?? 0) + 1),
          message: `Unsafe ML model/artifact deserialization or remote code execution ('${m ? m[0].trim() : 'unsafe-load'}').`,
          evidence: trimmed,
        }),
      );
    } else if (TORCH_LOAD_RE.test(line)) {
      const callSlice = lines.slice(i, Math.min(lines.length, i + 3)).join(' ');
      if (!/weights_only\s*=\s*True/.test(callSlice) && !parseInlineSuppression(lines, i, 'AIA-012')) {
        findings.push(
          createFinding(RULE_MAP.get('AIA-012'), {
            file: relPath,
            line: lineNo,
            column: 1,
            message: 'torch.load() called without weights_only=True, exposing arbitrary pickle code execution.',
            evidence: trimmed,
          }),
        );
      }
    } else if (YAML_LOAD_RE.test(line) && !/SafeLoader|CSafeLoader/.test(line)) {
      if (!parseInlineSuppression(lines, i, 'AIA-012')) {
        findings.push(
          createFinding(RULE_MAP.get('AIA-012'), {
            file: relPath,
            line: lineNo,
            column: 1,
            message: 'yaml.load() called without SafeLoader; use yaml.safe_load() instead.',
            evidence: trimmed,
          }),
        );
      }
    } else if (RAG_SYSTEM_INJECT_RE.test(line) && !PROMPT_SANITIZER_RE.test(line)) {
      if (!parseInlineSuppression(lines, i, 'AIA-012')) {
        findings.push(
          createFinding(RULE_MAP.get('AIA-012'), {
            file: relPath,
            line: lineNo,
            column: 1,
            message: 'Untrusted RAG/vector-store context concatenated directly into system prompt without isolation.',
            evidence: trimmed,
          }),
        );
      }
    }

    // AIA-013 (code): Raw prompt/completion logging without redaction
    if (RAW_PROMPT_LOG_RE.test(line) && !REDACTION_HELPER_RE.test(line)) {
      if (!parseInlineSuppression(lines, i, 'AIA-013')) {
        findings.push(
          createFinding(RULE_MAP.get('AIA-013'), {
            file: relPath,
            line: lineNo,
            column: 1,
            message: 'Raw LLM prompt or completion logged directly without redaction.',
            evidence: trimmed,
          }),
        );
      }
    }
  }

  return { findings, discoveredSdks };
}
