import {
  createFinding,
  getBasename,
  getExtension,
  isCommentLine,
  isRegexDefinitionLine,
  parseInlineSuppression,
} from '../utils.js';
import { RULE_MAP } from './catalog.js';

const AI_MANIFEST_RE =
  /(?:^|\/)(?:model[-_]?card|ai[-_]?system|ai[-_]?manifest|ai[-_]?governance|aibom|eu[-_]?ai[-_]?act)\.(?:json|ya?ml|toml)$/i;

const CODE_EXTS = new Set([
  '.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx', '.py', '.java', '.kt', '.go', '.cs', '.rb', '.php',
]);

const CONFIG_EXTS = new Set(['.json', '.yaml', '.yml', '.toml', '.properties', '.env', '.env.example']);

// Art. 5 prohibited practice patterns (matched only when not in regex definitions)
const PROHIBITED_PATTERNS = [
  { label: 'social scoring', pattern: /\b(?:social[_-]?scoring|citizen[_-]?score|trustworthiness[_-]?score)\b/i },
  { label: 'subliminal manipulation', pattern: /\b(?:subliminal[_-]?manipulation|behavioral[_-]?exploitation|subliminal[_-]?nudging)\b/i },
  { label: 'workplace/education emotion recognition', pattern: /\b(?:workplace[_-]?emotion|employee[_-]?emotion|student[_-]?emotion|emotion[_-]?recognition)\b/i },
  { label: 'untargeted biometric facial scraping', pattern: /\b(?:facial[_-]?scraping|biometric[_-]?scraping|untargeted[_-]?face[_-]?crawl)\b/i },
  { label: 'profiling-only predictive policing', pattern: /\b(?:predictive[_-]?policing[_-]?profil\w*|crime[_-]?risk[_-]?profiling)\b/i },
];

const PROHIBITED_EXEMPTION_RE = /\b(?:medical[_-]?safety[_-]?exemption|art5[_-]?exempt|prohibited\s*:\s*false)\b/i;

// Art. 50 AI interaction / synthetic content markers (supports snake_case, kebab-case, and camelCase)
const ART50_SURFACE_RE =
  /(?:chatbot|chat[_-]?endpoint|ai[_-]?assistant|virtual[_-]?assistant|voice[_-]?clon\w*|deepfake|synthetic[_-]?(?:media|audio|video|image|voice)|text[_-]?to[_-]?(?:speech|image|video)|generateImage|generateAudio)/i;

const ART50_DISCLOSURE_RE =
  /(?:X-AI-Generated|ai[_-]?disclosure|ai[_-]?generated|isAiGenerated|synthetic[_-]?content[_-]?label|c2pa|watermark|transparency[_-]?notice|discloseAi|aiNotice)/i;

// Annex III high-risk domain heuristics (supports snake_case, kebab-case, and camelCase)
const ANNEX_III_PATTERNS = [
  { domain: 'biometric identification/categorization', pattern: /(?:biometric[_-]?(?:identification|categorization|verification|matching)|face[_-]?recognition[_-]?auth)/i },
  { domain: 'hiring / HR recruitment screening', pattern: /(?:hiring[_-]?screen\w*|resume[_-]?rank\w*|cv[_-]?screen\w*|candidate[_-]?scor\w*|applicant[_-]?rank\w*|hr[_-]?evaluation[_-]?ai)/i },
  { domain: 'credit scoring / underwriting', pattern: /(?:credit[_-]?scor\w*|loan[_-]?underwrit\w*|creditworthiness[_-]?model|mortgage[_-]?approval[_-]?ai)/i },
  { domain: 'medical triage / clinical diagnosis', pattern: /(?:medical[_-]?triage|clinical[_-]?diagnosis[_-]?ai|diagnostic[_-]?classifier|patient[_-]?triage[_-]?model)/i },
  { domain: 'law enforcement / asylum / critical infrastructure', pattern: /(?:asylum[_-]?assessment|border[_-]?screening[_-]?ai|critical[_-]?infrastructure[_-]?control[_-]?ai|judicial[_-]?sentencing[_-]?ai)/i },
];

const OVERSIGHT_CONTROL_RE =
  /\b(?:human[_-]?oversight|human[_-]?in[_-]?the[_-]?loop|hitl[_-]?review|risk[_-]?assessment|fria|conformity[_-]?assessment|manual[_-]?approval[_-]?required|oversight[_-]?policy)\b/i;

// Floating/unpinned LLM model identifiers
const FLOATING_MODEL_LIST = [
  'gpt-4o',
  'gpt-4o-mini',
  'gpt-4-turbo',
  'gpt-4',
  'gpt-4.1',
  'gpt-4.1-mini',
  'gpt-3.5-turbo',
  'o1',
  'o3',
  'o3-mini',
  'o4-mini',
  'claude-3-5-sonnet-latest',
  'claude-3-5-haiku-latest',
  'claude-3-7-sonnet-latest',
  'claude-sonnet-4-0',
  'claude-opus-4-0',
  'claude-sonnet-latest',
  'claude-opus-latest',
  'claude-haiku-latest',
  'gemini-pro',
  'gemini-1.5-pro',
  'gemini-1.5-flash',
  'gemini-2.0-flash',
  'gemini-2.5-pro',
  'gemini-2.5-flash',
  'mistral-large-latest',
  'mistral-small-latest',
  'command-r-plus',
  'llama-3-latest',
  'llama3:latest',
];

const FLOATING_MODEL_SET = new Set(FLOATING_MODEL_LIST);

const MODEL_ASSIGN_RE =
  /\b(?:model|model_id|modelId|model_name|modelName|deployment_model|llm_model)\s*["']?\s*[:=]\s*["'`]([A-Za-z0-9._:/@-]{3,80})["'`]/gi;

const PINNED_MODEL_SUFFIX_RE =
  /(?:-\d{4}-\d{2}-\d{2}|-\d{8}|-\d{3}|@sha256:[a-f0-9]{12,}|:v\d+\.\d+\.\d+)$/i;

const EXTERNAL_MODEL_DOWNLOAD_RE =
  /\b(?:from_pretrained|hf_hub_download|snapshot_download|ollama\s+pull)\s*\(([^)]*)\)|["'`](https?:\/\/huggingface\.co\/[^\s"'`]+|[^\s"'`]+\.(?:gguf|safetensors|onnx|bin|pt|pth))["'`]/i;

const PROVENANCE_PIN_RE =
  /\b(?:revision\s*=|commit_hash|sha256|checksum|digest|etag|@sha256:|[a-f0-9]{40})\b/i;

const AI_CONTEXT_RE =
  /\b(?:openai|anthropic|bedrock|vertex|langchain|spring\.ai|@ai-sdk|generateText|streamText|ChatClient|ChatModel|chat\.completions|messages\.create|invoke_model|generate_content|llm|model_id|modelId|system_prompt|ai_system)\b/i;

export function isAiManifestFile(relPath) {
  return AI_MANIFEST_RE.test(relPath);
}

export function inferProviderFromModel(modelId) {
  const m = String(modelId || '').toLowerCase();
  if (m.startsWith('gpt-') || /^o[134](?:-|$)/.test(m) || m.startsWith('text-embedding')) return 'OpenAI';
  if (m.startsWith('claude') || m.includes('anthropic.')) return 'Anthropic';
  if (m.startsWith('gemini') || m.startsWith('palm') || m.startsWith('imagen')) return 'Google';
  if (m.startsWith('amazon.') || m.startsWith('meta.') || m.includes('bedrock')) return 'AWS Bedrock';
  if (m.startsWith('mistral') || m.startsWith('mixtral')) return 'Mistral AI';
  if (m.startsWith('command-')) return 'Cohere';
  if (m.startsWith('llama') || m.includes('huggingface')) return 'Meta / Open Weights';
  return 'External AI Provider';
}

export function isModelPinned(modelId) {
  const raw = String(modelId || '').trim();
  const lower = raw.toLowerCase();
  if (!raw) return true;
  if (lower.endsWith(':latest') || lower.endsWith('-latest')) return false;
  if (FLOATING_MODEL_SET.has(lower)) return false;
  if (PINNED_MODEL_SUFFIX_RE.test(raw)) return true;
  return true;
}

export function scanEuAiActRules(relPath, content, opts = {}) {
  const ext = getExtension(relPath);
  const base = getBasename(relPath).toLowerCase();
  const isCode = CODE_EXTS.has(ext);
  const isConfig = CONFIG_EXTS.has(ext);
  const isManifest = isAiManifestFile(relPath);
  const findings = [];
  const discoveredModels = [];

  if (!isCode && !isConfig && !isManifest) {
    return { findings, discoveredModels, riskSignals: { prohibited: false, highRisk: false, limitedRisk: false } };
  }

  const lines = content.split('\n');
  const allowModels = new Set((opts.allowModels || []).map((m) => String(m).toLowerCase()));
  const requiredFields = Array.isArray(opts.requiredManifestFields) && opts.requiredManifestFields.length > 0
    ? opts.requiredManifestFields
    : ['intended_use', 'risk_tier', 'human_oversight', 'training_data_summary', 'provider_version'];

  const fileHasDisclosure = ART50_DISCLOSURE_RE.test(content);
  const fileHasOversight = OVERSIGHT_CONTROL_RE.test(content);
  const fileHasAiContext = isManifest || AI_CONTEXT_RE.test(content);

  const riskSignals = {
    prohibited: false,
    highRisk: false,
    limitedRisk: false,
  };

  let reportedArt50 = false;
  let reportedAnnex3 = false;

  // AIA-003: Check AI governance manifests for required GPAI / Annex IV fields
  if (isManifest) {
    const missingFields = [];
    for (const field of requiredFields) {
      const camel = field.replace(/_([a-z])/g, (_, ch) => ch.toUpperCase());
      const kebab = field.replace(/_/g, '-');
      const altCheck =
        field === 'training_data_summary'
          ? /\b(?:training_data_summary|trainingDataSummary|data_governance|dataGovernance|training_summary)\b/i
          : new RegExp(`\\b(?:${field}|${camel}|${kebab})\\b`, 'i');
      if (!altCheck.test(content)) {
        missingFields.push(field);
      }
    }
    if (missingFields.length > 0 && !parseInlineSuppression(lines, 0, 'AIA-003')) {
      findings.push(
        createFinding(RULE_MAP.get('AIA-003'), {
          file: relPath,
          line: 1,
          column: 1,
          message: `AI manifest '${base}' is missing required EU AI Act Art. 53 / Annex IV field(s): ${missingFields.join(', ')}.`,
          evidence: `Missing fields: ${missingFields.join(', ')}`,
          metadata: { missingFields },
        }),
      );
    }
  }

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const lineNo = i + 1;
    const trimmed = line.trim();
    if (!trimmed || isCommentLine(line, ext) || isRegexDefinitionLine(line)) continue;

    // AIA-001: EU AI Act Art. 5 prohibited practice markers
    if (!PROHIBITED_EXEMPTION_RE.test(line)) {
      for (const item of PROHIBITED_PATTERNS) {
        const match = line.match(item.pattern);
        if (match && !parseInlineSuppression(lines, i, 'AIA-001')) {
          riskSignals.prohibited = true;
          findings.push(
            createFinding(RULE_MAP.get('AIA-001'), {
              file: relPath,
              line: lineNo,
              column: Math.max(1, (match.index ?? 0) + 1),
              message: `Prohibited EU AI Act Art. 5 practice indicator '${item.label}' ('${match[0]}') detected.`,
              evidence: trimmed,
              metadata: { practice: item.label },
            }),
          );
          break;
        }
      }
    }

    // AIA-002: Art. 50 transparency / disclosure metadata for chatbots & synthetic content
    if (!reportedArt50 && fileHasAiContext && ART50_SURFACE_RE.test(line)) {
      riskSignals.limitedRisk = true;
      if (!fileHasDisclosure && !parseInlineSuppression(lines, i, 'AIA-002')) {
        const m = line.match(ART50_SURFACE_RE);
        findings.push(
          createFinding(RULE_MAP.get('AIA-002'), {
            file: relPath,
            line: lineNo,
            column: Math.max(1, (m?.index ?? 0) + 1),
            message: `AI interactive/synthetic surface ('${m ? m[0] : 'ai-surface'}') lacks EU AI Act Art. 50 disclosure metadata (X-AI-Generated / ai_disclosure / c2pa).`,
            evidence: trimmed,
          }),
        );
        reportedArt50 = true;
      }
    }

    // AIA-004: Annex III high-risk domains missing human oversight / risk assessment
    if (!reportedAnnex3 && fileHasAiContext) {
      for (const item of ANNEX_III_PATTERNS) {
        const match = line.match(item.pattern);
        if (match) {
          riskSignals.highRisk = true;
          if (!fileHasOversight && !parseInlineSuppression(lines, i, 'AIA-004')) {
            findings.push(
              createFinding(RULE_MAP.get('AIA-004'), {
                file: relPath,
                line: lineNo,
                column: Math.max(1, (match.index ?? 0) + 1),
                message: `High-risk EU AI Act Annex III domain (${item.domain}: '${match[0]}') lacks human-oversight or risk-assessment control.`,
                evidence: trimmed,
                metadata: { domain: item.domain },
              }),
            );
            reportedAnnex3 = true;
          }
          break;
        }
      }
    }

    // AIA-007 & AI-BOM model discovery: model assignments
    MODEL_ASSIGN_RE.lastIndex = 0;
    let modelMatch;
    while ((modelMatch = MODEL_ASSIGN_RE.exec(line)) !== null) {
      const modelId = modelMatch[1].trim();
      if (!modelId || modelId.length < 2) continue;
      // Ignore obvious non-AI variable placeholders or generic DB model names
      if (/^(?:user|order|item|product|table|schema|default|string|number|object|true|false|null)$/i.test(modelId)) {
        continue;
      }
      const lower = modelId.toLowerCase();
      const looksLikeAiModel =
        FLOATING_MODEL_SET.has(lower) ||
        /^(?:gpt-|o[134](?:-|$)|claude|gemini|mistral|mixtral|llama|command-|amazon\.|anthropic\.|meta\.|cohere\.|qwen|deepseek|phi-|text-embedding|dall-e|whisper)/i.test(modelId) ||
        lower.endsWith(':latest') ||
        lower.endsWith('-latest') ||
        isManifest;

      if (!looksLikeAiModel) continue;

      const pinned = isModelPinned(modelId);
      discoveredModels.push({
        modelId,
        provider: inferProviderFromModel(modelId),
        pinned,
        file: relPath,
        line: lineNo,
      });

      if (!pinned && !allowModels.has(lower) && !parseInlineSuppression(lines, i, 'AIA-007')) {
        findings.push(
          createFinding(RULE_MAP.get('AIA-007'), {
            file: relPath,
            line: lineNo,
            column: Math.max(1, modelMatch.index + 1),
            message: `Unpinned floating model alias '${modelId}' detected; pin to an immutable dated version or digest for AI-BOM reproducibility.`,
            evidence: trimmed,
            metadata: { modelId, provider: inferProviderFromModel(modelId) },
          }),
        );
      }
    }

    // AIA-014: External model weight downloads / references without revision or SHA-256 provenance
    const weightMatch = line.match(EXTERNAL_MODEL_DOWNLOAD_RE);
    if (weightMatch) {
      const contextWindow = lines.slice(i, Math.min(lines.length, i + 4)).join('\n');
      const refName = (weightMatch[1] || weightMatch[2] || '').trim().replace(/^["'`]|["'`]$/g, '');
      const hasPin = PROVENANCE_PIN_RE.test(contextWindow);
      if (refName) {
        discoveredModels.push({
          modelId: refName.slice(0, 80),
          provider: /huggingface/i.test(line) ? 'Hugging Face' : 'External Weights',
          pinned: hasPin,
          file: relPath,
          line: lineNo,
        });
      }
      if (!hasPin && !parseInlineSuppression(lines, i, 'AIA-014')) {
        findings.push(
          createFinding(RULE_MAP.get('AIA-014'), {
            file: relPath,
            line: lineNo,
            column: Math.max(1, (weightMatch.index ?? 0) + 1),
            message: 'External AI model artifact/download lacks pinned commit revision or SHA-256 provenance digest.',
            evidence: trimmed,
          }),
        );
      }
    }
  }

  return { findings, discoveredModels, riskSignals };
}
