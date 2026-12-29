import path from 'node:path';
import { resolveConfig, shouldFailGate } from './config.js';
import {
  ALL_RULES,
  RULE_MAP,
  RULES,
  isAiManifestFile,
  scanEuAiActRules,
  scanLlmSecurityRules,
} from './rules/index.js';
import { classifyFile } from './scanner.js';
import {
  canonicalStringify,
  createFinding,
  normalizeLineEndings,
  sha256Hex,
  sortFindings,
  toPosixPath,
} from './utils.js';

export const TOOL_NAME = 'eu-ai-act-aibom-gate';
export const TOOL_DISPLAY_NAME = 'EU AI Act, AI-BOM & LLM-SDK Security Gate';
export const TOOL_VERSION = '1.0.0';
export const TOOL_URI = 'https://github.com/datadock-labs/eu-ai-act-aibom-gate';
export const PRIVACY_URI = 'https://datadock-labs.github.io/privacy/github-eu-ai-act-aibom-gate.html';

export { ALL_RULES, RULES };

const AI_PACKAGE_MAP = Object.freeze({
  openai: 'OpenAI',
  '@anthropic-ai/sdk': 'Anthropic',
  '@aws-sdk/client-bedrock-runtime': 'AWS Bedrock',
  '@aws-sdk/client-bedrock': 'AWS Bedrock',
  '@google/generative-ai': 'Google Vertex AI',
  '@google-cloud/vertexai': 'Google Vertex AI',
  langchain: 'LangChain',
  '@langchain/core': 'LangChain',
  '@langchain/openai': 'LangChain',
  '@langchain/anthropic': 'LangChain',
  ai: 'Vercel AI SDK',
  '@ai-sdk/openai': 'Vercel AI SDK',
  '@ai-sdk/anthropic': 'Vercel AI SDK',
  '@ai-sdk/google': 'Vercel AI SDK',
  '@huggingface/inference': 'Hugging Face',
  'cohere-ai': 'Cohere',
  '@mistralai/mistralai': 'Mistral AI',
});

function extractPackageJsonAiSdks(relPath, content) {
  const found = [];
  let pkg;
  try {
    pkg = JSON.parse(content);
  } catch {
    return { projectName: '', projectVersion: '', sdks: found };
  }
  const deps = {
    ...(pkg.dependencies || {}),
    ...(pkg.devDependencies || {}),
    ...(pkg.peerDependencies || {}),
  };
  for (const [depName, depVersion] of Object.entries(deps)) {
    if (Object.prototype.hasOwnProperty.call(AI_PACKAGE_MAP, depName)) {
      found.push({
        name: depName,
        version: String(depVersion || 'unknown'),
        provider: AI_PACKAGE_MAP[depName],
        file: relPath,
      });
    }
  }
  return {
    projectName: typeof pkg.name === 'string' ? pkg.name : '',
    projectVersion: typeof pkg.version === 'string' ? pkg.version : '',
    sdks: found,
  };
}

function deduplicateModels(models) {
  const seen = new Map();
  for (const m of models) {
    const key = `${m.modelId}::${m.file}`;
    if (!seen.has(key)) {
      seen.set(key, m);
    }
  }
  return [...seen.values()].sort(
    (a, b) =>
      String(a.modelId).localeCompare(String(b.modelId)) ||
      String(a.file).localeCompare(String(b.file)) ||
      (a.line || 0) - (b.line || 0),
  );
}

function deduplicateSdks(sdks) {
  const seen = new Map();
  for (const s of sdks) {
    const key = `${s.name}::${s.version || ''}`;
    if (!seen.has(key)) {
      seen.set(key, {
        name: s.name,
        version: s.version || 'detected-in-source',
        provider: s.provider,
        files: [s.file],
      });
    } else {
      const existing = seen.get(key);
      if (!existing.files.includes(s.file)) existing.files.push(s.file);
    }
  }
  return [...seen.values()]
    .map((entry) => ({ ...entry, files: entry.files.sort() }))
    .sort((a, b) => String(a.name).localeCompare(String(b.name)));
}

function applyPolicy(findings, config) {
  const disabled = new Set((config.disableRules || []).map((r) => String(r).toUpperCase()));
  const sevOverrides = config.ruleSeverities || {};
  const out = [];
  for (const f of findings) {
    if (disabled.has(f.ruleId)) continue;
    const override = sevOverrides[f.ruleId];
    if (override === 'off') continue;
    out.push({ ...f, severity: override || f.severity });
  }
  return sortFindings(out);
}

export function runPolicyGate(scanResult, config = {}) {
  const start = Date.now();
  const resolvedConfig = {
    failOn: config.failOn || 'error',
    strict: Boolean(config.strict),
    requireModelManifest: Boolean(config.requireModelManifest),
    allowModels: config.allowModels || [],
    requiredManifestFields: config.requiredManifestFields || [],
    disableRules: config.disableRules || [],
    ruleSeverities: config.ruleSeverities || {},
  };

  const disabled = new Set(resolvedConfig.disableRules.map((r) => String(r).toUpperCase()));
  const rulesEvaluated = RULES
    .filter((r) => !disabled.has(r.id) && resolvedConfig.ruleSeverities[r.id] !== 'off')
    .map((r) => r.id);

  const rawFindings = [];
  const allModels = [];
  const allSdks = [];
  const manifestsFound = [];
  let projectName = scanResult.rootDir ? path.basename(scanResult.rootDir) : 'ai-project';
  let projectVersion = '1.0.0';
  let filesScanned = 0;

  let prohibitedDetected = false;
  let highRiskDetected = false;
  let limitedRiskDetected = false;

  for (const file of scanResult.files || []) {
    if (file.isBinary || file.skippedLarge || !file.kind || file.kind === 'ignore') continue;

    if (file.kind === 'package-manifest') {
      const pkgInfo = extractPackageJsonAiSdks(file.path, file.content);
      if (pkgInfo.projectName && !file.path.includes('/')) {
        projectName = pkgInfo.projectName;
        projectVersion = pkgInfo.projectVersion || projectVersion;
      }
      allSdks.push(...pkgInfo.sdks);
      continue;
    }

    filesScanned += 1;
    if (file.kind === 'ai-manifest' || isAiManifestFile(file.path)) {
      manifestsFound.push(file.path);
    }

    const euRes = scanEuAiActRules(file.path, file.content, {
      allowModels: resolvedConfig.allowModels,
      requiredManifestFields: resolvedConfig.requiredManifestFields,
    });
    rawFindings.push(...euRes.findings);
    allModels.push(...euRes.discoveredModels);
    if (euRes.riskSignals.prohibited) prohibitedDetected = true;
    if (euRes.riskSignals.highRisk) highRiskDetected = true;
    if (euRes.riskSignals.limitedRisk) limitedRiskDetected = true;

    const llmRes = scanLlmSecurityRules(file.path, file.content);
    rawFindings.push(...llmRes.findings);
    allSdks.push(...llmRes.discoveredSdks);
  }

  const models = deduplicateModels(allModels);
  const sdks = deduplicateSdks(allSdks);

  // Project-level AIA-003 check when requireModelManifest is enabled and LLM SDKs/models exist
  if (
    resolvedConfig.requireModelManifest &&
    manifestsFound.length === 0 &&
    (models.length > 0 || sdks.length > 0)
  ) {
    rawFindings.push(
      createFinding(RULE_MAP.get('AIA-003'), {
        file: '.',
        line: 1,
        column: 1,
        message: 'LLM SDKs/models detected but no EU AI Act governance manifest (model-card.json or ai-system.yaml) was found.',
        evidence: `Detected ${models.length} model(s), ${sdks.length} AI SDK(s), 0 manifests`,
      }),
    );
  }

  const findings = applyPolicy(rawFindings, resolvedConfig);

  let errors = 0;
  let warnings = 0;
  let notes = 0;
  let euAiActFindings = 0;
  let llmSecurityFindings = 0;
  let aibomFindings = 0;

  for (const f of findings) {
    if (f.severity === 'error') errors += 1;
    else if (f.severity === 'warning') warnings += 1;
    else notes += 1;

    if (f.family === 'eu-ai-act') euAiActFindings += 1;
    else if (f.family === 'llm-security') llmSecurityFindings += 1;
    else aibomFindings += 1;
  }

  const riskTier = prohibitedDetected
    ? 'prohibited'
    : highRiskDetected
      ? 'high-risk'
      : limitedRiskDetected
        ? 'limited-risk'
        : 'minimal-risk';

  const failed = shouldFailGate({
    errors,
    warnings,
    failOn: resolvedConfig.failOn,
    strict: resolvedConfig.strict,
  });

  const uniqueModelNames = [...new Set(models.map((m) => m.modelId))];
  const counts = {
    filesScanned,
    modelsDetected: uniqueModelNames.length,
    sdksDetected: sdks.length,
    manifestsFound: manifestsFound.length,
    euAiActFindings,
    llmSecurityFindings,
    aibomFindings,
    errors,
    warnings,
    notes,
    total: findings.length,
  };

  const summarySha256 = sha256Hex(
    canonicalStringify({
      tool: TOOL_NAME,
      version: TOOL_VERSION,
      status: failed ? 'fail' : 'pass',
      riskTier,
      counts,
      findings: findings.map((f) => ({
        ruleId: f.ruleId,
        severity: f.severity,
        file: f.file,
        line: f.line,
        message: f.message,
      })),
    }),
  );

  return {
    tool: {
      name: TOOL_NAME,
      displayName: TOOL_DISPLAY_NAME,
      version: TOOL_VERSION,
      informationUri: TOOL_URI,
      privacyUri: PRIVACY_URI,
    },
    project: {
      name: projectName,
      version: projectVersion,
    },
    status: failed ? 'fail' : 'pass',
    failed,
    riskTier,
    failOn: resolvedConfig.failOn,
    strict: resolvedConfig.strict,
    externalEgress: false,
    piiCollected: false,
    rulesEvaluated,
    counts,
    aibom: {
      models,
      sdks,
      manifests: manifestsFound.sort(),
    },
    summarySha256,
    durationMs: Date.now() - start,
    findings,
  };
}

export function scanContent(relPathOrContent, maybeContent, options = {}) {
  let relPath = relPathOrContent;
  let content = maybeContent;
  let opts = options;

  if (typeof maybeContent !== 'string') {
    opts = maybeContent && typeof maybeContent === 'object' ? maybeContent : {};
    relPath = opts.filePath || opts.file || 'input.js';
    content = String(relPathOrContent ?? '');
  }

  const config = resolveConfig({
    rootDir: opts.rootDir || process.cwd(),
    configPath: opts.configPath || '',
    overrides: opts.overrides || opts,
  });

  const posixRel = toPosixPath(relPath || 'input.js');
  const normalized = normalizeLineEndings(content);
  const kind = classifyFile(posixRel);

  return runPolicyGate(
    {
      mode: 'scan',
      rootDir: opts.rootDir || process.cwd(),
      files: [
        {
          path: posixRel,
          content: normalized,
          kind: kind === 'ignore' ? 'auditable' : kind,
          isBinary: false,
          skippedLarge: false,
        },
      ],
    },
    config,
  );
}

export function listRules({ family = '' } = {}) {
  const filter = String(family || '').trim().toLowerCase();
  const rules = filter ? RULES.filter((r) => r.family === filter) : RULES;
  return {
    tool: TOOL_NAME,
    version: TOOL_VERSION,
    externalEgress: false,
    total: rules.length,
    rules: rules.map((r) => ({ ...r })),
  };
}
