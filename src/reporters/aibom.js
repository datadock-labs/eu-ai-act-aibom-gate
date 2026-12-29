import { TOOL_NAME, TOOL_VERSION } from '../core/engine.js';
import { canonicalStringify, deterministicUuidFromHex, sha256Hex } from '../core/utils.js';

export function formatAiBom(report, options = {}) {
  const project = report.project || { name: 'ai-project', version: '1.0.0' };
  const aibom = report.aibom || { models: [], sdks: [], manifests: [] };
  const timestamp = options.timestamp || '2026-01-01T00:00:00.000Z';

  const modelMap = new Map();
  for (const m of aibom.models || []) {
    if (!modelMap.has(m.modelId)) {
      modelMap.set(m.modelId, {
        modelId: m.modelId,
        provider: m.provider || 'External AI Provider',
        pinned: Boolean(m.pinned),
        locations: [`${m.file}:${m.line}`],
      });
    } else {
      const entry = modelMap.get(m.modelId);
      const loc = `${m.file}:${m.line}`;
      if (!entry.locations.includes(loc)) entry.locations.push(loc);
    }
  }

  const modelComponents = [...modelMap.values()]
    .sort((a, b) => a.modelId.localeCompare(b.modelId))
    .map((m) => {
      const bomRef = `ai-model:${m.modelId}`;
      return {
        type: 'machine-learning-model',
        'bom-ref': bomRef,
        name: m.modelId,
        version: m.pinned ? m.modelId : 'unpinned-floating',
        supplier: { name: m.provider },
        modelCard: {
          modelParameters: {
            approach: { type: 'supervised' },
            task: 'generative-ai',
          },
          quantitativeAnalysis: {
            performanceMetrics: [],
          },
          considerations: {
            useCases: [],
            ethicalConsiderations: [
              {
                name: 'EU AI Act Risk Tier',
                mitigationStrategy: report.riskTier || 'minimal-risk',
              },
            ],
          },
        },
        properties: [
          { name: 'datadock:provider', value: m.provider },
          { name: 'datadock:pinned', value: String(m.pinned) },
          { name: 'datadock:locations', value: m.locations.sort().join(', ') },
          { name: 'eu.ai_act.risk_tier', value: report.riskTier || 'minimal-risk' },
        ],
      };
    });

  const sdkComponents = (aibom.sdks || [])
    .slice()
    .sort((a, b) => String(a.name).localeCompare(String(b.name)))
    .map((sdk) => ({
      type: 'library',
      'bom-ref': `ai-sdk:${sdk.name}@${sdk.version || 'detected'}`,
      name: sdk.name,
      version: sdk.version || 'detected-in-source',
      supplier: { name: sdk.provider || 'AI SDK Vendor' },
      properties: [
        { name: 'datadock:component-role', value: 'llm-sdk' },
        { name: 'datadock:files', value: (sdk.files || []).join(', ') },
      ],
    }));

  const components = [...modelComponents, ...sdkComponents];
  const canonicalPayload = canonicalStringify({
    project,
    riskTier: report.riskTier || 'minimal-risk',
    components,
    manifests: aibom.manifests || [],
  });
  const digest = sha256Hex(canonicalPayload);
  const serialNumber = `urn:uuid:${deterministicUuidFromHex(digest)}`;

  const rootRef = `root:${project.name || 'ai-project'}`;
  const doc = {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber,
    version: 1,
    metadata: {
      timestamp,
      tools: {
        components: [
          {
            type: 'application',
            author: 'DataDock Labs',
            name: `@datadock-labs/${TOOL_NAME}`,
            version: TOOL_VERSION,
          },
        ],
      },
      component: {
        type: 'application',
        'bom-ref': rootRef,
        name: project.name || 'ai-project',
        version: project.version || '1.0.0',
        hashes: [{ alg: 'SHA-256', content: digest }],
      },
      properties: [
        { name: 'eu.ai_act.regulation', value: 'Regulation (EU) 2024/1689' },
        { name: 'eu.ai_act.risk_tier', value: report.riskTier || 'minimal-risk' },
        { name: 'datadock:manifests-found', value: String((aibom.manifests || []).length) },
        { name: 'datadock:external-egress', value: 'false' },
        { name: 'datadock:pii-collected', value: 'false' },
        { name: 'datadock:aibom-sha256', value: digest },
      ],
    },
    components,
    dependencies: [
      {
        ref: rootRef,
        dependsOn: components.map((c) => c['bom-ref']),
      },
    ],
  };

  return `${JSON.stringify(doc, null, 2)}\n`;
}
