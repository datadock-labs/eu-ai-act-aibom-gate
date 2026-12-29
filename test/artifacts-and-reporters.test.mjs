import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  SARIF_SCHEMA,
  SARIF_VERSION,
  formatAiBom,
  formatCsv,
  formatJson,
  formatMarkdown,
  formatSarif,
  resolveConfig,
  runPolicyGate,
  scanContent,
  scanDirectory,
} from '../src/index.js';

describe('M51 CycloneDX 1.6 AI-BOM & Reporters', () => {
  it('formatAiBom generates deterministic CycloneDX 1.6 JSON with ML models and LLM SDKs', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'm51-aibom-'));
    try {
      fs.writeFileSync(
        path.join(tmp, 'package.json'),
        JSON.stringify({ name: 'acme-ai-service', version: '2.1.0', dependencies: { openai: '^4.70.0', '@anthropic-ai/sdk': '^0.30.0' } }),
        'utf8',
      );
      fs.writeFileSync(
        path.join(tmp, 'chat.js'),
        `import OpenAI from 'openai';\nconst client = new OpenAI();\nclient.chat.completions.create({ model: 'gpt-4o-2024-11-20', max_tokens: 200, messages: [] });\n`,
        'utf8',
      );
      const cfg = resolveConfig({ rootDir: tmp });
      const report = runPolicyGate(scanDirectory(tmp, cfg), cfg);
      const aibomText1 = formatAiBom(report);
      const aibomText2 = formatAiBom(report);
      assert.equal(aibomText1, aibomText2);

      const bom = JSON.parse(aibomText1);
      assert.equal(bom.bomFormat, 'CycloneDX');
      assert.equal(bom.specVersion, '1.6');
      assert.match(bom.serialNumber, /^urn:uuid:/);
      assert.equal(bom.metadata.component.name, 'acme-ai-service');
      assert.ok(bom.components.some((c) => c.type === 'machine-learning-model' && c.name === 'gpt-4o-2024-11-20'));
      assert.ok(bom.components.some((c) => c.type === 'library' && c.name === 'openai'));
      assert.ok(bom.components.some((c) => c.type === 'library' && c.name === '@anthropic-ai/sdk'));
      assert.equal(bom.dependencies[0].dependsOn.length, bom.components.length);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('formatSarif emits valid SARIF 2.1.0 with rules, locations, and zero-egress properties', () => {
    const report = scanContent('src/app.js', `const feature = "social_scoring";\nconst model = "gpt-4o";\n`);
    const sarif = JSON.parse(formatSarif(report));
    assert.equal(sarif.$schema, SARIF_SCHEMA);
    assert.equal(sarif.version, SARIF_VERSION);
    assert.equal(sarif.runs.length, 1);
    assert.equal(sarif.runs[0].properties.externalEgress, false);
    assert.equal(sarif.runs[0].properties.piiCollected, false);
    assert.ok(sarif.runs[0].tool.driver.rules.length === 14);
    assert.ok(sarif.runs[0].results.some((r) => r.ruleId === 'AIA-001'));
    assert.ok(sarif.runs[0].results.some((r) => r.ruleId === 'AIA-007'));
  });

  it('formatJson emits deterministic SHA-256 integrity envelope verified independently', () => {
    const report = scanContent('src/app.js', `const model = "gpt-4o";\n`);
    const parsed = JSON.parse(formatJson(report));
    assert.equal(parsed.integrity.algorithm, 'SHA-256');
    assert.equal(parsed.externalEgress, false);
    assert.equal(parsed.piiCollected, false);
    const { integrity, ...payload } = parsed;
    const expected = crypto.createHash('sha256').update(JSON.stringify(payload)).digest('hex');
    assert.equal(integrity.sha256, expected);
  });

  it('formatCsv emits RFC 4180 CRLF output with CWE-1236 formula neutralization', () => {
    const report = scanContent('src/app.js', `const feature = "social_scoring";\n`);
    report.findings[0].message = '=cmd|"/c calc"!A0';
    const csv = formatCsv(report);
    assert.ok(csv.includes('\r\n'));
    assert.ok(csv.includes("'=cmd|"));
  });

  it('formatMarkdown renders summary metrics table, SHA-256 digest, and findings rows', () => {
    const report = scanContent('src/app.js', `const feature = "social_scoring";\n`);
    const md = formatMarkdown(report);
    assert.ok(md.includes('EU AI Act, AI-BOM & LLM-SDK Security Gate'));
    assert.ok(md.includes('FAIL'));
    assert.ok(md.includes('AIA-001'));
    assert.ok(md.includes(report.summarySha256));
  });

  it('resolveConfig merges .datadock-policy.json and overrides cleanly, throwing ConfigError on invalid values', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'm51-cfg-'));
    try {
      fs.writeFileSync(
        path.join(tmp, '.datadock-policy.json'),
        JSON.stringify({ disableRules: ['AIA-011'], allowModels: ['gpt-4o'], ruleSeverities: { 'AIA-007': 'error' } }),
        'utf8',
      );
      const cfg = resolveConfig({ rootDir: tmp, overrides: { strict: true } });
      assert.deepEqual(cfg.disableRules, ['AIA-011']);
      assert.deepEqual(cfg.allowModels, ['gpt-4o']);
      assert.equal(cfg.ruleSeverities['AIA-007'], 'error');
      assert.equal(cfg.strict, true);

      assert.throws(() => resolveConfig({ rootDir: tmp, overrides: { failOn: 'bogus' } }), /Invalid 'failOn'/);
      assert.throws(() => resolveConfig({ rootDir: tmp, configPath: 'missing.json' }), /Config file not found/);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
