import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { runAction } from '../bin/action-entry.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');
const CLI_PATH = path.join(REPO_ROOT, 'bin', 'cli.mjs');

function runCli(args, cwd = REPO_ROOT) {
  try {
    const stdout = execFileSync(process.execPath, [CLI_PATH, ...args], {
      cwd,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    return { exitCode: 0, stdout, stderr: '' };
  } catch (err) {
    return {
      exitCode: err.status ?? 1,
      stdout: err.stdout ? err.stdout.toString('utf8') : '',
      stderr: err.stderr ? err.stderr.toString('utf8') : '',
    };
  }
}

describe('M51 CLI & GitHub Action E2E', () => {
  it('CLI rules --json prints all 14 rules and exits 0', () => {
    const res = runCli(['rules', '--json']);
    assert.equal(res.exitCode, 0);
    const rules = JSON.parse(res.stdout);
    assert.equal(rules.length, 14);
    assert.equal(rules[0].id, 'AIA-001');
  });

  it('CLI --help and --version exit 0 with expected text', () => {
    const help = runCli(['--help']);
    assert.equal(help.exitCode, 0);
    assert.ok(help.stdout.includes('eu-ai-act-aibom-gate'));
    const ver = runCli(['--version']);
    assert.equal(ver.exitCode, 0);
    assert.equal(ver.stdout.trim(), '1.0.0');
  });

  it('CLI scan passes clean directory with exit 0 and writes AI-BOM, SARIF, CSV, JSON files', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'm51-cli-pass-'));
    try {
      fs.writeFileSync(
        path.join(tmp, 'safe.js'),
        `import OpenAI from 'openai';\nconst client = new OpenAI();\nexport async function run() { return client.chat.completions.create({ model: 'gpt-4o-2024-11-20', max_tokens: 200, messages: [{ role: 'user', content: 'ping' }] }); }\n`,
        'utf8',
      );
      const aibom = path.join(tmp, 'out', 'aibom.cdx.json');
      const sarif = path.join(tmp, 'out', 'res.sarif');
      const csv = path.join(tmp, 'out', 'res.csv');
      const jsonFile = path.join(tmp, 'out', 'res.json');

      const res = runCli([
        'scan',
        tmp,
        '--aibom-file',
        aibom,
        '--sarif',
        sarif,
        '--csv',
        csv,
        '--json-file',
        jsonFile,
        '--json',
      ]);
      assert.equal(res.exitCode, 0, res.stderr || res.stdout);
      const report = JSON.parse(res.stdout);
      assert.equal(report.status, 'pass');
      assert.ok(fs.existsSync(aibom));
      assert.ok(fs.existsSync(sarif));
      assert.ok(fs.existsSync(csv));
      assert.ok(fs.existsSync(jsonFile));
      const cdx = JSON.parse(fs.readFileSync(aibom, 'utf8'));
      assert.equal(cdx.specVersion, '1.6');
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('CLI scan fails with exit 1 on AIA errors and honors --disable-rules and --fail-on none', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'm51-cli-fail-'));
    try {
      fs.writeFileSync(path.join(tmp, 'bad.js'), `const feature = "social_scoring";\n`, 'utf8');
      const failRes = runCli(['scan', tmp]);
      assert.equal(failRes.exitCode, 1);

      const disabledRes = runCli(['scan', tmp, '--disable-rules', 'AIA-001']);
      assert.equal(disabledRes.exitCode, 0);

      const noneRes = runCli(['scan', tmp, '--fail-on', 'none']);
      assert.equal(noneRes.exitCode, 0);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('CLI exits 2 on unknown flag or nonexistent path', () => {
    assert.equal(runCli(['--does-not-exist']).exitCode, 2);
    assert.equal(runCli(['scan', path.join(os.tmpdir(), 'm51-definitely-missing-xyz')]).exitCode, 2);
  });

  it('GitHub Action entry writes GITHUB_OUTPUT, GITHUB_STEP_SUMMARY, AI-BOM, and SARIF', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'm51-action-'));
    try {
      fs.writeFileSync(
        path.join(tmp, 'service.js'),
        `import OpenAI from 'openai';\nconst client = new OpenAI();\nclient.chat.completions.create({ model: 'gpt-4o', max_tokens: 128, messages: [] });\n`,
        'utf8',
      );
      const outputFile = path.join(tmp, 'github_output.txt');
      const summaryFile = path.join(tmp, 'github_summary.md');

      const report = runAction({
        GITHUB_WORKSPACE: tmp,
        GITHUB_OUTPUT: outputFile,
        GITHUB_STEP_SUMMARY: summaryFile,
        INPUT_PATH: '.',
        'INPUT_FAIL-ON': 'error',
        'INPUT_AIBOM-FILE': 'artifacts/aibom.cdx.json',
        'INPUT_SARIF-FILE': 'artifacts/results.sarif',
        'INPUT_CSV-FILE': 'artifacts/results.csv',
        'INPUT_JSON-FILE': 'artifacts/results.json',
        'INPUT_WRITE-SUMMARY': 'true',
      });

      assert.equal(report.status, 'pass');
      assert.equal(report.counts.warnings, 1);
      const outText = fs.readFileSync(outputFile, 'utf8');
      assert.ok(outText.includes('status=pass'));
      assert.ok(outText.includes('models-detected=1'));
      assert.ok(outText.includes('aibom-file=artifacts/aibom.cdx.json'));
      assert.ok(outText.includes('sarif-file=artifacts/results.sarif'));
      const summaryText = fs.readFileSync(summaryFile, 'utf8');
      assert.ok(summaryText.includes('EU AI Act, AI-BOM & LLM-SDK Security Gate'));
      assert.ok(fs.existsSync(path.join(tmp, 'artifacts/aibom.cdx.json')));
      assert.ok(fs.existsSync(path.join(tmp, 'artifacts/results.sarif')));
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
