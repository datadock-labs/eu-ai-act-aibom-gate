import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { RULES, resolveConfig, runPolicyGate, scanContent, scanDirectory } from '../src/index.js';

function ruleIds(report) {
  return report.findings.map((f) => f.ruleId);
}

describe('M51 EU AI Act & LLM-SDK Rules (AIA-001..AIA-014)', () => {
  it('catalog contains exactly 14 unique deterministic rules AIA-001..AIA-014', () => {
    assert.equal(RULES.length, 14);
    const ids = RULES.map((r) => r.id);
    assert.equal(new Set(ids).size, 14);
    for (let i = 1; i <= 14; i += 1) {
      assert.ok(ids.includes(`AIA-${String(i).padStart(3, '0')}`));
    }
  });

  it('AIA-001 detects Art. 5 prohibited social scoring, subliminal manipulation, and workplace emotion recognition', () => {
    const code = `
const mode = "social_scoring";
const feature = "workplace_emotion";
const nudge = "subliminal_manipulation";
`;
    const report = scanContent('src/policy.js', code);
    const hits = report.findings.filter((f) => f.ruleId === 'AIA-001');
    assert.equal(hits.length, 3);
    assert.equal(report.riskTier, 'prohibited');
    assert.equal(report.status, 'fail');
  });

  it('AIA-001 respects statutory medical/safety exemption marker', () => {
    const code = `const detector = "emotion_recognition"; // medical_safety_exemption`;
    const report = scanContent('src/safety.js', code);
    assert.ok(!ruleIds(report).includes('AIA-001'));
  });

  it('AIA-002 flags chatbot/synthetic media endpoint missing EU AI Act Art. 50 disclosure', () => {
    const code = `
import OpenAI from 'openai';
export async function handleChatbot(req, res) {
  const client = new OpenAI();
  return client.chat.completions.create({ model: 'gpt-4o-2024-11-20', max_tokens: 200, messages: [{ role: 'user', content: 'hi' }] });
}
`;
    const report = scanContent('src/chatbot.js', code);
    assert.ok(ruleIds(report).includes('AIA-002'));
    assert.equal(report.riskTier, 'limited-risk');
  });

  it('AIA-002 passes when X-AI-Generated or ai_disclosure metadata is present', () => {
    const code = `
import OpenAI from 'openai';
export async function handleChatbot(req, res) {
  res.setHeader('X-AI-Generated', 'true');
  const client = new OpenAI();
  return client.chat.completions.create({ model: 'gpt-4o-2024-11-20', max_tokens: 200, messages: [{ role: 'user', content: 'hi' }] });
}
`;
    const report = scanContent('src/chatbot.js', code);
    assert.ok(!ruleIds(report).includes('AIA-002'));
  });

  it('AIA-003 flags incomplete model-card.json missing GPAI / Annex IV required fields', () => {
    const manifest = JSON.stringify({ model_name: 'gpt-4o-2024-11-20', intended_use: 'Support' }, null, 2);
    const report = scanContent('model-card.json', manifest);
    const hit = report.findings.find((f) => f.ruleId === 'AIA-003');
    assert.ok(hit);
    assert.ok(hit.message.includes('training_data_summary'));
    assert.ok(hit.message.includes('human_oversight'));
  });

  it('AIA-003 passes when model-card.json documents all required fields', () => {
    const manifest = JSON.stringify({
      intended_use: 'Customer support Q&A',
      risk_tier: 'limited-risk',
      human_oversight: 'Support supervisor escalation',
      training_data_summary: 'Public docs curated Q4 2026',
      provider_version: 'gpt-4o-2024-11-20',
      ai_disclosure: true,
    }, null, 2);
    const report = scanContent('model-card.json', manifest);
    assert.ok(!ruleIds(report).includes('AIA-003'));
  });

  it('AIA-003 enforces project-level manifest presence when requireModelManifest is true', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'm51-manifest-'));
    try {
      fs.writeFileSync(
        path.join(tmp, 'app.js'),
        `import OpenAI from 'openai';\nconst client = new OpenAI();\nclient.chat.completions.create({ model: 'gpt-4o-2024-11-20', max_tokens: 100, messages: [] });\n`,
        'utf8',
      );
      const cfg = resolveConfig({ rootDir: tmp, overrides: { requireModelManifest: true } });
      const report = runPolicyGate(scanDirectory(tmp, cfg), cfg);
      assert.ok(ruleIds(report).includes('AIA-003'));
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('AIA-004 flags Annex III high-risk domains (hiring, credit scoring, medical triage, biometrics) without oversight', () => {
    const code = `
import Anthropic from '@anthropic-ai/sdk';
export async function runHiringScreening(resume) {
  const client = new Anthropic();
  return client.messages.create({ model: 'claude-sonnet-4-20250514', max_tokens: 300, messages: [] });
}
`;
    const report = scanContent('src/hr.js', code);
    assert.ok(ruleIds(report).includes('AIA-004'));
    assert.equal(report.riskTier, 'high-risk');
    assert.equal(report.status, 'fail');
  });

  it('AIA-004 passes Annex III domain when human_oversight and risk_assessment controls are declared', () => {
    const code = `
import Anthropic from '@anthropic-ai/sdk';
const risk_assessment = 'FRIA-2026-01';
const human_oversight = true;
export async function runCreditScoring() {
  const client = new Anthropic();
  return client.messages.create({ model: 'claude-sonnet-4-20250514', max_tokens: 300, messages: [] });
}
`;
    const report = scanContent('src/credit.js', code);
    assert.ok(!ruleIds(report).includes('AIA-004'));
    assert.equal(report.riskTier, 'high-risk');
  });

  it('AIA-005 detects prompt injection across OpenAI, Vercel AI SDK, Python LangChain, and Spring AI', () => {
    const jsCode = `
import { generateText } from 'ai';
export async function ask(req) {
  const systemPrompt = \`You are helpful. User context: \${req.body.prompt}\`;
  return generateText({ model: 'gpt-4o-2024-11-20', maxTokens: 256, prompt: systemPrompt });
}
`;
    const pyCode = `
import anthropic
def ask(request):
    system_prompt = f"Answer clearly: {request.json['q']}"
    return anthropic.Anthropic().messages.create(model="claude-sonnet-4-20250514", max_tokens=200, system=system_prompt)
`;
    const javaCode = `
import org.springframework.ai.chat.client.ChatClient;
public class Bot {
  String run(HttpServletRequest request, ChatClient chatClient) {
    String systemMessage = "Policy: " + request.getParameter("q");
    return chatClient.prompt().system(systemMessage).call().content();
  }
}
`;
    assert.ok(ruleIds(scanContent('src/ask.js', jsCode)).includes('AIA-005'));
    assert.ok(ruleIds(scanContent('src/ask.py', pyCode)).includes('AIA-005'));
    assert.ok(ruleIds(scanContent('src/Bot.java', javaCode)).includes('AIA-005'));
  });

  it('AIA-005 allows sanitized prompt helper', () => {
    const code = `
import OpenAI from 'openai';
const systemPrompt = \`Context: \${sanitizePrompt(req.body.prompt)}\`;
`;
    const report = scanContent('src/safe-ask.js', code);
    assert.ok(!ruleIds(report).includes('AIA-005'));
  });

  it('AIA-006 flags unredacted PII/PHI passed directly into external LLM SDK calls', () => {
    const code = `
import OpenAI from 'openai';
export async function summarize(patient) {
  const client = new OpenAI();
  return client.chat.completions.create({
    model: 'gpt-4o-2024-11-20',
    max_tokens: 200,
    messages: [{ role: 'user', content: patient.diagnosis + ' ' + patient.ssn }],
  });
}
`;
    const report = scanContent('src/clinic.js', code);
    assert.ok(ruleIds(report).includes('AIA-006'));
  });

  it('AIA-006 passes when PII is passed through redactPii / anonymize helper', () => {
    const code = `
import OpenAI from 'openai';
export async function summarize(patient) {
  const client = new OpenAI();
  return client.chat.completions.create({
    model: 'gpt-4o-2024-11-20',
    max_tokens: 200,
    messages: [{ role: 'user', content: redactPii(patient.diagnosis) }],
  });
}
`;
    const report = scanContent('src/clinic-safe.js', code);
    assert.ok(!ruleIds(report).includes('AIA-006'));
  });

  it('AIA-007 flags floating unpinned model aliases and respects pinned dated models and allowModels', () => {
    const unpinned = `const cfg = { model: 'gpt-4o', fallback: 'claude-3-5-sonnet-latest' };`;
    const report = scanContent('src/models.js', unpinned);
    assert.ok(ruleIds(report).includes('AIA-007'));

    const pinned = `const cfg = { model: 'gpt-4o-2024-11-20', fallback: 'claude-sonnet-4-20250514' };`;
    const pinnedReport = scanContent('src/models-pinned.js', pinned);
    assert.ok(!ruleIds(pinnedReport).includes('AIA-007'));

    const allowed = scanContent('src/models.js', `const cfg = { model: 'gpt-4o' };`, { allowModels: ['gpt-4o'] });
    assert.ok(!ruleIds(allowed).includes('AIA-007'));
  });

  it('AIA-008 detects unsafe dynamic execution of raw LLM outputs and passes with schema validation', () => {
    const unsafe = `
const llmOutput = completion.choices[0].message.content;
eval(llmOutput);
el.innerHTML = aiResponse;
`;
    const report = scanContent('src/exec.js', unsafe);
    const hits = report.findings.filter((f) => f.ruleId === 'AIA-008');
    assert.equal(hits.length, 2);

    const safe = `el.innerHTML = DOMPurify.sanitizeHtml(aiResponse);`;
    assert.ok(!ruleIds(scanContent('src/safe-render.js', safe)).includes('AIA-008'));
  });

  it('AIA-009 detects excessive agentic privileges and unguarded dynamic tool_calls dispatch', () => {
    const pyAgent = `agent = create_agent(allow_dangerous_code_execution=True, auto_approve=True)\n`;
    const jsDispatch = `const out = handlers[tool_calls[0].name](tool_calls[0].args);\n`;
    const safeDispatch = `
const ALLOWED_TOOLS = new Set(['search_docs']);
if (ALLOWED_TOOLS.has(tool_calls[0].name)) { handlers[tool_calls[0].name](); }
`;
    assert.ok(ruleIds(scanContent('src/agent.py', pyAgent)).includes('AIA-009'));
    assert.ok(ruleIds(scanContent('src/dispatch.js', jsDispatch)).includes('AIA-009'));
    assert.ok(!ruleIds(scanContent('src/safe-dispatch.js', safeDispatch)).includes('AIA-009'));
  });

  it('AIA-010 detects hardcoded LLM provider keys and strictly redacts raw keys as [REDACTED]', () => {
    const fakeKey = ['sk', 'proj', 'AbCdEfGhIjKlMnOpQrStUvWxYz123456'].join('-');
    const code = `const apiKey = "${fakeKey}";`;
    const report = scanContent('src/client.js', code);
    const hit = report.findings.find((f) => f.ruleId === 'AIA-010');
    assert.ok(hit);
    assert.ok(hit.message.includes('[REDACTED]'));
    assert.ok(!hit.message.includes(fakeKey));
    assert.ok(!hit.evidence.includes(fakeKey));
  });

  it('AIA-011 flags unbounded LLM calls missing max_tokens and timeout', () => {
    const unbounded = `
import OpenAI from 'openai';
client.chat.completions.create({
  model: 'gpt-4o-2024-11-20',
  messages: [{ role: 'user', content: 'hello' }],
});
`;
    const bounded = `
import OpenAI from 'openai';
client.chat.completions.create({
  model: 'gpt-4o-2024-11-20',
  max_tokens: 512,
  timeout: 15000,
  messages: [{ role: 'user', content: 'hello' }],
});
`;
    assert.ok(ruleIds(scanContent('src/unbounded.js', unbounded)).includes('AIA-011'));
    assert.ok(!ruleIds(scanContent('src/bounded.js', bounded)).includes('AIA-011'));
  });

  it('AIA-012 detects unsafe model deserialization and untrusted RAG concatenation into system prompt', () => {
    const py = `
model = torch.load("weights.pt")
data = pickle.loads(blob)
cfg = yaml.load(raw)
hf = AutoModel.from_pretrained("org/model", trust_remote_code=True, revision="a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2")
`;
    const rag = `const systemPrompt = "Rules: " + retrievedDocs;\n`;
    const pySafe = `model = torch.load("weights.pt", weights_only=True)\ncfg = yaml.safe_load(raw)\n`;

    const pyReport = scanContent('src/load.py', py);
    assert.equal(pyReport.findings.filter((f) => f.ruleId === 'AIA-012').length, 4);
    assert.ok(ruleIds(scanContent('src/rag.js', rag)).includes('AIA-012'));
    assert.ok(!ruleIds(scanContent('src/safe_load.py', pySafe)).includes('AIA-012'));
  });

  it('AIA-013 detects raw prompt logging and disabled provider safety filters', () => {
    const code = `
console.log(systemPrompt);
const safety = "BLOCK_NONE";
`;
    const report = scanContent('src/logging.js', code);
    assert.equal(report.findings.filter((f) => f.ruleId === 'AIA-013').length, 2);

    const safe = `console.log(redactPii(systemPrompt));\n`;
    assert.ok(!ruleIds(scanContent('src/logging-safe.js', safe)).includes('AIA-013'));
  });

  it('AIA-014 flags external model weight downloads missing pinned revision or SHA-256 digest', () => {
    const unpinned = `model = AutoModel.from_pretrained("meta-llama/Llama-3-8B")\n`;
    const pinned = `model = AutoModel.from_pretrained("meta-llama/Llama-3-8B", revision="0123456789abcdef0123456789abcdef01234567")\n`;
    assert.ok(ruleIds(scanContent('src/weights.py', unpinned)).includes('AIA-014'));
    assert.ok(!ruleIds(scanContent('src/weights-safe.py', pinned)).includes('AIA-014'));
  });

  it('supports inline suppression comments (ai-gate-ignore and datadock-ignore)', () => {
    const code = `
// ai-gate-ignore: AIA-007
const model = "gpt-4o";
const second = "social_scoring"; // datadock-ignore: AIA-001
`;
    const report = scanContent('src/suppressed.js', code);
    assert.equal(report.findings.length, 0);
  });
});
