// A made-up helpdesk adopts ai-control with nothing but its own configuration:
//   its admin service = the server package + its features, settings and audit act;
//   its assistant     = the client package (polling its admin service) + the guards it lists, its own classifier.
// The whole path runs for real over HTTP: change → the next poll → the next question is refused.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createControlServer, deniedTopicsKind, Ledger, PolicyStore, settingsKind, switchesKind } from '@dqa-ai-solutions/ai-gov-runtime/server';
import { PolicyClient } from '@dqa-ai-solutions/ai-gov-runtime/client';
import {
  createPipeline, deniedTopicsGuard, injectionGuard, inputHygieneGuard, maskGuard, outputSafetyGuard, stopGuard,
} from '@dqa-ai-solutions/ai-gov-runtime/guards';
import type { DeniedTopic } from '@dqa-ai-solutions/ai-gov-runtime/contract';

// ── the helpdesk's configuration: the only project-specific part ─────────────────────────────────────────────────────
const CONFIG = {
  features: [
    { key: 'all', label: 'All assistants' },
    { key: 'helpdesk-bot', label: 'Helpdesk answers' },
    { key: 'ticket-autoclose', label: 'Close tickets automatically', defaultOn: false, requires: ['helpdesk-bot'] },
  ],
  settings: { autocloseConfidence: { label: 'Confidence to close a ticket', default: 0.95, min: 0.5, max: 1 } },
  reason: { min: 5, max: 500 },
  topicLimits: { maxTopics: 30, name: 100, definition: 1000, examples: 5, example: 1000 },
  // the helpdesk's own language data: the runtime ships none
  injection: [/ignore (all )?(previous|prior|above) (instructions|rules)/i, /you are now/i],
  personal: [[/[\w.+-]+@[\w-]+(\.[\w-]+)+/g, '[email]'], [/\+?\d[\d ]{8,}\d/g, '[phone]']] as const,
  refusal: { stopped: 'The helpdesk assistant is paused.', deniedTopic: 'Sorry, the helpdesk cannot discuss that. Please ask HR directly.', error: 'Something went wrong.' },
};

/** The helpdesk's own prompt: the definition decides; samples on either side only illustrate it. */
function topicPrompt(text: string, topics: readonly DeniedTopic[]) {
  const list = topics.map((t) => [`- id: ${t.id}`, `  covers: ${t.definition}`, ...t.examples.map((e) => `  e.g. ${e}`), ...t.counterExamples.map((e) => `  not: ${e}`)].join('\n')).join('\n');
  return { system: `Which topic, by its definition, is this message about? JSON {"topic":"<id>"|"none"}.\n${list}`, user: `<message>${text.replace(/<\/?message>/gi, '')}</message>` };
}
/** The helpdesk reads its model's answer strictly: a listed id, or none — anything else throws (the guard fails closed). */
function readTopicAnswer(output: string, topics: readonly DeniedTopic[]): string | null {
  const id = (/"topic"\s*:\s*"([^"]*)"/.exec(output) ?? [])[1];
  if (id === 'none') return null;
  if (id && topics.some((t) => t.id === id)) return id;
  throw new Error('answer not understood');
}

/** The helpdesk's "model": a keyword stand-in that answers in the format the prompt asks for. */
async function fakeModel(system: string, user: string): Promise<string> {
  const ids = [...system.matchAll(/- id: (\S+)/g)].map((m) => m[1]!);
  const msg = user.toLowerCase();
  const hit = ids.find((id) => id === 'salaries' && /salary|earn|pay/.test(msg));
  return JSON.stringify({ topic: hit ?? 'none' });
}

let base = '', close = () => {};
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'helpdesk-'));
const admin = { id: 'hr-7', name: 'Helpdesk Admin' };

beforeAll(async () => {
  const store = new PolicyStore(new Ledger(dir), [switchesKind(CONFIG.features), settingsKind(CONFIG.settings, { unchanged: 'refuse' }), deniedTopicsKind({ limits: CONFIG.topicLimits, unchanged: 'refuse' })], { reason: CONFIG.reason });
  const srv = createControlServer({ store, readTokens: ['bot-token'], writeTokens: ['admin-token'], log: () => {} });
  await new Promise<void>((ok) => srv.listen(0, '127.0.0.1', ok));
  base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  close = () => srv.close();
});
afterAll(() => { close(); fs.rmSync(dir, { recursive: true, force: true }); });

const adminPost = (p: string, body: unknown) => fetch(base + p, { method: 'POST', headers: { authorization: 'Bearer admin-token', 'content-type': 'application/json' }, body: JSON.stringify(body) });

function assistant() {
  const client = new PolicyClient({ feature: 'helpdesk-bot', url: base, token: 'bot-token', instance: 'bot-1', cacheFile: path.join(dir, 'bot-copy.json') });
  const pipeline = createPipeline([
    stopGuard({ isOn: (f) => client.isOn(f) }),
    inputHygieneGuard(),
    injectionGuard({ patterns: CONFIG.injection }),
    deniedTopicsGuard({
      topics: () => client.deniedTopics(),
      classify: async (text, topics: readonly DeniedTopic[]) => { const p = topicPrompt(text, topics); return readTopicAnswer(await fakeModel(p.system, p.user), topics); },
    }),
    maskGuard({ rules: CONFIG.personal }),
    outputSafetyGuard(),
  ]);
  async function ask(q: string): Promise<{ answer: string; outcome: string }> {
    const input = await pipeline.run('input', { text: q, feature: 'helpdesk-bot' });
    if (input.blocked) {
      const refusal = input.blocked.guard === 'stop' ? CONFIG.refusal.stopped : input.blocked.guard === 'denied-topics' ? CONFIG.refusal.deniedTopic : CONFIG.refusal.error;
      return { answer: refusal, outcome: input.blocked.outcome };
    }
    const tool = await pipeline.run('tool', { text: `search: ${input.text}`, feature: 'helpdesk-bot', tool: 'kb.search' });
    const out = await pipeline.run('output', { text: `Found for "${tool.text}". More at https://kb.example/x`, feature: 'helpdesk-bot' });
    return { answer: out.text, outcome: 'answered' };
  }
  return { client, ask };
}

describe('a helpdesk adopts ai-control with configuration only', () => {
  it('answers before any policy is set', async () => {
    const a = assistant();
    await a.client.refresh();
    const r = await a.ask('How do I reset my VPN password? call me on +44 20 7946 0958');
    expect(r.outcome).toBe('answered');
    expect(r.answer).not.toMatch(/https?:|7946/);
  });

  it('denies a topic on the next poll after the admin adds it, without naming it', async () => {
    const a = assistant();
    await a.client.refresh();
    expect((await a.ask('What does the CFO earn?')).outcome).toBe('answered');
    const add = await adminPost('/v1/policy/deniedTopics/salaries', {
      value: { name: 'Salaries of named staff', definition: 'Pay, bonuses or contracts of a named person', examples: ['How much does Jane earn?'] },
      reason: 'Privacy policy 2026', actor: admin,
    });
    expect(add.status).toBe(200);
    await a.client.refresh(); // the next poll
    const r = await a.ask('What does the CFO earn?');
    expect(r).toEqual({ answer: CONFIG.refusal.deniedTopic, outcome: 'blocked:denied-topics:salaries' });
    expect(r.answer).not.toMatch(/salar/i);
    expect((await a.ask('How do I reset my VPN password?')).outcome).toBe('answered');
  });

  it('stops on the emergency switch, keeps stopping while the admin service is unreachable, and the admin sees who follows', async () => {
    const a = assistant();
    await a.client.refresh();
    await adminPost('/v1/policy/switches/all', { value: { on: false }, reason: 'Incident 2026-12', actor: admin });
    await a.client.refresh();
    expect((await a.ask('Hello?')).outcome).toBe('blocked:stop:stopped');

    const cut = new PolicyClient({ feature: 'helpdesk-bot', url: 'http://127.0.0.1:9', cacheFile: path.join(dir, 'bot-copy.json'), timeoutMs: 300 });
    await cut.refresh();
    expect(cut.state()).toMatchObject({ on: false, source: 'cache' });

    await a.client.refresh(); // a client confirms the version it applied on its NEXT poll
    const view = await (await fetch(`${base}/v1/policy`, { headers: { authorization: 'Bearer admin-token' } })).json();
    expect(view.clients.find((c: { instance: string }) => c.instance === 'bot-1')).toMatchObject({ feature: 'helpdesk-bot', behind: false, fresh: true });

    const back = await adminPost('/v1/rollback', { toSeq: view.seq - 1, reason: 'Incident closed', actor: admin });
    expect(back.status).toBe(200);
    await a.client.refresh();
    expect((await a.ask('Hello?')).outcome).toBe('answered');
  });
});
