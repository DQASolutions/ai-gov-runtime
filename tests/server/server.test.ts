import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { AddressInfo } from 'node:net';
import { afterEach, describe, expect, it } from 'vitest';
import type { DeniedTopic, SwitchState } from '../../src/contract/index.js';
import {
  createControlServer, deniedTopicsKind, Ledger, PolicyStore, settingsKind, switchesKind, verifyEntries,
} from '../../src/server/index.js';

const dirs: string[] = [];
const tmp = () => { const d = fs.mkdtempSync(path.join(os.tmpdir(), 'aic-')); dirs.push(d); return d; };
afterEach(() => { for (const d of dirs.splice(0)) fs.rmSync(d, { recursive: true, force: true }); });

const who = { id: 'u1', name: 'Admin One' };
const FEATURES = [
  { key: 'all', label: 'Everything' },
  { key: 'chat', label: 'Chat' },
  { key: 'triage', label: 'Triage' },
  { key: 'auto', label: 'Auto action', defaultOn: false, requires: ['triage'] },
];
const make = (dir = tmp()) => new PolicyStore(new Ledger(dir), [
  switchesKind(FEATURES),
  settingsKind({ threshold: { label: 'Threshold', default: 0.9, min: 0, max: 1 } }, { unchanged: 'refuse' }),
  deniedTopicsKind({ limits: { maxTopics: 2, name: 100, definition: 1000, examples: 5, example: 1000 }, unchanged: 'refuse' }),
], {
  reason: { min: 5, max: 500 },
  audit: { 'conversation-read': { action: 'conversation.read', read: (b) => (typeof b['target'] === 'string' && typeof b['reveal'] === 'boolean' ? { target: b['target'], after: { reveal: b['reveal'] } } : { error: 'target, reveal' }) } },
});
const sw = (s: PolicyStore, k: string) => (s.bundle().policies.switches as { features: SwitchState[] }).features.find((f) => f.key === k)!;
const topics = (s: PolicyStore) => (s.bundle().policies.deniedTopics as { topics: DeniedTopic[] }).topics;
const topic = { name: 'Pay of named staff', definition: 'How much a named person earns', examples: ['What does Ann earn?'] };

describe('ledger', () => {
  it('chains lines and finds the first one edited', () => {
    const dir = tmp();
    const s = make(dir);
    s.change('switches', 'chat', { on: false }, 'incident 42', who);
    s.change('switches', 'chat', { on: true }, 'incident over', who);
    expect(s.ledger.verify()).toEqual({ ok: true, count: 2 });
    const file = path.join(dir, 'admin-ledger.jsonl');
    fs.writeFileSync(file, fs.readFileSync(file, 'utf8').replace('incident 42', 'incident 43'));
    const again = new Ledger(dir);
    expect(again.intact).toBe(false);
    expect(again.verify().brokenAt).toBe(1);
    expect(() => again.append({ actor: who, action: 'x', target: 'y', before: null, after: null, reason: 'reason' })).toThrow(/broken/);
    expect(verifyEntries([])).toEqual({ ok: true, count: 0 });
  });

  it('keeps one ledger id per directory', () => {
    const dir = tmp();
    expect(new Ledger(dir).id).toBe(new Ledger(dir).id);
    expect(new Ledger(tmp()).id).not.toBe(new Ledger(dir).id);
  });
});

describe('switches', () => {
  it('defaults, master switch and requirements decide what runs', () => {
    const s = make();
    expect(sw(s, 'chat').effectiveOn).toBe(true);
    expect(sw(s, 'auto').effectiveOn).toBe(false);
    s.change('switches', 'auto', true, 'turn auto on', who);
    expect(sw(s, 'auto').effectiveOn).toBe(true);
    s.change('switches', 'triage', false, 'triage paused', who);
    expect(sw(s, 'auto')).toMatchObject({ on: true, effectiveOn: false, blockedBy: ['triage'] });
    s.change('switches', 'all', false, 'stop everything', who);
    expect(sw(s, 'chat')).toMatchObject({ on: true, effectiveOn: false, blockedBy: ['all'] });
  });

  it('refuses unknown keys, bad values, no-ops, short reasons and missing actors — writing nothing', () => {
    const s = make();
    expect(s.change('switches', 'nope', false, 'reason!', who)).toMatchObject({ ok: false, code: 'unknown_key' });
    expect(s.change('switches', 'chat', 'off', 'reason!', who)).toMatchObject({ ok: false, code: 'invalid' });
    expect(s.change('switches', 'chat', true, 'reason!', who)).toMatchObject({ ok: false, code: 'unchanged' });
    expect(s.change('switches', 'chat', false, 'no', who)).toMatchObject({ ok: false, code: 'invalid' });
    expect(s.change('switches', 'chat', false, 'reason!', { id: '', name: 'x' })).toMatchObject({ ok: false, code: 'invalid' });
    expect(s.change('nokind', 'chat', false, 'reason!', who)).toMatchObject({ ok: false, code: 'unknown_kind' });
    expect(s.ledger.seq).toBe(0);
  });

  it('checks the feature list', () => {
    expect(() => switchesKind([{ key: 'chat', label: 'x' }])).toThrow(/all/);
    expect(() => switchesKind([{ key: 'all', label: 'x' }, { key: 'a', label: 'a', requires: ['b'] }])).toThrow(/unknown/);
    expect(() => switchesKind([{ key: 'all', label: 'x' }, { key: 'all', label: 'y' }])).toThrow(/twice/);
  });
});

describe('settings', () => {
  it('stays within its range', () => {
    const s = make();
    expect(s.change('settings', 'threshold', 1.5, 'too high', who)).toMatchObject({ ok: false, code: 'invalid' });
    expect(s.change('settings', 'threshold', { value: 0.8 }, 'lower it', who).ok).toBe(true);
    expect((s.bundle().policies.settings as Record<string, { value: number }>)['threshold']!.value).toBe(0.8);
    expect(() => settingsKind({ x: { label: 'x', default: 2, min: 0, max: 1 } }, { unchanged: 'refuse' })).toThrow();
  });
});

describe('denied topics', () => {
  it('records a valid edit that changes nothing, with its reason, when the project says so', () => {
    const s = new PolicyStore(new Ledger(tmp()), [deniedTopicsKind({ limits: { maxTopics: 2, name: 100, definition: 1000, examples: 5, example: 1000 }, unchanged: 'record' })], { reason: { min: 5, max: 500 } });
    expect(s.change('deniedTopics', 'pay', topic, 'privacy rule', who).ok).toBe(true);
    const seq = s.bundle().seq;
    expect(s.change('deniedTopics', 'pay', topic, 'checked again, keep as is', who).ok).toBe(true);
    expect(s.bundle().seq).toBe(seq + 1);
    expect(s.change('deniedTopics', 'pay', { ...topic, name: '' }, 'empty name', who)).toMatchObject({ ok: false, code: 'invalid' });
  });

  it('adds, edits in place, disables, removes — and caps the count', () => {
    const s = make();
    expect(s.change('deniedTopics', 'pay', topic, 'privacy rule', who).ok).toBe(true);
    expect(s.change('deniedTopics', 'ops', { ...topic, name: 'Operations' }, 'secrecy rule', who).ok).toBe(true);
    expect(s.change('deniedTopics', 'third', topic, 'one more rule', who)).toMatchObject({ ok: false, code: 'invalid', message: expect.stringContaining('at most 2') });
    expect(s.change('deniedTopics', 'pay', topic, 'same again', who)).toMatchObject({ ok: false, code: 'unchanged' });
    s.change('deniedTopics', 'pay', { ...topic, enabled: false }, 'pause this one', who);
    expect(topics(s).map((t) => [t.id, t.enabled])).toEqual([['pay', false], ['ops', true]]);
    expect(topics(s)[0]!.changedBy).toEqual(who);
    s.change('deniedTopics', 'pay', null, 'no longer needed', who);
    expect(topics(s).map((t) => t.id)).toEqual(['ops']);
    expect(s.change('deniedTopics', 'pay', null, 'remove again', who)).toMatchObject({ ok: false, code: 'unknown_key' });
    expect(s.change('deniedTopics', 'Bad Id', topic, 'bad id here', who)).toMatchObject({ ok: false, code: 'invalid' });
  });
});

describe('roll back', () => {
  it('brings every kind back to a version, as new lines, and says when nothing differs', () => {
    const s = make();
    s.change('deniedTopics', 'pay', topic, 'privacy rule', who); // 1
    const v1 = s.ledger.seq;
    s.change('switches', 'chat', false, 'incident 7', who); // 2
    s.change('deniedTopics', 'pay', null, 'removed by mistake', who); // 3
    s.change('settings', 'threshold', 0.5, 'experiment', who); // 4
    const r = s.rollback(v1, 'undo the mistake', who);
    expect(r.ok && r.entries.length).toBe(3);
    expect(sw(s, 'chat').on).toBe(true);
    expect(topics(s).map((t) => t.id)).toEqual(['pay']);
    expect(s.ledger.all().at(-1)!.reason).toContain('back to version 1');
    expect(s.rollback(v1, 'nothing to undo', who)).toMatchObject({ ok: false, code: 'unchanged' });
    expect(s.rollback(99, 'out of range', who)).toMatchObject({ ok: false, code: 'invalid' });
    expect(s.ledger.verify().ok).toBe(true);
  });
});

describe('clients', () => {
  it('records the version each client holds and the reason it refused one', () => {
    const s = make();
    s.change('switches', 'chat', false, 'incident 7', who);
    const h = (m: Record<string, string>) => (n: string) => m[n];
    s.heard(h({ 'x-ai-feature': 'chat', 'x-ai-instance': 'web-1', 'x-policy-seq': '1', 'x-policy-ledger': s.ledger.id }), (f) => f === 'chat');
    s.heard(h({ 'x-ai-feature': 'chat', 'x-ai-instance': 'web-2', 'x-policy-seq': '0', 'x-policy-ledger': s.ledger.id, 'x-policy-error': encodeURIComponent('schema 2 is newer') }), (f) => f === 'chat');
    s.heard(h({ 'x-ai-feature': 'ghost', 'x-ai-instance': 'x' }), (f) => f === 'chat');
    const v = s.clientsView();
    expect(v.map((c) => [c.instance, c.behind, c.error])).toEqual([['web-1', false, null], ['web-2', true, 'schema 2 is newer']]);
    expect(s.clientsView(Date.now() + 200_000).every((c) => !c.fresh)).toBe(true);
  });
});

describe('http', () => {
  const servers: { close(): void }[] = [];
  afterEach(() => { for (const x of servers.splice(0)) x.close(); });
  async function start() {
    const store = make();
    const srv = createControlServer({ store, readTokens: ['r'], writeTokens: ['w'], log: () => {} });
    servers.push(srv);
    await new Promise<void>((ok) => srv.listen(0, '127.0.0.1', ok));
    const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
    const call = (p: string, token?: string, body?: unknown, headers: Record<string, string> = {}) => fetch(base + p, {
      method: body === undefined ? 'GET' : 'POST',
      headers: { ...(token ? { authorization: `Bearer ${token}` } : {}), ...(body === undefined ? {} : { 'content-type': 'application/json' }), ...headers },
      body: body === undefined ? undefined : typeof body === 'string' ? body : JSON.stringify(body),
    });
    return { store, call };
  }

  it('serves health without a token, the bundle with one', async () => {
    const { call } = await start();
    expect(await (await call('/healthz')).json()).toEqual({ ok: true, ledger: 'intact', seq: 0 });
    expect((await call('/v1/policy')).status).toBe(401);
    expect((await call('/v1/policy', 'bad')).status).toBe(401);
    const b = await (await call('/v1/policy', 'r')).json();
    expect(b).toMatchObject({ schema: 1, seq: 0 });
    expect(b.clients).toBeUndefined();
  });

  it('writes only with the write token; read token gets 403', async () => {
    const { call } = await start();
    const body = { value: topic, reason: 'privacy rule', actor: who };
    expect((await call('/v1/policy/deniedTopics/pay', 'r', body)).status).toBe(403);
    const ok = await call('/v1/policy/deniedTopics/pay', 'w', body);
    expect(ok.status).toBe(200);
    expect((await ok.json()).bundle.seq).toBe(1);
    expect((await call('/v1/policy/deniedTopics/pay', 'w', body)).status).toBe(409);
    expect((await call('/v1/policy/nokind/pay', 'w', body)).status).toBe(404);
    expect((await call('/v1/policy/deniedTopics/pay', 'w', '{')).status).toBe(400);
    expect((await call('/v1/policy/deniedTopics/pay', 'w', { value: { ...topic, definition: 'x'.repeat(70000) } })).status).toBe(413);
  });

  it('switches and settings change through /v1/policy only; a writer sees who listens in `clients`', async () => {
    const { call, store } = await start();
    const r = await call('/v1/policy/switches/chat', 'w', { value: { on: false }, reason: 'incident 7', actor: who });
    expect((await r.json()).bundle.policies.switches.features.find((f: SwitchState) => f.key === 'chat').effectiveOn).toBe(false);
    await call('/v1/policy/settings/threshold', 'w', { value: { value: 0.7 }, reason: 'tune it', actor: who });
    await call('/v1/policy', 'r', undefined, { 'x-ai-feature': 'chat', 'x-ai-instance': 'web-1' });
    const b = await (await call('/v1/policy', 'w')).json();
    expect(b).toMatchObject({ seq: 2, policies: { settings: { threshold: { value: 0.7 } } } });
    expect(b.clients).toMatchObject([{ feature: 'chat', instance: 'web-1', fresh: true }]);
    for (const old of ['/v1/switches', '/v1/switches/chat', '/v1/settings/threshold']) {
      expect((await call(old, 'w', old === '/v1/switches' ? undefined : { on: true, value: 0.5, reason: 'old route', actor: who })).status).toBe(404);
    }
    expect(store.bundle().seq).toBe(2);
  });

  it('rolls back, records audit acts, lists and verifies the ledger', async () => {
    const { call } = await start();
    await call('/v1/policy/switches/chat', 'w', { value: { on: false }, reason: 'incident 7', actor: who });
    expect((await call('/v1/rollback', 'w', { toSeq: 0, reason: 'incident over', actor: who })).status).toBe(200);
    expect((await call('/v1/audit/conversation-read', 'w', { target: 'c1', reveal: true, reason: 'complaint 9', actor: who })).status).toBe(200);
    expect((await call('/v1/audit/conversation-read', 'w', { target: 'c1', reason: 'complaint 9', actor: who })).status).toBe(400);
    expect((await call('/v1/audit/unknown', 'w', { reason: 'complaint 9', actor: who })).status).toBe(404);
    const a = await (await call('/v1/audit?limit=2', 'w')).json();
    expect(a.entries.map((e: { action: string }) => e.action)).toEqual(['conversation.read', 'switch.set']);
    expect(a.total).toBe(3);
    expect(await (await call('/v1/audit/verify', 'w')).json()).toEqual({ ok: true, count: 3 });
    const b = await (await call('/v1/policy', 'w', undefined, { 'x-ai-feature': 'chat', 'x-ai-instance': 'web-1', 'x-policy-seq': '3' })).json();
    expect(b.clients).toHaveLength(1);
  });
});

describe('project wording', () => {
  it('words failures the project\'s way by message id, English otherwise', () => {
    const s = new PolicyStore(new Ledger(tmp()), [switchesKind(FEATURES)], { reason: { min: 5, max: 500 }, messages: { reason: 'R!', already_off: 'OFF!' } });
    expect(s.change('switches', 'chat', false, 'no', who)).toMatchObject({ code: 'invalid', id: 'reason', message: 'R!' });
    s.change('switches', 'chat', false, 'incident 7', who);
    expect(s.change('switches', 'chat', false, 'incident 7', who)).toMatchObject({ code: 'unchanged', id: 'already_off', message: 'OFF!' });
    expect(s.change('switches', 'chat', true, 'incident over', who).ok).toBe(true);
    expect(s.change('switches', 'chat', true, 'incident over', who)).toMatchObject({ id: 'already_on', message: 'already on' });
  });
});
