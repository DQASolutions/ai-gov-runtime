import { describe, expect, it } from 'vitest';
import { blockedOutcome, checkTopic, isBlocked, parseBundle, SCHEMA } from '../../src/contract/index.js';

const sw = (key: string, effectiveOn = true) => ({ key, label: key, on: effectiveOn, effectiveOn, blockedBy: [], reason: null, changedBy: null, changedAt: null });

describe('parseBundle', () => {
  it('reads a bundle', () => {
    const r = parseBundle({ schema: 1, ledgerId: 'L', seq: 3, head: 'h', at: 'now', policies: { switches: { features: [sw('all')] } } });
    expect(r.ok && r.value.seq).toBe(3);
  });

  it('reads a bundle given as JSON text', () => {
    const r = parseBundle(JSON.stringify({ schema: 1, ledgerId: 'L', seq: 2, at: 'x', policies: { switches: { features: [sw('all'), sw('chat', false)] }, settings: { t: { value: 0.5 } } } }));
    expect(r.ok).toBe(true);
    if (r.ok) {
      expect(r.value.policies.switches?.features[1]?.effectiveOn).toBe(false);
      expect(r.value.policies.settings?.['t']?.value).toBe(0.5);
    }
  });

  it('refuses a bare switches list: only a policy bundle is read', () => {
    expect(parseBundle({ ledgerId: 'L', seq: 2, features: [sw('all')] })).toEqual({ ok: false, error: 'not a policy bundle' });
  });

  it('unwraps a relay envelope { data }', () => {
    const r = parseBundle({ data: { schema: 1, seq: 1, policies: { switches: { features: [sw('all')] } } }, meta: {} });
    expect(r.ok && r.value.seq).toBe(1);
  });

  it('refuses a newer schema, saying why', () => {
    const r = parseBundle({ schema: SCHEMA + 1, seq: 1, policies: {} });
    expect(r).toEqual({ ok: false, error: expect.stringContaining('newer') });
  });

  it.each([
    ['not JSON', '{'],
    ['negative seq', { seq: -1, features: [] }],
    ['fractional seq', { seq: 1.5, features: [] }],
    ['no policies', { seq: 1 }],
    ['malformed switch', { seq: 1, features: [{ key: 'a' }] }],
    ['malformed setting', { schema: 1, seq: 1, policies: { settings: { a: { value: 'x' } } } }],
    ['malformed topic', { schema: 1, seq: 1, policies: { deniedTopics: { topics: [{ id: 'x', name: '' }] } } }],
  ])('refuses %s', (_n, v) => { expect(parseBundle(v).ok).toBe(false); });
});

describe('checkTopic', () => {
  const L = { maxTopics: 30, name: 100, definition: 1000, examples: 5, example: 1000 };
  const ok = { name: 'Salaries', definition: 'Questions about pay of named staff', examples: ['How much does Ann earn?'] };
  it('trims and defaults enabled', () => {
    expect(checkTopic('pay', { ...ok, name: '  Salaries ' }, L)).toEqual({ ok: true, value: { id: 'pay', ...ok, counterExamples: [], enabled: true } });
  });
  it('keeps questions the topic does not cover, within the same limits', () => {
    const r = checkTopic('pay', { ...ok, counterExamples: [' What is the pay scale? '] }, L);
    expect(r.ok && r.value.counterExamples).toEqual(['What is the pay scale?']);
    expect(checkTopic('pay', { ...ok, counterExamples: Array(L.examples + 1).fill('q') }, L).ok).toBe(false);
    expect(checkTopic('pay', { ...ok, name: 'x'.repeat(11) }, { ...L, name: 10 }).ok).toBe(false);
  });
  it.each([
    ['bad id', 'Pay!', ok],
    ['empty name', 'pay', { ...ok, name: ' ' }],
    ['long name', 'pay', { ...ok, name: 'x'.repeat(L.name + 1) }],
    ['too many examples', 'pay', { ...ok, examples: Array(L.examples + 1).fill('q') }],
    ['example not text', 'pay', { ...ok, examples: [1] }],
    ['enabled not boolean', 'pay', { ...ok, enabled: 'yes' }],
  ])('refuses %s', (_n, id, v) => { expect(checkTopic(id as string, v, L).ok).toBe(false); });
});

describe('outcomes', () => {
  it('names a blocked turn by guard and code', () => {
    expect(blockedOutcome('denied-topics', 'pay')).toBe('blocked:denied-topics:pay');
    expect(isBlocked('blocked:stop:stopped')).toBe(true);
    expect(isBlocked('answered')).toBe(false);
  });
});

import { checkIncident, checkManifest, checkReport, checkSystem, mergeWindow, quantile, reviewDue, unapproved, LATENCY_BOUNDS_MS } from '../../src/contract/index.js';

describe('governance shapes', () => {
  const system = { name: 'A', features: ['chat'], assessedOn: '2026-01-31', reviewEveryDays: 30 };
  it('an approval entry names its switches, a valid assessment day, and nothing the software does not use', () => {
    expect(checkSystem(system)).toMatchObject({ ok: true, value: { name: 'A', features: ['chat'] } });
    expect(checkSystem({ ...system, features: [] })).toMatchObject({ ok: false });
    expect(checkSystem({ ...system, assessedOn: '31/01/2026' })).toMatchObject({ ok: false });
    expect(checkSystem({ ...system, approved: { release: '1', evaluation: 'run-7', modelDigests: [] } })).toMatchObject({ ok: true, value: { approved: { release: '1', evaluation: 'run-7' } } });
    expect(checkSystem({ ...system, purpose: 'kept elsewhere' })).toMatchObject({ ok: true });
    expect((checkSystem({ ...system, purpose: 'kept elsewhere' }) as { value: object }).value).not.toHaveProperty('purpose');
    expect(reviewDue(system)).toBe('2026-03-02');
  });
  it('what runs against what was approved', () => {
    expect(unapproved({ release: '1', models: [{ id: 'm', digest: 'd1' }] }, { approved: { release: '1', modelDigests: ['d1'] } })).toEqual([]);
    expect(unapproved({ release: '2' }, { approved: { release: '1', modelDigests: ['d1'] } })).toEqual(['release 2 is not the approved 1', 'model digest not said']);
    expect(unapproved(undefined, {})).toEqual([]);
  });
  it('manifests, reports and windows are checked and add up', () => {
    expect(checkManifest({ models: [{ revision: 'x' }] })).toMatchObject({ ok: false });
    expect(checkManifest({ components: { 'bad name!': '1' } })).toMatchObject({ ok: false });
    const h = new Array(LATENCY_BOUNDS_MS.length + 1).fill(0);
    const a = { from: '2026-01-01T00:00:00Z', to: '2026-01-01T00:01:00Z', outcomes: { answered: 1 }, latency: { total: h.map((_, i) => (i === 3 ? 9 : 0)) } };
    const b = { from: '2025-12-31T23:59:00Z', to: '2026-01-01T00:00:30Z', outcomes: { answered: 1, error: 1 }, latency: { total: h.map((_, i) => (i === 11 ? 1 : 0)) } };
    expect(checkReport({ feature: 'chat', instance: 'i', window: a }).ok).toBe(true);
    expect(checkReport({ feature: 'chat', instance: 'i', window: { ...a, latency: { total: [1] } } })).toMatchObject({ ok: false });
    const m = mergeWindow(a, b);
    expect(m).toMatchObject({ from: b.from, to: a.to, outcomes: { answered: 2, error: 1 } });
    expect(quantile(m.latency!['total']!, 0.5)).toBe(1000);
    expect(quantile(m.latency!['total']!, 0.99)).toBe(Infinity);
    expect(quantile(h, 0.9)).toBeNull();
  });
  it('an incident is closed only with its cause', () => {
    const i = { title: 't', severity: 'serious', features: [], startedAt: '2026-01-01T00:00:00Z', description: 'd' };
    expect(checkIncident(i)).toMatchObject({ ok: true, value: { status: 'open' } });
    expect(checkIncident({ ...i, status: 'closed' })).toMatchObject({ ok: false });
    expect(checkIncident({ ...i, status: 'closed', cause: 'c' }).ok).toBe(true);
    expect(checkIncident({ ...i, severity: 'catastrophic' })).toMatchObject({ ok: false });
  });
});
