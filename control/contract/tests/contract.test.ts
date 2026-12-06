import { describe, expect, it } from 'vitest';
import { blockedOutcome, checkTopic, isBlocked, parseBundle, SCHEMA, TOPIC_LIMITS } from '../src/index.js';

const sw = (key: string, effectiveOn = true) => ({ key, label: key, on: effectiveOn, effectiveOn, blockedBy: [], reason: null, changedBy: null, changedAt: null });

describe('parseBundle', () => {
  it('reads a bundle', () => {
    const r = parseBundle({ schema: 1, ledgerId: 'L', seq: 3, head: 'h', at: 'now', policies: { switches: { features: [sw('all')] } } });
    expect(r.ok && r.value.seq).toBe(3);
  });

  it('reads the older switches-only snapshot as a bundle', () => {
    const r = parseBundle(JSON.stringify({ ledgerId: 'L', seq: 2, at: 'x', features: [sw('all'), sw('chat', false)], settings: { t: { value: 0.5 } } }));
    expect(r.ok).toBe(true);
    if (r.ok) {
      expect(r.value.policies.switches?.features[1]?.effectiveOn).toBe(false);
      expect(r.value.policies.settings?.['t']?.value).toBe(0.5);
    }
  });

  it('unwraps a relay envelope { data }', () => {
    const r = parseBundle({ data: { seq: 1, features: [sw('all')] }, meta: {} });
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
  const ok = { name: 'Salaries', definition: 'Questions about pay of named staff', examples: ['How much does Ann earn?'] };
  it('trims and defaults enabled', () => {
    expect(checkTopic('pay', { ...ok, name: '  Salaries ' })).toEqual({ ok: true, value: { id: 'pay', ...ok, enabled: true } });
  });
  it.each([
    ['bad id', 'Pay!', ok],
    ['empty name', 'pay', { ...ok, name: ' ' }],
    ['long name', 'pay', { ...ok, name: 'x'.repeat(TOPIC_LIMITS.name + 1) }],
    ['too many examples', 'pay', { ...ok, examples: Array(TOPIC_LIMITS.examples + 1).fill('q') }],
    ['example not text', 'pay', { ...ok, examples: [1] }],
    ['enabled not boolean', 'pay', { ...ok, enabled: 'yes' }],
  ])('refuses %s', (_n, id, v) => { expect(checkTopic(id as string, v).ok).toBe(false); });
});

describe('outcomes', () => {
  it('names a blocked turn by guard and code', () => {
    expect(blockedOutcome('denied-topics', 'pay')).toBe('blocked:denied-topics:pay');
    expect(isBlocked('blocked:stop:stopped')).toBe(true);
    expect(isBlocked('answered')).toBe(false);
  });
});
