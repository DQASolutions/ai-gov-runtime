import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { PolicyClient } from '../../src/client/index.js';

const dirs: string[] = [];
const tmp = () => { const d = fs.mkdtempSync(path.join(os.tmpdir(), 'aicc-')); dirs.push(d); return d; };
afterEach(() => { for (const d of dirs.splice(0)) fs.rmSync(d, { recursive: true, force: true }); });

const sw = (key: string, on: boolean, extra: Record<string, unknown> = {}) =>
  ({ key, label: key, on, effectiveOn: on, blockedBy: [], reason: on ? null : `${key} off`, changedBy: null, changedAt: on ? null : 't', ...extra });
const bundle = (seq: number, o: { ledgerId?: string; chat?: boolean; all?: boolean; topics?: unknown[]; schema?: number } = {}) => ({
  schema: o.schema ?? 1, ledgerId: o.ledgerId ?? 'L1', seq, head: 'h', at: 'a',
  policies: {
    switches: { features: [sw('all', o.all ?? true), sw('chat', (o.chat ?? true) && (o.all ?? true), (o.all ?? true) ? {} : { on: true, blockedBy: ['all'] })] },
    settings: { threshold: { value: 0.7 } },
    deniedTopics: { topics: o.topics ?? [] },
  },
});

/** A fake source: answers what `next` holds, records the headers of every call. */
function source() {
  const calls: Record<string, string>[] = [];
  const s = {
    next: undefined as unknown,
    status: 200,
    fail: false,
    calls,
    fetchImpl: (async (_u: string, init?: RequestInit) => {
      calls.push({ ...(init?.headers as Record<string, string>) });
      if (s.fail) throw new Error('connect ECONNREFUSED');
      return new Response(typeof s.next === 'string' ? s.next : JSON.stringify(s.next), { status: s.status });
    }) as typeof fetch,
  };
  return s;
}

describe('PolicyClient', () => {
  it('is on by default with no copy, and says so', () => {
    const c = new PolicyClient({ feature: 'chat' });
    expect(c.state()).toMatchObject({ on: true, source: 'default', seq: -1 });
    expect(new PolicyClient({ feature: 'auto', defaultOn: { auto: false } }).isOn()).toBe(false);
  });

  it('follows the bundle, keeps it on disk, reports what it holds', async () => {
    const dir = tmp(), cacheFile = path.join(dir, 'copy.json');
    const s = source();
    const onChange = vi.fn();
    const c = new PolicyClient({ feature: 'chat', url: 'http://x/', token: 't', instance: 'web-1', cacheFile, fetchImpl: s.fetchImpl, onChange });
    s.next = bundle(3, { chat: false });
    await c.refresh();
    expect(c.state()).toMatchObject({ on: false, reason: 'chat off', source: 'live', seq: 3, ledgerId: 'L1', error: null });
    expect(c.setting('threshold', 0.9)).toBe(0.7);
    expect(c.setting('missing', 0.9)).toBe(0.9);
    expect((fs.statSync(cacheFile).mode & 0o777).toString(8)).toBe('600');
    expect(onChange).toHaveBeenCalledTimes(1);
    await c.refresh();
    expect(onChange).toHaveBeenCalledTimes(1);
    expect(s.calls[1]).toMatchObject({ 'x-ai-feature': 'chat', 'x-ai-instance': 'web-1', 'x-policy-seq': '3', 'x-policy-ledger': 'L1', authorization: 'Bearer t' });
    // a restart remembers
    expect(new PolicyClient({ feature: 'chat', cacheFile }).state()).toMatchObject({ on: false, source: 'cache', seq: 3 });
  });

  it('keeps the last copy when the source is down', async () => {
    const s = source();
    const c = new PolicyClient({ feature: 'chat', url: 'http://x', fetchImpl: s.fetchImpl });
    s.next = bundle(1, { chat: false });
    await c.refresh();
    s.fail = true;
    await c.refresh();
    expect(c.state()).toMatchObject({ on: false, source: 'cache', error: 'connect ECONNREFUSED' });
    s.fail = false; s.status = 500;
    await c.refresh();
    expect(c.state()).toMatchObject({ on: false, error: 'policy source answered 500' });
  });

  it('never goes back to an older version of the same ledger, but follows a new ledger', async () => {
    const s = source();
    const c = new PolicyClient({ feature: 'chat', url: 'http://x', fetchImpl: s.fetchImpl });
    s.next = bundle(5, { chat: false }); await c.refresh();
    s.next = bundle(4, { chat: true }); await c.refresh();
    expect(c.state()).toMatchObject({ on: false, seq: 5 });
    s.next = bundle(1, { chat: true, ledgerId: 'L2' }); await c.refresh();
    expect(c.state()).toMatchObject({ on: true, seq: 1, ledgerId: 'L2' });
  });

  it('refuses a bundle it cannot apply, keeps its copy and tells the server why on the next poll', async () => {
    const s = source();
    const c = new PolicyClient({ feature: 'chat', url: 'http://x', fetchImpl: s.fetchImpl });
    s.next = bundle(2, { chat: false }); await c.refresh();
    s.next = bundle(3, { schema: 9 }); await c.refresh();
    expect(c.state()).toMatchObject({ on: false, seq: 2, error: expect.stringContaining('schema 9') });
    await c.refresh();
    expect(decodeURIComponent(s.calls[2]!['x-policy-error']!)).toContain('schema 9');
    s.next = bundle(4, { chat: true }); await c.refresh(); await c.refresh();
    expect(s.calls[4]!['x-policy-error']).toBeUndefined();
    expect(c.state()).toMatchObject({ on: true, error: null });
  });

  it('names the switch holding a feature off', async () => {
    const s = source();
    const c = new PolicyClient({ feature: 'chat', url: 'http://x', fetchImpl: s.fetchImpl });
    s.next = bundle(1, { all: false }); await c.refresh();
    expect(c.feature()).toMatchObject({ on: false, reason: 'all off' });
  });

  it('gives only enabled denied topics', async () => {
    const s = source();
    const c = new PolicyClient({ feature: 'chat', url: 'http://x', fetchImpl: s.fetchImpl });
    s.next = bundle(1, { topics: [
      { id: 'a', name: 'A', definition: 'a', examples: [], enabled: true },
      { id: 'b', name: 'B', definition: 'b', examples: [], enabled: false },
    ] });
    await c.refresh();
    expect(c.deniedTopics().map((t) => t.id)).toEqual(['a']);
    expect(c.policy<{ topics: unknown[] }>('deniedTopics')?.topics).toHaveLength(2);
  });

  it('reads a relay envelope and a file', async () => {
    const s = source();
    const c = new PolicyClient({ feature: 'chat', url: 'http://x', path: '/m/v1/relay', fetchImpl: s.fetchImpl });
    s.next = { data: { schema: 1, ledgerId: 'L', seq: 7, policies: { switches: { features: [sw('all', true), sw('chat', false)] } } }, meta: {} };
    await c.refresh();
    expect(c.state()).toMatchObject({ on: false, seq: 7 });
    const file = path.join(tmp(), 'b.json');
    fs.writeFileSync(file, JSON.stringify(bundle(2, { chat: false })));
    const f = new PolicyClient({ feature: 'chat', file });
    await f.refresh();
    expect(f.isOn()).toBe(false);
  });

  it('polls on a timer and stops', async () => {
    vi.useFakeTimers();
    try {
      const s = source();
      s.next = bundle(1);
      const c = new PolicyClient({ feature: 'chat', url: 'http://x', fetchImpl: s.fetchImpl, everyMs: 60_000 }).start();
      await vi.advanceTimersByTimeAsync(0);
      expect(s.calls).toHaveLength(1);
      await vi.advanceTimersByTimeAsync(59_000);
      expect(s.calls).toHaveLength(1);
      await vi.advanceTimersByTimeAsync(1_000);
      expect(s.calls).toHaveLength(2);
      c.stop();
      await vi.advanceTimersByTimeAsync(120_000);
      expect(s.calls).toHaveLength(2);
      expect(new PolicyClient({ feature: 'chat' }).start()).toBeInstanceOf(PolicyClient);
    } finally { vi.useRealTimers(); }
  });
});
