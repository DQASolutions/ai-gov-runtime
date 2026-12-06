import { describe, expect, it } from 'vitest';
import { LATENCY_BOUNDS_MS } from '@dqa-ai-solutions/ai-control-contract';
import { PolicyClient } from '../src/index.js';

/** A fake server: GET answers an empty bundle, POST /v1/report answers `reportStatus` and keeps the body. */
function server() {
  const s = {
    reportStatus: 200,
    reports: [] as Record<string, unknown>[],
    posts: 0,
    fetchImpl: (async (url: string, init?: RequestInit) => {
      if (init?.method === 'POST') {
        s.posts += 1;
        if (s.reportStatus === 200) s.reports.push(JSON.parse(String(init.body)));
        return new Response('{}', { status: s.reportStatus });
      }
      return new Response(JSON.stringify({ schema: 1, ledgerId: 'L', seq: 1, head: 'h', at: 'a', policies: {} }), { status: 200 });
    }) as typeof fetch,
  };
  return s;
}

describe('reports', () => {
  it('counts turns into one window, sends it with the manifest, and nothing when there is nothing new', async () => {
    const s = server();
    let release = '1.0.0';
    const c = new PolicyClient({ feature: 'chat', url: 'http://x', instance: 'i1', fetchImpl: s.fetchImpl, manifest: () => ({ release, models: [{ id: 'm', digest: 'sha256:a' }] }) });
    c.record({ outcome: 'answered', latencyMs: { total: 800, queue: 50 }, sums: { tokensOut: 120 } });
    c.record({ outcome: 'answered', latencyMs: { total: 25_000 } });
    c.record({ outcome: 'blocked:denied-topics:pay' });
    await c.report();
    expect(s.reports).toHaveLength(1);
    const r = s.reports[0] as { feature: string; instance: string; manifest: { release: string }; window: { outcomes: Record<string, number>; latency: Record<string, number[]>; sums: Record<string, number> } };
    expect(r).toMatchObject({ feature: 'chat', instance: 'i1', manifest: { release: '1.0.0' } });
    expect(r.window.outcomes).toEqual({ answered: 2, 'blocked:denied-topics:pay': 1 });
    expect(r.window.latency['total']).toHaveLength(LATENCY_BOUNDS_MS.length + 1);
    expect(r.window.latency['total']!.reduce((a, b) => a + b, 0)).toBe(2);
    expect(r.window.sums).toEqual({ tokensOut: 120 });
    await c.report();
    expect(s.posts).toBe(1);
    release = '1.0.1';
    await c.report();
    expect(s.reports[1]).toMatchObject({ manifest: { release: '1.0.1' } });
    expect(s.reports[1]).not.toHaveProperty('window');
  });

  it('counts amounts that are not turns: they add to sums, never to the turns', async () => {
    const s = server();
    const c = new PolicyClient({ feature: 'triage', url: 'http://x', fetchImpl: s.fetchImpl });
    c.record({ outcome: 'answered' });
    c.count({ humanKept: 1 });
    c.count({ humanChanged: 1, 'bad key!': 3, negative: -1 });
    c.count({ humanKept: 1 });
    await c.report();
    expect((s.reports[0] as { window: unknown }).window).toMatchObject({ outcomes: { answered: 1 }, sums: { humanKept: 2, humanChanged: 1 } });
  });

  it('reports to the path a relay serves when one is given', async () => {
    const urls: string[] = [];
    const s = server();
    const fetchImpl = (async (url: string, init?: RequestInit) => { urls.push(`${init?.method ?? 'GET'} ${url}`); return s.fetchImpl(url, init); }) as typeof fetch;
    const c = new PolicyClient({ feature: 'chat', url: 'http://relay/', path: '/m/v1/ai-control/switches', reportPath: '/m/v1/ai-control/report', instance: 'i1', fetchImpl });
    c.record({ outcome: 'answered' });
    await c.refresh();
    await c.report();
    expect(urls).toEqual(['GET http://relay/m/v1/ai-control/switches', 'POST http://relay/m/v1/ai-control/report']);
    expect(s.reports).toHaveLength(1);
  });

  it('keeps a window that failed to send and adds it to the next one', async () => {
    const s = server();
    const c = new PolicyClient({ feature: 'chat', url: 'http://x', fetchImpl: s.fetchImpl });
    c.record({ outcome: 'answered' });
    s.reportStatus = 503;
    await c.report();
    s.reportStatus = 200;
    c.record({ outcome: 'error' });
    await c.report();
    expect((s.reports[0] as { window: { outcomes: unknown } }).window.outcomes).toEqual({ answered: 1, error: 1 });
  });

  it('stops asking a server that has no report route, and never reports from a file source', async () => {
    const s = server();
    s.reportStatus = 404;
    const c = new PolicyClient({ feature: 'chat', url: 'http://x', fetchImpl: s.fetchImpl });
    c.record({ outcome: 'answered' });
    await c.report();
    c.record({ outcome: 'answered' });
    await c.report();
    expect(s.posts).toBe(1);
    const f = new PolicyClient({ feature: 'chat', file: '/nonexistent', fetchImpl: s.fetchImpl });
    f.record({ outcome: 'answered' });
    await f.report();
    expect(s.posts).toBe(1);
  });
});
