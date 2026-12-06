// The same made-up helpdesk, its governance: the register entry, the assistant reporting what it runs and how its
// turns went, the alerts the admin screen shows, an incident and its evidence. Real HTTP; only configuration is the
// helpdesk's own.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createControlServer, incidentsKind, Ledger, Monitor, PolicyStore, registerKind, settingsKind, switchesKind } from '@dqa-ai-solutions/ai-control-server';
import { PolicyClient } from '@dqa-ai-solutions/ai-control-client';
import { createPipeline, quotaGuard } from '@dqa-ai-solutions/ai-control-guards';

const FEATURES = [{ key: 'all', label: 'All assistants' }, { key: 'helpdesk-bot', label: 'Helpdesk answers' }];
const SYSTEM = {
  name: 'Helpdesk assistant', purpose: 'Answers employees from the IT knowledge base', users: 'Employees', affected: 'Employees',
  riskLevel: 'limited', oversight: 'Sources cited; stop switch; report-wrong button',
  risks: [{ risk: 'Outdated instructions', mitigation: 'Knowledge base reviewed monthly' }],
  roles: { accountable: 'IT director', approveRelease: 'Helpdesk lead', stop: 'Helpdesk on call', readLogs: 'Helpdesk lead' },
  features: ['helpdesk-bot'], models: [{ id: 'open-model-7b', license: 'Apache-2.0', digest: 'sha256:good' }],
  data: [{ source: 'IT knowledge base', provenance: 'Written by the helpdesk team' }],
  approved: { release: '2.0.0', modelDigests: ['sha256:good'] }, assessedOn: '2026-11-01', reviewEveryDays: 365,
};

let base = '', close = () => {};
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'helpdesk-gov-'));
const admin = { id: 'hr-7', name: 'Helpdesk Admin' };
const get = async (p: string) => (await fetch(base + p, { headers: { authorization: 'Bearer admin-token' } })).json();
const post = (p: string, body: unknown) => fetch(base + p, { method: 'POST', headers: { authorization: 'Bearer admin-token', 'content-type': 'application/json' }, body: JSON.stringify(body) });

beforeAll(async () => {
  const store = new PolicyStore(new Ledger(dir), [switchesKind(FEATURES), settingsKind({ perPersonPerHour: { label: 'Questions a person may ask an hour', default: 2, min: 1, max: 100 } }), registerKind(), incidentsKind()]);
  const srv = createControlServer({ store, monitor: new Monitor(dir), readTokens: ['bot-token'], writeTokens: ['admin-token'], log: () => {}, alerts: { reportWithinHours: { serious: 72 } } });
  await new Promise<void>((ok) => srv.listen(0, '127.0.0.1', ok));
  base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  close = () => srv.close();
});
afterAll(() => { close(); fs.rmSync(dir, { recursive: true, force: true }); });

describe('helpdesk governance', () => {
  it('registers the assistant, sees what it runs, and alerts when it is not the approved version', async () => {
    expect((await post('/v1/policy/register/helpdesk', { value: SYSTEM, reason: 'assessment of 1 Nov', actor: admin })).status).toBe(200);
    expect((await get('/v1/alerts')).alerts.map((a: { id: string }) => a.id)).toContain('unenforced:helpdesk:helpdesk-bot');

    const client = new PolicyClient({ feature: 'helpdesk-bot', url: base, token: 'bot-token', instance: 'bot-1', manifest: { release: '2.1.0-hotfix', models: [{ id: 'open-model-7b', digest: 'sha256:good' }] } });
    const guards = createPipeline([quotaGuard({ rules: [{ id: 'person', windowMs: 3_600_000, max: () => client.setting('perPersonPerHour', 2), subject: (c) => String(c.meta?.['person'] ?? '') || null }] })]);
    await client.refresh();
    expect(client.bundle()?.policies).not.toHaveProperty('register');
    for (const person of ['ann', 'ann', 'ann', 'bob']) {
      const r = await guards.run('input', { text: 'printer?', meta: { person } });
      client.record({ outcome: r.blocked?.outcome ?? 'answered', latencyMs: { total: 1200 } });
    }
    await client.report();

    const alerts = (await get('/v1/alerts')).alerts as { id: string; text: string }[];
    expect(alerts.map((a) => a.id)).not.toContain('unenforced:helpdesk:helpdesk-bot');
    expect(alerts.find((a) => a.id === 'unapproved_version:helpdesk:helpdesk-bot:bot-1')!.text).toMatch(/2\.1\.0-hotfix is not the approved 2\.0\.0/);
    const metrics = await get('/v1/metrics?bucket=day&feature=helpdesk-bot');
    expect(metrics.points[0].outcomes).toEqual({ answered: 3, 'blocked:quota:over:person': 1 });
    expect(metrics.points[0].latency.total.p90).toBe(2000);
  });

  it('opens an incident, measures how fast a stop reached the assistant, and exports the evidence', async () => {
    const startedAt = new Date().toISOString();
    expect((await post('/v1/policy/incidents/inc-1', { value: { title: 'Wrong VPN steps', severity: 'medium', features: ['helpdesk-bot'], startedAt, description: 'Answers gave old VPN steps' }, reason: 'user reports', actor: admin })).status).toBe(200);
    const stop = await (await post('/v1/policy/switches/helpdesk-bot', { value: { on: false }, reason: 'stop until the base is fixed', actor: admin })).json();
    const seq = stop.entries[0].seq;
    const client = new PolicyClient({ feature: 'helpdesk-bot', url: base, token: 'bot-token', instance: 'bot-1' });
    await client.refresh();
    await client.refresh();   // the next poll carries the version it now holds
    expect(client.isOn()).toBe(false);
    const p = await get(`/v1/propagation/${seq}`);
    expect(p).toMatchObject({ seq, reached: 1, waiting: 0 });
    expect((await post('/v1/drills', { seq, reason: 'stop reached the assistant', actor: admin })).status).toBe(200);
    expect((await post('/v1/policy/incidents/inc-1', { value: { title: 'Wrong VPN steps', severity: 'medium', status: 'closed', features: ['helpdesk-bot'], startedAt, description: 'Answers gave old VPN steps', cause: 'An old article was still published', actions: 'Article withdrawn' }, reason: 'fixed', actor: admin })).status).toBe(200);
    const e = await get('/v1/incidents/inc-1/export');
    expect(e.history.map((x: { after: { status: string } }) => x.after.status)).toEqual(['open', 'closed']);
    expect(e.acts.map((x: { action: string }) => x.action)).toEqual(expect.arrayContaining(['switch.set', 'drill.record']));
    expect(e.proof.verify.ok).toBe(true);
  });
});
