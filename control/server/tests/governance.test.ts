import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { AddressInfo } from 'node:net';
import { afterEach, describe, expect, it } from 'vitest';
import { LATENCY_BOUNDS_MS } from '@dqa-ai-solutions/ai-control-contract';
import type { Window } from '@dqa-ai-solutions/ai-control-contract';
import {
  AlertWatch, createControlServer, evaluateAlerts, incidentReport, incidentsKind, Ledger, Monitor, periodReport, PolicyStore,
  registerKind, settingsKind, switchesKind,
} from '../src/index.js';
import type { RegisteredSystem } from '../src/index.js';

const dirs: string[] = [];
const tmp = () => { const d = fs.mkdtempSync(path.join(os.tmpdir(), 'aic-gov-')); dirs.push(d); return d; };
afterEach(() => { for (const d of dirs.splice(0)) fs.rmSync(d, { recursive: true, force: true }); });

const who = { id: 'u1', name: 'Admin One' };
const FEATURES = [{ key: 'all', label: 'Everything' }, { key: 'chat', label: 'Chat' }, { key: 'triage', label: 'Triage' }];
const make = (dir = tmp()) => new PolicyStore(new Ledger(dir), [
  switchesKind(FEATURES),
  settingsKind({ errorShare: { label: 'Error share', default: 0.2, min: 0, max: 1 } }),
  registerKind(),
  incidentsKind(),
]);
const SYSTEM = {
  name: 'Help assistant',
  purpose: 'Answers staff questions from the published handbook',
  users: 'Staff', affected: 'Staff and the customers they serve',
  riskLevel: 'limited',
  risks: [{ risk: 'Wrong answer taken as policy', mitigation: 'Every answer cites its source; a report-wrong button' }],
  oversight: 'Answers cite sources; the stop switch; logs read only with a reason',
  roles: { accountable: 'Head of support', approveRelease: 'AI lead', stop: 'AI operations', readLogs: 'AI operations' },
  features: ['chat'],
  models: [{ id: 'some-model', digest: 'sha256:aaa', license: 'Apache-2.0', provider: 'Example Lab' }],
  data: [{ source: 'Handbook', provenance: 'Published by the policy office' }],
  approved: { release: '1.4.0', modelDigests: ['sha256:aaa'] },
  assessedOn: '2026-06-01',
  reviewEveryDays: 365,
};
const h = (m: Record<string, string>) => (n: string) => m[n];
const hist = (ms: number) => LATENCY_BOUNDS_MS.map((b, i) => (i === LATENCY_BOUNDS_MS.findIndex((x) => ms <= x) ? 1 : 0)).concat(ms > LATENCY_BOUNDS_MS.at(-1)! ? 1 : 0);
const win = (at: string, outcomes: Record<string, number>, ms?: number): Window => ({ from: at, to: at, outcomes, ...(ms ? { latency: { total: hist(ms).map((x) => x * Object.values(outcomes).reduce((a, b) => a + b, 0)) } } : {}) });

describe('register and incidents', () => {
  it('keeps the register in the ledger, out of what the services get', () => {
    const s = make();
    expect(s.change('register', 'help', SYSTEM, 'first assessment', who).ok).toBe(true);
    expect((s.bundle().policies['register'] as { systems: RegisteredSystem[] }).systems[0]).toMatchObject({ id: 'help', riskLevel: 'limited', changedBy: who });
    expect(s.servedBundle().policies).not.toHaveProperty('register');
    expect(s.servedBundle().policies).toHaveProperty('switches');
    const r = s.change('register', 'help', { ...SYSTEM, risks: [] }, 'drop the risks', who);
    expect(r).toMatchObject({ ok: false, code: 'invalid' });
    expect(s.change('register', 'help', SYSTEM, 'same again', who)).toMatchObject({ ok: false, code: 'unchanged' });
  });

  it('never removes an incident, needs a cause to close it, and a roll back leaves it as it stands', () => {
    const s = make();
    const open = { title: 'Leaked a phone number', severity: 'high', status: 'open', features: ['chat'], startedAt: '2026-12-01T08:00:00Z', description: 'An answer showed a number' };
    expect(s.change('incidents', 'inc-1', open, 'reported by a user', who).ok).toBe(true);
    expect(s.change('incidents', 'inc-1', null, 'try to remove', who)).toMatchObject({ ok: false, id: 'incident_keep' });
    expect(s.change('incidents', 'inc-1', { ...open, status: 'closed' }, 'close it', who)).toMatchObject({ ok: false, code: 'invalid' });
    expect(s.change('incidents', 'inc-1', { ...open, status: 'closed', cause: 'Masking skipped a format' }, 'fixed and closed', who).ok).toBe(true);
    s.change('switches', 'chat', { on: false }, 'unrelated stop', who);
    expect(s.rollback(0, 'back to the start', who).ok).toBe(true);
    const inc = (s.bundle().policies['incidents'] as { incidents: { status: string; closedAt: string | null }[] }).incidents[0]!;
    expect(inc.status).toBe('closed');
    expect(inc.closedAt).not.toBeNull();
  });
});

describe('propagation and drills', () => {
  it('measures when each service first held a change, and writes a drill into the ledger', () => {
    const s = make();
    const t0 = Date.parse('2026-12-06T10:00:00Z');
    const ledgerOf = () => s.ledger.id;
    s.heard(h({ 'x-ai-feature': 'chat', 'x-ai-instance': 'a', 'x-policy-seq': '0', 'x-policy-ledger': ledgerOf() }), () => true, new Date(t0 - 1000));
    const changed = s.change('switches', 'chat', { on: false }, 'drill: stop chat', who);
    if (!changed.ok) throw new Error('change');
    const at = Date.parse(changed.entries[0]!.at);
    s.heard(h({ 'x-ai-feature': 'chat', 'x-ai-instance': 'a', 'x-policy-seq': '0', 'x-policy-ledger': ledgerOf() }), () => true, new Date(at + 5_000));
    s.heard(h({ 'x-ai-feature': 'chat', 'x-ai-instance': 'b', 'x-policy-seq': '0', 'x-policy-ledger': ledgerOf() }), () => true, new Date(at + 6_000));
    s.heard(h({ 'x-ai-feature': 'chat', 'x-ai-instance': 'a', 'x-policy-seq': '1', 'x-policy-ledger': ledgerOf() }), () => true, new Date(at + 42_000));
    const p = s.propagation(1)!;
    expect(p).toMatchObject({ seq: 1, reached: 1, waiting: 1, maxMs: 42_000 });
    expect(p.clients.find((c) => c.instance === 'b')).toMatchObject({ reachedAt: null });
    const d = s.recordDrill(1, 'quarterly stop drill', who);
    expect(d.ok && d.entry.action).toBe('drill.record');
    expect(d.ok && (d.entry.after as { maxMs: number }).maxMs).toBe(42_000);
    expect(s.recordDrill(99, 'no such version', who)).toMatchObject({ ok: false, id: 'drill_seq' });
    expect(s.ledger.verify().ok).toBe(true);
  });
});

describe('monitor', () => {
  it('keeps windows by hour and day across a restart, and quantiles from the histograms', () => {
    const dir = tmp();
    const m = new Monitor(dir);
    const t = Date.parse('2026-12-06T10:15:00Z');
    m.report({ feature: 'chat', instance: 'a', window: win('2026-12-06T10:14:00Z', { answered: 8, error: 2 }, 800) }, t);
    m.report({ feature: 'chat', instance: 'b', window: win('2026-12-06T11:20:00Z', { answered: 5 }, 12_000) }, t + 3_900_000);
    m.report({ feature: 'triage', instance: 'c', window: win('2026-12-06T11:21:00Z', { answered: 1 }) }, t + 3_960_000);
    const again = new Monitor(dir);
    const byHour = again.series({ from: Date.parse('2026-12-06T00:00:00Z'), to: Date.parse('2026-12-07T00:00:00Z'), bucket: 'hour', feature: 'chat' });
    expect(byHour.map((p) => [p.start, p.turns])).toEqual([['2026-12-06T10:00:00.000Z', 10], ['2026-12-06T11:00:00.000Z', 5]]);
    expect(byHour[0]!.latency['total']!.p90).toBe(1000);
    expect(byHour[1]!.latency['total']!.p90).toBe(20_000);
    const byDay = again.series({ from: Date.parse('2026-12-06T00:00:00Z'), to: Date.parse('2026-12-07T00:00:00Z'), bucket: 'day' });
    expect(byDay).toHaveLength(1);
    expect(byDay[0]!.outcomes).toEqual({ answered: 14, error: 2 });
  });

  it('deletes days older than the retention', () => {
    const dir = tmp();
    fs.mkdirSync(path.join(dir, 'metrics'), { recursive: true });
    fs.writeFileSync(path.join(dir, 'metrics', '2020-01-01.jsonl'), '');
    new Monitor(dir, { retentionDays: 30 });
    expect(fs.existsSync(path.join(dir, 'metrics', '2020-01-01.jsonl'))).toBe(false);
  });
});

describe('alerts', () => {
  const setup = () => {
    const s = make();
    const m = new Monitor(tmp());
    s.change('register', 'help', SYSTEM, 'first assessment', who);
    return { s, m };
  };

  it('a switch the register names with nothing enforcing it; a version not approved; an overdue review', () => {
    const { s, m } = setup();
    const now = Date.parse('2027-07-01T00:00:00Z');
    let ids = evaluateAlerts(s, m, {}, now).map((a) => a.id);
    expect(ids).toContain('unenforced:help:chat');
    expect(ids).toContain('review_overdue:help');
    s.heard(h({ 'x-ai-feature': 'chat', 'x-ai-instance': 'a', 'x-policy-seq': String(s.ledger.seq), 'x-policy-ledger': s.ledger.id }), () => true, new Date(now - 1000));
    m.report({ feature: 'chat', instance: 'a', manifest: { release: '1.5.0-rc', models: [{ id: 'some-model', digest: 'sha256:bbb' }] } }, now - 1000);
    const alerts = evaluateAlerts(s, m, {}, now);
    ids = alerts.map((a) => a.id);
    expect(ids).not.toContain('unenforced:help:chat');
    const u = alerts.find((a) => a.id === 'unapproved_version:help:chat:a')!;
    expect(u.severity).toBe('warning');
    expect(u.text).toMatch(/1\.5\.0-rc is not the approved 1\.4\.0.*sha256:bbb is not approved/);
  });

  it('a service behind, refusing, silent; a stop left on; an incident not reported in time', () => {
    const s = make();
    const t0 = Date.now() - 3 * 86_400_000;
    s.heard(h({ 'x-ai-feature': 'chat', 'x-ai-instance': 'a', 'x-policy-seq': '0', 'x-policy-ledger': s.ledger.id, 'x-policy-error': 'schema%202' }), () => true, new Date());
    s.heard(h({ 'x-ai-feature': 'triage', 'x-ai-instance': 'b', 'x-policy-seq': '0', 'x-policy-ledger': s.ledger.id }), () => true, new Date(Date.now() - 600_000));
    s.change('switches', 'chat', { on: false }, 'incident 7', who, );
    s.change('incidents', 'inc-2', { title: 'Odd answers', severity: 'serious', features: ['chat'], startedAt: new Date(t0).toISOString(), description: 'Answers made things up' }, 'opened', who);
    const later = Date.now() + 4 * 86_400_000;   // past the 72 hours to report
    // the client keeps polling, still on version 0
    s.heard(h({ 'x-ai-feature': 'chat', 'x-ai-instance': 'a', 'x-policy-seq': '0', 'x-policy-ledger': s.ledger.id, 'x-policy-error': 'schema%202' }), () => true, new Date(later - 1000));
    const ids = evaluateAlerts(s, undefined, { reportWithinHours: { serious: 72 } }, later).map((a) => a.id);
    expect(ids).toEqual(expect.arrayContaining(['client_refused:chat:a', 'client_behind:chat:a', 'switch_off_long:chat', 'incident_report_due:inc-2', 'incident_open:inc-2']));
    expect(ids).not.toContain('client_silent:triage:b');  // gone after a day: no longer called silent
    expect(evaluateAlerts(s, undefined, {}, Date.now()).map((a) => a.id)).toContain('client_silent:triage:b');
  });

  it('threshold rules over the recent windows, with a threshold an administrator tunes as a setting', () => {
    const { s, m } = setup();
    const now = Date.now();
    m.report({ feature: 'chat', instance: 'a', window: win(new Date(now - 60_000).toISOString(), { answered: 30, error: 10 }, 15_000) }, now - 60_000);
    const rules = [
      { id: 'errors', kind: 'share', outcome: 'error', over: { setting: 'errorShare', fallback: 0.5 }, windowMinutes: 15, severity: 'warning' },
      { id: 'slow', kind: 'latency', name: 'total', q: 0.9, overMs: 10_000, windowMinutes: 15, severity: 'critical', feature: 'chat' },
      { id: 'few', kind: 'share', outcome: 'error', over: 0, windowMinutes: 15, minTurns: 1000, severity: 'info' },
    ] as const;
    let alerts = evaluateAlerts(s, m, { rules: [...rules] }, now);
    expect(alerts.find((a) => a.id === 'rule:errors')!.text).toMatch(/25% of 40 turns ended "error".*limit 20%/);
    expect(alerts.find((a) => a.id === 'rule:slow')).toMatchObject({ severity: 'critical' });
    expect(alerts[0]!.severity).toBe('critical');
    expect(alerts.find((a) => a.id === 'rule:few')).toBeUndefined();
    s.change('settings', 'errorShare', { value: 0.3 }, 'raise while the model is replaced', who);
    alerts = evaluateAlerts(s, m, { rules: [...rules], messages: { rule_latency: 'Chậm: {value} ms' } }, now);
    expect(alerts.find((a) => a.id === 'rule:errors')).toBeUndefined();
    expect(alerts.find((a) => a.id === 'rule:slow')!.text).toBe('Chậm: 20000 ms');
  });

  it('a watch hands over an alert once when it begins and says when it ends', async () => {
    let current = [{ id: 'x', severity: 'warning' as const, message: 'm', params: {}, text: 't' }];
    const seen: string[][] = [];
    const w = new AlertWatch(() => current, (began, ended) => { seen.push([...began.map((a) => `+${a.id}`), ...ended.map((id) => `-${id}`)]); });
    await w.tick(); await w.tick();
    current = [];
    await w.tick();
    expect(seen).toEqual([['+x'], ['-x']]);
  });
});

describe('evidence', () => {
  it('a period report and an incident report carry the lines they quote and a check of the whole chain', () => {
    const s = make();
    const m = new Monitor(tmp());
    s.change('register', 'help', SYSTEM, 'first assessment', who);
    s.change('incidents', 'inc-3', { title: 'Slow', severity: 'low', features: ['chat'], startedAt: new Date().toISOString(), description: 'Slow answers' }, 'opened', who);
    s.change('switches', 'chat', { on: false }, 'stop while looking', who);
    m.report({ feature: 'chat', instance: 'a', window: win(new Date().toISOString(), { answered: 3 }) });
    const p = periodReport(s, m, { from: Date.now() - 86_400_000, to: Date.now() + 1000 });
    expect(p.proof).toMatchObject({ seq: 3, verify: { ok: true, count: 3 }, head: s.ledger.head });
    expect(p.actCounts).toEqual({ 'system.set': 1, 'incident.set': 1, 'switch.set': 1 });
    expect(p.register.map((x) => x.id)).toEqual(['help']);
    expect(p.usage.byDay[0]!.turns).toBe(3);
    const i = incidentReport(s, m, 'inc-3')!;
    expect(i.history.map((e) => e.action)).toEqual(['incident.set']);
    expect(i.acts.map((e) => e.action)).toContain('switch.set');
    expect(incidentReport(s, m, 'nope')).toBeNull();
  });
});

describe('http', () => {
  it('reports, metrics, running, alerts, propagation, drills, exports — and services never see the register', async () => {
    const s = make();
    const m = new Monitor(tmp());
    s.change('register', 'help', SYSTEM, 'first assessment', who);
    const srv = createControlServer({ store: s, monitor: m, readTokens: ['r'], writeTokens: ['w'] }).listen(0);
    await new Promise((r) => srv.once('listening', r));
    const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
    const call = (p: string, token: string, body?: unknown) => fetch(`${base}${p}`, {
      method: body ? 'POST' : 'GET', headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json', 'x-ai-feature': 'chat', 'x-ai-instance': 'a' }, ...(body ? { body: JSON.stringify(body) } : {}),
    });
    try {
      expect((await (await call('/v1/policy', 'r')).json()).policies).not.toHaveProperty('register');
      expect((await (await call('/v1/policy', 'w')).json()).policies).toHaveProperty('register');
      const at = new Date().toISOString();
      expect((await call('/v1/report', 'r', { feature: 'chat', instance: 'a', manifest: { release: '1.4.0', models: [{ id: 'some-model', digest: 'sha256:aaa' }] }, window: win(at, { answered: 4 }, 300) })).status).toBe(200);
      expect((await call('/v1/report', 'r', { feature: 'nope', instance: 'a' })).status).toBe(400);
      expect((await call('/v1/report', 'r', { feature: 'chat', instance: 'a', window: { from: at, to: at, outcomes: { answered: -1 } } })).status).toBe(400);
      expect((await call('/v1/metrics', 'r')).status).toBe(403);
      const metrics = await (await call('/v1/metrics?bucket=hour&feature=chat', 'w')).json();
      expect(metrics.points[0]).toMatchObject({ turns: 4 });
      expect((await call('/v1/metrics?bucket=week', 'w')).status).toBe(400);
      const running = await (await call('/v1/running', 'w')).json();
      expect(running.running[0]).toMatchObject({ feature: 'chat', instance: 'a', system: 'help', unapproved: [], live: true });
      const alerts = (await (await call('/v1/alerts', 'w')).json()).alerts.map((a: { id: string }) => a.id);
      expect(alerts).not.toContain('unenforced:help:chat');
      expect((await (await call('/v1/propagation/1', 'w')).json())).toMatchObject({ seq: 1 });
      expect((await call('/v1/propagation/9', 'w')).status).toBe(404);
      expect((await call('/v1/drills', 'w', { seq: 1, reason: 'drill after release', actor: who })).status).toBe(200);
      const exp = await (await call('/v1/export', 'w')).json();
      expect(exp).toMatchObject({ kind: 'period', proof: { verify: { ok: true } } });
      expect(exp.actCounts['drill.record']).toBe(1);
      expect((await call('/v1/export?from=2020-01-01&to=2026-01-01', 'w')).status).toBe(400);
      expect((await call('/v1/incidents/none/export', 'w')).status).toBe(404);
    } finally { srv.close(); }
  });

  it('without a monitor the report route is absent, so clients stop sending', async () => {
    const srv = createControlServer({ store: make(), readTokens: ['r'] }).listen(0);
    await new Promise((r) => srv.once('listening', r));
    try {
      const r = await fetch(`http://127.0.0.1:${(srv.address() as AddressInfo).port}/v1/report`, { method: 'POST', headers: { authorization: 'Bearer r' }, body: '{}' });
      expect(r.status).toBe(404);
    } finally { srv.close(); }
  });
});
