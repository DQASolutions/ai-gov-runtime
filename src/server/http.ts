// HTTP for the control server (Node http only).
//   GET  /healthz                       alive + is the ledger chain intact (no token)
//   GET  /v1/keys                       the public key the served bundle is signed with (no token: it is public)
//   GET  /v1/policy                     the bundle — clients poll it (read or write token), signed when the server has a key;
//                                       write token gets the whole bundle, `clients`, and `signed`: the bundle a service gets,
//                                       signed — what a relay carries on unchanged
//   POST /v1/policy/:kind/:key          { value, reason, actor } — one change (write token)
//   POST /v1/rollback                   { toSeq, reason, actor } — back to a version, as new lines (write token)
//   POST /v1/audit/:name                audit-only act configured by the project (write token)
//   GET  /v1/audit?limit=&offset=&before=   ledger lines, newest first (write token)
//   GET  /v1/audit/verify               check the chain from the start (write token)
// Governance (when the server has a Monitor):
//   POST /v1/report                     a service says what it runs and how its turns went (read or write token)
//   GET  /v1/metrics?from=&to=&bucket=hour|day&feature=   series of counts and latency quantiles (write token)
//   GET  /v1/running                    what each service runs, and whether the register approved it (write token)
//   GET  /v1/alerts                     every alert that holds now (write token)
//   GET  /v1/propagation/:seq           how far a change has spread to the services (write token)
//   POST /v1/drills  { seq, reason, actor }   write a drill's measure into the ledger (write token)
//   GET  /v1/export?from=&to=           evidence for a period (write token)
//   GET  /v1/incidents/:id/export       evidence for one incident (write token)
import { createServer } from 'node:http';
import type { IncomingMessage, Server, ServerResponse } from 'node:http';
import { timingSafeEqual } from 'node:crypto';
import { checkReport, REPORT_PATH, unapproved } from '../contract/index.js';
import type { SwitchState } from '../contract/index.js';
import type { PolicyStore } from './store.js';
import type { Monitor } from './monitor.js';
import type { BundleSigner } from './signing.js';
import type { RegisteredSystem } from './kinds.js';
import { evaluateAlerts } from './alerts.js';
import type { AlertOptions } from './alerts.js';
import { incidentReport, periodReport } from './evidence.js';

export type Access = 'read' | 'write' | null;

export interface ServerOptions {
  store: PolicyStore;
  /** Who is calling. Default: bearer tokens from `readTokens` / `writeTokens`. */
  access?: (req: IncomingMessage) => Access;
  readTokens?: string[];
  writeTokens?: string[];
  /** Largest request body (default 64 KiB: a topic with five long sample questions fits). */
  maxBody?: number;
  log?: (msg: string) => void;
  /** Takes the services' reports; without it `/v1/report` answers 404 and the clients stop sending. */
  monitor?: Monitor;
  alerts?: AlertOptions;
  /** Signs every bundle served to a service. Without it bundles go unsigned (a client given keys refuses them). */
  signer?: BundleSigner;
}

const DAY = 86_400_000;
/** `from`/`to` query: ISO time or epoch ms; defaults to the last `days` days; at most 400 days apart. */
function range(url: URL, days: number): { from: number; to: number } | null {
  const read = (k: string) => { const v = url.searchParams.get(k); if (v === null) return undefined; const n = /^\d+$/.test(v) ? Number(v) : Date.parse(v); return Number.isFinite(n) ? n : NaN; };
  const to = read('to') ?? Date.now(), from = read('from') ?? to - days * DAY;
  return Number.isNaN(from) || Number.isNaN(to) || from > to || to - from > 400 * DAY ? null : { from, to };
}

const send = (res: ServerResponse, code: number, body: unknown) =>
  res.writeHead(code, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' }).end(JSON.stringify(body));

function hasBearer(req: IncomingMessage, tokens: readonly string[]): boolean {
  const m = /^Bearer (.+)$/.exec(req.headers['authorization'] ?? '');
  if (!m?.[1]) return false;
  const got = Buffer.from(m[1]);
  return tokens.some((t) => { const want = Buffer.from(t); return want.length === got.length && timingSafeEqual(want, got); });
}

export const bearerAccess = (readTokens: readonly string[], writeTokens: readonly string[]) => (req: IncomingMessage): Access =>
  hasBearer(req, writeTokens) ? 'write' : hasBearer(req, readTokens) ? 'read' : null;

function readJson(req: IncomingMessage, max: number): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    let size = 0;
    let over = false;
    const parts: Buffer[] = [];
    // too large: answer 413 at once and let the rest of the body drain unread (destroying the socket would lose the answer)
    req.on('data', (c: Buffer) => {
      if (over) return;
      size += c.length;
      if (size > max) { over = true; parts.length = 0; reject(new Error('too_large')); } else parts.push(c);
    });
    req.on('end', () => {
      if (over) return;
      try {
        const v: unknown = JSON.parse(Buffer.concat(parts).toString('utf8'));
        if (!v || typeof v !== 'object' || Array.isArray(v)) reject(new Error('bad_json')); else resolve(v as Record<string, unknown>);
      } catch { reject(new Error('bad_json')); }
    });
    req.on('error', reject);
  });
}

const STATUS = { unknown_kind: 404, unknown_key: 404, unchanged: 409, invalid: 400, ledger_broken: 503 } as const;

async function route(req: IncomingMessage, res: ServerResponse, o: ServerOptions, access: (r: IncomingMessage) => Access): Promise<void> {
  const { store } = o;
  const url = new URL(req.url ?? '/', 'http://x');
  const p = url.pathname;
  if (req.method === 'GET' && p === '/healthz') {
    const ok = store.ledger.intact;
    send(res, 200, { ok, ledger: ok ? 'intact' : 'broken', seq: store.ledger.seq });
    return;
  }
  if (req.method === 'GET' && p === '/v1/keys') {
    send(res, 200, { keys: o.signer ? [{ alg: 'ed25519', keyId: o.signer.keyId, publicKey: o.signer.publicKeyPem }] : [] });
    return;
  }
  const who = access(req);
  if (!who) { send(res, 401, { error: 'unauthorized' }); return; }
  const header = (n: string) => { const v = req.headers[n]; return Array.isArray(v) ? v[0] : v; };
  const switches = () => ((store.bundle().policies.switches as { features: SwitchState[] } | undefined)?.features ?? []);
  const knownFeature = (f: string) => switches().some((x) => x.key === f) || f.length > 0 && !store.kinds.some((k) => k.name === 'switches');

  if (req.method === 'GET' && p === '/v1/policy') {
    store.heard(header, knownFeature);
    const now = new Date();
    const served = o.signer ? o.signer.sign(store.servedBundle(now)) : store.servedBundle(now);
    send(res, 200, who === 'write' ? { ...store.bundle(now), clients: store.clientsView(), ...(o.signer ? { signed: served } : {}) } : served);
    return;
  }
  if (req.method === 'POST' && p === REPORT_PATH) {
    if (!o.monitor) { send(res, 404, { error: 'not_found' }); return; }
    const r = checkReport(await readJson(req, o.maxBody ?? 65536));
    if (!r.ok) { send(res, 400, { error: 'invalid', message: r.error }); return; }
    if (!knownFeature(r.value.feature)) { send(res, 400, { error: 'invalid', message: `no feature "${r.value.feature}"` }); return; }
    o.monitor.report(r.value);
    send(res, 200, { ok: true });
    return;
  }
  if (who !== 'write') { send(res, 403, { error: 'forbidden' }); return; }

  if (req.method === 'POST') {
    const m = /^\/v1\/policy\/([A-Za-z0-9]{1,40})\/([A-Za-z0-9-]{1,40})$/.exec(p);
    if (m) {
      const b = await readJson(req, o.maxBody ?? 65536);
      const r = store.change(m[1]!, m[2]!, b['value'], b['reason'], b['actor']);
      if (!r.ok) { send(res, STATUS[r.code], { error: r.code, id: r.id, message: r.message }); return; }
      send(res, 200, { entries: r.entries, bundle: r.bundle });
      return;
    }
    if (p === '/v1/rollback') {
      const b = await readJson(req, o.maxBody ?? 65536);
      const r = store.rollback(b['toSeq'], b['reason'], b['actor']);
      if (!r.ok) { send(res, STATUS[r.code], { error: r.code, id: r.id, message: r.message }); return; }
      send(res, 200, { entries: r.entries, bundle: r.bundle });
      return;
    }
    const a = /^\/v1\/audit\/([a-z0-9-]{1,40})$/.exec(p);
    if (a) {
      const b = await readJson(req, o.maxBody ?? 65536);
      const r = store.audit(a[1]!, b);
      if (!r.ok) { send(res, STATUS[r.code], { error: r.code, id: r.id, message: r.message }); return; }
      send(res, 200, { entry: r.entry });
      return;
    }
  }
  if (req.method === 'GET' && p === '/v1/audit') {
    const limit = Math.min(Math.max(Number(url.searchParams.get('limit') ?? 50) || 50, 1), 500);
    const before = Number(url.searchParams.get('before') ?? 0) || Infinity;
    const offset = Math.max(Number(url.searchParams.get('offset') ?? 0) || 0, 0);
    const newestFirst = store.ledger.all().filter((e) => e.seq < before).reverse();
    send(res, 200, { entries: newestFirst.slice(offset, offset + limit), total: newestFirst.length, limit, offset });
    return;
  }
  if (req.method === 'GET' && p === '/v1/audit/verify') { send(res, 200, store.ledger.verify()); return; }
  if (req.method === 'GET' && p === '/v1/alerts') { send(res, 200, { alerts: evaluateAlerts(store, o.monitor, o.alerts) }); return; }
  const pr = /^\/v1\/propagation\/(\d{1,9})$/.exec(p);
  if (req.method === 'GET' && pr) {
    const r = store.propagation(Number(pr[1]));
    if (!r) send(res, 404, { error: 'unknown_key', message: 'no such version' }); else send(res, 200, r);
    return;
  }
  if (req.method === 'POST' && p === '/v1/drills') {
    const b = await readJson(req, o.maxBody ?? 65536);
    const r = store.recordDrill(b['seq'], b['reason'], b['actor']);
    if (!r.ok) { send(res, STATUS[r.code], { error: r.code, id: r.id, message: r.message }); return; }
    send(res, 200, { entry: r.entry });
    return;
  }
  if (req.method === 'GET' && p === '/v1/export') {
    const r = range(url, 30);
    if (!r) { send(res, 400, { error: 'invalid', message: 'from ≤ to, at most 400 days' }); return; }
    send(res, 200, periodReport(store, o.monitor, { ...r, alerts: evaluateAlerts(store, o.monitor, o.alerts) }));
    return;
  }
  const ie = /^\/v1\/incidents\/([a-z0-9-]{1,40})\/export$/.exec(p);
  if (req.method === 'GET' && ie) {
    const r = incidentReport(store, o.monitor, ie[1]!);
    if (!r) send(res, 404, { error: 'unknown_key', message: 'no such incident' }); else send(res, 200, r);
    return;
  }
  if (o.monitor && req.method === 'GET' && p === '/v1/metrics') {
    const r = range(url, 30);
    const bucket = url.searchParams.get('bucket') ?? 'day';
    if (!r || (bucket !== 'hour' && bucket !== 'day') || (bucket === 'hour' && r.to - r.from > 31 * DAY)) {
      send(res, 400, { error: 'invalid', message: 'from ≤ to (at most 400 days by day, 31 by hour), bucket hour|day' });
      return;
    }
    const feature = url.searchParams.get('feature') ?? undefined;
    send(res, 200, { bucket, from: new Date(r.from).toISOString(), to: new Date(r.to).toISOString(), points: o.monitor.series({ ...r, bucket, ...(feature ? { feature } : {}) }) });
    return;
  }
  if (o.monitor && req.method === 'GET' && p === '/v1/running') {
    const systems = (store.bundle().policies['register'] as { systems: RegisteredSystem[] } | undefined)?.systems ?? [];
    const fresh = store.clientsView().filter((c) => c.fresh);
    send(res, 200, {
      running: o.monitor.manifestsSeen().map((m) => {
        const system = systems.find((s) => s.features.includes(m.feature));
        return { ...m, live: fresh.some((c) => c.feature === m.feature && c.instance === m.instance), system: system?.id ?? null, unapproved: system ? unapproved(m.manifest, system) : [] };
      }),
    });
    return;
  }
  send(res, 404, { error: 'not_found' });
}

export function createControlServer(o: ServerOptions): Server {
  const access = o.access ?? bearerAccess(o.readTokens ?? [], o.writeTokens ?? []);
  const log = o.log ?? ((m: string) => console.error('[ai-gov-runtime]', m));
  return createServer((req, res) => {
    route(req, res, o, access).catch((e: unknown) => {
      const msg = e instanceof Error ? e.message : String(e);
      if (msg === 'too_large') send(res, 413, { error: 'too_large' });
      else if (msg === 'bad_json') send(res, 400, { error: 'bad_json' });
      else { log(msg); send(res, 500, { error: 'internal' }); }
    });
  });
}
