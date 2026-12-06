// Governance shapes: what an AI service says it runs and how its turns went, the register of AI systems, incidents.
// Pure: no Node builtin, no I/O. The control families follow the common AI governance frameworks (ISO/IEC 42001 Annex A,
// NIST AI RMF, EU AI Act Art. 9–15, 72–73, OWASP LLM Top 10): an inventory with risks, owners and oversight; the version
// that runs, traceable to an approved one; monitoring after deployment with alerts; incident records with evidence.
import type { Actor, Checked } from './index.js';

const bad = (error: string): { ok: false; error: string } => ({ ok: false, error });
const str = (v: unknown): v is string => typeof v === 'string';
const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);
const len = (s: string) => [...s].length;

// ── manifest: what a running service is made of ──────────────────────────────────────────────────────────────────────

/** A model a service calls. `digest` is the checksum of the weights (or the provider's model version id). */
export interface ModelRef { id: string; revision?: string; digest?: string; provider?: string; license?: string }

/** What one running instance is made of. Every field optional; what is given is compared with the register. */
export interface Manifest {
  /** Release (build) identifier of the service. */
  release?: string;
  models?: ModelRef[];
  /** Other versioned parts, by name: `prompt`, `knowledge`, `runtime`, `guards`… */
  components?: Record<string, string>;
  startedAt?: string;
}

export const MANIFEST_LIMITS = { models: 10, components: 30, value: 200 } as const;

export function checkManifest(v: unknown): Checked<Manifest> {
  if (!isObj(v)) return bad('manifest: an object');
  const out: Manifest = {};
  const short = (x: unknown, what: string): string | { error: string } =>
    str(x) && x.trim() && len(x) <= MANIFEST_LIMITS.value ? x.trim() : { error: `${what}: 1–${MANIFEST_LIMITS.value} characters` };
  if (v['release'] !== undefined) { const r = short(v['release'], 'release'); if (!str(r)) return bad(r.error); out.release = r; }
  if (v['startedAt'] !== undefined) {
    if (!str(v['startedAt']) || Number.isNaN(Date.parse(v['startedAt']))) return bad('startedAt: an ISO time');
    out.startedAt = v['startedAt'];
  }
  if (v['models'] !== undefined) {
    if (!Array.isArray(v['models']) || v['models'].length > MANIFEST_LIMITS.models) return bad(`models: at most ${MANIFEST_LIMITS.models}`);
    out.models = [];
    for (const m of v['models']) {
      if (!isObj(m)) return bad('models: { id, revision?, digest?, provider?, license? }');
      const ref: Record<string, string> = {};
      for (const k of ['id', 'revision', 'digest', 'provider', 'license'] as const) {
        if (m[k] === undefined) { if (k === 'id') return bad('models: id is required'); continue; }
        const r = short(m[k], `models.${k}`); if (!str(r)) return bad(r.error); ref[k] = r;
      }
      out.models.push(ref as unknown as ModelRef);
    }
  }
  if (v['components'] !== undefined) {
    const c = v['components'];
    if (!isObj(c) || Object.keys(c).length > MANIFEST_LIMITS.components) return bad(`components: at most ${MANIFEST_LIMITS.components} names`);
    out.components = {};
    for (const [k, x] of Object.entries(c)) {
      if (!/^[a-zA-Z0-9._-]{1,40}$/.test(k)) return bad(`components: name "${k.slice(0, 40)}"`);
      const r = short(x, `components.${k}`); if (!str(r)) return bad(r.error); out.components[k] = r;
    }
  }
  return { ok: true, value: out };
}

// ── metrics: how the turns of one window went ────────────────────────────────────────────────────────────────────────

/** Upper bounds (ms) of the latency buckets; one more bucket counts everything above the last. Fixed, so windows add up. */
export const LATENCY_BOUNDS_MS = [100, 250, 500, 1000, 2000, 5000, 10_000, 20_000, 30_000, 60_000, 120_000] as const;

/** Counts of one window. `outcomes` uses the shared outcome words (`answered`, `blocked:<guard>:<code>`, …). */
export interface Window {
  from: string;
  to: string;
  outcomes: Record<string, number>;
  /** Histograms by name (`total`, `queue`, `firstToken`…): LATENCY_BOUNDS_MS.length + 1 counts. */
  latency?: Record<string, number[]>;
  /** Plain sums by name (`tokensIn`, `tokensOut`…). */
  sums?: Record<string, number>;
}

export interface Report { feature: string; instance: string; manifest?: Manifest; window?: Window }

const count = (x: unknown) => typeof x === 'number' && Number.isInteger(x) && x >= 0;

export function checkWindow(v: unknown): Checked<Window> {
  if (!isObj(v)) return bad('window: an object');
  const from = v['from'], to = v['to'];
  if (!str(from) || !str(to) || Number.isNaN(Date.parse(from)) || Number.isNaN(Date.parse(to)) || Date.parse(from) > Date.parse(to)) {
    return bad('window: from ≤ to, ISO times');
  }
  const o = v['outcomes'];
  if (!isObj(o) || Object.keys(o).length > 200) return bad('window.outcomes: at most 200 outcomes');
  for (const [k, n] of Object.entries(o)) if (len(k) > 120 || !count(n)) return bad(`window.outcomes: "${k.slice(0, 40)}" a count`);
  const w: Window = { from, to, outcomes: o as Record<string, number> };
  if (v['latency'] !== undefined) {
    const l = v['latency'];
    if (!isObj(l) || Object.keys(l).length > 10) return bad('window.latency: at most 10 histograms');
    for (const [k, h] of Object.entries(l)) {
      if (!/^[a-zA-Z0-9_-]{1,40}$/.test(k) || !Array.isArray(h) || h.length !== LATENCY_BOUNDS_MS.length + 1 || !h.every(count)) {
        return bad(`window.latency.${k.slice(0, 40)}: ${LATENCY_BOUNDS_MS.length + 1} counts`);
      }
    }
    w.latency = l as Record<string, number[]>;
  }
  if (v['sums'] !== undefined) {
    const s = v['sums'];
    if (!isObj(s) || Object.keys(s).length > 20) return bad('window.sums: at most 20 sums');
    for (const [k, n] of Object.entries(s)) if (!/^[a-zA-Z0-9_-]{1,40}$/.test(k) || typeof n !== 'number' || !Number.isFinite(n) || n < 0) return bad(`window.sums.${k.slice(0, 40)}: a number ≥ 0`);
    w.sums = s as Record<string, number>;
  }
  return { ok: true, value: w };
}

export function checkReport(v: unknown): Checked<Report> {
  if (!isObj(v)) return bad('report: an object');
  const feature = v['feature'], instance = v['instance'];
  if (!str(feature) || !feature || feature.length > 40 || !str(instance) || !instance || instance.length > 100) return bad('report: feature, instance');
  const r: Report = { feature, instance };
  if (v['manifest'] !== undefined) { const m = checkManifest(v['manifest']); if (!m.ok) return m; r.manifest = m.value; }
  if (v['window'] !== undefined) { const w = checkWindow(v['window']); if (!w.ok) return w; r.window = w.value; }
  return { ok: true, value: r };
}

/** Add `b` into `a` (same bounds): outcomes, histograms and sums; the window widens to cover both. */
export function mergeWindow(a: Window, b: Window): Window {
  const add = (x: Record<string, number> = {}, y: Record<string, number> = {}) => {
    const o = { ...x };
    for (const [k, n] of Object.entries(y)) o[k] = (o[k] ?? 0) + n;
    return o;
  };
  const latency: Record<string, number[]> = { ...(a.latency ?? {}) };
  for (const [k, h] of Object.entries(b.latency ?? {})) latency[k] = h.map((n, i) => n + (latency[k]?.[i] ?? 0));
  return {
    from: a.from < b.from ? a.from : b.from,
    to: a.to > b.to ? a.to : b.to,
    outcomes: add(a.outcomes, b.outcomes),
    ...(Object.keys(latency).length ? { latency } : {}),
    ...(a.sums || b.sums ? { sums: add(a.sums, b.sums) } : {}),
  };
}

/** Bucket index of one latency. */
export const bucketOf = (ms: number) => { const i = LATENCY_BOUNDS_MS.findIndex((b) => ms <= b); return i < 0 ? LATENCY_BOUNDS_MS.length : i; };

/** The q-quantile of a histogram, as the upper bound of the bucket it falls in (Infinity: above the last bound);
 *  null when it is empty. Coarse on purpose: the buckets are what crosses the wire. */
export function quantile(h: readonly number[], q: number): number | null {
  const total = h.reduce((s, n) => s + n, 0);
  if (!total) return null;
  const want = Math.ceil(q * total);
  let seen = 0;
  for (const [i, n] of h.entries()) { seen += n; if (seen >= want) return LATENCY_BOUNDS_MS[i] ?? Infinity; }
  return Infinity;
}

// ── register: the inventory of AI systems ────────────────────────────────────────────────────────────────────────────

export const RISK_LEVELS = ['minimal', 'limited', 'high'] as const;
export type RiskLevel = (typeof RISK_LEVELS)[number];

export interface RiskLine { risk: string; mitigation: string }
export interface DataSource { source: string; provenance: string }

/** One AI system: what it is for, who answers for it, what can go wrong, how people oversee it, what it is made of.
 *  `features` are the switch keys that stop it; `approved` is what the running manifest must match. */
export interface AiSystem {
  name: string;
  purpose: string;
  /** Who uses it and who is affected by what it says or does. */
  users: string;
  affected: string;
  riskLevel: RiskLevel;
  risks: RiskLine[];
  /** How a person oversees it: review, the stop switch, who may read its logs. */
  oversight: string;
  /** Roles, by duty: accountable, approves a release, may stop it, may read its logs. Names of roles, not people. */
  roles: { accountable: string; approveRelease: string; stop: string; readLogs: string };
  features: string[];
  models: ModelRef[];
  data: DataSource[];
  /** What must run: a release, model digests. Absent: nothing compared. */
  approved?: { release?: string; modelDigests?: string[] };
  /** Day of the last risk and impact assessment (YYYY-MM-DD) and how often it is reviewed. */
  assessedOn: string;
  reviewEveryDays: number;
}

export const SYSTEM_ID = /^[a-z0-9][a-z0-9-]{0,39}$/;
export const SYSTEM_LIMITS = { text: 2000, short: 200, risks: 30, features: 20, models: 10, data: 30, digests: 10 } as const;

/** A register entry as typed by an administrator: required fields present, trimmed, within the limits. */
export function checkSystem(v: unknown): Checked<AiSystem> {
  if (!isObj(v)) return bad('system: an object');
  const L = SYSTEM_LIMITS;
  const text = (k: string, max: number = L.text): string | { error: string } => {
    const x = v[k];
    return str(x) && x.trim() && len(x.trim()) <= max ? x.trim() : { error: `${k}: 1–${max} characters` };
  };
  const out: Record<string, unknown> = {};
  for (const k of ['purpose', 'users', 'affected', 'oversight']) { const t = text(k); if (!str(t)) return bad(t.error); out[k] = t; }
  const name = text('name', L.short); if (!str(name)) return bad(name.error); out['name'] = name;
  if (!RISK_LEVELS.includes(v['riskLevel'] as RiskLevel)) return bad(`riskLevel: one of ${RISK_LEVELS.join(', ')}`);
  out['riskLevel'] = v['riskLevel'];
  const list = <T>(k: string, max: number, item: (x: unknown) => T | null, what: string): T[] | { error: string } => {
    const x = v[k] ?? [];
    if (!Array.isArray(x) || x.length > max) return { error: `${k}: at most ${max}` };
    const items = x.map(item);
    return items.every((i) => i !== null) ? items as T[] : { error: `${k}: each ${what}` };
  };
  const pair = (a: string, b: string) => (x: unknown) => isObj(x) && str(x[a]) && x[a].trim() && len(x[a]) <= L.text && str(x[b]) && x[b].trim() && len(x[b]) <= L.text
    ? { [a]: x[a].trim(), [b]: x[b].trim() } : null;
  const risks = list('risks', L.risks, pair('risk', 'mitigation'), '{ risk, mitigation }');
  if (!Array.isArray(risks)) return bad(risks.error);
  if (!risks.length) return bad('risks: at least one, with its mitigation');
  out['risks'] = risks;
  const data = list('data', L.data, pair('source', 'provenance'), '{ source, provenance }');
  if (!Array.isArray(data)) return bad(data.error); out['data'] = data;
  const features = list('features', L.features, (x) => (str(x) && /^[a-z0-9-]{1,40}$/.test(x) ? x : null), 'switch key');
  if (!Array.isArray(features)) return bad(features.error); out['features'] = features;
  const models = list('models', L.models, (x) => { const m = checkManifest({ models: [x] }); return m.ok ? m.value.models![0]! : null; }, '{ id, revision?, digest?, provider?, license? }');
  if (!Array.isArray(models)) return bad(models.error); out['models'] = models;
  const roles = v['roles'];
  if (!isObj(roles)) return bad('roles: { accountable, approveRelease, stop, readLogs }');
  const r: Record<string, string> = {};
  for (const k of ['accountable', 'approveRelease', 'stop', 'readLogs']) {
    const x = roles[k];
    if (!str(x) || !x.trim() || len(x) > L.short) return bad(`roles.${k}: 1–${L.short} characters`);
    r[k] = x.trim();
  }
  out['roles'] = r;
  if (v['approved'] !== undefined) {
    const a = v['approved'];
    if (!isObj(a)) return bad('approved: { release?, modelDigests? }');
    const ap: { release?: string; modelDigests?: string[] } = {};
    if (a['release'] !== undefined) { if (!str(a['release']) || !a['release'].trim() || len(a['release']) > L.short) return bad('approved.release: 1–200 characters'); ap.release = a['release'].trim(); }
    if (a['modelDigests'] !== undefined) {
      const d = a['modelDigests'];
      if (!Array.isArray(d) || d.length > L.digests || !d.every((x) => str(x) && x.trim() && len(x) <= L.short)) return bad(`approved.modelDigests: at most ${L.digests}`);
      ap.modelDigests = d.map((x: string) => x.trim());
    }
    out['approved'] = ap;
  }
  const on = v['assessedOn'];
  if (!str(on) || !/^\d{4}-\d{2}-\d{2}$/.test(on) || Number.isNaN(Date.parse(`${on}T00:00:00Z`))) return bad('assessedOn: YYYY-MM-DD');
  out['assessedOn'] = on;
  const every = v['reviewEveryDays'] ?? 365;
  if (typeof every !== 'number' || !Number.isInteger(every) || every < 1 || every > 1095) return bad('reviewEveryDays: 1–1095');
  out['reviewEveryDays'] = every;
  return { ok: true, value: out as unknown as AiSystem };
}

/** Day the next review is due (YYYY-MM-DD). */
export function reviewDue(s: Pick<AiSystem, 'assessedOn' | 'reviewEveryDays'>): string {
  return new Date(Date.parse(`${s.assessedOn}T00:00:00Z`) + s.reviewEveryDays * 86_400_000).toISOString().slice(0, 10);
}

/** How a running manifest differs from what the register approved (empty: it matches, or nothing was approved). */
export function unapproved(m: Manifest | undefined, s: Pick<AiSystem, 'approved'>): string[] {
  const a = s.approved;
  if (!a) return [];
  const out: string[] = [];
  if (a.release && m?.release !== a.release) out.push(`release ${m?.release ?? '(not said)'} is not the approved ${a.release}`);
  if (a.modelDigests?.length) {
    const running = (m?.models ?? []).map((x) => x.digest).filter(str);
    if (!running.length) out.push('model digest not said');
    for (const d of running) if (!a.modelDigests.includes(d)) out.push(`model digest ${d} is not approved`);
  }
  return out;
}

// ── incidents ────────────────────────────────────────────────────────────────────────────────────────────────────────

export const SEVERITIES = ['low', 'medium', 'high', 'serious'] as const;
export type Severity = (typeof SEVERITIES)[number];
export const INCIDENT_STATUS = ['open', 'contained', 'closed'] as const;
export type IncidentStatus = (typeof INCIDENT_STATUS)[number];

export interface Incident {
  title: string;
  severity: Severity;
  status: IncidentStatus;
  /** Switch keys of the features involved. */
  features: string[];
  /** When it began (it may predate the record). */
  startedAt: string;
  description: string;
  cause?: string;
  actions?: string;
  /** When it was reported to whoever must be told (a regulator, a client), if it was. */
  reportedAt?: string;
}

export interface IncidentState extends Incident {
  id: string;
  openedAt: string;
  openedBy: Actor;
  changedAt: string;
  changedBy: Actor;
  closedAt: string | null;
}

export const INCIDENT_ID = SYSTEM_ID;

export function checkIncident(v: unknown): Checked<Incident> {
  if (!isObj(v)) return bad('incident: an object');
  const L = SYSTEM_LIMITS;
  const title = v['title'], description = v['description'];
  if (!str(title) || !title.trim() || len(title) > L.short) return bad(`title: 1–${L.short} characters`);
  if (!str(description) || !description.trim() || len(description) > L.text) return bad(`description: 1–${L.text} characters`);
  if (!SEVERITIES.includes(v['severity'] as Severity)) return bad(`severity: one of ${SEVERITIES.join(', ')}`);
  const status = v['status'] ?? 'open';
  if (!INCIDENT_STATUS.includes(status as IncidentStatus)) return bad(`status: one of ${INCIDENT_STATUS.join(', ')}`);
  const features = v['features'] ?? [];
  if (!Array.isArray(features) || features.length > L.features || !features.every((x) => str(x) && /^[a-z0-9-]{1,40}$/.test(x))) return bad('features: switch keys');
  const time = (k: string) => v[k] === undefined || (str(v[k]) && !Number.isNaN(Date.parse(v[k] as string)));
  if (!str(v['startedAt']) || !time('startedAt')) return bad('startedAt: an ISO time');
  if (!time('reportedAt')) return bad('reportedAt: an ISO time');
  const out: Incident = { title: title.trim(), severity: v['severity'] as Severity, status: status as IncidentStatus, features: features as string[], startedAt: v['startedAt'] as string, description: description.trim() };
  for (const k of ['cause', 'actions'] as const) {
    const x = v[k];
    if (x === undefined || x === null || x === '') continue;
    if (!str(x) || len(x) > L.text) return bad(`${k}: at most ${L.text} characters`);
    out[k] = x.trim();
  }
  if (v['reportedAt']) out.reportedAt = v['reportedAt'] as string;
  if (out.status === 'closed' && !out.cause) return bad('cause: say what caused it before closing');
  return { ok: true, value: out };
}

// ── alerts ───────────────────────────────────────────────────────────────────────────────────────────────────────────

export type AlertSeverity = 'info' | 'warning' | 'critical';

/** One condition that holds now. `id` is stable while it holds (same condition → same id), so a notifier sends it once;
 *  `message` is a message id a project words its own way, `params` fill it. */
export interface Alert {
  id: string;
  severity: AlertSeverity;
  message: string;
  params: Record<string, string | number>;
  feature?: string;
  since?: string;
  text: string;
}
