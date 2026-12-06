// Evidence packages, for an auditor or whoever an incident must be reported to. Each one carries the ledger lines it
// quotes with their hashes, the check of the whole chain at the moment of export and the head hash: anyone holding a
// later copy of the ledger can confirm the lines were not altered. Counts only — never the words of a conversation.
import type { Alert, IncidentState, SwitchState } from '@dqa-ai-solutions/ai-control-contract';
import type { Entry, Verify } from './ledger.js';
import type { RegisteredSystem } from './kinds.js';
import type { ManifestSeen, Monitor, Point } from './monitor.js';
import type { PolicyStore } from './store.js';

export interface LedgerProof { ledgerId: string; verify: Verify; head: string; seq: number; exportedAt: string }

export interface PeriodReport {
  kind: 'period';
  from: string;
  to: string;
  proof: LedgerProof;
  register: RegisteredSystem[];
  /** Every administrative act in the period: stops, topics, settings, roll backs, log reads, drills, incidents. */
  acts: Entry[];
  /** Acts counted by action. */
  actCounts: Record<string, number>;
  incidents: IncidentState[];
  switches: SwitchState[];
  usage: { byDay: Point[]; byFeature: Record<string, Point[]> };
  running: ManifestSeen[];
  alerts: Alert[];
}

export interface IncidentReport {
  kind: 'incident';
  incident: IncidentState;
  proof: LedgerProof;
  /** The incident's own lines, in order. */
  history: Entry[];
  /** Every administrative act from `hoursBefore` before it began until it closed (or now). */
  acts: Entry[];
  usage: Point[];
  running: ManifestSeen[];
}

function proof(store: PolicyStore, now: Date): LedgerProof {
  return { ledgerId: store.ledger.id, verify: store.ledger.verify(), head: store.ledger.head, seq: store.ledger.seq, exportedAt: now.toISOString() };
}

const between = (store: PolicyStore, from: number, to: number) => store.ledger.all().filter((e) => { const t = Date.parse(e.at); return t >= from && t < to; });

export function periodReport(store: PolicyStore, monitor: Monitor | undefined, o: { from: number; to: number; alerts?: Alert[] }, now = new Date()): PeriodReport {
  const b = store.bundle(now);
  const acts = between(store, o.from, o.to);
  const actCounts: Record<string, number> = {};
  for (const e of acts) actCounts[e.action] = (actCounts[e.action] ?? 0) + 1;
  const features = (b.policies.switches as { features: SwitchState[] } | undefined)?.features ?? [];
  const byFeature: Record<string, Point[]> = {};
  for (const f of features) if (f.key !== 'all' && monitor) byFeature[f.key] = monitor.series({ from: o.from, to: o.to, bucket: 'day', feature: f.key });
  const incidents = ((b.policies['incidents'] as { incidents: IncidentState[] } | undefined)?.incidents ?? [])
    .filter((i) => Date.parse(i.openedAt) < o.to && (i.closedAt === null || Date.parse(i.closedAt) >= o.from));
  return {
    kind: 'period',
    from: new Date(o.from).toISOString(),
    to: new Date(o.to).toISOString(),
    proof: proof(store, now),
    register: (b.policies['register'] as { systems: RegisteredSystem[] } | undefined)?.systems ?? [],
    acts, actCounts, incidents,
    switches: features,
    usage: { byDay: monitor?.series({ from: o.from, to: o.to, bucket: 'day' }) ?? [], byFeature },
    running: monitor?.manifestsSeen() ?? [],
    alerts: o.alerts ?? [],
  };
}

export function incidentReport(store: PolicyStore, monitor: Monitor | undefined, id: string, o: { hoursBefore?: number } = {}, now = new Date()): IncidentReport | null {
  const incident = ((store.bundle(now).policies['incidents'] as { incidents: IncidentState[] } | undefined)?.incidents ?? []).find((i) => i.id === id);
  if (!incident) return null;
  const from = Math.min(Date.parse(incident.startedAt), Date.parse(incident.openedAt)) - (o.hoursBefore ?? 24) * 3_600_000;
  const to = incident.closedAt ? Date.parse(incident.closedAt) + 1 : now.getTime() + 1;
  const acts = between(store, from, to);
  const features = new Set(incident.features);
  return {
    kind: 'incident',
    incident,
    proof: proof(store, now),
    history: store.ledger.all().filter((e) => e.action.startsWith('incident.') && e.target === id),
    acts,
    usage: monitor?.series({ from, to, bucket: 'hour', ...(features.size === 1 ? { feature: [...features][0]! } : {}) }) ?? [],
    running: (monitor?.manifestsSeen() ?? []).filter((m) => !features.size || features.has(m.feature)),
  };
}
