// Alerts: conditions that hold now, derived from the ledger, the services' polls and reports — nothing to edit by
// hand, nothing to forget to clear. Two sorts:
//   · stock conditions every adopter gets (the control itself failing, a service not following, the register out of
//     date, an incident not reported in time);
//   · threshold rules a project declares (a share of outcomes, a latency quantile), each threshold optionally a
//     setting so an administrator tunes it in the ledger, with a reason.
// Each alert has a stable id while the condition holds, a message id and params: a project words it its own way.
import { quantile, reviewDue, unapproved } from '@dqa-ai-solutions/ai-control-contract';
import type { Alert, AlertSeverity, IncidentState, Severity, SettingState, SwitchState } from '@dqa-ai-solutions/ai-control-contract';
import type { RegisteredSystem } from './kinds.js';
import type { Monitor } from './monitor.js';
import { turnsOf } from './monitor.js';
import type { PolicyStore } from './store.js';

/** A number, or a setting (by key) with the number to use when the setting is absent. */
export type Threshold = number | { setting: string; fallback: number };

export type AlertRule =
  | {
    id: string; kind: 'share'; severity: AlertSeverity;
    /** An outcome, or a prefix ending in `*` (`blocked:*`, `error`). */
    outcome: string;
    /** Share of turns, 0–1. */
    over: Threshold;
    windowMinutes: number;
    /** Fewer turns than this in the window: not judged (default 20). */
    minTurns?: number;
    feature?: string;
  }
  | {
    id: string; kind: 'latency'; severity: AlertSeverity;
    /** Histogram name (`total`, `queue`, `firstToken`…). */
    name: string;
    q: number;
    overMs: Threshold;
    windowMinutes: number;
    minTurns?: number;
    feature?: string;
  };

export interface AlertOptions {
  rules?: AlertRule[];
  /** A service still holding an older version this long after a change (default 10 min). */
  behindMs?: number;
  /** A service not heard from for this long is no longer called silent but gone (default 24 h). */
  goneMs?: number;
  /** A switch held off this long is worth a reminder (default 24 h; 0: never). */
  switchOffMs?: number;
  /** Hours after an incident is opened within which it must be reported, by severity (absent: no duty). */
  reportWithinHours?: Partial<Record<Severity, number>>;
  /** Severity of a running version that is not the approved one (default warning). */
  unapprovedSeverity?: AlertSeverity;
  /** A project's wording by message id; `{name}` is replaced by the param. Unlisted ids keep the English text. */
  messages?: Record<string, string>;
}

export const ALERT_TEXT: Record<string, string> = {
  ledger_broken: 'The admin ledger is broken at line {line}: nothing more is written until it is restored.',
  client_refused: '{feature} on {instance} refused the latest policy version: {error}',
  client_silent: '{feature} on {instance} has not asked for the policy since {since}.',
  client_behind: '{feature} on {instance} still holds version {held}; version {current} was set at {since}.',
  unenforced: '{system}: nothing running checks the switch "{feature}" — a stop would not reach it.',
  unapproved_version: '{system}: {feature} on {instance} runs a version that is not approved ({why}).',
  review_overdue: '{system}: the risk and impact assessment was due for review on {due}.',
  switch_off_long: '"{feature}" has been off since {since}: {reason}',
  incident_report_due: 'Incident "{title}" ({severity}) had to be reported by {due}.',
  incident_open: 'Incident "{title}" ({severity}) is {status} since {since}.',
  rule_share: '{rule}: {share}% of {turns} turns ended "{outcome}" in the last {minutes} minutes (limit {limit}%).',
  rule_latency: '{rule}: p{q} of "{name}" was {value} ms in the last {minutes} minutes (limit {limit} ms).',
};

const fill = (t: string, p: Record<string, string | number>) => t.replace(/\{(\w+)\}/g, (m, k: string) => (k in p ? String(p[k]) : m));

function threshold(t: Threshold, settings: Record<string, SettingState> | undefined): number {
  if (typeof t === 'number') return t;
  const s = settings?.[t.setting];
  return typeof s?.value === 'number' ? s.value : t.fallback;
}

/** Every alert that holds now, most severe first. */
export function evaluateAlerts(store: PolicyStore, monitor: Monitor | undefined, o: AlertOptions = {}, now = Date.now()): Alert[] {
  const out: Alert[] = [];
  const say = (id: string, severity: AlertSeverity, message: string, params: Record<string, string | number>, extra: { feature?: string; since?: string } = {}) =>
    out.push({ id, severity, message, params, ...extra, text: fill(o.messages?.[message] ?? ALERT_TEXT[message] ?? message, params) });

  const verify = store.ledger.verify();
  if (!verify.ok) say('ledger_broken', 'critical', 'ledger_broken', { line: verify.brokenAt ?? 0 });

  const b = store.bundle(new Date(now));
  const features = (b.policies.switches as { features: SwitchState[] } | undefined)?.features ?? [];
  const settings = b.policies.settings as Record<string, SettingState> | undefined;
  const systems = (b.policies['register'] as { systems: RegisteredSystem[] } | undefined)?.systems ?? [];
  const incidents = (b.policies['incidents'] as { incidents: IncidentState[] } | undefined)?.incidents ?? [];
  const clients = store.clientsView(now);
  const entries = store.ledger.all();

  // the services: following, silent, refusing
  const behindMs = o.behindMs ?? 600_000, goneMs = o.goneMs ?? 86_400_000;
  for (const c of clients) {
    const key = `${c.feature}:${c.instance}`;
    const age = now - Date.parse(c.at);
    if (!c.fresh && age < goneMs) { say(`client_silent:${key}`, 'warning', 'client_silent', { feature: c.feature, instance: c.instance, since: c.at }, { feature: c.feature, since: c.at }); continue; }
    if (!c.fresh) continue;
    if (c.error) say(`client_refused:${key}`, 'warning', 'client_refused', { feature: c.feature, instance: c.instance, error: c.error }, { feature: c.feature });
    if (c.behind) {
      // the first change the client misses (another ledger: all of them)
      const missed = c.ledgerId === store.ledger.id ? entries[Math.max(c.seq, 0)] : entries[0];
      if (missed && now - Date.parse(missed.at) > behindMs) {
        say(`client_behind:${key}`, 'warning', 'client_behind', { feature: c.feature, instance: c.instance, held: c.seq, current: store.ledger.seq, since: missed.at }, { feature: c.feature, since: missed.at });
      }
    }
  }

  // the register: every switch it names is enforced somewhere; what runs is approved; the assessment is reviewed
  const today = new Date(now).toISOString().slice(0, 10);
  const manifests = monitor?.manifestsSeen() ?? [];
  for (const s of systems) {
    for (const f of s.features) {
      if (!clients.some((c) => c.feature === f && c.fresh)) say(`unenforced:${s.id}:${f}`, 'warning', 'unenforced', { system: s.name, feature: f }, { feature: f });
    }
    for (const m of manifests) {
      if (!s.features.includes(m.feature) || !clients.some((c) => c.feature === m.feature && c.instance === m.instance && c.fresh)) continue;
      const why = unapproved(m.manifest, s);
      if (why.length) {
        say(`unapproved_version:${s.id}:${m.feature}:${m.instance}`, o.unapprovedSeverity ?? 'warning', 'unapproved_version',
          { system: s.name, feature: m.feature, instance: m.instance, why: why.join('; ') }, { feature: m.feature, since: m.since });
      }
    }
    const due = reviewDue(s);
    if (due < today) say(`review_overdue:${s.id}`, 'warning', 'review_overdue', { system: s.name, due }, { since: due });
  }

  // a stop left on
  const offMs = o.switchOffMs ?? 86_400_000;
  if (offMs > 0) {
    for (const f of features) {
      if (f.on || !f.changedAt || now - Date.parse(f.changedAt) < offMs) continue;
      say(`switch_off_long:${f.key}`, 'info', 'switch_off_long', { feature: f.label, since: f.changedAt, reason: f.reason ?? '' }, { feature: f.key, since: f.changedAt });
    }
  }

  // incidents: open ones, and the duty to report
  for (const i of incidents) {
    if (i.status === 'closed') continue;
    say(`incident_open:${i.id}`, i.severity === 'serious' || i.severity === 'high' ? 'warning' : 'info', 'incident_open', { title: i.title, severity: i.severity, status: i.status, since: i.openedAt }, { since: i.openedAt });
  }
  for (const i of incidents) {
    const hours = o.reportWithinHours?.[i.severity];
    if (hours === undefined || i.reportedAt) continue;
    const due = new Date(Date.parse(i.openedAt) + hours * 3_600_000).toISOString();
    if (Date.parse(due) < now) say(`incident_report_due:${i.id}`, 'critical', 'incident_report_due', { title: i.title, severity: i.severity, due }, { since: due });
  }

  // the project's threshold rules
  if (monitor) {
    for (const r of o.rules ?? []) {
      const w = monitor.since(r.windowMinutes * 60_000, r.feature, now);
      const turns = turnsOf(w);
      if (turns < (r.minTurns ?? 20)) continue;
      if (r.kind === 'share') {
        const prefix = r.outcome.endsWith('*') ? r.outcome.slice(0, -1) : null;
        const n = Object.entries(w.outcomes).filter(([k]) => (prefix !== null ? k.startsWith(prefix) : k === r.outcome)).reduce((s, [, x]) => s + x, 0);
        const limit = threshold(r.over, settings);
        if (n / turns > limit) {
          say(`rule:${r.id}`, r.severity, 'rule_share', { rule: r.id, share: Math.round((n / turns) * 1000) / 10, turns, outcome: r.outcome, minutes: r.windowMinutes, limit: Math.round(limit * 1000) / 10 }, r.feature ? { feature: r.feature } : {});
        }
      } else {
        const h = w.latency?.[r.name];
        const v = h ? quantile(h, r.q) : null;
        const limit = threshold(r.overMs, settings);
        if (v !== null && v > limit) {
          say(`rule:${r.id}`, r.severity, 'rule_latency', { rule: r.id, q: Math.round(r.q * 100), name: r.name, value: v === Infinity ? `>${limit}` : v, minutes: r.windowMinutes, limit }, r.feature ? { feature: r.feature } : {});
        }
      }
    }
  }

  const rank: Record<AlertSeverity, number> = { critical: 0, warning: 1, info: 2 };
  return out.sort((a, b) => rank[a.severity] - rank[b.severity]);
}

/** Checks the alerts every `everyMs` (default 60 s) and hands the ones that just began to `notify` — once each, while
 *  it holds. The project decides where a notice goes (its own notifications, mail, a pager). */
export class AlertWatch {
  private active = new Set<string>();
  private timer: ReturnType<typeof setInterval> | null = null;

  constructor(private readonly check: () => Alert[], private readonly notify: (began: Alert[], ended: string[]) => void | Promise<void>, private readonly everyMs = 60_000) {}

  /** One check; returns the alerts that began. */
  async tick(): Promise<Alert[]> {
    const now = this.check();
    const ids = new Set(now.map((a) => a.id));
    const began = now.filter((a) => !this.active.has(a.id));
    const ended = [...this.active].filter((id) => !ids.has(id));
    this.active = ids;
    if (began.length || ended.length) await this.notify(began, ended);
    return began;
  }

  start(): this {
    void this.tick().catch(() => undefined);
    this.timer = setInterval(() => void this.tick().catch(() => undefined), this.everyMs);
    this.timer.unref?.();
    return this;
  }

  stop(): void { if (this.timer) clearInterval(this.timer); this.timer = null; }
}
