// Policy kinds: each one folds its own ledger lines into its part of the bundle, and turns an administrator's request
// into one ledger line (or says why not). Three stock kinds; a project adds its own by implementing PolicyKind.
import { checkIncident, checkSystem, checkTopic, INCIDENT_ID, SYSTEM_ID } from '../contract/index.js';
import type { AiSystem, DeniedTopic, IncidentState, SettingState, SwitchState, TopicLimits } from '../contract/index.js';
import { canonical } from './ledger.js';
import type { Entry } from './ledger.js';

export interface Change { action: string; target: string; before: unknown; after: unknown }
/** `id` names the message so a project can word it its own way (`StoreOptions.messages`). */
export interface KindError { error: 'unknown_key' | 'invalid' | 'unchanged'; id: string; message: string }

export interface PolicyKind<S = unknown> {
  /** Key in `bundle.policies` and in the route `/v1/policy/:kind/:key`. */
  name: string;
  /** Sent to the services that poll (default true). Governance records (the register, incidents) are for the admin
   *  screen only: a read token does not get them. */
  served?: boolean;
  /** Taken back by a roll back (default true). Records of what happened (incidents) never are. */
  rollsBack?: boolean;
  /** Ledger actions this kind folds. */
  actions: readonly string[];
  fold(entries: readonly Entry[]): S;
  /** The request `value` for `key`, as a ledger line — or why not. */
  change(state: S, key: string, value: unknown): Change | KindError;
  /** Every key the state holds, and the request value that would recreate one (null: absent). Used by roll back. */
  keys(state: S): string[];
  valueOf(state: S, key: string): unknown;
}

export const isKindError = (x: Change | KindError): x is KindError => 'error' in x;
const lastBy = (entries: readonly Entry[], action: string) => {
  const m = new Map<string, Entry>();
  for (const e of entries) if (e.action === action) m.set(e.target, e);
  return m;
};

// ── switches ─────────────────────────────────────────────────────────────────────────────────────────────────────────

export interface Feature {
  key: string;
  label: string;
  /** State before anyone pressed it (default on). */
  defaultOn?: boolean;
  /** Other switches that must be on for this one to run (besides the master switch `all`). */
  requires?: string[];
}

export const SWITCH_ACTION = 'switch.set';

/** Check a feature list: a master switch `all`, unique keys, known requirements. Throws with the reason. */
export function checkFeatures(features: Feature[]): Feature[] {
  if (!features.some((x) => x.key === 'all')) throw new Error('features: the master switch "all" is missing');
  const keys = new Set<string>();
  for (const x of features) {
    if (!/^[a-z0-9-]{1,40}$/.test(x.key)) throw new Error(`features: key "${x.key}" — lowercase letters, digits, dashes`);
    if (keys.has(x.key)) throw new Error(`features: "${x.key}" twice`);
    keys.add(x.key);
  }
  for (const x of features) for (const r of x.requires ?? []) {
    if (r === x.key || !keys.has(r)) throw new Error(`features: "${x.key}" requires unknown switch "${r}"`);
  }
  return features;
}

export function switchesKind(features: Feature[]): PolicyKind<{ features: SwitchState[] }> {
  checkFeatures(features);
  return {
    name: 'switches',
    actions: [SWITCH_ACTION],
    fold(entries) {
      const last = lastBy(entries, SWITCH_ACTION);
      const base = features.map((f) => {
        const e = last.get(f.key);
        const on = e ? (e.after as { on: boolean }).on : (f.defaultOn ?? true);
        return { key: f.key, label: f.label, on, reason: e?.reason ?? null, changedBy: e?.actor ?? null, changedAt: e?.at ?? null };
      });
      const onOf = new Map(base.map((s) => [s.key, s.on]));
      return {
        features: base.map((s, i) => {
          const f = features[i]!;
          const blockedBy = (f.key === 'all' ? [] : ['all', ...(f.requires ?? [])]).filter((k) => !(onOf.get(k) ?? true));
          return { ...s, effectiveOn: s.on && blockedBy.length === 0, blockedBy };
        }),
      };
    },
    change(state, key, value) {
      const cur = state.features.find((s) => s.key === key);
      if (!cur) return { error: 'unknown_key', id: 'unknown_feature', message: `no feature "${key}"` };
      const on = typeof value === 'boolean' ? value : (value as { on?: unknown } | null)?.on;
      if (typeof on !== 'boolean') return { error: 'invalid', id: 'switch_value', message: 'on: true/false' };
      if (cur.on === on) return (on ? { error: 'unchanged', id: 'already_on', message: 'already on' } : { error: 'unchanged', id: 'already_off', message: 'already off' });
      return { action: SWITCH_ACTION, target: key, before: { on: cur.on }, after: { on } };
    },
    keys: (s) => s.features.map((f) => f.key),
    valueOf: (s, key) => { const f = s.features.find((x) => x.key === key); return f ? { on: f.on } : null; },
  };
}

// ── settings ─────────────────────────────────────────────────────────────────────────────────────────────────────────

export interface SettingDef { label: string; default: number; min: number; max: number }
export const SETTING_ACTION = 'setting.set';

/** `unchanged`: a valid value equal to the one that holds — `refuse` it, or `record` it as a line with its reason (the project's call). */
export function settingsKind(defs: Record<string, SettingDef>, o: { unchanged: 'refuse' | 'record' }): PolicyKind<Record<string, SettingState>> {
  for (const [k, d] of Object.entries(defs)) {
    if (!(d.min <= d.default && d.default <= d.max)) throw new Error(`settings: "${k}" default outside [min, max]`);
  }
  return {
    name: 'settings',
    actions: [SETTING_ACTION],
    fold(entries) {
      const last = lastBy(entries, SETTING_ACTION);
      return Object.fromEntries(Object.entries(defs).map(([key, d]) => {
        const e = last.get(key);
        const value = e ? (e.after as { value: number }).value : d.default;
        return [key, { value, default: d.default, min: d.min, max: d.max, label: d.label, reason: e?.reason ?? null, changedBy: e?.actor ?? null, changedAt: e?.at ?? null }];
      }));
    },
    change(state, key, value) {
      const d = Object.hasOwn(defs, key) ? defs[key] : undefined;
      if (!d) return { error: 'unknown_key', id: 'unknown_setting', message: `no setting "${key}"` };
      const v = typeof value === 'number' ? value : (value as { value?: unknown } | null)?.value;
      if (typeof v !== 'number' || !Number.isFinite(v) || v < d.min || v > d.max) return { error: 'invalid', id: 'setting_range', message: `value: a number in [${d.min}, ${d.max}]` };
      const cur = state[key]!.value;
      if (cur === v && o.unchanged === 'refuse') return { error: 'unchanged', id: 'setting_same', message: `already ${cur}` };
      return { action: SETTING_ACTION, target: key, before: { value: cur }, after: { value: v } };
    },
    keys: (s) => Object.keys(s),
    valueOf: (s, key) => (s[key] ? { value: s[key].value } : null),
  };
}

// ── denied topics ────────────────────────────────────────────────────────────────────────────────────────────────────

export const TOPIC_SET = 'topic.set';
export const TOPIC_REMOVE = 'topic.remove';

/** Topics in the order they were first added; `value: null` removes one. */
/** `unchanged`: a valid edit that leaves the topic as it is — `refuse` it (nothing written), or `record` it as a line with its
 *  reason. The project's call; required, the runtime picks no side. */
export function deniedTopicsKind(o: { limits: TopicLimits; unchanged: 'refuse' | 'record' }): PolicyKind<{ topics: DeniedTopic[] }> {
  const L = o.limits;
  const max = L.maxTopics;
  // a topic written before `counterExamples` existed reads as having none
  const strip = (t: DeniedTopic) => ({ name: t.name, definition: t.definition, examples: t.examples, counterExamples: t.counterExamples ?? [], enabled: t.enabled });
  return {
    name: 'deniedTopics',
    actions: [TOPIC_SET, TOPIC_REMOVE],
    fold(entries) {
      const m = new Map<string, DeniedTopic>();
      for (const e of entries) {
        if (e.action === TOPIC_REMOVE) m.delete(e.target);
        else if (e.action === TOPIC_SET) {
          // Map keeps the first insertion's place: an edited topic stays where it was
          m.set(e.target, { id: e.target, ...({ counterExamples: [] as string[] }), ...(e.after as Omit<DeniedTopic, 'id'>), changedBy: e.actor, changedAt: e.at });
        }
      }
      return { topics: [...m.values()] };
    },
    change(state, key, value) {
      const cur = state.topics.find((t) => t.id === key);
      if (value === null) {
        if (!cur) return { error: 'unknown_key', id: 'unknown_topic', message: `no topic "${key}"` };
        return { action: TOPIC_REMOVE, target: key, before: strip(cur), after: null };
      }
      const c = checkTopic(key, value, L);
      if (!c.ok) return { error: 'invalid', id: 'topic_invalid', message: c.error };
      const next = strip(c.value);
      if (cur && o.unchanged === 'refuse' && canonical(strip(cur)) === canonical(next)) return { error: 'unchanged', id: 'topic_same', message: 'topic is already so' };
      if (!cur && state.topics.length >= max) return { error: 'invalid', id: 'topic_limit', message: `at most ${max} topics` };
      return { action: TOPIC_SET, target: key, before: cur ? strip(cur) : null, after: next };
    },
    keys: (s) => s.topics.map((t) => t.id),
    valueOf: (s, key) => { const t = s.topics.find((x) => x.id === key); return t ? strip(t) : null; },
  };
}

// ── register of AI systems ───────────────────────────────────────────────────────────────────────────────────────────

export const SYSTEM_SET = 'system.set';
export const SYSTEM_REMOVE = 'system.remove';

export interface RegisteredSystem extends AiSystem { id: string; changedBy: { id: string; name: string } | null; changedAt: string | null }

/** Approved versions: one entry per AI system, each change a ledger line with a reason. Not served to the services. */
export function registerKind(): PolicyKind<{ systems: RegisteredSystem[] }> {
  const strip = (s: RegisteredSystem): AiSystem => { const { id: _i, changedBy: _b, changedAt: _a, ...rest } = s; return rest; };
  return {
    name: 'register',
    served: false,
    actions: [SYSTEM_SET, SYSTEM_REMOVE],
    fold(entries) {
      const m = new Map<string, RegisteredSystem>();
      for (const e of entries) {
        if (e.action === SYSTEM_REMOVE) m.delete(e.target);
        else m.set(e.target, { id: e.target, ...(e.after as AiSystem), changedBy: e.actor, changedAt: e.at });
      }
      return { systems: [...m.values()] };
    },
    change(state, key, value) {
      const cur = state.systems.find((s) => s.id === key);
      if (value === null) {
        if (!cur) return { error: 'unknown_key', id: 'unknown_system', message: `no system "${key}"` };
        return { action: SYSTEM_REMOVE, target: key, before: strip(cur), after: null };
      }
      if (!SYSTEM_ID.test(key)) return { error: 'invalid', id: 'system_id', message: 'system id: lowercase letters, digits, dashes, at most 40' };
      const c = checkSystem(value);
      if (!c.ok) return { error: 'invalid', id: 'system_invalid', message: c.error };
      if (cur && canonical(strip(cur)) === canonical(c.value)) return { error: 'unchanged', id: 'system_same', message: 'system is already so' };
      return { action: SYSTEM_SET, target: key, before: cur ? strip(cur) : null, after: c.value };
    },
    keys: (s) => s.systems.map((x) => x.id),
    valueOf: (s, key) => { const x = s.systems.find((y) => y.id === key); return x ? strip(x) : null; },
  };
}

// ── incidents ────────────────────────────────────────────────────────────────────────────────────────────────────────

export const INCIDENT_SET = 'incident.set';

/** Incident records: opened, updated, contained, closed — each step a ledger line, nothing removed. Not served. */
export function incidentsKind(): PolicyKind<{ incidents: IncidentState[] }> {
  const strip = (s: IncidentState) => { const { id: _i, openedAt: _o, openedBy: _ob, changedAt: _c, changedBy: _cb, closedAt: _x, ...rest } = s; return rest; };
  return {
    name: 'incidents',
    served: false,
    rollsBack: false,
    actions: [INCIDENT_SET],
    fold(entries) {
      const m = new Map<string, IncidentState>();
      for (const e of entries) {
        const was = m.get(e.target);
        const v = e.after as IncidentState;
        m.set(e.target, {
          ...v, id: e.target,
          openedAt: was?.openedAt ?? e.at, openedBy: was?.openedBy ?? e.actor,
          changedAt: e.at, changedBy: e.actor,
          closedAt: v.status === 'closed' ? (was?.closedAt ?? e.at) : null,
        });
      }
      return { incidents: [...m.values()] };
    },
    change(state, key, value) {
      if (!INCIDENT_ID.test(key)) return { error: 'invalid', id: 'incident_id', message: 'incident id: lowercase letters, digits, dashes, at most 40' };
      if (value === null) return { error: 'invalid', id: 'incident_keep', message: 'an incident is closed, never removed' };
      const cur = state.incidents.find((x) => x.id === key);
      const c = checkIncident(value);
      if (!c.ok) return { error: 'invalid', id: 'incident_invalid', message: c.error };
      if (cur && canonical(strip(cur)) === canonical(c.value)) return { error: 'unchanged', id: 'incident_same', message: 'incident is already so' };
      return { action: INCIDENT_SET, target: key, before: cur ? strip(cur) : null, after: c.value };
    },
    keys: (s) => s.incidents.map((x) => x.id),
    // an incident never goes back: roll back leaves the record as it stands
    valueOf: (s, key) => { const x = s.incidents.find((y) => y.id === key); return x ? strip(x) : null; },
  };
}
