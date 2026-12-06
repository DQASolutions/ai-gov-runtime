// Policy kinds: each one folds its own ledger lines into its part of the bundle, and turns an administrator's request
// into one ledger line (or says why not). Three stock kinds; a project adds its own by implementing PolicyKind.
import { checkTopic, TOPIC_LIMITS } from '@dqa-ai-solutions/ai-control-contract';
import type { DeniedTopic, SettingState, SwitchState } from '@dqa-ai-solutions/ai-control-contract';
import { canonical } from './ledger.js';
import type { Entry } from './ledger.js';

export interface Change { action: string; target: string; before: unknown; after: unknown }
/** `id` names the message so a project can word it its own way (`StoreOptions.messages`). */
export interface KindError { error: 'unknown_key' | 'invalid' | 'unchanged'; id: string; message: string }

export interface PolicyKind<S = unknown> {
  /** Key in `bundle.policies` and in the route `/v1/policy/:kind/:key`. */
  name: string;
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

export function settingsKind(defs: Record<string, SettingDef>): PolicyKind<Record<string, SettingState>> {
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
      if (cur === v) return { error: 'unchanged', id: 'setting_same', message: `already ${cur}` };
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
export function deniedTopicsKind(o: { maxTopics?: number } = {}): PolicyKind<{ topics: DeniedTopic[] }> {
  const max = Math.min(o.maxTopics ?? TOPIC_LIMITS.maxTopics, TOPIC_LIMITS.maxTopics);
  const strip = (t: DeniedTopic) => ({ name: t.name, definition: t.definition, examples: t.examples, enabled: t.enabled });
  return {
    name: 'deniedTopics',
    actions: [TOPIC_SET, TOPIC_REMOVE],
    fold(entries) {
      const m = new Map<string, DeniedTopic>();
      for (const e of entries) {
        if (e.action === TOPIC_REMOVE) m.delete(e.target);
        else if (e.action === TOPIC_SET) {
          // Map keeps the first insertion's place: an edited topic stays where it was
          m.set(e.target, { id: e.target, ...(e.after as Omit<DeniedTopic, 'id'>), changedBy: e.actor, changedAt: e.at });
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
      const c = checkTopic(key, value);
      if (!c.ok) return { error: 'invalid', id: 'topic_invalid', message: c.error };
      const next = strip(c.value);
      if (cur && canonical(strip(cur)) === canonical(next)) return { error: 'unchanged', id: 'topic_same', message: 'topic is already so' };
      if (!cur && state.topics.length >= max) return { error: 'invalid', id: 'topic_limit', message: `at most ${max} topics` };
      return { action: TOPIC_SET, target: key, before: cur ? strip(cur) : null, after: next };
    },
    keys: (s) => s.topics.map((t) => t.id),
    valueOf: (s, key) => { const t = s.topics.find((x) => x.id === key); return t ? strip(t) : null; },
  };
}
