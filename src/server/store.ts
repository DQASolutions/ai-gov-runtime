// The policy store: a ledger and the kinds folded from it. Every change carries a person and a reason; a roll back is
// itself a set of new lines (nothing is ever rewritten). Who holds which version is kept in memory from the polls.
import { HEADERS, SCHEMA } from '../contract/index.js';
import type { Actor, ClientStatus, PolicyBundle } from '../contract/index.js';
import { canonical } from './ledger.js';
import type { Entry, Ledger } from './ledger.js';
import { isKindError } from './kinds.js';
import type { PolicyKind } from './kinds.js';

/** How long the reason a person gives must be — the project's to set (characters, after trimming). */
export interface ReasonLimits { min: number; max: number }

export type Failure = { ok: false; code: 'unknown_kind' | 'unknown_key' | 'invalid' | 'unchanged' | 'ledger_broken'; id: string; message: string };
export type Changed = { ok: true; entries: Entry[]; bundle: PolicyBundle };

export function cleanReason(reason: unknown, L: ReasonLimits): string | null {
  const r = typeof reason === 'string' ? reason.trim() : '';
  return [...r].length < L.min || [...r].length > L.max ? null : r;
}

export function cleanActor(actor: unknown): Actor | null {
  const a = actor as Partial<Actor> | null;
  if (!a || typeof a.id !== 'string' || !a.id.trim() || typeof a.name !== 'string' || !a.name.trim() || a.id.length > 200 || a.name.length > 200) return null;
  return { id: a.id.trim(), name: a.name.trim() };
}

/** An audit-only act (nothing in the bundle changes): e.g. an administrator reading a conversation. */
export interface AuditAction {
  /** Ledger action written. */
  action: string;
  /** From the request body to target + after — or why not. */
  read(body: Record<string, unknown>): { target: string; after: unknown } | { error: string };
}

export interface StoreOptions {
  /** Every change carries a reason within these limits. Required: the runtime keeps no length of its own. */
  reason: ReasonLimits;
  /** Audit-only acts by route name (`POST /v1/audit/:name`). */
  audit?: Record<string, AuditAction>;
  /** A project's own wording, by message id (`reason`, `actor`, `ledger_broken`, `unknown_kind`, `already_on`,
   *  `already_off`, `rollback_range`, `rollback_same`, … — see `id` on each failure). Unlisted ids keep the English text. */
  messages?: Record<string, string>;
  /** A client not heard from for this long is shown as silent (default 150 s: two and a half 60-second polls). */
  staleMs?: number;
}

export interface ClientView extends ClientStatus { fresh: boolean; behind: boolean }

export const DRILL_ACTION = 'drill.record';

export interface Propagation {
  seq: number;
  action: string;
  target: string;
  changedAt: string;
  clients: { feature: string; instance: string; reachedAt: string | null; ms: number | null }[];
  reached: number;
  waiting: number;
  maxMs: number | null;
  checkedAt: string;
}

export class PolicyStore {
  private readonly clients = new Map<string, ClientStatus>();
  /** Per client: when it was first heard holding each version (newest last, at most 50) — how fast a change spreads. */
  private readonly reached = new Map<string, { ledgerId: string; seq: number; at: string }[]>();

  constructor(readonly ledger: Ledger, readonly kinds: PolicyKind<any>[], readonly o: StoreOptions) {
    const names = new Set<string>();
    for (const k of kinds) {
      if (names.has(k.name)) throw new Error(`policy kind "${k.name}" twice`);
      names.add(k.name);
    }
  }

  /** The bundle at the current version, or as it stood after line `atSeq`. */
  bundle(now = new Date(), atSeq?: number): PolicyBundle {
    const all = this.ledger.all();
    const entries = atSeq === undefined ? all : all.slice(0, atSeq);
    return {
      schema: SCHEMA,
      ledgerId: this.ledger.id,
      seq: entries.length,
      head: entries.at(-1)?.hash ?? '',
      at: now.toISOString(),
      issuedAt: entries.at(-1)?.at ?? '',
      policies: Object.fromEntries(this.kinds.map((k) => [k.name, k.fold(entries.filter((e) => k.actions.includes(e.action)))])),
    };
  }

  /** The bundle a service gets: only the kinds that are served. */
  servedBundle(now = new Date()): PolicyBundle {
    const b = this.bundle(now);
    const hidden = new Set(this.kinds.filter((k) => k.served === false).map((k) => k.name));
    return { ...b, policies: Object.fromEntries(Object.entries(b.policies).filter(([k]) => !hidden.has(k))) };
  }

  private fail(code: Failure['code'], id: string, message: string): Failure {
    return { ok: false, code, id, message: this.o.messages?.[id] ?? message };
  }

  private kind(name: string) { return this.kinds.find((k) => k.name === name); }

  private guard(reason: unknown, actor: unknown): Failure | { reason: string; actor: Actor } {
    if (!this.ledger.intact) return this.fail('ledger_broken', 'ledger_broken', 'admin ledger is broken — nothing more is written');
    const r = cleanReason(reason, this.o.reason);
    if (!r) return this.fail('invalid', 'reason', `reason: ${this.o.reason.min}–${this.o.reason.max} characters`);
    const a = cleanActor(actor);
    if (!a) return this.fail('invalid', 'actor', 'actor: { id, name } of the person acting');
    return { reason: r, actor: a };
  }

  /** One change: kind `kind`, key `key`, request `value`. Same as now → `unchanged`, nothing written. */
  change(kind: string, key: string, value: unknown, reason: unknown, actor: unknown): Changed | Failure {
    const g = this.guard(reason, actor);
    if ('ok' in g) return g;
    const k = this.kind(kind);
    if (!k) return this.fail('unknown_kind', 'unknown_kind', `no policy kind "${kind}"`);
    const c = k.change(this.bundle().policies[k.name], key, value);
    if (isKindError(c)) return this.fail(c.error, c.id, c.message);
    const entry = this.ledger.append({ ...c, reason: g.reason, actor: g.actor });
    return { ok: true, entries: [entry], bundle: this.bundle() };
  }

  /** Bring every kind back to how it stood after line `toSeq`: one new line per key that differs. */
  rollback(toSeq: unknown, reason: unknown, actor: unknown): Changed | Failure {
    const g = this.guard(reason, actor);
    if ('ok' in g) return g;
    if (typeof toSeq !== 'number' || !Number.isInteger(toSeq) || toSeq < 0 || toSeq >= this.ledger.seq) {
      return this.fail('invalid', 'rollback_range', `toSeq: a version in [0, ${this.ledger.seq - 1}]`);
    }
    const then = this.bundle(new Date(), toSeq).policies, now = this.bundle().policies;
    const entries: Entry[] = [];
    for (const k of this.kinds) {
      if (k.rollsBack === false) continue;
      const keys = new Set([...k.keys(then[k.name]), ...k.keys(now[k.name])]);
      for (const key of keys) {
        const want = k.valueOf(then[k.name], key);
        if (canonical(want) === canonical(k.valueOf(this.bundle().policies[k.name], key))) continue;
        const c = k.change(this.bundle().policies[k.name], key, want);
        if (isKindError(c)) continue;
        entries.push(this.ledger.append({ ...c, reason: `${g.reason} (back to version ${toSeq})`, actor: g.actor }));
      }
    }
    if (!entries.length) return this.fail('unchanged', 'rollback_same', `version ${toSeq} is what holds now`);
    return { ok: true, entries, bundle: this.bundle() };
  }

  /** An audit-only act (`POST /v1/audit/:name`). */
  audit(name: string, body: Record<string, unknown>): { ok: true; entry: Entry } | Failure {
    const a = Object.hasOwn(this.o.audit ?? {}, name) ? this.o.audit![name] : undefined;
    if (!a) return this.fail('unknown_kind', 'unknown_audit', `no audit act "${name}"`);
    const g = this.guard(body['reason'], body['actor']);
    if ('ok' in g) return g;
    const r = a.read(body);
    if ('error' in r) return this.fail('invalid', 'audit_invalid', r.error);
    return { ok: true, entry: this.ledger.append({ action: a.action, target: r.target, before: null, after: r.after, reason: g.reason, actor: g.actor }) };
  }

  /** Record what a client said on a poll (headers). Unknown or empty feature/instance → ignored. */
  heard(h: (name: string) => string | undefined, knownFeature: (f: string) => boolean, now = new Date()): void {
    const feature = (h(HEADERS.feature) ?? '').slice(0, 40), instance = (h(HEADERS.instance) ?? '').slice(0, 100);
    if (!feature || !instance || !knownFeature(feature)) return;
    const seq = Number(h(HEADERS.seq) ?? -1);
    let error: string | null = null;
    try { error = h(HEADERS.error) ? decodeURIComponent(h(HEADERS.error)!).slice(0, 300) : null; } catch { error = 'unreadable'; }
    const key = `${feature}\u0000${instance}`;
    const status = { feature, instance, seq: Number.isInteger(seq) ? seq : -1, ledgerId: (h(HEADERS.ledger) ?? '').slice(0, 100), error, at: now.toISOString() };
    this.clients.set(key, status);
    const seen = this.reached.get(key) ?? [];
    const last = seen.at(-1);
    if (!last || last.seq !== status.seq || last.ledgerId !== status.ledgerId) {
      seen.push({ ledgerId: status.ledgerId, seq: status.seq, at: status.at });
      if (seen.length > 50) seen.shift();
      this.reached.set(key, seen);
    }
  }

  /**
   * How far version `seq` of this ledger has spread: for each client heard since the change, when it was first heard
   * holding `seq` or a later version, and how long after the change that was. A client holding an older one has
   * `reachedAt: null`. Polls are what is measured: a 60-second poll shows up as up to a minute.
   */
  propagation(seq: number, now = Date.now()): Propagation | null {
    const e = this.ledger.all()[seq - 1];
    if (!e) return null;
    const changedAt = Date.parse(e.at);
    const clients = [...this.clients.entries()].filter(([, c]) => Date.parse(c.at) >= changedAt).map(([key, c]) => {
      const hit = (this.reached.get(key) ?? []).find((r) => r.ledgerId === this.ledger.id && r.seq >= seq && Date.parse(r.at) >= changedAt);
      return { feature: c.feature, instance: c.instance, reachedAt: hit?.at ?? null, ms: hit ? Date.parse(hit.at) - changedAt : null };
    });
    const done = clients.filter((c) => c.ms !== null).map((c) => c.ms!);
    return {
      seq, action: e.action, target: e.target, changedAt: e.at,
      clients, reached: done.length, waiting: clients.length - done.length,
      maxMs: done.length ? Math.max(...done) : null,
      checkedAt: new Date(now).toISOString(),
    };
  }

  /** Write a drill's measure into the ledger: how far a change (usually a stop pressed for the drill) had spread. */
  recordDrill(seq: unknown, reason: unknown, actor: unknown): { ok: true; entry: Entry } | Failure {
    const g = this.guard(reason, actor);
    if ('ok' in g) return g;
    const p = typeof seq === 'number' && Number.isInteger(seq) ? this.propagation(seq) : null;
    if (!p) return this.fail('invalid', 'drill_seq', `seq: a version in [1, ${this.ledger.seq}]`);
    return { ok: true, entry: this.ledger.append({ action: DRILL_ACTION, target: `seq:${seq}`, before: null, after: p, reason: g.reason, actor: g.actor }) };
  }

  /** Every client heard from: fresh (heard within staleMs), behind (holds an older version of this ledger, or another ledger). */
  clientsView(now = Date.now()): ClientView[] {
    const stale = this.o.staleMs ?? 150_000;
    return [...this.clients.values()].map((c) => ({
      ...c,
      fresh: now - Date.parse(c.at) < stale,
      behind: c.ledgerId !== this.ledger.id || c.seq < this.ledger.seq,
    }));
  }
}
