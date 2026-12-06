// Limits on consumption (OWASP LLM10, unbounded consumption): at most `max` turns per `windowMs` for each subject a
// rule names — a person, a group, a client, anything the project reads from the turn. A rule whose subject is null
// for a turn does not apply to it. Fixed windows; the counter is pluggable (memory here, a shared store in a cluster).
// `max` may be a function, so a project reads it from a policy setting and an administrator tunes it in the ledger.
import { pass } from './pipeline.js';
import type { Guard, GuardContext } from './pipeline.js';

export interface QuotaRule {
  /** Becomes the block code `over:<id>`. */
  id: string;
  subject: (ctx: GuardContext) => string | null;
  windowMs: number;
  max: number | (() => number);
}

/** Counts a hit for `key` in the window that holds `now` and returns the count after it. */
export interface QuotaCounter { hit(key: string, windowMs: number, now: number): number | Promise<number> }

/** In-process counter; forgets windows that ended. One process only. */
export function memoryCounter(): QuotaCounter {
  const m = new Map<string, { start: number; n: number }>();
  let swept = 0;
  return {
    hit(key, windowMs, now) {
      const start = Math.floor(now / windowMs) * windowMs;
      if (now - swept > 60_000) { swept = now; for (const [k, v] of m) if (v.start + windowMs * 2 < now) m.delete(k); }
      const c = m.get(key);
      const n = c && c.start === start ? c.n + 1 : 1;
      m.set(key, { start, n });
      return n;
    },
  };
}

export function quotaGuard(o: { rules: QuotaRule[]; counter?: QuotaCounter; now?: () => number; id?: string }): Guard {
  const counter = o.counter ?? memoryCounter();
  for (const r of o.rules) if (!/^[a-z0-9-]{1,40}$/.test(r.id) || !(r.windowMs > 0)) throw new Error(`quota rule "${r.id}": id a-z0-9-, windowMs > 0`);
  return {
    id: o.id ?? 'quota',
    stages: ['input'],
    async check(ctx) {
      const now = o.now?.() ?? Date.now();
      for (const r of o.rules) {
        const subject = r.subject(ctx);
        if (subject === null) continue;
        const max = typeof r.max === 'function' ? r.max() : r.max;
        const n = await counter.hit(`${r.id}\u0000${subject}`, r.windowMs, now);
        if (n > max) return { action: 'block', code: `over:${r.id}` };
      }
      return pass;
    },
  };
}
