// Monitoring after deployment: what each running service says it is made of (its manifest), and how its turns went
// (windows of counts, never the words of a turn). Kept on disk, one file a day, so a trend survives a restart:
//   <dir>/metrics/YYYY-MM-DD.jsonl   one line per report window: { at, feature, instance, window }
//   <dir>/manifests.json             the last manifest of each instance, and when it changed
// Days older than `retentionDays` are deleted at start and once a day.
import fs from 'node:fs';
import path from 'node:path';
import { mergeWindow, quantile } from '@dqa-ai-solutions/ai-control-contract';
import type { Manifest, Report, Window } from '@dqa-ai-solutions/ai-control-contract';
import { canonical } from './ledger.js';

export interface MonitorOptions {
  /** Days of metrics kept (default 400: a year and the month before it, enough for a yearly report). */
  retentionDays?: number;
  /** Minutes of raw windows kept in memory for alerts (default 180). */
  recentMinutes?: number;
}

export interface ManifestSeen { feature: string; instance: string; manifest: Manifest; since: string; at: string }

export interface Point {
  start: string;
  turns: number;
  outcomes: Record<string, number>;
  /** Quantiles as the upper bound (ms) of their bucket; -1: above the last bound; null: no turn. */
  latency: Record<string, { p50: number | null; p90: number | null; p99: number | null; histogram: number[] }>;
  sums: Record<string, number>;
}

const HOUR = 3_600_000, DAY = 86_400_000;
const dayOf = (ms: number) => new Date(ms).toISOString().slice(0, 10);
const empty = (at: string): Window => ({ from: at, to: at, outcomes: {} });
export const turnsOf = (w: Window) => Object.values(w.outcomes).reduce((s, n) => s + n, 0);

export class Monitor {
  private readonly hours = new Map<number, Map<string, Window>>();
  private readonly recent: { at: number; feature: string; window: Window }[] = [];
  private readonly manifests = new Map<string, ManifestSeen>();
  private readonly metricsDir: string;
  private readonly manifestFile: string;
  private prunedDay = '';

  constructor(readonly dir: string, readonly o: MonitorOptions = {}) {
    this.metricsDir = path.join(dir, 'metrics');
    this.manifestFile = path.join(dir, 'manifests.json');
    fs.mkdirSync(this.metricsDir, { recursive: true });
    this.prune(Date.now());
    for (const f of fs.readdirSync(this.metricsDir).filter((x) => /^\d{4}-\d{2}-\d{2}\.jsonl$/.test(x)).sort()) {
      for (const line of fs.readFileSync(path.join(this.metricsDir, f), 'utf8').split('\n')) {
        if (!line.trim()) continue;
        try {
          const r = JSON.parse(line) as { at: string; feature: string; window: Window };
          this.add(r.feature, r.window);
        } catch { /* a torn last line after a crash: skip it */ }
      }
    }
    if (fs.existsSync(this.manifestFile)) {
      try { for (const m of JSON.parse(fs.readFileSync(this.manifestFile, 'utf8')) as ManifestSeen[]) this.manifests.set(`${m.feature}\u0000${m.instance}`, m); } catch { /* rebuilt from the next reports */ }
    }
  }

  private get retentionMs() { return (this.o.retentionDays ?? 400) * DAY; }

  private prune(now: number): void {
    const today = dayOf(now);
    if (this.prunedDay === today) return;
    this.prunedDay = today;
    const keepFrom = dayOf(now - this.retentionMs);
    for (const f of fs.readdirSync(this.metricsDir)) if (/^\d{4}-\d{2}-\d{2}\.jsonl$/.test(f) && f.slice(0, 10) < keepFrom) fs.rmSync(path.join(this.metricsDir, f));
    for (const h of this.hours.keys()) if (h < now - this.retentionMs) this.hours.delete(h);
  }

  private add(feature: string, w: Window): void {
    const hour = Math.floor(Date.parse(w.to) / HOUR) * HOUR;
    const byFeature = this.hours.get(hour) ?? new Map<string, Window>();
    byFeature.set(feature, mergeWindow(byFeature.get(feature) ?? empty(w.from), w));
    this.hours.set(hour, byFeature);
  }

  /** Take one report (already checked). */
  report(r: Report, now = Date.now()): void {
    this.prune(now);
    const at = new Date(now).toISOString();
    if (r.manifest) {
      const key = `${r.feature}\u0000${r.instance}`;
      const was = this.manifests.get(key);
      const same = was && canonical(was.manifest) === canonical(r.manifest);
      this.manifests.set(key, { feature: r.feature, instance: r.instance, manifest: r.manifest, since: same ? was.since : at, at });
      fs.writeFileSync(this.manifestFile, JSON.stringify([...this.manifests.values()]), { mode: 0o600 });
    }
    if (r.window && turnsOf(r.window) + Object.keys(r.window.sums ?? {}).length > 0) {
      this.add(r.feature, r.window);
      fs.appendFileSync(path.join(this.metricsDir, `${dayOf(now)}.jsonl`), `${JSON.stringify({ at, feature: r.feature, instance: r.instance, window: r.window })}\n`, { mode: 0o600 });
      this.recent.push({ at: now, feature: r.feature, window: r.window });
      const keep = now - (this.o.recentMinutes ?? 180) * 60_000;
      while (this.recent.length && this.recent[0]!.at < keep) this.recent.shift();
    }
  }

  manifestsSeen(): ManifestSeen[] { return [...this.manifests.values()]; }

  /** Everything reported in the last `ms` (from memory; at most `recentMinutes`), for one feature or all. */
  since(ms: number, feature?: string, now = Date.now()): Window {
    let w = empty(new Date(now - ms).toISOString());
    for (const r of this.recent) if (r.at >= now - ms && (!feature || r.feature === feature)) w = mergeWindow(w, r.window);
    return w;
  }

  /** A series by hour or day between two times, for one feature or all. Empty buckets are left out. */
  series(o: { from: number; to: number; bucket: 'hour' | 'day'; feature?: string }): Point[] {
    const size = o.bucket === 'day' ? DAY : HOUR;
    const buckets = new Map<number, Window>();
    for (const [hour, byFeature] of this.hours) {
      if (hour < o.from - HOUR || hour >= o.to) continue;
      for (const [f, w] of byFeature) {
        if (o.feature && f !== o.feature) continue;
        const start = Math.floor(hour / size) * size;
        buckets.set(start, mergeWindow(buckets.get(start) ?? empty(new Date(start).toISOString()), w));
      }
    }
    return [...buckets.entries()].sort(([a], [b]) => a - b).map(([start, w]) => pointOf(new Date(start).toISOString(), w));
  }
}

const wire = (x: number | null) => (x === Infinity ? -1 : x);

export function pointOf(start: string, w: Window): Point {
  return {
    start,
    turns: turnsOf(w),
    outcomes: w.outcomes,
    latency: Object.fromEntries(Object.entries(w.latency ?? {}).map(([k, h]) => [k, { p50: wire(quantile(h, 0.5)), p90: wire(quantile(h, 0.9)), p99: wire(quantile(h, 0.99)), histogram: h }])),
    sums: w.sums ?? {},
  };
}
