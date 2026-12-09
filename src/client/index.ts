// What every AI service embeds: its copy of the policy.
//
// Rules (the same everywhere):
//   · Source: the control server over HTTP (`url` + read token), a relay over HTTP (`url` + `path`), or a file (`file`)
//     — a zone that cannot reach the server gets the bundle one way and reads it from a file or a relay.
//   · Asks every `everyMs` (default 60 s). Short requests, no connection held open.
//   · A bundle read is kept on disk (`cacheFile`, mode 0600) so a restart still remembers it.
//   · Cannot read the source: KEEP the last copy — a stop already received stays in force while the server is down.
//   · Never had a copy (fresh install, server unreachable): each feature takes its `defaultOn` (default on) — the AI is
//     not made a point of failure, and nobody has ordered a stop. `state().source` says which source rules.
//   · A bundle older (smaller `seq`) than the one held is dropped. One from ANOTHER ledger (`ledgerId` differs: the
//     server was reinstalled) is taken only when it was served later (`at`) than the one held — an old copy of an old
//     ledger replayed is not a way back to an earlier policy.
//   · Given the issuer's public keys (`publicKeys`), it takes only bundles signed by one of them — from the source and
//     from its own cache file alike. Unsigned or altered → refused like a bundle it cannot read: the copy held stays.
//   · A bundle that cannot be read, or has a schema newer than this client understands, is refused: the copy held stays,
//     and the reason goes back to the server on the next poll (`x-policy-error`), so the admin screen shows it.
//   · Every poll says who is asking and what it holds (`x-ai-feature`, `x-ai-instance`, `x-policy-seq`,
//     `x-policy-ledger`): the admin screen sees which services follow which version, and which went silent.
//   · After each poll it reports (`POST /v1/report`) what it runs (`manifest`, sent when it changes and once an hour)
//     and how its turns went since the last report (`record()`: outcome, latencies, sums — counts only, never the words).
//     A report that fails is kept and added to the next one. A server without reports (404) is not asked again.
import fs from 'node:fs';
import { hostname } from 'node:os';
import { keySet, verifyBundle } from './verify.js';
import type { PublicKeyInput } from './verify.js';
import { bucketOf, HEADERS, LATENCY_BOUNDS_MS, mergeWindow, parseBundle, REPORT_PATH } from '../contract/index.js';
import type { DeniedTopic, Manifest, PolicyBundle, SettingState, SwitchState, Window } from '../contract/index.js';

export interface ClientOptions {
  /** The feature this service runs (switch key); it is what the client reports and what `isOn()` answers. */
  feature: string;
  url?: string;
  /** Path at `url` (default `/v1/policy`). A relay serves its own path. */
  path?: string;
  token?: string;
  file?: string;
  cacheFile?: string;
  /** Poll period (default 60 000 ms). */
  everyMs?: number;
  /** Request timeout (default 5 000 ms). */
  timeoutMs?: number;
  /** Instance name shown on the admin screen (default: host name). */
  instance?: string;
  /** State of a feature with no copy yet, or absent from the copy (default true). Per feature, or one for all. */
  defaultOn?: boolean | Record<string, boolean>;
  /** Public keys of the issuer (PEM or key objects, Ed25519). Given: only bundles signed by one of them are taken. */
  publicKeys?: readonly PublicKeyInput[];
  /** Called after a newer bundle is taken. */
  onChange?: (b: PolicyBundle) => void;
  fetchImpl?: typeof fetch;
  now?: () => Date;
  /** What this service runs: release, models (with weight digests), prompt and knowledge versions… */
  manifest?: Manifest | (() => Manifest);
  /** Send reports (default true when reading from `url`). */
  report?: boolean;
  /** Path at `url` the reports go to (default `/v1/report`). A relay serves its own path. */
  reportPath?: string;
}

/** One turn, as `record()` takes it. */
export interface TurnRecord {
  outcome: string;
  /** Latencies in ms by name (`total`, `queue`, `firstToken`…). */
  latencyMs?: Record<string, number>;
  /** Amounts by name (`tokensIn`, `tokensOut`…). */
  sums?: Record<string, number>;
}

export interface FeatureState {
  on: boolean;
  /** Reason of the switch holding it off (the first blocker, else the master switch, else its own). */
  reason: string | null;
  since: string | null;
}

export interface ClientState extends FeatureState {
  source: 'live' | 'cache' | 'default';
  seq: number;
  ledgerId: string;
  checkedAt: string | null;
  /** Last failure to read the source, or the reason the last bundle was refused. */
  error: string | null;
}

export class PolicyClient {
  private held: PolicyBundle | null = null;
  private source: ClientState['source'] = 'default';
  private checkedAt: string | null = null;
  private error: string | null = null;
  private refused: string | null = null;
  private timer: ReturnType<typeof setInterval> | null = null;
  private pending: Window | null = null;
  private sentManifest: { text: string; at: number } | null = null;
  private reporting = true;
  private readonly keys: ReturnType<typeof keySet> | null;

  constructor(private readonly o: ClientOptions) {
    this.keys = o.publicKeys?.length ? keySet(o.publicKeys) : null;
    if (o.cacheFile && fs.existsSync(o.cacheFile)) {
      const r = this.take(fs.readFileSync(o.cacheFile, 'utf8'));
      if (r.ok) { this.held = r.value; this.source = 'cache'; }
    }
  }

  /** Read a bundle and, when keys are given, check its signature. */
  private take(text: string) {
    const r = parseBundle(text);
    return r.ok && this.keys ? verifyBundle(r.value, this.keys) : r;
  }

  /** A bundle not to take over the one held: older in the same ledger, or served earlier from another ledger. */
  private older(b: PolicyBundle, h: PolicyBundle | null): boolean {
    if (!h) return false;
    if (b.ledgerId === h.ledgerId) return b.seq < h.seq;
    const tb = Date.parse(b.at), th = Date.parse(h.at);
    return Number.isFinite(tb) && Number.isFinite(th) && tb <= th;
  }

  /** The bundle held, or null. */
  bundle(): PolicyBundle | null { return this.held; }

  /** One policy kind from the bundle held (a kind a project added). */
  policy<T>(kind: string): T | undefined { return this.held?.policies[kind] as T | undefined; }

  private defaultOf(feature: string): boolean {
    const d = this.o.defaultOn;
    return typeof d === 'boolean' ? d : d?.[feature] ?? true;
  }

  /** Is this feature (default: the client's own) allowed to run now. */
  isOn(feature = this.o.feature): boolean { return this.feature(feature).on; }

  feature(key = this.o.feature): FeatureState {
    const list: SwitchState[] = this.held?.policies.switches?.features ?? [];
    const f = list.find((x) => x.key === key);
    if (!f) return { on: this.defaultOf(key), reason: null, since: null };
    if (f.effectiveOn) return { on: true, reason: null, since: null };
    const all = list.find((x) => x.key === 'all');
    const blocker = f.blockedBy?.length ? list.find((x) => x.key === f.blockedBy[0]) : undefined;
    const why = blocker ?? (all && !all.effectiveOn ? all : f);
    return { on: false, reason: why.reason, since: why.changedAt };
  }

  /** A numeric setting; no copy, or no such setting in it → `fallback`. */
  setting(key: string, fallback: number): number {
    const s: SettingState | undefined = this.held?.policies.settings?.[key];
    return typeof s?.value === 'number' && Number.isFinite(s.value) ? s.value : fallback;
  }

  /** Denied topics in force (enabled only). */
  deniedTopics(): DeniedTopic[] { return (this.held?.policies.deniedTopics?.topics ?? []).filter((t) => t.enabled); }

  state(): ClientState {
    return { ...this.feature(), source: this.source, seq: this.held?.seq ?? -1, ledgerId: this.held?.ledgerId ?? '', checkedAt: this.checkedAt, error: this.error ?? this.refused };
  }

  private headers(): Record<string, string> {
    const h: Record<string, string> = {
      [HEADERS.feature]: this.o.feature,
      [HEADERS.instance]: this.o.instance ?? hostname(),
      [HEADERS.seq]: String(this.held?.seq ?? -1),
      [HEADERS.ledger]: this.held?.ledgerId ?? '',
    };
    if (this.refused) h[HEADERS.error] = encodeURIComponent(this.refused.slice(0, 200));
    if (this.o.token) h['authorization'] = `Bearer ${this.o.token}`;
    return h;
  }

  private async read(): Promise<string | null> {
    if (this.o.file) return fs.readFileSync(this.o.file, 'utf8');
    if (!this.o.url) return null;
    const r = await (this.o.fetchImpl ?? fetch)(`${this.o.url.replace(/\/$/, '')}${this.o.path ?? '/v1/policy'}`, {
      headers: this.headers(),
      signal: AbortSignal.timeout(this.o.timeoutMs ?? 5000),
    });
    if (r.status !== 200) throw new Error(`policy source answered ${r.status}`);
    return r.text();
  }

  /** Read the source once. */
  async refresh(): Promise<void> {
    try {
      const text = await this.read();
      if (text === null) return;
      const r = this.take(text);
      if (!r.ok) {
        this.refused = `version not applied: ${r.error}`;
        this.error = null;
        if (this.source === 'live') this.source = this.held ? 'cache' : 'default';
        return;
      }
      const b = r.value, h = this.held;
      this.refused = null;
      this.error = null;
      this.source = 'live';
      if (this.older(b, h)) return;
      const changed = !h || b.seq !== h.seq || b.ledgerId !== h.ledgerId;
      this.held = b;
      if (this.o.cacheFile) fs.writeFileSync(this.o.cacheFile, JSON.stringify(b), { mode: 0o600 });
      if (changed) this.o.onChange?.(b);
    } catch (e) {
      this.error = e instanceof Error ? e.message : String(e);
      if (this.source === 'live') this.source = this.held ? 'cache' : 'default';
    } finally {
      this.checkedAt = (this.o.now?.() ?? new Date()).toISOString();
    }
  }

  /** Count one turn into the next report. */
  record(t: TurnRecord): void {
    const at = (this.o.now?.() ?? new Date()).toISOString();
    const latency: Record<string, number[]> = {};
    for (const [k, ms] of Object.entries(t.latencyMs ?? {})) {
      if (!Number.isFinite(ms) || ms < 0) continue;
      const h: number[] = new Array<number>(LATENCY_BOUNDS_MS.length + 1).fill(0);
      h[bucketOf(ms)] = 1;
      latency[k] = h;
    }
    const sums = Object.fromEntries(Object.entries(t.sums ?? {}).filter(([, n]) => Number.isFinite(n) && n >= 0));
    const w: Window = { from: at, to: at, outcomes: { [t.outcome.slice(0, 120)]: 1 }, ...(Object.keys(latency).length ? { latency } : {}), ...(Object.keys(sums).length ? { sums } : {}) };
    this.pending = this.pending ? mergeWindow(this.pending, w) : w;
  }

  /** Add amounts that are not a turn (people's decisions on a suggestion: kept, changed…) into the next report. */
  count(sums: Record<string, number>): void {
    const s = Object.fromEntries(Object.entries(sums).filter(([k, n]) => /^[a-zA-Z0-9_-]{1,40}$/.test(k) && Number.isFinite(n) && n >= 0));
    if (!Object.keys(s).length) return;
    const at = (this.o.now?.() ?? new Date()).toISOString();
    const w: Window = { from: at, to: at, outcomes: {}, sums: s };
    this.pending = this.pending ? mergeWindow(this.pending, w) : w;
  }

  private manifestNow(): Manifest | undefined {
    const m = this.o.manifest;
    return typeof m === 'function' ? m() : m;
  }

  /** Send what is pending (turns, and the manifest when it changed or an hour passed). Nothing to say → no request. */
  async report(): Promise<void> {
    if (!this.o.url || this.o.report === false || !this.reporting) return;
    const now = (this.o.now?.() ?? new Date()).getTime();
    const manifest = this.manifestNow();
    const text = manifest ? JSON.stringify(manifest) : '';
    const sendManifest = !!manifest && (!this.sentManifest || this.sentManifest.text !== text || now - this.sentManifest.at > 3_600_000);
    const window = this.pending;
    if (!sendManifest && !window) return;
    this.pending = null;
    try {
      const h = this.headers();
      const r = await (this.o.fetchImpl ?? fetch)(`${this.o.url.replace(/\/$/, '')}${this.o.reportPath ?? REPORT_PATH}`, {
        method: 'POST',
        headers: { ...h, 'content-type': 'application/json' },
        body: JSON.stringify({ feature: this.o.feature, instance: h[HEADERS.instance], ...(sendManifest ? { manifest } : {}), ...(window ? { window } : {}) }),
        signal: AbortSignal.timeout(this.o.timeoutMs ?? 5000),
      });
      if (r.status === 404) { this.reporting = false; return; }
      if (r.status !== 200) throw new Error(`report answered ${r.status}`);
      if (sendManifest) this.sentManifest = { text, at: now };
    } catch {
      // keep what was not sent for the next report
      if (window) this.pending = this.pending ? mergeWindow(window, this.pending) : window;
    }
  }

  /** Read now, then every `everyMs`. The timer does not keep the process alive. */
  start(): this {
    if (!this.o.url && !this.o.file) return this;
    const tick = async () => { await this.refresh(); await this.report(); };
    void tick();
    this.timer = setInterval(() => void tick(), this.o.everyMs ?? 60_000);
    this.timer.unref?.();
    return this;
  }

  stop(): void { if (this.timer) clearInterval(this.timer); this.timer = null; }
}

export { keyIdOf, keySet, verifyBundle } from './verify.js';
export type { PublicKeyInput } from './verify.js';
