// The admin ledger: append-only, hash-chained. One line per administrative act:
//   { seq, at, actor, action, target, before, after, reason, prev, hash }
//   hash = SHA-256(prev + canonical JSON of the line without `hash`); the first line has prev = 64 zeros.
// Editing, deleting, inserting or reordering any line breaks the chain from that line; `verify()` names the first one.
// Policy state is the FOLD of the lines (no separate state table to edit quietly). A broken chain at load → read only.
import fs from 'node:fs';
import path from 'node:path';
import { createHash, randomUUID } from 'node:crypto';
import type { Actor } from '@dqa-ai-solutions/ai-control-contract';

export interface Entry {
  seq: number;
  at: string;
  actor: Actor;
  action: string;
  target: string;
  before: unknown;
  after: unknown;
  reason: string;
  prev: string;
  hash: string;
}
export type NewEntry = Pick<Entry, 'actor' | 'action' | 'target' | 'before' | 'after' | 'reason'>;

export const GENESIS = '0'.repeat(64);

/** Canonical JSON: keys sorted, recursively, undefined dropped — same content, same string. */
export function canonical(v: unknown): string {
  if (Array.isArray(v)) return `[${v.map(canonical).join(',')}]`;
  if (v && typeof v === 'object') {
    const o = v as Record<string, unknown>;
    return `{${Object.keys(o).sort().filter((k) => o[k] !== undefined).map((k) => `${JSON.stringify(k)}:${canonical(o[k])}`).join(',')}}`;
  }
  return JSON.stringify(v ?? null);
}

export function hashOf(e: Omit<Entry, 'hash'>): string {
  return createHash('sha256').update(e.prev).update(canonical(e)).digest('hex');
}

export interface Verify { ok: boolean; count: number; brokenAt?: number; why?: string }

/** Check the whole chain: seq order, prev links the line before, hash matches the content. */
export function verifyEntries(entries: readonly Entry[]): Verify {
  let prev = GENESIS;
  for (const [i, e] of entries.entries()) {
    const { hash, ...rest } = e;
    if (e.seq !== i + 1) return { ok: false, count: entries.length, brokenAt: i + 1, why: `seq ${e.seq}, expected ${i + 1}` };
    if (e.prev !== prev) return { ok: false, count: entries.length, brokenAt: e.seq, why: 'prev does not link the line before' };
    if (hashOf(rest) !== hash) return { ok: false, count: entries.length, brokenAt: e.seq, why: 'hash does not match the content' };
    prev = hash;
  }
  return { ok: true, count: entries.length };
}

export interface LedgerOptions {
  /** File name inside the directory (default `admin-ledger.jsonl`). */
  file?: string;
}

export class Ledger {
  private readonly file: string;
  /** Id of this ledger, made once when it is created. A reinstall makes a new one: clients then know it is another
   *  ledger and do not keep the old seq as a floor that would hide every new version. */
  readonly id: string;
  private entries: Entry[] = [];
  private state: Verify = { ok: true, count: 0 };

  constructor(dir: string, o: LedgerOptions = {}) {
    fs.mkdirSync(dir, { recursive: true });
    this.file = path.join(dir, o.file ?? 'admin-ledger.jsonl');
    const idFile = path.join(dir, 'ledger-id');
    if (!fs.existsSync(idFile)) fs.writeFileSync(idFile, randomUUID(), { mode: 0o600 });
    this.id = fs.readFileSync(idFile, 'utf8').trim();
    this.load();
  }

  private load(): void {
    const text = fs.existsSync(this.file) ? fs.readFileSync(this.file, 'utf8') : '';
    const lines = text.split('\n').filter((l) => l.trim());
    const parsed: Entry[] = [];
    for (const [i, l] of lines.entries()) {
      try { parsed.push(JSON.parse(l) as Entry); } catch {
        this.entries = parsed;
        this.state = { ok: false, count: lines.length, brokenAt: i + 1, why: 'line is not readable' };
        return;
      }
    }
    this.entries = parsed;
    this.state = verifyEntries(parsed);
  }

  verify(): Verify { this.load(); return this.state; }
  get intact(): boolean { return this.state.ok; }
  get head(): string { return this.entries.at(-1)?.hash ?? GENESIS; }
  get seq(): number { return this.entries.length; }
  all(): readonly Entry[] { return this.entries; }

  /** Append one line (synchronous, fsync). A broken chain refuses. */
  append(n: NewEntry, now: Date = new Date()): Entry {
    if (!this.state.ok) throw new Error(`admin ledger is broken at line ${this.state.brokenAt} — nothing more is written`);
    const base = { seq: this.entries.length + 1, at: now.toISOString(), ...n, prev: this.head };
    const e: Entry = { ...base, hash: hashOf(base) };
    const fd = fs.openSync(this.file, 'a', 0o600);
    try { fs.writeSync(fd, `${JSON.stringify(e)}\n`); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
    this.entries.push(e);
    this.state = { ok: true, count: this.entries.length };
    return e;
  }
}
