// The shapes every part of ai-gov-runtime agrees on. Pure: no Node builtin, no I/O.
//
//   PolicyBundle  what the server serves and every client holds: one version (`seq`) of one ledger (`ledgerId`),
//                 with one entry per policy kind (`switches`, `settings`, `deniedTopics`, or a kind a project adds);
//                 signed by the server when it has a key, so a copy carried by relays or one-way links can be checked
//                 end to end by the service that enforces it.
//   Status        what a client says about itself on each poll: the version it holds, or why it refused a newer one.
//   Outcome       how a turn ended, the same words in every service, so one screen can count them.

/** Highest bundle schema this package understands. A bundle with a higher one is refused, never half-read. */
export const SCHEMA = 1;

export interface Actor { id: string; name: string }

export interface SwitchState {
  key: string;
  label: string;
  /** The switch itself. */
  on: boolean;
  /** Runs for real: its own switch, the master switch `all` and every switch it requires are on. */
  effectiveOn: boolean;
  /** Other switches holding it off although it is on (`all` first, then its requirements). */
  blockedBy: string[];
  reason: string | null;
  changedBy: Actor | null;
  changedAt: string | null;
}

export interface SettingState {
  value: number;
  default: number;
  min: number;
  max: number;
  label: string;
  reason: string | null;
  changedBy: Actor | null;
  changedAt: string | null;
}

/** A topic the assistant must not answer, even when its sources hold the answer. Shaped like the common vendor model:
 *  a name, a definition of what it covers (the definition decides), and optional sample questions on both sides of the
 *  line — `examples` the topic covers, `counterExamples` it does not. How a model is asked about them is the project's. */
export interface DeniedTopic {
  id: string;
  name: string;
  definition: string;
  examples: string[];
  counterExamples: string[];
  enabled: boolean;
  changedBy?: Actor | null;
  changedAt?: string | null;
}

/** Limits of a denied topic — the project's to set; the runtime holds none of its own. */
export interface TopicLimits { maxTopics: number; name: number; definition: number; examples: number; example: number }
export const TOPIC_ID = /^[a-z0-9][a-z0-9-]{0,39}$/;

export interface Policies {
  switches?: { features: SwitchState[] };
  settings?: Record<string, SettingState>;
  deniedTopics?: { topics: DeniedTopic[] };
  [kind: string]: unknown;
}

/** Who issued a bundle, and the proof: Ed25519 over {@link signedText} of the bundle. `keyId` is the fingerprint of the
 *  issuer's public key ({@link keyIdOf} in `/client`), so a holder of several keys (rotation) knows which to try. */
export interface BundleSignature {
  alg: 'ed25519';
  keyId: string;
  /** base64 */
  value: string;
}

export interface PolicyBundle {
  schema: number;
  ledgerId: string;
  seq: number;
  head: string;
  /** When the server served this copy. */
  at: string;
  /** When the version was made: time of the ledger line `seq` ('' for an empty ledger). */
  issuedAt?: string;
  policies: Policies;
  /** Present when the server signs (a project gives it a key). A client given public keys takes only signed bundles. */
  signature?: BundleSignature;
}

/** Canonical JSON: keys sorted, recursively, undefined dropped — same content, same string. */
export function canonical(v: unknown): string {
  if (Array.isArray(v)) return `[${v.map(canonical).join(',')}]`;
  if (v && typeof v === 'object') {
    const o = v as Record<string, unknown>;
    return `{${Object.keys(o).sort().filter((k) => o[k] !== undefined).map((k) => `${JSON.stringify(k)}:${canonical(o[k])}`).join(',')}}`;
  }
  return JSON.stringify(v ?? null);
}

/** Fields a signature covers. Anything else a server or a relay adds next to them (`clients`, an envelope) is not. */
export const SIGNED_FIELDS = ['schema', 'ledgerId', 'seq', 'head', 'at', 'issuedAt', 'policies'] as const;
const SIGN_CONTEXT = 'ai-gov-runtime/policy-bundle/v1\n';

/** The exact text that is signed: a fixed context line, then the canonical JSON of {@link SIGNED_FIELDS}. */
export function signedText(b: PolicyBundle | Record<string, unknown>): string {
  const o = b as Record<string, unknown>;
  return SIGN_CONTEXT + canonical(Object.fromEntries(SIGNED_FIELDS.map((k) => [k, o[k]])));
}

/** Headers a client sends on every poll; the server keeps the latest per (feature, instance). */
export const HEADERS = {
  feature: 'x-ai-feature',
  instance: 'x-ai-instance',
  seq: 'x-policy-seq',
  ledger: 'x-policy-ledger',
  error: 'x-policy-error',
} as const;

export interface ClientStatus {
  feature: string;
  instance: string;
  /** Version the client holds (-1: none yet). */
  seq: number;
  ledgerId: string;
  /** Why the client refused the last bundle it read, if it did. */
  error: string | null;
  at: string;
}

export type Outcome = 'answered' | 'not_in_base' | 'small_talk' | 'error' | `blocked:${string}:${string}`;
export const blockedOutcome = (guard: string, code: string): Outcome => `blocked:${guard}:${code}`;
export function isBlocked(o: string): o is `blocked:${string}:${string}` { return /^blocked:[^:]+:.+$/.test(o); }

// ── checks ───────────────────────────────────────────────────────────────────────────────────────────────────────────

export type Checked<T> = { ok: true; value: T } | { ok: false; error: string };
const bad = (error: string): { ok: false; error: string } => ({ ok: false, error });
const str = (v: unknown): v is string => typeof v === 'string';
const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);

/** A denied topic as typed by an administrator: trimmed, within the limits. `id` comes from the caller. */
export function checkTopic(id: string, v: unknown, L: TopicLimits): Checked<DeniedTopic> {
  if (!TOPIC_ID.test(id)) return bad('topic id: lowercase letters, digits, dashes, at most 40');
  if (!isObj(v)) return bad('topic: { name, definition, examples[], counterExamples[], enabled }');
  const name = str(v['name']) ? v['name'].trim() : '';
  const definition = str(v['definition']) ? v['definition'].trim() : '';
  if (!name || [...name].length > L.name) return bad(`name: 1–${L.name} characters`);
  if (!definition || [...definition].length > L.definition) return bad(`definition: 1–${L.definition} characters`);
  const list = (key: 'examples' | 'counterExamples'): Checked<string[]> => {
    const raw = v[key] ?? [];
    if (!Array.isArray(raw) || !raw.every(str)) return bad(`${key}: a list of sample questions`);
    const out = raw.map((x) => x.trim()).filter(Boolean);
    if (out.length > L.examples) return bad(`${key}: at most ${L.examples}`);
    if (out.some((x) => [...x].length > L.example)) return bad(`each of ${key}: at most ${L.example} characters`);
    return { ok: true, value: out };
  };
  const examples = list('examples');
  if (!examples.ok) return examples;
  const counterExamples = list('counterExamples');
  if (!counterExamples.ok) return counterExamples;
  const enabled = v['enabled'] === undefined ? true : v['enabled'];
  if (typeof enabled !== 'boolean') return bad('enabled: true/false');
  return { ok: true, value: { id, name, definition, examples: examples.value, counterExamples: counterExamples.value, enabled } };
}

const strList = (v: unknown): v is string[] => Array.isArray(v) && v.every(str);
function topicShape(t: unknown): t is DeniedTopic {
  return isObj(t) && str(t['id']) && TOPIC_ID.test(t['id']) && str(t['name']) && !!t['name'].trim() && str(t['definition'])
    && !!t['definition'].trim() && strList(t['examples']) && (t['counterExamples'] === undefined || strList(t['counterExamples']))
    && typeof t['enabled'] === 'boolean';
}

function checkSwitch(v: unknown): v is SwitchState {
  return isObj(v) && str(v['key']) && typeof v['effectiveOn'] === 'boolean';
}

/**
 * Read a bundle from what a source returned: the bundle itself, or the bundle wrapped as `{ data }` (a relay's envelope).
 * Anything else, or a schema newer than {@link SCHEMA}, is refused with the reason — a client keeps what it holds.
 */
export function parseBundle(input: unknown): Checked<PolicyBundle> {
  let v: unknown = input;
  if (str(v)) { try { v = JSON.parse(v); } catch { return bad('not JSON'); } }
  if (isObj(v) && isObj(v['data']) && !('seq' in v)) v = v['data'];
  if (!isObj(v)) return bad('not an object');
  const seq = v['seq'];
  if (typeof seq !== 'number' || !Number.isInteger(seq) || seq < 0) return bad('seq: a whole number ≥ 0');
  const ledgerId = str(v['ledgerId']) ? v['ledgerId'] : '';
  const head = str(v['head']) ? v['head'] : '';
  const at = str(v['at']) ? v['at'] : '';
  if (!isObj(v['policies'])) return bad('not a policy bundle');
  const schema = typeof v['schema'] === 'number' ? v['schema'] : NaN;
  if (!Number.isInteger(schema) || schema < 1) return bad('schema: missing');
  if (schema > SCHEMA) return bad(`schema ${schema} is newer than this client understands (${SCHEMA})`);
  const policies = v['policies'] as Policies;
  const issuedAt = v['issuedAt'];
  if (issuedAt !== undefined && !str(issuedAt)) return bad('issuedAt: a time');
  const sg = v['signature'];
  let signature: BundleSignature | undefined;
  if (sg !== undefined) {
    if (!isObj(sg) || sg['alg'] !== 'ed25519' || !str(sg['keyId']) || !str(sg['value']) || !/^[A-Za-z0-9+/]{86}==$/.test(sg['value'])) {
      return bad('signature: { alg: "ed25519", keyId, value (base64) }');
    }
    signature = { alg: 'ed25519', keyId: sg['keyId'], value: sg['value'] };
  }

  const sw = policies.switches;
  if (sw !== undefined && (!isObj(sw) || !Array.isArray(sw.features) || !sw.features.every(checkSwitch))) return bad('switches: malformed');
  const st = policies.settings;
  if (st !== undefined && (!isObj(st) || !Object.values(st).every((x) => isObj(x) && typeof x['value'] === 'number'))) return bad('settings: malformed');
  const dt = policies.deniedTopics;
  if (dt !== undefined) {
    if (!isObj(dt) || !Array.isArray(dt.topics)) return bad('deniedTopics: malformed');
    // the shape only — lengths are the admin service's limits, checked when a topic is written
    for (const t of dt.topics) {
      if (!topicShape(t)) return bad('deniedTopics: malformed topic');
      if (t.counterExamples === undefined) t.counterExamples = [];
    }
  }
  return { ok: true, value: { schema, ledgerId, seq, head, at, ...(issuedAt !== undefined ? { issuedAt } : {}), policies, ...(signature ? { signature } : {}) } };
}

/** Where a client sends what it runs and how its turns went (`Report`), next to the poll. */
export const REPORT_PATH = '/v1/report';

export * from './governance.js';
