// Checking a signed policy bundle (Node crypto, Ed25519). The service that enforces the policy checks the issuer's
// signature itself: it trusts no relay, mirror or one-way link the bundle passed through.
import { createHash, createPublicKey, verify } from 'node:crypto';
import type { KeyObject } from 'node:crypto';
import { signedText } from '../contract/index.js';
import type { Checked, PolicyBundle } from '../contract/index.js';

export type PublicKeyInput = KeyObject | string;

const asPublic = (k: PublicKeyInput): KeyObject => (typeof k === 'string' ? createPublicKey(k) : k.type === 'private' ? createPublicKey(k) : k);

/** Fingerprint of a public key: first 16 hex digits of SHA-256 over its DER (SPKI). The `keyId` of a signature. */
export function keyIdOf(key: PublicKeyInput): string {
  return createHash('sha256').update(asPublic(key).export({ type: 'spki', format: 'der' })).digest('hex').slice(0, 16);
}

/** A key set by fingerprint, from keys given as PEM text or key objects (each must be Ed25519). */
export function keySet(keys: readonly PublicKeyInput[]): Map<string, KeyObject> {
  const m = new Map<string, KeyObject>();
  for (const k of keys) {
    const pub = asPublic(k);
    if (pub.asymmetricKeyType !== 'ed25519') throw new Error('policy key: Ed25519 only');
    m.set(keyIdOf(pub), pub);
  }
  return m;
}

/** Is `b` signed by one of `keys`. Unsigned, unknown key, or any byte changed in the signed fields → refused, with why. */
export function verifyBundle(b: PolicyBundle, keys: ReadonlyMap<string, KeyObject>): Checked<PolicyBundle> {
  const s = b.signature;
  if (!s) return { ok: false, error: 'signature: missing' };
  const key = keys.get(s.keyId);
  if (!key) return { ok: false, error: `signature: unknown key ${s.keyId}` };
  const good = verify(null, Buffer.from(signedText(b), 'utf8'), key, Buffer.from(s.value, 'base64'));
  return good ? { ok: true, value: b } : { ok: false, error: 'signature: does not match' };
}
