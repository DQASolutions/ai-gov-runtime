// Signing the policy bundle the server serves (Node crypto, Ed25519). One key per server; its public half goes to every
// service that enforces the policy, by configuration — never fetched over the same path as the bundle.
import fs from 'node:fs';
import path from 'node:path';
import { createPrivateKey, createPublicKey, generateKeyPairSync, sign } from 'node:crypto';
import type { KeyObject } from 'node:crypto';
import { signedText } from '../contract/index.js';
import type { PolicyBundle } from '../contract/index.js';
import { keyIdOf } from '../client/verify.js';

export interface BundleSigner {
  keyId: string;
  /** Public key, PEM (SPKI) — what operators copy to the services. */
  publicKeyPem: string;
  /** The bundle with `signature` set (any earlier signature replaced). */
  sign(b: PolicyBundle): PolicyBundle;
}

export function bundleSigner(privateKey: KeyObject | string): BundleSigner {
  const key = typeof privateKey === 'string' ? createPrivateKey(privateKey) : privateKey;
  if (key.type !== 'private' || key.asymmetricKeyType !== 'ed25519') throw new Error('signing key: an Ed25519 private key');
  const pub = createPublicKey(key);
  const keyId = keyIdOf(pub);
  return {
    keyId,
    publicKeyPem: pub.export({ type: 'spki', format: 'pem' }).toString(),
    sign(b) {
      const { signature: _old, ...rest } = b;
      const value = sign(null, Buffer.from(signedText(rest), 'utf8'), key).toString('base64');
      return { ...rest, signature: { alg: 'ed25519', keyId, value } };
    },
  };
}

/** Read the signing key from `file` (PEM, PKCS#8); when absent and `create`, make one there (mode 0600). */
export function loadSigningKey(file: string, { create = false } = {}): { key: KeyObject; created: boolean } {
  if (fs.existsSync(file)) return { key: createPrivateKey(fs.readFileSync(file, 'utf8')), created: false };
  if (!create) throw new Error(`signing key: no file ${file}`);
  const { privateKey } = generateKeyPairSync('ed25519');
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600, flag: 'wx' });
  return { key: privateKey, created: true };
}
