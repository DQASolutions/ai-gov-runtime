// Signed policy bundles end to end: the server signs, the client checks the signature itself and never goes back to an
// earlier policy — neither by an older version of the same ledger nor by an old copy of another ledger.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { generateKeyPairSync } from 'node:crypto';
import type { AddressInfo } from 'node:net';
import { afterEach, describe, expect, it } from 'vitest';
import { parseBundle, signedText } from '../../src/contract/index.js';
import type { PolicyBundle } from '../../src/contract/index.js';
import { keyIdOf, keySet, PolicyClient, verifyBundle } from '../../src/client/index.js';
import { bundleSigner, createControlServer, Ledger, loadSigningKey, PolicyStore, settingsKind, switchesKind } from '../../src/server/index.js';

const dirs: string[] = [];
const tmp = () => { const d = fs.mkdtempSync(path.join(os.tmpdir(), 'aisig-')); dirs.push(d); return d; };
afterEach(() => { for (const d of dirs.splice(0)) fs.rmSync(d, { recursive: true, force: true }); });

const who = { id: 'u1', name: 'Admin One' };
const make = (dir = tmp()) => new PolicyStore(new Ledger(dir), [
  switchesKind([{ key: 'all', label: 'Everything' }, { key: 'chat', label: 'Chat' }]),
  settingsKind({ perMinute: { label: 'Questions per minute', default: 30, min: 1, max: 600 } }, { unchanged: 'refuse' }),
], { reason: { min: 5, max: 500 } });
const ed = () => generateKeyPairSync('ed25519');
const chatOn = (b: PolicyBundle | null) => (b?.policies.switches?.features.find((f) => f.key === 'chat')?.effectiveOn);

/** A source the client polls: answers whatever `next` holds. */
function source() {
  const s = { next: '' as string, fetchImpl: (async () => new Response(s.next, { status: 200 })) as typeof fetch };
  return s;
}

describe('signing', () => {
  it('signs what a service gets; any byte changed in the signed fields fails, fields beside them do not count', () => {
    const k = ed();
    const signer = bundleSigner(k.privateKey);
    const s = make();
    s.change('settings', 'perMinute', { value: 12 }, 'limit abuse', who);
    const b = signer.sign(s.servedBundle());
    expect(b.signature?.keyId).toBe(keyIdOf(k.publicKey));
    expect(b.issuedAt).toBe(s.ledger.all().at(-1)!.at);
    const keys = keySet([signer.publicKeyPem]);
    expect(verifyBundle(b, keys).ok).toBe(true);
    // carried as text through relays: still good
    const carried = parseBundle(JSON.stringify({ ...b, clients: [], relay: 'x' }));
    expect(carried.ok && verifyBundle(carried.value, keys).ok).toBe(true);
    // one byte in a setting, the version, the ledger
    const tamper = (f: (x: any) => void) => { const x = structuredClone(b) as any; f(x); return verifyBundle(x, keys); };
    expect(tamper((x) => { x.policies.settings.perMinute.value = 600; })).toEqual({ ok: false, error: 'signature: does not match' });
    expect(tamper((x) => { x.seq += 1; }).ok).toBe(false);
    expect(tamper((x) => { x.ledgerId = 'other'; }).ok).toBe(false);
    expect(tamper((x) => { x.at = '2099-01-01T00:00:00.000Z'; }).ok).toBe(false);
    // another key, no signature
    expect(verifyBundle(b, keySet([ed().publicKey]))).toEqual({ ok: false, error: `signature: unknown key ${b.signature!.keyId}` });
    const { signature: _s, ...bare } = b;
    expect(verifyBundle(bare, keys)).toEqual({ ok: false, error: 'signature: missing' });
    expect(signedText(b).startsWith('ai-gov-runtime/policy-bundle/v1\n')).toBe(true);
  });

  it('refuses a key that is not Ed25519, and a malformed signature', () => {
    const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 });
    expect(() => bundleSigner(rsa.privateKey)).toThrow(/Ed25519/);
    expect(() => keySet([rsa.publicKey])).toThrow(/Ed25519/);
    const b = bundleSigner(ed().privateKey).sign(make().servedBundle());
    expect(parseBundle({ ...b, signature: { ...b.signature, value: 'abc' } })).toMatchObject({ ok: false });
    expect(parseBundle({ ...b, signature: { ...b.signature, alg: 'rsa' } })).toMatchObject({ ok: false });
  });

  it('makes a key once, keeps it private, and reads it back', () => {
    const file = path.join(tmp(), 'keys', 'signing-key.pem');
    const a = loadSigningKey(file, { create: true });
    expect(a.created).toBe(true);
    expect(fs.statSync(file).mode & 0o777).toBe(0o600);
    const b = loadSigningKey(file, { create: true });
    expect(b.created).toBe(false);
    expect(keyIdOf(b.key)).toBe(keyIdOf(a.key));
    expect(() => loadSigningKey(path.join(tmp(), 'none.pem'))).toThrow(/no file/);
  });
});

describe('server', () => {
  it('serves the key, a signed bundle to services, and the signed bundle beside the whole one to a write token', async () => {
    const signer = bundleSigner(ed().privateKey);
    const s = make();
    const server = createControlServer({ store: s, readTokens: ['r'], writeTokens: ['w'], signer });
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
    const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    try {
      const keys = await (await fetch(`${base}/v1/keys`)).json() as { keys: { keyId: string; publicKey: string }[] };
      expect(keys.keys).toEqual([{ alg: 'ed25519', keyId: signer.keyId, publicKey: signer.publicKeyPem }]);
      const set = keySet(keys.keys.map((k) => k.publicKey));
      const read = parseBundle(await (await fetch(`${base}/v1/policy`, { headers: { authorization: 'Bearer r' } })).text());
      expect(read.ok && verifyBundle(read.value, set).ok).toBe(true);
      const full = await (await fetch(`${base}/v1/policy`, { headers: { authorization: 'Bearer w' } })).json() as Record<string, any>;
      expect(Array.isArray(full['clients'])).toBe(true);
      expect(full['signature']).toBeUndefined();
      const signed = parseBundle(full['signed']);
      expect(signed.ok && verifyBundle(signed.value, set).ok).toBe(true);
    } finally { server.close(); }
  });

  it('serves no key and unsigned bundles when it has none', async () => {
    const server = createControlServer({ store: make(), readTokens: ['r'] });
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
    const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    try {
      expect(await (await fetch(`${base}/v1/keys`)).json()).toEqual({ keys: [] });
      const b = await (await fetch(`${base}/v1/policy`, { headers: { authorization: 'Bearer r' } })).json() as Record<string, unknown>;
      expect(b['signature']).toBeUndefined();
    } finally { server.close(); }
  });
});

describe('client with keys', () => {
  it('takes signed bundles only; an altered one is refused and the stop held stays', async () => {
    const signer = bundleSigner(ed().privateKey);
    const s = make();
    const src = source();
    const c = new PolicyClient({ feature: 'chat', url: 'http://x', fetchImpl: src.fetchImpl, publicKeys: [signer.publicKeyPem] });
    s.change('switches', 'chat', { on: false }, 'stop now', who);
    const stop = signer.sign(s.servedBundle());
    src.next = JSON.stringify(stop);
    await c.refresh();
    expect(c.isOn()).toBe(false);
    // someone on the way turns it back on
    const forged = structuredClone(stop) as any;
    forged.policies.switches.features.find((f: any) => f.key === 'chat').effectiveOn = true;
    forged.seq += 1;
    src.next = JSON.stringify(forged);
    await c.refresh();
    expect(c.isOn()).toBe(false);
    expect(c.state().error).toBe('version not applied: signature: does not match');
    // unsigned
    const { signature: _s, ...bare } = stop;
    src.next = JSON.stringify({ ...bare, seq: stop.seq + 1 });
    await c.refresh();
    expect(c.state().error).toBe('version not applied: signature: missing');
    expect(c.state().seq).toBe(stop.seq);
  });

  it('does not trust its own cache file without a signature', () => {
    const signer = bundleSigner(ed().privateKey);
    const s = make();
    s.change('switches', 'chat', { on: false }, 'stop now', who);
    const file = path.join(tmp(), 'cache.json');
    const good = signer.sign(s.servedBundle());
    fs.writeFileSync(file, JSON.stringify(good));
    expect(new PolicyClient({ feature: 'chat', cacheFile: file, publicKeys: [signer.publicKeyPem] }).state()).toMatchObject({ source: 'cache', on: false });
    const edited = structuredClone(good) as any;
    edited.policies.switches.features.find((f: any) => f.key === 'chat').effectiveOn = true;
    fs.writeFileSync(file, JSON.stringify(edited));
    expect(new PolicyClient({ feature: 'chat', cacheFile: file, publicKeys: [signer.publicKeyPem] }).state()).toMatchObject({ source: 'default', seq: -1 });
  });

  it('takes a new key during rotation, while the old one is still listed', async () => {
    const oldK = bundleSigner(ed().privateKey), newK = bundleSigner(ed().privateKey);
    const s = make();
    const src = source();
    const c = new PolicyClient({ feature: 'chat', url: 'http://x', fetchImpl: src.fetchImpl, publicKeys: [oldK.publicKeyPem, newK.publicKeyPem] });
    src.next = JSON.stringify(oldK.sign(s.servedBundle()));
    await c.refresh();
    s.change('switches', 'chat', { on: false }, 'stop now', who);
    src.next = JSON.stringify(newK.sign(s.servedBundle()));
    await c.refresh();
    expect(c.isOn()).toBe(false);
  });
});

describe('no way back', () => {
  it('drops an older version of the same ledger, and an old copy of another ledger replayed', async () => {
    const signer = bundleSigner(ed().privateKey);
    const oldServer = make(), newServer = make();
    const src = source();
    const c = new PolicyClient({ feature: 'chat', url: 'http://x', fetchImpl: src.fetchImpl, publicKeys: [signer.publicKeyPem] });
    // an old ledger, chat on — kept by someone
    const oldCopy = signer.sign(oldServer.servedBundle(new Date('2026-12-01T00:00:00Z')));
    // the server is reinstalled, then stops chat
    newServer.change('switches', 'chat', { on: false }, 'stop now', who);
    const v1 = signer.sign(newServer.servedBundle(new Date('2026-12-07T10:00:00Z')));
    src.next = JSON.stringify(v1);
    await c.refresh();
    expect(c.isOn()).toBe(false);
    // older version of the same ledger
    src.next = JSON.stringify(signer.sign(newServer.bundle(new Date('2026-12-07T10:01:00Z'), 0)));
    await c.refresh();
    expect(c.state().seq).toBe(v1.seq);
    // an old copy of the other ledger: correctly signed, still not taken
    src.next = JSON.stringify(oldCopy);
    await c.refresh();
    expect(c.isOn()).toBe(false);
    expect(c.state().ledgerId).toBe(v1.ledgerId);
    // a genuinely newer bundle of another ledger (served later) is taken
    src.next = JSON.stringify(signer.sign(oldServer.servedBundle(new Date('2026-12-07T11:00:00Z'))));
    await c.refresh();
    expect(c.state().ledgerId).toBe(oldServer.ledger.id);
    expect(chatOn(c.bundle())).toBe(true);
  });
});
