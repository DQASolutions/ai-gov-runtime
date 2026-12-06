// The packages carry no project of their own: no project names, no project's domain words anywhere in
// this repository — code, names, comments, tests, docs. A word found here belongs in that project's
// configuration or its own guards, not in ai-control.
//
// The list is kept as hashes only (SHA-256 of the lower-cased NFC word or phrase, first 16 hex digits),
// so the words themselves never appear in this repository either. Each line is cut into words; every
// run of 1 to 3 words is hashed and looked up. Digits inside a word count as one '#'.
// To add a word: hash it the same way (see `key` below) and add the hash, never the word.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', '..', '..');
const SKIP_DIRS = new Set(['node_modules', 'dist', '.git', '.turbo', 'coverage']);
const SKIP_FILES = new Set(['package-lock.json']);

const FORBIDDEN = new Set([
  'f093d4f368b67b06', // planted: a made-up word the first test looks for
  '3312aa10fc08c646',
  '4cd7dd7409cab71a',
  '199084897fcd20a1',
  '3c359ef9c552f783',
  '71d7575667922ac5',
  'b2fd5cdba2b1484d',
  'fe09b7f231ec19d6',
  '99432f45cfb56696',
  '0c86f9e2ca17a74d',
  '88f3959e06948efc',
  'b03f7074570727ef',
  '88a4cf1aac7e68f0',
  '7202d28f39a8a9c2',
  '6fdf8b11af8317d9',
  'a350df877e703db8',
  'ab0261e2c9ba5b43',
  '47695c00621c44c2',
  'd85854720e4d0132',
  'f763d305fa41d1ba',
  '979bd4621ae67227',
  '40ed0f2a48d03863',
  'ae22473cb8e9cb52',
  '558782a74f5cb06a',
  'e351c5e02eca72c6',
  'afe270ef64fb8460',
  'd1a1ed90fab21ee8',
]);

const key = (words: string) => crypto.createHash('sha256').update(words).digest('hex').slice(0, 16);

export function wordsOf(line: string): string[] {
  const found = line.normalize('NFC').toLowerCase().match(/[\p{L}\p{N}]+(?:-[\p{L}\p{N}]+)*/gu) ?? [];
  return found.map((w) => w.replace(/\p{N}+/gu, '#'));
}

export function forbiddenIn(line: string): boolean {
  const w = wordsOf(line);
  for (let n = 1; n <= 3; n++) {
    for (let i = 0; i + n <= w.length; i++) if (FORBIDDEN.has(key(w.slice(i, i + n).join(' ')))) return true;
  }
  return false;
}

function files(dir: string): string[] {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((d) => {
    const p = path.join(dir, d.name);
    if (d.isDirectory()) return SKIP_DIRS.has(d.name) ? [] : files(p);
    return SKIP_FILES.has(d.name) || !/\.(ts|js|mjs|json|md|ya?ml|txt)$|^(LICENSE|NOTICE|\.gitignore)$/.test(d.name) ? [] : [p];
  });
}

describe('no project words anywhere in the repository', () => {
  it('the check itself finds a planted word', () => {
    // built at run time, so the planted word is not itself a line of this file
    expect(forbiddenIn(`see ${'ZZ' + 'PLANTED'}-7 for details`)).toBe(true);
    expect(forbiddenIn('a helpdesk ticket about printers')).toBe(false);
  });

  it('no file holds one', () => {
    const hits = files(ROOT).flatMap((f) =>
      fs.readFileSync(f, 'utf8').split('\n').flatMap((l, i) => (forbiddenIn(l) ? [`${path.relative(ROOT, f)}:${i + 1}`] : [])));
    expect(hits).toEqual([]);
  });
});
