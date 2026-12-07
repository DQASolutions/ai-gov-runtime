// `/contract` and `/guards` run anywhere (a browser, an edge worker): no Node built-in, no I/O.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const SRC = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', '..', 'src');

describe('pure entry points', () => {
  it.each(['contract', 'guards'])('%s imports no Node built-in and nothing outside contract', (part) => {
    for (const f of fs.readdirSync(path.join(SRC, part))) {
      const text = fs.readFileSync(path.join(SRC, part, f), 'utf8');
      const from = [...text.matchAll(/from '([^']+)'/g)].map((m) => m[1]!);
      expect(from.filter((s) => s.startsWith('node:') || (!s.startsWith('./') && s !== '../contract/index.js')), `${part}/${f}`).toEqual([]);
    }
  });
});
