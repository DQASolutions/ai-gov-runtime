#!/usr/bin/env node
// ai-control-supply — check a deployment before it ships.
//   docker compose config --format json | ai-control-supply [--isolated a,b] [--allow-unpinned c] [Dockerfile…]
//   ai-control-supply --compose resolved.json [Dockerfile…]
// Compose wants the env files a service names; to check without secrets at hand: `docker compose config --no-env-resolution --format json`.
// Prints one line per finding; exits 1 when any finding is an error.
import fs from 'node:fs';
import { checkCompose, checkDockerfile } from './index.js';
import type { Finding } from './index.js';

const args = process.argv.slice(2);
const take = (flag: string) => { const i = args.indexOf(flag); if (i < 0) return undefined; const v = args[i + 1]; args.splice(i, 2); return v; };
const list = (v: string | undefined) => (v ? v.split(',').map((x) => x.trim()).filter(Boolean) : []);
const isolated = list(take('--isolated')), allowUnpinned = list(take('--allow-unpinned'));
const composeFile = take('--compose');
const findings: Finding[] = [];
const read = (f: string | 0): string | null => {
  try { return fs.readFileSync(f, 'utf8'); } catch (e) {
    findings.push({ rule: 'input', severity: 'error', message: `cannot read ${f === 0 ? 'standard input' : f}: ${e instanceof Error ? e.message : String(e)}` });
    return null;
  }
};
const text = (composeFile ? read(composeFile) : process.stdin.isTTY ? '' : read(0)) ?? '';
if (text.trim()) {
  let config: unknown;
  try { config = JSON.parse(text); } catch { config = null; }
  findings.push(...checkCompose(config, { isolated, allowUnpinned }));
}
for (const f of args) { const d = read(f); if (d !== null) findings.push(...checkDockerfile(d, f)); }
for (const f of findings) console.log(`${f.severity.toUpperCase()} ${f.rule}${f.service ? ` [${f.service}]` : ''}: ${f.message}`);
const errors = findings.filter((f) => f.severity === 'error').length;
console.log(errors ? `${errors} error(s), ${findings.length - errors} warning(s)` : `no error, ${findings.length} warning(s)`);
process.exit(errors ? 1 : 0);
