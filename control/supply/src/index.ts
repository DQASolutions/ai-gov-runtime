// Supply chain and isolation of an AI deployment (OWASP LLM03 supply chain; egress control so a model or a tool cannot
// send data out). Reads what Compose resolved (`docker compose config --format json`), so variables, profiles and
// overrides are already applied, and Dockerfiles for their base images.
//
// Rules:
//   pinned        every image is pinned by digest (`name@sha256:…`); a tag can be moved to other bytes
//   isolated      a service marked isolated (label `ai-control.isolated=true`, or named in `isolated`) is attached only
//                 to networks declared `internal: true`, publishes no port and does not use the host network
//   host-network  no service uses `network_mode: host`
//   privileged    no service is privileged or adds every capability
//   socket        no service mounts the container engine's socket
//   from-pinned   every `FROM` of a Dockerfile is pinned by digest (`scratch` and earlier stages excepted)

export type FindingSeverity = 'error' | 'warning';
export interface Finding { rule: string; severity: FindingSeverity; service?: string; message: string }

export interface ComposeOptions {
  /** Services that must not reach outside, besides those labelled `ai-control.isolated=true`. */
  isolated?: string[];
  /** Services whose image is allowed unpinned (a local build). Each must give a reason in review; here only the names. */
  allowUnpinned?: string[];
}

const DIGEST = /@sha256:[a-f0-9]{64}$/;
const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);

/** Labels may be a map or a list of `k=v`. */
function labels(s: Record<string, unknown>): Record<string, string> {
  const l = s['labels'];
  if (Array.isArray(l)) return Object.fromEntries(l.filter((x): x is string => typeof x === 'string').map((x) => { const i = x.indexOf('='); return i < 0 ? [x, ''] : [x.slice(0, i), x.slice(i + 1)]; }));
  return isObj(l) ? Object.fromEntries(Object.entries(l).map(([k, v]) => [k, String(v)])) : {};
}

function networksOf(s: Record<string, unknown>): string[] {
  const n = s['networks'];
  if (Array.isArray(n)) return n.filter((x): x is string => typeof x === 'string');
  if (isObj(n)) return Object.keys(n);
  return s['network_mode'] ? [] : ['default'];
}

export function checkCompose(config: unknown, o: ComposeOptions = {}): Finding[] {
  if (!isObj(config) || !isObj(config['services'])) return [{ rule: 'input', severity: 'error', message: 'not a resolved Compose file: run `docker compose config --format json`' }];
  const out: Finding[] = [];
  const networks = isObj(config['networks']) ? config['networks'] : {};
  const internal = (name: string) => { const n = networks[name]; return isObj(n) && n['internal'] === true; };
  for (const [name, raw] of Object.entries(config['services'])) {
    if (!isObj(raw)) continue;
    const s = raw;
    const image = typeof s['image'] === 'string' ? s['image'] : '';
    if (!(o.allowUnpinned ?? []).includes(name)) {
      if (s['build'] !== undefined && !image) out.push({ rule: 'pinned', severity: 'warning', service: name, message: 'built here: pin its base images in the Dockerfile (from-pinned) and push the built image by digest' });
      else if (!DIGEST.test(image)) out.push({ rule: 'pinned', severity: 'error', service: name, message: `image "${image || '(none)'}" is not pinned by digest` });
    }
    const mode = typeof s['network_mode'] === 'string' ? s['network_mode'] : '';
    if (mode === 'host') out.push({ rule: 'host-network', severity: 'error', service: name, message: 'uses the host network' });
    if (s['privileged'] === true) out.push({ rule: 'privileged', severity: 'error', service: name, message: 'runs privileged' });
    if (Array.isArray(s['cap_add']) && s['cap_add'].some((c) => String(c).toUpperCase() === 'ALL')) out.push({ rule: 'privileged', severity: 'error', service: name, message: 'adds every capability' });
    const volumes = Array.isArray(s['volumes']) ? s['volumes'] : [];
    if (volumes.some((v) => /\/(docker|podman|containerd)\.sock$/.test(typeof v === 'string' ? v.split(':')[0]! : isObj(v) ? String(v['source'] ?? '') : ''))) {
      out.push({ rule: 'socket', severity: 'error', service: name, message: "mounts the container engine's socket" });
    }
    const isolated = labels(s)['ai-control.isolated'] === 'true' || (o.isolated ?? []).includes(name);
    if (isolated) {
      const nets = networksOf(s);
      const open = nets.filter((n) => !internal(n));
      if (mode && mode !== 'none' && !mode.startsWith('service:')) out.push({ rule: 'isolated', severity: 'error', service: name, message: `isolated but network_mode is "${mode}"` });
      if (open.length) out.push({ rule: 'isolated', severity: 'error', service: name, message: `isolated but attached to networks that reach outside: ${open.join(', ')} (declare them internal: true)` });
      if (Array.isArray(s['ports']) && s['ports'].length) out.push({ rule: 'isolated', severity: 'warning', service: name, message: 'isolated but publishes ports on the host' });
    }
  }
  for (const i of o.isolated ?? []) if (!(i in config['services'])) out.push({ rule: 'isolated', severity: 'error', message: `"${i}" is named isolated but there is no such service` });
  return out;
}

/** Every `FROM` pinned by digest; `scratch` and names of earlier stages are fine. `ARG` defaults are not resolved. */
export function checkDockerfile(text: string, file = 'Dockerfile'): Finding[] {
  const out: Finding[] = [];
  const stages = new Set<string>();
  for (const [i, raw] of text.split('\n').entries()) {
    const m = /^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?/i.exec(raw);
    if (!m) continue;
    const image = m[1]!;
    const earlierStage = stages.has(image.toLowerCase());
    if (m[2]) stages.add(m[2].toLowerCase());
    if (image === 'scratch' || earlierStage) continue;
    if (!DIGEST.test(image)) out.push({ rule: 'from-pinned', severity: 'error', message: `${file}:${i + 1}: FROM ${image} is not pinned by digest` });
  }
  return out;
}
