import { describe, expect, it } from 'vitest';
import { checkCompose, checkDockerfile } from '../src/index.js';

const D = `sha256:${'a'.repeat(64)}`;

describe('checkCompose', () => {
  it('passes a pinned, isolated deployment', () => {
    const config = {
      services: {
        model: { image: `vllm/vllm-openai@${D}`, networks: { backend: {} }, labels: { 'ai-control.isolated': 'true' } },
        gateway: { image: `example/gateway@${D}`, networks: ['backend', 'front'], ports: [{ target: 8080, published: '8080' }] },
      },
      networks: { backend: { internal: true }, front: {} },
    };
    expect(checkCompose(config)).toEqual([]);
  });

  it('finds unpinned images, an isolated service that can reach outside, host network, privileges and the socket', () => {
    const config = {
      services: {
        model: { image: 'vllm/vllm-openai:latest', networks: ['default'], ports: ['8000:8000'] },
        tool: { image: `x@${D}`, network_mode: 'host', privileged: true, volumes: ['/var/run/docker.sock:/var/run/docker.sock'] },
        app: { build: { context: '.' } },
        local: { image: 'local/thing:dev' },
      },
      networks: { default: {} },
    };
    const f = checkCompose(config, { isolated: ['model', 'ghost'], allowUnpinned: ['local'] }).map((x) => `${x.severity} ${x.rule} ${x.service ?? '-'}`);
    expect(f).toEqual([
      'error pinned model',
      'error isolated model',
      'warning isolated model',
      'error host-network tool',
      'error privileged tool',
      'error socket tool',
      'warning pinned app',
      'error isolated -',
    ]);
  });

  it('says when the input is not a resolved Compose file', () => {
    expect(checkCompose('version: 3')).toMatchObject([{ rule: 'input', severity: 'error' }]);
  });
});

describe('checkDockerfile', () => {
  it('needs every base pinned; scratch and earlier stages are fine', () => {
    const text = [`FROM node:22-alpine AS build`, `RUN make`, `FROM --platform=linux/amd64 gcr.io/distroless/nodejs22@${D}`, `COPY --from=build /a /a`, `FROM build AS test`, `FROM scratch`].join('\n');
    expect(checkDockerfile(text, 'Dockerfile')).toEqual([{ rule: 'from-pinned', severity: 'error', message: 'Dockerfile:1: FROM node:22-alpine is not pinned by digest' }]);
  });
});
