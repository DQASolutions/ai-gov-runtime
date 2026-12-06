# ai-control-runtime

Control for the AI features of an application, the same in every project that adopts it:

- switch a feature off at once (each one, or all), with a reason, and turn it back on;
- deny topics the assistant must not answer even when its sources hold the answer;
- tune numeric settings (thresholds);
- see every change in a hash-chained, append-only admin ledger, roll back to any version;
- see which service follows which version, which refused one and why, which went silent;
- keep the governance an AI deployment owes (below): a register of AI systems, the versions that run, monitoring
  and alerts after deployment, incidents with evidence, stop drills, consumption limits, supply-chain checks.

Five npm packages. None of them runs on its own and none names a project: a project's features, settings,
refusal wording and domain patterns live in its own configuration.

| Package | What it is | Where it goes |
|---|---|---|
| `@dqa-ai-solutions/ai-control-contract` | Shapes: the policy bundle, client status, turn outcomes. Pure. | Everywhere the others go |
| `@dqa-ai-solutions/ai-control-server` | Ledger, policy kinds (switches, settings, denied topics, or your own), the store, Node `http` routes | Your admin service |
| `@dqa-ai-solutions/ai-control-client` | Polls the bundle (default every 60 s), keeps the last good copy on disk, reports what it holds | Every AI service, and a relay if a zone cannot reach the admin service |
| `@dqa-ai-solutions/ai-control-guards` | Guard pipeline (input / tool / output) and stock guards (stop, denied topics, injection, masking, output safety, consumption limits), language packs (`vi`, `en`) | Every AI service that answers |
| `@dqa-ai-solutions/ai-control-supply` | Checks a deployment before it ships: images pinned by digest, isolated services on internal networks only, no host network, no privileges, no engine socket. CLI and function | CI |

Patterns it follows: externalized configuration (pull), control plane / data plane, policy administration /
decision / enforcement points with bundle polling and status reporting in the manner of Open Policy Agent.

## Adopting it

```ts
// admin service
import { Ledger, PolicyStore, switchesKind, settingsKind, deniedTopicsKind, createControlServer } from '@dqa-ai-solutions/ai-control-server';
const store = new PolicyStore(new Ledger('data'), [switchesKind(features), settingsKind(settings), deniedTopicsKind()]);
createControlServer({ store, readTokens, writeTokens }).listen(8796);

// each AI service
import { PolicyClient } from '@dqa-ai-solutions/ai-control-client';
import { createPipeline, stopGuard, inputHygieneGuard, deniedTopicsGuard, outputSafetyGuard, topicPrompt, readTopicAnswer, vi } from '@dqa-ai-solutions/ai-control-guards';
const policy = new PolicyClient({ feature: 'chat', url, token, cacheFile }).start();
const guards = createPipeline([
  stopGuard({ isOn: (f) => policy.isOn(f) }),
  inputHygieneGuard(),
  deniedTopicsGuard({ topics: () => policy.deniedTopics(), classify: async (text, topics) => {
    const p = topicPrompt(text, topics); return readTopicAnswer(await yourModel(p.system, p.user), topics);
  } }),
  outputSafetyGuard(),
]);
const input = await guards.run('input', { text: question, feature: 'chat' });
if (input.blocked) return yourRefusal(input.blocked);   // a fixed text, never the model's words
```

## Governance

The control families of the common AI governance frameworks, as code every adopter gets the same way. Each change is a
ledger line with a person and a reason; nothing a service reports carries the words of a conversation.

| Family | What the packages do | ISO/IEC 42001 Annex A | NIST AI RMF | EU AI Act | OWASP LLM 2025 |
|---|---|---|---|---|---|
| Inventory, risk and impact, roles | `registerKind()`: each AI system's purpose, users, who is affected, risk level, risks with their mitigations, oversight, roles (accountable, approves a release, may stop, may read logs), models with licences, data sources with provenance, approved release and model digests, last assessment and review period. Admin only, never sent to the services | A.3, A.5, A.6, A.7, A.10 | Govern, Map | Art. 9, 11 | — |
| Versions that run | The client reports a `manifest` (release, models with weight digests, prompt and knowledge versions…); `GET /v1/running` compares it with what the register approved | A.6.2 | Manage | Art. 11–12 | LLM03 |
| Monitoring after deployment | The client `record()`s each turn's outcome, latencies and sums; the server keeps windows by hour and day on disk (`Monitor`), `GET /v1/metrics` serves the series and quantiles | A.6.2.6 | Measure | Art. 72 | LLM10 |
| Alerts | `evaluateAlerts()` / `GET /v1/alerts`: ledger broken, a service refusing, behind or silent, a registered switch nothing enforces, a version not approved, an assessment overdue, a stop left on, an incident not reported in time, plus a project's threshold rules (share of an outcome, a latency quantile — a threshold may be a setting). `AlertWatch` hands new ones to the project's notifier | A.6.2.6 | Manage | Art. 72 | — |
| Human oversight, stop | Switches (each feature, and all), the guard that enforces them; `GET /v1/propagation/:seq` measures when each service first held a change; `POST /v1/drills` writes a drill's measure into the ledger | A.9 | Manage | Art. 14 | LLM06 |
| Incidents | `incidentsKind()`: opened, contained, closed with its cause — never removed, never rolled back; a duty to report within N hours by severity; `GET /v1/incidents/:id/export` gives the evidence | A.8 | Manage | Art. 73 | — |
| Records and evidence | Hash-chained ledger; `GET /v1/export?from=&to=` gives a period's register, acts, incidents, usage, what ran and the alerts, with a check of the whole chain and its head hash | A.6.2.8 | Govern | Art. 12 | — |
| Consumption limits | `quotaGuard()`: turns per window per subject the project names (a person, a group); limits may come from settings | — | Manage | Art. 15 | LLM10 |
| Supply chain and isolation | `ai-control-supply`: pinned images, isolated services on internal networks only, no host network, no privileges, no engine socket | A.10 | Govern | Art. 15 | LLM03 |
| Content controls | Denied topics, injection signals, masking, output safety (the guards above) | A.9 | Manage | Art. 15 | LLM01, LLM02, LLM05, LLM07 |

What stays a project's: its features and settings, its threshold rules and their limits, who receives an alert, what a
quota counts by (person, unit, client), its wording (`messages`), its screens. What stays outside code: the assessment
itself, the decision to accept a risk, the report to an authority — the packages record them and remind.

```ts
// admin service
import { Monitor, registerKind, incidentsKind, AlertWatch, evaluateAlerts } from '@dqa-ai-solutions/ai-control-server';
const monitor = new Monitor('data');
const store = new PolicyStore(new Ledger('data'), [switchesKind(features), settingsKind(settings), deniedTopicsKind(), registerKind(), incidentsKind()]);
const alerts = { rules: yourRules, reportWithinHours: { serious: 72 }, messages: yourWording };
createControlServer({ store, monitor, alerts, readTokens, writeTokens }).listen(8796);
new AlertWatch(() => evaluateAlerts(store, monitor, alerts), (began) => yourNotify(began)).start();

// each AI service
const policy = new PolicyClient({ feature: 'chat', url, token, manifest: { release, models: [{ id, digest }], components: { prompt } } }).start();
policy.record({ outcome: result.outcome, latencyMs: { total, queue }, sums: { tokensOut } });
```

```bash
# CI
docker compose config --no-env-resolution --format json | npx ai-control-supply --isolated model Dockerfile
```

`examples/fake-project` does exactly this for a made-up helpdesk, over real HTTP, and a test there checks the
packages hold no project's words.

## Building

```bash
npm install
npm run build
npm test
```
