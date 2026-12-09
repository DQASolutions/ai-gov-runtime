# ai-gov-runtime

Control for the AI features of an application, the same in every project that adopts it:

- switch a feature off at once (each one, or all), with a reason, and turn it back on;
- deny topics the assistant must not answer even when its sources hold the answer;
- tune numeric settings (thresholds);
- see every change in a hash-chained, append-only admin ledger, roll back to any version;
- see which service follows which version, which refused one and why, which went silent;
- keep the governance an AI deployment owes (below): a register of AI systems, the versions that run, monitoring
  and alerts after deployment, incidents with evidence, stop drills, consumption limits.

One npm package, `@dqa-ai-solutions/ai-gov-runtime`, with an entry point per role — a service imports only the part
it runs. Nothing runs on its own and nothing names a project: a project's features, settings, refusal wording and
domain patterns live in its own configuration.

```bash
npm install @dqa-ai-solutions/ai-gov-runtime
```

| Entry point | What it is | Where it goes |
|---|---|---|
| `@dqa-ai-solutions/ai-gov-runtime/contract` (also the root) | Shapes: the policy bundle, client status, turn outcomes. Pure: no Node built-in | Everywhere the others go |
| `@dqa-ai-solutions/ai-gov-runtime/server` | Ledger, policy kinds (switches, settings, denied topics, or your own), the store, Node `http` routes | Your admin service |
| `@dqa-ai-solutions/ai-gov-runtime/client` | Polls the bundle (default every 60 s), keeps the last good copy on disk, reports what it holds | Every AI service, and a relay if a zone cannot reach the admin service |
| `@dqa-ai-solutions/ai-gov-runtime/guards` | Guard pipeline (input / tool / output) and stock guards (stop, denied topics, injection, masking, output safety, consumption limits). It ships no language data and no prompt: patterns, masks, refusals and the classifier are yours. Pure | Every AI service that answers |

Patterns it follows: externalized configuration (pull), control plane / data plane, policy administration /
decision / enforcement points with bundle polling and status reporting in the manner of Open Policy Agent.

## Adopting it

```ts
// admin service
import { Ledger, PolicyStore, switchesKind, settingsKind, deniedTopicsKind, createControlServer } from '@dqa-ai-solutions/ai-gov-runtime/server';
// every limit and every word is the project's: the runtime holds none of its own
const store = new PolicyStore(new Ledger('data'),
  [switchesKind(features), settingsKind(settings, { unchanged: 'refuse' }), deniedTopicsKind({ limits: { maxTopics: 30, name: 100, definition: 1000, examples: 5, example: 1000 }, unchanged: 'refuse' })],
  { reason: { min: 5, max: 500 }, messages: yourWording });
createControlServer({ store, readTokens, writeTokens }).listen(8080);

// each AI service
import { PolicyClient } from '@dqa-ai-solutions/ai-gov-runtime/client';
import { createPipeline, stopGuard, inputHygieneGuard, injectionGuard, deniedTopicsGuard, outputSafetyGuard } from '@dqa-ai-solutions/ai-gov-runtime/guards';
const policy = new PolicyClient({ feature: 'chat', url, token, cacheFile }).start();
const guards = createPipeline([
  stopGuard({ isOn: (f) => policy.isOn(f) }),
  inputHygieneGuard(),
  injectionGuard({ patterns: yourLanguage.injection, fold: yourLanguage.fold }),
  // your prompt, your model, your reading of its answer: return a listed topic id or null; throw if unsure (fails closed)
  deniedTopicsGuard({ topics: () => policy.deniedTopics(), classify: yourTopicClassifier }),
  outputSafetyGuard(),
]);
const input = await guards.run('input', { text: question, feature: 'chat' });
if (input.blocked) return yourRefusal(input.blocked);   // a fixed text, never the model's words
```

## Signed bundles

When a bundle travels through relays, mirrors or one-way links before it reaches the service that enforces it, the
service should not have to trust any of them. Give the admin service an Ed25519 key and every bundle a service gets is
signed; give each service the public key and it takes nothing else.

```ts
// admin service: the key stays here (made once, mode 0600)
import { bundleSigner, loadSigningKey } from '@dqa-ai-solutions/ai-gov-runtime/server';
const signer = bundleSigner(loadSigningKey('data/signing-key.pem', { create: true }).key);
createControlServer({ store, readTokens, writeTokens, signer });
// GET /v1/keys            → { keys: [{ alg, keyId, publicKey }] } — public, no token; check the keyId out of band
// GET /v1/policy (read)   → the bundle, signed
// GET /v1/policy (write)  → the whole bundle, `clients`, and `signed`: what a relay carries on byte for byte

// each AI service: public keys by configuration (two during a rotation)
new PolicyClient({ feature: 'chat', url, token, cacheFile, publicKeys: [pem] }).start();
```

- The signature covers `schema`, `ledgerId`, `seq`, `head`, `at`, `issuedAt`, `policies` (canonical JSON, after a fixed
  context line). Fields beside them (`clients`, a relay's envelope) are not covered and not trusted.
- `keyId` is the first 16 hex digits of SHA-256 over the public key (SPKI DER): `keyIdOf(pem)`.
- A client with keys refuses an unsigned or altered bundle like one it cannot read — the copy it holds stays, and the
  reason goes back on the next poll. Its own cache file is checked the same way.
- No way back: an older `seq` of the same ledger is dropped; a bundle of another ledger (the admin service reinstalled)
  is taken only when it was served later than the one held, so an old signed copy replayed does not restore an
  earlier policy.

## Governance

The control families of the common AI governance frameworks, as code every adopter gets the same way. Each change is a
ledger line with a person and a reason; nothing a service reports carries the words of a conversation.

| Family | What the packages do | ISO/IEC 42001 Annex A | NIST AI RMF | EU AI Act | OWASP LLM 2025 |
|---|---|---|---|---|---|
| Approved versions | `registerKind()`: for each AI system, the switches that stop it, the release and model digests approved to run with the evaluation run that passed for them, the day of its risk and impact assessment, how often it is reviewed, where that document is. The assessment itself stays a document. Admin only, never sent to the services | A.5, A.6.2 | Govern | Art. 11 | LLM03 |
| Versions that run | The client reports a `manifest` (release, models with weight digests, prompt and knowledge versions…); `GET /v1/running` compares it with what was approved | A.6.2 | Manage | Art. 11–12 | LLM03 |
| Monitoring after deployment | The client `record()`s each turn's outcome, latencies and sums; the server keeps windows by hour and day on disk (`Monitor`), `GET /v1/metrics` serves the series and quantiles | A.6.2.6 | Measure | Art. 72 | LLM10 |
| Alerts | `evaluateAlerts()` / `GET /v1/alerts`: ledger broken, a service refusing, behind or silent, a registered switch nothing enforces, a version not approved, an assessment overdue, a stop left on, an incident not reported in time, plus a project's threshold rules (share of an outcome, a latency quantile — a threshold may be a setting). `AlertWatch` hands new ones to the project's notifier | A.6.2.6 | Manage | Art. 72 | — |
| Human oversight, stop | Switches (each feature, and all), the guard that enforces them; `GET /v1/propagation/:seq` measures when each service first held a change; `POST /v1/drills` writes a drill's measure into the ledger | A.9 | Manage | Art. 14 | LLM06 |
| Incidents | `incidentsKind()`: opened, contained, closed with its cause — never removed, never rolled back; a duty to report within N hours by severity; `GET /v1/incidents/:id/export` gives the evidence | A.8 | Manage | Art. 73 | — |
| Records and evidence | Hash-chained ledger; `GET /v1/export?from=&to=` gives a period's register, acts, incidents, usage, what ran and the alerts, with a check of the whole chain and its head hash | A.6.2.8 | Govern | Art. 12 | — |
| Consumption limits | `quotaGuard()`: turns per window per subject the project names (a person, a group); limits may come from settings | — | Manage | Art. 15 | LLM10 |
| Content controls | Denied topics, injection signals, masking, output safety (the guards above) | A.9 | Manage | Art. 15 | LLM01, LLM02, LLM05, LLM07 |

Checks made when a deployment is built (pinned images, network isolation, bills of materials) are not here: they run
in CI, from the devkit. What stays a project's: its features and settings, its threshold rules and their limits, who receives an alert, what a
quota counts by (person, unit, client), its wording (`messages`), its screens. What stays outside code: the assessment
itself, the decision to accept a risk, the report to an authority — the packages record them and remind.

```ts
// admin service
import { Monitor, registerKind, incidentsKind, AlertWatch, evaluateAlerts } from '@dqa-ai-solutions/ai-gov-runtime/server';
const monitor = new Monitor('data');
const store = new PolicyStore(new Ledger('data'), [switchesKind(features), settingsKind(settings, { unchanged: 'refuse' }), deniedTopicsKind({ limits, unchanged: 'refuse' }), registerKind(), incidentsKind()]);
const alerts = { rules: yourRules, reportWithinHours: { serious: 72 }, messages: yourWording };
createControlServer({ store, monitor, alerts, readTokens, writeTokens }).listen(8080);
new AlertWatch(() => evaluateAlerts(store, monitor, alerts), (began) => yourNotify(began)).start();

// each AI service
const policy = new PolicyClient({ feature: 'chat', url, token, manifest: { release, models: [{ id, digest }], components: { prompt } } }).start();
policy.record({ outcome: result.outcome, latencyMs: { total, queue }, sums: { tokensOut } });
```


`examples/fake-project` does exactly this for a made-up helpdesk, over real HTTP, importing the package by its public
name, and a test there checks the repository holds no project's words.

## Changes in 0.4.0

Breaking — the runtime keeps the mechanism only; prompt, language data and limits come from the project:

- Removed `topicPrompt`, `readTopicAnswer`, `TopicPrompt`, the language packs `vi` and `en`, `foldVi`, `TOPIC_LIMITS`,
  `REASON_MIN`, `REASON_MAX`. A project passes its own topic classifier; `foldMarks(map)` replaces `foldVi`.
- Required parameters, no defaults of the runtime's own: `deniedTopicsKind({ limits })`, `checkTopic(id, v, limits)`,
  `StoreOptions.reason`.
- `outputSafetyGuard({ clean })`: what is taken out of the assistant's words is the project's call.

Added:

- Signed policy bundles (0.3.0): `bundleSigner` (Ed25519) and `loadSigningKey` on the server, `GET /v1/keys`,
  `createControlServer({ signer })`; `publicKeys` on the client — only bundles signed by a known key are taken, from
  the source and from the cache file; a correctly signed older bundle replayed no longer restores an earlier policy.
- Denied topics carry `counterExamples` next to `examples`.
- `deniedTopicsKind({ unchanged })` and `settingsKind(defs, { unchanged })`: the project says whether a valid edit that
  changes nothing is refused or recorded.

## Building

```bash
npm install
npm run build
npm test
```
