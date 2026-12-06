# ai-control-runtime

Control for the AI features of an application, the same in every project that adopts it:

- switch a feature off at once (each one, or all), with a reason, and turn it back on;
- deny topics the assistant must not answer even when its sources hold the answer;
- tune numeric settings (thresholds);
- see every change in a hash-chained, append-only admin ledger, roll back to any version;
- see which service follows which version, which refused one and why, which went silent.

Four npm packages. None of them runs on its own and none names a project: a project's features, settings,
refusal wording and domain patterns live in its own configuration.

| Package | What it is | Where it goes |
|---|---|---|
| `@dqa-ai-solutions/ai-control-contract` | Shapes: the policy bundle, client status, turn outcomes. Pure. | Everywhere the others go |
| `@dqa-ai-solutions/ai-control-server` | Ledger, policy kinds (switches, settings, denied topics, or your own), the store, Node `http` routes | Your admin service |
| `@dqa-ai-solutions/ai-control-client` | Polls the bundle (default every 60 s), keeps the last good copy on disk, reports what it holds | Every AI service, and a relay if a zone cannot reach the admin service |
| `@dqa-ai-solutions/ai-control-guards` | Guard pipeline (input / tool / output) and stock guards, language packs (`vi`, `en`) | Every AI service that answers |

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

`examples/fake-project` does exactly this for a made-up helpdesk, over real HTTP, and a test there checks the
packages hold no project's words.

## Building

```bash
npm install
npm run build
npm test
```
