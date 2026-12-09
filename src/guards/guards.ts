// The stock guards. Each is a small factory; a project lists the ones a feature needs, in order.
import type { DeniedTopic } from '../contract/index.js';
import { pass } from './pipeline.js';
import type { Guard, GuardContext, Stage } from './pipeline.js';
import { mask, matches, safeInput, safeOwnWords } from './text.js';
import type { MaskRule } from './text.js';
import type { TopicClassifier } from './topics.js';

/** Emergency stop: the feature's switch is off → block `stopped`. Pass `isOn` from the policy client. */
export function stopGuard(o: { isOn: (feature?: string) => boolean; id?: string }): Guard {
  return {
    id: o.id ?? 'stop',
    stages: ['input', 'tool'],
    check: (ctx) => (o.isOn(ctx.feature) ? pass : { action: 'block', code: 'stopped' }),
  };
}

/** Denied topics: the project's classifier names the topic → block with the topic id as code. No topics → no call. */
export function deniedTopicsGuard(o: {
  topics: () => readonly DeniedTopic[];
  classify: TopicClassifier;
  id?: string;
  stages?: readonly Stage[];
  failOpen?: boolean;
}): Guard {
  return {
    id: o.id ?? 'denied-topics',
    stages: o.stages ?? ['input'],
    failOpen: o.failOpen ?? false,
    async check(ctx) {
      const topics = o.topics().filter((t) => t.enabled);
      if (!topics.length || !ctx.text.trim()) return pass;
      const id = await o.classify(ctx.text, topics);
      if (id === null) return pass;
      if (!topics.some((t) => t.id === id)) throw new Error(`classifier named unknown topic "${id}"`);
      return { action: 'block', code: id };
    },
  };
}

/** Input hygiene: invisible characters out, chat-template tokens made plain words. */
export function inputHygieneGuard(o: { id?: string } = {}): Guard {
  return {
    id: o.id ?? 'input-hygiene',
    stages: ['input'],
    check(ctx) {
      const r = safeInput(ctx.text);
      return r.signals.length ? { action: 'transform', text: r.text, signals: r.signals } : pass;
    },
  };
}

/** Prompt-injection signals by closed patterns (a language pack's, plus the project's own). `flag` (default) marks the
 *  turn and lets it go on — the person is still served; `block` stops it. */
export function injectionGuard(o: {
  patterns: readonly RegExp[];
  fold?: (s: string) => string;
  mode?: 'flag' | 'block';
  stages?: readonly Stage[];
  id?: string;
}): Guard {
  return {
    id: o.id ?? 'injection',
    stages: o.stages ?? ['input'],
    check(ctx) {
      const hits = matches(ctx.text, o.patterns, o.fold);
      if (!hits.length) return pass;
      const signals = hits.map((h) => `suspected: "${h}"`);
      return o.mode === 'block' ? { action: 'block', code: 'injection', signals } : { action: 'flag', signals };
    },
  };
}

/** Mask by rules (a language pack's personal-data rules, the project's own), plus exact terms the turn knows
 *  (e.g. names from the record being worked on). Default stage: tool — what leaves the service in a query. */
export function maskGuard(o: {
  rules: readonly MaskRule[];
  terms?: (ctx: GuardContext) => readonly string[];
  replaceWith?: string;
  stages?: readonly Stage[];
  id?: string;
}): Guard {
  return {
    id: o.id ?? 'mask',
    stages: o.stages ?? ['tool'],
    check(ctx) {
      const termRules: MaskRule[] = (o.terms?.(ctx) ?? [])
        .map((t) => t.trim()).filter((t) => [...t].length >= 3)
        .map((t) => [new RegExp(t.replace(/[.*+?^${}()|[\]\\]/g, '\\$&').replace(/\s+/g, '\\s+'), 'giu'), o.replaceWith ?? ' '] as const);
      const r = mask(ctx.text, [...termRules, ...o.rules]);
      if (!r.count) return pass;
      return { action: 'transform', text: r.text.replace(/[ \t]{2,}/g, ' ').trim(), signals: [`${r.count} item(s) masked`] };
    },
  };
}

/** The assistant's own words: no links, HTML, markdown images or links, code fences. */
export function outputSafetyGuard(o: { id?: string; clean?: (text: string) => { text: string; signals: string[] } } = {}): Guard {
  // what is taken out of the assistant's words is the project's call; without one, links, HTML, images and fences go
  const clean = o.clean ?? safeOwnWords;
  return {
    id: o.id ?? 'output-safety',
    stages: ['output'],
    check(ctx) {
      const r = clean(ctx.text);
      return r.signals.length ? { action: 'transform', text: r.text, signals: r.signals } : pass;
    },
  };
}
