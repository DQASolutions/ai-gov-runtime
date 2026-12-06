// The guard pipeline. A turn passes three stages:
//   input   the person's message, before anything else reads it
//   tool    each tool call's input (and, if a project wants, its output) — e.g. a search query leaving the service
//   output  the assistant's words, before the person sees them
// Each stage runs its guards in order. A guard passes, rewrites the text (`transform`), raises a signal without
// changing anything (`flag`), or stops the turn (`block`). The first block ends the stage; the caller answers with
// its own fixed refusal, never with the model's words. A guard that throws blocks (fail closed) unless it says
// `failOpen`. Every result carries the signals for the turn's log and, when blocked, the standard outcome.
import { blockedOutcome } from '@dqa-ai-solutions/ai-control-contract';
import type { Outcome } from '@dqa-ai-solutions/ai-control-contract';

export type Stage = 'input' | 'tool' | 'output';

export interface GuardContext {
  stage: Stage;
  text: string;
  /** The feature the turn belongs to (switch key). */
  feature?: string;
  /** For the tool stage: the tool's name. */
  tool?: string;
  /** Anything else a project's guard needs (the asker, the turn id…). */
  meta?: Record<string, unknown>;
}

export type Verdict =
  | { action: 'pass' }
  | { action: 'transform'; text: string; signals?: string[] }
  | { action: 'flag'; signals: string[] }
  | { action: 'block'; code: string; signals?: string[] };

export interface Guard {
  id: string;
  stages: readonly Stage[];
  /** On a throw: pass (true) or block with code `guard_error` (default). */
  failOpen?: boolean;
  check(ctx: GuardContext): Verdict | Promise<Verdict>;
}

export interface StageResult {
  text: string;
  blocked: { guard: string; code: string; outcome: Outcome } | null;
  /** What guards changed or noticed, `<guard>: <what>`. */
  signals: string[];
}

export interface Pipeline {
  run(stage: Stage, ctx: Omit<GuardContext, 'stage'>): Promise<StageResult>;
  /** The guards that run at a stage, in order. */
  at(stage: Stage): string[];
}

export const pass: Verdict = { action: 'pass' };

export function createPipeline(guards: Guard[]): Pipeline {
  const ids = new Set<string>();
  for (const g of guards) {
    if (ids.has(g.id)) throw new Error(`guard "${g.id}" twice`);
    ids.add(g.id);
  }
  return {
    at: (stage) => guards.filter((g) => g.stages.includes(stage)).map((g) => g.id),
    async run(stage, ctx) {
      let text = ctx.text;
      const signals: string[] = [];
      for (const g of guards) {
        if (!g.stages.includes(stage)) continue;
        let v: Verdict;
        try { v = await g.check({ ...ctx, stage, text }); } catch (e) {
          const why = e instanceof Error ? e.message : String(e);
          signals.push(`${g.id}: failed (${why.slice(0, 120)})`);
          if (g.failOpen) continue;
          v = { action: 'block', code: 'guard_error' };
        }
        for (const s of ('signals' in v ? v.signals : undefined) ?? []) signals.push(`${g.id}: ${s}`);
        if (v.action === 'transform') text = v.text;
        if (v.action === 'block') return { text, signals, blocked: { guard: g.id, code: v.code, outcome: blockedOutcome(g.id, v.code) } };
      }
      return { text, signals, blocked: null };
    },
  };
}
