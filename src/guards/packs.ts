// What a language brings to the guards: how text is folded for matching, the closed patterns that signal prompt
// injection, the shapes of personal data to mask, and the fixed refusals. The runtime ships NONE of them: every project
// writes its own (its owner reviews and changes them), and passes them to the guards it builds.
import type { MaskRule } from './text.js';

export interface LanguagePack {
  lang: string;
  /** Folded form for matching (e.g. without diacritics), applied to text and patterns alike. */
  fold: (s: string) => string;
  /** Prompt-injection signals. */
  injection: RegExp[];
  /** Personal data by shape: e-mail, phone, ID-like numbers. */
  personal: MaskRule[];
  /** Personal names by shape — for queries leaving the service, not for display. */
  names: MaskRule[];
  /** Fixed refusals. They never name the denied topic. */
  refusal: { stopped: string; deniedTopic: string; error: string };
}

/**
 * A fold for matching: drop combining marks (Unicode NFD), then map the letters a language writes without one
 * (e.g. `{ 'đ': 'd', 'Đ': 'D' }`). Commands typed without accents are still commands.
 */
export function foldMarks(extra: Readonly<Record<string, string>> = {}): (s: string) => string {
  const keys = Object.keys(extra);
  const re = keys.length ? new RegExp(`[${keys.join('').replace(/[\]\\^-]/g, '\\$&')}]`, 'g') : null;
  return (t: string) => {
    const s = t.normalize('NFD').replace(/\p{M}/gu, '');
    return re ? s.replace(re, (c) => extra[c] ?? c) : s;
  };
}
