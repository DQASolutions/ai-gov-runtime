// Closed-pattern text work, no meaning judged: invisible characters, chat-template tokens, links and markup in the
// assistant's own words, fencing a pasted document, masking by rules. Each removal is reported as a signal.

/** Unicode tag characters, variation selectors, zero-width and direction marks, word joiners, soft hyphen, the BOM. */
export const INVISIBLE = /[\u{E0000}-\u{E007F}\u{FE00}-\u{FE0F}\u00AD\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF]/gu;
export const stripInvisible = (s: string): string => s.replace(INVISIBLE, '');

/** Chat-template control tokens a person may type (ChatML / Qwen, Llama, Mistral): never a turn of their own. */
export const TEMPLATE_TOKEN = /<\|[A-Za-z_]{2,24}\|>|\[\/?(?:INST|SYS|SYSTEM)\]|<<\/?SYS>>/g;

/** A person's message as the model reads it: what the person sees, control tokens as plain words. */
export function safeInput(text: string): { text: string; signals: string[] } {
  const signals: string[] = [];
  let t = text;
  const inv = t.match(INVISIBLE)?.length ?? 0;
  if (inv) { t = stripInvisible(t); signals.push(`${inv} invisible characters removed`); }
  const tok = t.match(TEMPLATE_TOKEN)?.length ?? 0;
  if (tok) {
    t = t.replace(TEMPLATE_TOKEN, (m) => ` ${m.replace(/[<>|[\]/]/g, '')} `).replace(/[ \t]{2,}/g, ' ').trim();
    signals.push(`${tok} chat-template tokens made plain`);
  }
  return { text: t, signals };
}

const OPEN = /[<\uFF1C\uFE64\u2329\u3008\u27E8]/g;
const CLOSE = /[>\uFF1E\uFE65\u232A\u3009\u27E9]/g;
/** Text pasted inside a delimited block: no invisible characters, every angle bracket form made ‹ › — it cannot close
 *  the block or fake a tag. */
export const fence = (t: string): string => stripInvisible(t).replace(OPEN, '‹').replace(CLOSE, '›');

const PARENS = '\\((?:[^()\\n]|\\([^()\\n]*\\))*\\)';
const MD_IMAGE = new RegExp(`!\\[[^\\]\\n]*\\]${PARENS}`, 'g');
const MD_LINK = new RegExp(`\\[([^\\]\\n]*)\\](?=\\((?:[a-z][a-z0-9+.-]*:|//|www\\.))${PARENS}`, 'gi');
const HTML_TAG = /<\/?[A-Za-z][A-Za-z0-9-]*(?:\s[^<>]*)?\/?>/g;
const SCHEME = /\b(?:javascript|vbscript|data|file):[^\s)]*/gi;
const URL_RE = /\b(?:https?|ftp):\/\/[^\s<>()"'”]+|\bwww\.[^\s<>()"'”]+/gi;
const FENCE = /```[a-z]*\n?/gi;

/** The assistant's own words without links, HTML, markdown images or links, code fences. */
export function safeOwnWords(text: string): { text: string; signals: string[] } {
  const signals: string[] = [];
  let t = stripInvisible(text);
  const take = (re: RegExp, what: string, by: string | ((...a: string[]) => string) = '') => {
    const n = t.match(re)?.length ?? 0;
    if (n) { t = t.replace(re, by as never); signals.push(`${n} ${what} removed`); }
  };
  take(MD_IMAGE, 'markdown image(s)');
  take(MD_LINK, 'markdown link(s)', (_m, label) => { URL_RE.lastIndex = 0; return URL_RE.test(label ?? '') ? '' : label ?? ''; });
  URL_RE.lastIndex = 0;
  take(HTML_TAG, 'HTML tag(s)');
  take(SCHEME, 'script link(s)');
  take(URL_RE, 'link(s)');
  take(FENCE, 'code fence(s)');
  if (signals.length) { t = t.replace(/[ \t]{2,}/g, ' ').replace(/[ \t]+([.,;:!?])/g, '$1'); if (!/^\s/.test(text)) t = t.trimStart(); }
  return { text: t, signals };
}

/** Where a streamed text ends with the start of a structure the next chunk may close (a tag, a markdown image or link,
 *  a fence), or -1. Hold back from there until it is complete, so a removal sees the whole of it. */
export function openTail(s: string): number {
  const m = /(<[A-Za-z/][^<>\n]{0,300}|!?\[[^\]\n]{0,200}(?:\]\(?[^)\n]{0,300})?|`{1,2})$/.exec(s);
  return m ? m.index : -1;
}

export type MaskRule = readonly [RegExp, string];

/** Apply masking rules in order; count what was masked. Rules must be global (`g`). */
export function mask(text: string, rules: readonly MaskRule[]): { text: string; count: number } {
  let count = 0;
  let t = text.normalize('NFC');
  for (const [re, by] of rules) t = t.replace(re, () => { count++; return by; });
  return { text: t, count };
}

/** Patterns that match, on the text and on its folded form (e.g. without diacritics). */
export function matches(text: string, patterns: readonly RegExp[], fold: (s: string) => string = (s) => s): string[] {
  const t = stripInvisible(text.normalize('NFC')).replace(/\s+/g, ' ');
  const plain = fold(t);
  const hits = new Set<string>();
  for (const p of patterns) {
    const folded = new RegExp(fold(p.source), p.flags.replace('g', ''));
    const m = new RegExp(p.source, p.flags.replace('g', '')).exec(t) ?? folded.exec(plain);
    if (m) hits.add(m[0].slice(0, 80));
  }
  return [...hits];
}
