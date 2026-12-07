import { describe, expect, it } from 'vitest';
import { createPipeline, memoryCounter, quotaGuard } from '../../src/guards/index.js';

describe('quotaGuard', () => {
  it('limits each subject per window, a rule per scope; a rule with no subject does not apply', async () => {
    let now = Date.parse('2026-12-06T10:00:00Z');
    let groupMax = 3;
    const g = quotaGuard({
      now: () => now,
      rules: [
        { id: 'person', windowMs: 60_000, max: 2, subject: (c) => (c.meta?.['person'] as string) ?? null },
        { id: 'group', windowMs: 86_400_000, max: () => groupMax, subject: (c) => (c.meta?.['group'] as string) ?? null },
      ],
    });
    const p = createPipeline([g]);
    const ask = (person: string, group?: string) => p.run('input', { text: 'q', meta: { person, ...(group ? { group } : {}) } });
    expect((await ask('ann', 'g1')).blocked).toBeNull();
    expect((await ask('ann', 'g1')).blocked).toBeNull();
    expect((await ask('ann', 'g1')).blocked).toMatchObject({ code: 'over:person', outcome: 'blocked:quota:over:person' });
    now += 60_000;
    // a turn refused by an earlier rule does not count against the later ones: the group has 2 of 3
    expect((await ask('bob', 'g1')).blocked).toBeNull();
    expect((await ask('cy', 'g1')).blocked).toMatchObject({ code: 'over:group' });
    groupMax = 10;
    expect((await ask('dee', 'g1')).blocked).toBeNull();
    expect((await ask('eve')).blocked).toBeNull();
  });

  it('refuses a malformed rule; the memory counter starts each window at one', () => {
    expect(() => quotaGuard({ rules: [{ id: 'Bad Id', windowMs: 1, max: 1, subject: () => 'x' }] })).toThrow();
    const c = memoryCounter();
    expect([c.hit('k', 1000, 100), c.hit('k', 1000, 900), c.hit('k', 1000, 1000)]).toEqual([1, 2, 1]);
  });
});
