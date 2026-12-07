// The example adopts the package by its public name, through the built entry points (`dist/`), as a project would.
import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vitest/config';

const dist = (part: string) => fileURLToPath(new URL(`./dist/${part}/index.js`, import.meta.url));

export default defineConfig({
  resolve: {
    alias: ['contract', 'client', 'guards', 'server'].map((p) => ({ find: `@dqa-ai-solutions/ai-gov-runtime/${p}`, replacement: dist(p) })),
  },
  test: { include: ['tests/**/*.test.ts', 'examples/**/*.test.ts'] },
});
