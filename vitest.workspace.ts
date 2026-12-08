import { resolve } from 'node:path';
import { configDefaults, defineWorkspace } from 'vitest/config';

const apps = ['veridict', 'mockup-sandbox'];
const testFiles = '**/*.test.{ts,tsx}';
const defaults = { globals: true, environment: 'node' };

export default defineWorkspace([
  {
    test: {
      ...defaults,
      name: 'workspace',
      include: [testFiles],
      exclude: [
        ...configDefaults.exclude,
        ...apps.map((app) => `artifacts/${app}/**`),
      ],
    },
  },
  ...apps.map((app) => ({
    resolve: {
      alias: { '@': resolve(__dirname, 'artifacts', app, 'src') },
    },
    test: {
      ...defaults,
      name: app,
      include: [`artifacts/${app}/${testFiles}`],
    },
  })),
]);
