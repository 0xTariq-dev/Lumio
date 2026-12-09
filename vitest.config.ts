import { resolve } from 'node:path';
import { configDefaults, defineConfig } from 'vitest/config';

const apps = ['veridict', 'mockup-sandbox'];
const testFiles = '**/*.test.{ts,tsx}';
const defaults = { globals: true, environment: 'node' };

export default defineConfig({
  test: {
    projects: [
      {
        test: {
          ...defaults,
          name: 'workspace',
          include: [testFiles],
          exclude: [...configDefaults.exclude, ...apps.map((app) => `artifacts/${app}/**`)],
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
    ],
    coverage: {
      provider: 'v8',
      reporter: ['text', 'json', 'html', 'lcov'],
      reportsDirectory: './coverage',
      exclude: [
        'node_modules/**',
        '.venv/**',
        'dist/**',
        'build/**',
        '**/*.d.ts',
        '**/*.config.*',
        '**/coverage/**',
        '**/*.test.{ts,tsx}',
        '**/*.spec.{ts,tsx}',
      ],
    },
  },
});
