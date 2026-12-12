import { configDefaults, defineConfig } from 'vitest/config'
import { fastIntegration, fastUnit } from './scripts/test-gate.js'

export default defineConfig({
  test: {
    maxWorkers: 2,
    pool: 'threads',
    testTimeout: 30_000,
    hookTimeout: 30_000,
    globalSetup: ['test/fixtures/fixture-environment-setup.ts'],
    projects: [
      { extends: true, test: { ...fastUnit, name: 'unit', exclude: [...configDefaults.exclude, ...fastUnit.exclude] } },
      { extends: true, test: { ...fastIntegration, name: 'integration', exclude: [...configDefaults.exclude, ...fastIntegration.exclude], setupFiles: ['test/fixtures/integration-setup.ts'] } },
    ],
  },
})
