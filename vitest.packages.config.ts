import { availableParallelism } from 'node:os'
import { defineConfig } from 'vitest/config'
import { resolveMaxWorkers, strictTestOptions } from './vitest.config.js'

export default defineConfig({
  test: {
    environment: 'node',
    ...strictTestOptions,
    maxWorkers: resolveMaxWorkers(availableParallelism(), process.env.ARTIUM_AXI_VITEST_MAX_WORKERS),
    testTimeout: 30_000,
    hookTimeout: 30_000,
    globalSetup: ['test/fixtures/fixture-environment-setup.ts'],
    include: ['test/npm-package.test.ts', 'test/client-package.test.ts'],
  },
})
