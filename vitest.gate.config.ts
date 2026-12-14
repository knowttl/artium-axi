import { availableParallelism } from 'node:os'
import { configDefaults, defineConfig } from 'vitest/config'
import { resolveMaxWorkers } from './vitest.config.js'

export default defineConfig({
  test: {
    environment: 'node',
    maxWorkers: resolveMaxWorkers(availableParallelism(), process.env.ARTIUM_AXI_VITEST_MAX_WORKERS),
    pool: 'forks',
    testTimeout: 30_000,
    hookTimeout: 30_000,
    globalSetup: ['test/fixtures/fixture-environment-setup.ts'],
    include: ['src/**/*.test.ts', 'test/**/*.test.ts'],
    exclude: [...configDefaults.exclude, 'test/browser/**', 'test/integration/**', 'test/npm-package.test.ts', 'test/client-package.test.ts'],
  },
})
