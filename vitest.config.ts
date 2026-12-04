import { availableParallelism } from 'node:os'
import { configDefaults, defineConfig } from 'vitest/config'

export function resolveMaxWorkers(cores = availableParallelism(), override?: string) {
  if (override !== undefined && override.trim() !== '') {
    const trimmed = override.trim()
    if (!/^[1-9]\d*$/.test(trimmed)) {
      throw new Error(`Invalid ARTIUM_AXI_VITEST_MAX_WORKERS value: ${override}`)
    }
    return Number(trimmed)
  }
  return cores >= 24 ? 6 : Math.min(4, Math.max(1, cores))
}

export default defineConfig({
  test: {
    environment: 'node',
    maxWorkers: resolveMaxWorkers(availableParallelism(), process.env.ARTIUM_AXI_VITEST_MAX_WORKERS),
    // Real password hashing and child processes need headroom under concurrent load.
    testTimeout: 30_000,
    hookTimeout: 30_000,
    globalSetup: ['test/fixtures/fixture-environment-setup.ts', 'test/fixtures/client-inputs-setup.ts', 'test/fixtures/admin-client-setup.ts', 'test/fixtures/server-bundle-setup.ts'],
    projects: [
      { extends: true, test: { name: 'unit', include: ['src/**/*.test.ts', 'test/**/*.test.ts'],
        exclude: [...configDefaults.exclude, 'test/integration/**', 'test/npm-package.test.ts', 'test/client-package.test.ts'] } },
      { extends: true, test: { name: 'integration', include: ['test/integration/**/*.test.ts'],
        setupFiles: ['test/fixtures/integration-setup.ts'] } },
    ],
  },
})
