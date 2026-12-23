import { availableParallelism } from 'node:os'
import { configDefaults, defineConfig } from 'vitest/config'
import { ZeroSkipReporter } from './test/fixtures/zero-skip-reporter.js'

export function resolveMaxWorkers(cores = availableParallelism(), override?: string) {
  if (override !== undefined && override.trim() !== '') {
    const trimmed = override.trim()
    if (!/^[1-9]\d*$/.test(trimmed)) {
      throw new Error(`Invalid ARTIUM_AXI_VITEST_MAX_WORKERS value: ${override}`)
    }
    return Number(trimmed)
  }
  return Math.min(8, Math.max(1, cores))
}

export const strictTestOptions = { allowOnly: false, reporters: ['default', new ZeroSkipReporter()] }

// Windows-only suites are left out elsewhere because a skip would fail the zero-skip guard.
export const windowsOnlyTests = process.platform === 'win32' ? [] : ['src/**/*.windows.test.ts']

// The pinned Falcon RTR lock requires root-owned ancestors, which an unprivileged user namespace
// shows as the overflow uid, so these files run outside egress isolation in vitest.host-ownership.config.ts.
export const hostOwnershipTests = ['test/falcon-rtr-custody.test.ts']

export default defineConfig({
  test: {
    environment: 'node',
    ...strictTestOptions,
    maxWorkers: resolveMaxWorkers(availableParallelism(), process.env.ARTIUM_AXI_VITEST_MAX_WORKERS),
    // Real password hashing and child processes need headroom under concurrent load.
    testTimeout: 30_000,
    hookTimeout: 30_000,
    globalSetup: ['test/fixtures/fixture-environment-setup.ts'],
    projects: [
      { extends: true, test: { name: 'unit', include: ['src/**/*.test.ts', 'test/**/*.test.ts'],
        exclude: [...configDefaults.exclude, ...windowsOnlyTests, ...hostOwnershipTests, 'test/integration/**', 'test/browser/**', 'test/npm-package.test.ts', 'test/client-package.test.ts'] } },
      { extends: true, test: { name: 'integration', include: ['test/integration/**/*.test.ts'],
        setupFiles: ['test/fixtures/integration-setup.ts'] } },
    ],
  },
})
