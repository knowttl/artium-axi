import { afterEach, beforeEach, expect, test, vi } from 'vitest'

vi.mock('node:child_process', async importOriginal => {
  const original = await importOriginal<typeof import('node:child_process')>()
  return {
    ...original,
    spawnSync: (bin: string, args: string[] = [], options?: Parameters<typeof original.spawnSync>[2]) => {
      if (bin === 'docker') {
        if (args[0] === 'info' && args[2] === '{{json .}}') {
          return { status: 0, stdout: JSON.stringify({ NCPU: 4, MemTotal: 4 * 2 ** 30 }) + '\n', stderr: '' }
        }
        return { status: args[0] === 'info' || args[0] === 'rm' ? 0 : 1, stdout: '', stderr: '' }
      }
      return original.spawnSync(bin, args, options)
    },
  }
})

beforeEach(() => {
  vi.resetModules()
})

afterEach(() => {
  vi.restoreAllMocks()
})

test.each([
  ['scripts/build-fake-service-image.mjs', { builder: 'artium-test-build-synthetic', large: false, cli: false, production: false, runner: false, root: process.cwd() }],
  ['scripts/container-checks.mjs', { builder: 'artium-test-build-synthetic', root: process.cwd(), token: 'synthetic-token' }],
] as const)(
  '%s requests four CPUs from a four-CPU Docker daemon', async (script, options) => {
    const { builderRunArgs } = await import(new URL(`../${script}`, import.meta.url).href) as {
      builderRunArgs: (input: Record<string, unknown>) => string[]
    }
    const run = builderRunArgs(options)
    expect(run[0]).toBe('run')
    expect(run[run.indexOf('--cpus') + 1]).toBe('4')
  },
)

test('Docker daemon memory and CPU limits cap requests', async () => {
  const { cpuLimit, memoryLimit } = await import(new URL('../scripts/host-limits.mjs', import.meta.url).href)
  expect([cpuLimit(6), cpuLimit(2), memoryLimit(6144), memoryLimit(256)]).toEqual(['4', '2', '4096m', '256m'])
})
