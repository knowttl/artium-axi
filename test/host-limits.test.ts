import { EventEmitter } from 'node:events'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'

const state = vi.hoisted(() => ({
  requests: [] as string[][],
}))

vi.mock('node:child_process', async importOriginal => {
  const original = await importOriginal<typeof import('node:child_process')>()
  return {
    ...original,
    spawnSync: (bin: string, args: string[] = [], options?: Parameters<typeof original.spawnSync>[2]) => {
      if (bin === 'docker') {
        state.requests.push(args)
        if (args[0] === 'info' && args[2] === '{{json .}}') {
          return { status: 0, stdout: JSON.stringify({ NCPU: 4, MemTotal: 4 * 2 ** 30 }) + '\n', stderr: '' }
        }
        return { status: args[0] === 'info' || args[0] === 'rm' ? 0 : 1, stdout: '', stderr: '' }
      }
      return original.spawnSync(bin, args, options)
    },
    spawn: (bin: string, args: string[] = [], options?: Parameters<typeof original.spawn>[2]) => {
      if (bin === 'docker') {
        const child = new EventEmitter()
        state.requests.push(args)
        const status = args[0] === 'info' || args[0] === 'rm' ? 0 : 1
        queueMicrotask(() => child.emit('close', status))
        return child
      }
      return options ? original.spawn(bin, args, options) : original.spawn(bin, args)
    },
  }
})

beforeEach(() => {
  vi.resetModules()
  vi.stubEnv('ARTIUM_TEST_BUILDER', '')
  vi.spyOn(console, 'log').mockImplementation(() => {})
  vi.spyOn(console, 'error').mockImplementation(() => {})
  state.requests = []
})

afterEach(() => {
  vi.restoreAllMocks()
  vi.unstubAllEnvs()
  process.exitCode = undefined
})

test.each([
  'scripts/build-fake-service-image.mjs',
  'scripts/container-checks.mjs',
])(
  '%s requests four CPUs from a four-CPU Docker daemon', async script => {
    const mod = await import(new URL(`../${script}`, import.meta.url).href) as {
      runBuildFakeServiceImage?: (argv?: string[]) => void
      runContainerChecks?: (argv?: string[], options?: { build?: boolean }) => Promise<void>
    }
    if (mod.runBuildFakeServiceImage) mod.runBuildFakeServiceImage([])
    else if (mod.runContainerChecks) await mod.runContainerChecks([], { build: false })
    const run = state.requests.find(args => args[0] === 'run')!
    expect(run).toBeDefined()
    expect(run[run.indexOf('--cpus') + 1]).toBe('4')
  },
)

test('Docker daemon memory and CPU limits cap requests', async () => {
  const { cpuLimit, memoryLimit } = await import(new URL('../scripts/host-limits.mjs', import.meta.url).href)
  expect([cpuLimit(6), cpuLimit(2), memoryLimit(6144), memoryLimit(256)]).toEqual(['4', '2', '4096m', '256m'])
})
