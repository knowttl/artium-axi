import { spawnSync as realSpawnSync } from 'node:child_process'
import { EventEmitter } from 'node:events'
import { mkdtempSync, rmSync, symlinkSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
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

const originalArgv = process.argv

afterEach(() => {
  vi.restoreAllMocks()
  vi.unstubAllEnvs()
  process.argv = originalArgv
  process.exitCode = undefined
})

test.each([
  'scripts/build-fake-service-image.mjs',
  'scripts/container-checks.mjs',
])(
  '%s requests four CPUs from a four-CPU Docker daemon', async script => {
    process.argv = [process.execPath, script]
    await import(new URL(`../${script}`, import.meta.url).href)
    const run = state.requests.find(args => args[0] === 'run')!
    expect(run).toBeDefined()
    expect(run[run.indexOf('--cpus') + 1]).toBe('4')
  },
)

test('Docker daemon memory and CPU limits cap requests', async () => {
  const { cpuLimit, memoryLimit } = await import(new URL('../scripts/host-limits.mjs', import.meta.url).href)
  expect([cpuLimit(6), cpuLimit(2), memoryLimit(6144), memoryLimit(256)]).toEqual(['4', '2', '4096m', '256m'])
})

test('CLI entrypoints execute when invoked through a symlink', () => {
  const dir = mkdtempSync(join(tmpdir(), 'artium-cli-symlink-'))
  try {
    const containerLink = join(dir, 'container-checks-link.mjs')
    symlinkSync(resolve('scripts/container-checks.mjs'), containerLink)
    const containerResult = realSpawnSync(process.execPath, [containerLink], {
      encoding: 'utf8',
      env: { ...process.env, PATH: '' },
    })
    expect(containerResult.status).toBe(1)
    expect(containerResult.stderr).toContain('container-checks: unverified:')

    const buildLink = join(dir, 'build-fake-service-image-link.mjs')
    symlinkSync(resolve('scripts/build-fake-service-image.mjs'), buildLink)
    const buildResult = realSpawnSync(process.execPath, [buildLink, '--runner'], {
      encoding: 'utf8',
      env: { ...process.env, PATH: '' },
    })
    expect(buildResult.status).toBe(1)
    expect(buildResult.stderr).toContain('--runner requires an image tag')
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})
