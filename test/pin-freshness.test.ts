import { readFileSync } from 'node:fs'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import { parse } from 'yaml'

const pins = JSON.parse(readFileSync('tools/package.json', 'utf8')).dependencies as Record<string, string>

const state = vi.hoisted(() => ({
  latest: {} as Record<string, string>,
  stdout: [] as string[],
}))

vi.mock('node:child_process', async importOriginal => {
  const original = await importOriginal<typeof import('node:child_process')>()
  return {
    ...original,
    execFileSync: (bin: string, args: string[] = [], options?: Parameters<typeof original.execFileSync>[2]) => {
      if (bin !== 'npm') return original.execFileSync(bin, args, options)
      const [view, name, field] = args
      const version = view === 'view' && field === 'version' ? state.latest[name] : undefined
      if (version === undefined) throw new Error(`npm error 404 ${name}`)
      return `${version}\n`
    },
  }
})

beforeEach(() => {
  vi.resetModules()
  state.latest = {}
  state.stdout = []
  vi.spyOn(console, 'log').mockImplementation((...args) => {
    state.stdout.push(args.map(String).join(' '))
  })
})

afterEach(() => {
  vi.restoreAllMocks()
  process.exitCode = undefined
})

async function run(latest: Record<string, string>) {
  vi.resetModules()
  state.latest = latest
  state.stdout = []
  process.exitCode = undefined
  let status = 0
  try {
    await import(new URL('../scripts/pin-freshness.mjs', import.meta.url).href)
    status = process.exitCode ?? 0
  } catch {
    status = 1
  }
  return { status, stdout: state.stdout.join('\n') }
}

test('the scheduled workflow runs the freshness check with read-only access', () => {
  const workflow = parse(readFileSync('.github/workflows/pin-freshness.yml', 'utf8')) as {
    on: { schedule: { cron: string }[] }, permissions: Record<string, string>,
    jobs: Record<string, { steps: { run?: string }[] }> }
  expect(workflow.on.schedule).toHaveLength(1)
  expect(workflow.permissions).toEqual({ contents: 'read' })
  expect(workflow.jobs['pin-freshness'].steps.map(step => step.run)).toContain('node scripts/pin-freshness.mjs')
})

test('current pins pass', async () => {
  const result = await run(pins)
  expect(result.status, result.stdout).toBe(0)
  expect(result.stdout).toContain(`${Object.keys(pins).length} pins checked, 0 stale`)
})

test('a published release newer than its pin fails and names the package', async () => {
  const result = await run({ ...pins, 'axi-sdk-js': '0.1.15' })
  expect(result.status).toBe(1)
  expect(result.stdout).toContain(`stale pin: axi-sdk-js is pinned at ${pins['axi-sdk-js']}, npm latest is 0.1.15`)
  expect(result.stdout).toContain('1 stale')
})

test('an unreachable registry fails instead of reporting current pins', async () => {
  const { 'axi-sdk-js': _, ...partial } = pins
  const result = await run(partial)
  expect(result.status).not.toBe(0)
  expect(result.stdout).not.toContain('pins checked')
})
