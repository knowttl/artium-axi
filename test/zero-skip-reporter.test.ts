import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import type { TestModule, Vitest } from 'vitest/node'
import { ZeroSkipReporter, findNotExecuted } from './fixtures/zero-skip-reporter.js'

const modules = (skippedNames: string[]) => [{
  moduleId: '/repo/src/example.test.ts',
  children: { allTests: (state?: string) => state === 'skipped' ? skippedNames.map(fullName => ({ fullName })) : [] },
}] as unknown as TestModule[]

const reporter = (testNamePattern?: RegExp) => {
  const instance = new ZeroSkipReporter()
  instance.onInit({ config: { testNamePattern } } as Vitest)
  return instance
}

let previousExitCode: typeof process.exitCode
beforeEach(() => {
  previousExitCode = process.exitCode
  process.exitCode = undefined
  vi.spyOn(console, 'error').mockImplementation(() => undefined)
})
afterEach(() => {
  process.exitCode = previousExitCode
  vi.restoreAllMocks()
})

test('findNotExecuted names each skipped, pending or todo test with its file', () => {
  expect(findNotExecuted(modules(['suite a', 'suite b']))).toEqual([
    '/repo/src/example.test.ts: suite a',
    '/repo/src/example.test.ts: suite b',
  ])
})

test('a skipped test fails an unfiltered run', () => {
  reporter().onTestRunEnd(modules(['suite a']))
  expect(process.exitCode).toBe(1)
  expect(console.error).toHaveBeenCalledOnce()
  expect(vi.mocked(console.error).mock.calls[0]?.[0]).toContain('/repo/src/example.test.ts: suite a')
})

test('a run with no skipped tests keeps its exit code', () => {
  reporter().onTestRunEnd(modules([]))
  expect(process.exitCode).toBeUndefined()
  expect(console.error).not.toHaveBeenCalled()
})

test('a name filter run tolerates the tests it filtered out', () => {
  reporter(/security/).onTestRunEnd(modules(['unrelated test']))
  expect(process.exitCode).toBeUndefined()
  expect(console.error).not.toHaveBeenCalled()
})
