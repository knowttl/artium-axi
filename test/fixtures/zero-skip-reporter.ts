import type { Reporter, TestModule, Vitest } from 'vitest/node'

export function findNotExecuted(testModules: ReadonlyArray<TestModule>) {
  return testModules.flatMap(module => [...module.children.allTests('skipped')]
    .map(test => `${module.moduleId}: ${test.fullName}`))
}

// A name filter marks every non-matching test as skipped, so the guard only applies to unfiltered runs.
export class ZeroSkipReporter implements Reporter {
  private ctx: Vitest | undefined

  onInit(ctx: Vitest) { this.ctx = ctx }

  onTestRunEnd(testModules: ReadonlyArray<TestModule>) {
    if (this.ctx?.config.testNamePattern) return
    const notExecuted = findNotExecuted(testModules)
    if (notExecuted.length === 0) return
    console.error(`\nZero-skip guard: ${notExecuted.length} skipped, pending or todo test(s). Run or delete them.\n  ${notExecuted.join('\n  ')}`)
    process.exitCode = 1
  }
}
