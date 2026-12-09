import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'
import { fastIntegration, fastUnit } from '../scripts/test-gate.js'
import { failureReportName, noHardCodedName } from './support/guard-proofs.js'
import { selectedByRequiredCommands } from './support/selection.js'
import { discoveryFailures, failureReport, isHelperPath, staleEntries } from './support/discovery-guard.js'

const root = fileURLToPath(new URL('..', import.meta.url))

function walk(directory: string, files: string[] = []) {
  for (const entry of readdirSync(join(root, directory), { withFileTypes: true })) {
    const path = `${directory}/${entry.name}`
    if (entry.isDirectory()) walk(path, files)
    else files.push(path)
  }
  return files
}

const selected = selectedByRequiredCommands()
const gateSelects = (path: string) => selected.has(path)

const fixtureInput = (files: string[]) => ({ files, gateSelects: (path: string) => path === 'test/cli-new.test.ts', referenceText: '' })

describe('test discovery guard', () => {
  it('fails naming a test-like file the gate patterns cannot run', () => {
    expect(discoveryFailures(fixtureInput(['test/scratch.node.ts']))).toEqual([
      'test/scratch.node.ts: test-like file neither command selects',
    ])
  })

  it('fails naming a vitest file the gate and package patterns skip', () => {
    expect(discoveryFailures(fixtureInput(['test/integration/new-thing.test.ts']))).toEqual([
      'test/integration/new-thing.test.ts: not selected by pnpm test:gate or pnpm test:full',
    ])
  })

  it('fails naming any test-named file inside a helper folder', () => {
    const files = ['test/support/scratch.node.ts', 'test/fixtures/a.test.ts', 'test/support/b.spec.ts']
    expect(discoveryFailures(fixtureInput(files))).toEqual([
      'test/support/scratch.node.ts: helper folder file is named like a test',
      'test/fixtures/a.test.ts: helper folder file is named like a test',
      'test/support/b.spec.ts: helper folder file is named like a test',
    ])
  })

  it('fails naming a test-named file inside the snapshot folder', () => {
    expect(discoveryFailures(fixtureInput(['test/__snapshots__/cli.test.ts', 'test/__snapshots__/cli.test.ts.snap']))).toEqual([
      'test/__snapshots__/cli.test.ts: helper folder file is named like a test',
      'test/__snapshots__/cli.test.ts.snap: helper folder file is named like a test',
    ])
  })

  it('does not select a file that the required commands exclude even when a broad include glob matches it', () => {
    const broad = walk('test/integration').filter(path => path.endsWith('.test.ts') && !selected.has(path))
    for (const path of broad) expect(gateSelects(path)).toBe(false)
    expect(gateSelects([...selected][0]!)).toBe(true)
  })

  it(failureReportName, () => {
    expect(failureReport(['a: x', 'b: y'])).toBe('a: x\nb: y')
  })

  it(noHardCodedName, () => {
    const source = readFileSync(fileURLToPath(import.meta.url), 'utf8')
    expect(source.includes('gateSelects(' + "'test/integration/")).toBe(false)
  })

  it('accepts a gated test file and an ordinary helper file', () => {
    expect(discoveryFailures(fixtureInput(['test/cli-new.test.ts', 'test/support/helper.ts']))).toEqual([])
  })

  it('selects every test-like file in the repository through a command that pnpm test:gate or pnpm test:full runs', () => {
    const files = [...walk('src'), ...walk('test')]
    const referenceText = [
      readFileSync(join(root, 'scripts/test-gate.ts'), 'utf8'),
      readFileSync(join(root, 'package.json'), 'utf8'),
      ...files.filter(path => path.endsWith('.test.ts') && !isHelperPath(path) && path !== 'test/test-discovery.test.ts')
        .map(path => readFileSync(join(root, path), 'utf8')),
    ].join('\n')
    const failures = discoveryFailures({ files, gateSelects, referenceText })
    expect(failures, failureReport(failures)).toEqual([])
  })

  it('keeps the explicit exclude lists free of files that no longer exist', () => {
    const present = new Set([...walk('src'), ...walk('test')])
    const stale = staleEntries([...fastUnit.exclude, ...fastIntegration.exclude], present)
    expect(stale, `stale exclude entries: ${stale.join(', ')}`).toEqual([])
  })
})
