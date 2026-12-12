import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { fastIntegration, fastUnit } from '../scripts/test-gate.js'
import { failureReportName, noHardCodedName, securityName } from './support/guard-proofs.js'
import { packageScripts, planChecks, selectedByChecks, selectedByRequired, selectedByRequiredCommands } from './support/selection.js'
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

const securityTestPath = (path: string) => path.endsWith('.test.ts') && !isHelperPath(path) && /auth|credential|polic|rotat|token|sso|secur/.test(path)

const syntheticChecks = [
  ['pnpm', 'exec', 'vitest', 'run', '--config', 'gate.config.mjs'],
  ['pnpm', 'exec', 'vitest', 'run', '--config', 'full.config.mjs'],
]

const syntheticFiles = [
  'gate-selected.test.ts', 'gate-unselected.test.ts',
  'full-selected.test.ts', 'full-unselected.test.ts',
  'test-selected.test.ts', 'test-unselected.test.ts',
]

describe('synthetic command selection', () => {
  let tree = ''
  let synthetic = new Set<string>()

  beforeAll(() => {
    tree = mkdtempSync(join(tmpdir(), 'discovery-tree-'))
    const config = (prefix: string) => `export default { test: { include: ['${prefix}-*.test.ts'], exclude: ['${prefix}-unselected.test.ts'] } }\n`
    writeFileSync(join(tree, 'gate.config.mjs'), config('gate'))
    writeFileSync(join(tree, 'full.config.mjs'), config('full'))
    writeFileSync(join(tree, 'vitest.config.mjs'), config('test'))
    for (const file of syntheticFiles) writeFileSync(join(tree, file), "import { it } from 'vitest'\nit('runs', () => {})\n")
    synthetic = selectedByRequired(tree, syntheticChecks, { test: 'vitest run' })
  })

  afterAll(() => rmSync(tree, { recursive: true, force: true }))

  it('reports a file run only by pnpm test as unrun', () => {
    for (const file of ['gate-selected.test.ts', 'full-selected.test.ts']) expect(synthetic.has(file)).toBe(true)
    expect(discoveryFailures({ files: ['test-selected.test.ts'], gateSelects: path => synthetic.has(path), referenceText: '' })).toEqual([
      'test-selected.test.ts: not selected by pnpm test:gate or pnpm test:full',
    ])
  })

  it('flags exactly the unselected file of each command in a synthetic tree whatever the repository selects', () => {
    const failures = discoveryFailures({ files: syntheticFiles, gateSelects: path => synthetic.has(path), referenceText: '' })
    expect(failures).toEqual([
      'gate-unselected.test.ts: not selected by pnpm test:gate or pnpm test:full',
      'full-unselected.test.ts: not selected by pnpm test:gate or pnpm test:full',
      'test-selected.test.ts: not selected by pnpm test:gate or pnpm test:full',
      'test-unselected.test.ts: not selected by pnpm test:gate or pnpm test:full',
    ])
  })
})

describe('test discovery guard', () => {
  it(securityName, () => {
    const fullSelected = selectedByChecks(root, planChecks('--full'), packageScripts(root))
    const files = [...walk('src'), ...walk('test')].filter(securityTestPath)
    expect(files.length).toBeGreaterThan(20)
    expect(files.filter(path => !fullSelected.has(path))).toEqual([])
  })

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

  it('fails naming a test-named file inside conventional helper folders even when selected', () => {
    const files = [
      'test/helpers/scratch.test.ts',
      'test/mocks/client.test.ts',
      'test/fakes/server.test.ts',
      'test/stubs/clock.test.ts',
      'test/utils/format.test.ts',
      'test/integration/helpers/nested.spec.ts',
    ]
    expect(discoveryFailures({ files, gateSelects: () => true, referenceText: '' })).toEqual([
      'test/helpers/scratch.test.ts: helper folder file is named like a test',
      'test/mocks/client.test.ts: helper folder file is named like a test',
      'test/fakes/server.test.ts: helper folder file is named like a test',
      'test/stubs/clock.test.ts: helper folder file is named like a test',
      'test/utils/format.test.ts: helper folder file is named like a test',
      'test/integration/helpers/nested.spec.ts: helper folder file is named like a test',
    ])
  })

  it('fails naming a test-named file inside the snapshot folder', () => {
    expect(discoveryFailures(fixtureInput(['test/__snapshots__/cli.test.ts', 'test/__snapshots__/cli.test.ts.snap']))).toEqual([
      'test/__snapshots__/cli.test.ts: helper folder file is named like a test',
      'test/__snapshots__/cli.test.ts.snap: helper folder file is named like a test',
    ])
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
