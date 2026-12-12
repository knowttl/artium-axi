import { spawn, spawnSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { chmodSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, symlinkSync, unlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { decode } from '@toon-format/toon'
import { afterEach, beforeEach, expect, test } from 'vitest'
import { checkStrayMarkedProcesses, findMarkedProcesses, hostLockPath, killMarkedProcesses, securityTests, testWorkerMarkerPrefix } from '../scripts/test-gate.js'
import { resolveMaxWorkers } from '../vitest.config.js'

let directory: string
let records: string
let lockName: string
let markerPrefix: string
let base: string
const selector = resolve('scripts/test-gate.ts')

function write(path: string, text: string) {
  mkdirSync(dirname(join(directory, path)), { recursive: true })
  writeFileSync(join(directory, path), text)
}

function installFixtureGate(targetDir: string, fixtureLockName: string, fixtureMarkerPrefix = `${testWorkerMarkerPrefix}fixture-${randomUUID()}:`) {
  const source = readFileSync(selector, 'utf8')
  const withLock = source.replace("const lockName = 'test-gate.lock'", `const lockName = ${JSON.stringify(fixtureLockName)}`)
  if (withLock === source) throw new Error('Expected fixed lockName literal in scripts/test-gate.ts')
  const updated = withLock.replace("export const testWorkerMarkerPrefix = 'artium-test-worker:'", `export const testWorkerMarkerPrefix = ${JSON.stringify(fixtureMarkerPrefix)}`)
  if (updated === withLock) throw new Error('Expected fixed testWorkerMarkerPrefix literal in scripts/test-gate.ts')
  mkdirSync(join(targetDir, 'scripts'), { recursive: true })
  writeFileSync(join(targetDir, 'scripts/test-gate.ts'), updated)
}

function git(...args: string[]) {
  const result = spawnSync('git', ['-C', directory, ...args], { encoding: 'utf8' })
  if (result.status !== 0) throw new Error(result.stderr)
  return result.stdout.trim()
}

function plan(...args: string[]) {
  const result = spawnSync(process.execPath, ['scripts/test-gate.ts', '--plan', ...args], { cwd: directory, encoding: 'utf8' })
  expect(result.status, result.stdout + result.stderr).toBe(0)
  return decode(result.stdout) as { mode: string; base: string | null; changed: string[];
    tests: string[]; checks: string[][]; inputSha256: string; reasons: string[];
    containers: { run: boolean; matched: string[]; reason: string } }
}

beforeEach(() => {
  directory = mkdtempSync(join(tmpdir(), 'artium-gate-'))
  records = mkdtempSync(join(tmpdir(), 'artium-gate-records-'))
  lockName = `test-gate-${randomUUID()}.lock`
  markerPrefix = `${testWorkerMarkerPrefix}fixture-${randomUUID()}:`
  process.env.ARTIUM_AXI_GATE_RECORDS = records
  write('.gitignore', 'node_modules\n')
  write('package.json', '{"scripts":{"test:packages":"node -e \\"\\""}}\n')
  write('scripts/errors-reference.ts', "import { writeFileSync } from 'node:fs'; writeFileSync('checked', 'reference current')\n")
  installFixtureGate(directory, lockName, markerPrefix)
  symlinkSync(resolve('node_modules'), join(directory, 'node_modules'), 'dir')
  write('docs/guide.md', '# Guide\n')
  write('docs/errors.md', '# Synthetic error reference\n')
  write('docs/awx-parity-matrix.md', '# Synthetic parity matrix\n')
  write('README.md', '# Package\n')
  write('src/server/feature.ts', 'export const value = 1\n')
  write('src/server/bridge.ts', "export { value } from './feature.js'\n")
  write('src/server/feature.test.ts', "import { value } from './bridge.js'\n")
  write('src/server/dynamic.test.ts', "const module = await import('./bridge.js')\n")
  write('src/server/unrelated.test.ts', 'export {}\n')
  write('src/cli/session.ts', 'export const value = 1\n')
  write('src/cli/session.test.ts', "import { value } from './session.js'\n")
  write('src/shared/api.ts', 'export const value = 1\n')
  write('test/cli.test.ts', 'export {}\n')
  write('test/client-package.test.ts', 'export {}\n')
  write('test/npm-package.test.ts', 'export {}\n')
  for (const name of ['api', 'beyondtrust', 'checkpoint', 'cli-auth', 'file-input', 'hybrid',
    'mg-mail-transfers', 'tool-skills', 'transfers']) {
    write(`test/integration/${name}.test.ts`, 'export {}\n')
  }
  write('src/server/adapters/awx.ts', 'export const awx = 1\n')
  write('src/server/adapters/falcon.ts', 'export const falcon = 1\n')
  write('src/server/store/backup.ts', 'export const backup = 1\n')
  write('src/server/main.ts', "import './adapters/falcon.js'\n")
  write('src/server/maintenance.ts', "import './store/backup.js'\n")
  write('src/server/store/backup.test.ts', 'export {}\n')
  write('src/server/store/rotate-key.test.ts', 'export {}\n')
  write('test/integration/bootstrap.test.ts', 'export {}\n')
  write('src/server/store/db.ts', 'export const db = 1\n')
  write('src/server/store/migrations/001.sql', 'SELECT 1;\n')
  for (const name of ['ado-auth', 'audit', 'audited-run', 'published-credentials', 'rotation', 'trusted-ca']) {
    write(`test/integration/${name}.test.ts`, 'export {}\n')
  }
  write('test/integration/awx-tokens.test.ts', "import { awx } from '../../src/server/adapters/awx.js'\n")
  write('test/integration/awx-flags.test.ts', 'export {}\n')
  for (const name of ['test/admin-client-assets', 'test/design-system', 'test/integration/admin-tools']) write(`${name}.test.ts`, 'export {}\n')
  write('test/integration/shodan-reads.test.ts', 'export {}\n')
  write('test/integration/store-user.test.ts', "import { db } from '../../src/server/store/db.js'\n")
  write('tools/inventories/example.json', '{}\n')
  write('tools/skills/awx-axi/SKILL.md', '# Tool skill\n')
  write('tools/package.json', '{"name":"tools"}\n')
  write('tools/pnpm-lock.yaml', 'lockfileVersion: 9.0\n')
  write('tools/integrity.json', '{}\n')
  write('skill/artium-axi/SKILL.md', '# Runtime skill\n')
  write('Dockerfile', 'FROM node:24-slim\n')
  write('.dockerignore', 'node_modules\n')
  write('compose.example.yaml', 'services: {}\n')
  write('docker-compose.override.yml', 'services: {}\n')
  write('scripts/build.mjs', 'export {}\n')
  write('scripts/build-cli.mjs', 'export {}\n')
  write('scripts/build-admin-client.mjs', 'export {}\n')
  write('scripts/build-npm.mjs', 'export {}\n')
  write('scripts/build-inputs.mjs', 'export {}\n')
  write('scripts/axi-check.ts', 'export {}\n')
  write('scripts/falcon-inventory.ts', 'export {}\n')
  write('src/shared/diagnostic.ts', 'export const diag = 1\n')
  write('test/error-diagnostic.test.ts', "import { diag } from '../src/shared/diagnostic.js'\n")
  write('test/release-workflow.test.ts', 'export {}\n')
  write('test/fake-service.test.ts', 'export {}\n')
  write('test/fake-service-cleanup.test.ts', 'export {}\n')
  write('test/fake-tool.test.ts', 'export {}\n')
  write('test/lint.test.ts', 'export {}\n')
  write('test/upstreams.test.ts', 'export {}\n')
  write('test/scoped-pins.test.ts', 'export {}\n')
  write('test/awx-parity.test.ts', 'export {}\n')
  write('test/mg-headless-schema.test.ts', 'export {}\n')
  write('test/tool-skills.test.ts', 'export {}\n')
  write('test/integration/ado.test.ts', 'export {}\n')
  write('test/integration/mg-mail.test.ts', 'export {}\n')
  write('src/server/adapters/awx.test.ts', 'export {}\n')
  write('test/fake-service/fixture.ts', 'export const fixture = 1\n')
  write('test/integration/fake-fixture-consumer.test.ts', "import { fixture } from '../fake-service/fixture.js'\n")
  write('test/fake-service/server.mjs', 'export {}\n')
  write('test/fake-service/browser-auth.mjs', 'export {}\n')
  write('test/fake-service/falcon-writes-probe.ts', 'export {}\n')
  write('test/fake-service/ado-transport.mjs', 'export {}\n')
  write('test/fake-service/ado-example-probe.mjs', 'export {}\n')
  write('test/walking-skeleton/probe.mjs', 'export {}\n')
  write('test/fake-tool/mg-headless.mjs', 'export {}\n')
  write('test/fake-tool/ado-gate-child.ts', 'export {}\n')
  write('bin/artium-axi-server', '#!/usr/bin/env node\n')
  write('libexec/ado-axi/az', '#!/usr/bin/env node\n')
  git('init', '--quiet')
  git('add', '.')
  git('-c', 'user.name=Synthetic Developer', '-c', 'user.email=developer@example.test',
    '-c', 'commit.gpgsign=false', 'commit', '--quiet', '-m', 'Fixture baseline')
  base = git('rev-parse', 'HEAD')
  git('update-ref', 'refs/remotes/origin/main', base)
})

afterEach(() => {
  delete process.env.ARTIUM_AXI_GATE_RECORDS
  rmSync(join(dirname(hostLockPath()), lockName), { recursive: true, force: true })
  rmSync(directory, { recursive: true, force: true })
  rmSync(records, { recursive: true, force: true })
})

const fullChecks: string[][] = [
  ['node', 'scripts/errors-reference.ts'],
  ['node', 'scripts/upstream-inventory.mjs'],
  ['node', 'scripts/mg-headless-schema.ts'],
  ['pnpm', 'lint'],
  ['pnpm', 'exec', 'vitest', 'run'],
  ['pnpm', 'test:packages'],
]

function runnableFixture(packageScripts: Record<string, string> = {}) {
  write('package.json', JSON.stringify({
    scripts: { lint: 'node -e ""', 'test:packages': 'node -e ""', 'test:plan': 'node -e ""', 'test:node-extra': 'node -e ""', ...packageScripts },
  }) + '\n')
  write('scripts/upstream-inventory.mjs', '')
  write('scripts/mg-headless-schema.ts', '')
  write('vitest.config.mjs', "export default { test: { include: ['test/release-workflow.test.ts'] } }\n")
  write('test/release-workflow.test.ts', "import { expect, test } from 'vitest'; test('ok', () => expect(1).toBe(1))\n")
}

test('the fast plan retains quick security checks when acceptance inputs change', () => {
  write('src/server/auth/attempts.test.ts', 'export {}\n')
  write('test/integration/run-authorization.test.ts', 'export {}\n')
  write('test/browser/admin-shell.ts', 'export {}\n')
  write('Dockerfile', 'FROM node:24-bookworm-slim\n')
  const result = plan('--fast')
  expect(result.tests).toEqual(expect.arrayContaining([
    'src/server/auth/attempts.test.ts',
    'test/integration/run-authorization.test.ts',
  ]))
  expect(result.tests).not.toContain('test/integration/bootstrap.test.ts')
  expect(result.tests).not.toContain('test/npm-package.test.ts')
  expect(result.checks).toEqual([
    ...fullChecks.slice(0, 3),
    ['pnpm', 'test:plan'],
    ['node', 'scripts/tls-policy.ts'],
    ['node', 'scripts/flaky-test-patterns.ts'],
    ['node', 'scripts/scoped-pins.ts'],
    ['pnpm', 'exec', 'vitest', 'run', '--config', 'vitest.gate.config.ts'],
  ])
})

test('the full plan keeps broad acceptance within the smoke suite', () => {
  expect(plan('--full').checks).toEqual([
    fullChecks[0],
    ['node', 'scripts/awx-parity.mjs'],
    ...fullChecks.slice(1, 3),
    ['pnpm', 'test:plan'],
    ['pnpm', 'test:node-extra'],
    ['pnpm', 'exec', 'vitest', 'run'],
    fullChecks[3],
    ['pnpm', 'exec', 'vitest', 'run', '--config', 'vitest.gate.config.ts'],
    ['pnpm', 'exec', 'vitest', 'run', ...securityTests],
    ['pnpm', 'exec', 'vitest', 'run', 'test/test-gate.test.ts', '-t', 'full acceptance times out'],
    ['pnpm', 'test:packages'],
    ['pnpm', 'test:browser'],
    ['pnpm', 'test:axi'],
    ['node', 'scripts/container-smoke.mjs'],
  ])
})

test.each([
  { path: 'docs/awx-parity-matrix.md', checks: [['node', 'scripts/errors-reference.ts'], ['node', 'scripts/awx-parity.mjs'], ...fullChecks.slice(1)] },
  { path: 'docs/errors.md', checks: fullChecks },
])('changing $path selects its freshness checker alongside the full suite', ({ path, checks }) => {
  write(path, '# Stale generated reference\n')
  expect(plan()).toMatchObject({ mode: 'full', base, checks })
})

test.each([
  { path: 'docs/awx-parity-matrix.md', checks: [['node', 'scripts/errors-reference.ts'], ['node', 'scripts/awx-parity.mjs'], ...fullChecks.slice(1)] },
  { path: 'docs/errors.md', checks: fullChecks },
])('deleting $path selects its freshness checker alongside the full suite', ({ path, checks }) => {
  unlinkSync(join(directory, path))
  expect(plan()).toMatchObject({ mode: 'full', checks })
})

test.each(['src/server/app.ts', 'src/server/config.ts', 'src/server/adapters/types.ts', 'src/shared/errors.ts',
  'vitest.config.ts', 'tsconfig.scripts.json', 'test/fixtures/input.json', 'unowned.txt', '.github/workflows/release.yml',
  'scripts/lint.ts', 'scripts/flaky-test-patterns.ts'])(
  '%s requires the full suite without container acceptance', path => {
    write(path, '{"changed":true}\n')
    expect(plan()).toMatchObject({ mode: 'full', containers: { run: false, matched: [] }, checks: fullChecks })
  })

test.each(['package.json', 'pnpm-lock.yaml', 'tools/package.json', 'tools/pnpm-lock.yaml', 'test/fake-service/fixture.ts'])(
  '%s requires the full suite and container acceptance', path => {
    write(path, '{"changed":true}\n')
    expect(plan()).toMatchObject({ mode: 'full', containers: { run: true, matched: [path] }, checks: [
      ...fullChecks, ['pnpm', 'test:containers'],
    ] })
  })

test('README, LICENSE and package test changes retain the full suite and package stage', () => {
  for (const doc of ['README.md', 'LICENSE']) {
    write(doc, '# Updated package documentation\n')
    const result = plan()
    expect(result).toMatchObject({ mode: 'full', checks: fullChecks })
    expect(result.tests).not.toContain('test/npm-package.test.ts')
    expect(result.tests).not.toContain('test/client-package.test.ts')
    if (doc === 'README.md') git('checkout', '--', doc)
    else unlinkSync(join(directory, doc))
  }
  for (const path of ['test/npm-package.test.ts', 'test/client-package.test.ts']) {
    write(path, 'export const changed = true\n')
    const result = plan()
    expect(result).toMatchObject({ mode: 'full', checks: fullChecks })
    expect(result.tests).not.toContain('test/npm-package.test.ts')
    expect(result.tests).not.toContain('test/client-package.test.ts')
    git('checkout', '--', path)
  }
})

test('staged, unstaged and untracked inputs all contribute to selection and identity', () => {
  write('docs/guide.md', '# Staged guide\n')
  git('add', 'docs/guide.md')
  write('src/cli/session.ts', 'export const value = 2\n')
  const initial = plan()
  write('test/new.test.ts', 'export {}\n')
  expect(plan()).toMatchObject({ mode: 'full', changed: ['docs/guide.md', 'src/cli/session.ts', 'test/new.test.ts'],
    tests: expect.arrayContaining(['test/new.test.ts']) })
  expect(plan().inputSha256).not.toBe(initial.inputSha256)
})

test('staged deleted src file with a surviving consumer edit schedules lint and the full suite without container acceptance', () => {
  git('rm', '--quiet', 'src/server/feature.ts')
  write('src/server/bridge.ts', 'export const value = 2\n')
  const result = plan()
  expect(result.mode).toBe('full')
  expect(result.tests).toEqual(expect.arrayContaining([
    'src/server/feature.test.ts', 'src/server/dynamic.test.ts', 'test/integration/api.test.ts', 'test/tool-skills.test.ts',
  ]))
  expect(result.checks).toEqual(fullChecks)
  expect(result.checks).toEqual(expect.arrayContaining([['pnpm', 'lint']]))
  expect(result.containers).toMatchObject({ run: false, matched: [] })
})

test('missing base falls back instead of accepting documentation-only evidence', () => {
  write('docs/guide.md', '# Guide changed\n')
  expect(plan('--base', 'missing-revision')).toMatchObject({
    mode: 'full',
    base: null,
    reasons: ['missing or ambiguous ancestor base'],
    checks: expect.arrayContaining([['pnpm', 'test:packages']]),
  })
})

test('non-ancestor base falls back', () => {
  write('docs/guide.md', '# Future guide\n')
  git('add', '.')
  git('-c', 'user.name=Synthetic Developer', '-c', 'user.email=developer@example.test',
    '-c', 'commit.gpgsign=false', 'commit', '--quiet', '-m', 'Future fixture')
  const future = git('rev-parse', 'HEAD')
  git('checkout', '--quiet', base)
  expect(plan('--base', future)).toMatchObject({ mode: 'full', base: null })
})

test('multiple merge bases fall back instead of choosing one arbitrarily', () => {
  const tree = git('rev-parse', `${base}^{tree}`)
  const left = git('-c', 'user.name=Synthetic Developer', '-c', 'user.email=developer@example.test',
    'commit-tree', tree, '-p', base, '-m', 'Left')
  const right = git('-c', 'user.name=Synthetic Developer', '-c', 'user.email=developer@example.test',
    'commit-tree', tree, '-p', base, '-m', 'Right')
  const local = git('-c', 'user.name=Synthetic Developer', '-c', 'user.email=developer@example.test',
    'commit-tree', tree, '-p', left, '-p', right, '-m', 'Local merge')
  const remote = git('-c', 'user.name=Synthetic Developer', '-c', 'user.email=developer@example.test',
    'commit-tree', tree, '-p', right, '-p', left, '-m', 'Remote merge')
  git('update-ref', 'HEAD', local)
  git('update-ref', 'refs/remotes/origin/main', remote)
  expect(plan()).toMatchObject({ mode: 'full', base: null, reasons: ['missing or ambiguous ancestor base'] })
})

test('pre-release --fresh run plans the full suite including unrelated tests without package files in default Vitest', () => {
  write('docs/guide.md', '# Guide changed\n')
  const result = plan('--fresh')
  expect(result).toMatchObject({
    mode: 'full',
    base,
    reasons: ['full default Vitest suite'],
    tests: expect.arrayContaining(['src/server/unrelated.test.ts']),
    checks: expect.arrayContaining([
      ['pnpm', 'exec', 'vitest', 'run'],
      ['pnpm', 'test:packages'],
    ]),
  })
  expect(result.tests).not.toContain('test/npm-package.test.ts')
  expect(result.tests).not.toContain('test/client-package.test.ts')
})

test('the executable runs the selected reference check', () => {
  runnableFixture()
  git('add', '.')
  git('-c', 'user.name=Synthetic Developer', '-c', 'user.email=developer@example.test',
    '-c', 'commit.gpgsign=false', 'commit', '--quiet', '-m', 'Runnable fixture')
  git('update-ref', 'refs/remotes/origin/main', 'HEAD')
  write('docs/guide.md', '# Guide changed\n')
  const result = spawnSync(process.execPath, ['scripts/test-gate.ts'], { cwd: directory, encoding: 'utf8' })
  expect(result.status, result.stdout + result.stderr).toBe(0)
  expect(readFileSync(join(directory, 'checked'), 'utf8')).toBe('reference current')
})

test.each([
  { name: 'the explicit ancestor', full: false },
  { name: 'the full fallback with a missing base', full: true },
])('the lint child catches a committed violation using $name', ({ full }) => {
  git('update-ref', '-d', 'refs/remotes/origin/main')
  copyFileSync(resolve('scripts/flaky-test-patterns.ts'), join(directory, 'scripts/flaky-test-patterns.ts'))
  write('package.json', '{"scripts":{"lint":"node scripts/flaky-test-patterns.ts","test:packages":"node -e \\"\\""}}\n')
  write('scripts/upstream-inventory.mjs', '')
  write('scripts/mg-headless-schema.ts', '')
  write('vitest.config.mjs', "export default { test: { include: ['src/server/suite-execution.test.ts'] } }\n")
  write('src/server/suite-execution.test.ts', `import { writeFileSync } from 'node:fs'
import { test } from 'vitest'
test('records suite execution', () => { writeFileSync('suite-result', 'executed') })
`)
  write('src/server/unrelated.test.ts', 'await new Promise(done => setTimeout(done, 50))\n')
  git('add', '.')
  git('-c', 'user.name=Synthetic Developer', '-c', 'user.email=developer@example.test',
    '-c', 'commit.gpgsign=false', 'commit', '--quiet', '-m', 'Legacy lint violation')
  const ancestor = git('rev-parse', 'HEAD')
  write('src/server/feature.test.ts', 'await new Promise(done => setTimeout(done, 50))\n')
  git('add', '.')
  git('-c', 'user.name=Synthetic Developer', '-c', 'user.email=developer@example.test',
    '-c', 'commit.gpgsign=false', 'commit', '--quiet', '-m', 'Committed lint violation')
  const result = spawnSync(process.execPath, ['scripts/test-gate.ts', ...(full ? [] : ['--base', ancestor])],
    { cwd: directory, encoding: 'utf8' })
  expect(result.status, result.stdout + result.stderr).toBe(full ? 0 : 1)
  expect(result.stderr).toContain('src/server/feature.test.ts:1: fixed sleep')
  expect(result.stderr.includes('src/server/unrelated.test.ts:1: fixed sleep')).toBe(full)
  if (full) expect(readFileSync(join(directory, 'suite-result'), 'utf8')).toBe('executed')
})

test('a failing selected check stops the gate with its exit status', () => {
  runnableFixture()
  write('scripts/errors-reference.ts', 'process.exit(17)\n')
  git('add', '.')
  git('-c', 'user.name=Synthetic Developer', '-c', 'user.email=developer@example.test',
    '-c', 'commit.gpgsign=false', 'commit', '--quiet', '-m', 'Failing boundary fixture')
  git('update-ref', 'refs/remotes/origin/main', 'HEAD')
  write('docs/guide.md', '# Guide changed\n')
  const result = spawnSync(process.execPath, ['scripts/test-gate.ts'], { cwd: directory, encoding: 'utf8' })
  expect(result.status).toBe(17)
})

test('unknown flags fail before execution', () => {
  const result = spawnSync(process.execPath, ['scripts/test-gate.ts', '--typo'], { cwd: directory, encoding: 'utf8' })
  expect(result.status).toBe(2)
  expect(decode(result.stdout)).toMatchObject({ error: "Unknown option '--typo'" })
})

test.each(['test/browser/admin-shell.ts', 'test/browser/harness.d.mts', 'test/browser/example.test.ts'])('%s runs the browser runner alongside the full vitest suite', path => {
  write(path, 'export {}\n')
  expect(plan()).toMatchObject({ mode: 'full', checks: [
    ...fullChecks, ['pnpm', 'test:browser'],
  ] })
})

test('.gitignore changes run the full suite and package stage without container acceptance', () => {
  write('.gitignore', 'node_modules\nbuild\n')
  expect(plan()).toMatchObject({ mode: 'full', checks: fullChecks,
    containers: { run: false, matched: [] } })
})

function runGate(...args: string[]) {
  return spawnSync(process.execPath, ['scripts/test-gate.ts', ...args], { cwd: directory, encoding: 'utf8' })
}

test('an unchanged tree reuses its recorded pass and a changed tree runs again', () => {
  write('scripts/fake-packages.mjs', "import { appendFileSync } from 'node:fs'; appendFileSync('packages-ran', 'ok\\n')\n")
  runnableFixture({ 'test:packages': 'node scripts/fake-packages.mjs' })
  git('add', '.')
  git('-c', 'user.name=Synthetic Developer', '-c', 'user.email=developer@example.test',
    '-c', 'commit.gpgsign=false', 'commit', '--quiet', '-m', 'Package stage reuse fixture')
  git('update-ref', 'refs/remotes/origin/main', 'HEAD')
  write('docs/guide.md', '# Guide changed\n')
  const first = runGate()
  expect(first.status, first.stdout + first.stderr).toBe(0)
  expect(first.stdout).not.toContain('reused')
  expect(readFileSync(join(directory, 'packages-ran'), 'utf8')).toBe('ok\n')
  rmSync(join(directory, 'checked'))
  rmSync(join(directory, 'packages-ran'))
  const second = runGate()
  expect(second.status).toBe(0)
  expect(second.stdout).toContain('reused')
  expect(existsSync(join(directory, 'checked'))).toBe(false)
  expect(readFileSync(join(directory, 'packages-ran'), 'utf8')).toBe('ok\n')
  expect(readdirSync(records)).toHaveLength(1)
  rmSync(join(directory, 'packages-ran'))
  write('docs/guide.md', '# Guide changed again\n')
  const third = runGate()
  expect(third.stdout).not.toContain('reused')
  expect(readFileSync(join(directory, 'checked'), 'utf8')).toBe('reference current')
  expect(readFileSync(join(directory, 'packages-ran'), 'utf8')).toBe('ok\n')
})

test('--fresh runs the checks despite a recorded pass', () => {
  runnableFixture()
  git('add', '.')
  git('-c', 'user.name=Synthetic Developer', '-c', 'user.email=developer@example.test',
    '-c', 'commit.gpgsign=false', 'commit', '--quiet', '-m', 'Fresh fixture')
  git('update-ref', 'refs/remotes/origin/main', 'HEAD')
  write('docs/guide.md', '# Guide changed\n')
  expect(runGate().status).toBe(0)
  rmSync(join(directory, 'checked'))
  const fresh = runGate('--fresh')
  expect(fresh.status).toBe(0)
  expect(fresh.stdout).not.toContain('reused')
  expect(existsSync(join(directory, 'checked'))).toBe(true)
})

test.each([
  { name: 'the Node options', change: { NODE_OPTIONS: '--no-warnings' } },
  { name: 'the CI flag', change: { CI: 'true' } },
])('$name are part of the recorded pass identity', ({ change }) => {
  write('docs/guide.md', '# Guide changed\n')
  const recordFor = (environment: NodeJS.ProcessEnv) => {
    const result = spawnSync(process.execPath, ['scripts/test-gate.ts', '--plan'],
      { cwd: directory, encoding: 'utf8', env: { ...process.env, CI: '', NODE_OPTIONS: '', ...environment } })
    expect(result.status, result.stdout + result.stderr).toBe(0)
    return (decode(result.stdout) as { record: string }).record
  }
  expect(recordFor({})).toBe(recordFor({}))
  expect(recordFor(change)).not.toBe(recordFor({}))
})

test('a failing gate leaves no recorded pass', () => {
  runnableFixture()
  write('scripts/errors-reference.ts', 'process.exit(17)\n')
  git('add', '.')
  git('-c', 'user.name=Synthetic Developer', '-c', 'user.email=developer@example.test',
    '-c', 'commit.gpgsign=false', 'commit', '--quiet', '-m', 'Failing boundary fixture')
  git('update-ref', 'refs/remotes/origin/main', 'HEAD')
  write('docs/guide.md', '# Guide changed\n')
  expect(runGate().status).toBe(17)
  expect(existsSync(records) ? readdirSync(records) : []).toEqual([])
  expect(runGate().status).toBe(17)
})

function sequentialStageFixture() {
  write('bin/pnpm', `#!${process.execPath}
import { existsSync, writeFileSync } from 'node:fs'
const args = process.argv.slice(2)
if (args[0] === 'lint') {
  writeFileSync('lint-launched', '')
  if (existsSync('fail-lint')) process.exit(23)
}
if (args[0] === 'exec' && args[1] === 'vitest') {
  writeFileSync('vitest-launched', '')
}
process.exit(0)
`)
  chmodSync(join(directory, 'bin/pnpm'), 0o755)
  write('package.json', '{"type":"module","scripts":{"lint":"node -e \\"\\"","test:packages":"node -e \\"\\"","test:containers":"node -e \\"\\""}}\n')
  write('scripts/upstream-inventory.mjs', '')
  write('scripts/mg-headless-schema.ts', '')
  write('src/server/stage-order.test.ts', 'export {}\n')
}

test('lint finishes before the vitest stage is launched', () => {
  sequentialStageFixture()
  const result = spawnSync(process.execPath, ['scripts/test-gate.ts', '--fresh'], {
    cwd: directory,
    encoding: 'utf8',
    env: { PATH: `${join(directory, 'bin')}:${dirname(process.execPath)}:/usr/bin:/bin`, HOME: directory, ARTIUM_AXI_GATE_RECORDS: records },
  })
  expect(result.status, result.stdout + result.stderr).toBe(0)
  expect(readdirSync(records)).toHaveLength(1)
  expect(existsSync(join(directory, '.local/state/artium-axi/test-gate'))).toBe(false)
  const events: string[] = []
  let inStage = false
  for (const line of result.stdout.split('\n')) {
    if (line.startsWith('stage[')) {
      inStage = true
      continue
    }
    if (inStage) {
      if (line.startsWith('  - ')) {
        events.push(`stage:${line.slice(line.indexOf(': ') + 2)}`)
        continue
      }
      inStage = false
    }
    if (line.startsWith('check[')) {
      events.push(`done:${line.slice(line.indexOf(': ') + 2)}`)
    }
  }
  const lintLaunched = events.indexOf('stage:pnpm,lint')
  const lintFinished = events.indexOf('done:pnpm,lint')
  const vitestLaunched = events.indexOf('stage:pnpm,exec,vitest,run')
  const vitestFinished = events.indexOf('done:pnpm,exec,vitest,run')
  expect(lintLaunched).toBeGreaterThan(-1)
  expect(lintFinished).toBeGreaterThan(lintLaunched)
  expect(vitestLaunched).toBeGreaterThan(lintFinished)
  expect(vitestFinished).toBeGreaterThan(vitestLaunched)
})

test('a failing check stops the other running checks and returns its status', () => {
  sequentialStageFixture()
  write('scripts/upstream-inventory.mjs', `import { existsSync } from 'node:fs'
const deadline = Date.now() + 20_000
while (!existsSync('sibling-started') && Date.now() < deadline) await new Promise(done => setImmediate(done))
process.exit(23)
`)
  write('scripts/mg-headless-schema.ts', `import { writeFileSync } from 'node:fs'
writeFileSync('sibling-started', '')
await new Promise(done => setTimeout(done, 25_000))
writeFileSync('sibling-finished', '')
`)
  const result = spawnSync(process.execPath, ['scripts/test-gate.ts'], {
    cwd: directory,
    encoding: 'utf8',
    env: { PATH: `${join(directory, 'bin')}:${dirname(process.execPath)}:/usr/bin:/bin`, ARTIUM_AXI_GATE_RECORDS: records },
  })
  expect(result.status, result.stdout.slice(-1500) + result.stderr.slice(-1500)).toBe(23)
  expect(existsSync(join(directory, 'sibling-started'))).toBe(true)
  expect(existsSync(join(directory, 'sibling-finished'))).toBe(false)
  expect(existsSync(join(directory, 'vitest-launched'))).toBe(false)

  write('scripts/upstream-inventory.mjs', '')
  write('scripts/mg-headless-schema.ts', '')
  write('fail-lint', '')
  const lintFailure = spawnSync(process.execPath, ['scripts/test-gate.ts'], {
    cwd: directory,
    encoding: 'utf8',
    env: { PATH: `${join(directory, 'bin')}:${dirname(process.execPath)}:/usr/bin:/bin`, ARTIUM_AXI_GATE_RECORDS: records },
  })
  expect(lintFailure.status, lintFailure.stdout.slice(-1500) + lintFailure.stderr.slice(-1500)).toBe(23)
  expect(existsSync(join(directory, 'lint-launched'))).toBe(true)
  expect(existsSync(join(directory, 'vitest-launched'))).toBe(false)
})

test.each(['docs/guide.md', 'docs/cards-css-parity.zip', 'docs/acceptance-results.json'])(
  'documentation asset %s runs the full suite and package stage without container acceptance', path => {
    write(path, 'synthetic\n')
    const result = plan()
    expect(result).toMatchObject({
      mode: 'full',
      base,
      tests: expect.arrayContaining(['src/server/unrelated.test.ts']),
      checks: fullChecks,
      containers: { run: false, matched: [], reason: 'no container inputs changed; skipping pnpm test:containers' },
    })
    expect(result.tests).not.toContain('test/npm-package.test.ts')
    expect(result.tests).not.toContain('test/client-package.test.ts')
  })

test.each([
  ['src/cli/session.ts', 'export const value = 2\n'],
  ['skill/artium-axi/SKILL.md', '# Updated runtime guidance\n'],
])('%s retains the full suite and package stage', (path, content) => {
  write(path, content)
  const result = plan()
  expect(result).toMatchObject({
    mode: 'full',
    base,
    tests: expect.arrayContaining([
      'src/cli/session.test.ts', 'test/cli.test.ts',
      'test/integration/api.test.ts', 'test/integration/beyondtrust.test.ts', 'test/integration/checkpoint.test.ts',
      'test/integration/cli-auth.test.ts', 'test/integration/file-input.test.ts', 'test/integration/hybrid.test.ts',
      'test/integration/mg-mail-transfers.test.ts', 'test/integration/tool-skills.test.ts',
      'test/integration/transfers.test.ts',
    ]),
    checks: fullChecks,
    containers: { run: false, matched: [] },
  })
  expect(result.tests).not.toContain('test/npm-package.test.ts')
  expect(result.tests).not.toContain('test/client-package.test.ts')
})

test('shared API changes run the full suite and package stage', () => {
  write('src/shared/api.ts', 'export const value = 2\n')
  const result = plan()
  expect(result).toMatchObject({
    mode: 'full',
    base,
    tests: expect.arrayContaining([
      'src/cli/session.test.ts', 'test/cli.test.ts',
      'test/integration/api.test.ts', 'test/integration/transfers.test.ts',
      'test/integration/shodan-reads.test.ts',
    ]),
    checks: fullChecks,
    containers: { run: false, matched: [] },
  })
  expect(result.tests).not.toContain('test/npm-package.test.ts')
  expect(result.tests).not.toContain('test/client-package.test.ts')
})

test.each([
  { path: 'Dockerfile', expectedTests: ['test/release-workflow.test.ts'], containers: true, extraCheck: ['pnpm', 'test:containers'] },
  { path: '.dockerignore', expectedTests: ['test/release-workflow.test.ts'], containers: true, extraCheck: ['pnpm', 'test:containers'] },
  { path: 'compose.example.yaml', expectedTests: ['test/release-workflow.test.ts'], containers: true, extraCheck: ['pnpm', 'test:containers'] },
  { path: 'docker-compose.override.yml', expectedTests: ['test/release-workflow.test.ts'], containers: true, extraCheck: ['pnpm', 'test:containers'] },
  { path: 'scripts/build.mjs', expectedTests: ['test/admin-client-assets.test.ts', 'test/cli.test.ts', 'test/integration/api.test.ts', 'test/release-workflow.test.ts'], containers: true, extraCheck: ['pnpm', 'test:containers'] },
  { path: 'scripts/build-admin-client.mjs', expectedTests: ['test/admin-client-assets.test.ts', 'test/integration/admin-tools.test.ts', 'test/integration/api.test.ts'], containers: true, extraCheck: ['pnpm', 'test:containers'] },
  { path: 'scripts/build-cli.mjs', expectedTests: ['src/cli/session.test.ts', 'test/cli.test.ts'], containers: true, extraCheck: ['pnpm', 'test:containers'] },
  { path: 'scripts/build-npm.mjs', expectedTests: [], containers: true, extraCheck: ['pnpm', 'test:containers'] },
  { path: 'scripts/build-inputs.mjs', expectedTests: ['test/fake-service-cleanup.test.ts'], containers: true, extraCheck: ['pnpm', 'test:containers'] },
  { path: 'scripts/axi-check.ts', expectedTests: ['test/lint.test.ts'], containers: false, extraCheck: ['pnpm', 'test:axi'] },
  { path: 'scripts/falcon-inventory.ts', expectedTests: ['test/upstreams.test.ts', 'test/awx-parity.test.ts', 'test/integration/api.test.ts'], containers: false, extraCheck: undefined },
  { path: 'test/fake-service/falcon-writes-probe.ts', expectedTests: ['test/fake-service.test.ts', 'test/fake-service-cleanup.test.ts'], containers: true, extraCheck: ['pnpm', 'test:containers'] },
  { path: 'test/fake-service/server.mjs', expectedTests: ['test/fake-service.test.ts', 'test/fake-service-cleanup.test.ts', 'test/integration/fake-fixture-consumer.test.ts', 'test/integration/api.test.ts'], containers: true, extraCheck: ['pnpm', 'test:containers'] },
  { path: 'test/fake-service/ado-transport.mjs', expectedTests: ['test/integration/ado.test.ts', 'test/integration/published-credentials.test.ts'], containers: true, extraCheck: ['pnpm', 'test:containers'] },
  { path: 'test/fake-service/ado-example-probe.mjs', expectedTests: ['test/integration/ado.test.ts', 'test/integration/published-credentials.test.ts', 'test/fake-service.test.ts', 'test/fake-service-cleanup.test.ts'], containers: true, extraCheck: ['pnpm', 'test:containers'] },
  { path: 'test/walking-skeleton/probe.mjs', expectedTests: ['test/fake-service-cleanup.test.ts'], containers: true, extraCheck: ['pnpm', 'test:containers'] },
  { path: 'test/fake-tool/mg-headless.mjs', expectedTests: ['test/integration/mg-mail.test.ts', 'test/mg-headless-schema.test.ts', 'test/fake-tool.test.ts'], containers: true, extraCheck: ['pnpm', 'test:containers'] },
  { path: 'test/fake-tool/ado-gate-child.ts', expectedTests: ['test/integration/ado.test.ts', 'test/fake-tool.test.ts'], containers: true, extraCheck: ['pnpm', 'test:containers'] },
  { path: 'src/shared/diagnostic.ts', expectedTests: ['test/error-diagnostic.test.ts', 'src/cli/session.test.ts', 'test/integration/api.test.ts'], containers: false, extraCheck: undefined },
  { path: 'tools/inventories/example.json', expectedTests: ['test/upstreams.test.ts', 'test/awx-parity.test.ts', 'test/integration/api.test.ts'], containers: true, extraCheck: ['pnpm', 'test:containers'] },
  { path: 'tools/skills/awx-axi/SKILL.md', expectedTests: ['test/tool-skills.test.ts', 'test/integration/tool-skills.test.ts', 'test/cli.test.ts'], containers: true, extraCheck: ['pnpm', 'test:containers'] },
  { path: 'tools/integrity.json', expectedTests: ['test/scoped-pins.test.ts', 'test/upstreams.test.ts', 'src/server/adapters/awx.test.ts', 'test/integration/shodan-reads.test.ts'], containers: true, extraCheck: ['pnpm', 'test:containers'] },
])('seeded change to $path selects its container and extra-check disposition', ({ path, expectedTests, containers, extraCheck }) => {
  write(path, 'export const changed = true\n')
  const result = plan()
  expect(result.mode).toBe('full')
  if (expectedTests.length) expect(result.tests).toEqual(expect.arrayContaining(expectedTests))
  expect(result.tests).not.toContain('test/npm-package.test.ts')
  expect(result.tests).not.toContain('test/client-package.test.ts')
  expect(result.checks).toEqual(expect.arrayContaining([['pnpm', 'exec', 'vitest', 'run'], ['pnpm', 'test:packages']]))
  expect(result.containers.run).toBe(containers)
  if (containers) expect(result.containers.matched).toEqual([path])
  else expect(result.containers.matched).toEqual([])
  if (extraCheck) expect(result.checks).toEqual(expect.arrayContaining([extraCheck]))
})

test('test/fake-service/browser-auth.mjs selects browser checks without containers', () => {
  write('test/fake-service/browser-auth.mjs', 'export const changed = true\n')
  expect(plan()).toMatchObject({
    mode: 'full',
    checks: [...fullChecks, ['pnpm', 'test:browser']],
    containers: { run: false, matched: [], reason: 'no container inputs changed; skipping pnpm test:containers' },
  })
})

test.each(['bin/artium-axi-server', 'libexec/ado-axi/az'])(
  'container entrypoint %s triggers the container stage', path => {
    write(path, '#!/usr/bin/env node\nconsole.log(1)\n')
    const result = plan()
    expect(result.containers).toMatchObject({ run: true, matched: [path] })
    expect(result.checks).toEqual(expect.arrayContaining([['pnpm', 'test:containers']]))
  })

test('full fallback still retains pnpm test:axi when scripts/axi-check.ts changes', () => {
  write('scripts/axi-check.ts', 'export const changed = true\n')
  write('package.json', '{"changed":true}\n')
  const result = plan()
  expect(result.mode).toBe('full')
  expect(result.checks).toEqual(expect.arrayContaining([['pnpm', 'test:axi'], ['pnpm', 'test:containers']]))
})

test('deleting non-test browser inputs or scripts/axi-check.ts does not schedule their stages while deleting a browser test still schedules test:browser', () => {
  write('test/browser/admin-shell.ts', 'export {}\n')
  write('test/browser/example.test.ts', 'export {}\n')
  git('add', '.')
  git('-c', 'user.name=Synthetic Developer', '-c', 'user.email=developer@example.test',
    '-c', 'commit.gpgsign=false', 'commit', '--quiet', '-m', 'Browser deletion fixture')
  git('update-ref', 'refs/remotes/origin/main', 'HEAD')

  for (const path of ['test/browser/admin-shell.ts', 'test/fake-service/browser-auth.mjs', 'scripts/axi-check.ts']) {
    unlinkSync(join(directory, path))
    const result = plan()
    expect(result.checks).toEqual(fullChecks)
    git('checkout', '--', path)
  }

  unlinkSync(join(directory, 'test/browser/example.test.ts'))
  expect(plan().checks).toEqual([...fullChecks, ['pnpm', 'test:browser']])
})

test('a container-touching change runs pnpm test:containers and a seeded failure fails the gate', () => {
  write('package.json', JSON.stringify({
    scripts: {
      lint: 'node -e ""',
      'test:packages': 'node scripts/fake-packages.mjs',
      'test:containers': 'node scripts/fake-containers.mjs',
    },
  }) + '\n')
  write('scripts/upstream-inventory.mjs', '')
  write('scripts/mg-headless-schema.ts', '')
  write('scripts/fake-packages.mjs', "import { writeFileSync } from 'node:fs'; writeFileSync('packages-ran', 'ok')\n")
  write('scripts/fake-containers.mjs', "import { writeFileSync } from 'node:fs'; writeFileSync('containers-ran', 'ok')\n")
  write('vitest.config.mjs', "export default { test: { include: ['test/release-workflow.test.ts'] } }\n")
  write('test/release-workflow.test.ts', "import { expect, test } from 'vitest'; test('ok', () => expect(1).toBe(1))\n")
  git('add', '.')
  git('-c', 'user.name=Synthetic Developer', '-c', 'user.email=developer@example.test',
    '-c', 'commit.gpgsign=false', 'commit', '--quiet', '-m', 'Container stage fixture')
  git('update-ref', 'refs/remotes/origin/main', 'HEAD')

  write('test/release-workflow.test.ts', "import { expect, test } from 'vitest'; test('ok', () => expect(2).toBe(2))\n")
  const skipped = runGate()
  expect(skipped.status, skipped.stdout + skipped.stderr).toBe(0)
  expect(skipped.stdout).toContain('no container inputs changed; skipping pnpm test:containers')
  expect(readFileSync(join(directory, 'packages-ran'), 'utf8')).toBe('ok')
  expect(existsSync(join(directory, 'containers-ran'))).toBe(false)
  rmSync(join(directory, 'packages-ran'))

  const preRelease = runGate('--fresh')
  expect(preRelease.status, preRelease.stdout + preRelease.stderr).toBe(0)
  expect(readFileSync(join(directory, 'packages-ran'), 'utf8')).toBe('ok')
  expect(existsSync(join(directory, 'containers-ran'))).toBe(false)
  rmSync(join(directory, 'packages-ran'))

  git('checkout', '--', 'test/release-workflow.test.ts')
  write('Dockerfile', 'FROM node:24-slim\nENV SYNTHETIC=1\n')
  const passed = runGate()
  expect(passed.status, passed.stdout + passed.stderr).toBe(0)
  expect(passed.stdout).toContain('container inputs changed: Dockerfile')
  expect(readFileSync(join(directory, 'containers-ran'), 'utf8')).toBe('ok')

  rmSync(join(directory, 'containers-ran'))
  write('scripts/fake-containers.mjs', 'process.exit(19)\n')
  git('add', 'scripts/fake-containers.mjs')
  git('-c', 'user.name=Synthetic Developer', '-c', 'user.email=developer@example.test',
    '-c', 'commit.gpgsign=false', 'commit', '--quiet', '-m', 'Seeded container failure')
  git('update-ref', 'refs/remotes/origin/main', 'HEAD')
  write('Dockerfile', 'FROM node:24-slim\nENV SYNTHETIC=2\n')
  const failed = runGate('--fresh')
  expect(failed.status, failed.stdout + failed.stderr).toBe(19)
})

test('vitest worker cap defaults by core count and honors ARTIUM_AXI_VITEST_MAX_WORKERS', () => {
  expect(resolveMaxWorkers(2)).toBe(2)
  expect(resolveMaxWorkers(4)).toBe(4)
  expect(resolveMaxWorkers(12)).toBe(4)
  expect(resolveMaxWorkers(16)).toBe(4)
  expect(resolveMaxWorkers(24)).toBe(6)
  expect(resolveMaxWorkers(32)).toBe(6)
  expect(resolveMaxWorkers(12, '3')).toBe(3)
  expect(resolveMaxWorkers(12, '')).toBe(4)
  expect(() => resolveMaxWorkers(12, '0')).toThrow(/ARTIUM_AXI_VITEST_MAX_WORKERS/)
  expect(() => resolveMaxWorkers(12, 'invalid')).toThrow(/ARTIUM_AXI_VITEST_MAX_WORKERS/)
})

function spawnTrackedProcess(command: string, args: string[], env: NodeJS.ProcessEnv = process.env) {
  const child = spawn(command, args, {
    detached: process.platform !== 'win32',
    env,
    stdio: ['pipe', 'pipe', 'pipe'],
  })
  let stdout = ''
  let stderr = ''
  const waiters: Array<() => void> = []
  const notify = () => {
    for (const check of [...waiters]) check()
  }
  child.stdout.setEncoding('utf8')
  child.stderr.setEncoding('utf8')
  child.stdout.on('data', chunk => {
    stdout += chunk
    notify()
  })
  child.stderr.on('data', chunk => {
    stderr += chunk
    notify()
  })
  const exit = new Promise<{ code: number | null; signal: NodeJS.Signals | null }>(resolveExit => {
    child.on('close', (exitCode, signal) => {
      notify()
      resolveExit({ code: exitCode, signal })
    })
  })
  const waitForExit = (timeoutMs: number) =>
    new Promise<{ code: number | null; signal: NodeJS.Signals | null }>((resolveExit, rejectExit) => {
      let settled = false
      const timer = setTimeout(() => {
        if (settled) return
        settled = true
        rejectExit(new Error(`Timed out waiting for lock worker exit; stdout=${stdout} stderr=${stderr}`))
      }, timeoutMs)
      exit.then(result => {
        if (settled) return
        settled = true
        clearTimeout(timer)
        resolveExit(result)
      })
    })
  const killGroup = (signal: NodeJS.Signals = 'SIGKILL') => {
    if (child.pid !== undefined && process.platform !== 'win32') {
      try { process.kill(-child.pid, signal) } catch {}
    }
    if (child.exitCode === null && child.signalCode === null) {
      try { child.kill(signal) } catch {}
    }
  }
  const waitFor = (read: () => string, needle: string, timeoutMs: number) =>
    new Promise<void>((resolveWait, rejectWait) => {
      const check = () => {
        if (read().includes(needle)) {
          cleanup()
          resolveWait()
        }
      }
      const timer = setTimeout(() => {
        cleanup()
        rejectWait(new Error(`Timed out waiting for ${JSON.stringify(needle)}; stdout=${stdout} stderr=${stderr}`))
      }, timeoutMs)
      const cleanup = () => {
        clearTimeout(timer)
        const index = waiters.indexOf(check)
        if (index !== -1) waiters.splice(index, 1)
      }
      waiters.push(check)
      check()
    })
  return {
    child,
    killGroup,
    waitForExit,
    getStdout: () => stdout,
    getStderr: () => stderr,
    waitForStdout: (needle: string, timeoutMs: number) => waitFor(() => stdout, needle, timeoutMs),
    waitForStderr: (needle: string, timeoutMs: number) => waitFor(() => stderr, needle, timeoutMs),
  }
}

function spawnLockWorker(code: string, lockPath: string, extraArgs: string[] = [], env: NodeJS.ProcessEnv = process.env) {
  return spawnTrackedProcess(process.execPath, ['--input-type=module', '-e', code, pathToFileURL(selector).href, lockPath, ...extraArgs], env)
}

function lockInodeKey(lockPath: string) {
  const stats = statSync(lockPath, { bigint: true })
  const major = ((stats.dev >> 8n) & 0xfffn) | ((stats.dev >> 32n) & ~0xfffn)
  const minor = (stats.dev & 0xffn) | ((stats.dev >> 12n) & ~0xffn)
  return `${major.toString(16).padStart(2, '0')}:${minor.toString(16).padStart(2, '0')}:${stats.ino}`
}

function hasBlockedKernelLock(inodeKey: string) {
  const table = readFileSync('/proc/locks', 'utf8')
  for (const line of table.split('\n')) {
    const fields = line.trim().split(/\s+/)
    if (fields[1] === '->' && fields[2] === 'FLOCK' && fields[6] === inodeKey) return true
  }
  return false
}

function waitForBlockedKernelLock(lockPath: string, waiter: ReturnType<typeof spawnTrackedProcess>, timeoutMs: number) {
  const inodeKey = lockInodeKey(lockPath)
  return new Promise<void>((resolveWait, rejectWait) => {
    let settled = false
    const cleanup = () => {
      clearInterval(poll)
      clearTimeout(timer)
    }
    const check = () => {
      if (settled) return
      if (hasBlockedKernelLock(inodeKey)) {
        settled = true
        cleanup()
        resolveWait()
        return
      }
      if (waiter.child.exitCode !== null || waiter.child.signalCode !== null) {
        settled = true
        cleanup()
        rejectWait(new Error(
          `Lock waiter exited before blocking in /proc/locks (code=${waiter.child.exitCode} signal=${waiter.child.signalCode}); stdout=${waiter.getStdout()} stderr=${waiter.getStderr()}`,
        ))
      }
    }
    const poll = setInterval(check, 10)
    const timer = setTimeout(() => {
      if (settled) return
      settled = true
      cleanup()
      rejectWait(new Error(
        `Timed out waiting for blocked kernel lock on ${inodeKey} in /proc/locks; stdout=${waiter.getStdout()} stderr=${waiter.getStderr()}`,
      ))
    }, timeoutMs)
    check()
  })
}

async function teardownLockWorkers(workers: Array<ReturnType<typeof spawnTrackedProcess>>, lockRoot: string) {
  for (const worker of workers) worker.killGroup('SIGKILL')
  await Promise.allSettled(workers.map(worker => worker.waitForExit(3_000)))
  rmSync(lockRoot, { recursive: true, force: true })
}

test('host lock blocks a flock probe while held and releases when the holder is SIGKILLed', async () => {
  const deadlineAt = Date.now() + 20_000
  const remainingMs = () => Math.max(1, deadlineAt - Date.now())
  const lockRoot = mkdtempSync(join(tmpdir(), 'artium-lock-direct-'))
  const lockPath = hostLockPath(lockRoot)
  const holderCode = [
    "const { acquireHostLock } = await import(process.argv[1])",
    "await acquireHostLock(process.argv[2])",
    "process.stdout.write('LOCKED\\n')",
    "process.stdin.resume()",
  ].join('\n')
  const workers: Array<ReturnType<typeof spawnLockWorker>> = []
  try {
    const holder = spawnLockWorker(holderCode, lockPath)
    workers.push(holder)
    await holder.waitForStdout('LOCKED\n', remainingMs())
    expect(statSync(dirname(lockPath)).mode & 0o777).toBe(0o700)
    const busy = spawnSync('flock', ['-n', lockPath, 'true'], { encoding: 'utf8', timeout: remainingMs(), killSignal: 'SIGKILL' })
    expect(busy.error).toBeUndefined()
    expect(busy.status).toBe(1)
    holder.killGroup('SIGKILL')
    const killed = await holder.waitForExit(remainingMs())
    expect(killed.signal).toBe('SIGKILL')
    const free = spawnSync('flock', ['-n', lockPath, 'true'], { encoding: 'utf8', timeout: remainingMs(), killSignal: 'SIGKILL' })
    expect(free.error).toBeUndefined()
    expect(free.status, free.stderr).toBe(0)
  } finally {
    await teardownLockWorkers(workers, lockRoot)
  }
})

test('a second lock acquirer blocks, prints one waiting message, and proceeds once released', async () => {
  const deadlineAt = Date.now() + 20_000
  const remainingMs = () => Math.max(1, deadlineAt - Date.now())
  const lockRoot = mkdtempSync(join(tmpdir(), 'artium-lock-wait-'))
  const lockPath = hostLockPath(lockRoot)
  mkdirSync(dirname(lockPath), { recursive: true, mode: 0o700 })
  const timelinePath = join(lockRoot, 'timeline.log')
  const holderCode = [
    "import { appendFileSync } from 'node:fs'",
    "appendFileSync(process.argv[1], 'holder-locked\\n')",
    "process.stdout.write('LOCKED\\n')",
    "process.stdin.resume()",
    "process.stdin.once('end', () => { appendFileSync(process.argv[1], 'holder-releasing\\n'); process.exit(0) })",
  ].join('\n')
  const waiterCode = [
    "import { appendFileSync } from 'node:fs'",
    "const { acquireHostLock } = await import(process.argv[1])",
    "const release = await acquireHostLock(process.argv[2])",
    "appendFileSync(process.argv[3], 'waiter-acquired\\n')",
    "process.stdout.write('ACQUIRED\\n')",
    "process.stdin.resume()",
    "process.stdin.once('end', () => { release(); process.exit(0) })",
  ].join('\n')
  const workers: Array<ReturnType<typeof spawnTrackedProcess>> = []
  try {
    const first = spawnTrackedProcess('flock', ['-x', lockPath, process.execPath, '--input-type=module', '-e', holderCode, timelinePath])
    workers.push(first)
    await first.waitForStdout('LOCKED\n', remainingMs())
    const second = spawnLockWorker(waiterCode, lockPath, [timelinePath])
    workers.push(second)
    await second.waitForStderr(`test-gate: waiting for another test:gate run to finish (${lockPath})\n`, remainingMs())
    await waitForBlockedKernelLock(lockPath, second, remainingMs())
    expect(readFileSync(timelinePath, 'utf8')).toBe('holder-locked\n')
    expect(second.getStdout()).toBe('')
    expect(second.child.exitCode).toBeNull()
    const stillBusy = spawnSync('flock', ['-n', lockPath, 'true'], { encoding: 'utf8', timeout: remainingMs(), killSignal: 'SIGKILL' })
    expect(stillBusy.error).toBeUndefined()
    expect(stillBusy.status).toBe(1)

    first.child.stdin.end()
    const firstExit = await first.waitForExit(remainingMs())
    expect(firstExit.code, first.getStderr()).toBe(0)

    await second.waitForStdout('ACQUIRED\n', remainingMs())
    const heldBySecond = spawnSync('flock', ['-n', lockPath, 'true'], { encoding: 'utf8', timeout: remainingMs(), killSignal: 'SIGKILL' })
    expect(heldBySecond.error).toBeUndefined()
    expect(heldBySecond.status).toBe(1)

    second.child.stdin.end()
    const secondExit = await second.waitForExit(remainingMs())
    expect(secondExit.code, second.getStderr()).toBe(0)

    const released = spawnSync('flock', ['-n', lockPath, 'true'], { encoding: 'utf8', timeout: remainingMs(), killSignal: 'SIGKILL' })
    expect(released.error).toBeUndefined()
    expect(released.status, released.stderr).toBe(0)
    expect(readFileSync(timelinePath, 'utf8').trim().split('\n')).toEqual([
      'holder-locked',
      'holder-releasing',
      'waiter-acquired',
    ])
    expect(second.getStderr().match(/waiting for another test:gate run to finish/g)).toHaveLength(1)
  } finally {
    await teardownLockWorkers(workers, lockRoot)
  }
})

test.each(['gate process', 'flock command'])('full acceptance times out on a held lock and reports its %s', async kind => {
  const lockPath = join(dirname(hostLockPath()), lockName)
  mkdirSync(dirname(lockPath), { recursive: true, mode: 0o700 })
  const hold = [
    "process.stdout.write('LOCKED\\n')",
    "process.stdin.resume()",
  ].join('\n')
  const holder = kind === 'gate process'
    ? spawnLockWorker(`const { acquireHostLock } = await import(process.argv[1]); await acquireHostLock(process.argv[2]); ${hold}`,
      lockPath, ['synthetic-lock-holder'])
    : spawnTrackedProcess('flock', ['-x', lockPath, process.execPath, '-e', hold, 'synthetic-lock-holder'])
  let contender: ReturnType<typeof spawnTrackedProcess> | undefined
  try {
    await holder.waitForStdout('LOCKED\n', 5_000)
    runnableFixture({ 'test:full': 'node scripts/test-gate.ts --full' })
    write('scripts/awx-parity.mjs', '')
    contender = spawnTrackedProcess('pnpm', ['--dir', directory, 'test:full'], {
      ...process.env, ARTIUM_AXI_TEST_LOCK_TIMEOUT_SECONDS: '0.2',
    })
    await contender.waitForStderr('waiting for another', 5_000)
    const waitingSince = performance.now()
    expect(await contender.waitForExit(2_000)).toEqual({ code: 1, signal: null })
    expect(performance.now() - waitingSince).toBeGreaterThanOrEqual(100)
    expect(contender.getStdout()).toContain('timed out after 0.2s')
    expect(contender.getStdout()).toContain(`pid=${holder.child.pid}`)
    expect(contender.getStdout()).toContain('synthetic-lock-holder')
  } finally {
    contender?.killGroup()
    holder.killGroup()
    await Promise.all([holder.waitForExit(5_000), contender?.waitForExit(5_000)])
    rmSync(lockPath, { force: true })
  }
})

test('running test:gate with an unusable lock path exits non-zero and names the path', () => {
  write('package.json', '{"scripts":{"lint":"node -e \\"\\""}}\n')
  write('scripts/upstream-inventory.mjs', '')
  write('scripts/mg-headless-schema.ts', '')
  write('vitest.config.mjs', "export default { test: { include: ['test/release-workflow.test.ts'] } }\n")
  write('test/release-workflow.test.ts', "import { expect, test } from 'vitest'; test('ok', () => expect(1).toBe(1))\n")
  git('add', '.')
  git('-c', 'user.name=Synthetic Developer', '-c', 'user.email=developer@example.test',
    '-c', 'commit.gpgsign=false', 'commit', '--quiet', '-m', 'Unusable lock fixture')
  git('update-ref', 'refs/remotes/origin/main', 'HEAD')
  write('test/release-workflow.test.ts', "import { expect, test } from 'vitest'; test('ok', () => expect(2).toBe(2))\n")

  const unusableLockPath = join(dirname(hostLockPath()), lockName)
  mkdirSync(unusableLockPath, { recursive: true })
  const result = spawnSync(process.execPath, ['scripts/test-gate.ts', '--fresh'], {
    cwd: directory,
    encoding: 'utf8',
    timeout: 15_000,
    killSignal: 'SIGKILL',
  })
  expect(result.error).toBeUndefined()
  expect(result.status).not.toBe(0)
  expect(result.stdout + result.stderr).toContain(unusableLockPath)
})

test('the fast merge gate finishes while the host lock is held', async () => {
  const { scripts } = JSON.parse(readFileSync('package.json', 'utf8'))
  write('package.json', JSON.stringify({ scripts: { 'test:gate': scripts['test:gate'], 'test:plan': 'node -e ""' } }))
  for (const file of ['upstream-inventory.mjs', 'mg-headless-schema.ts', 'tls-policy.ts', 'flaky-test-patterns.ts', 'scoped-pins.ts']) {
    write(`scripts/${file}`, 'export {}\n')
  }
  write('vitest.gate.config.ts', "export default { test: { include: ['test/release-workflow.test.ts'] } }\n")
  write('test/release-workflow.test.ts', "import { test } from 'vitest'; import { writeFileSync } from 'node:fs'; test('runs', () => writeFileSync('fast-result', 'ran'))\n")
  const lockPath = join(dirname(hostLockPath()), lockName)
  mkdirSync(dirname(lockPath), { recursive: true, mode: 0o700 })
  const gate = spawnTrackedProcess('flock', ['-x', lockPath, 'pnpm', '--dir', directory, 'test:gate'])
  try {
    const result = await gate.waitForExit(15_000)
    expect(result.code, gate.getStdout() + gate.getStderr()).toBe(0)
    expect(readFileSync(join(directory, 'fast-result'), 'utf8')).toBe('ran')
  } finally {
    gate.killGroup()
    await Promise.allSettled([gate.waitForExit(3_000)])
  }
}, 20_000)

test('findMarkedProcesses ignores kernel threads and zombies, and non-Linux stray checks report skipped', () => {
  const procRoot = mkdtempSync(join(tmpdir(), 'artium-proc-'))
  try {
    const addProc = (pid: number, comm: string, procState: string, flags: number, argv: string[]) => {
      mkdirSync(join(procRoot, String(pid)))
      writeFileSync(join(procRoot, String(pid), 'stat'), `${pid} (${comm}) ${procState} 1 1 1 0 -1 ${flags} 0\n`)
      writeFileSync(join(procRoot, String(pid), 'cmdline'), `${argv.join('\0')}\0`)
    }
    const marker = `${testWorkerMarkerPrefix}case-1`
    addProc(101, 'kworker/0:1', 'S', 0x00200000, ['node', '--', marker])
    addProc(102, 'node', 'Z', 0x00400000, ['node', '--', marker])
    addProc(103, 'node (worker)', 'S', 0x00400000, ['node', '-e', 'hold', '--', marker])
    expect(findMarkedProcesses(testWorkerMarkerPrefix, { platform: 'linux', procRoot })).toEqual([{ pid: 103, cmdline: `node -e hold -- ${marker}` }])
    expect(() => findMarkedProcesses(testWorkerMarkerPrefix, { platform: 'linux', procRoot: join(procRoot, 'missing') })).toThrow()
    expect(checkStrayMarkedProcesses({ platform: 'linux', procRoot: join(procRoot, 'missing') })).toMatchObject({ status: 'error' })
    expect(checkStrayMarkedProcesses({ platform: 'darwin', procRoot })).toMatchObject({ status: 'skipped' })
  } finally { rmSync(procRoot, { recursive: true, force: true }) }
})

test('killMarkedProcesses fails with stray PIDs and cmdlines when processes survive the deadline', async () => {
  const procRoot = mkdtempSync(join(tmpdir(), 'artium-proc-deadline-'))
  try {
    const marker = `${testWorkerMarkerPrefix}deadline-1`
    mkdirSync(join(procRoot, '204'))
    writeFileSync(join(procRoot, '204', 'stat'), '204 (node) S 1 1 1 0 -1 4194304 0\n')
    writeFileSync(join(procRoot, '204', 'cmdline'), `node\0-e\0hold\0--\0${marker}\0`)
    await expect(killMarkedProcesses(marker, { deadlineMs: 30, pollIntervalMs: 10, platform: 'linux', procRoot, signalProcess: () => {} }))
      .rejects.toThrow(`pid=204 cmdline="node -e hold -- ${marker}"`)
    await expect(killMarkedProcesses(marker, {
      deadlineMs: 200, pollIntervalMs: 10, platform: 'linux', procRoot,
      signalProcess: () => { throw Object.assign(new Error('Operation not permitted'), { code: 'EPERM' }) },
    })).rejects.toMatchObject({
      message: `Failed to signal stray process pid=204 cmdline="node -e hold -- ${marker}": Operation not permitted`,
      cause: { code: 'EPERM' },
    })
    await expect(killMarkedProcesses(marker, {
      deadlineMs: 200, pollIntervalMs: 10, platform: 'linux', procRoot,
      signalProcess: () => { rmSync(procRoot, { recursive: true, force: true }) },
    })).rejects.toThrow(/ENOENT/)
  } finally { rmSync(procRoot, { recursive: true, force: true }) }
})

test.each([
  { name: 'passing', body: 'expect(2).toBe(2)', vitestExit: 0 },
  { name: 'failing', body: 'expect(2).toBe(1)', vitestExit: 1 },
])('test:gate reports stray marked processes after a $name Vitest stage', async ({ body, vitestExit }) => {
  write('package.json', '{"scripts":{"lint":"node -e \\"\\"","test:packages":"node -e \\"\\""}}\n')
  write('scripts/upstream-inventory.mjs', '')
  write('scripts/mg-headless-schema.ts', '')
  write('vitest.config.mjs', "export default { test: { include: ['test/release-workflow.test.ts'] } }\n")
  write('test/release-workflow.test.ts', "import { expect, test } from 'vitest'; test('ok', () => expect(1).toBe(1))\n")
  git('add', '.')
  git('-c', 'user.name=Synthetic Developer', '-c', 'user.email=developer@example.test',
    '-c', 'commit.gpgsign=false', 'commit', '--quiet', '-m', 'Stray process gate fixture')
  git('update-ref', 'refs/remotes/origin/main', 'HEAD')
  write('test/release-workflow.test.ts', `import { expect, test } from 'vitest'; test('ok', () => ${body})\n`)

  const leakedMarker = `${markerPrefix}seeded-leak`
  const stray = spawn(process.execPath, ['-e', 'setInterval(() => {}, 60000)', '--', leakedMarker], { stdio: 'ignore' })
  try {
    const result = spawnSync(process.execPath, ['scripts/test-gate.ts', '--fresh'], {
      cwd: directory, encoding: 'utf8', timeout: 15_000, killSignal: 'SIGKILL',
    })
    expect(result.error).toBeUndefined()
    const output = result.stdout + result.stderr
    expect(output).toMatch(new RegExp(`check\\[\\d+\\]: pnpm,exec,vitest,run[^\\n]*\\nexit: ${vitestExit}\\n`))
    if (process.platform === 'linux') {
      expect(result.status).toBe(1)
      expect(output).toMatch(/check\[1\]: stray-processes\nexit: 1\n/)
      expect(output).toContain(`pid=${stray.pid}`)
      expect(output).toContain(leakedMarker)
      const outerCheck = checkStrayMarkedProcesses()
      expect(outerCheck.status).toBe('fail')
      expect(outerCheck.processes).toEqual(expect.arrayContaining([
        expect.objectContaining({ pid: stray.pid, cmdline: expect.stringContaining(leakedMarker) }),
      ]))
    } else {
      expect(result.status).toBe(vitestExit)
      expect(output).toContain('stray-processes')
      expect(output).toContain('skipped: true')
    }
  } finally {
    if (stray.pid) try { process.kill(stray.pid, 'SIGKILL') } catch {}
    await killMarkedProcesses(leakedMarker)
  }
})
