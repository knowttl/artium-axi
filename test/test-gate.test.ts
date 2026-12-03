import { spawn, spawnSync, type ChildProcess } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, symlinkSync, unlinkSync, watch, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { decode } from '@toon-format/toon'
import { afterEach, beforeEach, expect, test } from 'vitest'
import { acquireHostLock, hostLockPath } from '../scripts/test-gate.js'
import { resolveMaxWorkers } from '../vitest.config.js'

let directory: string
let records: string
let lockName: string
let base: string
const selector = resolve('scripts/test-gate.ts')

function write(path: string, text: string) {
  mkdirSync(dirname(join(directory, path)), { recursive: true })
  writeFileSync(join(directory, path), text)
}

function installFixtureGate(targetDir: string, fixtureLockName: string) {
  const source = readFileSync(selector, 'utf8')
  const updated = source.replace("const lockName = 'test-gate.lock'", `const lockName = ${JSON.stringify(fixtureLockName)}`)
  if (updated === source) throw new Error('Expected fixed lockName literal in scripts/test-gate.ts')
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
  process.env.ARTIUM_AXI_GATE_RECORDS = records
  write('.gitignore', 'node_modules\n')
  write('scripts/errors-reference.ts', "import { writeFileSync } from 'node:fs'; writeFileSync('checked', 'reference current')\n")
  installFixtureGate(directory, lockName)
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
  rmSync(join(dirname(hostLockPath()), lockName), { force: true })
  rmSync(directory, { recursive: true, force: true })
  rmSync(records, { recursive: true, force: true })
})

test('documentation selects only generated-reference validation', () => {
  write('docs/guide.md', '# Updated guide\n')
  expect(plan()).toMatchObject({ mode: 'docs', base, tests: [], checks: [['node', 'scripts/errors-reference.ts']] })
})

test.each([
  { path: 'docs/awx-parity-matrix.md', checks: [['node', 'scripts/errors-reference.ts'], ['node', 'scripts/awx-parity.mjs']] },
  { path: 'docs/errors.md', checks: [['node', 'scripts/errors-reference.ts']] },
])('changing $path selects its freshness checker without runtime tests', ({ path, checks }) => {
  write(path, '# Stale generated reference\n')
  expect(plan()).toMatchObject({ mode: 'docs', tests: [], checks })
})

test.each([
  ['src/server/store/backup.ts', ['test/integration/bootstrap.test.ts', 'src/server/store/backup.test.ts', 'src/server/store/rotate-key.test.ts']],
  ['src/server/adapters/falcon.ts', ['test/integration/bootstrap.test.ts', 'src/server/store/rotate-key.test.ts', 'test/integration/api.test.ts']],
])('%s selects affected executable consumers', (path, consumers) => {
  write(path, 'export const changed = true\n')
  expect(plan()).toMatchObject({ mode: 'affected', tests: expect.arrayContaining(consumers) })
})

test.each([
  { path: 'docs/awx-parity-matrix.md', checks: [['node', 'scripts/errors-reference.ts'], ['node', 'scripts/awx-parity.mjs']] },
  { path: 'docs/errors.md', checks: [['node', 'scripts/errors-reference.ts']] },
])('deleting $path selects its freshness checker without runtime tests', ({ path, checks }) => {
  unlinkSync(join(directory, path))
  expect(plan()).toMatchObject({ mode: 'docs', tests: [], checks })
})

test.each([
  ['src/cli/session.ts', 'export const value = 2\n'],
  ['skill/artium-axi/SKILL.md', '# Updated runtime guidance\n'],
])('%s retains all bundle consumers and installed-package journeys', (path, content) => {
  write(path, content)
  expect(plan()).toMatchObject({ mode: 'affected', tests: [
    'src/cli/session.test.ts', 'test/cli.test.ts', 'test/client-package.test.ts',
    'test/integration/api.test.ts', 'test/integration/beyondtrust.test.ts', 'test/integration/checkpoint.test.ts',
    'test/integration/cli-auth.test.ts', 'test/integration/file-input.test.ts', 'test/integration/hybrid.test.ts',
    'test/integration/mg-mail-transfers.test.ts', 'test/integration/tool-skills.test.ts',
    'test/integration/transfers.test.ts', 'test/npm-package.test.ts',
  ] })
})

test('server changes include transitive re-exports, dynamic imports, the server journeys and the security core', () => {
  write('src/server/feature.ts', 'export const value = 2\n')
  expect(plan()).toMatchObject({ mode: 'affected', tests: [
    'src/server/dynamic.test.ts', 'src/server/feature.test.ts',
    'test/integration/ado-auth.test.ts', 'test/integration/api.test.ts', 'test/integration/audit.test.ts',
    'test/integration/audited-run.test.ts', 'test/integration/cli-auth.test.ts',
    'test/integration/published-credentials.test.ts', 'test/integration/rotation.test.ts',
    'test/integration/tool-skills.test.ts', 'test/integration/transfers.test.ts', 'test/integration/trusted-ca.test.ts',
    'test/tool-skills.test.ts',
  ] })
})

test('adapter changes select only that adapter owner tests beside dependents and journeys', () => {
  write('src/server/adapters/awx.ts', 'export const awx = 2\n')
  const { tests } = plan()
  expect(tests).toEqual(expect.arrayContaining(['test/integration/awx-flags.test.ts', 'test/integration/awx-tokens.test.ts',
    'test/integration/api.test.ts', 'test/tool-skills.test.ts']))
  expect(tests).not.toContain('test/cli.test.ts')
  expect(tests).not.toContain('test/integration/shodan-reads.test.ts')
  expect(tests).not.toContain('test/integration/beyondtrust.test.ts')
})

test.each([
  ['src/server/maintenance.ts', ['test/integration/bootstrap.test.ts', 'src/server/store/backup.test.ts', 'src/server/store/rotate-key.test.ts']],
  ['src/server/main.ts', ['test/integration/bootstrap.test.ts', 'src/server/store/rotate-key.test.ts', 'test/integration/api.test.ts']],
])('%s selects its executable consumers', (path, consumers) => {
  write(path, 'export const changed = true\n')
  expect(plan()).toMatchObject({ mode: 'affected', tests: expect.arrayContaining(consumers) })
})

test('migrations select the store dependents without the full suite', () => {
  write('src/server/store/migrations/001.sql', 'SELECT 2;\n')
  const { mode, tests } = plan()
  expect(mode).toBe('affected')
  expect(tests).toEqual(expect.arrayContaining(['test/integration/store-user.test.ts', 'test/integration/api.test.ts']))
  expect(tests).not.toContain('test/integration/awx-flags.test.ts')
})

test('shared API changes select cli and server journeys without the full suite', () => {
  write('src/shared/api.ts', 'export const value = 2\n')
  const { mode, tests } = plan()
  expect(mode).toBe('affected')
  expect(tests).toEqual(expect.arrayContaining(['src/cli/session.test.ts', 'test/cli.test.ts',
    'test/integration/api.test.ts', 'test/integration/transfers.test.ts', 'test/npm-package.test.ts']))
  expect(tests).not.toContain('test/integration/shodan-reads.test.ts')
})

test.each(['src/server/app.ts', 'src/server/config.ts', 'src/server/adapters/types.ts', 'src/shared/errors.ts',
  'vitest.config.ts', 'tsconfig.scripts.json', 'test/fixtures/input.json', 'unowned.txt', '.github/workflows/release.yml',
  'scripts/lint.ts', 'scripts/flaky-test-patterns.ts'])(
  '%s requires the full suite without container acceptance', path => {
    write(path, '{"changed":true}\n')
    expect(plan()).toMatchObject({ mode: 'full', containers: { run: false, matched: [] }, checks: [
      ['node', 'scripts/errors-reference.ts'], ['node', 'scripts/upstream-inventory.mjs'],
      ['node', 'scripts/mg-headless-schema.ts'], ['node', 'scripts/test-gate.ts', '--check-owners'], ['pnpm', 'lint'], ['pnpm', 'exec', 'vitest', 'run'],
    ] })
  })

test.each(['package.json', 'pnpm-lock.yaml', 'tools/package.json', 'tools/pnpm-lock.yaml', 'test/fake-service/fixture.ts'])(
  '%s requires the full suite and container acceptance', path => {
    write(path, '{"changed":true}\n')
    expect(plan()).toMatchObject({ mode: 'full', containers: { run: true, matched: [path] }, checks: [
      ['node', 'scripts/errors-reference.ts'], ['node', 'scripts/upstream-inventory.mjs'],
      ['node', 'scripts/mg-headless-schema.ts'], ['node', 'scripts/test-gate.ts', '--check-owners'], ['pnpm', 'lint'], ['pnpm', 'exec', 'vitest', 'run'],
      ['pnpm', 'test:containers'],
    ] })
  })

test('README changes retain the installed-package journeys without server tests', () => {
  write('README.md', '# Updated package documentation\n')
  expect(plan()).toMatchObject({ mode: 'affected', tests: ['test/client-package.test.ts', 'test/npm-package.test.ts'],
    checks: [['node', 'scripts/errors-reference.ts'], ['pnpm', 'exec', 'vitest', 'run',
      'test/client-package.test.ts', 'test/npm-package.test.ts']] })
})

test('staged, unstaged and untracked inputs all contribute to selection and identity', () => {
  write('docs/guide.md', '# Staged guide\n')
  git('add', 'docs/guide.md')
  write('src/cli/session.ts', 'export const value = 2\n')
  const initial = plan()
  write('test/new.test.ts', 'export {}\n')
  expect(plan()).toMatchObject({ mode: 'affected', changed: ['docs/guide.md', 'src/cli/session.ts', 'test/new.test.ts'],
    tests: expect.arrayContaining(['test/new.test.ts']) })
  expect(plan().inputSha256).not.toBe(initial.inputSha256)
})

test('staged deleted src file resolves base consumers alongside server journeys and lint rather than forcing full', () => {
  git('rm', '--quiet', 'src/server/feature.ts')
  write('src/server/bridge.ts', 'export const value = 2\n')
  const result = plan()
  expect(result.mode).toBe('affected')
  expect(result.tests).toEqual(expect.arrayContaining([
    'src/server/feature.test.ts', 'src/server/dynamic.test.ts', 'test/integration/api.test.ts', 'test/tool-skills.test.ts',
  ]))
  expect(result.tests).not.toContain('test/cli.test.ts')
  expect(result.tests).not.toContain('src/server/unrelated.test.ts')
  expect(result.checks).toEqual(expect.arrayContaining([['pnpm', 'lint']]))
  expect(result.containers).toMatchObject({ run: false, matched: [] })
})

test('staged deleted src file with unchanged consumers still selects its base dependents', () => {
  git('rm', '--quiet', 'src/server/feature.ts')
  const result = plan()
  expect(result.mode).toBe('affected')
  expect(result.tests).toEqual(expect.arrayContaining([
    'src/server/feature.test.ts', 'src/server/dynamic.test.ts', 'test/integration/api.test.ts', 'test/tool-skills.test.ts',
  ]))
  expect(result.tests).not.toContain('test/cli.test.ts')
  expect(result.tests).not.toContain('src/server/unrelated.test.ts')
})

test('deleted shared helper reaching an unchanged adapter selects its runtime-owned integration tests', () => {
  write('src/server/ado-helper.ts', 'export const helper = 1\n')
  write('src/server/adapters/ado.ts', "export { helper } from '../ado-helper.js'\n")
  git('add', '.')
  git('-c', 'user.name=Synthetic Developer', '-c', 'user.email=developer@example.test',
    '-c', 'commit.gpgsign=false', 'commit', '--quiet', '-m', 'Adapter helper fixture')
  git('update-ref', 'refs/remotes/origin/main', 'HEAD')
  git('rm', '--quiet', 'src/server/ado-helper.ts')
  const result = plan()
  expect(result.mode).toBe('affected')
  expect(result.tests).toEqual(expect.arrayContaining(['test/integration/ado.test.ts']))
  expect(result.tests).not.toContain('test/integration/shodan-reads.test.ts')
})

test('deleted src file imported through an .mts intermediary selects its surviving test consumer', () => {
  write('src/server/mts-feature.ts', 'export const value = 1\n')
  write('src/server/mts-bridge.mts', "export { value } from './mts-feature.js'\n")
  write('src/server/mts-consumer.test.ts', "import { value } from './mts-bridge.mjs'\n")
  git('add', '.')
  git('-c', 'user.name=Synthetic Developer', '-c', 'user.email=developer@example.test',
    '-c', 'commit.gpgsign=false', 'commit', '--quiet', '-m', 'MTS intermediary fixture')
  git('update-ref', 'refs/remotes/origin/main', 'HEAD')
  git('rm', '--quiet', 'src/server/mts-feature.ts')
  const result = plan()
  expect(result.mode).toBe('affected')
  expect(result.tests).toEqual(expect.arrayContaining(['src/server/mts-consumer.test.ts']))
  expect(result.tests).not.toContain('src/server/unrelated.test.ts')
})

test('deleted non-source runtime input still falls back to full', () => {
  unlinkSync(join(directory, 'tools/inventories/example.json'))
  expect(plan()).toMatchObject({ mode: 'full', reasons: ['deleted runtime input: tools/inventories/example.json'] })
})

test('missing base falls back instead of accepting documentation-only evidence', () => {
  write('docs/guide.md', '# Guide changed\n')
  expect(plan('--base', 'missing-revision')).toMatchObject({ mode: 'full', base: null,
    reasons: ['missing or ambiguous ancestor base'] })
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

test('empty selection requires the full suite', () => {
  expect(plan()).toMatchObject({ mode: 'full', reasons: ['empty affected selection'] })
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

test('release and periodic full override includes otherwise unrelated tests', () => {
  write('docs/guide.md', '# Guide changed\n')
  expect(plan('--full')).toMatchObject({ mode: 'full', reasons: ['explicit full suite'],
    tests: expect.arrayContaining(['src/server/unrelated.test.ts']) })
})

test('the executable runs the selected reference check', () => {
  write('docs/guide.md', '# Guide changed\n')
  const result = spawnSync(process.execPath, ['scripts/test-gate.ts'], { cwd: directory, encoding: 'utf8' })
  expect(result.status).toBe(0)
  expect(readFileSync(join(directory, 'checked'), 'utf8')).toBe('reference current')
})

test.each([
  { name: 'the explicit ancestor', full: false },
  { name: 'the full fallback with a missing base', full: true },
])('the lint child catches a committed violation using $name', ({ full }) => {
  git('update-ref', '-d', 'refs/remotes/origin/main')
  copyFileSync(resolve('scripts/flaky-test-patterns.ts'), join(directory, 'scripts/flaky-test-patterns.ts'))
  write('package.json', '{"scripts":{"lint":"node scripts/flaky-test-patterns.ts"}}\n')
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
  const suiteResult = join(directory, 'suite-result')
  if (full) expect(readFileSync(suiteResult, 'utf8')).toBe('executed')
  else expect(existsSync(suiteResult)).toBe(false)
})

test('a failing selected check stops the gate with its exit status', () => {
  write('scripts/errors-reference.ts', 'process.exit(17)\n')
  git('add', 'scripts/errors-reference.ts')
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

test.each([
  ['src/views/page.tsx', ['test/admin-client-assets.test.ts', 'test/integration/admin-tools.test.ts', 'test/integration/api.test.ts']],
  ['src/client/hydrate.tsx', ['test/admin-client-assets.test.ts', 'test/design-system.test.ts', 'test/integration/admin-tools.test.ts']],
  ['src/server/admin/design/tokens.css', ['test/admin-client-assets.test.ts', 'test/design-system.test.ts', 'test/integration/admin-tools.test.ts']],
  ['src/server/admin/render-page.tsx', ['test/admin-client-assets.test.ts', 'test/integration/admin-tools.test.ts', 'test/integration/api.test.ts']],
])('%s selects the admin interface owners without the full suite', (path, owners) => {
  write(path, 'export const changed = true\n')
  const { mode, tests } = plan()
  expect(mode).toBe('affected')
  expect(tests).toEqual(expect.arrayContaining(owners))
  expect(tests).not.toContain('test/cli.test.ts')
  expect(tests).not.toContain('test/integration/awx-flags.test.ts')
})

test('a test importing a view is selected when that view changes', () => {
  write('src/views/page.tsx', 'export const page = 1\n')
  write('src/views/page.test.ts', "import { page } from './page.js'\n")
  git('add', '.')
  git('-c', 'user.name=Synthetic Developer', '-c', 'user.email=developer@example.test',
    '-c', 'commit.gpgsign=false', 'commit', '--quiet', '-m', 'View fixture')
  git('update-ref', 'refs/remotes/origin/main', 'HEAD')
  write('src/views/page.tsx', 'export const page = 2\n')
  expect(plan()).toMatchObject({ mode: 'affected', tests: expect.arrayContaining(['src/views/page.test.ts']) })
})

test.each(['test/browser/admin-shell.ts', 'test/browser/harness.d.mts', 'test/browser/example.test.ts'])('%s runs the browser runner without the vitest suite', path => {
  write(path, 'export {}\n')
  expect(plan()).toMatchObject({ mode: 'affected', tests: [], checks: [
    ['node', 'scripts/errors-reference.ts'], ['node', 'scripts/upstream-inventory.mjs'],
    ['node', 'scripts/mg-headless-schema.ts'], ['node', 'scripts/test-gate.ts', '--check-owners'], ['pnpm', 'lint'], ['pnpm', 'test:browser'],
  ] })
})

test('.gitignore changes need no runtime check', () => {
  write('.gitignore', 'node_modules\nbuild\n')
  expect(plan()).toMatchObject({ mode: 'docs', tests: [], checks: [['node', 'scripts/errors-reference.ts']] })
})

function runGate(...args: string[]) {
  return spawnSync(process.execPath, ['scripts/test-gate.ts', ...args], { cwd: directory, encoding: 'utf8' })
}

test('an unchanged tree reuses its recorded pass and a changed tree runs again', () => {
  write('docs/guide.md', '# Guide changed\n')
  const first = runGate()
  expect(first.status, first.stdout + first.stderr).toBe(0)
  expect(first.stdout).not.toContain('reused')
  rmSync(join(directory, 'checked'))
  const second = runGate()
  expect(second.status).toBe(0)
  expect(second.stdout).toContain('reused')
  expect(existsSync(join(directory, 'checked'))).toBe(false)
  expect(readdirSync(records)).toHaveLength(1)
  write('docs/guide.md', '# Guide changed again\n')
  const third = runGate()
  expect(third.stdout).not.toContain('reused')
  expect(readFileSync(join(directory, 'checked'), 'utf8')).toBe('reference current')
})

test('--fresh runs the checks despite a recorded pass', () => {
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
  write('scripts/errors-reference.ts', 'process.exit(17)\n')
  git('add', 'scripts/errors-reference.ts')
  git('-c', 'user.name=Synthetic Developer', '-c', 'user.email=developer@example.test',
    '-c', 'commit.gpgsign=false', 'commit', '--quiet', '-m', 'Failing boundary fixture')
  git('update-ref', 'refs/remotes/origin/main', 'HEAD')
  write('docs/guide.md', '# Guide changed\n')
  expect(runGate().status).toBe(17)
  expect(existsSync(records) ? readdirSync(records) : []).toEqual([])
  expect(runGate().status).toBe(17)
})

const handshake = `import { existsSync, writeFileSync } from 'node:fs'
const [self, other] = process.argv.slice(2)
writeFileSync(self, '')
const deadline = Date.now() + 20_000
while (!existsSync(other) && Date.now() < deadline) await new Promise(done => setImmediate(done))
process.exit(existsSync(other) ? 0 : 9)
`

function concurrentFixture() {
  write('scripts/handshake.mjs', handshake)
  write('package.json', '{"scripts":{"lint":"node scripts/handshake.mjs lint-started vitest-started","test:containers":"node -e \\"\\""}}\n')
  write('scripts/upstream-inventory.mjs', '')
  write('scripts/mg-headless-schema.ts', '')
  write('vitest.config.mjs', "export default { test: { include: ['src/server/handshake.test.ts'] } }\n")
}

test('lint and the vitest suite run at the same time', () => {
  concurrentFixture()
  write('src/server/handshake.test.ts', `import { spawnSync } from 'node:child_process'
import { expect, test } from 'vitest'
test('sees lint running', () => {
  expect(spawnSync(process.execPath, ['scripts/handshake.mjs', 'vitest-started', 'lint-started']).status).toBe(0)
})
`)
  const result = runGate('--full')
  expect(result.status, result.stdout + result.stderr).toBe(0)
})

test('a failing check stops the other running checks and returns its status', () => {
  concurrentFixture()
  write('scripts/refuse.mjs', 'process.exit(23)\n')
  write('package.json', '{"scripts":{"lint":"node scripts/refuse.mjs"}}\n')
  write('src/server/handshake.test.ts', `import { writeFileSync } from 'node:fs'
import { test } from 'vitest'
test('outlives the failing lint', async () => {
  await new Promise(done => setTimeout(done, 25_000))
  writeFileSync('suite-finished', '')
}, 30_000)
`)
  const result = runGate('--full')
  expect(result.status, result.stdout.slice(-1500) + result.stderr.slice(-1500)).toBe(23)
  expect(existsSync(join(directory, 'suite-finished'))).toBe(false)
})

test.each(['docs/cards-css-parity.zip', 'docs/acceptance-results.json'])(
  'documentation asset %s skips runtime tests and container acceptance', path => {
    write(path, 'synthetic\n')
    expect(plan()).toMatchObject({
      mode: 'docs',
      tests: [],
      checks: [['node', 'scripts/errors-reference.ts']],
      containers: { run: false, matched: [], reason: 'no container inputs changed; skipping pnpm test:containers' },
    })
  })

test.each([
  {
    path: 'Dockerfile',
    owners: ['test/release-workflow.test.ts'],
    excluded: 'test/integration/shodan-reads.test.ts',
    containers: true,
    extraCheck: ['pnpm', 'test:containers'],
  },
  {
    path: '.dockerignore',
    owners: ['test/release-workflow.test.ts'],
    excluded: 'test/integration/shodan-reads.test.ts',
    containers: true,
    extraCheck: ['pnpm', 'test:containers'],
  },
  {
    path: 'compose.example.yaml',
    owners: ['test/release-workflow.test.ts'],
    excluded: 'test/integration/shodan-reads.test.ts',
    containers: true,
    extraCheck: ['pnpm', 'test:containers'],
  },
  {
    path: 'docker-compose.override.yml',
    owners: ['test/release-workflow.test.ts'],
    excluded: 'test/integration/shodan-reads.test.ts',
    containers: true,
    extraCheck: ['pnpm', 'test:containers'],
  },
  {
    path: 'scripts/build.mjs',
    owners: ['test/admin-client-assets.test.ts', 'test/cli.test.ts', 'test/client-package.test.ts', 'test/npm-package.test.ts', 'test/integration/api.test.ts', 'test/release-workflow.test.ts'],
    excluded: 'test/integration/shodan-reads.test.ts',
    containers: true,
    extraCheck: ['pnpm', 'test:containers'],
  },
  {
    path: 'scripts/build-admin-client.mjs',
    owners: ['test/admin-client-assets.test.ts', 'test/integration/admin-tools.test.ts', 'test/integration/api.test.ts'],
    excluded: 'test/integration/shodan-reads.test.ts',
    containers: true,
    extraCheck: ['pnpm', 'test:containers'],
  },
  {
    path: 'scripts/build-cli.mjs',
    owners: ['src/cli/session.test.ts', 'test/cli.test.ts', 'test/npm-package.test.ts'],
    excluded: 'test/integration/shodan-reads.test.ts',
    containers: true,
    extraCheck: ['pnpm', 'test:containers'],
  },
  {
    path: 'scripts/build-npm.mjs',
    owners: ['test/client-package.test.ts', 'test/npm-package.test.ts'],
    excluded: 'test/integration/shodan-reads.test.ts',
    containers: true,
    extraCheck: ['pnpm', 'test:containers'],
  },
  {
    path: 'scripts/build-inputs.mjs',
    owners: ['test/fake-service-cleanup.test.ts'],
    excluded: 'test/integration/shodan-reads.test.ts',
    containers: true,
    extraCheck: ['pnpm', 'test:containers'],
  },
  {
    path: 'scripts/axi-check.ts',
    owners: ['test/lint.test.ts'],
    excluded: 'test/integration/shodan-reads.test.ts',
    containers: false,
    extraCheck: ['pnpm', 'test:axi'],
  },
  {
    path: 'scripts/falcon-inventory.ts',
    owners: ['test/upstreams.test.ts', 'test/awx-parity.test.ts', 'test/integration/api.test.ts'],
    excluded: 'test/integration/shodan-reads.test.ts',
    containers: false,
    extraCheck: undefined,
  },
  {
    path: 'test/fake-service/falcon-writes-probe.ts',
    owners: ['test/fake-service.test.ts', 'test/fake-service-cleanup.test.ts'],
    excluded: 'test/integration/shodan-reads.test.ts',
    containers: true,
    extraCheck: ['pnpm', 'test:containers'],
  },
  {
    path: 'test/fake-service/server.mjs',
    owners: ['test/fake-service.test.ts', 'test/fake-service-cleanup.test.ts', 'test/integration/fake-fixture-consumer.test.ts', 'test/integration/api.test.ts'],
    excluded: 'test/integration/shodan-reads.test.ts',
    containers: true,
    extraCheck: ['pnpm', 'test:containers'],
  },
  {
    path: 'test/fake-service/ado-transport.mjs',
    owners: ['test/integration/ado.test.ts', 'test/integration/published-credentials.test.ts'],
    excluded: 'test/integration/shodan-reads.test.ts',
    containers: true,
    extraCheck: ['pnpm', 'test:containers'],
  },
  {
    path: 'test/fake-service/ado-example-probe.mjs',
    owners: ['test/integration/ado.test.ts', 'test/integration/published-credentials.test.ts', 'test/fake-service.test.ts', 'test/fake-service-cleanup.test.ts'],
    excluded: 'test/integration/shodan-reads.test.ts',
    containers: true,
    extraCheck: ['pnpm', 'test:containers'],
  },
  {
    path: 'test/walking-skeleton/probe.mjs',
    owners: ['test/fake-service-cleanup.test.ts'],
    excluded: 'test/integration/shodan-reads.test.ts',
    containers: true,
    extraCheck: ['pnpm', 'test:containers'],
  },
  {
    path: 'test/fake-tool/mg-headless.mjs',
    owners: ['test/integration/mg-mail.test.ts', 'test/mg-headless-schema.test.ts', 'test/fake-tool.test.ts'],
    excluded: 'test/integration/shodan-reads.test.ts',
    containers: true,
    extraCheck: ['pnpm', 'test:containers'],
  },
  {
    path: 'test/fake-tool/ado-gate-child.ts',
    owners: ['test/integration/ado.test.ts', 'test/fake-tool.test.ts'],
    excluded: 'test/integration/shodan-reads.test.ts',
    containers: true,
    extraCheck: ['pnpm', 'test:containers'],
  },
  {
    path: 'src/shared/diagnostic.ts',
    owners: ['test/error-diagnostic.test.ts', 'src/cli/session.test.ts', 'test/integration/api.test.ts'],
    excluded: 'test/integration/shodan-reads.test.ts',
    containers: false,
    extraCheck: undefined,
  },
  {
    path: 'tools/inventories/example.json',
    owners: ['test/upstreams.test.ts', 'test/awx-parity.test.ts', 'test/integration/api.test.ts'],
    excluded: 'test/integration/shodan-reads.test.ts',
    containers: true,
    extraCheck: ['pnpm', 'test:containers'],
  },
  {
    path: 'tools/skills/awx-axi/SKILL.md',
    owners: ['test/tool-skills.test.ts', 'test/integration/tool-skills.test.ts', 'test/cli.test.ts'],
    excluded: 'test/integration/shodan-reads.test.ts',
    containers: true,
    extraCheck: ['pnpm', 'test:containers'],
  },
  {
    path: 'tools/integrity.json',
    owners: ['test/scoped-pins.test.ts', 'test/upstreams.test.ts', 'src/server/adapters/awx.test.ts', 'test/integration/shodan-reads.test.ts'],
    excluded: 'src/server/unrelated.test.ts',
    containers: true,
    extraCheck: ['pnpm', 'test:containers'],
  },
])('seeded change to $path selects its owning tests and container disposition', ({ path, owners, excluded, containers, extraCheck }) => {
  write(path, 'export const changed = true\n')
  const result = plan()
  expect(result.mode).toBe('affected')
  expect(result.tests).toEqual(expect.arrayContaining(owners))
  expect(result.tests).not.toContain(excluded)
  expect(result.containers.run).toBe(containers)
  if (containers) expect(result.containers.matched).toEqual([path])
  else expect(result.containers.matched).toEqual([])
  if (extraCheck) expect(result.checks).toEqual(expect.arrayContaining([extraCheck]))
})

test('test/fake-service/browser-auth.mjs selects browser checks without containers', () => {
  write('test/fake-service/browser-auth.mjs', 'export const changed = true\n')
  expect(plan()).toMatchObject({
    mode: 'affected',
    tests: [],
    checks: [
      ['node', 'scripts/errors-reference.ts'], ['node', 'scripts/upstream-inventory.mjs'],
      ['node', 'scripts/mg-headless-schema.ts'], ['node', 'scripts/test-gate.ts', '--check-owners'], ['pnpm', 'lint'], ['pnpm', 'test:browser'],
    ],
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

test('a container-touching change runs pnpm test:containers and a seeded failure fails the gate', () => {
  write('package.json', JSON.stringify({
    scripts: {
      lint: 'node -e ""',
      'test:containers': 'node scripts/fake-containers.mjs',
    },
  }) + '\n')
  write('scripts/upstream-inventory.mjs', '')
  write('scripts/mg-headless-schema.ts', '')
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
  expect(existsSync(join(directory, 'containers-ran'))).toBe(false)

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

const securityCoreTests = [
  'test/integration/ado-auth.test.ts',
  'test/integration/audit.test.ts',
  'test/integration/audited-run.test.ts',
  'test/integration/published-credentials.test.ts',
  'test/integration/rotation.test.ts',
  'test/integration/trusted-ca.test.ts',
]

test('transitive propagation stops at src/server/app.ts while retaining direct dependents, explicit owners and the security core', () => {
  write('src/server/adapters/ha.ts', 'export const ha = 1\n')
  write('src/server/adapters/ha.test.ts', "import { ha } from './ha.js'\nexport const x = ha\n")
  write('test/integration/ha.test.ts', "import '../../src/server/app.js'\n")
  write('src/views/page.tsx', 'export const page = 1\n')
  write('src/views/page.test.ts', "import { page } from './page.js'\nexport const x = page\n")
  write('src/server/admin/tools.ts', "import '../adapters/ha.js'\nexport const tools = 1\n")
  write('src/server/admin/users.ts', "import '../../views/page.js'\nexport const users = 1\n")
  write('test/integration/admin-users.test.ts', "import '../../src/server/app.js'\n")
  write('src/server/app.ts', "import './admin/tools.js'\nimport './admin/users.js'\nexport const app = 1\n")
  write('test/integration/unrelated-app-consumer.test.ts', "import '../../src/server/app.js'\n")
  git('add', '.')
  git('-c', 'user.name=Synthetic Developer', '-c', 'user.email=developer@example.test',
    '-c', 'commit.gpgsign=false', 'commit', '--quiet', '-m', 'Composition root fixture')
  git('update-ref', 'refs/remotes/origin/main', 'HEAD')

  write('src/server/adapters/ha.ts', 'export const ha = 2\n')
  const haPlan = plan()
  expect(haPlan.mode).toBe('affected')
  expect(haPlan.tests).toEqual(expect.arrayContaining([
    'src/server/adapters/ha.test.ts',
    'test/integration/ha.test.ts',
    ...securityCoreTests,
  ]))
  expect(haPlan.tests).not.toContain('test/integration/unrelated-app-consumer.test.ts')
  expect(haPlan.tests).not.toContain('test/integration/admin-tools.test.ts')
  expect(haPlan.tests).not.toContain('test/cli.test.ts')

  git('checkout', '--', 'src/server/adapters/ha.ts')
  write('src/views/page.tsx', 'export const page = 2\n')
  const viewPlan = plan()
  expect(viewPlan.mode).toBe('affected')
  expect(viewPlan.tests).toEqual(expect.arrayContaining([
    'src/views/page.test.ts',
    'test/admin-client-assets.test.ts',
    'test/integration/admin-tools.test.ts',
    'test/integration/admin-users.test.ts',
    ...securityCoreTests,
  ]))
  expect(viewPlan.tests).not.toContain('test/integration/unrelated-app-consumer.test.ts')
  expect(viewPlan.tests).not.toContain('test/integration/ha.test.ts')
  expect(viewPlan.tests).not.toContain('test/cli.test.ts')

  git('checkout', '--', 'src/views/page.tsx')
  write('src/server/admin/users.ts', "import '../../views/page.js'\nexport const users = 2\n")
  const adminPlan = plan()
  expect(adminPlan.mode).toBe('affected')
  expect(adminPlan.tests).toEqual(expect.arrayContaining([
    'test/integration/admin-users.test.ts',
    'test/integration/admin-tools.test.ts',
    ...securityCoreTests,
  ]))
  expect(adminPlan.tests).not.toContain('test/integration/unrelated-app-consumer.test.ts')
  expect(adminPlan.tests).not.toContain('test/cli.test.ts')

  git('checkout', '--', 'src/server/admin/users.ts')
  write('src/server/app.ts', "import './admin/tools.js'\nimport './admin/users.js'\nexport const app = 2\n")
  const appPlan = plan()
  expect(appPlan.mode).toBe('full')
  expect(appPlan.tests).toContain('test/integration/unrelated-app-consumer.test.ts')
})

test('every module wired behind src/server/app.ts in the repository has an explicit owner rule', () => {
  const result = spawnSync(process.execPath, ['scripts/test-gate.ts', '--check-owners'], { cwd: resolve('.'), encoding: 'utf8' })
  expect(result.status, result.stdout + result.stderr).toBe(0)
  expect(decode(result.stdout)).toEqual({ unowned: [] })
})

test('seeded unowned modules wired behind src/server/app.ts fail --check-owners', () => {
  write('src/server/adapters/ha.ts', 'export const ha = 1\n')
  write('test/integration/ha.test.ts', 'export {}\n')
  write('src/server/adapters/unowned-adapter.ts', 'export const unowned = 1\n')
  write('src/views/page.tsx', 'export const page = 1\n')
  write('src/server/admin/tools.ts', "import '../adapters/ha.js'\nimport '../adapters/unowned-adapter.js'\nimport '../../views/page.js'\n")
  write('src/server/unowned-route.ts', 'export const route = 1\n')
  write('src/server/app.ts', "import './admin/tools.js'\nimport './unowned-route.js'\n")
  const result = spawnSync(process.execPath, ['scripts/test-gate.ts', '--check-owners'], { cwd: directory, encoding: 'utf8' })
  expect(result.status, result.stdout + result.stderr).toBe(1)
  expect(decode(result.stdout)).toMatchObject({
    unowned: ['src/server/adapters/unowned-adapter.ts', 'src/server/unowned-route.ts'],
  })
})

test('a stale runtimeOwners mapping whose test was removed fails --check-owners', () => {
  write('src/server/adapters/ha.ts', 'export const ha = 1\n')
  write('src/server/admin/tools.ts', "import '../adapters/ha.js'\n")
  write('src/server/app.ts', "import './admin/tools.js'\n")
  const result = spawnSync(process.execPath, ['scripts/test-gate.ts', '--check-owners'], { cwd: directory, encoding: 'utf8' })
  expect(result.status, result.stdout + result.stderr).toBe(1)
  expect(decode(result.stdout)).toMatchObject({
    unowned: ['src/server/adapters/ha.ts'],
  })
})

test('a stale specific owner mapping fails --check-owners even when an overlapping broad mapping still has surviving tests', () => {
  write('test/integration/run-authorization.test.ts', 'export {}\n')
  write('src/server/policy/ssh.ts', 'export const sshPolicy = 1\n')
  write('src/server/admin/ssh.ts', 'export const sshAdmin = 1\n')
  write('src/server/app.ts', "import './policy/ssh.js'\nimport './admin/ssh.js'\n")
  const failed = spawnSync(process.execPath, ['scripts/test-gate.ts', '--check-owners'], { cwd: directory, encoding: 'utf8' })
  expect(failed.status, failed.stdout + failed.stderr).toBe(1)
  expect(decode(failed.stdout)).toMatchObject({
    unowned: ['src/server/admin/ssh.ts', 'src/server/policy/ssh.ts'],
  })
  write('test/integration/ssh-execution.test.ts', 'export {}\n')
  const passed = spawnSync(process.execPath, ['scripts/test-gate.ts', '--check-owners'], { cwd: directory, encoding: 'utf8' })
  expect(passed.status, passed.stdout + passed.stderr).toBe(0)
  expect(decode(passed.stdout)).toEqual({ unowned: [] })
})

test('affected runtime gate schedules --check-owners and fails when a route adds an unowned adapter import without touching app.ts', () => {
  write('package.json', '{"scripts":{"lint":"node -e \\"\\""}}\n')
  write('scripts/upstream-inventory.mjs', '')
  write('scripts/mg-headless-schema.ts', '')
  write('vitest.config.mjs', "export default { test: { include: ['test/integration/admin-tools.test.ts'] } }\n")
  write('test/integration/admin-tools.test.ts', "import { expect, test } from 'vitest'; test('ok', () => expect(1).toBe(1))\n")
  write('src/server/admin/tools.ts', 'export const tools = 1\n')
  write('src/server/app.ts', "import './admin/tools.js'\n")
  git('add', '.')
  git('-c', 'user.name=Synthetic Developer', '-c', 'user.email=developer@example.test',
    '-c', 'commit.gpgsign=false', 'commit', '--quiet', '-m', 'Affected ownership gate fixture')
  git('update-ref', 'refs/remotes/origin/main', 'HEAD')

  write('src/server/adapters/unowned-adapter.ts', 'export const unowned = 1\n')
  write('src/server/admin/tools.ts', "import '../adapters/unowned-adapter.js'\nexport const tools = 2\n")
  const selected = plan()
  expect(selected.mode).toBe('affected')
  expect(selected.checks).toEqual(expect.arrayContaining([['node', 'scripts/test-gate.ts', '--check-owners']]))
  const result = runGate()
  expect(result.status, result.stdout + result.stderr).toBe(1)
  expect(result.stderr).toContain('src/server/adapters/unowned-adapter.ts')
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

test('hostLockPath uses a host-stable 0700 per-user temp directory and fails clearly on unusable paths', async () => {
  const uid = process.getuid!()
  const prevTmpdir = process.env.TMPDIR
  const prevTmp = process.env.TMP
  const prevTemp = process.env.TEMP
  const baseDir = mkdtempSync(join(tmpdir(), 'artium-lock-base-'))
  try {
    process.env.TMPDIR = join(baseDir, 'env-tmpdir')
    process.env.TMP = join(baseDir, 'env-tmp')
    process.env.TEMP = join(baseDir, 'env-temp')
    expect(hostLockPath()).toBe(join('/tmp', `artium-axi-${uid}`, 'test-gate.lock'))
    const lockPath = hostLockPath(baseDir)
    expect(lockPath).toBe(join(baseDir, `artium-axi-${uid}`, 'test-gate.lock'))
    const release = await acquireHostLock(lockPath)
    try {
      expect(statSync(dirname(lockPath)).mode & 0o777).toBe(0o700)
    } finally {
      release()
    }
    const blockingFile = join(baseDir, 'not-a-directory')
    writeFileSync(blockingFile, 'blocked')
    await expect(acquireHostLock(join(blockingFile, 'test-gate.lock'))).rejects.toThrow()
    const directoryAsLock = join(baseDir, 'dir-as-lock')
    mkdirSync(directoryAsLock, { recursive: true })
    await expect(acquireHostLock(directoryAsLock)).rejects.toThrow()
    const symlinkDir = join(baseDir, 'symlink-dir')
    symlinkSync(dirname(lockPath), symlinkDir)
    await expect(acquireHostLock(join(symlinkDir, 'test-gate.lock'))).rejects.toThrow(/not an owned directory/)
    const symlinkLock = join(dirname(lockPath), 'symlink.lock')
    symlinkSync(lockPath, symlinkLock)
    await expect(acquireHostLock(symlinkLock)).rejects.toThrow(/ELOOP/)
    const fifoLock = join(dirname(lockPath), 'fifo.lock')
    const mkfifo = spawnSync('mkfifo', [fifoLock], { encoding: 'utf8' })
    expect(mkfifo.status, mkfifo.stderr).toBe(0)
    await expect(acquireHostLock(fifoLock)).rejects.toThrow(/not a regular file/)
  } finally {
    if (prevTmpdir === undefined) delete process.env.TMPDIR
    else process.env.TMPDIR = prevTmpdir
    if (prevTmp === undefined) delete process.env.TMP
    else process.env.TMP = prevTmp
    if (prevTemp === undefined) delete process.env.TEMP
    else process.env.TEMP = prevTemp
    rmSync(baseDir, { recursive: true, force: true })
  }
})

function waitForFile(filePath: string, timeoutMs = 15_000) {
  return new Promise<void>((resolveWait, rejectWait) => {
    let done = false
    const finish = () => {
      if (done) return
      done = true
      clearTimeout(timer)
      watcher.close()
      resolveWait()
    }
    const watcher = watch(dirname(filePath), () => {
      if (existsSync(filePath)) finish()
    })
    const timer = setTimeout(() => {
      if (done) return
      done = true
      watcher.close()
      rejectWait(new Error(`Timed out waiting for ${filePath}`))
    }, timeoutMs)
    if (existsSync(filePath)) finish()
  })
}

function setupWorktreeLockFixtures(
  primaryDir: string,
  secondaryDir: string,
  fixtureLockName: string,
  firstLintScript: string,
  postHeavyScript: string,
  secondLintScript: string,
) {
  const writeAt = (root: string, path: string, text: string) => {
    mkdirSync(dirname(join(root, path)), { recursive: true })
    writeFileSync(join(root, path), text)
  }
  const gitAt = (root: string, ...args: string[]) => {
    const result = spawnSync('git', ['-C', root, ...args], { encoding: 'utf8' })
    if (result.status !== 0) throw new Error(result.stderr)
  }
  writeAt(primaryDir, '.gitignore', 'node_modules\n')
  writeAt(primaryDir, 'scripts/errors-reference.ts', '')
  writeAt(primaryDir, 'scripts/upstream-inventory.mjs', '')
  writeAt(primaryDir, 'scripts/mg-headless-schema.ts', '')
  writeAt(primaryDir, 'scripts/axi-check.ts', 'export const axi = 1\n')
  installFixtureGate(primaryDir, fixtureLockName)
  writeAt(primaryDir, 'scripts/hold-lint.mjs', firstLintScript)
  writeAt(primaryDir, 'scripts/post-heavy.mjs', postHeavyScript)
  writeAt(primaryDir, 'package.json', '{"scripts":{"lint":"node scripts/hold-lint.mjs","test:axi":"node scripts/post-heavy.mjs"}}\n')
  writeAt(primaryDir, 'vitest.config.mjs', "export default { test: { include: ['src/pass.test.ts'] } }\n")
  writeAt(primaryDir, 'src/pass.test.ts', "import { expect, test } from 'vitest'; test('ok', () => expect(1).toBe(1))\n")
  gitAt(primaryDir, 'init', '--quiet')
  gitAt(primaryDir, 'add', '.')
  gitAt(primaryDir, '-c', 'user.name=Synthetic Developer', '-c', 'user.email=developer@example.test',
    '-c', 'commit.gpgsign=false', 'commit', '--quiet', '-m', 'Lock fixture')
  gitAt(primaryDir, 'update-ref', 'refs/remotes/origin/main', 'HEAD')
  symlinkSync(resolve('node_modules'), join(primaryDir, 'node_modules'), 'dir')
  gitAt(primaryDir, 'worktree', 'add', '--quiet', '-b', 'second-worktree', secondaryDir)
  symlinkSync(resolve('node_modules'), join(secondaryDir, 'node_modules'), 'dir')
  writeAt(primaryDir, 'scripts/axi-check.ts', 'export const axi = 2\n')
  writeAt(secondaryDir, 'scripts/hold-lint.mjs', secondLintScript)
}

test('two gates in two worktrees serialize until the first exits and SIGKILL releases the lock', async () => {
  const worktreeBase = mkdtempSync(join(tmpdir(), 'artium-lock-worktrees-'))
  const firstDir = join(worktreeBase, 'primary')
  const secondDir = join(worktreeBase, 'secondary')
  const stateDir = mkdtempSync(join(tmpdir(), 'artium-lock-state-'))
  const fixtureLockFile = join(dirname(hostLockPath()), lockName)
  const firstRecords = join(stateDir, 'first-records')
  const secondRecords = join(stateDir, 'second-records')
  const startedMarker = join(stateDir, 'first-started')
  const releaseHeavyMarker = join(stateDir, 'release-heavy')
  const lintExitedMarker = join(stateDir, 'lint-exited')
  const postHeavyStartedMarker = join(stateDir, 'post-heavy-started')
  const releasePostHeavyMarker = join(stateDir, 'release-post-heavy')
  const postHeavyFinishedMarker = join(stateDir, 'post-heavy-finished')
  const secondObserved = join(stateDir, 'second-observed')
  mkdirSync(firstDir, { recursive: true })
  mkdirSync(firstRecords, { recursive: true })
  mkdirSync(secondRecords, { recursive: true })
  const activeGates: Array<{ child: ChildProcess; exit: Promise<{ code: number | null; signal: NodeJS.Signals | null }> }> = []
  const waitForMarkerHelper = `
const waitForFile = (filePath) => new Promise((resolve, reject) => {
  let done = false
  const finish = () => {
    if (done) return
    done = true
    clearTimeout(timer)
    watcher.close()
    resolve()
  }
  const watcher = watch(${JSON.stringify(stateDir)}, () => {
    if (existsSync(filePath)) finish()
  })
  const timer = setTimeout(() => {
    if (done) return
    done = true
    watcher.close()
    reject(new Error('Timed out waiting for ' + filePath))
  }, 20_000)
  if (existsSync(filePath)) finish()
})
`
  try {
    setupWorktreeLockFixtures(firstDir, secondDir, lockName, `
import { existsSync, watch, writeFileSync } from 'node:fs'
${waitForMarkerHelper}
writeFileSync(${JSON.stringify(startedMarker)}, String(process.pid))
await waitForFile(${JSON.stringify(releaseHeavyMarker)})
writeFileSync(${JSON.stringify(lintExitedMarker)}, 'exited')
`, `
import { existsSync, watch, writeFileSync } from 'node:fs'
${waitForMarkerHelper}
writeFileSync(${JSON.stringify(postHeavyStartedMarker)}, String(process.pid))
await waitForFile(${JSON.stringify(releasePostHeavyMarker)})
writeFileSync(${JSON.stringify(postHeavyFinishedMarker)}, 'finished')
`, `
import { existsSync, writeFileSync } from 'node:fs'
const status = existsSync(${JSON.stringify(postHeavyFinishedMarker)})
  ? 'after-post-heavy'
  : existsSync(${JSON.stringify(postHeavyStartedMarker)})
    ? 'during-post-heavy'
    : 'after-kill'
writeFileSync(${JSON.stringify(secondObserved)}, status)
`)
    const envFirst: NodeJS.ProcessEnv = {
      ...process.env,
      TMPDIR: join(stateDir, 'tmp-a'),
      TMP: join(stateDir, 'tmp-a'),
      TEMP: join(stateDir, 'tmp-a'),
      ARTIUM_AXI_GATE_RECORDS: firstRecords,
    }
    const envSecond: NodeJS.ProcessEnv = {
      ...process.env,
      TMPDIR: join(stateDir, 'tmp-b'),
      TMP: join(stateDir, 'tmp-b'),
      TEMP: join(stateDir, 'tmp-b'),
      ARTIUM_AXI_GATE_RECORDS: secondRecords,
    }
    mkdirSync(envFirst.TMPDIR!, { recursive: true })
    mkdirSync(envSecond.TMPDIR!, { recursive: true })

    const spawnGate = (cwd: string, env: NodeJS.ProcessEnv) => {
      const child = spawn(process.execPath, ['scripts/test-gate.ts', '--full', '--fresh'], {
        cwd,
        env,
        detached: process.platform !== 'win32',
        stdio: ['ignore', 'pipe', 'pipe'],
      })
      let stderr = ''
      const waiters: Array<() => void> = []
      child.stderr.setEncoding('utf8')
      child.stderr.on('data', chunk => {
        stderr += chunk
        for (const notify of waiters) notify()
      })
      const waitForStderr = (needle: string, timeoutMs = 15_000) => new Promise<void>((resolveWait, rejectWait) => {
        if (stderr.includes(needle)) {
          resolveWait()
          return
        }
        const check = () => {
          if (stderr.includes(needle)) {
            clearTimeout(timer)
            const index = waiters.indexOf(check)
            if (index !== -1) waiters.splice(index, 1)
            resolveWait()
          }
        }
        waiters.push(check)
        const timer = setTimeout(() => {
          const index = waiters.indexOf(check)
          if (index !== -1) waiters.splice(index, 1)
          rejectWait(new Error(`Timed out waiting for stderr containing: ${needle}`))
        }, timeoutMs)
      })
      const exit = new Promise<{ code: number | null; signal: NodeJS.Signals | null }>(resolveExit => {
        child.on('close', (code, signal) => resolveExit({ code, signal }))
      })
      activeGates.push({ child, exit })
      return { child, getStderr: () => stderr, waitForStderr, exit }
    }

    const first = spawnGate(firstDir, envFirst)
    await waitForFile(startedMarker)
    const second = spawnGate(secondDir, envSecond)
    await second.waitForStderr('waiting for another test:gate run to finish')
    expect(existsSync(secondObserved)).toBe(false)
    writeFileSync(releaseHeavyMarker, 'go')
    await waitForFile(postHeavyStartedMarker)
    expect(spawnSync('flock', ['-n', fixtureLockFile, 'true']).status).toBe(1)
    expect(existsSync(secondObserved)).toBe(false)
    writeFileSync(releasePostHeavyMarker, 'go')
    const [firstResult, secondResult] = await Promise.all([first.exit, second.exit])
    expect(firstResult.code, first.getStderr()).toBe(0)
    expect(secondResult.code, second.getStderr()).toBe(0)
    expect(readFileSync(secondObserved, 'utf8')).toBe('after-post-heavy')
    expect(second.getStderr().match(/waiting for another test:gate run to finish/g)).toHaveLength(1)

    for (const marker of [startedMarker, releaseHeavyMarker, lintExitedMarker, postHeavyStartedMarker,
      releasePostHeavyMarker, postHeavyFinishedMarker, secondObserved]) {
      rmSync(marker, { force: true })
    }
    const killed = spawnGate(firstDir, envFirst)
    await waitForFile(startedMarker)
    const waiter = spawnGate(secondDir, envSecond)
    await waiter.waitForStderr('waiting for another test:gate run to finish')
    expect(existsSync(secondObserved)).toBe(false)
    killed.child.kill('SIGKILL')
    const [killedResult, waiterResult] = await Promise.all([killed.exit, waiter.exit])
    expect(killedResult.signal).toBe('SIGKILL')
    expect(waiterResult.code, waiter.getStderr()).toBe(0)
    expect(readFileSync(secondObserved, 'utf8')).toBe('after-kill')
    writeFileSync(releaseHeavyMarker, 'stop')
    await waitForFile(lintExitedMarker)
  } finally {
    try { writeFileSync(releaseHeavyMarker, 'stop') } catch {}
    try { writeFileSync(releasePostHeavyMarker, 'stop') } catch {}
    for (const gate of activeGates) {
      if (gate.child.pid !== undefined && process.platform !== 'win32') {
        try { process.kill(-gate.child.pid, 'SIGTERM') } catch {}
      } else if (gate.child.exitCode === null && gate.child.signalCode === null) {
        try { gate.child.kill('SIGTERM') } catch {}
      }
    }
    await Promise.allSettled(activeGates.map(gate => gate.exit))
    for (const gate of activeGates) {
      if (gate.child.pid !== undefined && process.platform !== 'win32') {
        try { process.kill(-gate.child.pid, 'SIGKILL') } catch {}
      }
    }
    rmSync(worktreeBase, { recursive: true, force: true })
    rmSync(stateDir, { recursive: true, force: true })
  }
})
