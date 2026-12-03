import { spawn, spawnSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, symlinkSync, unlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { decode } from '@toon-format/toon'
import { afterEach, beforeEach, expect, test } from 'vitest'
import { hostLockPath } from '../scripts/test-gate.js'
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
    packages: { run: boolean; matched: string[]; reason: string };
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
  rmSync(join(dirname(hostLockPath()), lockName), { recursive: true, force: true })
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
  expect(plan()).toMatchObject({ mode: 'affected', packages: { run: true, matched: [path] }, tests: [
    'src/cli/session.test.ts', 'test/cli.test.ts',
    'test/integration/api.test.ts', 'test/integration/beyondtrust.test.ts', 'test/integration/checkpoint.test.ts',
    'test/integration/cli-auth.test.ts', 'test/integration/file-input.test.ts', 'test/integration/hybrid.test.ts',
    'test/integration/mg-mail-transfers.test.ts', 'test/integration/tool-skills.test.ts',
    'test/integration/transfers.test.ts',
  ], checks: expect.arrayContaining([['pnpm', 'test:packages']]) })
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
  const result = plan()
  expect(result.mode).toBe('affected')
  expect(result.tests).toEqual(expect.arrayContaining(['src/cli/session.test.ts', 'test/cli.test.ts',
    'test/integration/api.test.ts', 'test/integration/transfers.test.ts']))
  expect(result.tests).not.toContain('test/integration/shodan-reads.test.ts')
  expect(result.tests).not.toContain('test/npm-package.test.ts')
  expect(result.packages).toMatchObject({ run: true, matched: ['src/shared/api.ts'] })
  expect(result.checks).toEqual(expect.arrayContaining([['pnpm', 'test:packages']]))
})

test.each(['src/server/app.ts', 'src/server/config.ts', 'src/server/adapters/types.ts', 'src/shared/errors.ts',
  'vitest.config.ts', 'tsconfig.scripts.json', 'test/fixtures/input.json', 'unowned.txt', '.github/workflows/release.yml',
  'scripts/lint.ts', 'scripts/flaky-test-patterns.ts'])(
  '%s requires the full suite without container acceptance', path => {
    write(path, '{"changed":true}\n')
    const expectsPackages = path === 'src/shared/errors.ts'
    expect(plan()).toMatchObject({
      mode: 'full',
      packages: { run: expectsPackages, matched: expectsPackages ? [path] : [] },
      containers: { run: false, matched: [] },
      checks: [
        ['node', 'scripts/errors-reference.ts'], ['node', 'scripts/upstream-inventory.mjs'],
        ['node', 'scripts/mg-headless-schema.ts'], ['node', 'scripts/test-gate.ts', '--check-owners'], ['pnpm', 'lint'], ['pnpm', 'exec', 'vitest', 'run'],
        ...(expectsPackages ? [['pnpm', 'test:packages']] : []),
      ],
    })
  })

test.each(['package.json', 'pnpm-lock.yaml', 'tools/package.json', 'tools/pnpm-lock.yaml', 'test/fake-service/fixture.ts'])(
  '%s requires the full suite and container acceptance', path => {
    write(path, '{"changed":true}\n')
    const expectsPackages = path !== 'test/fake-service/fixture.ts'
    expect(plan()).toMatchObject({
      mode: 'full',
      packages: { run: expectsPackages, matched: expectsPackages ? [path] : [] },
      containers: { run: true, matched: [path] },
      checks: [
        ['node', 'scripts/errors-reference.ts'], ['node', 'scripts/upstream-inventory.mjs'],
        ['node', 'scripts/mg-headless-schema.ts'], ['node', 'scripts/test-gate.ts', '--check-owners'], ['pnpm', 'lint'], ['pnpm', 'exec', 'vitest', 'run'],
        ...(expectsPackages ? [['pnpm', 'test:packages']] : []),
        ['pnpm', 'test:containers'],
      ],
    })
  })

test('README changes retain the installed-package journeys without server tests', () => {
  for (const doc of ['README.md', 'LICENSE']) {
    write(doc, '# Updated package documentation\n')
    expect(plan()).toMatchObject({ mode: 'affected', tests: [], packages: { run: true, matched: [doc] },
      checks: [['node', 'scripts/errors-reference.ts'], ['pnpm', 'test:packages']] })
    if (doc === 'README.md') git('checkout', '--', doc)
    else unlinkSync(join(directory, doc))
  }
  for (const path of ['test/npm-package.test.ts', 'test/client-package.test.ts', 'vitest.packages.config.ts']) {
    write(path, 'export const changed = true\n')
    const result = plan()
    expect(result).toMatchObject({ mode: 'affected', tests: [], packages: { run: true, matched: [path] },
      checks: expect.arrayContaining([['pnpm', 'test:packages']]) })
    expect(result.checks.some(check => check[1] === 'exec' && check[2] === 'vitest')).toBe(false)
    if (path === 'vitest.packages.config.ts') unlinkSync(join(directory, path))
    else git('checkout', '--', path)
  }
  write('tools/inventories/gh-axi.json', '{"commands":[]}\n')
  write('src/cli/main.ts', "import '../../tools/inventories/gh-axi.json'\n")
  git('add', 'tools/inventories/gh-axi.json', 'src/cli/main.ts')
  git('-c', 'user.name=Synthetic Developer', '-c', 'user.email=developer@example.test',
    '-c', 'commit.gpgsign=false', 'commit', '--quiet', '-m', 'CLI inventory import fixture')
  git('update-ref', 'refs/remotes/origin/main', 'HEAD')
  write('tools/inventories/gh-axi.json', '{"commands":["pr"]}\n')
  const transitive = plan()
  expect(transitive.mode).toBe('affected')
  expect(transitive.packages).toMatchObject({ run: true, matched: ['src/cli/main.ts'] })
  expect(transitive.checks).toEqual(expect.arrayContaining([['pnpm', 'test:packages']]))
  git('checkout', '--', 'tools/inventories/gh-axi.json')
  write('tsconfig.json', '{"compilerOptions":{}}\n')
  expect(plan()).toMatchObject({
    mode: 'full',
    packages: { run: true, matched: ['tsconfig.json'] },
    checks: expect.arrayContaining([['pnpm', 'test:packages']]),
  })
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
  expect(plan('--base', 'missing-revision')).toMatchObject({
    mode: 'full',
    base: null,
    reasons: ['missing or ambiguous ancestor base'],
    packages: { run: true, reason: 'missing or ambiguous ancestor base; running pnpm test:packages' },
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
  const result = plan('--full')
  expect(result).toMatchObject({
    mode: 'full',
    reasons: ['explicit full suite'],
    packages: { run: true, reason: 'explicit full suite; running pnpm test:packages' },
    containers: { run: true, reason: 'explicit full suite; running pnpm test:containers' },
    tests: expect.arrayContaining(['src/server/unrelated.test.ts']),
    checks: expect.arrayContaining([
      ['pnpm', 'exec', 'vitest', 'run'],
      ['pnpm', 'test:packages'],
      ['pnpm', 'test:browser'],
      ['pnpm', 'test:containers'],
    ]),
  })
  expect(result.tests).not.toContain('test/npm-package.test.ts')
  expect(result.tests).not.toContain('test/client-package.test.ts')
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
  write('package.json', '{"scripts":{"lint":"node scripts/handshake.mjs lint-started vitest-started","test:packages":"node -e \\"\\"","test:browser":"node -e \\"\\"","test:containers":"node -e \\"\\""}}\n')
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
    owners: ['test/admin-client-assets.test.ts', 'test/cli.test.ts', 'test/integration/api.test.ts', 'test/release-workflow.test.ts'],
    excluded: 'test/integration/shodan-reads.test.ts',
    packages: true,
    containers: true,
    extraCheck: ['pnpm', 'test:containers'],
  },
  {
    path: 'scripts/build-admin-client.mjs',
    owners: ['test/admin-client-assets.test.ts', 'test/integration/admin-tools.test.ts', 'test/integration/api.test.ts'],
    excluded: 'test/integration/shodan-reads.test.ts',
    packages: false,
    containers: true,
    extraCheck: ['pnpm', 'test:containers'],
  },
  {
    path: 'scripts/build-cli.mjs',
    owners: ['src/cli/session.test.ts', 'test/cli.test.ts'],
    excluded: 'test/integration/shodan-reads.test.ts',
    packages: true,
    containers: true,
    extraCheck: ['pnpm', 'test:containers'],
  },
  {
    path: 'scripts/build-npm.mjs',
    owners: [],
    excluded: 'test/integration/shodan-reads.test.ts',
    packages: true,
    containers: true,
    extraCheck: ['pnpm', 'test:packages'],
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
])('seeded change to $path selects its owning tests and container disposition', ({ path, owners, excluded, packages, containers, extraCheck }) => {
  write(path, 'export const changed = true\n')
  const result = plan()
  expect(result.mode).toBe('affected')
  if (owners.length) expect(result.tests).toEqual(expect.arrayContaining(owners))
  expect(result.tests).not.toContain(excluded)
  expect(result.tests).not.toContain('test/npm-package.test.ts')
  expect(result.tests).not.toContain('test/client-package.test.ts')
  if (packages !== undefined) {
    expect(result.packages.run).toBe(packages)
    if (packages) expect(result.checks).toEqual(expect.arrayContaining([['pnpm', 'test:packages']]))
    else expect(result.checks).not.toEqual(expect.arrayContaining([['pnpm', 'test:packages']]))
  }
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
  git('checkout', '--', 'test/fake-service/browser-auth.mjs')
  write('test/browser/harness.mjs', 'export {}\n')
  git('add', 'test/browser/harness.mjs')
  git('-c', 'user.name=Synthetic Developer', '-c', 'user.email=developer@example.test',
    '-c', 'commit.gpgsign=false', 'commit', '--quiet', '-m', 'Browser harness fixture')
  git('update-ref', 'refs/remotes/origin/main', 'HEAD')
  git('rm', '--quiet', 'test/browser/harness.mjs')
  expect(plan()).toMatchObject({
    mode: 'full',
    checks: expect.arrayContaining([['pnpm', 'test:browser']]),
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
      'test:packages': 'node scripts/fake-packages.mjs',
      'test:browser': 'node scripts/fake-browser.mjs',
      'test:containers': 'node scripts/fake-containers.mjs',
    },
  }) + '\n')
  write('scripts/upstream-inventory.mjs', '')
  write('scripts/mg-headless-schema.ts', '')
  write('scripts/fake-packages.mjs', "import { writeFileSync } from 'node:fs'; writeFileSync('packages-ran', 'ok')\n")
  write('scripts/fake-browser.mjs', "import { writeFileSync } from 'node:fs'; writeFileSync('browser-ran', 'ok')\n")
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
  expect(skipped.stdout).toContain('no packaging inputs changed; skipping pnpm test:packages')
  expect(existsSync(join(directory, 'packages-ran'))).toBe(false)
  expect(existsSync(join(directory, 'browser-ran'))).toBe(false)
  expect(existsSync(join(directory, 'containers-ran'))).toBe(false)

  const preRelease = runGate('--full', '--fresh')
  expect(preRelease.status, preRelease.stdout + preRelease.stderr).toBe(0)
  expect(readFileSync(join(directory, 'packages-ran'), 'utf8')).toBe('ok')
  expect(readFileSync(join(directory, 'browser-ran'), 'utf8')).toBe('ok')
  expect(readFileSync(join(directory, 'containers-ran'), 'utf8')).toBe('ok')
  rmSync(join(directory, 'packages-ran'))
  rmSync(join(directory, 'browser-ran'))
  rmSync(join(directory, 'containers-ran'))

  git('checkout', '--', 'test/release-workflow.test.ts')
  write('README.md', '# Packaging path change\n')
  const packaging = runGate('--fresh')
  expect(packaging.status, packaging.stdout + packaging.stderr).toBe(0)
  expect(packaging.stdout).toContain('packaging inputs changed: README.md')
  expect(readFileSync(join(directory, 'packages-ran'), 'utf8')).toBe('ok')
  expect(existsSync(join(directory, 'browser-ran'))).toBe(false)
  expect(existsSync(join(directory, 'containers-ran'))).toBe(false)
  rmSync(join(directory, 'packages-ran'))
  git('checkout', '--', 'README.md')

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
