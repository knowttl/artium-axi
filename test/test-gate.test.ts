import { spawnSync } from 'node:child_process'
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync, unlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { decode } from '@toon-format/toon'
import { afterEach, beforeEach, expect, test } from 'vitest'

let directory: string
let records: string
let base: string
const selector = resolve('scripts/test-gate.ts')

function write(path: string, text: string) {
  mkdirSync(dirname(join(directory, path)), { recursive: true })
  writeFileSync(join(directory, path), text)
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
    tests: string[]; checks: string[][]; inputSha256: string; reasons: string[] }
}

beforeEach(() => {
  directory = mkdtempSync(join(tmpdir(), 'artium-gate-'))
  records = mkdtempSync(join(tmpdir(), 'artium-gate-records-'))
  process.env.ARTIUM_AXI_GATE_RECORDS = records
  write('.gitignore', 'node_modules\n')
  write('scripts/errors-reference.ts', "import { writeFileSync } from 'node:fs'; writeFileSync('checked', 'reference current')\n")
  copyFileSync(selector, join(directory, 'scripts/test-gate.ts'))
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
  write('test/plugin-security-contract.test.ts', 'export {}\n')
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
  write('skill/artium-axi/SKILL.md', '# Runtime skill\n')
  git('init', '--quiet')
  git('add', '.')
  git('-c', 'user.name=Synthetic Developer', '-c', 'user.email=developer@example.test',
    '-c', 'commit.gpgsign=false', 'commit', '--quiet', '-m', 'Fixture baseline')
  base = git('rev-parse', 'HEAD')
  git('update-ref', 'refs/remotes/origin/main', base)
})

afterEach(() => {
  delete process.env.ARTIUM_AXI_GATE_RECORDS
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
    'src/server/dynamic.test.ts', 'src/server/feature.test.ts', 'test/cli.test.ts',
    'test/integration/ado-auth.test.ts', 'test/integration/api.test.ts', 'test/integration/audit.test.ts',
    'test/integration/audited-run.test.ts', 'test/integration/cli-auth.test.ts',
    'test/integration/published-credentials.test.ts', 'test/integration/rotation.test.ts',
    'test/integration/tool-skills.test.ts', 'test/integration/transfers.test.ts', 'test/integration/trusted-ca.test.ts',
    'test/plugin-security-contract.test.ts',
  ] })
})

test('adapter changes select only that adapter owner tests beside dependents and journeys', () => {
  write('src/server/adapters/awx.ts', 'export const awx = 2\n')
  const { tests } = plan()
  expect(tests).toEqual(expect.arrayContaining(['test/integration/awx-flags.test.ts', 'test/integration/awx-tokens.test.ts',
    'test/integration/api.test.ts', 'test/cli.test.ts']))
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

test.each(['src/server/app.ts', 'src/server/adapters/types.ts', 'pnpm-lock.yaml', 'tools/inventories/example.json',
  'test/fixtures/input.json', 'unowned.txt',
  '.github/workflows/release.yml', 'package.json', 'scripts/build-cli.mjs'])(
  '%s requires the full suite', path => {
    write(path, '{"changed":true}\n')
    expect(plan()).toMatchObject({ mode: 'full', checks: [
      ['node', 'scripts/errors-reference.ts'], ['node', 'scripts/upstream-inventory.mjs'],
      ['node', 'scripts/mg-headless-schema.ts'], ['pnpm', 'lint'], ['pnpm', 'exec', 'vitest', 'run'],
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

test('deleted runtime input falls back instead of losing old graph edges', () => {
  unlinkSync(join(directory, 'src/server/feature.ts'))
  expect(plan()).toMatchObject({ mode: 'full', reasons: ['deleted runtime input: src/server/feature.ts'] })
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
  ['src/server/admin/render-page.tsx', ['test/integration/api.test.ts', 'test/cli.test.ts']],
])('%s selects the admin interface owners without the full suite', (path, owners) => {
  write(path, 'export const changed = true\n')
  const { mode, tests } = plan()
  expect(mode).toBe('affected')
  expect(tests).toEqual(expect.arrayContaining(owners))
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

test.each(['test/browser/admin-shell.ts', 'test/browser/harness.d.mts'])('%s runs the browser runner without the vitest suite', path => {
  write(path, 'export {}\n')
  expect(plan()).toMatchObject({ mode: 'affected', tests: [], checks: [
    ['node', 'scripts/errors-reference.ts'], ['node', 'scripts/upstream-inventory.mjs'],
    ['node', 'scripts/mg-headless-schema.ts'], ['pnpm', 'lint'], ['pnpm', 'test:browser'],
  ] })
})

test.each([['.no-mistakes.yaml', 'changed\n'], ['.gitignore', 'node_modules\nbuild\n']])('%s changes need no runtime check', (path, content) => {
  write(path, content)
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
  write('package.json', '{"scripts":{"lint":"node scripts/handshake.mjs lint-started vitest-started"}}\n')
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
