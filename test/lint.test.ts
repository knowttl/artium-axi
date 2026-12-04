import { spawnSync } from 'node:child_process'
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { afterEach, beforeEach, expect, test } from 'vitest'

let directory: string

function write(path: string, text: string) {
  writeFileSync(join(directory, path), text)
}

beforeEach(() => {
  directory = mkdtempSync(join(tmpdir(), 'artium-lint-'))
  mkdirSync(join(directory, 'scripts'))
  copyFileSync(resolve('scripts/lint.ts'), join(directory, 'scripts/lint.ts'))
  symlinkSync(resolve('node_modules'), join(directory, 'node_modules'), 'dir')
  for (const name of ['tls-policy', 'flaky-test-patterns', 'scoped-pins', 'axi-check']) write(`scripts/${name}.ts`, 'export {}\n')
  for (const name of ['', '.scripts', '.axi-check', '.client']) {
    write(`tsconfig${name}.json`, '{"compilerOptions":{"noEmit":true,"strict":true,"types":[],"skipLibCheck":true},"include":["src/**/*.ts"]}\n')
  }
  mkdirSync(join(directory, 'src'))
  write('src/value.ts', 'export const value: number = 1\n')
})

afterEach(() => rmSync(directory, { recursive: true, force: true }))

function lint() {
  return spawnSync(process.execPath, ['scripts/lint.ts'], { cwd: directory, encoding: 'utf8' })
}

test('a clean tree passes every check', () => {
  const result = lint()
  expect(result.status, result.stderr).toBe(0)
  expect(result.stderr.match(/lint: ok /g)).toHaveLength(8)
})

test('a type error and a failing script check both fail lint with their diagnostics while the other checks still report', () => {
  write('tsconfig.client.json', '{"compilerOptions":{"noEmit":true,"strict":true,"types":[],"skipLibCheck":true},"include":["client/**/*.ts"]}\n')
  mkdirSync(join(directory, 'client'))
  write('client/broken.ts', "export const broken: number = 'text'\n")
  write('scripts/scoped-pins.ts', 'process.exit(5)\n')
  const result = lint()
  expect(result.status).toBe(1)
  expect(result.stderr).toContain('lint: FAILED tsc -p tsconfig.client.json')
  expect(result.stderr).toContain("client/broken.ts(1,14): error TS2322: Type 'string' is not assignable to type 'number'")
  expect(result.stderr).toContain('lint: FAILED scripts/scoped-pins.ts')
  expect(result.stderr.match(/lint: ok /g)).toHaveLength(6)

  const spawnError = spawnSync(
    process.execPath,
    [
      '--input-type=module',
      '-e',
      'const { run } = await import(process.argv[1]); const outcome = await run(["scripts/scoped-pins.ts"], process.argv[2]); console.log(JSON.stringify(outcome))',
      pathToFileURL(join(directory, 'scripts/lint.ts')).href,
      join(directory, 'missing-node'),
    ],
    { cwd: directory, encoding: 'utf8' },
  )
  expect(spawnError.status, spawnError.stderr).toBe(0)
  expect(spawnError.stderr.match(/lint: FAILED scripts\/scoped-pins\.ts/g)).toHaveLength(1)
  expect(spawnError.stderr).toContain('ENOENT')
  const outcome = JSON.parse(spawnError.stdout.trim()) as { status: number; output: string }
  expect(outcome.status).toBe(1)
  expect(outcome.output).toContain('ENOENT')
})

test('runs at most two checks concurrently', () => {
  rmSync(join(directory, 'node_modules'), { force: true })
  mkdirSync(join(directory, 'node_modules/typescript/bin'), { recursive: true })
  write('node_modules/typescript/package.json', '{"name":"typescript","version":"0.0.0","exports":{"./bin/tsc":"./bin/tsc"}}\n')
  mkdirSync(join(directory, 'active'))
  mkdirSync(join(directory, 'seen'))
  mkdirSync(join(directory, 'done'))
  write('node_modules/typescript/bin/tsc', 'process.exit(0)\n')
  const tracker = (id: string, peer?: string) => `
import { appendFileSync, existsSync, readdirSync, unlinkSync, watch, writeFileSync } from 'node:fs'
const waitFor = (dir, name) => new Promise((resolve, reject) => {
  let done = false
  const finish = () => {
    if (done) return
    done = true
    clearTimeout(timer)
    watcher.close()
    resolve()
  }
  const watcher = watch(dir, () => {
    if (existsSync(dir + '/' + name)) finish()
  })
  const timer = setTimeout(() => {
    if (done) return
    done = true
    watcher.close()
    reject(new Error('Timed out waiting for ' + dir + '/' + name))
  }, 10_000)
  if (existsSync(dir + '/' + name)) finish()
})
const marker = 'active/${id}'
writeFileSync(marker, '')
${peer ? `writeFileSync('seen/${id}', '')\nawait waitFor('seen', '${peer}')\n` : ''}appendFileSync('concurrency.log', String(readdirSync('active').length) + '\\n')
${peer ? `writeFileSync('done/${id}', '')\nawait waitFor('done', '${peer}')\n` : ''}unlinkSync(marker)
`
  write('scripts/tls-policy.ts', tracker('1', '2'))
  write('scripts/flaky-test-patterns.ts', tracker('2', '1'))
  write('scripts/scoped-pins.ts', tracker('3'))
  const result = lint()
  expect(result.status, result.stderr).toBe(0)
  const lines = result.stderr.trim().split('\n')
  let activeTsc = 0
  let maxActiveTsc = 0
  let tscStarted = 0
  let lastTscDone = -1
  let firstScriptStart = -1
  for (const [index, line] of lines.entries()) {
    if (line.startsWith('lint: start tsc')) {
      tscStarted++
      activeTsc++
      maxActiveTsc = Math.max(maxActiveTsc, activeTsc)
    } else if (line.startsWith('lint: ok tsc') || line.startsWith('lint: FAILED tsc')) {
      activeTsc--
      lastTscDone = index
    } else if (line.startsWith('lint: start ') && firstScriptStart === -1) {
      firstScriptStart = index
    }
  }
  expect(tscStarted).toBe(4)
  expect(maxActiveTsc).toBe(1)
  expect(lastTscDone).toBeGreaterThan(-1)
  expect(firstScriptStart).toBeGreaterThan(lastTscDone)
  const counts = readFileSync(join(directory, 'concurrency.log'), 'utf8').trim().split('\n').map(Number)
  expect(counts).toHaveLength(3)
  expect(Math.max(...counts)).toBe(2)
})

test('incremental build info persists per project and reports a seeded type error after a warm run', () => {
  const warm = lint()
  expect(warm.status, warm.stderr).toBe(0)
  for (const name of ['tsconfig', 'tsconfig.scripts', 'tsconfig.axi-check', 'tsconfig.client']) {
    expect(existsSync(join(directory, `.tmp-lint/${name}.tsbuildinfo`))).toBe(true)
  }
  write('src/value.ts', "export const value: number = 'broken'\n")
  const failed = lint()
  expect(failed.status).toBe(1)
  expect(failed.stderr).toContain("src/value.ts(1,14): error TS2322: Type 'string' is not assignable to type 'number'")
  write('src/value.ts', 'export const value: number = 1\n')
  const recovered = lint()
  expect(recovered.status, recovered.stderr).toBe(0)
})
