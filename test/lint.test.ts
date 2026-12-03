import { spawnSync } from 'node:child_process'
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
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
})

test('runs type checks one at a time and at most two script checks concurrently', () => {
  rmSync(join(directory, 'node_modules'), { force: true })
  mkdirSync(join(directory, 'node_modules/typescript/bin'), { recursive: true })
  write('node_modules/typescript/package.json', '{"name":"typescript","version":"0.0.0","exports":{"./bin/tsc":"./bin/tsc"}}\n')
  mkdirSync(join(directory, 'active-tsc'))
  mkdirSync(join(directory, 'active'))
  mkdirSync(join(directory, 'seen'))
  mkdirSync(join(directory, 'done'))
  write('node_modules/typescript/bin/tsc', `import { appendFileSync, readdirSync, unlinkSync, writeFileSync } from 'node:fs'
const id = process.argv.slice(2).join('_').replace(/[^a-z0-9]/gi, '_') || 'default'
const marker = 'active-tsc/' + id
writeFileSync(marker, '')
appendFileSync('tsc-concurrency.log', String(readdirSync('active-tsc').length) + '\\n')
appendFileSync('order.log', 'tsc-start:' + id + '\\n')
await new Promise(done => setTimeout(done, 25))
appendFileSync('order.log', 'tsc-end:' + id + '\\n')
unlinkSync(marker)
`)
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
appendFileSync('order.log', 'script-start:${id}\\n')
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
  const tscCounts = readFileSync(join(directory, 'tsc-concurrency.log'), 'utf8').trim().split('\n').map(Number)
  expect(tscCounts).toHaveLength(4)
  expect(Math.max(...tscCounts)).toBe(1)
  const counts = readFileSync(join(directory, 'concurrency.log'), 'utf8').trim().split('\n').map(Number)
  expect(counts).toHaveLength(3)
  expect(Math.max(...counts)).toBe(2)
  const order = readFileSync(join(directory, 'order.log'), 'utf8').trim().split('\n')
  const lastTscEnd = order.reduce((last, line, index) => line.startsWith('tsc-end:') ? index : last, -1)
  const firstScriptStart = order.findIndex(line => line.startsWith('script-start:'))
  expect(lastTscEnd).toBeGreaterThan(-1)
  expect(firstScriptStart).toBeGreaterThan(lastTscEnd)
})
