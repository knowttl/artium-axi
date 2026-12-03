import { spawn } from 'node:child_process'
import { copyFileSync, cpSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { afterEach, expect, test } from 'vitest'
import { ensureAdminClient } from './fixtures/admin-client.js'
import { ensureClientInputs } from './fixtures/client-inputs.js'
import { withFixtureLock } from './fixtures/fixture-cache.js'
import { ensureServerBundle } from './fixtures/server-bundle.js'

const created: string[] = []

function makeRoot(prefix: string) {
  const root = mkdtempSync(join(tmpdir(), prefix))
  created.push(root)
  return root
}

afterEach(() => {
  while (created.length) rmSync(created.pop()!, { recursive: true, force: true })
})

test('admin-client cache tracks transitive deps, reuses warm output, ignores unrelated edits, and rebuilds on input, tsconfig, theme JS, or Node version changes', () => {
  const root = makeRoot('artium-cache-admin-')
  mkdirSync(join(root, 'scripts'), { recursive: true })
  mkdirSync(join(root, 'src/server/admin'), { recursive: true })
  mkdirSync(join(root, 'node_modules/@astryxdesign'), { recursive: true })
  copyFileSync(resolve('package.json'), join(root, 'package.json'))
  copyFileSync(resolve('pnpm-lock.yaml'), join(root, 'pnpm-lock.yaml'))
  copyFileSync(resolve('tsconfig.json'), join(root, 'tsconfig.json'))
  copyFileSync(resolve('scripts/build-admin-client.mjs'), join(root, 'scripts/build-admin-client.mjs'))
  for (const entry of readdirSync(resolve('node_modules'))) {
    if (entry === '@astryxdesign') continue
    symlinkSync(resolve('node_modules', entry), join(root, 'node_modules', entry))
  }
  symlinkSync(resolve('node_modules/@astryxdesign/core'), join(root, 'node_modules/@astryxdesign/core'), 'dir')
  const themeRealDir = realpathSync(resolve('node_modules/@astryxdesign/theme-neutral'))
  cpSync(themeRealDir, join(root, 'node_modules/@astryxdesign/theme-neutral'), { recursive: true })
  symlinkSync(dirname(dirname(themeRealDir)), join(root, 'node_modules/@astryxdesign/theme-neutral/node_modules'), 'dir')
  cpSync(resolve('src/client'), join(root, 'src/client'), { recursive: true })
  cpSync(resolve('src/views'), join(root, 'src/views'), { recursive: true })
  symlinkSync(resolve('src/shared'), join(root, 'src/shared'), 'dir')
  cpSync(resolve('src/server/admin/design'), join(root, 'src/server/admin/design'), { recursive: true })

  const cold = ensureAdminClient({ root })
  expect(cold.rebuilt).toBe(true)

  const evidencePath = join(root, '.tmp-fixture-cache/admin-client.evidence.json')
  const coldEvidence = JSON.parse(readFileSync(evidencePath, 'utf8')) as {
    inputPaths: string[]
    inputs: { inputs: string; node: string }
    output: string
  }
  expect(coldEvidence.inputPaths.some(path => path.includes('/scheduler/'))).toBe(true)
  expect(coldEvidence.inputPaths.some(path => path.endsWith('/scheduler/package.json'))).toBe(true)

  const warm = ensureAdminClient({ root })
  expect(warm.rebuilt).toBe(false)

  mkdirSync(join(root, 'src/cli'), { recursive: true })
  writeFileSync(join(root, 'src/cli/unrelated.ts'), 'export const unrelated = 1\n')
  expect(ensureAdminClient({ root }).rebuilt).toBe(false)

  const tokensPath = join(root, 'src/server/admin/design/tokens.css')
  writeFileSync(tokensPath, `${readFileSync(tokensPath, 'utf8')}\n:root { --fixture-cache-marker: 1; }\n`)
  const rebuiltCss = ensureAdminClient({ root })
  expect(rebuiltCss.rebuilt).toBe(true)
  expect(readFileSync(join(rebuiltCss.directory, 'astryx.css'), 'utf8')).toContain('--fixture-cache-marker: 1')

  const themeBuiltJs = join(root, 'node_modules/@astryxdesign/theme-neutral/dist/neutral.js')
  writeFileSync(themeBuiltJs, `${readFileSync(themeBuiltJs, 'utf8')}\nexport const themeJsMarker = "theme-js-cache-marker";\n`)
  expect(ensureAdminClient({ root }).rebuilt).toBe(true)

  const tsconfigPath = join(root, 'tsconfig.json')
  writeFileSync(tsconfigPath, `${readFileSync(tsconfigPath, 'utf8')}\n`)
  expect(ensureAdminClient({ root }).rebuilt).toBe(true)

  const evidence = JSON.parse(readFileSync(evidencePath, 'utf8')) as { inputs: { inputs: string; node: string }; output: string }
  evidence.inputs.node = 'v0.0.0'
  writeFileSync(evidencePath, JSON.stringify(evidence))
  expect(ensureAdminClient({ root }).rebuilt).toBe(true)
})

test('client-inputs cache reuses warm output, ignores unrelated edits, and rebuilds on input, tsconfig, or Node version changes', () => {
  const root = makeRoot('artium-cache-client-')
  mkdirSync(join(root, 'src/server/runner'), { recursive: true })
  copyFileSync(resolve('package.json'), join(root, 'package.json'))
  copyFileSync(resolve('pnpm-lock.yaml'), join(root, 'pnpm-lock.yaml'))
  copyFileSync(resolve('tsconfig.json'), join(root, 'tsconfig.json'))
  copyFileSync(resolve('README.md'), join(root, 'README.md'))
  copyFileSync(resolve('LICENSE'), join(root, 'LICENSE'))
  symlinkSync(resolve('node_modules'), join(root, 'node_modules'), 'dir')
  symlinkSync(resolve('scripts'), join(root, 'scripts'), 'dir')
  symlinkSync(resolve('tools'), join(root, 'tools'), 'dir')
  symlinkSync(resolve('src/cli'), join(root, 'src/cli'), 'dir')
  symlinkSync(resolve('src/shared'), join(root, 'src/shared'), 'dir')
  symlinkSync(resolve('src/server/config.ts'), join(root, 'src/server/config.ts'))
  symlinkSync(resolve('src/server/runner/scan.ts'), join(root, 'src/server/runner/scan.ts'))
  cpSync(resolve('skill'), join(root, 'skill'), { recursive: true })

  const cold = ensureClientInputs({ root })
  expect(cold.rebuilt).toBe(true)

  const warm = ensureClientInputs({ root })
  expect(warm.rebuilt).toBe(false)

  mkdirSync(join(root, 'src/views'), { recursive: true })
  writeFileSync(join(root, 'src/views/unrelated.tsx'), 'export const unrelated = 1\n')
  expect(ensureClientInputs({ root }).rebuilt).toBe(false)

  writeFileSync(join(root, 'README.md'), `${readFileSync(join(root, 'README.md'), 'utf8')}\nfixture-cache-marker\n`)
  expect(ensureClientInputs({ root }).rebuilt).toBe(true)

  const tsconfigPath = join(root, 'tsconfig.json')
  writeFileSync(tsconfigPath, `${readFileSync(tsconfigPath, 'utf8')}\n`)
  expect(ensureClientInputs({ root }).rebuilt).toBe(true)

  const evidencePath = join(root, '.tmp-fixture-cache/client-inputs.evidence.json')
  const evidence = JSON.parse(readFileSync(evidencePath, 'utf8')) as { inputs: { inputs: string; node: string }; output: string }
  evidence.inputs.node = 'v0.0.0'
  writeFileSync(evidencePath, JSON.stringify(evidence))
  expect(ensureClientInputs({ root }).rebuilt).toBe(true)
})

test('server-bundle cache reuses warm output, ignores unrelated edits, and rebuilds on input, package manifest, tsconfig, or Node version changes', () => {
  const root = makeRoot('artium-cache-server-')
  mkdirSync(join(root, 'scripts'), { recursive: true })
  mkdirSync(join(root, 'src/server/admin'), { recursive: true })
  mkdirSync(join(root, 'src/server/store/migrations'), { recursive: true })
  mkdirSync(join(root, 'node_modules/synthetic-pkg'), { recursive: true })
  copyFileSync(resolve('package.json'), join(root, 'package.json'))
  copyFileSync(resolve('pnpm-lock.yaml'), join(root, 'pnpm-lock.yaml'))
  copyFileSync(resolve('tsconfig.json'), join(root, 'tsconfig.json'))
  copyFileSync(resolve('scripts/build-admin-client.mjs'), join(root, 'scripts/build-admin-client.mjs'))
  for (const entry of readdirSync(resolve('node_modules'))) {
    symlinkSync(resolve('node_modules', entry), join(root, 'node_modules', entry))
  }
  symlinkSync(resolve('tools'), join(root, 'tools'), 'dir')
  cpSync(resolve('src/client'), join(root, 'src/client'), { recursive: true })
  cpSync(resolve('src/views'), join(root, 'src/views'), { recursive: true })
  symlinkSync(resolve('src/shared'), join(root, 'src/shared'), 'dir')
  symlinkSync(resolve('src/server/admin/design'), join(root, 'src/server/admin/design'), 'dir')
  writeFileSync(join(root, 'node_modules/synthetic-pkg/package.json'), JSON.stringify({ name: 'synthetic-pkg', main: './entry-a.js' }))
  writeFileSync(join(root, 'node_modules/synthetic-pkg/entry-a.js'), 'export const pkgEntry = "synthetic-entry-a"\n')
  writeFileSync(join(root, 'node_modules/synthetic-pkg/entry-b.js'), 'export const pkgEntry = "synthetic-entry-b"\n')
  writeFileSync(join(root, 'src/server/config.ts'), 'export const serverDefaults = { host: "127.0.0.1", port: 0 }\n')
  writeFileSync(join(root, 'src/server/main.ts'), 'import { pkgEntry } from "synthetic-pkg"; export const marker = "initial-bundle-marker:" + pkgEntry\n')

  const cold = ensureServerBundle({ root })
  expect(cold.rebuilt).toBe(true)
  expect(readFileSync(cold.bundle, 'utf8')).toContain('synthetic-entry-a')

  const warm = ensureServerBundle({ root })
  expect(warm.rebuilt).toBe(false)

  mkdirSync(join(root, 'src/cli'), { recursive: true })
  writeFileSync(join(root, 'src/cli/unrelated.ts'), 'export const unrelated = 1\n')
  expect(ensureServerBundle({ root }).rebuilt).toBe(false)

  writeFileSync(join(root, 'node_modules/synthetic-pkg/package.json'), JSON.stringify({ name: 'synthetic-pkg', main: './entry-b.js' }))
  const manifestRebuilt = ensureServerBundle({ root })
  expect(manifestRebuilt.rebuilt).toBe(true)
  expect(readFileSync(manifestRebuilt.bundle, 'utf8')).toContain('synthetic-entry-b')

  writeFileSync(join(root, 'src/server/main.ts'), 'import { pkgEntry } from "synthetic-pkg"; export const marker = "updated-bundle-marker:" + pkgEntry\n')
  const rebuilt = ensureServerBundle({ root })
  expect(rebuilt.rebuilt).toBe(true)
  expect(readFileSync(rebuilt.bundle, 'utf8')).toContain('updated-bundle-marker')

  const tsconfigPath = join(root, 'tsconfig.json')
  writeFileSync(tsconfigPath, `${readFileSync(tsconfigPath, 'utf8')}\n`)
  expect(ensureServerBundle({ root }).rebuilt).toBe(true)

  const evidencePath = join(root, '.tmp-fixture-cache/server-bundle.evidence.json')
  const evidence = JSON.parse(readFileSync(evidencePath, 'utf8')) as { inputs: { inputs: string; node: string }; output: string }
  evidence.inputs.node = 'v0.0.0'
  writeFileSync(evidencePath, JSON.stringify(evidence))
  expect(ensureServerBundle({ root }).rebuilt).toBe(true)
})

test('withFixtureLock preserves mutual exclusion across concurrent workers and recovers immediately after SIGKILL', async () => {
  const root = makeRoot('artium-cache-lock-')
  const lockPath = join(root, 'fixture.lock.sqlite')
  const activePath = join(root, 'active.marker')
  const logPath = join(root, 'events.log')

  const holderScript = join(root, 'holder.ts')
  writeFileSync(holderScript, `
import { withFixtureLock } from ${JSON.stringify(resolve('test/fixtures/fixture-cache.ts'))}
withFixtureLock(process.argv[2], () => {
  process.stdout.write('locked\\n')
  const buffer = new Int32Array(new SharedArrayBuffer(4))
  Atomics.wait(buffer, 0, 0, 30000)
})
`)
  const holder = spawn(process.execPath, [holderScript, lockPath], { stdio: ['ignore', 'pipe', 'pipe'] })
  await new Promise<void>((resolvePromise, rejectPromise) => {
    let stdout = ''
    holder.stdout.on('data', chunk => {
      stdout += String(chunk)
      if (stdout.includes('locked\n')) resolvePromise()
    })
    holder.on('error', rejectPromise)
    holder.on('close', code => rejectPromise(new Error(`holder exited early with ${code}`)))
  })
  const holderExited = new Promise<void>(resolvePromise => holder.on('close', () => resolvePromise()))
  holder.kill('SIGKILL')
  await holderExited

  const workerScript = join(root, 'worker.ts')
  writeFileSync(workerScript, `
import { appendFileSync, existsSync, unlinkSync, writeFileSync } from 'node:fs'
import { withFixtureLock } from ${JSON.stringify(resolve('test/fixtures/fixture-cache.ts'))}
const [lockPath, activePath, logPath, id] = process.argv.slice(2)
withFixtureLock(lockPath, () => {
  if (existsSync(activePath)) throw new Error('Overlap detected for ' + id)
  writeFileSync(activePath, id)
  appendFileSync(logPath, 'enter:' + id + '\\n')
  const buffer = new Int32Array(new SharedArrayBuffer(4))
  Atomics.wait(buffer, 0, 0, 100)
  appendFileSync(logPath, 'exit:' + id + '\\n')
  unlinkSync(activePath)
})
`)

  const runWorker = (id: string) => new Promise<void>((resolvePromise, rejectPromise) => {
    const child = spawn(process.execPath, [workerScript, lockPath, activePath, logPath, id], { stdio: 'pipe' })
    const stderr: Buffer[] = []
    child.stderr.on('data', chunk => stderr.push(chunk))
    child.on('error', rejectPromise)
    child.on('close', code => code === 0 ? resolvePromise() : rejectPromise(new Error(`worker ${id} exited ${code}: ${Buffer.concat(stderr).toString('utf8')}`)))
  })

  await Promise.all([runWorker('a'), runWorker('b'), runWorker('c')])
  const lines = readFileSync(logPath, 'utf8').trim().split('\n')
  expect(lines).toHaveLength(6)
  for (let index = 0; index < lines.length; index += 2) {
    const entered = lines[index].replace(/^enter:/, '')
    expect(lines[index]).toBe(`enter:${entered}`)
    expect(lines[index + 1]).toBe(`exit:${entered}`)
  }
  expect(withFixtureLock(lockPath, () => 'ok')).toBe('ok')
})
