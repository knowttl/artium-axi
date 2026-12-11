import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { chmod, mkdtemp, readdir, readFile, rm, stat, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join, relative } from 'node:path'
import { afterEach, beforeEach, expect, test } from 'vitest'
import { Runner } from './runner.js'

type CacheEntry = { path: string, type: 'dir' | 'file', mode: number, size?: number, sha256?: string }

async function snapshotTree(root: string, current = root): Promise<CacheEntry[]> {
  const entries = (await readdir(current, { withFileTypes: true })).sort((a, b) => a.name.localeCompare(b.name))
  const result: CacheEntry[] = []
  for (const entry of entries) {
    const full = join(current, entry.name)
    const info = await stat(full)
    if (entry.isDirectory()) {
      result.push({ path: relative(root, full), type: 'dir', mode: info.mode & 0o777 })
      result.push(...await snapshotTree(root, full))
    } else {
      const bytes = await readFile(full)
      result.push({
        path: relative(root, full),
        type: 'file',
        mode: info.mode & 0o777,
        size: info.size,
        sha256: createHash('sha256').update(bytes).digest('hex'),
      })
    }
  }
  return result
}

async function lockReadOnly(directory: string): Promise<void> {
  for (const entry of await readdir(directory, { withFileTypes: true })) {
    const full = join(directory, entry.name)
    if (entry.isDirectory()) await lockReadOnly(full)
    else await chmod(full, 0o444)
  }
  await chmod(directory, 0o555)
}

async function unlockTree(directory: string): Promise<void> {
  await chmod(directory, 0o700)
  for (const entry of await readdir(directory, { withFileTypes: true })) {
    const full = join(directory, entry.name)
    if (entry.isDirectory()) await unlockTree(full)
    else await chmod(full, 0o600)
  }
}

let workspace: string
let cacheDir: string
let runner: Runner | undefined

beforeEach(async () => {
  workspace = await mkdtemp(join(tmpdir(), 'artium-compile-cache-test-'))
  cacheDir = join(workspace, 'compile-cache')
})

afterEach(async () => {
  await runner?.shutdown()
  runner = undefined
  try { await unlockTree(cacheDir) } catch { /* Cache directory may not have been created. */ }
  await rm(workspace, { recursive: true, force: true })
})

test('Runner passes a read-only 0555/0444 NODE_COMPILE_CACHE with zero writes and zero stderr', async () => {
  const warmed = join(workspace, 'warmed.mjs')
  const uncached = join(workspace, 'uncached.mjs')
  await writeFile(warmed, `
    const total = Array.from({ length: 64 }, (_, index) => index).reduce((sum, value) => sum + value, 0)
    console.log(JSON.stringify({ total, cache: process.env.NODE_COMPILE_CACHE }))
  `)
  await writeFile(uncached, `
    console.log(JSON.stringify({ uncached: true, cache: process.env.NODE_COMPILE_CACHE }))
  `)

  execFileSync(process.execPath, [warmed], {
    env: { ...process.env, NODE_COMPILE_CACHE: cacheDir },
    stdio: 'pipe',
  })
  await lockReadOnly(cacheDir)
  const before = await snapshotTree(cacheDir)
  expect(before.some(entry => entry.type === 'file')).toBe(true)
  expect((await stat(cacheDir)).mode & 0o777).toBe(0o555)
  for (const entry of before) {
    expect(entry.mode).toBe(entry.type === 'dir' ? 0o555 : 0o444)
  }

  runner = await Runner.create(join(workspace, 'calls'), undefined, cacheDir)

  const hit = await runner.run('synthetic-user', process.execPath, [warmed], {}, [])
  expect(hit.exitCode).toBe(0)
  expect(hit.stderr).toBe('')
  expect(JSON.parse(hit.stdout)).toEqual({ total: 2016, cache: cacheDir })

  const miss = await runner.run('synthetic-user', process.execPath, [uncached], {}, [])
  expect(miss.exitCode).toBe(0)
  expect(miss.stderr).toBe('')
  expect(JSON.parse(miss.stdout)).toEqual({ uncached: true, cache: cacheDir })

  const verified = await runner.run('synthetic-user', process.execPath, [warmed], { NODE_DEBUG_NATIVE: 'compile_cache' }, [])
  expect(verified.exitCode).toBe(0)
  expect(verified.stderr).toContain('was accepted')

  expect(await snapshotTree(cacheDir)).toEqual(before)
})

test('Runner omits NODE_COMPILE_CACHE when the configured cache directory is absent', async () => {
  runner = await Runner.create(join(workspace, 'calls'), undefined, join(workspace, 'missing-cache'))
  const result = await runner.run(
    'synthetic-user',
    process.execPath,
    ['-e', 'console.log(JSON.stringify({ present: "NODE_COMPILE_CACHE" in process.env }))'],
    {},
    [],
  )
  expect(result.exitCode).toBe(0)
  expect(result.stderr).toBe('')
  expect(JSON.parse(result.stdout)).toEqual({ present: false })
})
