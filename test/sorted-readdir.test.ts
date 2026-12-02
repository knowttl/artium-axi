import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { afterEach, expect, test } from 'vitest'

const directories: string[] = []

function makeTempDir(prefix: string) {
  const directory = mkdtempSync(join(tmpdir(), prefix))
  directories.push(directory)
  return directory
}

afterEach(() => {
  while (directories.length) rmSync(directories.pop()!, { recursive: true, force: true })
})

test('sortedReaddirSync and sortedReaddirEntriesSync return identical output under reversed directory order', () => {
  const fixture = makeTempDir('artium-sorted-readdir-')
  mkdirSync(join(fixture, 'sub'))
  writeFileSync(join(fixture, 'zeta.js'), '')
  writeFileSync(join(fixture, 'alpha.js'), '')
  writeFileSync(join(fixture, 'SKILL.md'), '')
  writeFileSync(join(fixture, 'sub', 'beta.js'), '')
  writeFileSync(join(fixture, 'sub', 'aardvark.js'), '')

  const runner = [
    "import fs from 'node:fs'",
    "import { syncBuiltinESMExports } from 'node:module'",
    'const reverse = process.env.REVERSE === "1"',
    'if (reverse) {',
    '  const original = fs.readdirSync',
    '  fs.readdirSync = (...args) => original(...args).reverse()',
    '  syncBuiltinESMExports()',
    '}',
    "const { sortedReaddirSync, sortedReaddirEntriesSync } = await import('./scripts/sorted-readdir.mjs')",
    'const target = process.env.TARGET',
    'const result = {',
    '  flat: sortedReaddirSync(target),',
    '  recursive: sortedReaddirSync(target, { recursive: true }),',
    '  entries: sortedReaddirEntriesSync(target).map(entry => entry.name),',
    '}',
    'process.stdout.write(JSON.stringify(result))',
  ].join('\n')

  const normal = spawnSync(process.execPath, ['--input-type=module', '-e', runner], {
    cwd: resolve('.'),
    env: { ...process.env, TARGET: fixture, REVERSE: '0' },
    encoding: 'utf8',
  })
  const reversed = spawnSync(process.execPath, ['--input-type=module', '-e', runner], {
    cwd: resolve('.'),
    env: { ...process.env, TARGET: fixture, REVERSE: '1' },
    encoding: 'utf8',
  })

  expect(normal.status, normal.stderr).toBe(0)
  expect(reversed.status, reversed.stderr).toBe(0)
  expect(reversed.stdout).toBe(normal.stdout)
  expect(JSON.parse(reversed.stdout)).toEqual({
    flat: ['SKILL.md', 'alpha.js', 'sub', 'zeta.js'],
    recursive: ['SKILL.md', 'alpha.js', 'sub', 'sub/aardvark.js', 'sub/beta.js', 'zeta.js'],
    entries: ['alpha.js', 'SKILL.md', 'sub', 'zeta.js'],
  })
})

test('inventory scripts produce identical output when readdirSync returns reversed directory order', () => {
  const runner = [
    "import fs from 'node:fs'",
    "import { syncBuiltinESMExports } from 'node:module'",
    'const original = fs.readdirSync',
    'fs.readdirSync = (...args) => original(...args).reverse()',
    'syncBuiltinESMExports()',
    "await import('./scripts/gitea-inventory.ts')",
    "await import('./scripts/network-read-inventory.ts')",
  ].join('\n')

  const result = spawnSync(process.execPath, ['--input-type=module', '-e', runner], {
    cwd: resolve('.'),
    encoding: 'utf8',
  })
  expect(result.status, result.stderr).toBe(0)
})

test('sorted-readdir-check fails on seeded unsorted readdir calls and passes on clean inventory scripts', () => {
  const seeded = makeTempDir('artium-sorted-readdir-check-')
  writeFileSync(join(seeded, 'sample-inventory.ts'), [
    "import { readdirSync } from 'node:fs'",
    "import * as fs from 'node:fs'",
    "import { promises as fsp } from 'node:fs'",
    "import { readdir } from 'node:fs/promises'",
    "export const a = readdirSync('.')",
    "export const b = fs.readdirSync('.')",
    "export const c = fs.promises.readdir('.')",
    "export const d = readdir('.')",
    "export const e = fsp.readdir('.')",
  ].join('\n'))

  const failed = spawnSync(process.execPath, ['scripts/sorted-readdir-check.ts', seeded], {
    cwd: resolve('.'),
    encoding: 'utf8',
  })
  expect(failed.status).toBe(1)
  expect(failed.stderr).toContain('sample-inventory.ts:1: direct readdirSync import')
  expect(failed.stderr).toContain('sample-inventory.ts:4: direct readdir import')
  expect(failed.stderr).toContain('sample-inventory.ts:5: direct readdirSync call')
  expect(failed.stderr).toContain('sample-inventory.ts:6: direct fs.readdirSync call')
  expect(failed.stderr).toContain('sample-inventory.ts:7: direct fs.promises.readdir call')
  expect(failed.stderr).toContain('sample-inventory.ts:8: direct readdir call')
  expect(failed.stderr).toContain('sample-inventory.ts:9: direct fsp.readdir call')

  const clean = makeTempDir('artium-sorted-readdir-clean-')
  writeFileSync(join(clean, 'sample-inventory.ts'), [
    "import { sortedReaddirSync } from './sorted-readdir.mjs'",
    "export const files = sortedReaddirSync('.')",
  ].join('\n'))

  const passed = spawnSync(process.execPath, ['scripts/sorted-readdir-check.ts', clean], {
    cwd: resolve('.'),
    encoding: 'utf8',
  })
  expect(passed.status, passed.stderr).toBe(0)
  expect(passed.stdout).toContain('1 inventory scripts checked, none use raw readdir')
})
