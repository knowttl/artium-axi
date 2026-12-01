import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, expect, test } from 'vitest'

const manifest = readFileSync('tools/package.json', 'utf8')
const lockfile = readFileSync('tools/pnpm-lock.yaml', 'utf8')
let directory: string

beforeEach(() => { directory = mkdtempSync(join(tmpdir(), 'artium-scoped-pins-')) })
afterEach(() => rmSync(directory, { recursive: true, force: true }))

function check(packageJson: string, pnpmLock: string) {
  writeFileSync(join(directory, 'package.json'), packageJson)
  writeFileSync(join(directory, 'pnpm-lock.yaml'), pnpmLock)
  return spawnSync(process.execPath, ['scripts/scoped-pins.ts', directory], { encoding: 'utf8' })
}

test('the reviewed tool pins use the scoped Home Assistant package', () => {
  const result = check(manifest, lockfile)
  expect(result.status, result.stderr).toBe(0)
})

test.each([
  ['tools/package.json', manifest.replace('"@knowttl/ha-axi"', '"ha-axi"'), lockfile],
  ['manifest alias', JSON.stringify({ ...JSON.parse(manifest), optionalDependencies: { 'synthetic-cli': 'npm:ha-axi@0.1.0' } }), lockfile],
  ['lockfile package', manifest, lockfile.replace('packages:\n', 'packages:\n  ha-axi@0.1.0:\n    resolution: {integrity: sha512-synthetic}\n')],
  ['double-quoted lockfile package', manifest, lockfile.replace('packages:\n', 'packages:\n  "ha-axi@0.1.0":\n    resolution: {integrity: sha512-synthetic}\n')],
  ['lockfile snapshot', manifest, lockfile.replace('snapshots:\n', 'snapshots:\n  "ha-axi@0.1.0": {}\n')],
  ['lockfile importer specifier', manifest, lockfile.replace('    dependencies:\n',
    '    dependencies:\n      synthetic-cli: {specifier: "npm:ha-axi@0.1.0", version: "0.1.0"}\n')],
  ['lockfile importer version', manifest, lockfile.replace('    dependencies:\n',
    '    dependencies:\n      synthetic-cli: {specifier: "0.1.0", version: "ha-axi@0.1.0"}\n')],
])('an unscoped ha-axi pin in %s fails with a fix', (_, packageJson, pnpmLock) => {
  const result = check(packageJson, pnpmLock)
  expect(result.status).toBe(1)
  expect(result.stderr).toContain('unscoped npm name ha-axi')
  expect(result.stderr).toContain('pin @knowttl/ha-axi')
})
