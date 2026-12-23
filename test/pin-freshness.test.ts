import { spawnSync } from 'node:child_process'
import { chmodSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { afterAll, expect, test } from 'vitest'

const script = fileURLToPath(new URL('../scripts/pin-freshness.mjs', import.meta.url))
const { compareVersions, newerRelease, parseDistTags } = await import(new URL('../scripts/pin-freshness.mjs', import.meta.url).href) as {
  compareVersions: (a: string, b: string) => number, newerRelease: (pinned: string, distTags: Record<string, string>) => string | undefined, parseDistTags: (text: string) => Record<string, string>
}
const stubDir = mkdtempSync(join(tmpdir(), 'artium-pin-freshness-'))
writeFileSync(join(stubDir, 'npm'), '#!/bin/sh\n[ -n "$STUB_FAIL" ] && { echo "synthetic registry failure" >&2; exit 1; }\nprintf \'%s\' "$STUB_DIST_TAGS"\n')
chmodSync(join(stubDir, 'npm'), 0o755)
symlinkSync(script, join(stubDir, 'linked-pin-freshness.mjs'))
afterAll(() => rmSync(stubDir, { recursive: true, force: true }))
const run = (distTags: string, entry = script, fail = false) => spawnSync(process.execPath, [entry], { encoding: 'utf8', env: { ...process.env, PATH: `${stubDir}${delimiter}${process.env.PATH}`, STUB_DIST_TAGS: distTags, STUB_FAIL: fail ? '1' : '' } })
const malformed = ['{}', '{"latest":null}', '[]', 'null', '"1.0.0"', '{"next":"1.0.0"}', '{"latest":"1.0.0","next":null}', '{"latest":"1.0.0","next":5}', '{"latest":"not-a-version"}', '{"latest":"1.0.0","beta":"1.0"}', 'not json']

test('orders versions by semver precedence, including prereleases', () => {
  const ordered = ['0.0.0-stage', '0.1.0-alpha', '0.1.0-alpha.0', '0.1.0-alpha.2', '0.1.0-alpha.10', '0.1.0-alpha.beta', '0.1.0-beta', '0.1.0', '0.1.2', '0.1.10', '1.0.0', '4.4.0']
  for (let i = 0; i < ordered.length; i++) for (let j = 0; j < ordered.length; j++) expect(Math.sign(compareVersions(ordered[i]!, ordered[j]!)), `${ordered[i]} vs ${ordered[j]}`).toBe(Math.sign(i - j))
  expect(compareVersions('1.0.0+build', '1.0.0')).toBe(0)
  expect(() => compareVersions('latest', '1.0.0')).toThrow(/unsupported version/)
})

test('a prerelease pin ahead of the latest tag is current, and a newer next tag makes it stale', () => {
  expect(newerRelease('0.1.0-alpha.7', { latest: '0.1.0-alpha.0', next: '0.1.0-alpha.7' })).toBeUndefined()
  expect(newerRelease('0.1.0-alpha.7', { latest: '0.1.0-alpha.0', next: '0.1.0-alpha.8' })).toBe('0.1.0-alpha.8')
  expect(newerRelease('0.1.0-alpha.7', { latest: '0.1.0', next: '0.1.0-alpha.8' })).toBe('0.1.0')
})

test('a stable pin follows only the latest tag and is never stale against an older latest', () => {
  expect(newerRelease('0.1.52', { latest: '0.1.54' })).toBe('0.1.54')
  expect(newerRelease('2.3.1', { latest: '4.4.0', next: '5.0.0-rc.1' })).toBe('4.4.0')
  expect(newerRelease('0.1.9', { latest: '0.1.9', next: '0.2.0-beta.1' })).toBeUndefined()
  expect(newerRelease('0.1.9', { latest: '0.1.8' })).toBeUndefined()
})

test('dist-tags must be a plain object of version strings with latest present', () => {
  expect(parseDistTags('{"latest":"1.2.3","next":"1.3.0-rc.1"}')).toEqual({ latest: '1.2.3', next: '1.3.0-rc.1' })
  for (const text of malformed) expect(() => parseDistTags(text), text).toThrow()
})

test('a missing or malformed registry answer fails the script through the lookup-failed path', () => {
  for (const text of malformed) {
    const r = run(text)
    expect(r.status, `${text}: ${r.stdout}${r.stderr}`).toBe(1)
    expect(r.stderr).toContain('registry lookup failed')
    expect(r.stdout).not.toContain('stale')
  }
})

test('a valid registry answer checks every pin, also when the script is run through a symlink', () => {
  for (const entry of [script, join(stubDir, 'linked-pin-freshness.mjs')]) {
    const r = run('{"latest":"0.0.0"}', entry)
    expect(r.status, r.stdout + r.stderr).toBe(0)
    expect(r.stdout).toMatch(/pin freshness: \d+ pins checked, 0 stale/)
  }
})

test('a shorter prerelease sorts before a longer one with the same prefix', () => {
  expect(compareVersions('1.0.0-alpha', '1.0.0-alpha.1')).toBe(-1)
  expect(compareVersions('1.0.0-alpha.1', '1.0.0-alpha')).toBe(1)
  expect(newerRelease('1.0.0-alpha', { latest: '0.9.0', next: '1.0.0-alpha.1' })).toBe('1.0.0-alpha.1')
  expect(newerRelease('1.0.0-alpha.1', { latest: '0.9.0', next: '1.0.0-alpha' })).toBeUndefined()
})

test('the script reports every stale pin with exit 1, and a failed registry command exits 1 without a stale report', () => {
  const stale = run('{"latest":"999.0.0"}')
  expect(stale.status, stale.stdout + stale.stderr).toBe(1)
  const pins = Number(/pin freshness: (\d+) pins checked, (\d+) stale/.exec(stale.stdout)?.[1])
  expect(stale.stdout).toContain(`pin freshness: ${pins} pins checked, ${pins} stale`)
  expect(stale.stdout.match(/^stale pin: .+ npm has newer 999\.0\.0$/gm)).toHaveLength(pins)
  expect(stale.stdout).toContain('Review each newer release')
  const failed = run('', script, true)
  expect(failed.status, failed.stdout + failed.stderr).toBe(1)
  expect(failed.stderr).toContain('registry lookup failed')
  expect(failed.stdout).toBe('')
})
