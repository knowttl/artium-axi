import { expect, test } from 'vitest'

const { compareVersions, newerRelease } = await import(new URL('../scripts/pin-freshness.mjs', import.meta.url).href) as {
  compareVersions: (a: string, b: string) => number, newerRelease: (pinned: string, distTags: Record<string, string>) => string | undefined
}

test('orders versions by semver precedence, including prereleases', () => {
  const ordered = ['0.0.0-stage', '0.1.0-alpha.0', '0.1.0-alpha.2', '0.1.0-alpha.10', '0.1.0-alpha.beta', '0.1.0-beta', '0.1.0', '0.1.2', '0.1.10', '1.0.0', '4.4.0']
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
