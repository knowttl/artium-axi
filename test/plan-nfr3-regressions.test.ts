import { readFileSync } from 'node:fs'
import { expect, test } from 'vitest'

const plan = readFileSync(new URL('../docs/plan.md', import.meta.url), 'utf8')

function between(start: string, end: string) {
  const from = plan.indexOf(start)
  expect(from, start).not.toBe(-1)
  const to = plan.indexOf(end, from + start.length)
  return plan.slice(from, to === -1 ? undefined : to)
}

const s18 = () => between('### S1.8 ', '\n### S1.9 ')

test('S1.8 asserts neither admin nor account chunk loads during --version', () => {
  expect(s18()).toMatch(/running `artium-axi --version` and asserts that neither `dist\/cli\/admin\.mjs` nor `dist\/cli\/account\.mjs` was loaded/)
  expect(s18()).not.toMatch(/--version` and asserts that (?:both|`dist\/cli\/admin\.mjs` and `dist\/cli\/account\.mjs`)[^.]*(?:was|were) loaded/)
})

test('S1.8 module-load check names emitted chunk files and the build change that emits them', () => {
  expect(s18()).toMatch(/scripts\/build-cli\.mjs/)
  expect(s18()).toMatch(/splitting/)
  expect(s18()).toMatch(/dist\/cli\/admin\.mjs/)
  expect(s18()).toMatch(/dist\/cli\/account\.mjs/)
})

test('S1.8 ships the split chunks in the npm allowlist and proves it from the installed package', () => {
  expect(s18()).toMatch(/scripts\/build-npm\.mjs/)
  expect(s18()).toMatch(/`files` allowlist/)
  expect(s18()).toMatch(/bin\/admin\.mjs/)
  expect(s18()).toMatch(/bin\/account\.mjs/)
  expect(s18()).toMatch(/test\/npm-package\.test\.ts/)
})

test('D1 does not claim latency never regresses and lists the Node-baseline comparison as open', () => {
  const d1 = between('- D1.', '\nDefaults taken')
  expect(d1).toMatch(/does not bound/)
  expect(d1).not.toMatch(/never regress|cannot regress|latency (?:is )?(?:proved|proven|guaranteed|bounded)|is the cause of any startup regression/i)
  const open = between('## Open questions', '\n## Gaps')
  expect(open).toMatch(/NFR-3/)
  expect(open).toMatch(/node -e "console\.log\(1\)"/)
})
