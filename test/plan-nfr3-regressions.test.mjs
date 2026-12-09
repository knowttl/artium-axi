import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'

const plan = readFileSync(new URL('../docs/plan.md', import.meta.url), 'utf8')

const between = (start, end) => {
  const from = plan.indexOf(start)
  assert.notEqual(from, -1, start)
  const to = plan.indexOf(end, from + start.length)
  return plan.slice(from, to === -1 ? undefined : to)
}

test('R0-F1 regression: S1.8 module-load check names emitted chunk files and a build change that emits them', () => {
  const s18 = between('### S1.8 ', '\n### S1.9 ')
  assert.match(s18, /scripts\/build-cli\.mjs/)
  assert.match(s18, /splitting/)
  assert.match(s18, /dist\/cli\/admin\.mjs/)
  assert.match(s18, /dist\/cli\/account\.mjs/)
  assert.doesNotMatch(s18, /loaded\) running `artium-axi --version` and asserts that no module of the admin or account command layer \(`src\/cli\/admin`/)
})

test('R0-F2 regression: NFR-3 Node-baseline comparison is listed as open and D1 does not claim latency proof', () => {
  const open = between('## Open questions', '\n## Gaps')
  assert.match(open, /NFR-3/)
  assert.match(open, /node -e "console\.log\(1\)"/)
  const d1 = between('- D1.', '\nDefaults taken')
  assert.doesNotMatch(d1, /is the cause of any startup regression/)
  assert.match(d1, /does not bound/)
})

test('R1-F1 regression: S1.8 ships the split CLI chunks in the npm package allowlist and proves it from the installed package', () => {
  const s18 = between('### S1.8 ', '\n### S1.9 ')
  assert.match(s18, /scripts\/build-npm\.mjs/)
  assert.match(s18, /`files` allowlist/)
  assert.match(s18, /bin\/admin\.mjs/)
  assert.match(s18, /bin\/account\.mjs/)
  assert.match(s18, /test\/npm-package\.test\.ts/)
  assert.doesNotMatch(s18, /so `scripts\/build-npm\.mjs` packages them under `bin\/`/)
})
