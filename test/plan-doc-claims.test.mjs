import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'

const plan = readFileSync(new URL('../docs/plan.md', import.meta.url), 'utf8')

const section = (heading) => {
  const start = plan.indexOf(heading)
  assert.notEqual(start, -1, heading)
  const next = plan.indexOf('\n### ', start + heading.length)
  const nextH2 = plan.indexOf('\n## ', start + heading.length)
  const ends = [next, nextH2].filter((i) => i !== -1)
  return plan.slice(start, ends.length ? Math.min(...ends) : undefined)
}

test('R0-F2 S1.1 repeats the startup measurement to show the tolerance exceeds run-to-run variation', () => {
  const s11 = section('### S1.1 ')
  assert.match(s11, /repeated (at least )?3 times/)
  assert.match(s11, /spread/)
  assert.match(s11, /node -e "console\.log\(1\)"/)
  assert.match(s11, /base commit/)
  assert.match(s11, /20 ms/)
})

test('R0-F1 S2.3 does not label schema-only secret keys as refused before HTTP and records the timing as an open question', () => {
  const s23 = section('### S2.3 ')
  const t2 = s23.split('\n').find((l) => l.includes('carries T2:'))
  assert.ok(t2)
  assert.doesNotMatch(t2, /--field secret keys are refused with exit 2 before HTTP or logging/)
  assert.match(t2, /static/)
  assert.match(t2, /C1/)
  const open = plan.slice(plan.indexOf('\n## Open questions'))
  assert.match(open, /T2/)
  assert.match(open, /schema-only/)
  assert.match(open, /owner/)
})
