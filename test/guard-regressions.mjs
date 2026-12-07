import assert from 'node:assert/strict'
import { test } from 'node:test'
import * as agents from './support/agents-guard.ts'
import * as discovery from './support/discovery-guard.ts'

const titles = [
  'Audit before editing.',
  'Enforce the constraint ladder.',
  'Prove checks before trusting them.',
  'Verify real behaviour.',
  'Match ceremony to stakes.',
  'Derive the design from observable contracts.',
]
const sentences = [
  'Write and review every test against these rules.',
  'Trust upstream invariants: do not test states that types, schemas or database constraints already rule out.',
  'Assert outcomes from an agreed source',
  'Mock only true external boundaries',
  'Test through the public interface: no private helpers',
  'Every assertion must be able to fail when the behaviour breaks',
]

test('R0-F1 an unselected test file under test/ is named with no exemption list', () => {
  const failures = discovery.discoveryFailures({ files: ['test/integration/orphan.test.ts'], gateSelects: () => false, referenceText: '' })
  assert.equal(failures.length, 1)
  assert.ok(failures[0].startsWith('test/integration/orphan.test.ts'))
})

test('R0-F2 a snapshot file named like a test inside a helper folder is named', () => {
  const failures = discovery.discoveryFailures({ files: ['test/fixtures/cli.test.ts.snap'], gateSelects: () => false, referenceText: '' })
  assert.equal(failures.length, 1)
  assert.ok(failures[0].startsWith('test/fixtures/cli.test.ts.snap'))
})

test('R0-F3 prior forbidden labels and bare phrases are kept while the listed pointers pass', () => {
  for (const line of ['Tests are never required first', 'canonical test-quality rules', 'Non-negotiables', '**Test quality.**']) {
    assert.ok(agents.forbiddenLines.includes(line), line)
  }
  assert.equal(agents.forbiddenLineFailures('- Rules: CANONICAL test-quality rules apply', 'canonical test-quality rules').length, 1)
  assert.equal(agents.forbiddenLineFailures('- Follow the bstack Non-negotiables in /bstack-mode.', 'Non-negotiables').length, 0)
  assert.equal(agents.forbiddenLineFailures('Read the canonical test-quality rules in the verification skill.', 'canonical test-quality rules').length, 0)
  assert.equal(agents.forbiddenLineFailures('**Test quality.** See docs/testing.md.', '**Test quality.**').length, 0)
  assert.equal(agents.forbiddenLineFailures('**Test quality.** Write and review every test', '**Test quality.**').length, 1)
})

test('R0-F4 every contract title and sentence is detected on its own and never under case folding', () => {
  for (const title of titles) {
    assert.deepEqual(agents.pastedMatches(title).titles, [title])
    assert.deepEqual(agents.pastedMatches(title.toLowerCase()).titles, [])
    assert.deepEqual(agents.pastedMatches(title.toUpperCase()).titles, [])
  }
  for (const sentence of sentences) {
    assert.deepEqual(agents.pastedMatches(sentence).sentences, [sentence])
    assert.deepEqual(agents.pastedMatches(sentence.toLowerCase()).sentences, [])
  }
  assert.equal(agents.pastedMatches('BEGIN canonical test-quality rules').marker, true)
  assert.equal(agents.pastedMatches('begin canonical test-quality rules').marker, false)
})

test('R0-F5 stale excluded entries are named', () => {
  assert.deepEqual(discovery.staleEntries(['test/a.test.ts', 'test/gone.test.ts'], new Set(['test/a.test.ts'])), ['test/gone.test.ts'])
})
