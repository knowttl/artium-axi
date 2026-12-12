import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { nonNegotiableTitles, requiredPointers, testQualitySentences } from './support/agents-guard.js'
import { buildProofs, failureReportName, noHardCodedName, registrationName } from './support/guard-proofs.js'
import { commandFor, judgeProof, type RunResult } from './support/prove-judge.js'

const registered = new Set(buildProofs({ nonNegotiableTitles, testQualitySentences, requiredPointers }).map(proof => proof.test))

describe('mutation proofs', () => {
  for (const title of nonNegotiableTitles) {
    it(registrationName('title', title), () => {
      expect(registered.has(`counts the title ${JSON.stringify(title)} toward the pasted-text limit`)).toBe(true)
    })
  }

  for (const sentence of testQualitySentences) {
    it(registrationName('sentence', sentence), () => {
      expect(registered.has(`counts the sentence ${JSON.stringify(sentence)} toward the pasted-text limit`)).toBe(true)
    })
  }

  for (const pointer of requiredPointers) {
    it(registrationName('pointer', pointer), () => {
      expect(registered.has(`keeps ${JSON.stringify(pointer)}`)).toBe(true)
    })
  }
})

const assertionRun = (message: string): RunResult => ({ ran: 1, passed: 0, failure: 'AssertionError', message, status: 1 })
const passingRun: RunResult = { ran: 1, passed: 1, failure: undefined, message: '', status: 0 }

describe('proof runner verdicts', () => {
  it('does not hold a proof whose restored run exits non-zero without a failing assertion', () => {
    const crashed: RunResult = { ran: 1, passed: 1, failure: undefined, message: '', status: 1 }
    expect(judgeProof(assertionRun('x'), crashed, undefined).held).toBe(false)
  })

  it('does not hold a scratch proof whose restored run still fails for another reason', () => {
    const otherFailure: RunResult = { ran: 1, passed: 0, failure: 'AssertionError', message: 'test/other.test.ts: not selected', status: 1 }
    expect(judgeProof(assertionRun('test/scratch.node.ts: x'), otherFailure, 'test/scratch.node.ts').held).toBe(false)
  })

  it('holds a scratch proof that fails naming the scratch file and restores to an exit of zero', () => {
    expect(judgeProof(assertionRun('test/scratch.node.ts: x'), passingRun, 'test/scratch.node.ts').held).toBe(true)
  })

  it('runs scratch proofs through pnpm test:gate and mutation proofs through the focused test', () => {
    const proofs = buildProofs({ nonNegotiableTitles, testQualitySentences, requiredPointers })
    const scratch = proofs.filter(proof => 'create' in proof.apply)
    expect(scratch.length).toBe(2)
    expect(scratch.map(commandFor)).toEqual(['gate', 'gate'])
    expect(proofs.filter(proof => !('create' in proof.apply)).every(proof => commandFor(proof) === 'vitest')).toBe(true)
  })
})

describe('proof coverage of the guard tests themselves', () => {
  it('has a mutation proof for every registration test and both discovery tests', () => {
    const names = new Set(buildProofs({ nonNegotiableTitles, testQualitySentences, requiredPointers }).map(proof => proof.test))
    const expected = [
      ...nonNegotiableTitles.map(title => registrationName('title', title)),
      ...testQualitySentences.map(sentence => registrationName('sentence', sentence)),
      ...requiredPointers.map(pointer => registrationName('pointer', pointer)),
      failureReportName,
      noHardCodedName,
    ]
    expect(expected.filter(name => !names.has(name))).toEqual([])
  })
})

it('proof for pnpm test exclusion targets the current selection and regression', () => {
  const proof = buildProofs({ nonNegotiableTitles, testQualitySentences, requiredPointers })
    .find(item => item.test === 'reports a file run only by pnpm test as unrun')
  expect(proof).toBeDefined()
  expect(proof?.apply).toMatchObject({ file: 'test/support/selection.ts', find: 'selectedByChecks(root, checks, scripts)', replace: "selectedByChecks(root, [...checks, ['pnpm', 'test']], scripts)" })
  expect(readFileSync(proof && 'file' in proof.apply ? proof.apply.file : '', 'utf8')).toContain('selectedByChecks(root, checks, scripts)')
})
