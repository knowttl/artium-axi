import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'
import {
  budgetFailures,
  forbiddenLineFailures,
  forbiddenLines,
  nonNegotiableTitles,
  pastedFailures,
  pointerLines,
  requiredPointers,
  testQualitySentences,
} from './support/agents-guard.js'

const agents = readFileSync(fileURLToPath(new URL('../AGENTS.md', import.meta.url)), 'utf8')

function bytesOf(size: number) {
  return `${'a'.repeat(size - 1)}\n`
}

describe('root AGENTS.md budget', () => {
  it('stays strictly under 4096 bytes and under 25 lines', () => {
    expect(budgetFailures(agents)).toEqual([])
  })

  it('accepts 4095 bytes and rejects 4096 bytes', () => {
    expect(budgetFailures(bytesOf(4095))).toEqual([])
    expect(budgetFailures(bytesOf(4096))).not.toEqual([])
  })

  it('accepts 24 lines and rejects 25 lines', () => {
    const lines = (count: number) => Array.from({ length: count }, () => 'x').join('\n') + '\n'
    expect(budgetFailures(lines(24))).toEqual([])
    expect(budgetFailures(lines(25))).not.toEqual([])
  })

  it('rejects a short file padded with trailing blank lines to 25 lines', () => {
    expect(budgetFailures('# AGENTS.md\n' + '\n'.repeat(24))).not.toEqual([])
  })
})

describe('root AGENTS.md forbidden lines', () => {
  for (const line of forbiddenLines) {
    it(`does not contain ${JSON.stringify(line)}`, () => {
      expect(forbiddenLineFailures(agents, line)).toEqual([])
    })
  }

  it('allows the listed pointer lines that contain forbidden phrases', () => {
    for (const line of pointerLines) {
      for (const forbidden of forbiddenLines) expect(forbiddenLineFailures(`- ${line}`, forbidden)).toEqual([])
    }
  })

  it('rejects a forbidden phrase on any other line', () => {
    for (const forbidden of forbiddenLines) expect(forbiddenLineFailures(`- Notes: ${forbidden} apply here`, forbidden)).toHaveLength(1)
  })

  it('matches a forbidden line case-insensitively', () => {
    expect(forbiddenLineFailures('- tests ARE never required FIRST here', 'Tests are never required first')).toHaveLength(1)
  })
})

describe('root AGENTS.md pasted bstack text', () => {
  it('holds no pasted bstack text', () => {
    expect(pastedFailures(agents)).toEqual([])
  })

  it('fails when the test-quality rules are pasted without any HTML comment', () => {
    const pasted = ['# AGENTS.md', ...testQualitySentences].join('\n')
    expect(pastedFailures(pasted)).not.toEqual([])
  })

  it('fails when exactly two test-quality sentences are pasted and passes one', () => {
    expect(pastedFailures(`${testQualitySentences[0]}\n${testQualitySentences[2]}\n`)).not.toEqual([])
    expect(pastedFailures(`${testQualitySentences[0]}\n`)).toEqual([])
  })

  it('fails when two Non-negotiable lines are pasted', () => {
    const pasted = `1. **${nonNegotiableTitles[0]}** Restate the goal.\n2. **${nonNegotiableTitles[1]}** Stop at the highest level.\n`
    expect(pastedFailures(pasted)).not.toEqual([])
  })

  it('fails on the BEGIN canonical test-quality rules marker alone', () => {
    expect(pastedFailures('<!-- BEGIN canonical test-quality rules -->\n')).not.toEqual([])
  })

  it('passes the three listed pointer lines', () => {
    expect(pastedFailures(pointerLines.join('\n') + '\n')).toEqual([])
  })
})

describe('root AGENTS.md pointers', () => {
  for (const pointer of requiredPointers) {
    it(`keeps ${JSON.stringify(pointer)}`, () => {
      expect(agents.includes(pointer)).toBe(true)
    })
  }
})
