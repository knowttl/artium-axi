import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'
import {
  budgetFailures,
  forbiddenLineFailures,
  forbiddenLines,
  pastedFailures,
  pointerLines,
  requiredPointers,
} from './support/agents-guard.js'

const agentsBuffer = readFileSync(fileURLToPath(new URL('../AGENTS.md', import.meta.url)))
const agents = agentsBuffer.toString('utf8')

const literalTitles = [
  'Audit before editing.',
  'Enforce the constraint ladder.',
  'Prove checks before trusting them.',
  'Verify real behaviour.',
  'Match ceremony to stakes.',
  'Derive the design from observable contracts.',
]

const literalSentences = [
  'Write and review every test against these rules.',
  'Trust upstream invariants: do not test states that types, schemas or database constraints already rule out.',
  'Assert outcomes from an agreed source',
  'Mock only true external boundaries',
  'Test through the public interface: no private helpers',
  'Every assertion must be able to fail when the behaviour breaks',
]

function bytesOf(size: number) {
  return `${'a'.repeat(size - 1)}\n`
}

describe('root AGENTS.md budget', () => {
  it('stays strictly under 4096 bytes and under 25 lines', () => {
    expect(budgetFailures(agentsBuffer)).toEqual([])
  })

  it('accepts 4095 bytes and rejects 4096 bytes', () => {
    expect(budgetFailures(bytesOf(4095))).toEqual([])
    expect(budgetFailures(bytesOf(4096))).not.toEqual([])
  })

  it('counts malformed UTF-8 by its original file bytes', () => {
    const dir = mkdtempSync(join(tmpdir(), 'agents-budget-'))
    try {
      const file = join(dir, 'AGENTS.md')
      writeFileSync(file, Buffer.concat([Buffer.alloc(4094, 97), Buffer.from([0xff])]))
      expect(budgetFailures(readFileSync(file))).toEqual([])
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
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
    const pasted = ['# AGENTS.md', ...literalSentences].join('\n')
    expect(pastedFailures(pasted)).not.toEqual([])
  })

  for (const [index, title] of literalTitles.entries()) {
    const partner = literalTitles[(index + 1) % literalTitles.length]!
    it(`counts the title ${JSON.stringify(title)} toward the pasted-text limit`, () => {
      expect(pastedFailures(`1. **${title}** x\n2. **${partner}** y\n`)).not.toEqual([])
      expect(pastedFailures(`1. **${title}** x\n`)).toEqual([])
    })
  }

  for (const [index, sentence] of literalSentences.entries()) {
    const partner = literalSentences[(index + 1) % literalSentences.length]!
    it(`counts the sentence ${JSON.stringify(sentence)} toward the pasted-text limit`, () => {
      expect(pastedFailures(`${sentence}\n${partner}\n`)).not.toEqual([])
      expect(pastedFailures(`${sentence}\n`)).toEqual([])
    })
  }

  it('treats case variants of pasted titles, sentences and the marker as not pasted', () => {
    const titles = literalTitles.map(title => title.toLowerCase()).join('\n')
    const sentences = literalSentences.map(sentence => sentence.toUpperCase()).join('\n')
    expect(pastedFailures(`${titles}\n${sentences}\nbegin canonical test-quality rules\n`)).toEqual([])
  })

  it('fails when two Non-negotiable lines are pasted', () => {
    const pasted = `1. **${literalTitles[0]}** Restate the goal.\n2. **${literalTitles[1]}** Stop at the highest level.\n`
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
