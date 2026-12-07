import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'

const agents = readFileSync(fileURLToPath(new URL('../AGENTS.md', import.meta.url)), 'utf8')

describe('root AGENTS.md', () => {
  it('stays under 25 lines and 4096 bytes', () => {
    expect(agents.split('\n').length - (agents.endsWith('\n') ? 1 : 0)).toBeLessThan(25)
    expect(Buffer.byteLength(agents, 'utf8')).toBeLessThan(4096)
  })

  it('holds no pasted bstack test-quality or Non-negotiables block', () => {
    expect(agents).not.toMatch(/canonical test-quality rules/i)
    expect(agents).not.toMatch(/Non-negotiables/i)
    expect(agents).not.toMatch(/\*\*Test quality\.\*\*/)
  })

  it('does not say tests are never required first', () => {
    expect(agents).not.toMatch(/Tests are never required first/i)
  })
})
