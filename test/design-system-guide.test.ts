import { readFileSync } from 'node:fs'
import { expect, test } from 'vitest'

const guide = readFileSync(new URL('../docs/design-system.md', import.meta.url), 'utf8')

test('the design system guide keeps breakpoint thresholds in the layout table', () => {
  const [introduction, breakpointSection] = guide.split('\n## Layout breakpoints\n')
  const nextHeading = breakpointSection.indexOf('\n## ')
  const table = breakpointSection.slice(0, nextHeading)
  const prose = introduction + breakpointSection.slice(nextHeading)
  const widths = [...table.matchAll(/^\|[^|]*?\b(\d+)\s*px\b/gm)].map(match => match[1]).join('|')
  const pixels = `(?:${widths})\\s*px`
  const threshold = new RegExp(`\\b(?:(?:at|below|from|under|above) ${pixels}\\b|${pixels} (?:wide or more|and narrower))`)
  const repeatedWidths = prose.split('\n').filter(line => threshold.test(line))

  expect(repeatedWidths, 'Link to Layout breakpoints instead of repeating these widths').toEqual([])
})

test('the UI checklist links to the token policy without restating it', () => {
  const checklist = guide.split('\n## Changing the UI\n')[1]
  expect(checklist, 'Keep the Astryx token rule and its exception in Tokens').not.toMatch(
    /resolve to the values|credential editor[^\n]*surface colour/i)
  expect(checklist).toMatch(/\[[^\]]+\]\(#tokens\)/)
})
