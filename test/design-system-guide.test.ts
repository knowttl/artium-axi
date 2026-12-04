import { readFileSync } from 'node:fs'
import { expect, test } from 'vitest'

const guide = readFileSync(new URL('../docs/design-system.md', import.meta.url), 'utf8')

test('the design system guide keeps breakpoint thresholds in the layout table', () => {
  const [introduction, breakpointSection] = guide.split('\n## Layout breakpoints\n')
  const nextHeading = breakpointSection.indexOf('\n## ')
  const prose = introduction + breakpointSection.slice(nextHeading)
  const threshold = /\b(?:(?:at|below|under|above|narrower than|wider than) \d+\s*px\b|\d+\s*px (?:wide or more|and narrower))/i
  const minimum = /\bfrom \d+\s*px\b(?!\s+to\s+\d+\s*px\b)/i
  const repeatedWidths = prose.split('\n').filter(line => threshold.test(line) || minimum.test(line))

  expect(repeatedWidths, 'Link to Layout breakpoints instead of repeating these widths').toEqual([])
})

test('container descriptions place stacked cards below their linked thresholds', () => {
  const descriptions = guide.split('\n').filter(line =>
    line.includes('](#layout-breakpoints)') && /\bcontainer\b/.test(line) && /\bstacked cards?\b/.test(line))
  expect(descriptions.filter(line => !/\bbelow\b/i.test(line)),
    'Describe stacking below the linked container threshold').toEqual([])
})

test('the UI checklist links to the token policy without restating it', () => {
  const policy = guide.split('\n**Policy.**\n')[1].split('\n\n')[0]
  const checklist = guide.split('\n## Changing the UI\n')[1]
  const checklistText = checklist.replace(/\s+/g, ' ')
  const copiedSentences = policy.split('\n').filter(line => line.endsWith('.') && checklistText.includes(line))
  expect(copiedSentences, 'Link to Tokens instead of copying its policy sentences').toEqual([])
  expect(checklist, 'Keep the Astryx token rule and its exception in Tokens').not.toMatch(
    /resolve to the values|credential editor[^\n]*surface colour/i)
  expect(checklist).toMatch(/\[[^\]]+\]\(#tokens\)/)
})
