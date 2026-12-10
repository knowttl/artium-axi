export const maxBytes = 4096
export const maxLines = 25

export const nonNegotiableTitles = [
  'Audit before editing.',
  'Enforce the constraint ladder.',
  'Prove checks before trusting them.',
  'Verify real behaviour.',
  'Match ceremony to stakes.',
  'Derive the design from observable contracts.',
]

export const testQualitySentences = [
  'Write and review every test against these rules.',
  'Trust upstream invariants: do not test states that types, schemas or database constraints already rule out.',
  'Assert outcomes from an agreed source',
  'Mock only true external boundaries',
  'Test through the public interface: no private helpers',
  'Every assertion must be able to fail when the behaviour breaks',
]

export const beginMarker = 'BEGIN canonical test-quality rules'

export const forbiddenLines = [
  'Tests are never required first',
  'canonical test-quality rules',
  'Non-negotiables',
  '**Test quality.**',
]

export const pointerLines = [
  'Read the canonical test-quality rules in the verification skill.',
  '**Test quality.** See docs/testing.md.',
  'Follow the bstack Non-negotiables in /bstack-mode.',
]

export const requiredPointers = [
  'Read the canonical test-quality rules in the verification skill.',
  'Follow the bstack Non-negotiables in /bstack-mode.',
  '`pnpm test:gate`',
]

export function lineCount(text: string) {
  const lines = text.split('\n').length
  return text.endsWith('\n') ? lines - 1 : lines
}

export function budgetFailures(content: string | Buffer) {
  const failures: string[] = []
  const bytes = Buffer.isBuffer(content) ? content.length : Buffer.byteLength(content, 'utf8')
  const lines = lineCount(content.toString())
  if (bytes >= maxBytes) failures.push(`${bytes} bytes is not under ${maxBytes}`)
  if (lines >= maxLines) failures.push(`${lines} lines is not under ${maxLines}`)
  return failures
}

function countIn(text: string, needles: readonly string[]) {
  return needles.filter(needle => text.includes(needle))
}

export function pastedMatches(text: string) {
  return {
    titles: countIn(text, nonNegotiableTitles),
    sentences: countIn(text, testQualitySentences),
    marker: text.includes(beginMarker),
  }
}

export function pastedFailures(text: string) {
  const failures: string[] = []
  const { titles, sentences, marker } = pastedMatches(text)
  if (titles.length >= 2) failures.push(`pasted Non-negotiable titles: ${titles.join(' | ')}`)
  if (sentences.length >= 2) failures.push(`pasted test-quality sentences: ${sentences.join(' | ')}`)
  if (marker) failures.push(`marker present: ${beginMarker}`)
  return failures
}

function withoutBullet(line: string) {
  const trimmed = line.trim()
  return trimmed.startsWith('- ') ? trimmed.slice(2) : trimmed
}

export function forbiddenLineFailures(text: string, forbidden: string) {
  const needle = forbidden.toLowerCase()
  return text.split('\n').filter(line => !pointerLines.includes(withoutBullet(line)) && line.toLowerCase().includes(needle))
}
