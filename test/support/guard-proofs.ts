export type Mutation = { file: string; find: string; replace: string } | { file: string; append: string } | { create: string; content: string }

export type Proof = { test: string; file: string; mutation: string; apply: Mutation }

const agentsTests = 'test/agents-md.test.ts'
const discoveryTests = 'test/test-discovery.test.ts'
const guard = 'test/support/agents-guard.ts'
const discovery = 'test/support/discovery-guard.ts'

export const failureReportName = 'names every failing path on its own line in the failure report'
export const noHardCodedName = 'does not hard-code a repository file that the live guard requires to be selected'

export function registrationName(kind: 'title' | 'sentence' | 'pointer', item: string) {
  return `registers a proof for the ${kind} ${JSON.stringify(item)}`
}

export const liveName = 'selects every test-like file in the repository through a command that pnpm test:gate or pnpm test:full runs'

export type ProofTables = { nonNegotiableTitles: readonly string[]; testQualitySentences: readonly string[]; requiredPointers: readonly string[] }

export function buildProofs({ nonNegotiableTitles, testQualitySentences, requiredPointers }: ProofTables): Proof[] {
  return [
  { test: 'stays strictly under 4096 bytes and under 25 lines', file: agentsTests, mutation: 'append 30 lines to AGENTS.md', apply: { file: 'AGENTS.md', append: Array.from({ length: 30 }, (_, index) => `- filler ${index}\n`).join('') } },
  { test: 'accepts 4095 bytes and rejects 4096 bytes', file: agentsTests, mutation: 'raise maxBytes from 4096 to 4097', apply: { file: guard, find: 'maxBytes = 4096', replace: 'maxBytes = 4097' } },
  { test: 'accepts 24 lines and rejects 25 lines', file: agentsTests, mutation: 'raise maxLines from 25 to 26', apply: { file: guard, find: 'maxLines = 25', replace: 'maxLines = 26' } },
  { test: 'rejects a short file padded with trailing blank lines to 25 lines', file: agentsTests, mutation: 'count only non-blank lines', apply: { file: guard, find: "return text.endsWith('\\n') ? lines - 1 : lines", replace: "return text.split('\\n').filter(line => line.trim() !== '').length" } },
  { test: 'does not contain "Tests are never required first"', file: agentsTests, mutation: 'append the forbidden line to AGENTS.md', apply: { file: 'AGENTS.md', append: '- Tests are never required first.\n' } },
  { test: 'does not contain "canonical test-quality rules"', file: agentsTests, mutation: 'append the forbidden phrase to AGENTS.md', apply: { file: 'AGENTS.md', append: '- See the canonical test-quality rules here.\n' } },
  { test: 'does not contain "Non-negotiables"', file: agentsTests, mutation: 'append the forbidden phrase to AGENTS.md', apply: { file: 'AGENTS.md', append: '- Read the Non-negotiables here.\n' } },
  { test: 'does not contain "**Test quality.**"', file: agentsTests, mutation: 'append the forbidden phrase to AGENTS.md', apply: { file: 'AGENTS.md', append: '- **Test quality.** Rules pasted here.\n' } },
  { test: 'allows the listed pointer lines that contain forbidden phrases', file: agentsTests, mutation: 'stop exempting pointer lines', apply: { file: guard, find: '!pointerLines.includes(withoutBullet(line)) && ', replace: '' } },
  { test: 'rejects a forbidden phrase on any other line', file: agentsTests, mutation: 'match only when the whole line equals the phrase', apply: { file: guard, find: 'line.toLowerCase().includes(needle)', replace: 'line.toLowerCase() === needle' } },
  { test: 'matches a forbidden line case-insensitively', file: agentsTests, mutation: 'compare without lowercasing', apply: { file: guard, find: 'line.toLowerCase().includes(needle)', replace: 'line.includes(forbidden)' } },
  { test: 'holds no pasted bstack text', file: agentsTests, mutation: 'append the BEGIN marker to AGENTS.md', apply: { file: 'AGENTS.md', append: '<!-- BEGIN canonical test-quality rules -->\n' } },
  { test: 'fails when the test-quality rules are pasted without any HTML comment', file: agentsTests, mutation: 'ignore pasted sentences', apply: { file: guard, find: 'sentences.length >= 2', replace: 'sentences.length >= 7' } },
  { test: 'treats case variants of pasted titles, sentences and the marker as not pasted', file: agentsTests, mutation: 'lowercase the text before matching', apply: { file: guard, find: 'return needles.filter(needle => text.includes(needle))', replace: 'return needles.filter(needle => text.toLowerCase().includes(needle.toLowerCase()))' } },
  { test: 'fails when two Non-negotiable lines are pasted', file: agentsTests, mutation: 'require three pasted titles', apply: { file: guard, find: 'titles.length >= 2', replace: 'titles.length >= 3' } },
  { test: 'fails on the BEGIN canonical test-quality rules marker alone', file: agentsTests, mutation: 'ignore the marker', apply: { file: guard, find: 'if (marker) failures', replace: 'if (false) failures' } },
  { test: 'passes the three listed pointer lines', file: agentsTests, mutation: 'add a pointer line to the title list', apply: { file: guard, find: "  'Audit before editing.',\n", replace: "  'Audit before editing.',\n  'Read the canonical test-quality rules in the verification skill.',\n  'Follow the bstack Non-negotiables in /bstack-mode.',\n" } },
  { test: 'fails naming a test-like file the gate patterns cannot run', file: discoveryTests, mutation: 'stop flagging unselected .node files', apply: { file: discovery, find: 'if (!gateSelects(path)) failures.push(`${path}: test-like file neither command selects`)', replace: '' } },
  { test: 'fails naming a vitest file the gate and package patterns skip', file: discoveryTests, mutation: 'stop flagging unselected vitest files', apply: { file: discovery, find: 'if (!gateSelects(path)) failures.push(`${path}: not selected by pnpm test:gate or pnpm test:full`)', replace: '' } },
  { test: 'fails naming any test-named file inside a helper folder', file: discoveryTests, mutation: 'stop flagging test-named helper files', apply: { file: discovery, find: "if (isTestLikeName(path)) failures.push(`${path}: helper folder file is named like a test`)", replace: '' } },
  { test: 'fails naming a test-named file inside the snapshot folder', file: discoveryTests, mutation: 'remove test/__snapshots__ from the helper folders', apply: { file: discovery, find: "  'test/__snapshots__',\n", replace: '' } },
  { test: 'does not select a file that the required commands exclude even when a broad include glob matches it', file: discoveryTests, mutation: 'select any file under test/integration', apply: { file: discoveryTests, find: 'const gateSelects = (path: string) => selected.has(path)', replace: "const gateSelects = (path: string) => selected.has(path) || path.startsWith('test/integration/')" } },
  { test: 'accepts a gated test file and an ordinary helper file', file: discoveryTests, mutation: 'flag every helper path', apply: { file: discovery, find: "      if (isTestLikeName(path)) failures.push(`${path}: helper folder file is named like a test`)", replace: "      failures.push(`${path}: helper`)" } },
  { test: liveName, file: discoveryTests, mutation: 'add scratch test/scratch.node.ts', apply: { create: 'test/scratch.node.ts', content: 'export {}\n' } },
  { test: liveName, file: discoveryTests, mutation: 'add scratch test/support/scratch.node.ts', apply: { create: 'test/support/scratch.node.ts', content: 'export {}\n' } },
  { test: 'keeps the explicit exclude lists free of files that no longer exist', file: discoveryTests, mutation: 'add a stale exclude entry', apply: { file: 'scripts/test-gate.ts', find: "    'test/browser/**',\n", replace: "    'test/browser/**',\n    'test/gone-for-good.test.ts',\n" } },
  ...nonNegotiableTitles.map((title): Proof => ({ test: `counts the title ${JSON.stringify(title)} toward the pasted-text limit`, file: agentsTests, mutation: `drop ${JSON.stringify(title)} from the title list`, apply: { file: guard, find: `  '${title}',\n`, replace: '' } })),
  ...testQualitySentences.map((sentence): Proof => ({ test: `counts the sentence ${JSON.stringify(sentence)} toward the pasted-text limit`, file: agentsTests, mutation: `drop ${JSON.stringify(sentence)} from the sentence list`, apply: { file: guard, find: `  '${sentence}',\n`, replace: '' } })),
  ...requiredPointers.map((pointer): Proof => ({ test: `keeps ${JSON.stringify(pointer)}`, file: agentsTests, mutation: `remove ${JSON.stringify(pointer)} from AGENTS.md`, apply: { file: 'AGENTS.md', find: pointer, replace: 'x' } })),

]
}
