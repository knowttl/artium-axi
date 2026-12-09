export type Mutation = { file: string; find: string; replace: string } | { file: string; append: string } | { create: string; content: string }

export type Proof = { test: string; file: string; mutation: string; apply: Mutation }

const agentsTests = 'test/agents-md.test.ts'
const discoveryTests = 'test/test-discovery.test.ts'
const guard = 'test/support/agents-guard.ts'
const discovery = 'test/support/discovery-guard.ts'
const selection = 'test/support/selection.ts'
const judge = 'test/support/prove-judge.ts'
const proofTests = 'test/guard-proofs.test.ts'

export const securityName = 'runs every auth, credential, policy, rotate-key and token test file through pnpm test:full'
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
  { test: 'accepts a gated test file and an ordinary helper file', file: discoveryTests, mutation: 'flag every helper path', apply: { file: discovery, find: "      if (isTestLikeName(path)) failures.push(`${path}: helper folder file is named like a test`)", replace: "      failures.push(`${path}: helper`)" } },
  { test: liveName, file: discoveryTests, mutation: 'add scratch test/scratch.node.ts', apply: { create: 'test/scratch.node.ts', content: 'export {}\n' } },
  { test: liveName, file: discoveryTests, mutation: 'add scratch test/support/scratch.node.ts', apply: { create: 'test/support/scratch.node.ts', content: 'export {}\n' } },
  { test: 'keeps the explicit exclude lists free of files that no longer exist', file: discoveryTests, mutation: 'add a stale exclude entry', apply: { file: 'scripts/test-gate.ts', find: "    'test/browser/**',\n", replace: "    'test/browser/**',\n    'test/gone-for-good.test.ts',\n" } },
  ...nonNegotiableTitles.map((title): Proof => ({ test: `counts the title ${JSON.stringify(title)} toward the pasted-text limit`, file: agentsTests, mutation: `drop ${JSON.stringify(title)} from the title list`, apply: { file: guard, find: `  '${title}',\n`, replace: '' } })),
  ...testQualitySentences.map((sentence): Proof => ({ test: `counts the sentence ${JSON.stringify(sentence)} toward the pasted-text limit`, file: agentsTests, mutation: `drop ${JSON.stringify(sentence)} from the sentence list`, apply: { file: guard, find: `  '${sentence}',\n`, replace: '' } })),
  ...requiredPointers.map((pointer): Proof => ({ test: `keeps ${JSON.stringify(pointer)}`, file: agentsTests, mutation: `remove ${JSON.stringify(pointer)} from AGENTS.md`, apply: { file: 'AGENTS.md', find: pointer, replace: 'x' } })),
  { test: 'selects the selected file of each command, including the one only pnpm test runs, in a synthetic tree', file: discoveryTests, mutation: 'stop counting pnpm test as a required command', apply: { file: selection, find: "export const requiredScriptChecks: string[][] = [['pnpm', 'test']]", replace: 'export const requiredScriptChecks: string[][] = []' } },
  { test: 'flags exactly the unselected file of each command in a synthetic tree whatever the repository selects', file: discoveryTests, mutation: 'stop flagging unselected vitest files', apply: { file: discovery, find: 'if (!gateSelects(path)) failures.push(`${path}: not selected by pnpm test:gate or pnpm test:full`)', replace: '' } },
  { test: securityName, file: discoveryTests, mutation: 'drop the security subset check from test:full', apply: { file: 'scripts/test-gate.ts', find: "      ['pnpm', 'exec', 'vitest', 'run', ...securityTests],\n", replace: '' } },
  { test: failureReportName, file: discoveryTests, mutation: 'join failing paths on one line', apply: { file: discovery, find: "return failures.join('\\n')", replace: "return failures.join(', ')" } },
  { test: noHardCodedName, file: discoveryTests, mutation: 'hard-code an integration path in the discovery test', apply: { file: discoveryTests, append: "\nconst hardCoded = gateSelects('test/integration/account-guide.test.ts')\n" } },
  { test: 'does not hold a proof whose restored run exits non-zero without a failing assertion', file: proofTests, mutation: 'ignore the restored exit status', apply: { file: judge, find: 'restored.status === 0 && ', replace: '' } },
  { test: 'does not hold a scratch proof whose restored run still fails for another reason', file: proofTests, mutation: 'require a clean restored run only for non-scratch proofs', apply: { file: judge, find: 'held: failedAsExpected && namesScratch && restoredOk', replace: 'held: failedAsExpected && namesScratch && (scratch !== undefined || restoredOk)' } },
  { test: 'holds a scratch proof that fails naming the scratch file and restores to an exit of zero', file: proofTests, mutation: 'require the diagnostic to omit the scratch path', apply: { file: judge, find: 'mutated.message.includes(scratch) && ', replace: '!mutated.message.includes(scratch) && ' } },
  { test: 'runs scratch proofs through pnpm test:gate and mutation proofs through the focused test', file: proofTests, mutation: 'run every proof through the focused test', apply: { file: judge, find: "return 'create' in proof.apply ? 'gate' : 'vitest'", replace: "return 'vitest'" } },
  { test: 'has a mutation proof for every registration test and both discovery tests', file: proofTests, mutation: 'rename the failure report proof row', apply: { file: 'test/support/guard-proofs.ts', find: '{ test: failureReportName,', replace: "{ test: 'renamed'," } },
  ...nonNegotiableTitles.map((title): Proof => ({ test: registrationName('title', title), file: proofTests, mutation: `drop the proof for ${JSON.stringify(title)}`, apply: { file: 'test/support/guard-proofs.ts', find: '...nonNegotiableTitles.map((title): Proof =>', replace: `...nonNegotiableTitles.filter(title => title !== ${JSON.stringify(title)}).map((title): Proof =>` } })),
  ...testQualitySentences.map((sentence): Proof => ({ test: registrationName('sentence', sentence), file: proofTests, mutation: `drop the proof for ${JSON.stringify(sentence)}`, apply: { file: 'test/support/guard-proofs.ts', find: '...testQualitySentences.map((sentence): Proof =>', replace: `...testQualitySentences.filter(sentence => sentence !== ${JSON.stringify(sentence)}).map((sentence): Proof =>` } })),
  ...requiredPointers.map((pointer): Proof => ({ test: registrationName('pointer', pointer), file: proofTests, mutation: `drop the proof for ${JSON.stringify(pointer)}`, apply: { file: 'test/support/guard-proofs.ts', find: '...requiredPointers.map((pointer): Proof =>', replace: `...requiredPointers.filter(pointer => pointer !== ${JSON.stringify(pointer)}).map((pointer): Proof =>` } })),
]
}
