import { spawnSync } from 'node:child_process'
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

type Mutation = { file: string; find: string; replace: string } | { file: string; append: string } | { create: string; content: string }

type Proof = { test: string; file: string; mutation: string; apply: Mutation }

const agentsTests = 'test/agents-md.test.ts'
const discoveryTests = 'test/test-discovery.test.ts'
const guard = 'test/support/agents-guard.ts'
const discovery = 'test/support/discovery-guard.ts'

const liveName = 'selects every test-like file in the repository through a command that pnpm test:gate or pnpm test:full runs'

const proofs: Proof[] = [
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
  { test: 'counts the title "Audit before editing." toward the pasted-text limit', file: agentsTests, mutation: 'drop that title from the title list', apply: { file: guard, find: "  'Audit before editing.',\n", replace: '' } },
  { test: 'counts the sentence "Mock only true external boundaries" toward the pasted-text limit', file: agentsTests, mutation: 'drop that sentence from the sentence list', apply: { file: guard, find: "  'Mock only true external boundaries',\n", replace: '' } },
  { test: 'treats case variants of pasted titles, sentences and the marker as not pasted', file: agentsTests, mutation: 'lowercase the text before matching', apply: { file: guard, find: 'return needles.filter(needle => text.includes(needle))', replace: 'return needles.filter(needle => text.toLowerCase().includes(needle.toLowerCase()))' } },
  { test: 'fails when two Non-negotiable lines are pasted', file: agentsTests, mutation: 'require three pasted titles', apply: { file: guard, find: 'titles.length >= 2', replace: 'titles.length >= 3' } },
  { test: 'fails on the BEGIN canonical test-quality rules marker alone', file: agentsTests, mutation: 'ignore the marker', apply: { file: guard, find: 'if (marker) failures', replace: 'if (false) failures' } },
  { test: 'passes the three listed pointer lines', file: agentsTests, mutation: 'add a pointer line to the title list', apply: { file: guard, find: "  'Audit before editing.',\n", replace: "  'Audit before editing.',\n  'Read the canonical test-quality rules in the verification skill.',\n  'Follow the bstack Non-negotiables in /bstack-mode.',\n" } },
  { test: 'keeps "Read the canonical test-quality rules in the verification skill."', file: agentsTests, mutation: 'remove the pointer line from AGENTS.md', apply: { file: 'AGENTS.md', find: '- Read the canonical test-quality rules in the verification skill.\n', replace: '' } },
  { test: 'fails naming a test-like file the gate patterns cannot run', file: discoveryTests, mutation: 'stop flagging unselected .node files', apply: { file: discovery, find: 'if (!gateSelects(path)) failures.push(`${path}: test-like file neither command selects`)', replace: '' } },
  { test: 'fails naming a vitest file the gate and package patterns skip', file: discoveryTests, mutation: 'stop flagging unselected vitest files', apply: { file: discovery, find: 'if (!gateSelects(path)) failures.push(`${path}: not selected by pnpm test:gate or pnpm test:full`)', replace: '' } },
  { test: 'fails naming any test-named file inside a helper folder', file: discoveryTests, mutation: 'stop flagging test-named helper files', apply: { file: discovery, find: "if (isTestLikeName(path)) failures.push(`${path}: helper folder file is named like a test`)", replace: '' } },
  { test: 'fails naming a test-named file inside the snapshot folder', file: discoveryTests, mutation: 'remove test/__snapshots__ from the helper folders', apply: { file: discovery, find: "  'test/__snapshots__',\n", replace: '' } },
  { test: 'does not select a file that the required commands exclude even when a broad include glob matches it', file: discoveryTests, mutation: 'select any file under test/integration', apply: { file: discoveryTests, find: 'const gateSelects = (path: string) => selected.has(path)', replace: "const gateSelects = (path: string) => selected.has(path) || path.startsWith('test/integration/')" } },
  { test: 'accepts a gated test file and an ordinary helper file', file: discoveryTests, mutation: 'flag every helper path', apply: { file: discovery, find: "      if (isTestLikeName(path)) failures.push(`${path}: helper folder file is named like a test`)", replace: "      failures.push(`${path}: helper`)" } },
  { test: liveName, file: discoveryTests, mutation: 'add scratch test/scratch.node.ts', apply: { create: 'test/scratch.node.ts', content: 'export {}\n' } },
  { test: liveName, file: discoveryTests, mutation: 'add scratch test/support/scratch.node.ts', apply: { create: 'test/support/scratch.node.ts', content: 'export {}\n' } },
  { test: 'keeps the explicit exclude lists free of files that no longer exist', file: discoveryTests, mutation: 'add a stale exclude entry', apply: { file: 'scripts/test-gate.ts', find: "    'test/browser/**',\n", replace: "    'test/browser/**',\n    'test/gone-for-good.test.ts',\n" } },
]

const root = fileURLToPath(new URL('../..', import.meta.url))

function copyTracked(target: string) {
  const listed = spawnSync('git', ['-C', root, 'ls-files', '-z'], { encoding: 'utf8' }).stdout.split('\0').filter(Boolean)
  for (const path of listed) {
    if (!existsSync(join(root, path))) continue
    mkdirSync(dirname(join(target, path)), { recursive: true })
    copyFileSync(join(root, path), join(target, path))
  }
  for (const args of [['init', '-q'], ['add', '-A'], ['-c', 'user.name=prove', '-c', 'user.email=prove@example.invalid', 'commit', '-q', '-m', 'copy']]) spawnSync('git', ['-C', target, ...args])
  writeFileSync(join(target, '.git/info/exclude'), 'node_modules\nprove-result.json\n')
  symlinkSync(join(root, 'node_modules'), join(target, 'node_modules'))
  if (existsSync(join(root, 'tools/node_modules'))) symlinkSync(join(root, 'tools/node_modules'), join(target, 'tools/node_modules'))
}

function apply(target: string, mutation: Mutation) {
  if ('create' in mutation) {
    writeFileSync(join(target, mutation.create), mutation.content)
    return () => rmSync(join(target, mutation.create))
  }
  const path = join(target, mutation.file)
  const original = readFileSync(path, 'utf8')
  if ('append' in mutation) writeFileSync(path, original + mutation.append)
  else {
    if (!original.includes(mutation.find)) throw new Error(`mutation target not found in ${mutation.file}: ${mutation.find}`)
    writeFileSync(path, original.replace(mutation.find, () => mutation.replace))
  }
  return () => writeFileSync(path, original)
}

function runTest(target: string, file: string, name: string) {
  const outputFile = join(target, 'prove-result.json')
  rmSync(outputFile, { force: true })
  spawnSync(process.execPath, [join(target, 'node_modules/vitest/vitest.mjs'), 'run', '--config', 'vitest.gate.config.ts', file, '-t', name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), '--reporter=json', `--outputFile=${outputFile}`],
    { cwd: target, encoding: 'utf8' })
  const report = JSON.parse(readFileSync(outputFile, 'utf8')) as { testResults: { assertionResults: { title: string; status: string; failureMessages: string[] }[] }[] }
  const results = report.testResults.flatMap(result => result.assertionResults)
  const failed = results.find(result => result.status === 'failed')
  return { ran: results.length, passed: results.filter(result => result.status === 'passed').length, failure: failed?.failureMessages[0]?.split('\n')[0], message: failed?.failureMessages.join('\n') ?? '' }
}

const target = mkdtempSync(join(tmpdir(), 'prove-guards-'))
let problems = 0
try {
  copyTracked(target)
  for (const proof of proofs) {
    const restore = apply(target, proof.apply)
    const mutated = runTest(target, proof.file, proof.test)
    restore()
    const restored = runTest(target, proof.file, proof.test)
    const scratch = 'create' in proof.apply ? proof.apply.create : undefined
    const live = scratch !== undefined
    const restoredOk = restored.failure === undefined && restored.passed > 0
    const ok = mutated.failure !== undefined && (live ? mutated.failure !== restored.failure : restoredOk)
    if (!ok) problems += 1
    console.log([
      `test: ${proof.test}`,
      `  mutation: ${proof.mutation}`,
      `  failing assertion: ${mutated.failure ?? 'NONE (test still passed)'}`,
      `  after restore: ${restoredOk ? 'pass' : live ? `still red only from the unselected files, with one fewer entry: ${restored.failure}` : `FAIL ${restored.failure ?? 'no test ran'}`}`,
    ].join('\n'))
  }
} finally {
  rmSync(target, { recursive: true, force: true })
}
console.log(`${proofs.length - problems}/${proofs.length} proofs held`)
process.exit(problems === 0 ? 0 : 1)
