import { spawnSync } from 'node:child_process'
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

import type { Mutation, Proof, ProofTables } from './guard-proofs.js'
import type { judgeProof as judgeProofType } from './prove-judge.js'

const supportUrl = (name: string) => String(new URL(name, import.meta.url))
const { buildProofs } = await import(supportUrl('./guard-proofs.ts')) as { buildProofs: (tables: ProofTables) => Proof[] }
const { judgeProof } = await import(supportUrl('./prove-judge.ts')) as { judgeProof: typeof judgeProofType }
const tables = await import(supportUrl('./agents-guard.ts')) as ProofTables
const proofs = buildProofs(tables)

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
  const child = spawnSync(process.execPath, [join(target, 'node_modules/vitest/vitest.mjs'), 'run', '--config', 'vitest.gate.config.ts', file, '-t', name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), '--reporter=json', `--outputFile=${outputFile}`],
    { cwd: target, encoding: 'utf8' })
  const report = JSON.parse(readFileSync(outputFile, 'utf8')) as { testResults: { assertionResults: { title: string; status: string; failureMessages: string[] }[] }[] }
  const results = report.testResults.flatMap(result => result.assertionResults)
  const failed = results.find(result => result.status === 'failed')
  return { ran: results.length, passed: results.filter(result => result.status === 'passed').length, failure: failed?.failureMessages[0]?.split('\n')[0], message: failed?.failureMessages.join('\n') ?? '', status: child.status }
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
    const { held, restoredOk } = judgeProof(mutated, restored, scratch)
    if (!held) problems += 1
    console.log([
      `test: ${proof.test}`,
      `  mutation: ${proof.mutation}`,
      `  failing assertion: ${mutated.failure ?? 'NONE (test still passed)'}`,
      ...(live ? [`  diagnostic names ${scratch}: ${mutated.message.includes(scratch)}`] : []),
      `  after restore: ${restoredOk ? 'pass' : live ? `still red only from the unselected files: ${restored.failure}` : `FAIL ${restored.failure ?? 'no test ran'}`}`,
    ].join('\n'))
  }
} finally {
  rmSync(target, { recursive: true, force: true })
}
console.log(`${proofs.length - problems}/${proofs.length} proofs held`)
process.exit(problems === 0 ? 0 : 1)
