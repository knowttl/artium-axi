import { spawnSync } from 'node:child_process'
import { copyFileSync, cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

import type { Mutation, Proof, ProofTables } from './guard-proofs.js'
import type { commandFor as commandForType, judgeProof as judgeProofType, RunResult } from './prove-judge.js'

const supportUrl = (name: string) => String(new URL(name, import.meta.url))
const { buildProofs } = await import(supportUrl('./guard-proofs.ts')) as { buildProofs: (tables: ProofTables) => Proof[] }
const { commandFor, judgeProof } = await import(supportUrl('./prove-judge.ts')) as { commandFor: typeof commandForType; judgeProof: typeof judgeProofType }
const tables = await import(supportUrl('./agents-guard.ts')) as ProofTables
const only = process.argv[2]
const proofs = buildProofs(tables).filter(proof => only === undefined || proof.test.includes(only) || proof.mutation.includes(only))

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
  const built = join(root, 'src/server/admin/client')
  if (existsSync(built)) cpSync(built, join(target, 'src/server/admin/client'), { recursive: true })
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

const ansi = /\u001b\[[0-9;]*m/g

function runTest(target: string, proof: Proof): RunResult {
  const outputFile = join(target, 'prove-result.json')
  rmSync(outputFile, { force: true })
  const child = spawnSync(process.execPath, [join(target, 'node_modules/vitest/vitest.mjs'), 'run', '--config', 'vitest.gate.config.ts', proof.file, '-t', proof.test.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), '--reporter=json', `--outputFile=${outputFile}`],
    { cwd: target, encoding: 'utf8' })
  if (!existsSync(outputFile)) return { ran: 0, passed: 0, failure: undefined, message: `${child.stdout}${child.stderr}`, status: child.status }
  const report = JSON.parse(readFileSync(outputFile, 'utf8')) as { testResults: { assertionResults: { title: string; status: string; failureMessages: string[] }[] }[] }
  const results = report.testResults.flatMap(result => result.assertionResults)
  const failed = results.filter(result => result.status === 'failed')
  return {
    ran: results.length,
    passed: results.filter(result => result.status === 'passed').length,
    failure: failed[0]?.failureMessages[0]?.split('\n')[0],
    message: failed.flatMap(result => result.failureMessages).join('\n'),
    status: child.status,
    unexpectedFailures: failed.filter(result => result.title !== proof.test).map(result => result.title),
  }
}

function runGate(target: string, proof: Proof): RunResult {
  const child = spawnSync('pnpm', ['test:gate'], { cwd: target, encoding: 'utf8', maxBuffer: 1 << 28, env: { ...process.env, NO_COLOR: '1', FORCE_COLOR: '0' } })
  const text = `${child.stdout}${child.stderr}`.replace(ansi, '')
  const failLines = text.split('\n').map(line => line.trim()).filter(line => line.startsWith('FAIL '))
  const summary = /Tests\s+(?:\d+ failed \| )?(\d+) passed/.exec(text)
  return {
    ran: failLines.length,
    passed: summary ? Number(summary[1]) : 0,
    failure: failLines[0],
    message: text,
    status: child.status,
    unexpectedFailures: failLines.filter(line => !line.includes(proof.test)),
  }
}

const run = (target: string, proof: Proof) => commandFor(proof) === 'gate' ? runGate(target, proof) : runTest(target, proof)

const target = mkdtempSync(join(tmpdir(), 'prove-guards-'))
let problems = 0
try {
  copyTracked(target)
  for (const proof of proofs) {
    const restore = apply(target, proof.apply)
    const mutated = run(target, proof)
    restore()
    const restored = run(target, proof)
    const scratch = 'create' in proof.apply ? proof.apply.create : undefined
    const { held, restoredOk } = judgeProof(mutated, restored, scratch)
    if (!held) problems += 1
    console.log([
      `test: ${proof.test}`,
      `  mutation: ${proof.mutation}`,
      `  command: ${commandFor(proof) === 'gate' ? 'pnpm test:gate' : 'vitest run (focused)'}`,
      `  failing output (exit ${mutated.status}): ${mutated.failure ?? 'NONE (test still passed)'}`,
      ...(scratch === undefined ? [] : [`  diagnostic names ${scratch}: ${mutated.message.includes(scratch)}`]),
      ...((mutated.unexpectedFailures ?? []).length > 0 ? [`  unexpected failures: ${mutated.unexpectedFailures?.join(' | ')}`] : []),
      `  after restore (exit ${restored.status}): ${restoredOk ? 'pass' : `FAIL ${restored.failure ?? 'no test ran'}`}`,
    ].join('\n'))
  }
} finally {
  rmSync(target, { recursive: true, force: true })
}
console.log(`${proofs.length - problems}/${proofs.length} proofs held`)
process.exit(problems === 0 ? 0 : 1)
