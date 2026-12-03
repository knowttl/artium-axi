import { spawn } from 'node:child_process'
import { mkdirSync } from 'node:fs'
import { fileURLToPath } from 'node:url'

const tsc = fileURLToPath(import.meta.resolve('typescript/bin/tsc'))
mkdirSync('.tmp-lint', { recursive: true })
const checks: string[][] = [
  [tsc, '--noEmit', '--incremental', '--tsBuildInfoFile', '.tmp-lint/tsconfig.tsbuildinfo'],
  [tsc, '-p', 'tsconfig.scripts.json', '--incremental', '--tsBuildInfoFile', '.tmp-lint/tsconfig.scripts.tsbuildinfo'],
  [tsc, '-p', 'tsconfig.axi-check.json', '--incremental', '--tsBuildInfoFile', '.tmp-lint/tsconfig.axi-check.tsbuildinfo'],
  [tsc, '-p', 'tsconfig.client.json', '--incremental', '--tsBuildInfoFile', '.tmp-lint/tsconfig.client.tsbuildinfo'],
  ['--check', 'scripts/axi-check.ts'],
  ['scripts/tls-policy.ts'],
  ['scripts/flaky-test-patterns.ts'],
  ['scripts/scoped-pins.ts'],
]

function run(args: string[]) {
  return new Promise<{ args: string[]; status: number; seconds: number; output: string }>(resolve => {
    const started = performance.now()
    const child = spawn(process.execPath, args, { stdio: ['ignore', 'pipe', 'pipe'] })
    const chunks: Buffer[] = []
    child.stdout.on('data', chunk => chunks.push(chunk))
    child.stderr.on('data', chunk => chunks.push(chunk))
    child.on('error', error => resolve({ args, status: 1, seconds: 0, output: String(error) }))
    child.on('close', status => resolve({ args, status: status ?? 1, seconds: (performance.now() - started) / 1000,
      output: Buffer.concat(chunks).toString('utf8') }))
  })
}

const maxConcurrency = 2

async function runWithConcurrency(items: string[][], limit: number) {
  const results = new Array<Awaited<ReturnType<typeof run>>>(items.length)
  let next = 0
  const worker = async () => {
    while (next < items.length) {
      const index = next++
      results[index] = await run(items[index])
    }
  }
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker))
  return results
}

const results = await runWithConcurrency(checks, maxConcurrency)
for (const { args, status, seconds, output } of results) {
  const label = args.map(arg => arg.startsWith('/') ? 'tsc' : arg).join(' ')
  console.error(`lint: ${status === 0 ? 'ok' : 'FAILED'} ${label} (${seconds.toFixed(1)}s)`)
  if (status !== 0) console.error(output.trimEnd())
}
process.exitCode = results.every(result => result.status === 0) ? 0 : 1
