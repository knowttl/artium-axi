import { spawn } from 'node:child_process'
import { mkdirSync } from 'node:fs'
import { resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const tsc = fileURLToPath(import.meta.resolve('typescript/bin/tsc'))
const typeChecks: string[][] = [
  [tsc, '--noEmit', '--incremental', '--tsBuildInfoFile', '.tmp-lint/tsconfig.tsbuildinfo'],
  [tsc, '-p', 'tsconfig.scripts.json', '--incremental', '--tsBuildInfoFile', '.tmp-lint/tsconfig.scripts.tsbuildinfo'],
  [tsc, '-p', 'tsconfig.axi-check.json', '--incremental', '--tsBuildInfoFile', '.tmp-lint/tsconfig.axi-check.tsbuildinfo'],
  [tsc, '-p', 'tsconfig.client.json', '--incremental', '--tsBuildInfoFile', '.tmp-lint/tsconfig.client.tsbuildinfo'],
]
const scriptChecks: string[][] = [
  ['--check', 'scripts/axi-check.ts'],
  ['scripts/tls-policy.ts'],
  ['scripts/access-policy.ts'],
  ['scripts/scoped-pins.ts'],
  ['scripts/tool-process-policy.ts'],
]

function labelFor(args: string[]) {
  return args.map(arg => arg.startsWith('/') ? 'tsc' : arg).join(' ')
}

export function run(args: string[], executable = process.execPath) {
  return new Promise<{ args: string[]; status: number; seconds: number; output: string }>(resolvePromise => {
    const started = performance.now()
    const label = labelFor(args)
    console.error(`lint: start ${label}`)
    const child = spawn(executable, args, { stdio: ['ignore', 'pipe', 'pipe'] })
    const chunks: Buffer[] = []
    child.stdout.on('data', chunk => chunks.push(chunk))
    child.stderr.on('data', chunk => chunks.push(chunk))
    let finished = false
    const finish = (status: number, output: string, seconds: number) => {
      if (finished) return
      finished = true
      console.error(`lint: ${status === 0 ? 'ok' : 'FAILED'} ${label} (${seconds.toFixed(1)}s)`)
      if (status !== 0) console.error(output.trimEnd())
      resolvePromise({ args, status, seconds, output })
    }
    child.on('error', error => finish(1, String(error), 0))
    child.on('close', status => finish(status ?? 1, Buffer.concat(chunks).toString('utf8'), (performance.now() - started) / 1000))
  })
}

const maxScriptConcurrency = 4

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

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  mkdirSync('.tmp-lint', { recursive: true })
  const [typeResults, scriptResults] = await Promise.all([
    runWithConcurrency(typeChecks, 4),
    runWithConcurrency(scriptChecks, maxScriptConcurrency),
  ])
  const results = [...typeResults, ...scriptResults]
  process.exitCode = results.every(result => result.status === 0) ? 0 : 1
}
