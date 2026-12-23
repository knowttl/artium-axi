import { spawn } from 'node:child_process'
import { readdirSync, readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'
import { encode } from '@toon-format/toon'

const help = 'node scripts/test-gate.ts [--fast | --full] [--base <commit>] [--plan] [--fresh]\n' +
  '--fast   Run fast gate checks (pnpm test:gate).\n' +
  '--full   Run full local verification suite (pnpm test:full).\n' +
  '--plan   Print the gate plan without running checks.\n' +
  '--fresh  Accepted for compatibility; always runs fresh.'

export const testWorkerMarkerPrefix = 'artium-test-worker:'
export type MarkedProcess = { pid: number; cmdline: string }

export function findMarkedProcesses(
  marker: string,
  { exact = false, platform = process.platform, procRoot = '/proc' }: { exact?: boolean; platform?: NodeJS.Platform; procRoot?: string } = {},
): MarkedProcess[] {
  if (platform !== 'linux') return []
  const matches: MarkedProcess[] = []
  for (const entry of readdirSync(procRoot)) {
    if (!/^\d+$/.test(entry)) continue
    let stat: string
    try { stat = readFileSync(join(procRoot, entry, 'stat'), 'utf8') } catch { continue }
    const closeParen = stat.lastIndexOf(')')
    if (closeParen === -1) continue
    const fields = stat.slice(closeParen + 2).split(' ')
    if (!fields[0] || fields[0] === 'Z' || fields[0] === 'X' || fields[0] === 'x') continue
    if (!fields[6] || !/^\d+$/.test(fields[6]) || (BigInt(fields[6]) & 0x00200000n) !== 0n) continue
    let rawCmdline: string
    try { rawCmdline = readFileSync(join(procRoot, entry, 'cmdline'), 'utf8') } catch { continue }
    const argv = rawCmdline.split('\0').filter(Boolean)
    if (exact ? argv.some(arg => arg === marker) : argv.some(arg => arg.startsWith(marker))) {
      matches.push({ pid: Number(entry), cmdline: argv.join(' ') })
    }
  }
  return matches.sort((a, b) => a.pid - b.pid)
}

export async function killMarkedProcesses(
  marker: string,
  { deadlineMs = 5_000, pollIntervalMs = 20, platform = process.platform, procRoot = '/proc',
    signalProcess = (pid: number, signal: NodeJS.Signals) => process.kill(pid, signal) }: {
    deadlineMs?: number; pollIntervalMs?: number; platform?: NodeJS.Platform; procRoot?: string
    signalProcess?: (pid: number, signal: NodeJS.Signals) => void
  } = {},
) {
  if (platform !== 'linux') return
  const signalAll = (strays: MarkedProcess[]) => {
    for (const s of strays) {
      try { signalProcess(s.pid, 'SIGKILL') } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== 'ESRCH') throw error
      }
    }
  }
  const initial = findMarkedProcesses(marker, { exact: true, platform, procRoot })
  if (initial.length === 0) return
  signalAll(initial)
  const deadline = Date.now() + deadlineMs
  while (Date.now() < deadline) {
    const remaining = findMarkedProcesses(marker, { exact: true, platform, procRoot })
    if (remaining.length === 0) return
    signalAll(remaining)
    await new Promise(r => setTimeout(r, pollIntervalMs))
  }
  const remaining = findMarkedProcesses(marker, { exact: true, platform, procRoot })
  if (remaining.length > 0) {
    throw new Error(`Stray marked processes survived teardown after ${deadlineMs}ms: ${remaining.map(s => `pid=${s.pid}`).join(', ')}`)
  }
}

type Check = [string, ...string[]]

const isolated = (...check: Check): Check => ['python3', '-I', 'scripts/egress-isolation.py', ...check]
const hostOwnershipCheck: Check = ['pnpm', 'exec', 'vitest', 'run', '--config', 'vitest.host-ownership.config.ts']

function checksFor(mode: 'fast' | 'full'): Check[] {
  if (mode === 'fast') {
    return [
      isolated('node', 'scripts/errors-reference.ts'),
      isolated('node', 'scripts/tls-policy.ts'),
      isolated('node', 'scripts/access-policy.ts'),
      isolated('node', 'scripts/scoped-pins.ts'),
      isolated('pnpm', 'exec', 'vitest', 'run', '--config', 'vitest.gate.config.ts'),
      hostOwnershipCheck,
    ]
  }
  return [
    isolated('node', 'scripts/errors-reference.ts'),
    isolated('node', 'scripts/awx-parity.mjs'),
    isolated('node', 'scripts/upstream-inventory.mjs'),
    isolated('node', 'scripts/mg-headless-schema.ts'),
    isolated('pnpm', 'lint'),
    isolated('pnpm', 'test:node-extra'),
    isolated('pnpm', 'exec', 'vitest', 'run'),
    hostOwnershipCheck,
    isolated('pnpm', 'test:packages'),
    isolated('pnpm', 'test:browser'),
    isolated('pnpm', 'test:axi'),
    isolated('node', 'scripts/container-smoke.mjs'),
  ]
}

function runCheck(root: string, [command, ...args]: Check) {
  return new Promise<{ check: Check; exit: number; seconds: number }>(resolvePromise => {
    const started = performance.now()
    const child = spawn(command, args, { cwd: root, stdio: 'inherit' })
    child.on('error', () => resolvePromise({ check: [command, ...args], exit: 127, seconds: (performance.now() - started) / 1000 }))
    child.on('close', code => resolvePromise({ check: [command, ...args], exit: code ?? 1, seconds: (performance.now() - started) / 1000 }))
  })
}

async function main() {
  let values
  try {
    ;({ values } = parseArgs({
      options: { base: { type: 'string' }, plan: { type: 'boolean' }, fast: { type: 'boolean' }, full: { type: 'boolean' }, fresh: { type: 'boolean' }, help: { type: 'boolean' } },
      strict: true, allowPositionals: false,
    }))
    if (values.fast && values.full) throw new Error('--fast and --full cannot be combined')
  } catch (error) {
    console.log(encode({ error: (error as Error).message, help: [help] }))
    return 2
  }
  if (values.help) { console.log(help); return 0 }
  const mode = values.full ? 'full' : 'fast'
  const checks = checksFor(mode)
  console.log(encode({ mode, node: process.version, checks }))
  if (values.plan) return 0
  for (const check of checks) {
    const outcome = await runCheck(process.cwd(), check)
    console.log(encode(outcome))
    if (outcome.exit !== 0) return outcome.exit
  }
  return 0
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try { process.exitCode = await main() }
  catch (error) {
    console.log(encode({ error: (error as Error).message }))
    process.exitCode = 1
  }
}
