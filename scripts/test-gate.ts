import { spawn, spawnSync, type ChildProcess } from 'node:child_process'
import { createHash } from 'node:crypto'
import { chmodSync, closeSync, constants, existsSync, fstatSync, lstatSync, mkdirSync, openSync, readdirSync, readFileSync, renameSync, statSync, unlinkSync, writeFileSync } from 'node:fs'
import { homedir, tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'
import { encode } from '@toon-format/toon'

const help = 'node scripts/test-gate.ts [--base <commit>] [--plan] [--fresh]\n' +
  'Run the full local gate against the unique merge base with origin/main.\n' +
  '--base <commit>  Use an explicit ancestor instead.\n' +
  '--plan           Print the gate plan and input identity without running checks.\n' +
  '--fresh          Run the checks even when an identical pass is recorded.\n' +
  'Examples: pnpm test:gate; pnpm test:gate --plan; pnpm test:gate --fresh'
const recordedEnvironment = /^(?:CI|TZ|LANG|LC_ALL|NODE_ENV|NODE_OPTIONS|NODE_EXTRA_CA_CERTS|ARTIUM_.*)$/
const unrecordedEnvironment = new Set(['ARTIUM_AXI_GATE_RECORDS'])
const recordRetentionMs = 30 * 24 * 60 * 60 * 1000

function git(root: string, args: string[], env: NodeJS.ProcessEnv = process.env) {
  const result = spawnSync('git', ['-C', root, ...args], { encoding: 'utf8', env })
  return result.status === 0 ? result.stdout.trimEnd() : null
}

type ContainerRule = { match: RegExp; reason: string }

const packageTestPattern = /^test\/(?:npm-package|client-package)\.test\.ts$/

const generatedReferences = new Map([
  ['docs/errors.md', 'scripts/errors-reference.ts'],
  ['docs/awx-parity-matrix.md', 'scripts/awx-parity.mjs'],
])

const browserInputRules: RegExp[] = [
  /^test\/browser\/.*\.(?:mjs|mts|ts)$/,
  /^test\/fake-service\/browser-auth\.mjs$/,
]

const containerInputRules: ContainerRule[] = [
  { match: /^Dockerfile$/, reason: 'production container image definition' },
  { match: /^\.dockerignore$/, reason: 'production container build context filter' },
  { match: /^(?:docker-)?compose(?:\.[^/]+)?\.ya?ml$/, reason: 'Docker Compose deployment definition' },
  { match: /^scripts\/build.*\.mjs$/, reason: 'container image and bundle build scripts' },
  { match: /^scripts\/(?:install-gh|native-smoke|falcon-smoke)\.mjs$/, reason: 'scripts packaged and run inside Dockerfile' },
  { match: /^scripts\/(?:container-checks|fake-services|mg-headless-check|runner-container-check|walking-skeleton|host-limits)\.mjs$/, reason: 'container acceptance harness scripts' },
  { match: /^bin\//, reason: 'packaged container server executable' },
  { match: /^libexec\//, reason: 'packaged container helper executables' },
  { match: /^tools\//, reason: 'pinned upstream tools and inventories packaged in the image' },
  { match: /^(?:package\.json|pnpm-lock\.yaml|tsconfig\.json)$/, reason: 'root manifests and TypeScript config packaged in the image' },
  { match: /^test\/fake-service\/(?!browser-auth\.mjs$)/, reason: 'fake-service image, TLS helper and container probes' },
  { match: /^test\/runner\//, reason: 'runner container image and probes' },
  { match: /^test\/walking-skeleton\//, reason: 'walking-skeleton container image and probes' },
  { match: /^test\/fake-tool\//, reason: 'fake tool fixtures packaged in runner container image' },
]

export function selectGate(root: string, { base }: { base?: string } = {}, env: NodeJS.ProcessEnv = process.env) {
  const tracked = git(root, ['ls-files', '-z'], env)
  const untracked = git(root, ['ls-files', '--others', '--exclude-standard', '-z'], env)
  if (tracked === null || untracked === null) throw new Error('Cannot enumerate repository inputs')
  const files = [...new Set((tracked + '\0' + untracked).split('\0').filter(Boolean))].sort()
  const head = git(root, ['rev-parse', '--verify', 'HEAD'], env)
  const bases = base === undefined
    ? git(root, ['merge-base', '--all', 'HEAD', 'refs/remotes/origin/main'], env)?.split('\n')
    : git(root, ['rev-parse', '--verify', '--end-of-options', `${base}^{commit}`], env)?.split('\n')
  const selectedBase = bases?.length === 1 && git(root, ['merge-base', '--is-ancestor', bases[0], 'HEAD'], env) !== null
    ? bases[0] : null
  const diff = selectedBase === null ? null : git(root, ['diff', '--name-only', '--no-renames', '-z', selectedBase, '--'], env)
  const changed = [...new Set(((diff ?? '') + '\0' + untracked).split('\0').filter(Boolean))].sort()
  const hash = createHash('sha256').update(process.version)
  for (const file of files) {
    const bytes = existsSync(resolve(root, file)) ? readFileSync(resolve(root, file)) : null
    hash.update(JSON.stringify([file, bytes?.length ?? null]) + '\n')
    if (bytes) hash.update(bytes)
  }
  const tests = files.filter(file => /^(src|test\/(?!browser\/)).*\.test\.ts$/.test(file) &&
    !packageTestPattern.test(file) && existsSync(resolve(root, file)))
  const referenceChecks = new Set(['scripts/errors-reference.ts'])
  for (const file of changed) {
    if (generatedReferences.has(file)) referenceChecks.add(generatedReferences.get(file)!)
  }
  const browser = changed.some(file => browserInputRules.some(rule => rule.test(file)) &&
    (existsSync(resolve(root, file)) || /^test\/browser\/.*\.test\.ts$/.test(file)))
  const axiCheck = changed.includes('scripts/axi-check.ts') && existsSync(resolve(root, 'scripts/axi-check.ts'))
  const containerMatches = selectedBase === null || diff === null
    ? []
    : changed.filter(file => containerInputRules.some(rule => rule.match.test(file)))
  const containers = selectedBase === null || diff === null
    ? { run: false, matched: [] as string[], reason: 'missing or ambiguous ancestor base; skipping pnpm test:containers' }
    : containerMatches.length > 0
      ? { run: true, matched: containerMatches, reason: `container inputs changed: ${containerMatches.join(', ')}` }
      : { run: false, matched: [] as string[], reason: 'no container inputs changed; skipping pnpm test:containers' }
  const reasons = selectedBase === null || diff === null
    ? ['missing or ambiguous ancestor base']
    : ['full default Vitest suite']
  const checks: [string, ...string[]][] = [
    ...[...referenceChecks].map((script): [string, ...string[]] => ['node', script]),
    ['node', 'scripts/upstream-inventory.mjs'],
    ['node', 'scripts/mg-headless-schema.ts'],
    ['pnpm', 'lint'],
    ['pnpm', 'exec', 'vitest', 'run'],
    ['pnpm', 'test:packages'],
  ]
  if (browser) checks.push(['pnpm', 'test:browser'])
  if (axiCheck) checks.push(['pnpm', 'test:axi'])
  if (containers.run) checks.push(['pnpm', 'test:containers'])
  return { mode: 'full', reasons, base: selectedBase, head, inputSha256: hash.digest('hex'),
    node: process.version, changed, tests, checks, containers }
}

function recordDirectory() {
  return process.env.ARTIUM_AXI_GATE_RECORDS ?? join(process.env.XDG_STATE_HOME ?? join(homedir(), '.local/state'), 'artium-axi/test-gate')
}

function installedIdentity(root: string, env: NodeJS.ProcessEnv = process.env) {
  const digest = (path: string) => existsSync(path) ? createHash('sha256').update(readFileSync(path)).digest('hex') : null
  return { pnpm: env.npm_config_user_agent?.match(/^pnpm\/(\S+)/)?.[1] ?? null, platform: `${process.platform}-${process.arch}`,
    root: digest(resolve(root, 'node_modules/.pnpm/lock.yaml')), tools: digest(resolve(root, 'tools/node_modules/.pnpm/lock.yaml')) }
}

export function recordKey(root: string, plan: ReturnType<typeof selectGate>, env: NodeJS.ProcessEnv = process.env) {
  const environment = Object.entries(env).filter(([name]) => recordedEnvironment.test(name) && !unrecordedEnvironment.has(name))
    .sort(([left], [right]) => left < right ? -1 : 1)
  return createHash('sha256').update(JSON.stringify([plan.inputSha256, plan.base, plan.checks, installedIdentity(root, env), environment])).digest('hex')
}

function recordPass(key: string, plan: ReturnType<typeof selectGate>) {
  const directory = recordDirectory()
  mkdirSync(directory, { recursive: true })
  for (const name of readdirSync(directory)) {
    const path = join(directory, name)
    if (Date.now() - statSync(path).mtimeMs > recordRetentionMs) unlinkSync(path)
  }
  const path = join(directory, `${key}.json`)
  writeFileSync(`${path}.tmp`, JSON.stringify({ key, head: plan.head, base: plan.base, mode: plan.mode, checks: plan.checks, recordedAt: new Date().toISOString() }))
  renameSync(`${path}.tmp`, path)
}

type Check = string[]
type Outcome = { check: Check; exit: number | null; seconds: number }

const lockName = 'test-gate.lock'
export const testWorkerMarkerPrefix = 'artium-test-worker:'
const pfKthread = 0x00200000n

export type MarkedProcess = { pid: number; cmdline: string }

export function findMarkedProcesses(
  marker: string,
  { exact = false, platform = process.platform, procRoot = '/proc' }: { exact?: boolean; platform?: NodeJS.Platform; procRoot?: string } = {},
): MarkedProcess[] {
  if (platform !== 'linux') return []
  const entries = readdirSync(procRoot)
  const matches: MarkedProcess[] = []
  for (const entry of entries) {
    if (!/^\d+$/.test(entry)) continue
    let stat: string
    try { stat = readFileSync(join(procRoot, entry, 'stat'), 'utf8') } catch { continue }
    const closeParen = stat.lastIndexOf(')')
    if (closeParen === -1) continue
    const fields = stat.slice(closeParen + 2).split(' ')
    const state = fields[0]
    if (!state || state === 'Z' || state === 'X' || state === 'x') continue
    if (!fields[6] || !/^\d+$/.test(fields[6]) || (BigInt(fields[6]) & pfKthread) !== 0n) continue
    let rawCmdline: string
    try { rawCmdline = readFileSync(join(procRoot, entry, 'cmdline'), 'utf8') } catch { continue }
    const argv = rawCmdline.split('\0').filter(Boolean)
    if (exact ? argv.some(arg => arg === marker) : argv.some(arg => arg.startsWith(marker))) {
      matches.push({ pid: Number(entry), cmdline: argv.join(' ') })
    }
  }
  return matches.sort((left, right) => left.pid - right.pid)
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
  const sendKills = (strays: MarkedProcess[]) => {
    for (const stray of strays) {
      try { signalProcess(stray.pid, 'SIGKILL') } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== 'ESRCH') {
          throw new Error(`Failed to signal stray process pid=${stray.pid} cmdline=${JSON.stringify(stray.cmdline)}: ${(error as Error).message}`, { cause: error })
        }
      }
    }
  }
  const initial = findMarkedProcesses(marker, { exact: true, platform, procRoot })
  if (initial.length === 0) return
  sendKills(initial)
  await new Promise<void>((resolvePromise, rejectPromise) => {
    let settled = false
    let poll: ReturnType<typeof setInterval> | undefined
    let timer: ReturnType<typeof setTimeout> | undefined
    const done = (error?: Error) => {
      if (settled) return
      settled = true
      if (poll) clearInterval(poll)
      if (timer) clearTimeout(timer)
      if (error) rejectPromise(error)
      else resolvePromise()
    }
    const check = () => {
      try {
        const remaining = findMarkedProcesses(marker, { exact: true, platform, procRoot })
        if (remaining.length === 0) done()
        else sendKills(remaining)
      } catch (error) {
        done(error instanceof Error ? error : new Error(String(error)))
      }
    }
    poll = setInterval(check, pollIntervalMs)
    timer = setTimeout(() => {
      try {
        const remaining = findMarkedProcesses(marker, { exact: true, platform, procRoot })
        if (remaining.length === 0) { done(); return }
        const details = remaining.map(stray => `pid=${stray.pid} cmdline=${JSON.stringify(stray.cmdline)}`).join(', ')
        done(new Error(`Stray marked processes survived teardown after ${deadlineMs}ms: ${details}`))
      } catch (error) {
        done(error instanceof Error ? error : new Error(String(error)))
      }
    }, deadlineMs)
    check()
  })
}

export function checkStrayMarkedProcesses(
  { prefix = testWorkerMarkerPrefix, platform = process.platform, procRoot = '/proc' }: {
    prefix?: string; platform?: NodeJS.Platform; procRoot?: string
  } = {},
) {
  if (platform !== 'linux') {
    return { status: 'skipped' as const, reason: `stray-process check skipped on non-Linux platform (${platform})`, processes: [] as MarkedProcess[] }
  }
  let processes: MarkedProcess[]
  try { processes = findMarkedProcesses(prefix, { exact: false, platform, procRoot }) }
  catch (error) { return { status: 'error' as const, error: `cannot enumerate ${procRoot}: ${(error as Error).message}`, processes: [] as MarkedProcess[] } }
  return processes.length === 0 ? { status: 'pass' as const, processes } : { status: 'fail' as const, processes }
}

export function hostLockPath(tempBase = process.platform === 'win32' ? tmpdir() : '/tmp') {
  const uid = typeof process.getuid === 'function' ? process.getuid() : null
  return join(tempBase, uid === null ? 'artium-axi' : `artium-axi-${uid}`, lockName)
}

function runFlock(fd: number, nonBlocking: boolean) {
  return new Promise<{ status: number | null; stderr: string }>((resolvePromise, rejectPromise) => {
    const child = spawn('flock', [nonBlocking ? '-n' : '-x', '3'], { stdio: ['ignore', 'ignore', 'pipe', fd] })
    let stderr = ''
    child.stderr?.setEncoding('utf8')
    child.stderr?.on('data', chunk => { stderr += chunk })
    child.on('error', rejectPromise)
    child.on('close', status => resolvePromise({ status, stderr: stderr.trim() }))
  })
}

export async function acquireHostLock(lockPath: string) {
  const dir = dirname(lockPath)
  const uid = typeof process.getuid === 'function' ? process.getuid() : null
  mkdirSync(dir, { recursive: true, mode: 0o700 })
  const info = lstatSync(dir)
  if (!info.isDirectory() || (uid !== null && info.uid !== uid)) {
    throw new Error(`Lock directory is not an owned directory: ${dir}`)
  }
  chmodSync(dir, 0o700)
  const openFlags = constants.O_CREAT | constants.O_RDWR | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0)
  const fd = openSync(lockPath, openFlags, 0o600)
  try {
    if (!fstatSync(fd).isFile()) {
      throw new Error(`Lock path is not a regular file: ${lockPath}`)
    }
    const first = await runFlock(fd, true)
    if (first.status === 1 && !first.stderr) {
      process.stderr.write(`test-gate: waiting for another test:gate run to finish (${lockPath})\n`)
      const second = await runFlock(fd, false)
      if (second.status !== 0) {
        throw new Error(`Failed to acquire test-gate lock ${lockPath}: ${second.stderr || `flock exited ${second.status}`}`)
      }
    } else if (first.status !== 0) {
      throw new Error(`Failed to acquire test-gate lock ${lockPath}: ${first.stderr || `flock exited ${first.status}`}`)
    }
  } catch (error) {
    closeSync(fd)
    throw error
  }
  return () => { closeSync(fd) }
}

function isLintCheck(check: Check) {
  return check[0] === 'pnpm' && check[1] === 'lint'
}

function isVitestCheck(check: Check) {
  return check.includes('vitest')
}

function isHeavyStage(stage: Check[]) {
  return stage.some(check => isLintCheck(check) || isVitestCheck(check) || (check[0] === 'pnpm' && check[1] === 'test:packages'))
}

function runCheck(root: string, plan: ReturnType<typeof selectGate>, [command, ...args]: Check, children: Set<ChildProcess>) {
  return new Promise<Outcome>(resolvePromise => {
    const started = performance.now()
    const env = command === 'pnpm' && args[0] === 'lint' ? { ...process.env, ARTIUM_AXI_LINT_BASE: plan.base ?? '' } : process.env
    const streamed = args.includes('vitest') || args[0] === 'test:packages' || args[0] === 'test:containers'
    const child = spawn(command, args, { cwd: root, env, stdio: ['inherit', streamed ? 2 : 'pipe', streamed ? 2 : 'pipe'] })
    children.add(child)
    const chunks: Buffer[] = []
    child.stdout?.on('data', chunk => chunks.push(chunk))
    child.stderr?.on('data', chunk => chunks.push(chunk))
    const finish = (exit: number | null) => {
      children.delete(child)
      if (chunks.length) process.stderr.write(Buffer.concat(chunks))
      resolvePromise({ check: [command, ...args], exit, seconds: (performance.now() - started) / 1000 })
    }
    child.on('error', () => finish(127))
    child.on('close', code => finish(code))
  })
}

async function runStage(root: string, plan: ReturnType<typeof selectGate>, checks: Check[]) {
  console.log(encode({ stage: checks }))
  const children = new Set<ChildProcess>()
  let failure: Outcome | undefined
  await Promise.all(checks.map(async check => {
    const outcome = await runCheck(root, plan, check, children)
    console.log(encode({ check: outcome.check, exit: outcome.exit, seconds: outcome.seconds }))
    if (outcome.exit !== 0 && !failure) {
      failure = outcome
      for (const child of children) child.kill('SIGTERM')
    }
  }))
  return failure
}

export function runGatePlan(args: string[], root = process.cwd(), env: NodeJS.ProcessEnv = process.env) {
  let values
  try {
    ;({ values } = parseArgs({ args, options: { base: { type: 'string' }, plan: { type: 'boolean' },
      fresh: { type: 'boolean' }, help: { type: 'boolean' } }, strict: true, allowPositionals: false }))
  } catch (error) {
    return { status: 2, stdout: `${encode({ error: (error as Error).message, help: [help] })}\n` }
  }
  if (values.help) return { status: 0, stdout: `${help}\n` }
  const plan = selectGate(root, values, env)
  const key = recordKey(root, plan, env)
  return { status: 0, stdout: `${encode({ ...plan, record: key })}\n`, values, plan, key }
}

async function main() {
  const root = process.cwd()
  const planned = runGatePlan(process.argv.slice(2), root)
  process.stdout.write(planned.stdout)
  if (planned.status !== 0 || !planned.values || planned.values.plan) return planned.status
  const { values, plan, key } = planned
  const recorded = join(recordDirectory(), `${key}.json`)
  const reused = !values.fresh && existsSync(recorded)
  if (reused) console.log(encode({ reused: recorded }))
  const stageChecks = new Set(['test:packages', 'test:browser', 'test:axi', 'test:containers'])
  const stages = reused
    ? [plan.checks.filter(check => check[1] === 'test:packages')]
    : [
      plan.checks.filter(check => !stageChecks.has(check[1]) && !isLintCheck(check) && !isVitestCheck(check)),
      plan.checks.filter(isLintCheck),
      plan.checks.filter(isVitestCheck),
      plan.checks.filter(check => check[1] === 'test:packages'),
      plan.checks.filter(check => check[1] === 'test:browser'),
      plan.checks.filter(check => check[1] === 'test:axi'),
      plan.checks.filter(check => check[1] === 'test:containers'),
    ]
  let locked = false
  for (const stage of stages) {
    if (!stage.length) continue
    if (!locked && isHeavyStage(stage)) {
      await acquireHostLock(hostLockPath())
      locked = true
    }
    const failure = await runStage(root, plan, stage)
    let strayFailed = false
    if (stage.some(check => check.includes('vitest'))) {
      const strayCheck = checkStrayMarkedProcesses()
      if (strayCheck.status === 'skipped') {
        console.log(encode({ check: ['stray-processes'], skipped: true, reason: strayCheck.reason }))
      } else if (strayCheck.status === 'error') {
        process.stderr.write(`test-gate: ${strayCheck.error}\n`)
        console.log(encode({ check: ['stray-processes'], exit: 1, error: strayCheck.error }))
        strayFailed = true
      } else if (strayCheck.status === 'fail') {
        const details = strayCheck.processes.map(stray => `pid=${stray.pid} cmdline=${JSON.stringify(stray.cmdline)}`).join('\n')
        process.stderr.write(`test-gate: stray test worker processes survived Vitest:\n${details}\n`)
        console.log(encode({ check: ['stray-processes'], exit: 1, processes: strayCheck.processes }))
        strayFailed = true
      } else console.log(encode({ check: ['stray-processes'], exit: 0, count: 0 }))
    }
    if (failure) return failure.exit ?? 1
    if (strayFailed) return 1
  }
  if (!reused) recordPass(key, plan)
  return 0
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try { process.exitCode = await main() }
  catch (error) {
    console.log(encode({ error: (error as Error).message, help: ['Run pnpm test and pnpm test:packages for the full suite; repair the gate before delivery.'] }))
    process.exitCode = 1
  }
}
