import { spawn, spawnSync, type ChildProcess } from 'node:child_process'
import { createHash } from 'node:crypto'
import { chmodSync, closeSync, constants, existsSync, fstatSync, ftruncateSync, lstatSync, mkdirSync, openSync, readdirSync, readFileSync, renameSync, statSync, unlinkSync, writeFileSync } from 'node:fs'
import { homedir, tmpdir } from 'node:os'
import { dirname, join, matchesGlob, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'
import { encode } from '@toon-format/toon'

const help = 'node scripts/test-gate.ts [--fast | --full] [--base <commit>] [--plan] [--fresh]\n' +
  'Run local checks against the unique merge base with origin/main.\n' +
  '--fast           Run the fast merge suite (pnpm test:gate) without the host lock.\n' +
  '--full           Run the merge suite and local acceptance smoke checks (pnpm test:full).\n' +
  '--base <commit>  Use an explicit ancestor instead.\n' +
  '--plan           Print the gate plan and input identity without running checks.\n' +
  '--fresh          Run the checks even when an identical pass is recorded.\n' +
  'ARTIUM_AXI_TEST_LOCK_TIMEOUT_SECONDS sets the host lock wait (default 300).\n' +
  'Examples: pnpm test:gate; pnpm test:gate --plan; pnpm test:full'
const recordedEnvironment = /^(?:CI|TZ|LANG|LC_ALL|NODE_ENV|NODE_OPTIONS|NODE_EXTRA_CA_CERTS|ARTIUM_.*)$/
const unrecordedEnvironment = new Set(['ARTIUM_AXI_GATE_RECORDS'])
const recordRetentionMs = 30 * 24 * 60 * 60 * 1000

function git(root: string, args: string[]) {
  const result = spawnSync('git', ['-C', root, ...args], { encoding: 'utf8' })
  return result.status === 0 ? result.stdout.trimEnd() : null
}

type ContainerRule = { match: RegExp; reason: string }

const packageTestPattern = /^test\/(?:npm-package|client-package)\.test\.ts$/

export const fastUnit = {
  include: ['src/**/*.test.ts', 'test/**/*.test.ts'],
  exclude: [
    'test/browser/**',
    'test/integration/**',
    'src/cli/network-help.test.ts',
    'src/cli/shodan-export.test.ts',
    'src/cli/shodan-radar.test.ts',
    'src/server/adapters/ado.test.ts',
    'src/server/adapters/awx.test.ts',
    'src/server/adapters/az.test.ts',
    'src/server/adapters/beyondtrust.test.ts',
    'src/server/adapters/checkpoint.test.ts',
    'src/server/adapters/classify.test.ts',
    'src/server/adapters/credential-profile.test.ts',
    'src/server/adapters/falcon.test.ts',
    'src/server/adapters/gh-writes.test.ts',
    'src/server/adapters/gh.test.ts',
    'src/server/adapters/gitea.test.ts',
    'src/server/adapters/hosted-status.test.ts',
    'src/server/adapters/hybrid.test.ts',
    'src/server/adapters/kubernetes.test.ts',
    'src/server/adapters/ldap.test.ts',
    'src/server/adapters/mg.test.ts',
    'src/server/adapters/network-reads.test.ts',
    'src/server/adapters/shodan.test.ts',
    'src/server/adapters/tenable.test.ts',
    'src/server/adapters/vectra.test.ts',
    'src/server/artifacts.test.ts',
    'src/server/auth/delegations.test.ts',
    'src/server/auth/local.test.ts',
    'src/server/health/preflight.test.ts',
    'src/server/policy/policy.test.ts',
    'src/server/policy/shodan-stream.test.ts',
    'src/server/runner/lifecycle.test.ts',
    'src/server/runner/mixed-trust.test.ts',
    'src/server/runner/pinned-http.test.ts',
    'src/server/runner/proxmox.test.ts',
    'src/server/runner/runner.test.ts',
    'src/server/runner/scan.test.ts',
    'src/server/shodan-preview.test.ts',
    'src/server/shodan-sessions.test.ts',
    'src/server/shodan-worker.test.ts',
    'src/server/store/backup.test.ts',
    'src/server/store/db.test.ts',
    'src/server/store/rotate-key.test.ts',
    'src/server/transfer.test.ts',
    'test/admin-client-assets.test.ts',
    'test/awx-package.test.ts',
    'test/awx-parity.test.ts',
    'test/certificate-inspection-view.test.ts',
    'test/cli-device.test.ts',
    'test/cli-refresh.test.ts',
    'test/cli-setup.test.ts',
    'test/cli.test.ts',
    'test/client-package.test.ts',
    'test/credential-form.test.ts',
    'test/design-system.test.ts',
    'test/fake-service-cleanup.test.ts',
    'test/fake-service.test.ts',
    'test/falcon-rtr-custody.test.ts',
    'test/flaky-test-patterns.test.ts',
    'test/frame.test.ts',
    'test/host-limits.test.ts',
    'test/hygiene.test.ts',
    'test/in-process-cli.test.ts',
    'test/instance-view.test.ts',
    'test/invitations-view.test.ts',
    'test/lint.test.ts',
    'test/npm-package.test.ts',
    'test/people-view.test.ts',
    'test/person-view.test.ts',
    'test/plugin-security-contract.test.ts',
    'test/provider-view.test.ts',
    'test/rest-axi.integration.test.ts',
    'test/role-view.test.ts',
    'test/roles-view.test.ts',
    'test/scoped-pins.test.ts',
    'test/sign-in-view.test.ts',
    'test/test-gate.test.ts',
    'test/tokens-view.test.ts',
    'test/tool-view.test.ts',
    'test/tools-view.test.ts',
  ],
}

export const fastIntegration = {
  include: ['test/integration/**/*.test.ts'],
  exclude: [
    'test/integration/account-guide.test.ts',
    'test/integration/admin-audit.test.ts',
    'test/integration/admin-providers.test.ts',
    'test/integration/admin-tokens.test.ts',
    'test/integration/admin-tools.test.ts',
    'test/integration/admin-users.test.ts',
    'test/integration/ado-artifact.test.ts',
    'test/integration/ado-write-gate.test.ts',
    'test/integration/ado.test.ts',
    'test/integration/api.test.ts',
    'test/integration/audit.test.ts',
    'test/integration/awx-access.test.ts',
    'test/integration/awx-configuration.test.ts',
    'test/integration/awx-copy-delete.test.ts',
    'test/integration/awx-credentials.test.ts',
    'test/integration/awx-flags.test.ts',
    'test/integration/awx-inventory.test.ts',
    'test/integration/awx-orchestration.test.ts',
    'test/integration/awx-private-input.test.ts',
    'test/integration/awx-resources.test.ts',
    'test/integration/awx-scm-logs.test.ts',
    'test/integration/awx-tokens.test.ts',
    'test/integration/azure-api-writes.test.ts',
    'test/integration/azure-write-recovery.test.ts',
    'test/integration/beyondtrust.test.ts',
    'test/integration/bootstrap.test.ts',
    'test/integration/browser-auth.test.ts',
    'test/integration/certificate-replacement.test.ts',
    'test/integration/certificate-trust.test.ts',
    'test/integration/checkpoint.test.ts',
    'test/integration/cli-auth.test.ts',
    'test/integration/credential-instances.test.ts',
    'test/integration/delegated-instances.test.ts',
    'test/integration/delegated-proxmox-streams.test.ts',
    'test/integration/delegated-routes.test.ts',
    'test/integration/delegated-tokens.test.ts',
    'test/integration/file-input.test.ts',
    'test/integration/generic-sso.test.ts',
    'test/integration/ha.test.ts',
    'test/integration/health.test.ts',
    'test/integration/hybrid.test.ts',
    'test/integration/instance-discovery.test.ts',
    'test/integration/kubernetes-workspaces.test.ts',
    'test/integration/ldap.test.ts',
    'test/integration/mg-mail-transfers.test.ts',
    'test/integration/mg-mail-writes.test.ts',
    'test/integration/mg-mail.test.ts',
    'test/integration/mg-raw-writes.test.ts',
    'test/integration/network-reads.test.ts',
    'test/integration/proxmox-instances.test.ts',
    'test/integration/published-credentials.test.ts',
    'test/integration/shodan-exports.test.ts',
    'test/integration/shodan-reads.test.ts',
    'test/integration/shodan-stream-preview.test.ts',
    'test/integration/shodan-writes.test.ts',
    'test/integration/ssh-admin.test.ts',
    'test/integration/ssh-credentials-page.test.ts',
    'test/integration/ssh-execution.test.ts',
    'test/integration/ssh-pages.test.ts',
    'test/integration/ssh-sudo.test.ts',
    'test/integration/technitium-reads.test.ts',
    'test/integration/tenable.test.ts',
    'test/integration/tool-skills.test.ts',
    'test/integration/transfers.test.ts',
    'test/integration/trusted-ca.test.ts',
    'test/integration/vectra.test.ts',
  ],
}

export const securityTests = [
  'src/server/adapters/credential-profile.test.ts',
  'src/server/auth/delegations.test.ts',
  'src/server/auth/local.test.ts',
  'src/server/policy/policy.test.ts',
  'src/server/policy/shodan-stream.test.ts',
  'src/server/store/rotate-key.test.ts',
  'test/credential-form.test.ts',
  'test/integration/admin-tokens.test.ts',
  'test/integration/awx-credentials.test.ts',
  'test/integration/awx-tokens.test.ts',
  'test/integration/browser-auth.test.ts',
  'test/integration/cli-auth.test.ts',
  'test/integration/credential-instances.test.ts',
  'test/integration/delegated-tokens.test.ts',
  'test/integration/generic-sso.test.ts',
  'test/integration/published-credentials.test.ts',
  'test/integration/ssh-credentials-page.test.ts',
  'test/plugin-security-contract.test.ts',
  'test/tokens-view.test.ts',
]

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

function selectGate(root: string, { base, fast, full }: { base?: string; fast?: boolean; full?: boolean } = {}) {
  const tracked = git(root, ['ls-files', '-z'])
  const untracked = git(root, ['ls-files', '--others', '--exclude-standard', '-z'])
  if (tracked === null || untracked === null) throw new Error('Cannot enumerate repository inputs')
  const files = [...new Set((tracked + '\0' + untracked).split('\0').filter(Boolean))].sort()
  const head = git(root, ['rev-parse', '--verify', 'HEAD'])
  const bases = base === undefined
    ? git(root, ['merge-base', '--all', 'HEAD', 'refs/remotes/origin/main'])?.split('\n')
    : git(root, ['rev-parse', '--verify', '--end-of-options', `${base}^{commit}`])?.split('\n')
  const selectedBase = bases?.length === 1 && git(root, ['merge-base', '--is-ancestor', bases[0], 'HEAD']) !== null
    ? bases[0] : null
  const diff = selectedBase === null ? null : git(root, ['diff', '--name-only', '--no-renames', '-z', selectedBase, '--'])
  const changed = [...new Set(((diff ?? '') + '\0' + untracked).split('\0').filter(Boolean))].sort()
  const hash = createHash('sha256').update(process.version)
  for (const file of files) {
    const bytes = existsSync(resolve(root, file)) ? readFileSync(resolve(root, file)) : null
    hash.update(JSON.stringify([file, bytes?.length ?? null]) + '\n')
    if (bytes) hash.update(bytes)
  }
  const tests = files.filter(file => existsSync(resolve(root, file)) && (fast || full
    ? (full && file === 'test/test-gate.test.ts') ||
      (fastIntegration.include.some(pattern => matchesGlob(file, pattern)) && !fastIntegration.exclude.some(pattern => matchesGlob(file, pattern))) ||
      (fastUnit.include.some(pattern => matchesGlob(file, pattern)) && !fastUnit.exclude.some(pattern => matchesGlob(file, pattern)))
    : /^(src|test\/(?!browser\/)).*\.test\.ts$/.test(file) && !packageTestPattern.test(file)))
  const referenceChecks = new Set(['scripts/errors-reference.ts'])
  if (full) referenceChecks.add('scripts/awx-parity.mjs')
  for (const file of changed) {
    if (generatedReferences.has(file)) referenceChecks.add(generatedReferences.get(file)!)
  }
  const browser = changed.some(file => browserInputRules.some(rule => rule.test(file)) &&
    (existsSync(resolve(root, file)) || /^test\/browser\/.*\.test\.ts$/.test(file)))
  const axiCheck = changed.includes('scripts/axi-check.ts') && existsSync(resolve(root, 'scripts/axi-check.ts'))
  const containerMatches = selectedBase === null || diff === null
    ? []
    : changed.filter(file => containerInputRules.some(rule => rule.match.test(file)))
  const containers = fast
    ? { run: false, matched: [], reason: 'container smoke runs in pnpm test:full' }
    : full
      ? { run: true, matched: containerMatches, reason: 'isolated server readiness smoke' }
      : selectedBase === null || diff === null
    ? { run: false, matched: [] as string[], reason: 'missing or ambiguous ancestor base; skipping pnpm test:containers' }
    : containerMatches.length > 0
      ? { run: true, matched: containerMatches, reason: `container inputs changed: ${containerMatches.join(', ')}` }
      : { run: false, matched: [] as string[], reason: 'no container inputs changed; skipping pnpm test:containers' }
  const reasons = selectedBase === null || diff === null
    ? ['missing or ambiguous ancestor base']
    : [fast || full ? 'fast unit and contract suites' : 'full default Vitest suite']
  const checks: [string, ...string[]][] = [
    ...[...referenceChecks].map((script): [string, ...string[]] => ['node', script]),
    ['node', 'scripts/upstream-inventory.mjs'],
    ['node', 'scripts/mg-headless-schema.ts'],
  ]
  if (fast) {
    checks.push(
      ['pnpm', 'test:plan'],
      ['node', 'scripts/tls-policy.ts'],
      ['node', 'scripts/flaky-test-patterns.ts'],
      ['node', 'scripts/scoped-pins.ts'],
      ['pnpm', 'exec', 'vitest', 'run', '--config', 'vitest.gate.config.ts'],
    )
  } else if (full) {
    checks.push(
      ['pnpm', 'test:plan'],
      ['pnpm', 'test:node-extra'],
      ['pnpm', 'exec', 'vitest', 'run'],
      ['pnpm', 'lint'],
      ['pnpm', 'exec', 'vitest', 'run', '--config', 'vitest.gate.config.ts'],
      ['pnpm', 'exec', 'vitest', 'run', ...securityTests],
      ['pnpm', 'exec', 'vitest', 'run', 'test/test-gate.test.ts', '-t', 'full acceptance times out'],
      ['pnpm', 'test:packages'],
      ['pnpm', 'test:browser'],
      ['pnpm', 'test:axi'],
      ['node', 'scripts/container-smoke.mjs'],
    )
  } else {
    checks.push(['pnpm', 'lint'], ['pnpm', 'exec', 'vitest', 'run'], ['pnpm', 'test:packages'])
    if (browser) checks.push(['pnpm', 'test:browser'])
    if (axiCheck) checks.push(['pnpm', 'test:axi'])
    if (containers.run) checks.push(['pnpm', 'test:containers'])
  }
  return { mode: fast ? 'fast' : 'full', reasons, base: selectedBase, head, inputSha256: hash.digest('hex'),
    node: process.version, changed, tests, checks, containers }
}

function recordDirectory() {
  return process.env.ARTIUM_AXI_GATE_RECORDS ?? join(process.env.XDG_STATE_HOME ?? join(homedir(), '.local/state'), 'artium-axi/test-gate')
}

function installedIdentity(root: string) {
  const digest = (path: string) => existsSync(path) ? createHash('sha256').update(readFileSync(path)).digest('hex') : null
  return { pnpm: process.env.npm_config_user_agent?.match(/^pnpm\/(\S+)/)?.[1] ?? null, platform: `${process.platform}-${process.arch}`,
    root: digest(resolve(root, 'node_modules/.pnpm/lock.yaml')), tools: digest(resolve(root, 'tools/node_modules/.pnpm/lock.yaml')) }
}

function recordKey(root: string, plan: ReturnType<typeof selectGate>) {
  const environment = Object.entries(process.env).filter(([name]) => recordedEnvironment.test(name) && !unrecordedEnvironment.has(name))
    .sort(([left], [right]) => left < right ? -1 : 1)
  return createHash('sha256').update(JSON.stringify([plan.inputSha256, plan.base, plan.checks, installedIdentity(root), environment])).digest('hex')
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

const lockTimeoutVariable = 'ARTIUM_AXI_TEST_LOCK_TIMEOUT_SECONDS'
const lockConflict = 75

function lockTimeoutSeconds() {
  const value = process.env[lockTimeoutVariable] ?? '300'
  if (!/^\d+(\.\d+)?$/.test(value) || !Number.isFinite(Number(value))) {
    throw new Error(`${lockTimeoutVariable} must be a non-negative number of seconds`)
  }
  return value
}

function describeLockHolder(fd: number) {
  try {
    const owner = JSON.parse(readFileSync(fd, 'utf8')) as MarkedProcess
    process.kill(owner.pid, 0)
    return `pid=${owner.pid} cmdline=${JSON.stringify(owner.cmdline)}`
  } catch {}
  try {
    const { dev, ino } = fstatSync(fd, { bigint: true })
    const major = ((dev >> 8n) & 0xfffn) | ((dev >> 32n) & ~0xfffn)
    const minor = (dev & 0xffn) | ((dev >> 12n) & ~0xffn)
    const inode = `${major.toString(16).padStart(2, '0')}:${minor.toString(16).padStart(2, '0')}:${ino}`
    const lock = readFileSync('/proc/locks', 'utf8').split('\n')
      .map(line => line.trim().split(/\s+/))
      .find(fields => fields[1] === 'FLOCK' && fields[5] === inode)
    if (lock) {
      const pid = lock[4]
      const cmdline = readFileSync(`/proc/${pid}/cmdline`, 'utf8').split('\0').filter(Boolean).join(' ')
      return `pid=${pid} cmdline=${JSON.stringify(cmdline)}`
    }
  } catch {}
  return 'pid=unknown cmdline=unavailable'
}

function runFlock(fd: number, wait: string) {
  return new Promise<{ status: number | null; stderr: string }>((resolvePromise, rejectPromise) => {
    const child = spawn('flock', ['-E', String(lockConflict), '-w', wait, '3'], { stdio: ['ignore', 'ignore', 'pipe', fd] })
    let stderr = ''
    child.stderr?.setEncoding('utf8')
    child.stderr?.on('data', chunk => { stderr += chunk })
    child.on('error', rejectPromise)
    child.on('close', status => resolvePromise({ status, stderr: stderr.trim() }))
  })
}

export async function acquireHostLock(lockPath: string) {
  const wait = lockTimeoutSeconds()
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
    let result = await runFlock(fd, '0')
    if (result.status === lockConflict) {
      process.stderr.write(`test-gate: waiting for another test:gate run to finish (${lockPath})\n`)
      result = await runFlock(fd, wait)
      if (result.status === lockConflict) {
        throw new Error(`Test lock ${lockPath} timed out after ${wait}s; holder ${describeLockHolder(fd)}. Set ${lockTimeoutVariable} to change the wait.`)
      }
    }
    if (result.status !== 0) {
      throw new Error(`Failed to acquire test-gate lock ${lockPath}: ${result.stderr || `flock exited ${result.status}`}`)
    }
    ftruncateSync(fd)
    writeFileSync(fd, JSON.stringify({ pid: process.pid, cmdline: [process.execPath, ...process.execArgv, ...process.argv.slice(1)].join(' ') }))
  } catch (error) {
    closeSync(fd)
    throw error
  }
  return () => {
    try { ftruncateSync(fd) }
    finally { closeSync(fd) }
  }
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
    const env = { ...process.env }
    if (args.includes('vitest') || args[0] === 'test:packages') env.ARTIUM_AXI_VITEST_MAX_WORKERS = '2'
    if ((command === 'pnpm' && args[0] === 'lint') || (command === 'node' && args[0] === 'scripts/flaky-test-patterns.ts')) {
      env.ARTIUM_AXI_LINT_BASE = plan.base ?? ''
    }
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

async function main() {
  let values
  try {
    ;({ values } = parseArgs({ options: { base: { type: 'string' }, plan: { type: 'boolean' },
      fast: { type: 'boolean' }, full: { type: 'boolean' }, fresh: { type: 'boolean' }, help: { type: 'boolean' } },
      strict: true, allowPositionals: false }))
    if (values.fast && values.full) throw new Error('--fast and --full cannot be combined')
  } catch (error) {
    console.log(encode({ error: (error as Error).message, help: [help] }))
    return 2
  }
  if (values.help) { console.log(help); return 0 }
  const root = process.cwd()
  const plan = selectGate(root, values)
  const key = values.fast || values.full ? null : recordKey(root, plan)
  console.log(encode(key === null ? plan : { ...plan, record: key }))
  if (values.plan) return 0
  const recorded = key === null ? null : join(recordDirectory(), `${key}.json`)
  const reused = !values.fresh && recorded !== null && existsSync(recorded)
  if (reused) console.log(encode({ reused: recorded }))
  const stageChecks = new Set(['test:packages', 'test:browser', 'test:axi', 'test:containers'])
  const stages = values.fast || values.full
    ? plan.checks.map(check => [check])
    : reused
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
  let releaseLock: (() => void) | undefined
  try {
    for (const stage of stages) {
      if (!stage.length) continue
      if (!values.fast && !releaseLock && isHeavyStage(stage)) {
        releaseLock = await acquireHostLock(hostLockPath())
      }
      const failure = await runStage(root, plan, stage)
      let strayFailed = false
      if (!values.fast && stage.some(isVitestCheck)) {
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
    if (!reused && key !== null) recordPass(key, plan)
    return 0
  } finally { releaseLock?.() }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try { process.exitCode = await main() }
  catch (error) {
    console.log(encode({ error: (error as Error).message, help: ['Repair the failed check and rerun the same test command.'] }))
    process.exitCode = 1
  }
}
