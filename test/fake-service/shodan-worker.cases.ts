import { randomUUID } from 'node:crypto'
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { expect, onTestFinished, test } from 'vitest'
import { inspectShodanStream } from '../../src/server/adapters/shodan-stream.js'
import { shodanProfile } from '../../src/server/adapters/shodan.js'
import { toolPaths } from '../../src/server/config.js'
import { shodanNativePreview } from '../../src/server/shodan-preview.js'
import { ShodanWorker } from '../../src/server/shodan-worker.js'
import { withFakeService } from './fixture.js'

const PF_KTHREAD = 0x00200000
const nativeProcessKill = process.kill.bind(process)

export interface OwnedProcess {
  pid: number
  cmdline: string
}

export interface OwnedProcessScan {
  owned: OwnedProcess[]
  transientEmpty: number[]
}

export interface ProcessOwnershipOptions {
  procRoot?: string
  readFile?: (path: string) => string
  kill?: (pid: number, signal: NodeJS.Signals) => void
  deadlineMs?: number
  now?: () => number
  yieldTurn?: () => Promise<void>
}

function isIgnorableProcError(error: unknown) {
  const code = (error as NodeJS.ErrnoException).code
  return code === 'ENOENT' || code === 'ESRCH' || code === 'EACCES'
}

function parseProcStat(stat: string): { state: string; flags: number } | undefined {
  const endOfComm = stat.lastIndexOf(') ')
  if (endOfComm < 0) return undefined
  const fields = stat.slice(endOfComm + 2).trim().split(' ')
  if (fields.length < 7) return undefined
  const flags = Number(fields[6])
  if (!Number.isFinite(flags)) return undefined
  return { state: fields[0], flags }
}

function formatCmdline(raw: string) {
  return raw.split('\0').filter(Boolean).join(' ')
}

function readProcText(path: string, reader: (filePath: string) => string): string | undefined {
  try {
    return reader(path)
  } catch (error) {
    if (isIgnorableProcError(error)) return undefined
    throw error
  }
}

function inspectOwnedProcess(
  pid: number,
  ownerMarker: string,
  procRoot = '/proc',
  reader: (filePath: string) => string = filePath => readFileSync(filePath, 'utf8'),
): { kind: 'owned'; cmdline: string } | { kind: 'transient-empty' } | { kind: 'unowned' } {
  const rawStat = readProcText(join(procRoot, String(pid), 'stat'), reader)
  if (rawStat === undefined) return { kind: 'unowned' }
  const parsed = parseProcStat(rawStat)
  if (!parsed || parsed.state === 'Z' || (parsed.flags & PF_KTHREAD) !== 0) return { kind: 'unowned' }
  const rawCmdline = readProcText(join(procRoot, String(pid), 'cmdline'), reader)
  if (rawCmdline === undefined) return { kind: 'unowned' }
  if (rawCmdline.length === 0) return { kind: 'transient-empty' }
  if (!rawCmdline.split('\0').some(arg => arg.includes(ownerMarker))) return { kind: 'unowned' }
  return { kind: 'owned', cmdline: formatCmdline(rawCmdline) }
}

export function findOwnedProcesses(
  ownerMarker: string,
  procRoot = '/proc',
  reader?: (filePath: string) => string,
): OwnedProcessScan {
  const entries = readdirSync(procRoot)
  const owned: OwnedProcess[] = []
  const transientEmpty: number[] = []
  for (const entry of entries) {
    if (!/^\d+$/.test(entry)) continue
    const pid = Number(entry)
    if (procRoot === '/proc' && pid === process.pid) continue
    const status = inspectOwnedProcess(pid, ownerMarker, procRoot, reader)
    if (status.kind === 'owned') owned.push({ pid, cmdline: status.cmdline })
    else if (status.kind === 'transient-empty') transientEmpty.push(pid)
  }
  return { owned, transientEmpty }
}

export function signalOwnedProcess(
  pid: number,
  ownerMarker: string,
  signal: NodeJS.Signals = 'SIGKILL',
  options: Pick<ProcessOwnershipOptions, 'procRoot' | 'readFile' | 'kill'> = {},
): boolean {
  const procRoot = options.procRoot ?? '/proc'
  const kill = options.kill ?? ((target: number, sig: NodeJS.Signals) => { nativeProcessKill(target, sig) })
  const status = inspectOwnedProcess(pid, ownerMarker, procRoot, options.readFile)
  if (status.kind !== 'owned') return false
  try {
    kill(pid, signal)
    return true
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ESRCH') return false
    throw error
  }
}

export async function withOwnedSignals<T>(
  ownerMarker: string,
  action: () => Promise<T>,
  options: Pick<ProcessOwnershipOptions, 'procRoot' | 'readFile' | 'kill'> = {},
): Promise<T> {
  const previousKill = process.kill
  process.kill = ((pid: number, signal?: string | number) => {
    if (signal === 0) return previousKill.call(process, pid, 0)
    const normalized = typeof signal === 'string' ? (signal as NodeJS.Signals) : 'SIGTERM'
    return signalOwnedProcess(Math.abs(pid), ownerMarker, normalized, options)
  }) as typeof process.kill
  try {
    return await action()
  } finally {
    process.kill = previousKill
  }
}

function formatSurvivingProcesses(scan: OwnedProcessScan) {
  return [
    ...scan.owned.map(entry => `${entry.pid} (${entry.cmdline})`),
    ...scan.transientEmpty.map(pid => `${pid} (<empty cmdline>)`),
  ].join('; ')
}

export async function cleanupOwnedProcesses(
  ownerMarker: string,
  options: ProcessOwnershipOptions = {},
): Promise<void> {
  const procRoot = options.procRoot ?? '/proc'
  const deadlineMs = options.deadlineMs ?? 5_000
  const now = options.now ?? Date.now
  const yieldTurn = options.yieldTurn ?? (() => new Promise<void>(resolve => setImmediate(resolve)))
  const deadline = now() + deadlineMs
  let cleanScans = 0
  for (;;) {
    const scan = findOwnedProcesses(ownerMarker, procRoot, options.readFile)
    if (scan.owned.length === 0 && scan.transientEmpty.length === 0) {
      cleanScans += 1
      if (cleanScans >= 2) return
      await yieldTurn()
      continue
    }
    cleanScans = 0
    const signaledPids = new Set<number>()
    for (const entry of scan.owned) {
      if (signalOwnedProcess(entry.pid, ownerMarker, 'SIGKILL', options)) {
        signaledPids.add(entry.pid)
      }
    }
    for (;;) {
      const next = findOwnedProcesses(ownerMarker, procRoot, options.readFile)
      if (next.owned.length === 0 && next.transientEmpty.length === 0) {
        cleanScans += 1
        if (cleanScans >= 2) return
        await yieldTurn()
        continue
      }
      cleanScans = 0
      if (now() >= deadline) {
        throw new Error(`Owned test processes remained after cleanup: ${formatSurvivingProcesses(next)}`)
      }
      if (next.owned.some(entry => !signaledPids.has(entry.pid))) {
        if (signaledPids.size === 0) await yieldTurn()
        break
      }
      await yieldTurn()
    }
  }
}

export interface PackagedShodanWorkerDeps {
  packageRoot?: string
  ownerMarker?: string
  withService?: typeof withFakeService
}

export async function runPackagedShodanWorkerCase(deps: PackagedShodanWorkerDeps = {}) {
  const packageRoot = deps.packageRoot ?? process.env.SHODAN_AXI_PACKAGE_DIR
  if (!packageRoot) throw new Error('SHODAN_AXI_PACKAGE_DIR must name the installed package')
  const ownerMarker = deps.ownerMarker ?? `artium-shodan-packaged-${randomUUID()}`
  const runService = deps.withService ?? withFakeService
  const controller = new AbortController()
  let cancelWait!: (error: Error) => void
  const aborted = new Promise<never>((_resolve, reject) => { cancelWait = reject })
  aborted.catch(() => {})
  let active: { worker: Pick<ShodanWorker, 'stop'>; running: Promise<unknown> } | undefined
  let cleanup: Promise<void> | undefined
  let stopped = false

  const shutdown = () => {
    if (cleanup) return cleanup
    const current = active
    if (!current) return Promise.resolve()
    cleanup = (async () => {
      try {
        await current.worker.stop()
        await current.running
      } finally {
        if (active === current) active = undefined
      }
    })()
    cleanup.catch(() => {})
    return cleanup
  }

  const stop = async () => {
    stopped = true
    controller.abort()
    cancelWait(new Error('Shodan worker stopped before delivering an event'))
    await shutdown().catch(() => {})
  }

  const packagedFixtureDir = deps.withService ? undefined : mkdtempSync(join(tmpdir(), `${ownerMarker}-`))
  let fixtureRunSettled = false

  const fixtureRun = runService(async ({ directory, send }) => {
    const previous = toolPaths['shodan-axi']
    const workRoot = packagedFixtureDir ?? directory
    const privateDir = join(workRoot, 'worker')
    const markedPackageRoot = join(workRoot, ownerMarker)
    if (!existsSync(markedPackageRoot)) symlinkSync(packageRoot, markedPackageRoot)
    Object.assign(toolPaths, { 'shodan-axi': join(markedPackageRoot, 'bin/shodan-axi.js') })
    const input = { operation: 'OP-046', selector: {}, bounds: { limit: 10, maxBytes: 4096, timeout: 10000, idleTimeout: 10000 },
      limits: {}, acceptUnknownCost: true as const }
    const profile = () => shodanProfile.prepare('shodan-axi', { auth: 'api-key', origin: 'https://api.shodan.io', apiKey: 'CANARY-shodan-key' }, undefined, false)
    const ca = readFileSync(join(directory, 'ca.crt'), 'utf8')
    const events: unknown[] = [], summaries: unknown[] = []
    let received!: () => void
    const event = new Promise<void>(resolve => { received = resolve })
    try {
      const args = await inspectShodanStream(input)
      const confirmation = await shodanNativePreview(privateDir, args, input.operation, input.bounds, profile(), controller.signal, () => {}, ca)
      const worker = new ShodanWorker({ directory: privateDir, input, confirmation, profile: profile(), signal: controller.signal,
        configuredCaPem: ca, authorize: () => {}, onReady: () => {}, onLoss: () => {}, onClosed: summary => summaries.push(summary),
        onEvent: value => { events.push(value); received() } })
      const running = worker.start()
      active = { worker, running }
      cleanup = undefined
      if (stopped) void stop()
      await Promise.race([
        event,
        aborted,
        running.then(() => { throw new Error('Shodan worker exited before delivering an event') }),
      ])
      await shutdown()
      expect(events).toMatchObject([{ ip_str: '192.0.2.1', port: 443 }])
      expect(JSON.stringify(events)).not.toContain('CANARY-')
      expect(summaries).toMatchObject([{ stopReason: 'cancelled' }])
      expect(existsSync(privateDir)).toBe(false)
      expect(JSON.parse(await send('/__evidence')).requests).toEqual([
        { method: 'GET', path: '/shodan/banners', canaryReceived: true, parameters: ['key', 't', 'debug'] },
      ])
    } finally {
      try {
        await withOwnedSignals(ownerMarker, () => stop())
      } finally {
        Object.assign(toolPaths, { 'shodan-axi': previous })
      }
    }
  }, undefined, { port: 443, hosts: ['localhost', 'api.shodan.io', 'stream.shodan.io'] })
  const trackedFixtureRun = fixtureRun.finally(() => { fixtureRunSettled = true })
  trackedFixtureRun.catch(() => {})

  onTestFinished(async () => {
    const deadline = Date.now() + 5_000
    await withOwnedSignals(ownerMarker, async () => {
      const settle = (async () => {
        await stop()
        await trackedFixtureRun.catch(() => {})
      })()
      const graceMs = Math.max(0, Math.min(1_500, deadline - Date.now()))
      if (graceMs > 0) {
        await Promise.race([
          settle,
          new Promise<void>(resolve => setTimeout(resolve, graceMs).unref()),
        ])
      }
      await cleanupOwnedProcesses(ownerMarker, { deadlineMs: Math.max(0, deadline - Date.now()) })
      if (!fixtureRunSettled) {
        const remaining = Math.max(0, deadline - Date.now())
        if (remaining > 0) {
          await Promise.race([
            settle,
            new Promise<void>(resolve => setTimeout(resolve, remaining).unref()),
          ])
        }
        if (!fixtureRunSettled) {
          throw new Error(`Packaged Shodan worker fixture teardown did not settle within deadline (${ownerMarker})`)
        }
      }
      if (packagedFixtureDir) rmSync(packagedFixtureDir, { recursive: true, force: true })
    })
  })

  await trackedFixtureRun
}

if (expect.getState().testPath?.endsWith('shodan-worker.cases.ts')) {
  test('packaged stream worker receives fake vendor events and cleans its private profile on stop', () => runPackagedShodanWorkerCase(), 120000)
}
