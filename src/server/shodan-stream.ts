import type { ChildProcess } from 'node:child_process'
import { spawnTool } from './tool-process.js'
import { randomBytes, randomUUID } from 'node:crypto'
import { mkdir, readFile, rm, writeFile } from 'node:fs/promises'
import { dirname, join, resolve } from 'node:path'
import type { Duplex } from 'node:stream'
import { pathToFileURL } from 'node:url'
import { z } from 'zod'
import inventory from '../../tools/inventories/shodan-axi.json' with { type: 'json' }
import { ArtiumError } from '../shared/errors.js'
import { shodanScanInput, shodanStreamBounds, shodanStreamPolicy, shodanStreamStart, shodanWorkerBounds, type shodanWriteInput } from '../shared/shodan-stream.js'
import { shodanBulkWriteCommands, shodanBulkWriteDeadlineMs, shodanWriteEffect } from '../shared/shodan-write.js'
import { verifyShodanPackage } from './adapters/shodan-package.js'
import type { Adapter, PreparedCall } from './adapters/types.js'
import { runtimePath, toolPaths } from './config.js'
import { SecretScanner } from './runner/scan.js'
import type { CredentialReference } from './store/credential-store.js'

type Policy = z.infer<typeof shodanStreamPolicy>; type Bounds = z.infer<typeof shodanStreamBounds>; type StreamInput = z.infer<typeof shodanStreamStart>
type Profile = Pick<PreparedCall, 'environment' | 'files' | 'secrets'>; const utf8 = new TextDecoder('utf-8', { fatal: true })

export class ShodanCapacity {
  private reservations = new Map<string, { user: string; credential: string; events: number; bytes: number; active: boolean }>()
  reserve(id: string, user: string, credential: string, policy: Policy, requested: Bounds) {
    const pick = (v: number | undefined, max: number) => { if (v !== undefined && v > max) throw new ArtiumError('INVALID_INPUT'); return v ?? max }
    const events = pick(requested.events, policy.sessionEvents), bytes = pick(requested.bytes, policy.sessionBytes), retentionSeconds = pick(requested.retentionSeconds, policy.retentionSeconds)
    const leaseSeconds = pick(requested.leaseSeconds ?? Math.min(policy.leaseSeconds, 900), policy.leaseSeconds), all = [...this.reservations.values()], active = all.filter(e => e.active)
    if (this.reservations.has(id) || active.length >= policy.total || active.filter(e => e.user === user).length >= policy.perUser || active.filter(e => e.credential === credential).length >= policy.perCredential
      || all.reduce((s, e) => s + e.events, events) > policy.totalEvents || all.reduce((s, e) => s + e.bytes, bytes) > policy.totalBytes) throw new ArtiumError('TOO_MANY_CALLS')
    this.reservations.set(id, { user, credential, events, bytes, active: true }); return { events, bytes, retentionSeconds, leaseSeconds }
  }
  stopped(id: string) { const e = this.reservations.get(id); if (e) e.active = false }
  release(id: string) { this.reservations.delete(id) }
}

export class ShodanSpool {
  private events: { sequence: number; expiresAt: number; bytes: Buffer }[] = []; private losses: { from: number; to: number; reason: 'evicted' | 'expired' }[] = []
  private sequence = 0; private cursor = 0; private token?: string; private started = false; private bytes = 0; private hadLoss = false
  private upstream: Record<string, number> = {}; private lossVersion = 0; private reportedLossVersion = 0
  constructor(private readonly maxEvents: number, private readonly maxBytes: number, private readonly retentionMs: number, private readonly now = Date.now) {}
  private lost(from: number, to: number, reason: 'evicted' | 'expired') {
    this.hadLoss = true; const last = this.losses.at(-1)
    if (last && last.reason === reason && last.to + 1 === from) last.to = to
    else { if (this.losses.length >= 1024) throw new ArtiumError('OUTPUT_LIMIT'); this.losses.push({ from, to, reason }) }
  }
  private remove(reason: 'expired' | 'evicted') { const ev = this.events.shift()!; this.bytes -= ev.bytes.length; ev.bytes.fill(0); if (ev.sequence > this.cursor) this.lost(ev.sequence, ev.sequence, reason) }
  private expire() { while (this.events.length && this.events[0].expiresAt <= this.now()) this.remove('expired') }
  append(value: unknown) {
    this.expire(); if (this.sequence >= Number.MAX_SAFE_INTEGER) throw new ArtiumError('OUTPUT_LIMIT')
    const bytes = Buffer.from(JSON.stringify(value)), sequence = ++this.sequence
    if (bytes.length > this.maxBytes) { bytes.fill(0); this.lost(sequence, sequence, 'evicted'); return }
    this.events.push({ sequence, expiresAt: this.now() + this.retentionMs, bytes }); this.bytes += bytes.length
    while (this.events.length > this.maxEvents || this.bytes > this.maxBytes) this.remove('evicted')
  }
  upstreamLoss(count: number, reason: string) {
    if (!Number.isSafeInteger(count) || count < 0 || !/^[A-Za-z][A-Za-z0-9_-]{0,63}$/.test(reason)) throw new ArtiumError('INVALID_INPUT')
    const total = (this.upstream[reason] ?? 0) + count; if (!Number.isSafeInteger(total)) throw new ArtiumError('OUTPUT_LIMIT')
    if (count) { this.hadLoss = true; this.lossVersion++ }; this.upstream[reason] = total
  }
  available(token: string | undefined) {
    if ((!this.started && token !== undefined) || (this.started && (!token || token !== this.token))) throw new ArtiumError('INVALID_INPUT')
    this.expire(); return this.sequence > this.cursor || this.lossVersion > this.reportedLossVersion
  }
  read(token: string | undefined, limit: number, ended: boolean) {
    this.available(token); if (!Number.isSafeInteger(limit) || limit < 1 || limit > 1000) throw new ArtiumError('INVALID_INPUT')
    const events = this.events.filter(e => e.sequence > this.cursor).slice(0, limit), end = events.length ? events.at(-1)!.sequence : this.sequence
    const lost = this.losses.filter(r => r.to > this.cursor && r.from <= end).map(r => ({ ...r, from: Math.max(r.from, this.cursor + 1), to: Math.min(r.to, end) }))
    const items = events.map(e => ({ sequence: e.sequence, value: JSON.parse(e.bytes.toString('utf8')) as unknown }))
    this.cursor = end; while (this.events.length && this.events[0].sequence <= end) this.remove('evicted')
    this.reportedLossVersion = this.lossVersion; this.losses = this.losses.filter(r => r.to > end); this.token = randomBytes(32).toString('base64url'); this.started = true
    return { items, lost, upstreamLoss: { ...this.upstream }, continuation: this.token, complete: ended && end === this.sequence && !this.hadLoss }
  }
  clear() { for (const e of this.events) e.bytes.fill(0); this.events = []; this.losses = []; this.upstream = {}; this.bytes = 0; this.token = undefined }
}

const stableCode = z.string().regex(/^[A-Za-z][A-Za-z0-9_-]{0,63}$/), baseMsg = { version: z.literal(1), requestId: z.string().min(1).max(128) }
const messageSchema = z.discriminatedUnion('type', [
  z.strictObject({ ...baseMsg, type: z.literal('ready') }), z.strictObject({ ...baseMsg, type: z.literal('event'), event: z.record(z.string(), z.unknown()) }),
  z.strictObject({ ...baseMsg, type: z.literal('loss'), discarded: z.number().int().nonnegative().safe(), reason: stableCode }),
  z.strictObject({ ...baseMsg, type: z.literal('extended'), deadlineMs: z.number().int().positive().safe() }),
  z.strictObject({ ...baseMsg, type: z.literal('closed'), stopReason: stableCode, count: z.number().int().nonnegative().safe(), bytes: z.number().int().nonnegative().safe(), partialRecordCount: z.number().int().nonnegative().safe(), debugDiscarded: z.number().int().nonnegative().safe(), bounds: shodanWorkerBounds, error: stableCode.optional() }),
])
export type ShodanWorkerMessage = z.infer<typeof messageSchema>

export class ShodanStreamWire {
  private chunks: Buffer[] = []; private buffered = 0; private seen = new Set<string>()
  constructor(private readonly receive: (message: ShodanWorkerMessage) => void, private readonly maxMessages: number) {}
  push(chunk: Buffer) {
    let start = 0
    while (start < chunk.length) {
      const nl = chunk.indexOf(10, start)
      if (nl < 0) { const tail = start === 0 ? chunk : chunk.subarray(start); this.buffered += tail.length; if (this.buffered > 2 * 1024 * 1024) throw new Error('Worker frame limit exceeded'); if (tail.length) this.chunks.push(tail); return }
      const part = chunk.subarray(start, nl), frameLen = this.buffered + part.length
      if (frameLen > 2 * 1024 * 1024) throw new Error('Worker frame limit exceeded')
      const line = this.chunks.length ? Buffer.concat([...this.chunks, part], frameLen) : part; this.chunks = []; this.buffered = 0; start = nl + 1
      const msg = messageSchema.parse(JSON.parse(utf8.decode(line)))
      if (msg.type === 'extended') { this.receive(msg); continue }
      if (this.seen.has(msg.requestId)) throw new Error('Duplicate worker request')
      if (this.seen.size >= this.maxMessages) throw new Error('Worker message limit exceeded')
      this.seen.add(msg.requestId); this.receive(msg)
    }
  }
  finish() { if (this.buffered) throw new Error('Incomplete worker frame') }
}

export function clearProfile(profile: Profile): void { profile.secrets.fill(''); profile.files.length = 0; for (const k of Object.keys(profile.environment)) delete profile.environment[k] }
async function setupShodanEnv(baseDir: string, profile: Profile, configuredCaPem?: string, stateDir?: string) {
  const dirs = Object.fromEntries(Object.entries({ HOME: 'home', XDG_CONFIG_HOME: 'config', XDG_DATA_HOME: 'data', XDG_CACHE_HOME: 'cache', XDG_RUNTIME_DIR: 'runtime', TMPDIR: 'tmp', ...(stateDir ? {} : { XDG_STATE_HOME: 'state' }) }).map(([k, leaf]) => [k, resolve(baseDir, leaf)]))
  await Promise.all([...Object.values(dirs), ...(stateDir ? [stateDir] : [])].map(p => mkdir(p, { recursive: true, mode: 0o700 })))
  for (const f of profile.files) { const dest = join(dirs.XDG_CONFIG_HOME, f.name); await mkdir(dirname(dest), { recursive: true, mode: 0o700 }); await writeFile(dest, f.content, { flag: 'wx', mode: 0o600 }) }
  const caFile = join(dirs.XDG_CONFIG_HOME, 'artium-trusted-ca.pem'); if (configuredCaPem) await writeFile(caFile, configuredCaPem, { flag: 'wx', mode: 0o600 })
  return { dirs, caFile }
}
const killGroup = (pid?: number, ignoreEsrch = true) => { if (!pid) return; try { process.kill(-pid, 'SIGKILL') } catch (e) { if (!ignoreEsrch && (e as NodeJS.ErrnoException).code !== 'ESRCH') throw e } }

export async function runShodanNative(directory: string, args: string[], profile: Profile, signal: AbortSignal, authorize: () => void, configuredCaPem?: string, beforeSpawn?: () => void, failureOrTimeout: boolean | number = false, outputLimit = 65536, deadlineMs = 30000) {
  const acceptFailure = failureOrTimeout === true, timeoutMs = typeof failureOrTimeout === 'number' ? failureOrTimeout : deadlineMs
  const root = join(directory, 'preview'), state = join(directory, 'state'), scanner = new SecretScanner(profile.secrets)
  try {
    const { dirs, caFile } = await setupShodanEnv(root, profile, configuredCaPem, state)
    if (scanner.scan('stdout', Buffer.from(JSON.stringify(args)))) throw new ArtiumError('INVALID_INPUT')
    authorize(); if (signal.aborted) throw new ArtiumError('CANCELLED'); beforeSpawn?.()
    const output = await new Promise<string>((res, rej) => {
      const child = spawnTool('shodan-axi', process.execPath, [toolPaths['shodan-axi'], ...args], { cwd: dirs.HOME, detached: true, env: { ...profile.environment, ...dirs, XDG_STATE_HOME: state, PATH: runtimePath, NODE_OPTIONS: '--max-old-space-size=256', ...(configuredCaPem ? { NODE_EXTRA_CA_CERTS: caFile } : {}) }, stdio: ['ignore', 'pipe', 'pipe'] })
      const stdout: Buffer[] = []; let bytes = 0, failed = false
      const cancel = () => { failed = true; killGroup(child.pid) }, timer = setTimeout(cancel, timeoutMs).unref()
      signal.addEventListener('abort', cancel, { once: true }); if (signal.aborted) cancel()
      for (const stream of [child.stdout, child.stderr]) stream.on('data', (chunk: Buffer) => { bytes += chunk.length; if (bytes > outputLimit || scanner.scan(stream === child.stdout ? 'stdout' : 'stderr', chunk)) { cancel(); return }; if (stream === child.stdout) stdout.push(Buffer.from(chunk)) })
      child.once('error', () => { failed = true }).once('close', code => {
        clearTimeout(timer); signal.removeEventListener('abort', cancel)
        if (failed || (code !== 0 && !(acceptFailure && stdout.length))) rej(new ArtiumError('TOOL_FAILED'))
        else { try { res(utf8.decode(Buffer.concat(stdout))) } catch { rej(new ArtiumError('INVALID_RESPONSE')) } }
      })
    })
    authorize(); return JSON.parse(output) as unknown
  } finally { clearProfile(profile); await rm(root, { recursive: true, force: true }) }
}

const streamPreviewSchema = z.object({ status: z.literal('preview'), token: z.uuid(), operation: z.string(), limit: z.number(), maxBytes: z.number(), timeoutMs: z.number(), idleTimeoutMs: z.number(), cost: z.literal('unknown') }).passthrough()
export async function shodanNativePreview(directory: string, args: string[], operation: string, bounds: { limit: number; maxBytes: number; timeout: number; idleTimeout: number }, profile: Profile, signal: AbortSignal, authorize: () => void, configuredCaPem?: string) {
  const p = streamPreviewSchema.safeParse(await runShodanNative(directory, args, profile, signal, authorize, configuredCaPem))
  if (!p.success || p.data.operation !== operation || p.data.limit !== bounds.limit || p.data.maxBytes !== bounds.maxBytes || p.data.timeoutMs !== bounds.timeout || p.data.idleTimeoutMs !== bounds.idleTimeout) throw new ArtiumError('INVALID_RESPONSE')
  return p.data.token
}

interface WorkerOptions {
  directory: string; input: StreamInput; confirmation: string; profile: Profile; signal: AbortSignal; configuredCaPem?: string
  authorize: () => void; onEvent: (event: Record<string, unknown>) => void; onLoss: (count: number, reason: string) => void; onReady: () => void
  onClosed?: (summary: { stopReason: string; count: number; bytes: number; partialRecordCount: number; debugDiscarded: number; error?: string }) => void
}

export class ShodanWorker {
  private child?: ChildProcess; private pipe?: Duplex; private ready = false; private closed = false; private stopping = false
  private startId = randomUUID(); private admission = randomBytes(32).toString('hex')
  private extension?: { id: string; deadline: number; resolve: () => void; reject: (error: Error) => void }; private finish?: Promise<void>
  constructor(private readonly options: WorkerOptions) {}
  private send(value: Record<string, unknown>) { if (!this.pipe || this.pipe.destroyed || this.closed) throw new ArtiumError('CANCELLED'); this.pipe.write(JSON.stringify({ version: 1, ...value }) + '\n') }
  private accept(m: ShodanWorkerMessage) {
    this.options.authorize(); if (this.closed) throw new Error('Worker sent output after close')
    if (m.type === 'ready') { if (this.ready || m.requestId !== this.startId) throw new Error('Unexpected worker readiness'); this.ready = true; this.options.onReady(); return }
    if (m.type === 'closed') {
      if (Object.keys(this.options.input.bounds).some(k => m.bounds[k as keyof typeof m.bounds] !== this.options.input.bounds[k as keyof typeof m.bounds])) throw new Error('Worker bounds changed')
      if (!this.ready && !m.error && !['idle-timeout', 'max-seconds'].includes(m.stopReason) && !(this.stopping && m.stopReason === 'cancelled')) throw new Error('Worker closed before readiness')
      if (this.ready && m.partialRecordCount) this.options.onLoss(m.partialRecordCount, 'partial-record')
      this.options.onClosed?.({ stopReason: m.stopReason, count: m.count, bytes: m.bytes, partialRecordCount: m.partialRecordCount, debugDiscarded: m.debugDiscarded, ...(m.error ? { error: m.error } : {}) })
      this.closed = true; if (m.error) throw new Error('Worker reported failure'); return
    }
    if (!this.ready) throw new Error('Worker sent output before readiness')
    if (m.type === 'extended') { if (!this.extension || m.requestId !== this.extension.id || m.deadlineMs !== this.extension.deadline) throw new Error('Unexpected worker extension'); const ext = this.extension; this.extension = undefined; ext.resolve(); return }
    if (m.type === 'event') this.options.onEvent(m.event); else this.options.onLoss(m.discarded, m.reason)
  }
  async run(): Promise<void> {
    const { directory, input, profile, signal } = this.options; let scanner: SecretScanner | undefined = new SecretScanner(profile.secrets), failure: Error | undefined
    try {
      const { dirs, caFile } = await setupShodanEnv(directory, profile, this.options.configuredCaPem)
      if (scanner.scan('stdout', Buffer.from(JSON.stringify(input)))) throw new ArtiumError('INVALID_INPUT')
      this.options.authorize(); if (signal.aborted || this.stopping) throw new ArtiumError('CANCELLED')
      const child = spawnTool('shodan-axi', process.execPath, [join(dirname(toolPaths['shodan-axi']), 'shodan-stream-worker.js')], {
        detached: true, cwd: dirs.HOME, stdio: ['ignore', 'pipe', 'pipe', 'pipe'],
        env: { ...profile.environment, ...dirs, PATH: runtimePath, SHODAN_AXI_READ_ONLY: 'false', NODE_OPTIONS: '--max-old-space-size=256', ...(this.options.configuredCaPem ? { NODE_EXTRA_CA_CERTS: caFile } : {}) },
      })
      this.child = child; this.pipe = child.stdio[3] as Duplex
      const fail = (err: Error) => { failure ??= err; killGroup(child.pid, false) }, wire = new ShodanStreamWire(msg => this.accept(msg), Math.floor(input.bounds.maxBytes / 2) + 2)
      for (const s of [child.stdout!, child.stderr!]) s.on('data', (c: Buffer) => { if (scanner?.scan(s === child.stdout ? 'stdout' : 'stderr', c)) fail(new ArtiumError('SECRET_IN_OUTPUT')) })
      this.pipe.on('data', (c: Buffer) => { try { if (scanner?.scan('stdout', c)) throw new ArtiumError('SECRET_IN_OUTPUT'); wire.push(c) } catch (e) { fail(e instanceof Error ? e : new Error('Invalid worker output')) } })
        .on('error', () => fail(new Error('Worker channel failed'))).on('end', () => { if (!this.closed) fail(new Error('Worker channel closed early')) })
      const cancel = () => { failure ??= new ArtiumError('CANCELLED'); killGroup(child.pid, false) }
      signal.addEventListener('abort', cancel, { once: true })
      try {
        if (signal.aborted) cancel()
        const exited = new Promise<void>((res, rej) => {
          child.once('error', rej).once('close', (code, sig) => {
            try { wire.finish() } catch (e) { failure ??= e as Error }
            if (failure) rej(failure); else if (!this.closed || code !== 0 || sig) rej(new Error('Worker did not close cleanly')); else res()
          })
        })
        this.send({ type: 'admit', requestId: randomUUID(), admission: this.admission, profilePath: join(dirs.XDG_CONFIG_HOME, 'shodan-axi/config.json') })
        this.send({ type: 'start', requestId: this.startId, admission: this.admission, operation: input.operation, selector: input.selector.flag ? input.selector : null, bounds: input.bounds, confirmation: this.options.confirmation })
        await exited
      } finally { signal.removeEventListener('abort', cancel) }
    } finally {
      this.extension?.reject(new ArtiumError('CANCELLED')); this.extension = undefined; this.pipe?.destroy(); this.pipe = undefined; this.child = undefined; scanner = undefined
      this.options.confirmation = ''; clearProfile(profile); await rm(directory, { recursive: true, force: true })
    }
  }
  start() { return this.finish ??= this.run() }
  async extend(deadline: number) {
    if (!this.ready || this.closed || this.stopping || this.extension) throw new ArtiumError('INVALID_INPUT')
    const id = randomUUID()
    await new Promise<void>((res, rej) => {
      const timer = setTimeout(() => { this.extension = undefined; killGroup(this.child?.pid); rej(new ArtiumError('TIMEOUT')) }, 5000).unref()
      this.extension = { id, deadline, resolve: () => { clearTimeout(timer); res() }, reject: err => { clearTimeout(timer); rej(err) } }
      try { this.send({ type: 'extend', requestId: id, admission: this.admission, deadlineMs: deadline }) } catch (err) { this.extension = undefined; clearTimeout(timer); rej(err) }
    })
  }
  async stop() { this.stopping = true; try { if (!this.closed) this.send({ type: 'stop', requestId: randomUUID() }) } catch {}; const force = setTimeout(() => killGroup(this.child?.pid), 2000).unref(); try { await this.finish } finally { clearTimeout(force) } }
}

const scanPreviewSchema = z.object({ status: z.literal('preview'), token: z.uuid(), effects: z.array(z.object({ operation: z.string() })).length(1) }).passthrough()
const scanResultSchema = z.object({ status: z.string(), scanId: z.string().regex(/^[A-Za-z0-9_-]{1,128}$/).optional() }).passthrough()
export async function inspectShodanScan(input: z.infer<typeof shodanScanInput>) {
  const operation = 'OP-009'; verifyShodanPackage()
  const words = ['scan', 'submit', input.scope.targets], flags = new Map<string, string | boolean>([['--allow-operation', operation], ['--scan-credit-budget', String(input.scanCreditBudget)], ['--max-requests', '1'], ['--accept-unknown-cost', true], ...(input.scope.force ? [['--force', true] as const] : [])])
  try {
    const native = await import(pathToFileURL(resolve(dirname(toolPaths['shodan-axi']), '../dist/mutations.js')).href) as { draftMutation: (w: string[], f: Map<string, string | boolean>) => Promise<{ context?: { targets?: string[]; estimatedScanCredits?: number } }> }
    const draft = await native.draftMutation(words, flags)
    if (!draft.context?.targets || (draft.context.estimatedScanCredits ?? Infinity) > input.scanCreditBudget) throw new Error()
    return { operation, words, targets: draft.context.targets }
  } catch { throw new ArtiumError('INVALID_INPUT') }
}
export async function shodanMutation(directory: string, adapter: Adapter<unknown>, credential: CredentialReference, words: string[], operation: string, budget: number, signal: AbortSignal, authorize: () => void, beforeExecute: () => void, extra: string[] = [], configuredCaPem?: string) {
  const args = [...words, '--json', '--allow-operation', operation, '--accept-unknown-cost', '--scan-credit-budget', String(budget), '--max-requests', '1', ...extra]
  const invoke = async (cmd: string[], beforeSpawn?: () => void) => { authorize(); const profile = await adapter.prepare(['version'], credential); try { authorize(); profile.environment.SHODAN_AXI_READ_ONLY = 'false'; return await runShodanNative(directory, cmd, profile, signal, authorize, configuredCaPem, beforeSpawn) } finally { clearProfile(profile) } }
  const preview = scanPreviewSchema.safeParse(await invoke(args)); if (!preview.success || preview.data.effects[0].operation !== operation) throw new ArtiumError('INVALID_RESPONSE')
  const result = scanResultSchema.safeParse(await invoke([...args, '--execute', '--confirm', preview.data.token], beforeExecute)); if (!result.success) throw new ArtiumError('INVALID_RESPONSE')
  return result.data
}
export async function collectShodanEvents(scope: { kind: 'targets'; networks: string[] }, events: unknown[]) {
  const native = await import(pathToFileURL(resolve(dirname(toolPaths['shodan-axi']), '../dist/scan-results.js')).href) as { collectScanEvents: (s: unknown, i: unknown[]) => { events: unknown[]; duplicates: number; outOfScope: number } }
  return native.collectScanEvents(scope, events)
}

type WriteInput = z.infer<typeof shodanWriteInput>
const writePreviewSchema = z.object({ status: z.literal('preview'), token: z.uuid(), effects: z.array(shodanWriteEffect.strip()), dnsMore: z.boolean().optional(), futureDnsTracking: z.boolean().optional() })
const writeFailure = z.object({ error: z.string() }).passthrough(), writeOutcome = z.object({ status: z.string() }).passthrough(), bodyFile = 'artium-write-body.json'

export function shodanWriteOperation(input: WriteInput) {
  if ((input.command !== 'alert import' && (input.importBody !== undefined || input.allowOperations !== undefined)) || (input.command !== 'alert domain' && input.triggers !== undefined)) throw new ArtiumError('INVALID_INPUT')
  if (input.command === 'alert import') { const g = input.allowOperations; if (!input.importBody || input.body || !g?.includes('OP-013') || new Set(g).size !== g.length || input.arguments.length) throw new ArtiumError('INVALID_INPUT'); return g.join(',') }
  if (input.command === 'alert domain') return 'OP-040,OP-013,OP-019'
  if (input.command === 'alert clear') return 'OP-015'
  if (input.command === 'alert ignore' && input.vulns) return 'OP-070'
  const op = inventory.confirmedWrites.find(e => e.kind === 'write' && e.command === input.command)?.grants[0]; if (!op) throw new ArtiumError('INVALID_INPUT'); return op
}

async function invokeShodanWrite(directory: string, adapter: Adapter<unknown>, credential: CredentialReference, input: WriteInput, operation: string, confirmation: string | undefined, signal: AbortSignal, authorize: () => void, beforeSpawn: (() => void) | undefined, configuredCaPem?: string) {
  authorize(); const profile = await adapter.prepare(['version'], credential)
  try {
    authorize(); profile.environment.SHODAN_AXI_READ_ONLY = 'false'
    if (input.body) profile.files.push({ name: bodyFile, content: JSON.stringify(input.body, (_k, v: unknown) => v && typeof v === 'object' && !Array.isArray(v) ? Object.fromEntries(Object.entries(v).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0)) : v) })
    if (input.importBody) profile.files.push({ name: bodyFile, content: Buffer.from(input.importBody, 'base64') })
    const args = [...input.command.split(' '), ...input.arguments, ...(input.importBody ? [join(directory, 'preview', 'config', bodyFile)] : []), '--json', '--allow-operation', operation, '--accept-unknown-cost',
      '--query-credit-budget', String(input.queryCreditBudget), '--max-requests', String(input.maxRequests), ...(input.expires === undefined ? [] : ['--expires', String(input.expires)]),
      ...(input.vulns ? ['--vulns', input.vulns] : []), ...(input.silent ? ['--silent'] : []), ...(input.triggers ? ['--triggers', input.triggers] : []),
      ...(input.body ? ['--body-file', join(directory, 'preview', 'config', bodyFile)] : []), ...(confirmation ? ['--execute', '--confirm', confirmation] : [])]
    const bulk = (shodanBulkWriteCommands as readonly string[]).includes(input.command)
    return await runShodanNative(directory, args, profile, signal, authorize, configuredCaPem, beforeSpawn, true, bulk ? 4 * 1024 * 1024 : 65536, bulk ? shodanBulkWriteDeadlineMs : 30000)
  } finally { clearProfile(profile) }
}
function checkedWriteOutcome(value: unknown) {
  const f = writeFailure.safeParse(value)
  if (f.success) { if (['INVALID_INPUT', 'CREDIT_BUDGET_REQUIRED', 'WRITE_GRANT_REQUIRED'].includes(f.data.error)) throw new ArtiumError('INVALID_INPUT'); throw new ArtiumError(['PLAN_STALE', 'PLAN_NOT_FOUND'].includes(f.data.error) ? 'REVISION_CONFLICT' : 'TOOL_FAILED') }
  const o = writeOutcome.safeParse(value); if (!o.success) throw new ArtiumError('INVALID_RESPONSE'); return o.data
}
export async function previewShodanWrite(directory: string, adapter: Adapter<unknown>, credential: CredentialReference, input: WriteInput, operation: string, signal: AbortSignal, authorize: () => void, configuredCaPem?: string) {
  const value = await invokeShodanWrite(directory, adapter, credential, input, operation, undefined, signal, authorize, undefined, configuredCaPem); checkedWriteOutcome(value)
  const p = writePreviewSchema.safeParse(value)
  if (!p.success || (input.command === 'alert domain' && (p.data.dnsMore === undefined || p.data.futureDnsTracking === undefined)) || (input.command !== 'alert clear' && p.data.effects.length === 0)
    || (!['alert clear', 'alert domain', 'alert import'].includes(input.command) && p.data.effects.length !== 1) || p.data.effects.some(e => !operation.split(',').includes(e.operation))) throw new ArtiumError('INVALID_RESPONSE')
  let saved: unknown; try { saved = JSON.parse(await readFile(join(directory, 'state', 'shodan-axi', 'plans', `${p.data.token}.json`), 'utf8')) } catch { throw new ArtiumError('INVALID_RESPONSE') }
  const plan = z.object({ token: z.uuid(), created: z.number().int().nonnegative().safe() }).safeParse(saved)
  if (!plan.success || plan.data.token !== p.data.token || plan.data.created > Date.now()) throw new ArtiumError('INVALID_RESPONSE')
  return { ...p.data, nativeExpiresAt: plan.data.created + 15 * 60 * 1000 }
}
export async function executeShodanWrite(directory: string, adapter: Adapter<unknown>, credential: CredentialReference, input: WriteInput, operation: string, token: string, signal: AbortSignal, authorize: () => void, configuredCaPem?: string) {
  let spawned = false, value: unknown
  try { value = await invokeShodanWrite(directory, adapter, credential, input, operation, token, signal, authorize, () => { spawned = true }, configuredCaPem) } catch (e) { throw spawned ? new ArtiumError('UNKNOWN_OUTCOME') : e }
  return checkedWriteOutcome(value)
}
