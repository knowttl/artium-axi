import type { ChildProcessWithoutNullStreams, Serializable } from 'node:child_process'
import { spawnTool } from '../tool-process.js'
import type { ToolName } from '../store/credential-store.js'
import { AsyncResource } from 'node:async_hooks'
import { createHash } from 'node:crypto'
import { constants } from 'node:fs'
import { chmod, lstat, mkdir, mkdtemp, open, readFile, readdir, realpath, rename, rm, writeFile } from 'node:fs/promises'
import { isIP } from 'node:net'
import { tmpdir } from 'node:os'
import { basename, dirname, isAbsolute, join } from 'node:path'
import { performance } from 'node:perf_hooks'
import type { Duplex, Readable } from 'node:stream'
import { connect, getCACertificates } from 'node:tls'
import { pathToFileURL } from 'node:url'
import { z } from 'zod'
import { inputFileSchema, runInputSchema, type RunInput } from '../../shared/api.js'
import { diagnosticCode } from '../../shared/diagnostic.js'
import { ArtiumError } from '../../shared/errors.js'
import type { CompletedMutation, MutationReceipt } from '../../shared/mutation-outcome.js'
import type { TemporaryFile } from '../adapters/types.js'
import { adoPathPrefix, protectedResultLimits, runnerLimits, runtimePath } from '../config.js'
import { certificateEndpoint, classifyCertificateFailure, observeCertificate, type TrustedCaBundle, type TrustedCertificate } from '../credential-tls.js'
import { toolFailureCode } from '../health/diagnostic.js'
import { log } from '../log.js'
import type { CredentialTrust } from '../store/trusted-certificates.js'
import { pinnedHttp, type PinnedHttpUpstream } from './pinned-http.js'
import { nodeTrustBootstrap, pythonTrustBootstrap } from './runtime-trust.js'
import { SecretScanner, type PrivateOutput, type PublicContent } from './scan.js'

export interface RunnerInput extends RunInput { fileArguments?: readonly number[]; decodedFiles?: ReadonlyMap<string, Buffer> }
export function validateInput(args: readonly string[], input: RunnerInput): RunnerInput {
  const { fileArguments = [], decodedFiles, ...body } = input, parsed = runInputSchema.safeParse(body)
  if (!parsed.success) throw new ArtiumError('INVALID_INPUT')
  for (const idx of fileArguments) if (!Number.isInteger(idx) || idx < 0 || !parsed.data.files?.some(f => f.name === args[idx])) throw new ArtiumError('UNSUPPORTED_INPUT')
  return { ...parsed.data, fileArguments, ...(decodedFiles ? { decodedFiles } : {}) }
}
export async function writeInput(directory: string, args: readonly string[], input: RunnerInput): Promise<string[]> {
  const paths = new Map<string, string>()
  try {
    if (input.files?.length) {
      const inputs = join(directory, 'inputs'); await mkdir(inputs, { mode: 0o700 })
      await Promise.all(input.files.map(async f => { const p = join(inputs, f.name); await writeFile(p, input.decodedFiles?.get(f.name) ?? Buffer.from(f.contentBase64, 'base64'), { mode: 0o600, flag: 'wx' }); paths.set(f.name, p) }))
    }
  } catch { throw new ArtiumError('TEMP_UNAVAILABLE') }
  const result = [...args]
  for (const idx of input.fileArguments ?? []) result[idx] = paths.get(args[idx])!
  return result
}

export async function kubernetesRequestCommand(root: string, scope: string, key: string): Promise<string | undefined> {
  let contents: string
  try { contents = await readFile(join(root, scope, 'requests', key, 'request.json'), 'utf8') } catch (e) { if ((e as NodeJS.ErrnoException).code === 'ENOENT') return; throw e }
  try { const p = z.object({ plan: z.object({ command: z.string().min(1) }) }).safeParse(JSON.parse(contents)); return p.success ? p.data.plan.command : undefined } catch { return }
}
export async function kubernetesRequestProfile(root: string, scope: string, call: string): Promise<string> {
  if (!isAbsolute(root) || !/^[a-f0-9]{64}$/.test(scope) || !/^artium-call-[A-Za-z0-9]+$/.test(call)) throw new TypeError('Invalid managed Kubernetes request scope')
  const dir = join(root, scope); await mkdir(dir, { recursive: true, mode: 0o700 }); await chmod(dir, 0o700)
  return join(dir, `${call}.json`)
}
export async function retainKubernetesRequests(root: string, now = Date.now()): Promise<void> {
  let entries; try { entries = await readdir(root, { withFileTypes: true }) } catch (e) { if ((e as NodeJS.ErrnoException).code === 'ENOENT') return; throw e }
  for (const e of entries) if (e.isDirectory() && /^[a-f0-9]{64}$/.test(e.name) && (await lstat(join(root, e.name))).mtimeMs < now - 90 * 86400000) await rm(join(root, e.name), { recursive: true })
}
async function acquireFalconRtrLock(root: string, executable: string, device: string): Promise<{ close(): void }> {
  if (!/^[a-f0-9]{32}$/.test(device)) throw new ArtiumError('INVALID_INPUT')
  try {
    const adapter: unknown = await import(pathToFileURL(join(dirname(await realpath(executable)), 'rtr-filesystem.js')).href)
    if (!adapter || typeof adapter !== 'object' || !('openRetainedFile' in adapter) || typeof adapter.openRetainedFile !== 'function') throw new ArtiumError('TEMP_UNAVAILABLE')
    return (adapter.openRetainedFile as (p: string, l: boolean) => { close(): void })(join(root, 'falcon-rtr-locks', `rtr-${device}.lock`), true)
  } catch { throw new ArtiumError('TEMP_UNAVAILABLE', 'Another RTR run holds this device or its private lock is unavailable') }
}

export async function logRun(ctx: { requestId: string; tool: string; suppressToolCode?: boolean },
  execute: (observe: (call: () => Promise<RunnerResult>) => Promise<RunnerResult>) => Promise<RunnerResult>): Promise<RunnerResult> {
  const started = Date.now()
  let result: RunnerResult | undefined, observed: { exitCode: number | null; durationMs: number; stdoutBytes: number; stderrBytes: number; truncated: boolean } | undefined
  const observe = async (call: () => Promise<RunnerResult>): Promise<RunnerResult> => {
    try { const ex = await call(); observed ??= { exitCode: ex.exitCode, durationMs: ex.durationMs, stdoutBytes: ex.outputBytes.stdout, stderrBytes: ex.outputBytes.stderr, truncated: ex.truncated.stdout || ex.truncated.stderr }; return ex }
    catch (e) { const f = e instanceof RunnerError ? e : undefined; observed ??= { exitCode: f?.recovery?.exitCode ?? null, durationMs: f?.durationMs ?? Date.now() - started, stdoutBytes: f?.outputBytes?.stdout ?? 0, stderrBytes: f?.outputBytes?.stderr ?? 0, truncated: !!(f?.truncated.stdout || f?.truncated.stderr) }; throw e }
  }
  let outcome = 'INTERNAL_ERROR', errorCode: string | null = null
  try {
    result = await observe(() => execute(observe))
    errorCode = result.exitCode === 0 || ctx.suppressToolCode ? null : toolFailureCode(result.stdout, result.stderr) ?? null
    outcome = errorCode === 'OUTCOME_UNKNOWN' ? 'UNKNOWN_OUTCOME' : 'completed'
    return result
  } catch (e) { outcome = errorCode = e instanceof ArtiumError ? e.code : 'INTERNAL_ERROR'; throw e }
  finally { log(outcome === 'completed' && result?.exitCode === 0 ? 'info' : 'warn', 'run', { requestId: ctx.requestId, tool: ctx.tool, outcome, errorCode: diagnosticCode(errorCode), ...observed }) }
}

export type GoTransportTrust = { transport: 'github' } | { endpoint: string; transport: 'kubectl'; hostModule?: string; clientIdentity?: PinnedHttpUpstream['clientIdentity']; serverName?: string }
const goPinEnforcement: Record<GoTransportTrust['transport'], 'http-unix' | 'host-socket' | 'refuse'> = { github: 'http-unix', kubectl: 'host-socket' }

export interface RunnerLimits {
  delegated?: boolean; directoryScope?: string; publicContent?: PublicContent; validateOutput?: (stdout: string) => void
  unifiScope?: string; kubernetesRequests?: { root: string; scope: string }; falconRtrDevice?: string; trustedIpc?: Serializable
  outputBytesPerStream?: number; timeoutMs?: number; terminationGraceMs?: number; runtime?: 'python'; systemCaBundle?: GoTransportTrust
  nodeHeapMiB?: number; signal?: AbortSignal; credentialTrust?: readonly CredentialTrust[]; proxmoxReplaceHostname?: string
  protectedResult?: { name: string; flag: string; receive: (bytes: Buffer) => void }
  protectedPipe?: ({ flag: string; argumentIndex: number } | { environment: string }) & { receive: (bytes: Buffer) => readonly string[] | void; early?: boolean }
  bytePipe?: { environment: string; connect: (socket: Duplex, signal: AbortSignal) => Promise<void> }
  privateOutput?: PrivateOutput; mutationReceipt?: (stdout: string, capture: (receipt: MutationReceipt) => void) => void | Promise<void>
}
export interface RunnerResult { completedMutation?: CompletedMutation; stdout: string; stderr: string; exitCode: number; durationMs: number; outputBytes: { stdout: number; stderr: number }; timedOut: boolean; truncated: { stdout: boolean; stderr: boolean } }
export class RunnerError extends ArtiumError { spawnError?: Error; durationMs?: number; outputBytes?: { stdout: number; stderr: number }; truncated = { stdout: false, stderr: false }; processStarted = false }

const utf8Decoder = new TextDecoder('utf-8', { ignoreBOM: true })
const decodeOutput = (bytes: Buffer, truncated: boolean) => { if (!truncated) return utf8Decoder.decode(bytes); const out = utf8Decoder.decode(bytes, { stream: true }); utf8Decoder.decode(); return out }
let cachedSystemCaPem: string | undefined
const trustedCaPemCache = new WeakMap<TrustedCaBundle, string>()
const systemCaPem = () => (cachedSystemCaPem ??= getCACertificates('default').join('\n'))
function baseTrustPem(trustedCa?: TrustedCaBundle): string {
  if (!trustedCa) return systemCaPem()
  let pem = trustedCaPemCache.get(trustedCa)
  if (pem === undefined) trustedCaPemCache.set(trustedCa, pem = `${systemCaPem()}\n${trustedCa.pem}`)
  return pem
}

export class Runner {
  private readonly directoryScopes = new Set<string>()
  private readonly active = new Map<symbol, { userId: string; delegated: boolean; controller: AbortController; result: Promise<unknown> }>()
  private closed = false
  private readonly queue: { userId: string; delegated: boolean; admit: () => void; reject: (code: 'CANCELLED' | 'RUNNER_CLOSED' | 'TOO_MANY_CALLS') => void }[] = []
  private constructor(private readonly root: string, private readonly trustedCa?: TrustedCaBundle) {}
  get trustedCertificates(): readonly TrustedCertificate[] { return this.trustedCa?.certificates ?? [] }
  get configuredCaPem(): string | undefined { return this.trustedCa?.pem }
  caBundleFor(transport: Extract<GoTransportTrust, { transport: 'kubectl' }>, credentialTrust: readonly CredentialTrust[]): string {
    if (transport.serverName) throw new RunnerError('INVALID_INPUT', 'Kubernetes hosted sessions do not support a managed certificate name.')
    return runtimeTrust({ systemCaBundle: { endpoint: transport.endpoint, transport: 'kubectl' }, credentialTrust }, this.trustedCa).trustPem
  }
  static async create(root = join(tmpdir(), 'artium-calls'), trustedCa?: TrustedCaBundle): Promise<Runner> {
    await mkdir(root, { recursive: true, mode: 0o700 })
    for (const e of await readdir(root)) if (e.startsWith('artium-call-')) await rm(join(root, e), { recursive: true, force: true })
    return new Runner(root, trustedCa)
  }
  private drain(): void {
    while (!this.closed && this.queue.length && this.active.size < runnerLimits.globalCalls) {
      const idx = this.queue.findIndex(p => { let u = 0, d = 0; for (const c of this.active.values()) if (c.userId === p.userId) { u++; if (c.delegated) d++ }; return u < runnerLimits.userCalls && (!p.delegated || d < 2) })
      if (idx === -1) return
      this.queue.splice(idx, 1)[0].admit()
    }
  }
  run(tool: ToolName, userId: string, executable: string, args: readonly string[], environment: Readonly<Record<string, string>>, secrets: readonly string[], limits: RunnerLimits = {}, input: RunnerInput = {}, files: readonly TemporaryFile[] = [], beforeSpawn?: () => void, pathPrefix?: string): Promise<RunnerResult> {
    if (!userId) return Promise.reject(new TypeError('An authenticated user is required'))
    if (pathPrefix !== undefined && (!isAbsolute(pathPrefix) || pathPrefix !== adoPathPrefix)) return Promise.reject(new TypeError('Unsupported runtime PATH prefix'))
    try { input = validateInput(args, input) } catch (e) { return Promise.reject(e) }
    return this.runManaged(userId, limits.signal, async signal => {
      if (limits.directoryScope !== undefined && !/^[a-f0-9]{64}$/.test(limits.directoryScope)) throw new TypeError('Invalid directory scope')
      const directoryScope = limits.directoryScope && createHash('sha256').update(JSON.stringify([userId, limits.directoryScope])).digest('hex')
      if (directoryScope && this.directoryScopes.has(directoryScope)) throw new RunnerError('TOO_MANY_CALLS')
      if (directoryScope) this.directoryScopes.add(directoryScope)
      try {
        const custody = limits.falconRtrDevice ? await acquireFalconRtrLock(this.root, executable === process.execPath ? args[0] : executable, limits.falconRtrDevice) : undefined
        try { return await execute(tool, this.root, executable, args, environment, secrets, { ...limits, directoryScope, signal }, input, files, beforeSpawn, this.trustedCa, pathPrefix) }
        finally { custody?.close() }
      } finally { if (directoryScope) this.directoryScopes.delete(directoryScope) }
    }, limits.delegated)
  }
  runManaged<T>(userId: string, signal: AbortSignal | undefined, operation: (signal: AbortSignal) => Promise<T>, delegated = false): Promise<T> {
    if (!userId) return Promise.reject(new TypeError('An authenticated user is required'))
    if (this.closed) return Promise.reject(new RunnerError('RUNNER_CLOSED'))
    if (signal?.aborted) return Promise.reject(new RunnerError('CANCELLED'))
    // A queued operation starts when another call finishes, so it is bound to its own caller's context, including that call's tool settings.
    operation = AsyncResource.bind(operation)
    return new Promise<T>((resolve, reject) => {
      const cleanup = () => { clearTimeout(timer); signal?.removeEventListener('abort', cancel) }
      const pending = {
        userId, delegated,
        admit: () => {
          cleanup(); const key = Symbol(), controller = new AbortController(), combined = signal ? AbortSignal.any([signal, controller.signal]) : controller.signal
          const result = Promise.resolve().then(() => operation(combined)).finally(() => { this.active.delete(key); this.drain() })
          this.active.set(key, { userId, delegated, controller, result }); resolve(result)
        },
        reject: (code: 'CANCELLED' | 'RUNNER_CLOSED' | 'TOO_MANY_CALLS') => { cleanup(); this.queue.splice(this.queue.indexOf(pending), 1); reject(new RunnerError(code)); this.drain() },
      }
      const cancel = () => pending.reject('CANCELLED'), timer = setTimeout(() => pending.reject('TOO_MANY_CALLS'), runnerLimits.admissionWaitMs)
      signal?.addEventListener('abort', cancel, { once: true }); this.queue.push(pending); this.drain()
    })
  }
  async shutdown(): Promise<void> {
    this.closed = true; for (const p of [...this.queue]) p.reject('RUNNER_CLOSED')
    const calls = [...this.active.values()]; for (const c of calls) c.controller.abort(); await Promise.allSettled(calls.map(c => c.result))
  }
}

function signalGroup(pid: number | undefined, signal: NodeJS.Signals | 0): boolean {
  if (pid === undefined) return false
  try { process.kill(-pid, signal); return true } catch (e) { if ((e as NodeJS.ErrnoException).code !== 'ESRCH') throw e; return false }
}

function runtimeTrust(limits: Pick<RunnerLimits, 'systemCaBundle' | 'credentialTrust'>, trustedCa?: TrustedCaBundle) {
  const caEp = limits.systemCaBundle?.transport === 'kubectl' ? certificateEndpoint(limits.systemCaBundle.endpoint).href : undefined
  const credentialTrust = (limits.credentialTrust ?? []).filter(c => !caEp || certificateEndpoint(c.endpoint).href === caEp)
  if (limits.systemCaBundle?.transport === 'kubectl' && limits.systemCaBundle.serverName && !credentialTrust.some(c => c.mode === 'pin')) throw new RunnerError('INVALID_INPUT', 'A managed Kubernetes certificate name requires an exact certificate pin for the saved endpoint.')
  if (limits.systemCaBundle && (goPinEnforcement[limits.systemCaBundle.transport] === 'refuse' || (limits.systemCaBundle.transport === 'kubectl' && !limits.systemCaBundle.hostModule)) && credentialTrust.some(c => c.mode !== 'ca'))
    throw new RunnerError('INVALID_INPUT', 'Kubernetes hosted byte sessions require issuing CA trust; pins require the managed host transport.')
  const trustPem = trustedCa || credentialTrust.length || limits.systemCaBundle ? (limits.systemCaBundle && credentialTrust.length ? `${baseTrustPem(trustedCa)}\n${credentialTrust.map(c => c.pem).join('\n')}` : baseTrustPem(trustedCa)) : ''
  return { credentialTrust, trustPem }
}

async function execute(tool: ToolName, root: string, executable: string, args: readonly string[], environment: Readonly<Record<string, string>>, secrets: readonly string[], limits: RunnerLimits = {}, input: RunnerInput = {}, files: readonly TemporaryFile[] = [], beforeSpawn?: () => void, trustedCa?: TrustedCaBundle, pathPrefix?: string): Promise<RunnerResult> {
  const { credentialTrust, trustPem } = runtimeTrust(limits, trustedCa)
  const pins = credentialTrust.map(c => { const ep = certificateEndpoint(c.endpoint); return { hostname: ep.hostname, port: ep.port, protocol: new URL(c.endpoint).protocol, leafFingerprint: c.leafFingerprint, pem: c.pem, mode: c.mode, replaceHostname: limits.proxmoxReplaceHostname !== undefined && certificateEndpoint(limits.proxmoxReplaceHostname).href === ep.href } })
  const cap = limits.outputBytesPerStream ?? runnerLimits.outputBytesPerStream, timeoutMs = limits.timeoutMs ?? runnerLimits.timeoutMs, graceMs = limits.terminationGraceMs ?? runnerLimits.terminationGraceMs
  if (!Number.isSafeInteger(cap) || cap < 0) throw new RangeError('Output byte limit must be a non-negative integer')
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs <= 0) throw new RangeError('Timeout must be a positive integer')
  if (!Number.isSafeInteger(graceMs) || graceMs <= 0) throw new RangeError('Termination grace must be a positive integer')
  const scanner = new SecretScanner(secrets, limits.privateOutput, limits.publicContent), validationChunks: Buffer[] = [], started = performance.now()
  const directory = await (limits.directoryScope ? mkdir(join(root, 'artium-call-' + limits.directoryScope), { mode: 0o700 }).then(() => join(root, 'artium-call-' + limits.directoryScope)) : mkdtemp(join(root, 'artium-call-'))).catch(() => { throw new RunnerError('TEMP_UNAVAILABLE') })
  const dirs = { HOME: join(directory, 'home'), TMPDIR: join(directory, 'tmp'), XDG_CONFIG_HOME: join(directory, 'config'), XDG_CACHE_HOME: join(directory, 'cache'), XDG_DATA_HOME: join(directory, 'data'), XDG_STATE_HOME: join(directory, 'state'), XDG_RUNTIME_DIR: join(directory, 'runtime') }
  let kubernetesProfile: string | undefined, relay: Awaited<ReturnType<typeof pinnedHttp>> | undefined, result: RunnerResult | undefined, pending: Error | undefined
  const privateChunks: Buffer[] = []
  try {
    try {
      if (limits.signal?.aborted) throw new RunnerError('CANCELLED')
      try {
        await Promise.all(Object.values(dirs).map(p => mkdir(p, { mode: 0o700 })))
        if (limits.systemCaBundle && goPinEnforcement[limits.systemCaBundle.transport] !== 'refuse' && credentialTrust.some(c => c.mode === 'pin')) {
          const socketPath = join(directory, 'http.sock')
          relay = await pinnedHttp(socketPath, credentialTrust, trustedCa?.pem, limits.systemCaBundle.transport === 'kubectl' ? limits.systemCaBundle : undefined)
          if (limits.systemCaBundle.transport === 'github') files = [...files, { name: 'gh/config.yml', content: `http_unix_socket: ${JSON.stringify(socketPath)}\n` }]
          else {
            if (limits.systemCaBundle.clientIdentity) files = [...files, { name: 'kubernetes-axi/client.key', content: limits.systemCaBundle.clientIdentity.privateKey }]
            const transport = { socketPath, endpoint: limits.systemCaBundle.endpoint, ...(limits.systemCaBundle.serverName ? { serverName: limits.systemCaBundle.serverName } : {}), capabilities: { ...(limits.systemCaBundle.clientIdentity ? { clientCertificate: true } : {}), ...(limits.systemCaBundle.serverName ? { serverName: true } : {}) } }
            files = [...files, { name: 'kubernetes-transport.mjs', content: `import { main } from ${JSON.stringify(limits.systemCaBundle.hostModule)};\nawait main(process.argv.slice(2), { transport: ${JSON.stringify(transport)} });\n` }]
            args = [join(dirs.XDG_CONFIG_HOME, 'kubernetes-transport.mjs'), ...args.slice(1)]
          }
        }
        if (limits.kubernetesRequests) kubernetesProfile = await kubernetesRequestProfile(limits.kubernetesRequests.root, limits.kubernetesRequests.scope, basename(directory))
        const names = new Set<string>(), materialized: readonly TemporaryFile[] = [...files, ...(trustPem ? [{ name: 'artium-trusted-ca.pem', content: trustPem }] : []),
          ...(credentialTrust.length ? [{ name: 'artium-certificate-pins.json', content: JSON.stringify(pins) }, { name: 'artium-tls.cjs', content: nodeTrustBootstrap }, { name: 'sitecustomize.py', content: pythonTrustBootstrap }] : [])]
        const preparedFiles: { target: string; temporary: string; content: string | Uint8Array }[] = [], parentDirs = new Set<string>()
        for (let i = 0; i < materialized.length; i++) {
          const file = materialized[i]
          if (!file.name.split('/').every(p => inputFileSchema.shape.name.safeParse(p).success) || names.has(file.name)) throw new Error('Invalid adapter file name')
          names.add(file.name)
          const target = kubernetesProfile && file.name === 'kubernetes-axi/config.json' ? kubernetesProfile : join(dirs.XDG_CONFIG_HOME, file.name)
          parentDirs.add(dirname(target))
          const temporary = target === kubernetesProfile ? `${target}.tmp` : join(dirs.TMPDIR, `adapter-file-${i}`)
          let content: string | Uint8Array = file.content
          if (relay && limits.systemCaBundle?.transport === 'kubectl' && limits.systemCaBundle.clientIdentity && file.name === 'kubernetes-axi/config.json') {
            const p = JSON.parse(Buffer.from(content).toString('utf8')), env = { ...environment }; delete env[p.profiles.artium.privateKey.env]; environment = env
            p.profiles.artium.privateKey = { file: join(dirs.XDG_CONFIG_HOME, 'kubernetes-axi/client.key') }; content = JSON.stringify(p)
          }
          if (limits.unifiScope && file.name === 'unifi-axi/config.json') {
            if (!/^[a-f0-9]{64}$/.test(limits.unifiScope)) throw new Error('Invalid UniFi identity scope')
            const p = JSON.parse(Buffer.from(content).toString('utf8')); content = JSON.stringify({ ...p, defaultProfile: limits.unifiScope, profiles: { [limits.unifiScope]: p.profiles.artium } })
          }
          if (file.appendTrustedCaAt && trustPem) {
            const p = JSON.parse(Buffer.from(content).toString('utf8')) as Record<string, unknown>; let cur = p
            for (const k of file.appendTrustedCaAt.slice(0, -1)) cur = cur[k] as Record<string, unknown>
            const last = file.appendTrustedCaAt.at(-1)!; cur[last] = String(cur[last]) + '\n' + trustPem; content = JSON.stringify(p)
          }
          if (file.appendTrustedCa && trustPem) content = Buffer.concat([Buffer.from(content), Buffer.from('\n' + trustPem)])
          preparedFiles.push({ target, temporary, content })
        }
        await Promise.all([...parentDirs].map(async d => { await mkdir(d, { recursive: true, mode: 0o700 }); await chmod(d, 0o700) }))
        await Promise.all(preparedFiles.map(async ({ target, temporary, content }) => { await writeFile(temporary, content, { mode: 0o600, flag: 'wx' }); await rename(temporary, target) }))
      } catch { throw new RunnerError('TEMP_UNAVAILABLE') }
      args = await writeInput(dirs.TMPDIR, args, input)
      if (limits.protectedResult) { if (!inputFileSchema.shape.name.safeParse(limits.protectedResult.name).success) throw new RunnerError('INVALID_INPUT'); args = [...args, limits.protectedResult.flag, join(dirs.XDG_CONFIG_HOME, limits.protectedResult.name)] }
      if (limits.protectedPipe && 'flag' in limits.protectedPipe) args = [...args.slice(0, limits.protectedPipe.argumentIndex), limits.protectedPipe.flag, '4', ...args.slice(limits.protectedPipe.argumentIndex)]
      if (limits.signal?.aborted) throw new RunnerError('CANCELLED')
      result = await new Promise<RunnerResult>((resolve, reject) => {
        const streams = { stdout: { chunks: [] as Buffer[], retained: 0, observed: 0 }, stderr: { chunks: [] as Buffer[], retained: 0, observed: 0 } }
        let secretDetected = false, spawnError: Error | undefined, processStarted = false, failure: RunnerError | undefined, killTimer: NodeJS.Timeout | undefined
        let cleanupDone = false, closed = false, finished = false, byteDone = !limits.bytePipe, privateDelivered = false, exitCode: number | null = null
        const byteController = new AbortController(), python = limits.runtime === 'python'
        const launcher = `import os,resource,sys; resource.setrlimit(resource.RLIMIT_AS, (${runnerLimits.pythonAddressSpaceBytes}, ${runnerLimits.pythonAddressSpaceBytes})); os.execv(sys.argv[1], sys.argv[1:])`
        beforeSpawn?.()
        const caFile = join(dirs.XDG_CONFIG_HOME, 'artium-trusted-ca.pem')
        const child = spawnTool(tool, python ? '/usr/bin/python3' : executable, python ? ['-c', launcher, executable, ...args] : [...args], {
          shell: false, detached: true, cwd: dirs.XDG_CONFIG_HOME,
          env: { ...environment, ...(limits.protectedPipe && 'environment' in limits.protectedPipe ? { [limits.protectedPipe.environment]: '4' } : {}), ...(limits.bytePipe ? { [limits.bytePipe.environment]: '5' } : {}),
            ...(trustPem ? { NODE_EXTRA_CA_CERTS: caFile, REQUESTS_CA_BUNDLE: caFile, ...(limits.systemCaBundle ? { SSL_CERT_FILE: caFile } : {}) } : {}),
            ...(credentialTrust.length ? { ARTIUM_CERTIFICATE_PINS: join(dirs.XDG_CONFIG_HOME, 'artium-certificate-pins.json'), PYTHONPATH: dirs.XDG_CONFIG_HOME } : {}),
            PATH: pathPrefix ? `${pathPrefix}:${runtimePath}` : runtimePath, ...dirs,
            ...(environment.BEYONDTRUST_AXI_WRITE_LOG ? { XDG_STATE_HOME: dirname(environment.BEYONDTRUST_AXI_WRITE_LOG) } : {}),
            ...(limits.falconRtrDevice ? { XDG_STATE_HOME: join(root, 'falcon-rtr-state') } : {}),
            ...(kubernetesProfile ? { KUBERNETES_AXI_CONFIG: kubernetesProfile } : {}),
            NODE_OPTIONS: `--max-old-space-size=${limits.nodeHeapMiB ?? runnerLimits.nodeHeapMiB}${credentialTrust.length ? ` --require=${join(dirs.XDG_CONFIG_HOME, 'artium-tls.cjs')}` : ''}` },
          stdio: limits.bytePipe ? ['pipe', 'pipe', 'pipe', limits.trustedIpc === undefined ? 'ignore' : 'ipc', limits.protectedPipe ? 'pipe' : 'ignore', 'pipe']
            : limits.protectedPipe ? ['pipe', 'pipe', 'pipe', limits.trustedIpc === undefined ? 'ignore' : 'ipc', 'pipe']
            : limits.trustedIpc === undefined ? ['pipe', 'pipe', 'pipe'] : ['pipe', 'pipe', 'pipe', 'ipc'],
        }) as ChildProcessWithoutNullStreams
        const privatePipe = limits.protectedPipe ? child.stdio[4] as Readable : undefined, bytePipe = limits.bytePipe ? child.stdio.at(5) as Duplex : undefined
        const terminate = () => {
          if (failure) { byteController.abort(); bytePipe?.destroy() }
          if (killTimer || cleanupDone) return
          child.stdin.destroy()
          if (signalGroup(child.pid, 'SIGTERM') || !closed) killTimer = setTimeout(() => { signalGroup(child.pid, 'SIGKILL'); cleanupDone = true; child.stdout.destroy(); child.stderr.destroy(); privatePipe?.destroy(); byteController.abort(); bytePipe?.destroy(); finish() }, graceMs)
          else cleanupDone = true
        }
        if (bytePipe) void Promise.resolve().then(() => limits.bytePipe!.connect(bytePipe, limits.signal ? AbortSignal.any([limits.signal, byteController.signal]) : byteController.signal)).catch(() => { failure ??= new RunnerError('TEMP_UNAVAILABLE'); terminate() }).finally(() => { byteDone = true; finish() })
        let privateBytes = 0, privateFrameLen = -1
        privatePipe?.on('data', (chunk: Buffer) => {
          privateBytes += chunk.length
          if (privateBytes > protectedResultLimits.bytes) { failure ??= new RunnerError('OUTPUT_LIMIT'); terminate(); return }
          privateChunks.push(Buffer.from(chunk))
          if (!limits.protectedPipe?.early) return
          try {
            if (privateBytes > 65540) throw new Error()
            if (privateFrameLen === -1 && privateBytes >= 4) privateFrameLen = (privateChunks[0].length >= 4 ? privateChunks[0] : Buffer.concat(privateChunks, 4)).readUInt32BE(0)
            if (privateFrameLen !== -1 && (privateFrameLen > 65536 || privateBytes > privateFrameLen + 4)) throw new Error()
            if (!privateDelivered && privateFrameLen !== -1 && privateBytes === privateFrameLen + 4) { const b = Buffer.concat(privateChunks); try { scanner.registerSecrets(limits.protectedPipe.receive(b) ?? []); privateDelivered = true } finally { b.fill(0) } }
          } catch { failure ??= new RunnerError('UNKNOWN_OUTCOME'); terminate() }
        })
        privatePipe?.on('error', () => { failure ??= new RunnerError('TEMP_UNAVAILABLE'); terminate() })
        if (limits.trustedIpc !== undefined) child.once('spawn', () => child.send!(limits.trustedIpc!, e => { if (e) child.kill('SIGTERM') }))
        child.stdin.on('error', () => {}); child.stdin.end(input.stdin, 'utf8')
        const cancel = () => { failure ??= new RunnerError('CANCELLED'); terminate() }, timeout = setTimeout(() => { failure ??= new RunnerError('TIMEOUT'); terminate() }, timeoutMs)
        limits.signal?.addEventListener('abort', cancel, { once: true })
        for (const stream of ['stdout', 'stderr'] as const) child[stream].on('data', (chunk: Buffer) => {
          const out = streams[stream]; out.observed += chunk.length
          if (scanner.scan(stream, chunk)) { secretDetected = true; streams.stdout.chunks = []; streams.stderr.chunks = []; terminate() }
          if (streams.stdout.observed + streams.stderr.observed >= runnerLimits.floodBytes) { failure ??= new RunnerError('OUTPUT_LIMIT'); terminate() }
          if (limits.validateOutput && stream === 'stdout' && !failure && !secretDetected) validationChunks.push(Buffer.from(chunk))
          if (secretDetected) return
          const n = Math.min(chunk.length, cap - out.retained); if (n > 0) out.chunks.push(Buffer.from(chunk.subarray(0, n))); out.retained += n
        })
        child.on('error', e => { spawnError = e }).on('spawn', () => { processStarted = true }).on('exit', () => { clearTimeout(timeout); terminate() })
        const finish = () => {
          if (!closed || !cleanupDone || !byteDone || finished) return
          finished = true; clearTimeout(timeout); limits.signal?.removeEventListener('abort', cancel)
          if (limits.protectedPipe && 'environment' in limits.protectedPipe && !privateDelivered && (privateChunks.length || exitCode === 0)) {
            const b = Buffer.concat(privateChunks); try { scanner.registerSecrets(limits.protectedPipe.receive(b) ?? []) } catch { failure ??= new RunnerError('UNKNOWN_OUTCOME') } finally { b.fill(0) }
          }
          if (secretDetected || scanner.finish()) failure = new RunnerError('SECRET_IN_OUTPUT')
          else if (spawnError) { failure = new RunnerError('SPAWN_FAILED'); failure.spawnError = spawnError }
          else if (!failure && exitCode === null) failure = new RunnerError('PROCESS_SIGNAL')
          if (!failure && exitCode === 0 && limits.validateOutput) try { limits.validateOutput(Buffer.concat(validationChunks).toString('utf8')) } catch { failure = new RunnerError('SECRET_IN_OUTPUT') }
          const truncated = { stdout: streams.stdout.observed > cap, stderr: streams.stderr.observed > cap }, outputBytes = { stdout: streams.stdout.observed, stderr: streams.stderr.observed }
          if (failure) { Object.assign(failure, { processStarted, durationMs: performance.now() - started, outputBytes, truncated }); reject(failure) }
          else resolve({ stdout: decodeOutput(Buffer.concat(streams.stdout.chunks), truncated.stdout), stderr: decodeOutput(Buffer.concat(streams.stderr.chunks), truncated.stderr), exitCode: exitCode!, durationMs: performance.now() - started, outputBytes, timedOut: false, truncated })
        }
        child.on('close', code => { exitCode = code; closed = true; if (!signalGroup(child.pid, 0)) { clearTimeout(killTimer); cleanupDone = true }; terminate(); finish() })
      })
      if (!result.truncated.stdout && limits.mutationReceipt) { const ex = result; await limits.mutationReceipt(ex.stdout, receipt => { ex.completedMutation = Object.freeze({ receipt, exitCode: ex.exitCode, durationMs: performance.now() - started, outputBytes: Object.freeze({ ...ex.outputBytes }), truncated: Object.freeze({ ...ex.truncated }) }) }) }
      if (result.exitCode !== 0) {
        const orig = new Error(result.stderr)
        for (const ep of new Set(credentialTrust.filter(c => c.mode === 'pin').map(c => certificateEndpoint(c.endpoint).href))) {
          const scoped = credentialTrust.filter(c => certificateEndpoint(c.endpoint).href === ep), { hostname: host, port } = certificateEndpoint(ep)
          const f = await classifyCertificateFailure(orig, scoped, undefined, () => observeCertificate(connect, { host, port, servername: isIP(host) ? undefined : host }, new URL(ep).protocol))
          if (f === orig) continue
          const diag = Buffer.from(`code: CERTIFICATE_PIN_MISMATCH\nmessage: ${f.message}\n`)
          if (new SecretScanner(secrets).scan('stderr', diag)) throw Object.assign(new RunnerError('SECRET_IN_OUTPUT'), { processStarted: true, durationMs: performance.now() - started, outputBytes: result.outputBytes, truncated: result.truncated })
          result.stdout = ''; result.stderr = decodeOutput(diag.subarray(0, cap), diag.length > cap); result.truncated = { stdout: false, stderr: diag.length > cap }; break
        }
      }
      if (result.exitCode === 0 && limits.protectedResult) {
        const file = await open(join(dirs.XDG_CONFIG_HOME, limits.protectedResult.name), constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK)
        try { const info = await file.stat(); if (!info.isFile() || info.uid !== process.getuid?.() || (info.mode & 0o077) !== 0) throw new RunnerError('TEMP_UNAVAILABLE'); if (info.size > protectedResultLimits.bytes) throw new RunnerError('OUTPUT_LIMIT'); limits.protectedResult.receive(await file.readFile()) }
        finally { await file.close() }
      }
      if (result.exitCode === 0 && limits.protectedPipe && 'flag' in limits.protectedPipe && privateChunks.length) { const b = Buffer.concat(privateChunks); try { limits.protectedPipe.receive(b) } finally { b.fill(0) } }
      result.durationMs = performance.now() - started; return result
    } catch (e) { if (e instanceof Error) pending = e; throw e }
    finally {
      for (const c of privateChunks) c.fill(0)
      const fails = (await Promise.allSettled([...(relay ? [relay.close()] : []), ...(kubernetesProfile ? [rm(kubernetesProfile, { force: true }), rm(`${kubernetesProfile}.tmp`, { force: true })] : []), rm(directory, { recursive: true, force: true })])).filter(r => r.status === 'rejected').map(r => r.reason)
      if (fails.length) { const err = new AggregateError(fails, 'Private call cleanup failed'); if (pending) Object.defineProperty(pending, 'cleanupFailure', { value: err }); else throw err }
    }
  } catch (e) {
    if (!result) throw e
    const f = e instanceof RunnerError ? e : new RunnerError('TEMP_UNAVAILABLE'); if (f !== e) Object.defineProperty(f, 'cause', { value: e })
    throw Object.assign(f, { processStarted: true, durationMs: performance.now() - started, outputBytes: result.outputBytes, truncated: result.truncated, recovery: result.completedMutation })
  }
}
