import { createHash } from 'node:crypto'
import { constants } from 'node:fs'
import { lstat, mkdir, open, readFile, readdir, rm, statfs } from 'node:fs/promises'
import { dirname, join } from 'node:path'
import type { z } from 'zod'
import { transferLimits, transferScopeSchema, transferTool, type TransferScope, type transferOutcomeSchema } from '../shared/api.js'
import { ArtiumError } from '../shared/errors.js'
import { giteaTransferBytes } from '../shared/gitea-writes.js'
import type { Audit } from './audit/audit.js'
import { log } from './log.js'
import type { RunContext } from './runner/run.js'
import { checkTransferCapacity, transferAuditSelector } from './transfer.js'

export const artifactDefaults = { directory: '/tmp/artium-artifacts', childResidentBytes: 768 * 1024 * 1024, containerBytes: 6 * 1024 * 1024 * 1024 } as const
export interface ArtifactHostEvidence { mountinfo: string; filesystemType: number; capacityBytes: number; freeBytes: number; memoryMax: number; memoryCurrent: number; swapMax: number; swapCurrent: number }
interface ArtifactDependencies { inspect?: typeof inspectHost; remove?: (path: string) => Promise<void>; cleanupError?: () => void }
export interface ArtifactArchive { archiveBytes: number; archiveSha256: string }
export interface NativeArtifactIdentity { nativeAuditId: string | null; nativeJournalResult: 'SUCCESS' | 'FAILED' | 'NOT_SENT' | 'OUTCOME_UNKNOWN' | null }
export interface NativeArtifactEvidence extends NativeArtifactIdentity { archiveBytes: number; nativeJournalResult: 'SUCCESS' | null; verifiedSha256?: string }
export class ArtifactGenerationFailure extends Error {
  constructor(readonly outcome: 'denied-not-sent' | 'upstream-failure' | 'native-outcome-unknown', readonly cause: unknown, readonly nativeEvidence?: NativeArtifactIdentity) { super('Native artifact generation did not complete') }
}
function unavailable(): never { throw new ArtiumError('TEMP_UNAVAILABLE') }

async function inspectHost(root: string): Promise<ArtifactHostEvidence> {
  const [mountinfo, fs, memMax, memCur, swapMax, swapCur] = await Promise.all([readFile('/proc/self/mountinfo', 'utf8'), statfs(root), readFile('/sys/fs/cgroup/memory.max', 'utf8'), readFile('/sys/fs/cgroup/memory.current', 'utf8'), readFile('/sys/fs/cgroup/memory.swap.max', 'utf8'), readFile('/sys/fs/cgroup/memory.swap.current', 'utf8')])
  return { mountinfo, filesystemType: fs.type, capacityBytes: fs.blocks * fs.bsize, freeBytes: fs.bavail * fs.bsize, memoryMax: Number(memMax.trim()), memoryCurrent: Number(memCur.trim()), swapMax: Number(swapMax.trim()), swapCurrent: Number(swapCur.trim()) }
}

function checkHost(root: string, h: ArtifactHostEvidence): void {
  const mount = h.mountinfo.trim().split('\n').map(l => l.split(' ')).find(f => f[4] === root), sep = mount?.indexOf('-') ?? -1
  const flags = new Set([...(mount?.[5]?.split(',') ?? []), ...(mount?.[sep + 3]?.split(',') ?? [])])
  if (!mount || sep < 6 || mount[3] !== '/' || mount[sep + 1] !== 'tmpfs' || !['rw', 'noexec', 'nosuid', 'nodev'].every(f => flags.has(f)) || h.filesystemType !== 0x01021994 || h.capacityBytes !== transferLimits.reservedBytes
    || !Number.isSafeInteger(h.freeBytes) || h.freeBytes < 0 || h.freeBytes > h.capacityBytes || !Number.isSafeInteger(h.memoryMax) || h.memoryMax < artifactDefaults.containerBytes
    || !Number.isSafeInteger(h.memoryCurrent) || h.memoryCurrent < 0 || h.swapMax !== 0 || h.swapCurrent !== 0 || h.memoryCurrent + transferLimits.reservedBytes + transferLimits.reservations * artifactDefaults.childResidentBytes > h.memoryMax) unavailable()
}

export class ArtifactStore {
  private readonly entries = new Map<string, ArtifactReservation>(); private queue: Promise<unknown> = Promise.resolve(); private closed = false; private cleanupFailed = false
  private readonly inspect: typeof inspectHost; private readonly remove: (path: string) => Promise<void>
  private constructor(private readonly audit: Audit, private readonly root: string, private readonly dependencies: ArtifactDependencies) {
    this.inspect = dependencies.inspect ?? inspectHost; this.remove = dependencies.remove ?? (p => rm(p, { recursive: true, force: true }))
  }
  static async create(audit: Audit, root: string = artifactDefaults.directory, deps: ArtifactDependencies = {}): Promise<ArtifactStore> {
    const store = new ArtifactStore(audit, root, deps)
    try { await store.host(); for (const leaf of await readdir(root)) await store.remove(join(root, leaf)) } catch { unavailable() }
    audit.recoverInterruptedTransfers(); return store
  }
  private async host(): Promise<ArtifactHostEvidence> {
    try {
      for (let p = this.root; ; p = dirname(p)) {
        const info = await lstat(p); if (!info.isDirectory() || info.isSymbolicLink() || (p === this.root && ((info.mode & 0o777) !== 0o700 || info.uid !== process.getuid?.()))) unavailable()
        if (dirname(p) === p) break
      }
      const h = await this.inspect(this.root); checkHost(this.root, h); return h
    } catch { unavailable() }
  }
  private serialized<T>(work: () => Promise<T>): Promise<T> { const next = this.queue.then(work); this.queue = next.catch(() => {}); return next }
  async reserve(input: TransferScope, ctx: Pick<RunContext, 'requestId' | 'clientAddress'> & { delegationId?: string }): Promise<ArtifactReservation> {
    const scope = transferScopeSchema.parse(input)
    return this.serialized(async () => {
      if (this.closed) throw new ArtiumError('RUNNER_CLOSED'); if (this.cleanupFailed) unavailable(); if (scope.expiresAt <= Date.now()) throw new ArtiumError('TOKEN_EXPIRED')
      checkTransferCapacity(scope.userId, [...this.entries.values()].map(e => e.scope)); if (this.entries.has(scope.transferId)) throw new ArtiumError('INVALID_INPUT')
      const h = await this.host(), bytes = await this.inventory(); if (h.freeBytes + bytes < (this.entries.size + 1) * transferLimits.artifactBytes) unavailable()
      const record = (outcome: z.infer<typeof transferOutcomeSchema>, ev?: NativeArtifactIdentity, arch?: ArtifactArchive) => {
        this.audit.record({ event: 'transfer', userId: scope.userId, delegationId: ctx.delegationId, tool: transferTool(scope.selection.operation), requestId: ctx.requestId, clientAddress: ctx.clientAddress, outcome, credentialRevision: scope.credentialRevision,
          transfer: { transfer_id: scope.transferId, session_family_id: scope.sessionFamilyId, transfer_operation: scope.selection.operation, artifact_type: scope.selection.type, artifact_selector: transferAuditSelector(scope), requested_target_digest: scope.targetDigest, archive_bytes: arch?.archiveBytes ?? null, archive_sha256: arch?.archiveSha256 ?? null, native_audit_id: ev?.nativeAuditId ?? null, native_journal_result: ev?.nativeJournalResult ?? null, client_save_outcome: 'unconfirmed' } })
      }
      record('preview'); const dir = join(this.root, scope.transferId); await mkdir(dir, { mode: 0o700 })
      const res = new ArtifactReservation(Object.freeze({ ...scope, selection: Object.freeze(scope.selection) }), dir, e => this.delete(e), record)
      this.entries.set(scope.transferId, res); return res
    })
  }
  private async inventory(): Promise<number> { let bytes = 0; for (const leaf of await readdir(this.root)) { const e = this.entries.get(leaf); if (!e) unavailable(); bytes += await artifactBytes(e.directory) }; return bytes }
  private delete(entry: ArtifactReservation): Promise<void> {
    return this.serialized(async () => {
      try { await this.remove(entry.directory); this.entries.delete(entry.scope.transferId) }
      catch { this.cleanupFailed = true; if (this.dependencies.cleanupError) this.dependencies.cleanupError(); else log('error', 'artifact-cleanup', { code: 'ARTIFACT_UNAVAILABLE' }); throw new ArtiumError('TEMP_UNAVAILABLE') }
    })
  }
  async retryCleanup(): Promise<void> { for (const e of this.entries.values()) if (e.terminal) await e.cancel(); await this.serialized(async () => { this.cleanupFailed = [...this.entries.values()].some(e => e.terminal) }) }
  async shutdown(): Promise<void> { this.closed = true; await this.queue; if ((await Promise.allSettled([...this.entries.values()].map(e => e.cancel()))).some(r => r.status === 'rejected')) unavailable() }
}

async function artifactBytes(dir: string): Promise<number> {
  const owner = await lstat(dir); if (!owner.isDirectory() || owner.isSymbolicLink() || (owner.mode & 0o777) !== 0o700 || owner.uid !== process.getuid?.()) unavailable()
  const inodes = new Set<number>(); let bytes = 0
  for (const name of await readdir(dir)) {
    if (name !== 'archive' && !/^\.(?:hybrid-artifact|gitea-attachment)-[a-f0-9-]+\.tmp$/.test(name)) unavailable()
    let info; try { info = await lstat(join(dir, name)) } catch (e) { if ((e as NodeJS.ErrnoException).code === 'ENOENT') continue; throw e }
    if (!info.isFile() || info.isSymbolicLink() || (info.mode & 0o777) !== 0o600 || info.uid !== process.getuid?.()) unavailable()
    if (!inodes.has(info.ino)) { inodes.add(info.ino); bytes += info.size }
  }
  if (bytes > transferLimits.artifactBytes) unavailable(); return bytes
}

export class ArtifactReservation {
  readonly outputPath: string; private readonly controller = new AbortController(); private readonly timer: ReturnType<typeof setTimeout>
  private active?: Promise<unknown>; private cancellation?: Promise<void>; private cleaned = false
  private state: 'reserved' | 'previewing' | 'executing' | 'ready' | 'consuming' | 'delivered' | 'terminal' = 'reserved'
  private archive?: Readonly<ArtifactArchive>; private evidence?: NativeArtifactIdentity; private failureOutcome: 'denied-not-sent' | 'upstream-failure' | 'native-outcome-unknown' = 'native-outcome-unknown'
  constructor(readonly scope: TransferScope, readonly directory: string, private readonly remove: (e: ArtifactReservation) => Promise<void>, private readonly record: (o: z.infer<typeof transferOutcomeSchema>, ev?: NativeArtifactIdentity, a?: ArtifactArchive) => void) {
    this.outputPath = join(directory, 'archive'); this.timer = setTimeout(() => { void this.cancel().catch(() => {}) }, Math.max(0, scope.expiresAt - Date.now())).unref()
  }
  get terminal() { return this.state === 'terminal' }
  private alive() { if (this.scope.expiresAt <= Date.now()) throw new ArtiumError('TOKEN_EXPIRED'); if (this.controller.signal.aborted) throw new ArtiumError('CANCELLED') }
  private async runPhase<T>(expected: typeof this.state, next: typeof this.state, doneState: typeof this.state | null, signal: AbortSignal | undefined, fn: () => Promise<T>, alwaysCancel = false): Promise<T> {
    if (this.state !== expected) throw new ArtiumError('INVALID_INPUT'); this.state = next
    const disconnect = () => { void this.cancel().catch(() => {}) }; signal?.addEventListener('abort', disconnect, { once: true })
    const task = Promise.resolve().then(async () => { if (signal?.aborted) throw new ArtiumError('CANCELLED'); this.alive(); return fn() }); this.active = task
    try { const res = await task; if (doneState) { this.alive(); this.state = doneState }; return res }
    catch (e) { if (!alwaysCancel) await this.cancel(); throw e }
    finally { this.active = undefined; signal?.removeEventListener('abort', disconnect); if (alwaysCancel) await this.cancel() }
  }
  preview<T>(native: (output: string, signal: AbortSignal) => Promise<T>, signal?: AbortSignal): Promise<T> {
    return this.runPhase('reserved', 'previewing', 'reserved', signal, async () => { const res = await native(this.outputPath, this.controller.signal); this.alive(); if (await artifactBytes(this.directory) !== 0) unavailable(); return res })
  }
  execute(native: (output: string, signal: AbortSignal) => Promise<NativeArtifactEvidence>, signal?: AbortSignal): Promise<Readonly<ArtifactArchive & NativeArtifactEvidence>> {
    return this.runPhase('reserved', 'executing', 'ready', signal, async () => {
      try {
        if (await artifactBytes(this.directory) !== 0) unavailable()
        const ev = await native(this.outputPath, this.controller.signal), tool = transferTool(this.scope.selection.operation), ckpt = ['checkpoint-axi', 'beyondtrust-axi', 'gitea-axi'].includes(tool), bounded = tool !== 'hybrid-axi'
        if (ckpt ? ev.nativeAuditId !== null || ev.nativeJournalResult !== null || !/^[a-f0-9]{64}$/.test(ev.verifiedSha256 ?? '') : ev.nativeJournalResult !== 'SUCCESS') unavailable()
        if (bounded && !/^[a-f0-9]{64}$/.test(ev.verifiedSha256 ?? '')) unavailable()
        this.evidence = ev; this.alive(); await artifactBytes(this.directory)
        const file = await open(this.outputPath, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK)
        try {
          const info = await file.stat(), max = tool === 'gitea-axi' ? giteaTransferBytes : bounded ? 50 * 1024 * 1024 : transferLimits.artifactBytes
          if (!info.isFile() || info.size > max || info.size !== ev.archiveBytes) unavailable()
          const hash = createHash('sha256'), buf = Buffer.alloc(64 * 1024); let size = 0
          for (;;) { this.alive(); const { bytesRead } = await file.read(buf, 0, buf.length, null); if (!bytesRead) break; size += bytesRead; if (size > transferLimits.artifactBytes) unavailable(); hash.update(buf.subarray(0, bytesRead)) }
          if (size !== info.size || (await file.stat()).size !== size) unavailable()
          this.alive(); const archiveSha256 = hash.digest('hex'); if (bounded && archiveSha256 !== ev.verifiedSha256) unavailable()
          const archive = Object.freeze({ ...ev, archiveBytes: size, archiveSha256 }); this.record('ready', ev, archive); this.evidence = ev; this.archive = archive; return archive
        } finally { await file.close() }
      } catch (e) { if (e instanceof ArtifactGenerationFailure) { this.failureOutcome = e.outcome; this.evidence = e.nativeEvidence; throw e.cause }; throw e }
    })
  }
  consume<T>(consumer: (path: string, archive: Readonly<ArtifactArchive>, signal: AbortSignal) => Promise<T>, signal?: AbortSignal): Promise<T> {
    return this.runPhase('ready', 'consuming', null, signal, async () => { const res = await consumer(this.outputPath, this.archive!, this.controller.signal); this.alive(); this.record('delivery-completed', this.evidence, this.archive); this.state = 'delivered'; return res }, true)
  }
  cancel(): Promise<void> {
    if (this.cleaned) return Promise.resolve(); if (this.cancellation) return this.cancellation
    const prev = this.state; this.state = 'terminal'; clearTimeout(this.timer); this.controller.abort()
    return (this.cancellation = (async () => {
      await this.active?.catch(() => {})
      try {
        if (this.scope.expiresAt <= Date.now()) this.record('expired', this.evidence, this.archive)
        else if (prev === 'consuming') this.record('delivery-interrupted', this.evidence, this.archive)
        else if (prev === 'previewing') this.record('denied-not-sent')
        else if (prev === 'executing') this.record(this.failureOutcome, this.evidence)
      } finally { await this.remove(this); this.cleaned = true }
      this.record('deleted', this.evidence, this.archive)
    })().finally(() => { this.cancellation = undefined }))
  }
}
