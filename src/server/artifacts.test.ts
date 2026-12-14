import Database from 'better-sqlite3'
import { createHash } from 'node:crypto'
import { watch } from 'node:fs'
import { link, mkdir, mkdtemp, readFile, readdir, rm, symlink, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import { fakeTool } from '../../test/fake-tool/tool.js'
import { transferLimits } from '../shared/api.js'
import { ArtiumError } from '../shared/errors.js'
import { ArtifactStore, artifactDefaults } from './artifacts.js'
import type { ArtifactHostEvidence, ArtifactReservation, NativeArtifactEvidence } from './artifacts.js'
import { Audit } from './audit/audit.js'
import { hybridProfile } from './adapters/hybrid.js'
import { executeNativeArtifact, previewNativeArtifact } from './runner/artifact.js'
import { Runner, RunnerError } from './runner/runner.js'
import { migrate } from './store/db.js'
import { createTransferScope, transferTargetDigest } from './transfer.js'

const now = Date.UTC(2026, 0, 1)
const context = { requestId: 'synthetic-request', clientAddress: null }
const request = { selection: { operation: 'hash-download-bin' as const, selector: 'a'.repeat(64), type: 'bin' as const },
  targetDigest: transferTargetDigest('/synthetic/new-archive.gz') }
const evidence: NativeArtifactEvidence = { archiveBytes: 3, nativeAuditId: '77066c24-bcb0-4a39-9304-551a617ac080', nativeJournalResult: 'SUCCESS' }
let fixture: string, root: string, db: Database.Database, audit: Audit, store: ArtifactStore, runner: Runner, host: ArtifactHostEvidence, emitted: string[]

beforeEach(async () => {
  vi.useFakeTimers({ toFake: ['Date'] })
  vi.setSystemTime(now)
  fixture = await mkdtemp(join(tmpdir(), 'artium-artifacts-test-'))
  root = join(fixture, 'artifacts')
  await mkdir(root, { mode: 0o700 })
  db = new Database(':memory:')
  migrate(db)
  db.exec("INSERT INTO tools (name, pinned_version) VALUES ('hybrid-axi', 'synthetic'), ('checkpoint-axi', 'synthetic')")
  emitted = []
  audit = new Audit(db, Date.now, line => emitted.push(line))
  host = { mountinfo: `1 2 0:1 / ${root} rw,nosuid,nodev,noexec - tmpfs tmpfs rw,size=1048576k`,
    filesystemType: 0x01021994, capacityBytes: transferLimits.reservedBytes, freeBytes: transferLimits.reservedBytes,
    memoryMax: artifactDefaults.containerBytes, memoryCurrent: 256 * 1024 * 1024, swapMax: 0, swapCurrent: 0 }
  store = await ArtifactStore.create(audit, root, { inspect: async () => host })
  runner = await Runner.create(join(fixture, 'calls'))
})

afterEach(async () => {
  await runner.shutdown(); await store.shutdown(); db.close(); vi.useRealTimers()
  await rm(fixture, { recursive: true, force: true })
})

function scope(userId = 'person') {
  db.prepare('INSERT OR IGNORE INTO users (id, username, display_name, password_hash) VALUES (?, ?, ?, ?)').run(userId, userId, 'S', 'h')
  return createTransferScope({ userId, sessionFamilyId: 'family' }, { id: 'synthetic-credential', revision: 1 }, request)
}
const reserve = (userId = 'person') => store.reserve(scope(userId), context)
const events = () => db.prepare("SELECT * FROM audit WHERE event = 'transfer' ORDER BY id").all() as { outcome: string, archive_bytes: number | null }[]
const complete = (res: ArtifactReservation) => res.execute(async out => { await writeFile(out, Uint8Array.of(0, 255, 128), { mode: 0o600 }); return evidence })

function native(res: ArtifactReservation, variant = 'success', bytes = 257, authorize = () => {}, signal?: AbortSignal) {
  const confirm = JSON.stringify(['artium', res.scope.selection.operation, { sha256: res.scope.selection.selector, type: 'bin', output: res.outputPath }, 'c'.repeat(64)])
  return executeNativeArtifact(res, runner, async args => {
    const profile = hybridProfile.prepare('hybrid-axi', { apiKey: 'CANARY-artifact-key', writes: { allowWrites: true, operations: [res.scope.selection.operation] } }, join(fixture, 'writes.log'), false)
    return { executable: fakeTool.executable, args: [...fakeTool.args, 'artifact', ...args], ...profile,
      environment: { ...profile.environment, ARTIUM_TEST_ARTIFACT_VARIANT: variant, ARTIUM_TEST_ARTIFACT_BYTES: String(bytes), ARTIUM_TEST_RSS_FILE: join(fixture, 'rss.json'), ARTIUM_TEST_READY_FILE: join(fixture, 'ready.json') },
      limits: { timeoutMs: 60_000 } }
  }, confirm, authorize, { ...context, signal })
}

test('native handoff previews, retains opaque binary, audits digest, consumes once, and logs failures safely', async () => {
  const res = await reserve()
  const prepare = async (args: string[]) => {
    const profile = hybridProfile.prepare('hybrid-axi', { apiKey: 'CANARY-artifact-key', writes: { allowWrites: true, operations: [res.scope.selection.operation] } }, join(fixture, 'writes.log'), false)
    return { executable: fakeTool.executable, args: [...fakeTool.args, 'native-artifact', ...args], ...profile,
      environment: { ...profile.environment, ARTIUM_TEST_ARTIFACT_BYTES: '257', ARTIUM_TEST_RSS_FILE: join(fixture, 'rss.json') }, limits: { timeoutMs: 60_000 } }
  }
  const preview = await previewNativeArtifact(res, runner, prepare, () => {}, context)
  expect(preview.warnings).toContain('Live-malware warning: this artifact may contain executable malware. Save only; do not extract or execute.')
  const archive = await executeNativeArtifact(res, runner, prepare, preview.confirm, () => {}, context)
  const bytes = await readFile(res.outputPath)
  expect(archive).toMatchObject({ archiveBytes: 257, archiveSha256: createHash('sha256').update(bytes).digest('hex'), nativeJournalResult: 'SUCCESS' })
  expect(await res.consume(async p => readFile(p))).toEqual(bytes)
  expect(await readdir(root)).toEqual([])
  expect(events().map(e => e.outcome)).toEqual(['preview', 'ready', 'delivery-completed', 'deleted'])
  await expect(res.consume(async () => {})).rejects.toMatchObject({ code: 'INVALID_INPUT' })

  const runSpy = vi.spyOn(runner, 'run').mockRejectedValueOnce(new RunnerError('SPAWN_FAILED', 'CANARY-err'))
  const stderr = vi.spyOn(process.stderr, 'write').mockReturnValue(true)
  try {
    const r2 = await reserve()
    await expect(previewNativeArtifact(r2, runner, prepare, () => {}, context)).rejects.toBeDefined()
    expect(JSON.stringify(stderr.mock.calls)).not.toContain('CANARY')
  } finally { runSpy.mockRestore(); stderr.mockRestore() }
})

test('rejects contradictory/malformed native completions, auth denials, double-execution, and upstream failures', async () => {
  const cp = await store.reserve({ ...scope(), selection: { operation: 'email.download', selector: 's', type: 'email' } }, context)
  await expect(cp.execute(async out => { await writeFile(out, 'inert', { mode: 0o600, flag: 'wx' }); return { archiveBytes: 5, verifiedSha256: createHash('sha256').update('other').digest('hex'), nativeAuditId: null, nativeJournalResult: null } }))
    .rejects.toMatchObject({ code: 'TEMP_UNAVAILABLE' })
  for (const variant of ['missing-journal', 'failed-journal', 'size-mismatch', 'symlink', 'missing-output']) {
    await expect(native(await reserve(), variant)).rejects.toThrow()
  }
  await expect(native(await reserve(), 'success', 257, () => { throw new ArtiumError('TOOL_DISABLED') })).rejects.toMatchObject({ code: 'TOOL_DISABLED' })
  await expect(native(await reserve(), 'upstream-failure')).rejects.toMatchObject({ code: 'PERMISSION_DENIED' })
  expect(db.prepare("SELECT native_journal_result, archive_bytes FROM audit WHERE outcome = 'upstream-failure'").get()).toEqual({ native_journal_result: 'FAILED', archive_bytes: null })
  expect(await readdir(root)).toEqual([])

  const r = await reserve()
  const first = complete(r)
  await expect(complete(r)).rejects.toMatchObject({ code: 'INVALID_INPUT' })
  await first
  await expect(complete(r)).rejects.toMatchObject({ code: 'INVALID_INPUT' })
})

test('admission limits, free-space inode accounting, and fail-closed host tmpfs/cgroup/mount checks', async () => {
  const results = await Promise.allSettled([reserve(), reserve(), reserve('s2'), reserve('s3'), reserve('s4'), reserve('s5')])
  expect(results.map(r => r.status)).toEqual(['fulfilled', 'rejected', 'fulfilled', 'fulfilled', 'fulfilled', 'rejected'])
  await store.shutdown()
  store = await ArtifactStore.create(audit, root, { inspect: async () => host })

  const first = await reserve()
  const partial = join(first.directory, '.hybrid-artifact-aaaa.tmp')
  await writeFile(partial, Buffer.alloc(1024, 1), { mode: 0o600 })
  await link(partial, first.outputPath)
  host.freeBytes = 2 * transferLimits.artifactBytes - 1025
  await expect(reserve('s2')).rejects.toMatchObject({ code: 'TEMP_UNAVAILABLE' })
  host.freeBytes++
  await expect(reserve('s2')).resolves.toHaveProperty('outputPath')
  await store.shutdown()
  store = await ArtifactStore.create(audit, root, { inspect: async () => host })

  for (const bad of [{ filesystemType: 0xef53 }, { freeBytes: transferLimits.artifactBytes - 1 }, { memoryMax: NaN }, { swapMax: 1 }, { swapCurrent: 1 }]) {
    const saved = { ...host }
    Object.assign(host, bad)
    await expect(reserve()).rejects.toMatchObject({ code: 'TEMP_UNAVAILABLE' })
    Object.assign(host, saved)
  }
  host.mountinfo = host.mountinfo.replace('noexec', 'relatime')
  await expect(reserve()).rejects.toMatchObject({ code: 'TEMP_UNAVAILABLE' })
  await symlink(root, join(fixture, 'alias'))
  await expect(ArtifactStore.create(audit, join(fixture, 'alias'), { inspect: async () => host })).rejects.toMatchObject({ code: 'TEMP_UNAVAILABLE' })
})

test('expiry, disconnect abort, shutdown wait, deletion retry, startup purge, and audit rollback', async () => {
  vi.useFakeTimers({ toFake: ['Date', 'setTimeout', 'clearTimeout'] })
  vi.setSystemTime(now)
  const r1 = await reserve()
  await complete(r1)
  let start!: () => void
  const started = new Promise<void>(r => { start = r })
  const consumed = r1.consume(async (_p, _a, signal) => { start(); await new Promise<void>(r => signal.addEventListener('abort', () => r(), { once: true })) }).catch(e => e)
  await started
  await vi.advanceTimersByTimeAsync(transferLimits.lifetimeMs)
  expect(await consumed).toMatchObject({ code: 'TOKEN_EXPIRED' })
  expect(await readdir(root)).toEqual([])
  vi.useRealTimers()

  const r2 = await reserve()
  const controller = new AbortController()
  let markReady!: () => void
  const ready = new Promise<void>(r => { markReady = r })
  const watcher = watch(fixture, (_e, name) => { if (name === 'ready.json') markReady() })
  try {
    const gen = native(r2, 'partial', 257, () => {}, controller.signal).catch(e => e)
    await ready
    controller.abort()
    expect(await gen).toMatchObject({ code: 'CANCELLED' })
  } finally { watcher.close() }

  await store.shutdown()
  let refuse = true
  store = await ArtifactStore.create(audit, root, { inspect: async () => host, cleanupError: vi.fn(),
    remove: async p => { if (refuse) throw new Error('lock'); await rm(p, { recursive: true, force: true }) } })
  const r3 = await reserve()
  await complete(r3)
  await expect(r3.cancel()).rejects.toMatchObject({ code: 'TEMP_UNAVAILABLE' })
  await expect(reserve('s2')).rejects.toMatchObject({ code: 'TEMP_UNAVAILABLE' })
  refuse = false
  await store.retryCleanup()
  expect(await readdir(root)).toEqual([])

  const r4 = await reserve()
  await complete(r4)
  const outside = join(fixture, 'outside')
  await mkdir(outside); await writeFile(join(outside, 'keep'), 'inert'); await symlink(outside, join(root, 'stale-link'))
  const restarted = await ArtifactStore.create(audit, root, { inspect: async () => host })
  expect(await readdir(root)).toEqual([])
  expect(await readFile(join(outside, 'keep'), 'utf8')).toBe('inert')
  expect(events().some(e => e.outcome === 'interrupted')).toBe(true)
  db.exec('DROP TABLE audit')
  await expect(restarted.reserve(scope('audit-user'), context)).rejects.toMatchObject({ code: 'AUDIT_UNAVAILABLE' })
  expect(await readdir(root)).toEqual([])
  store = restarted
})
