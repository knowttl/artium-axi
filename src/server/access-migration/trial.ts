import { createHash, randomUUID } from 'node:crypto'
import { closeSync, constants, createReadStream, fsyncSync, openSync, realpathSync, rmSync, statSync, writeFileSync, writeSync } from 'node:fs'
import { dirname, isAbsolute, join, relative, sep } from 'node:path'
import Database from 'better-sqlite3'
import { ArtiumError, type ErrorCode } from '../../shared/errors.js'
import { cliVersion } from '../../shared/version.js'
import type { SettingChange } from '../audit/audit.js'
import { backupStore, verifyBackup } from '../store/backup.js'
import { stmt } from '../store/db.js'
import type { KeyProvider } from '../store/key-provider.js'
import { readAccessSettings, type AccessModel } from '../store/role-access.js'
import { writeCheckedOldModelCopy } from './copy.js'
import { writeChosenOperationLists } from './decisions.js'
import { accessChangeCount, holdAccessChanges, type HeldStep } from './hold.js'
import { forceShadowRebuild } from './rebuild.js'
import { buildAccessMigrationReport, compareOldModelCopy, type AccessMigrationDependencies, type CopyRow } from './report.js'

// The moves between the four access models of proposal section 7.3: start the trial, go back (pause), resume and finish.
// Nothing returns to shadow, and nothing leaves final.

export const accessMoves = ['trial', 'pause', 'resume', 'finish'] as const
export type AccessMove = typeof accessMoves[number]
const moveStates: Record<AccessMove, readonly [from: AccessModel, to: AccessModel]> = { trial: ['shadow', 'trial'], pause: ['trial', 'trial-paused'], resume: ['trial-paused', 'trial'], finish: ['trial', 'final'] }
const backedUp: Partial<Record<AccessMove, HeldStep>> = { trial: 'trial', finish: 'finish' }

export interface AccessBackupDependencies { databaseFile: string; keyProvider: KeyProvider }
export interface AccessMoveDependencies extends AccessMigrationDependencies { backup?: AccessBackupDependencies; holdLimitMs?: number }
export interface MoveBlocker { code: 'decisions' | 'gains' | 'backup-directory' | 'backup-unavailable' | 'copy'; message: string }
/** One person's answers that a move changes. `lose` lists what the move takes away and `regain` what it gives back. */
export interface MovePerson { id: string; username: string; changes: Pick<CopyRow, 'tool' | 'target' | 'targetName' | 'call' | 'detail'>[] }
export interface MovePreview {
  move: AccessMove; from: AccessModel; to: AccessModel; allowed: boolean; blockers: MoveBlocker[]
  /** The report this move signs off. Only for `trial`. */
  report: { fingerprint: string; summary: { gains: number; losses: number; later: number; chosen: number } } | null
  effect: { direction: 'lose' | 'regain'; peopleAffected: number; people: MovePerson[] }
  backupDirectory: string | null; backupRequired: boolean; fingerprint: string
}
/** A verified backup: the store file and a manifest beside it, named `<file>.json`. */
export interface AccessBackup { file: string; manifest: string; sha256: string; bytes: number; keyId: string; accessModel: AccessModel }
export interface MoveResult { accessModel: AccessModel; revision: number; backup: AccessBackup | null; copyChecked: boolean; startedOver: number }

const defaultHoldLimitMs = 120_000
const sha256File = async (file: string): Promise<string> => { const hash = createHash('sha256'); for await (const chunk of createReadStream(file)) hash.update(chunk as Buffer); return hash.digest('hex') }
const blocked = (preview: MovePreview) => { const e = new ArtiumError('ACCESS_MOVE_BLOCKED', `The access model cannot move yet. ${preview.blockers.map(b => b.message).join(' ')} Nothing switched.`); e.accessEffect = preview; return e }
const refused = (from: AccessModel, move: AccessMove) => new ArtiumError('ACCESS_MOVE_REFUSED', from === 'final' ? 'The access model is final, so it cannot go back or move again.' : `The ${move} move is not allowed while the access model is ${from}.`)

/**
 * Why a directory cannot hold the access backups, or null when it can. It must exist, be writable and lie outside the data volume, which holds the store's directory.
 * Paths are compared, not devices. Writability is tested by writing a probe file, which reads leave out with `probe: false`.
 */
export function backupDirectoryProblem(directory: string | null, databaseFile: string | undefined, { probe = true }: { probe?: boolean } = {}): string | null {
  if (directory === null) return 'No backup directory is set.'
  if (!isAbsolute(directory)) return 'The backup directory must be an absolute path.'
  let real: string
  try { real = realpathSync(directory); if (!statSync(real).isDirectory()) return 'The backup directory is not a directory.' } catch { return 'The backup directory does not exist.' }
  if (databaseFile) {
    let data: string
    try { data = realpathSync(dirname(databaseFile)) } catch { return 'The data volume cannot be read, so the backup directory cannot be checked against it.' }
    const inside = (a: string, b: string) => { const r = relative(b, a); return r === '' || (!r.startsWith(`..${sep}`) && r !== '..' && !isAbsolute(r)) }
    if (inside(real, data)) return 'The backup directory is inside the data volume, so losing the volume would lose the backup too. Mount a separate writable directory.'
    if (inside(data, real)) return 'The data volume is inside the backup directory. Use a separate mount that holds only backups.'
  }
  if (!probe) return null
  const file = join(real, `.artium-backup-probe-${process.pid}-${randomUUID()}`)
  try { const fd = openSync(file, constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY, 0o600); try { writeSync(fd, 'probe'); fsyncSync(fd) } finally { closeSync(fd) } }
  catch { return 'The backup directory is not writable by the server.' }
  finally { rmSync(file, { force: true }) }
  return null
}

function groupPeople(rows: readonly CopyRow[]): MovePerson[] {
  const people = new Map<string, MovePerson>()
  for (const r of rows) {
    if (r.subject.kind !== 'person') continue
    const p = people.get(r.subject.id) ?? people.set(r.subject.id, { id: r.subject.id, username: r.subject.username, changes: [] }).get(r.subject.id)!
    p.changes.push({ tool: r.tool, target: r.target, targetName: r.targetName, call: r.call, detail: r.detail })
  }
  return [...people.values()].sort((a, b) => a.username < b.username ? -1 : a.username > b.username ? 1 : 0)
}

export class AccessMoves {
  constructor(private readonly db: Database.Database, private readonly deps: AccessMoveDependencies) {}

  /** What a move would do, saving nothing. The fingerprint must be sent back to make the move. A page view passes `probe: false`, so reading writes nothing in the backup directory. */
  preview(move: AccessMove, { probe = true }: { probe?: boolean } = {}): MovePreview {
    const { db, deps } = this, settings = readAccessSettings(db), [from, to] = moveStates[move]
    if (settings.accessModel !== from) throw refused(settings.accessModel, move)
    const blockers: MoveBlocker[] = []
    let report: MovePreview['report'] = null, rows: CopyRow[] = [], direction: 'lose' | 'regain' = 'lose'
    if (move === 'trial') {
      const r = buildAccessMigrationReport(db, deps)
      report = { fingerprint: r.fingerprint, summary: { gains: r.summary.gains, losses: r.summary.losses, later: r.summary.later, chosen: r.summary.chosen } }
      const open = r.cards.filter(c => c.decision === null)
      if (open.length) blockers.push({ code: 'decisions', message: `${open.length} operation card${open.length === 1 ? ' needs' : 's need'} a decision: ${open.map(c => `${c.tool} ${c.operation}`).join(', ')}.` })
      if (r.summary.gains) blockers.push({ code: 'gains', message: `The report lists ${r.summary.gains} gain${r.summary.gains === 1 ? '' : 's'} nobody chose by name.` })
      rows = r.rows.filter(x => x.category === 'loss')
    } else if (move === 'pause' || move === 'resume') {
      const copy = compareOldModelCopy(db, deps); rows = copy.losses; direction = move === 'pause' ? 'lose' : 'regain'
      if (move === 'pause' && copy.violations.length) blockers.push({ code: 'copy', message: `The old model copy would give ${copy.violations.length} answer${copy.violations.length === 1 ? '' : 's'} beyond the role model.` })
    }
    const backupRequired = move in backedUp
    if (backupRequired) {
      if (!deps.backup) blockers.push({ code: 'backup-unavailable', message: 'This server was started without the store file and master key a backup needs.' })
      const problem = backupDirectoryProblem(settings.backupDirectory, deps.backup?.databaseFile, { probe }); if (problem) blockers.push({ code: 'backup-directory', message: problem })
    }
    const people = groupPeople(rows), effect = { direction, peopleAffected: people.length, people }
    const fingerprint = createHash('sha256').update(JSON.stringify({ move, from, report: report?.fingerprint ?? null, effect: people.map(p => [p.id, p.changes]), blockers: blockers.map(b => b.code), backupDirectory: backupRequired ? settings.backupDirectory : null })).digest('base64url')
    return { move, from, to, allowed: blockers.length === 0, blockers, report, effect, backupDirectory: settings.backupDirectory, backupRequired, fingerprint }
  }

  /**
   * Makes a move confirmed with the fingerprint of its preview. `commit` runs the final synchronous step inside the caller's audited transaction.
   * Starting the trial and finishing hold changes that could give access, write and verify a backup, and start over when an access change committed while they waited.
   */
  async run(move: AccessMove, fingerprint: string, actor: string, commit: (step: () => MoveResult, changes: SettingChange[]) => MoveResult): Promise<MoveResult> {
    const { db, deps } = this, step = backedUp[move]
    const [from, to] = moveStates[move]
    if (!step) return commit(() => this.switchNow(move, fingerprint, actor), [{ path: ['accessModel'], before: from, after: to }])
    const hold = holdAccessChanges(db, step, deps.holdLimitMs ?? defaultHoldLimitMs)
    try {
      for (let startedOver = 0; ; startedOver++) {
        if (move === 'trial') forceShadowRebuild(db)
        const preview = this.preview(move)
        if (!preview.allowed) throw blocked(preview)
        if (preview.fingerprint !== fingerprint) { const stale = new ArtiumError('ACCESS_PREVIEW_STALE'); stale.accessEffect = preview; throw stale }
        const marks = this.marks(), backup = await this.writeBackup(move, preview)
        if (Date.now() >= hold.until) { rmBackup(backup); throw new ArtiumError('ACCESS_MOVE_BLOCKED', 'The hold on access changes reached its time limit before the move could finish. Nothing switched.', 'Preview the move again and confirm it.') }
        if (this.marks() !== marks) { rmBackup(backup); continue }
        // A step that fails after its backup was written switched nothing, so the backup goes too.
        try {
          return commit(() => {
            if (this.marks() !== marks) throw new ArtiumError('ACCESS_PREVIEW_STALE')
            return move === 'trial' ? this.startTrial(actor, backup, startedOver) : this.switchTo('final', actor, backup, startedOver, false)
          }, [{ path: ['accessModel'], before: from, after: to }, { path: ['backup'], before: null, after: { file: backup.file, sha256: backup.sha256, keyId: backup.keyId } }])
        } catch (error) { rmBackup(backup); throw error }
      }
    } finally { hold.release() }
  }

  private marks(): string {
    const { source_revision } = stmt(this.db, 'SELECT source_revision FROM access_migration_state WHERE id = 1').get() as { source_revision: number }
    return `${accessChangeCount(this.db)}:${source_revision}`
  }

  private switchNow(move: AccessMove, fingerprint: string, actor: string): MoveResult {
    const preview = this.preview(move)
    if (!preview.allowed) throw blocked(preview)
    if (preview.fingerprint !== fingerprint) { const stale = new ArtiumError('ACCESS_PREVIEW_STALE'); stale.accessEffect = preview; throw stale }
    // The copy has been rewritten after every change since the trial started, so a pause switches only who decides, and a resume rebuilds nothing.
    return this.switchTo(moveStates[move][1], actor, null, 0, move === 'pause')
  }

  private switchTo(model: AccessModel, actor: string, backup: AccessBackup | null, startedOver: number, copyChecked: boolean): MoveResult {
    stmt(this.db, 'UPDATE access_settings SET access_model = ?, revision = revision + 1, updated_at = ?, updated_by = ? WHERE id = 1').run(model, Date.now(), actor)
    return { accessModel: model, revision: readAccessSettings(this.db).revision, backup, copyChecked, startedOver }
  }

  // Step 4 of starting the trial: the chosen tool-wide lists, the setting and the whole copy, then the copy rule for every person, target and kind of call. Any failure undoes all of it.
  private startTrial(actor: string, backup: AccessBackup, startedOver: number): MoveResult {
    const now = Date.now(); writeChosenOperationLists(this.db, actor, now)
    const result = this.switchTo('trial', actor, backup, startedOver, true)
    writeCheckedOldModelCopy(this.db, this.deps)
    return result
  }

  private async writeBackup(move: AccessMove, preview: MovePreview): Promise<AccessBackup> {
    const { backup } = this.deps, directory = readAccessSettings(this.db).backupDirectory
    if (!backup || !directory) throw blocked(preview)
    const stamp = new Date().toISOString().replace(/[:.]/g, '-'), file = join(realpathSync(directory), `artium-access-${move === 'trial' ? 'trial-start' : 'finish'}-${stamp}.db`), manifest = `${file}.json`
    try {
      await backupStore(backup.databaseFile, file, backup.keyProvider)
      // The copy keeps the store's WAL mode, and a read-only open of a WAL file leaves -wal and -shm files beside it. One self-contained file is what the manifest hashes.
      const single = new Database(file, { fileMustExist: true }); try { single.pragma('journal_mode = DELETE') } finally { single.close() }
      const verified = verifyBackup(file, backup.keyProvider), expected = moveStates[move][0]
      if (verified.access_model !== expected) throw new ArtiumError('BACKUP_FAILED', `The backup holds access model ${verified.access_model}, not ${expected}.`)
      const written: AccessBackup = { file, manifest, sha256: await sha256File(file), bytes: statSync(file).size, keyId: verified.key_id, accessModel: expected }
      writeFileSync(manifest, `${JSON.stringify({ format: 'artium-access-backup', version: 1, step: move === 'trial' ? 'trial-start' : 'finish', createdAt: new Date().toISOString(), accessModel: expected, file: file.slice(dirname(file).length + 1), sha256: written.sha256, bytes: written.bytes, keyId: written.keyId, serverVersion: cliVersion, imageDigest: this.deps.environment.ARTIUM_AXI_IMAGE_DIGEST ?? null, reportFingerprint: preview.report?.fingerprint ?? null }, null, 2)}\n`, { mode: 0o600, flag: 'wx' })
      return written
    } catch (error) {
      rmBackup({ file, manifest })
      throw error instanceof ArtiumError && error.code === 'BACKUP_FAILED' ? error : new ArtiumError('BACKUP_FAILED', `The backup before the ${move === 'trial' ? 'trial' : 'finish'} could not be written and verified. Nothing switched.`)
    }
  }
}
function rmBackup(backup: Pick<AccessBackup, 'file' | 'manifest'>) { for (const f of [backup.file, `${backup.file}-wal`, `${backup.file}-shm`, backup.manifest]) rmSync(f, { force: true }) }
export const moveFailureCode = (e: unknown): ErrorCode => e instanceof ArtiumError ? e.code : 'INTERNAL_ERROR'
