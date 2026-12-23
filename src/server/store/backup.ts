import { chmodSync, closeSync, copyFileSync, constants, fsyncSync, linkSync, mkdirSync, mkdtempSync, openSync, readdirSync, rmSync } from 'node:fs'
import { basename, dirname, join, resolve } from 'node:path'
import Database from 'better-sqlite3'
import { ArtiumError } from '../../shared/errors.js'
import { ENCRYPTED_TABLES, decryptCredential, type EncryptedCredential } from './crypto.js'
import { openStore, stmt, validateSchema } from './db.js'
import type { KeyProvider } from './key-provider.js'
import { acquireMaintenanceLock } from './maintenance-lock.js'

function validateBackup(db: Database.Database, provider: KeyProvider): string {
  validateSchema(db)
  if (db.pragma('integrity_check', { simple: true }) !== 'ok' || (db.pragma('foreign_key_check') as unknown[]).length) throw new ArtiumError('STORE_SCHEMA_INVALID')
  const key = provider.getKey()
  const metadata = stmt(db, 'SELECT master_key_id FROM store_metadata WHERE id = 1').get() as { master_key_id: string } | undefined
  const rotation = stmt(db, 'SELECT new_key_id FROM key_rotations ORDER BY rowid DESC LIMIT 1').get() as { new_key_id: string } | undefined
  if (!metadata || metadata.master_key_id !== key.id || (rotation && rotation.new_key_id !== key.id)) throw new ArtiumError('MASTER_KEY_INVALID')
  const hasTable = stmt(db, "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?")
  for (const table of ENCRYPTED_TABLES) if (table === 'credentials' || hasTable.get(table)) for (const row of stmt(db, `SELECT * FROM ${table}`).all() as EncryptedCredential[]) decryptCredential(row, key).fill(0)
  return key.id
}

function publish(file: string, destination: string): void {
  chmodSync(file, 0o600)
  for (const target of [file, dirname(destination)]) {
    const fd = openSync(target, 'r')
    try { fsyncSync(fd) } finally { closeSync(fd) }
    if (target === file) linkSync(file, destination)
  }
}

export async function backupStore(file: string, output: string, provider: KeyProvider) {
  const destination = resolve(output); let tmp: string | undefined, db: Database.Database | undefined
  try {
    tmp = mkdtempSync(join(dirname(destination), '.artium-backup-')); chmodSync(tmp, 0o700)
    const snapshot = join(tmp, 'artium.db')
    db = new Database(file, { readonly: true, fileMustExist: true }); db.pragma('busy_timeout = 5000'); db.exec('BEGIN')
    const keyId = validateBackup(db, provider)
    await db.backup(snapshot); db.close(); db = undefined
    publish(snapshot, destination); return { key_id: keyId }
  } catch (error) { throw error instanceof ArtiumError ? error : new ArtiumError('BACKUP_FAILED') }
  finally { if (db?.open) db.close(); if (tmp) rmSync(tmp, { recursive: true, force: true }) }
}

/** Opens a written backup read-only and checks it as a restore would: schema, integrity, foreign keys, the master key and every encrypted row. Returns the key id and the access model it holds. */
export function verifyBackup(file: string, provider: KeyProvider): { key_id: string; access_model: string } {
  let db: Database.Database | undefined
  try {
    db = new Database(file, { readonly: true, fileMustExist: true }); const keyId = validateBackup(db, provider)
    const { access_model } = stmt(db, 'SELECT access_model FROM access_settings WHERE id = 1').get() as { access_model: string }
    return { key_id: keyId, access_model }
  } catch (error) { throw error instanceof ArtiumError ? error : new ArtiumError('BACKUP_FAILED') }
  finally { if (db?.open) db.close() }
}

/** Restores a backup into an empty volume. `prepare` runs in the transaction that ends every session, before the store is published, so the restore review opens with it. */
export function restoreStore(input: string, file: string, provider: KeyProvider, prepare?: (db: Database.Database) => void) {
  const destination = resolve(file); let release: (() => void) | undefined, tmp: string | undefined, db: Database.Database | undefined
  try {
    mkdirSync(dirname(destination), { recursive: true, mode: 0o700 }); chmodSync(dirname(destination), 0o700)
    release = acquireMaintenanceLock(destination)
    const lockName = `${basename(destination)}.maintenance`
    if (readdirSync(dirname(destination)).some(n => n !== lockName && n !== `${lockName}-journal`)) throw new ArtiumError('RESTORE_FAILED')
    tmp = mkdtempSync(join(dirname(destination), '.artium-restore-')); chmodSync(tmp, 0o700)
    const restored = join(tmp, 'artium.db')
    copyFileSync(input, restored, constants.COPYFILE_EXCL); chmodSync(restored, 0o600)
    db = new Database(restored); const keyId = validateBackup(db, provider); db.close()
    db = openStore(restored, provider)
    db.transaction(() => {
      db!.exec('DELETE FROM recent_auth_tickets; DELETE FROM tokens; DELETE FROM sessions; DELETE FROM session_families;')
      stmt(db!, 'UPDATE delegations SET revoked_at = ? WHERE revoked_at IS NULL').run(Date.now())
      prepare?.(db!)
    }).immediate()
    db.pragma('wal_checkpoint(TRUNCATE)'); db.close(); db = undefined
    publish(restored, destination); return { key_id: keyId }
  } catch (error) { throw error instanceof ArtiumError ? error : new ArtiumError('RESTORE_FAILED') }
  finally { if (db?.open) db.close(); if (tmp) rmSync(tmp, { recursive: true, force: true }); release?.() }
}
