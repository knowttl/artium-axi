import type Database from 'better-sqlite3'
import { stmt } from './statements.js'

export const accessModels = ['shadow', 'trial', 'trial-paused', 'final'] as const
export type AccessModel = typeof accessModels[number]
export interface AccessSettings { accessModel: AccessModel; backupDirectory: string | null; revision: number }

export function readAccessSettings(db: Database.Database): AccessSettings {
  const r = stmt(db, 'SELECT access_model, backup_directory, revision FROM access_settings WHERE id = 1').get() as { access_model: AccessModel; backup_directory: string | null; revision: number }
  return { accessModel: r.access_model, backupDirectory: r.backup_directory, revision: r.revision }
}
export const accessModel = (db: Database.Database): AccessModel => readAccessSettings(db).accessModel
