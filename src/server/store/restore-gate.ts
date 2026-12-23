import type Database from 'better-sqlite3'
import { ArtiumError } from '../../shared/errors.js'
import { stmt } from './db.js'

/**
 * While a restore review is open (proposal section 7.3), only administrators get or keep a session. Every session family is created and verified through here.
 * A store from before the review table has no review.
 */
export function refuseDuringRestoreReview(db: Database.Database, userId: string): void {
  let r: { open: number; administrator: number | null } | undefined
  try { r = stmt(db, 'SELECT EXISTS (SELECT 1 FROM access_restore_review) AS open, (SELECT administrator FROM users WHERE id = ?) AS administrator').get(userId) as typeof r }
  catch (e) { if (e instanceof Error && /no such table: access_restore_review/.test(e.message)) return; throw e }
  if (r?.open && r.administrator !== 1) throw new ArtiumError('ACCESS_RESTORE_REVIEW')
}
