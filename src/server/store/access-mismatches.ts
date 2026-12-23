import type Database from 'better-sqlite3'
import { stmt, type ToolName } from './db.js'

/** One shadow-mode difference between the old and the new access answer. It never holds call arguments. */
export interface AccessMismatch { userId: string; tool: ToolName; targetId: string | null; kind: string; oldAnswer: string; newAnswer: string; firstSeenAt: number; lastSeenAt: number; count: number }
type Row = { user_id: string; tool: ToolName; target_id: string; kind: string; old_answer: string; new_answer: string; first_seen_at: number; last_seen_at: number; count: number }

export const accessMismatchLimit = 1000
const rewriteAfterMs = 60_000, lastWritten = new WeakMap<Database.Database, Map<string, number>>()

// Session re-checks ask the same question every second, so a repeat within a minute is not written again.
// The throttle map is kept in write order, so expired entries and, at the limit, the oldest key are at its front.
export function recordAccessMismatch(db: Database.Database, m: Pick<AccessMismatch, 'userId' | 'tool' | 'targetId' | 'kind' | 'oldAnswer' | 'newAnswer'>, now = Date.now()): void {
  const kind = m.kind.slice(0, 200), key = JSON.stringify([m.userId, m.tool, m.targetId ?? '', kind, m.oldAnswer, m.newAnswer])
  let written = lastWritten.get(db); if (!written) lastWritten.set(db, written = new Map())
  const last = written.get(key); if (last !== undefined && now - last < rewriteAfterMs) return
  written.delete(key)
  for (const [k, t] of written) { if (now - t < rewriteAfterMs && written.size < accessMismatchLimit) break; written.delete(k) }
  written.set(key, now)
  stmt(db, `INSERT INTO access_mismatches (user_id, tool, target_id, kind, old_answer, new_answer, first_seen_at, last_seen_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT (user_id, tool, target_id, kind, old_answer, new_answer) DO UPDATE SET last_seen_at = excluded.last_seen_at, count = count + 1`).run(m.userId, m.tool, m.targetId ?? '', kind, m.oldAnswer, m.newAnswer, now, now)
  stmt(db, 'DELETE FROM access_mismatches WHERE rowid IN (SELECT rowid FROM access_mismatches ORDER BY last_seen_at DESC, rowid DESC LIMIT -1 OFFSET ?)').run(accessMismatchLimit)
}

/** The recorded mismatches, most recent first, for the comparison report. */
export function readAccessMismatches(db: Database.Database): AccessMismatch[] {
  return (stmt(db, 'SELECT * FROM access_mismatches ORDER BY last_seen_at DESC, rowid DESC').all() as Row[]).map(r => ({
    userId: r.user_id, tool: r.tool, targetId: r.target_id === '' ? null : r.target_id, kind: r.kind, oldAnswer: r.old_answer, newAnswer: r.new_answer, firstSeenAt: r.first_seen_at, lastSeenAt: r.last_seen_at, count: r.count,
  }))
}
